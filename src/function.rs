use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use console::style;
use dialoguer::{theme::ColorfulTheme, Input, MultiSelect, Select};
use is_root::is_root;
use pcap::{Active, Capture, Device};

use crate::buffer::{CapturedPacket, DEFAULT_CHANNEL_CAPACITY};
use crate::filter::{CAPTURE_PRESETS, CapturePreset};

pub fn check_root() -> Result<(), std::fmt::Error> {
    if !is_root() {
        eprintln!(
            "{}",
            style(
                "Root permissions are required to capture on live interfaces.\n\
                 Retry as root (e.g. sudo), or use --read <file.pcap> for offline mode."
            )
            .red()
            .bold()
        );
        return Err(std::fmt::Error);
    }
    Ok(())
}

pub fn list_devices() -> Result<Vec<Device>, String> {
    Device::list().map_err(|e| format!("failed to list devices: {e}"))
}

pub fn device_select() -> Device {
    let devices = list_devices().expect("failed to list network devices");
    if devices.is_empty() {
        panic!("no network devices found");
    }
    let labels = device_labels(&devices);
    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Select your network device")
        .default(0)
        .items(&labels)
        .interact()
        .expect("device selection failed");
    devices
        .into_iter()
        .nth(selection)
        .expect("selected device index out of range")
}

/// Multi-select interfaces (Stage 8). Returns at least one device.
pub fn device_select_multi() -> Vec<Device> {
    let devices = list_devices().expect("failed to list network devices");
    if devices.is_empty() {
        panic!("no network devices found");
    }
    let labels = device_labels(&devices);
    let defaults: Vec<bool> = labels.iter().enumerate().map(|(i, _)| i == 0).collect();
    let chosen = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Select network device(s) — space to toggle, enter to confirm")
        .items(&labels)
        .defaults(&defaults)
        .interact()
        .expect("device multi-select failed");
    if chosen.is_empty() {
        // Fall back to first device.
        return vec![devices.into_iter().next().unwrap()];
    }
    devices
        .into_iter()
        .enumerate()
        .filter(|(i, _)| chosen.contains(i))
        .map(|(_, d)| d)
        .collect()
}

pub fn resolve_devices(names: &[String]) -> Result<Vec<Device>, String> {
    let all = list_devices()?;
    let mut out = Vec::new();
    for name in names {
        match all.iter().find(|d| d.name == *name) {
            Some(d) => out.push(d.clone()),
            None => return Err(format!("unknown interface: {name}")),
        }
    }
    if out.is_empty() {
        return Err("no interfaces selected".into());
    }
    Ok(out)
}

fn device_labels(devices: &[Device]) -> Vec<String> {
    devices
        .iter()
        .map(|d| match &d.desc {
            Some(desc) if !desc.is_empty() => format!("{} ({})", d.name, desc),
            _ => d.name.clone(),
        })
        .collect()
}

/// Interactive capture-filter preset picker (Stage 4).
pub fn select_capture_filter() -> String {
    let labels: Vec<&str> = CAPTURE_PRESETS.iter().map(|p| p.name).collect();
    let idx = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Capture filter (BPF) — applied before packets hit the buffer")
        .default(0)
        .items(&labels)
        .interact()
        .unwrap_or(0);
    let preset: &CapturePreset = &CAPTURE_PRESETS[idx];
    if preset.bpf == "__custom__" {
        Input::with_theme(&ColorfulTheme::default())
            .with_prompt("Enter BPF filter (empty = all)")
            .allow_empty(true)
            .interact_text()
            .unwrap_or_default()
    } else {
        preset.bpf.to_string()
    }
}

/// Messages from the capture thread(s) to the UI.
pub enum CaptureEvent {
    Packet(CapturedPacket),
    Error(String),
    Stopped,
}

pub struct CaptureHandle {
    pub rx: Receiver<CaptureEvent>,
    pub channel_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    joins: Vec<JoinHandle<()>>,
}

impl CaptureHandle {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.joins.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for handle in self.joins.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Capture on one or more devices with an optional BPF filter.
pub fn start_capture(devices: Vec<Device>, bpf: Option<&str>) -> Result<CaptureHandle, String> {
    if devices.is_empty() {
        return Err("no devices to capture".into());
    }
    let stop = Arc::new(AtomicBool::new(false));
    let channel_drops = Arc::new(AtomicU64::new(0));
    let (tx, rx) = sync_channel::<CaptureEvent>(DEFAULT_CHANNEL_CAPACITY);
    let seq = Arc::new(AtomicU64::new(0));

    let bpf_owned = bpf
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut joins = Vec::new();
    for device in devices {
        let stop_w = Arc::clone(&stop);
        let drops_w = Arc::clone(&channel_drops);
        let tx_w = tx.clone();
        let seq_w = Arc::clone(&seq);
        let bpf_w = bpf_owned.clone();
        let name = device.name.clone();
        let handle = thread::Builder::new()
            .name(format!("pcap-{name}"))
            .spawn(move || capture_loop(device, bpf_w, tx_w, stop_w, drops_w, seq_w))
            .map_err(|e| format!("spawn capture thread: {e}"))?;
        joins.push(handle);
    }
    // Drop our sender so Stopped/disconnect works when all workers finish.
    drop(tx);

    Ok(CaptureHandle {
        rx,
        channel_drops,
        stop,
        joins,
    })
}

fn capture_loop(
    device: Device,
    bpf: Option<String>,
    tx: SyncSender<CaptureEvent>,
    stop: Arc<AtomicBool>,
    channel_drops: Arc<AtomicU64>,
    seq: Arc<AtomicU64>,
) {
    let iface = device.name.clone();
    let mut cap = match open_capture(device, bpf.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(format!("{iface}: {e}")));
            return;
        }
    };

    while !stop.load(Ordering::Relaxed) {
        match cap.next_packet() {
            Ok(packet) => {
                let n = seq.fetch_add(1, Ordering::Relaxed) + 1;
                let captured = CapturedPacket::from_raw(
                    n,
                    SystemTime::now(),
                    packet.header.len,
                    packet.data.to_vec(),
                    iface.clone(),
                );
                match tx.try_send(CaptureEvent::Packet(captured)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        channel_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = tx.send(CaptureEvent::Error(format!("{iface}: {e}")));
                break;
            }
        }
    }
    let _ = tx.send(CaptureEvent::Stopped);
}

fn open_capture(device: Device, bpf: Option<&str>) -> Result<Capture<Active>, String> {
    let mut cap = Capture::from_device(device)
        .map_err(|e| format!("from_device: {e}"))?
        .timeout(100)
        .immediate_mode(true)
        .open()
        .map_err(|e| format!("open: {e}"))?;

    if let Some(filter) = bpf {
        cap.filter(filter, true)
            .map_err(|e| format!("BPF filter `{filter}` rejected: {e}"))?;
    }
    Ok(cap)
}

pub fn drain_capture_events(
    rx: &Receiver<CaptureEvent>,
    channel_drops: &AtomicU64,
    buffer: &mut crate::buffer::PacketBuffer,
    flows: &mut crate::flow::FlowTable,
    last_error: &mut Option<String>,
    auto_writer: &mut Option<PcapAutoWriter>,
    spill: &mut Option<crate::spill::SpillStore>,
) -> bool {
    let drops = channel_drops.load(Ordering::Relaxed);
    if drops > buffer.dropped_channel {
        buffer.dropped_channel = drops;
    }

    let mut stopped = false;
    loop {
        match rx.try_recv() {
            Ok(CaptureEvent::Packet(p)) => {
                if let Some(w) = auto_writer.as_mut() {
                    let _ = w.write_packet(&p);
                }
                flows.observe(&p);
                if let Some(evicted) = buffer.push(p) {
                    // Ring full: persist oldest to temp pcap instead of losing it.
                    if let Some(store) = spill.as_mut() {
                        store.spill_packet(&evicted);
                        buffer.note_spilled();
                    }
                }
            }
            Ok(CaptureEvent::Error(e)) => {
                *last_error = Some(e);
                // Keep reading; other interfaces may still be live.
            }
            Ok(CaptureEvent::Stopped) => {
                // One worker exited; only Disconnected means all are done.
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => break,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                stopped = true;
                break;
            }
        }
    }
    stopped
}

/// Optional continuous pcap writer for `--write`.
pub struct PcapAutoWriter {
    file: std::fs::File,
    count: u64,
}

impl PcapAutoWriter {
    pub fn create(path: &std::path::Path) -> std::io::Result<Self> {
        use std::io::Write;
        let mut file = std::fs::File::create(path)?;
        file.write_all(&0xa1b2c3d4u32.to_le_bytes())?;
        file.write_all(&2u16.to_le_bytes())?;
        file.write_all(&4u16.to_le_bytes())?;
        file.write_all(&0i32.to_le_bytes())?;
        file.write_all(&0u32.to_le_bytes())?;
        file.write_all(&65535u32.to_le_bytes())?;
        file.write_all(&1u32.to_le_bytes())?;
        Ok(Self { file, count: 0 })
    }

    pub fn write_packet(&mut self, pkt: &CapturedPacket) -> std::io::Result<()> {
        use std::io::Write;
        use std::time::{Duration, UNIX_EPOCH};
        let d = pkt
            .captured_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let sec = d.as_secs() as u32;
        let usec = d.subsec_micros();
        let incl = pkt.data.len() as u32;
        let orig = pkt.original_len.max(incl);
        self.file.write_all(&sec.to_le_bytes())?;
        self.file.write_all(&usec.to_le_bytes())?;
        self.file.write_all(&incl.to_le_bytes())?;
        self.file.write_all(&orig.to_le_bytes())?;
        self.file.write_all(&pkt.data)?;
        self.count += 1;
        Ok(())
    }

    pub fn count(&self) -> u64 {
        self.count
    }
}

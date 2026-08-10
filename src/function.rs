use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use console::style;
use dialoguer::{theme::ColorfulTheme, Select};
use is_root::is_root;
use pcap::{Active, Capture, Device};

use crate::buffer::{CapturedPacket, DEFAULT_CHANNEL_CAPACITY};

pub fn check_root() -> Result<(), std::fmt::Error> {
    if !is_root() {
        eprintln!(
            "{}",
            style(
                "Root permissions are required to access network interfaces.\nRetry as root (e.g. sudo)."
            )
            .red()
            .bold()
        );
        return Err(std::fmt::Error);
    }
    Ok(())
}

pub fn device_select() -> Device {
    let devices: Vec<Device> = Device::list().expect("failed to list network devices");
    if devices.is_empty() {
        panic!("no network devices found");
    }
    let labels = device_list(&devices);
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

fn device_list(devices: &[Device]) -> Vec<String> {
    devices
        .iter()
        .map(|d| match &d.desc {
            Some(desc) if !desc.is_empty() => format!("{} ({})", d.name, desc),
            _ => d.name.clone(),
        })
        .collect()
}

/// Messages from the capture thread to the UI.
pub enum CaptureEvent {
    Packet(CapturedPacket),
    /// Capture thread exited with an error message.
    Error(String),
    /// Capture thread stopped cleanly.
    Stopped,
}

/// Handle for the background capture worker.
pub struct CaptureHandle {
    pub rx: Receiver<CaptureEvent>,
    /// Packets dropped because the UI channel was full (capture never blocks on this).
    pub channel_drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl CaptureHandle {
    /// Signal the worker to stop and wait for it to finish.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CaptureHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Open `device` and spawn a background capture thread.
///
/// The worker uses a short pcap timeout so it can observe `stop` without hanging.
/// Packets are sent on a bounded channel; if the UI is slow, packets are dropped
/// (never blocks the capture path).
pub fn start_capture(device: Device) -> Result<CaptureHandle, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let channel_drops = Arc::new(AtomicU64::new(0));
    let channel_drops_worker = Arc::clone(&channel_drops);

    let (tx, rx) = sync_channel::<CaptureEvent>(DEFAULT_CHANNEL_CAPACITY);

    let join = thread::Builder::new()
        .name("packet-capture".into())
        .spawn(move || capture_loop(device, tx, stop_worker, channel_drops_worker))
        .map_err(|e| format!("failed to spawn capture thread: {e}"))?;

    Ok(CaptureHandle {
        rx,
        channel_drops,
        stop,
        join: Some(join),
    })
}

fn capture_loop(
    device: Device,
    tx: SyncSender<CaptureEvent>,
    stop: Arc<AtomicBool>,
    channel_drops: Arc<AtomicU64>,
) {
    let opened = open_capture(device);
    let mut cap = match opened {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(e));
            return;
        }
    };

    let mut seq: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        match cap.next_packet() {
            Ok(packet) => {
                seq = seq.saturating_add(1);
                let captured = CapturedPacket {
                    seq,
                    captured_at: SystemTime::now(),
                    original_len: packet.header.len,
                    data: packet.data.to_vec(),
                };
                match tx.try_send(CaptureEvent::Packet(captured)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        // UI fell behind — drop this packet, never block capture.
                        channel_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Normal when using a read timeout; check stop flag and continue.
                continue;
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _ = tx.send(CaptureEvent::Error(e.to_string()));
                break;
            }
        }
    }

    let _ = tx.send(CaptureEvent::Stopped);
}

fn open_capture(device: Device) -> Result<Capture<Active>, String> {
    Capture::from_device(device)
        .map_err(|e| format!("from_device: {e}"))?
        // Keep the worker responsive to shutdown (~100ms).
        .timeout(100)
        .immediate_mode(true)
        .open()
        .map_err(|e| format!("open capture: {e}"))
}

/// Drain capture events into the ring buffer without blocking.
///
/// Syncs `channel_drops` from the capture thread into the buffer stats.
/// Returns `true` if the capture thread reported a fatal error or clean stop.
pub fn drain_capture_events(
    rx: &Receiver<CaptureEvent>,
    channel_drops: &AtomicU64,
    buffer: &mut crate::buffer::PacketBuffer,
    last_error: &mut Option<String>,
) -> bool {
    // Pull absolute channel-drop counter into buffer stats (monotonic).
    let drops = channel_drops.load(Ordering::Relaxed);
    if drops > buffer.dropped_channel {
        buffer.dropped_channel = drops;
    }

    let mut stopped = false;
    loop {
        match rx.try_recv() {
            Ok(CaptureEvent::Packet(p)) => buffer.push(p),
            Ok(CaptureEvent::Error(e)) => {
                *last_error = Some(e);
                stopped = true;
            }
            Ok(CaptureEvent::Stopped) => {
                stopped = true;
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

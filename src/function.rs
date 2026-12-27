//! Only this module owns libpcap handles. All devices and filters are opened
//! synchronously, before creating any output or starting the recording thread.
use crate::{
    live::FrameSender,
    model::{Direction, Frame, Packet},
};
use std::io;
use std::net::IpAddr;
use std::sync::{atomic::AtomicBool, Arc, Mutex};

#[derive(Clone, Debug)]
pub struct Device {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<IpAddr>,
}

impl Device {
    pub fn label(&self) -> String {
        let mut label = self.name.clone();
        if let Some(desc) = &self.description {
            label.push_str("  ");
            label.push_str(desc);
        }
        for addr in &self.addresses {
            label.push_str("  ");
            label.push_str(&addr.to_string());
        }
        label
    }
}

#[derive(Clone)]
pub struct CaptureConfig {
    pub devices: Vec<Device>,
    pub filter: String,
    pub snaplen: i32,
    pub kernel_buffer: i32,
    pub promisc: bool,
}

#[derive(Clone, Default, Debug)]
pub struct KernelStats {
    pub received: u64,
    pub dropped: u64,
    pub interface_dropped: u64,
    pub available: bool,
    pub error: Option<String>,
}

impl KernelStats {
    /// Failed sampling does not erase counters observed on this or earlier opens.
    pub fn has_totals(&self) -> bool {
        self.available || self.received != 0 || self.dropped != 0 || self.interface_dropped != 0
    }

    #[cfg(any(unix, feature = "npcap", test))]
    fn sample(&mut self, previous: &mut [u32; 3], next: [u32; 3]) {
        // libpcap counters are per-open, wrapping 32-bit quantities. The public
        // totals survive stop/restart; a newly opened source starts at zero.
        self.received += u64::from(next[0].wrapping_sub(previous[0]));
        self.dropped += u64::from(next[1].wrapping_sub(previous[1]));
        self.interface_dropped += u64::from(next[2].wrapping_sub(previous[2]));
        self.available = true;
        self.error = None;
        *previous = next;
    }
}

type Pump = Box<dyn FnOnce(&AtomicBool, FrameSender, &Mutex<KernelStats>) -> io::Result<()> + Send>;

pub struct OpenDevice {
    pub iface: Arc<str>,
    pub linktype: u32,
    pub pump: Pump,
}

/// Preserve explicit pcapng metadata; use Linux cooked headers or known local
/// addresses otherwise. Never guess RX/TX from the first packet of a connection.
pub fn infer_direction(packet: &mut Packet, local: &[IpAddr]) {
    if packet.frame.direction == Direction::Unknown {
        set_direction(
            &mut packet.frame,
            local,
            packet.parsed.src,
            packet.parsed.dst,
        );
    }
}

/// A recorder needs only link direction or the network endpoints, not
/// transport dissection, application parsing or connection state.
pub(crate) fn annotate_record(frame: &mut Frame, local: &[IpAddr]) {
    if frame.direction == Direction::Unknown {
        let (src, dst) = if local.is_empty() {
            (None, None)
        } else {
            crate::parse::endpoints(frame)
        };
        set_direction(frame, local, src, dst);
    }
}

fn set_direction(frame: &mut Frame, local: &[IpAddr], src: Option<IpAddr>, dst: Option<IpAddr>) {
    let cooked = match frame.linktype {
        113 if frame.data.len() >= 16 => Some(u16::from_be_bytes([frame.data[0], frame.data[1]])),
        276 if frame.data.len() >= 20 => Some(u16::from(frame.data[10])),
        _ => None,
    };
    let src = src.is_some_and(|ip| local.contains(&ip));
    let dst = dst.is_some_and(|ip| local.contains(&ip));
    frame.direction = match (src, dst, cooked) {
        (true, true, _) => Direction::Local,
        (_, _, Some(4)) => Direction::Outbound,
        (_, _, Some(0..=2)) => Direction::Inbound,
        (true, false, _) => Direction::Outbound,
        (false, true, _) => Direction::Inbound,
        _ => Direction::Unknown,
    };
}

#[cfg(any(unix, feature = "npcap", test))]
fn timestamp(seconds: i64, micros: i64) -> io::Result<u64> {
    if (0..1_000_000).contains(&micros) {
        if let Some(ns) = u64::try_from(seconds)
            .ok()
            .and_then(|s| s.checked_mul(1_000_000_000))
            .and_then(|n| n.checked_add(micros as u64 * 1_000))
        {
            return Ok(ns);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid capture timestamp",
    ))
}

#[cfg(any(unix, feature = "npcap", test))]
fn portable_linktype(dlt: i32) -> io::Result<u32> {
    // DLT_RAW and several old platform DLT values differ from file LINKTYPEs.
    match dlt {
        0..=10 | 50 | 51 | 99 | 104..=65535 => Ok(dlt as u32),
        11 => Ok(100),
        #[cfg(target_os = "openbsd")]
        12 => Ok(108),
        #[cfg(target_os = "openbsd")]
        14 => Ok(101),
        #[cfg(not(target_os = "openbsd"))]
        12 => Ok(101),
        #[cfg(target_os = "linux")]
        19 => Ok(106),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unmapped capture datalink type {dlt}"),
        )),
    }
}

#[cfg(any(unix, feature = "npcap"))]
pub fn list_devices() -> io::Result<Vec<Device>> {
    let devices = pcap::Device::list().map_err(io::Error::other)?;
    Ok(devices
        .into_iter()
        .map(|device| Device {
            name: device.name,
            description: device.desc,
            addresses: device.addresses.into_iter().map(|addr| addr.addr).collect(),
        })
        .collect())
}

#[cfg(any(unix, feature = "npcap"))]
pub fn open(config: &CaptureConfig) -> io::Result<Vec<OpenDevice>> {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    if config.devices.is_empty() {
        return Err(io::Error::other("no capture interface selected"));
    }
    config
        .devices
        .iter()
        .map(|device| {
            let name = device.name.as_str();
            let mut handle = pcap::Capture::from_device(name)
                .map_err(io::Error::other)?
                .snaplen(config.snaplen)
                .promisc(config.promisc)
                .buffer_size(config.kernel_buffer)
                .timeout(25)
                .open()
                .and_then(|cap| cap.setnonblock())
                .map_err(|e| io::Error::other(format!("open {name}: {e}")))?;
            if !config.filter.trim().is_empty() {
                handle.filter(config.filter.trim(), true).map_err(|e| {
                    io::Error::other(format!("{name}: invalid capture filter: {e}"))
                })?;
            }
            let linktype = portable_linktype(handle.get_datalink().0)?;
            let iface: Arc<str> = Arc::from(name);
            let source = iface.clone();
            let snaplen = config.snaplen as u32;
            let pump: Pump = Box::new(move |stop, tx, kernel| {
                let mut previous = [0; 3];
                let mut last_sample = Instant::now();
                let mut sample = |cap: &mut pcap::Capture<pcap::Active>| {
                    let stats = cap.stats();
                    let mut counts = kernel.lock().expect("kernel stats");
                    match stats {
                        Ok(s) => {
                            counts.sample(&mut previous, [s.received, s.dropped, s.if_dropped])
                        }
                        Err(err) => {
                            counts.available = false;
                            counts.error = Some(err.to_string());
                        }
                    }
                };
                let mut batch = Vec::with_capacity(64);
                let mut bytes = 0;
                let result = loop {
                    if stop.load(Ordering::Acquire) {
                        break Ok(());
                    }
                    if last_sample.elapsed() >= Duration::from_secs(1) {
                        sample(&mut handle);
                        last_sample = Instant::now();
                    }
                    match handle.next_packet() {
                        Ok(pkt) => {
                            let ts = pkt.header.ts;
                            #[allow(clippy::unnecessary_cast)]
                            let ts_ns = match timestamp(ts.tv_sec as i64, ts.tv_usec as i64) {
                                Ok(ts) => ts,
                                Err(err) => break Err(err),
                            };
                            let frame = Frame {
                                id: 0,
                                ts_ns,
                                timestamp_missing: false,
                                iface: source.clone(),
                                linktype,
                                snaplen,
                                first_iface: None,
                                original_len: pkt.header.len,
                                data: Arc::from(pkt.data),
                                direction: Direction::Unknown,
                            };
                            bytes += frame.data.len();
                            batch.push(frame);
                            if batch.len() >= 64 || bytes >= 256 * 1024 {
                                tx.forward(&mut batch)?;
                                bytes = 0;
                            }
                        }
                        Err(pcap::Error::TimeoutExpired) => {
                            if !batch.is_empty() {
                                tx.forward(&mut batch)?;
                                bytes = 0;
                            }
                            std::thread::sleep(Duration::from_millis(3))
                        }
                        Err(e) => break Err(io::Error::other(e)),
                    }
                };
                sample(&mut handle);
                if !batch.is_empty() {
                    tx.forward(&mut batch)?;
                }
                result
            });
            Ok(OpenDevice {
                iface,
                linktype,
                pump,
            })
        })
        .collect()
}

#[cfg(not(any(unix, feature = "npcap")))]
fn no_driver() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "live capture requires Npcap and a build with --features npcap; use --read for offline analysis")
}
#[cfg(not(any(unix, feature = "npcap")))]
pub fn list_devices() -> io::Result<Vec<Device>> {
    Err(no_driver())
}
#[cfg(not(any(unix, feature = "npcap")))]
pub fn open(_: &CaptureConfig) -> io::Result<Vec<OpenDevice>> {
    Err(no_driver())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_metadata_is_not_wall_clock_or_assumed_ethernet() {
        assert_eq!(timestamp(2, 123_456).unwrap(), 2_123_456_000);
        assert!(timestamp(-1, 0).is_err());
        assert!(timestamp(0, 1_000_000).is_err());
        assert!(timestamp(i64::MAX, 0).is_err());
        assert_eq!(portable_linktype(113).unwrap(), 113);
        assert_eq!(portable_linktype(276).unwrap(), 276);
        #[cfg(not(target_os = "openbsd"))]
        assert_eq!(portable_linktype(12).unwrap(), 101);
        assert!(portable_linktype(-1).is_err());
    }

    #[test]
    fn kernel_counters_survive_wrap_and_reopen() {
        let mut totals = KernelStats::default();
        let mut old = [0; 3];
        totals.sample(&mut old, [u32::MAX, 10, 4]);
        totals.sample(&mut old, [1, 11, 4]);
        totals.sample(&mut [0; 3], [8, 1, 1]);
        assert_eq!(
            (totals.received, totals.dropped, totals.interface_dropped),
            ((1u64 << 32) + 9, 12, 5)
        );
    }

    #[test]
    fn never_guess_direction_and_prefer_recorded_information() {
        let mut p = Packet::default();
        let ip = "192.0.2.1".parse().unwrap();
        p.parsed.dst = Some(ip);
        infer_direction(&mut p, &[]);
        assert_eq!(p.frame.direction, Direction::Unknown);
        infer_direction(&mut p, &[ip]);
        assert_eq!(p.frame.direction, Direction::Inbound);
        p.frame.linktype = 276;
        let mut bytes = [0; 20];
        bytes[10] = 4;
        p.frame.data = Arc::from(bytes);
        infer_direction(&mut p, &[]);
        assert_eq!(p.frame.direction, Direction::Inbound);
        p.frame.direction = Direction::Unknown;
        infer_direction(&mut p, &[]);
        assert_eq!(p.frame.direction, Direction::Outbound);
    }
}

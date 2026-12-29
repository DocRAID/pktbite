//! A new export becomes visible only after every matching row has been written
//! and synchronized. Cancel, disk errors and mixed classic-pcap inputs leave no
//! misleading partial file under the requested name.
use crate::{
    filter::DisplayFilter,
    flow,
    live::MAX_FLOWS,
    model::{AnalysisLevel, Checksum, DnsMeta, Packet},
    pcap_io::{CaptureReader, Recording},
    source::Source,
    staged::StagedFile,
};
use serde::Serialize;
use std::{
    borrow::Cow,
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    net::IpAddr,
    path::Path,
};

fn direction<S: serde::Serializer>(
    value: &crate::model::Direction,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[derive(Serialize)]
struct Summary<'a, V, D, F> {
    number: u64,
    timestamp_ns: Option<u64>,
    interface: &'a str,
    linktype: u32,
    #[serde(serialize_with = "direction")]
    direction: crate::model::Direction,
    wire_len: u32,
    captured_len: usize,
    truncated: bool,
    malformed: bool,
    analysis_warning: bool,
    protocol: &'static str,
    application: Option<&'static str>,
    src: Option<IpAddr>,
    src_port: Option<u16>,
    dst: Option<IpAddr>,
    dst_port: Option<u16>,
    vlan: Option<u16>,
    vlan_stack: V,
    interface_index: Option<u32>,
    ip_reassembled_from: Option<u64>,
    ip_fragment_frames: F,
    tcp_reassembled_from: Option<u64>,
    network_checksum: Option<Checksum>,
    transport_checksum: Option<Checksum>,
    session: Option<u64>,
    tcp_seq: Option<u32>,
    tcp_ack: Option<u32>,
    tcp_flags: Option<u16>,
    tcp_window: Option<u16>,
    tcp_window_scale: Option<u8>,
    tcp_window_bytes: Option<u32>,
    tcp_relative_seq: Option<u32>,
    tcp_relative_ack: Option<u32>,
    fully_retransmitted: bool,
    fast_retransmission: bool,
    sack_gap: bool,
    retransmission: bool,
    duplicate_ack: bool,
    out_of_order: bool,
    zero_window: bool,
    rtt_ns: Option<u64>,
    dns_id: Option<u16>,
    dns_rcode: Option<u16>,
    dns_response_ns: Option<u64>,
    dns_messages: D,
    info: &'a str,
    expert: Option<String>,
}

impl<'a, V, D, F> Summary<'a, V, D, F> {
    fn new(p: &'a Packet, vlan_stack: V, dns_messages: D, ip_fragment_frames: F) -> Self {
        let d = &p.parsed;
        let a = p.analysis;
        // The packet list reports the first measurable response. Keep all
        // three scalar columns on that message, never a different ID's time.
        let dns = d
            .dns
            .iter()
            .find(|m| m.response_ns.is_some())
            .or_else(|| d.dns.first());
        Self {
            number: p.frame.id,
            timestamp_ns: p.frame.timestamp(),
            interface: &p.frame.iface,
            linktype: p.frame.linktype,
            direction: p.frame.direction,
            wire_len: p.frame.original_len,
            captured_len: p.frame.data.len(),
            truncated: p.truncated(),
            malformed: p.malformed(),
            analysis_warning: p.analysis_warning(),
            protocol: d.protocol.name(),
            application: d.application,
            src: d.src,
            src_port: d.src_port,
            dst: d.dst,
            dst_port: d.dst_port,
            vlan: d.vlans.ids().last().copied(),
            vlan_stack,
            interface_index: d.if_index,
            ip_reassembled_from: d.ip_reassembled_from(),
            ip_fragment_frames,
            tcp_reassembled_from: p.tcp_reassembled_from(),
            network_checksum: d.network_checksum,
            transport_checksum: d.transport_checksum,
            session: (a.session != 0).then_some(a.session),
            tcp_seq: d.tcp_seq(),
            tcp_ack: d.tcp_ack(),
            tcp_flags: d.tcp_flags(),
            tcp_window: d.tcp.map(|t| t.window),
            tcp_window_scale: a.window_scale,
            tcp_window_bytes: p.tcp_window_bytes(),
            tcp_relative_seq: a.relative_seq,
            tcp_relative_ack: a.relative_ack,
            fully_retransmitted: a.fully_retransmitted,
            fast_retransmission: a.fast_retransmission,
            sack_gap: a.sack_gap,
            retransmission: a.retransmission,
            duplicate_ack: a.duplicate_ack,
            out_of_order: a.out_of_order,
            zero_window: a.zero_window,
            rtt_ns: a.rtt_ns,
            dns_id: dns.map(|m| m.id),
            dns_rcode: dns.map(|m| m.rcode),
            dns_response_ns: dns.and_then(|m| m.response_ns),
            dns_messages,
            info: &d.info,
            expert: flow::expert(p),
        }
    }
}

fn summary(p: &Packet) -> Summary<'_, &[u16], &[DnsMeta], &[u64]> {
    Summary::new(
        p,
        p.parsed.vlans.ids(),
        &p.parsed.dns,
        p.parsed.ip_fragment_frames(),
    )
}

pub fn packet_text(packet: &Packet) -> io::Result<String> {
    use std::fmt::Write;
    let mut text = serde_json::to_string_pretty(&summary(packet))?;
    text.reserve(packet.frame.data.len() * 3 + 1);
    for (index, byte) in packet.frame.data.iter().enumerate() {
        if index % 16 == 0 {
            text.push('\n');
        } else {
            text.push(' ');
        }
        write!(text, "{byte:02x}").unwrap();
    }
    Ok(text)
}

enum Output {
    Capture(Recording),
    Csv(csv::Writer<File>),
    Json(BufWriter<File>),
}

pub type ExportSync = crate::staged::SyncJob<PendingExport>;

pub struct Exporter {
    output: Output,
    staging: StagedFile,
    count: u64,
}

#[must_use = "dropping a pending export discards the staged file"]
pub struct PendingExport {
    staging: StagedFile,
    count: u64,
}

impl PendingExport {
    pub fn publish(self) -> io::Result<u64> {
        self.staging.publish()?;
        Ok(self.count)
    }
}

impl Exporter {
    pub fn create(path: &Path) -> io::Result<Self> {
        let staging = StagedFile::new(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let output = match ext.as_str() {
            "pcap" | "pcapng" => Output::Capture(Recording::create(staging.path(), &[], 0, 0)?),
            "csv" => Output::Csv(csv::Writer::from_writer(staging.create()?)),
            "json" => {
                let mut out = BufWriter::new(staging.create()?);
                out.write_all(b"[")?;
                Output::Json(out)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "choose .pcapng, .pcap, .json or .csv",
                ))
            }
        };
        Ok(Self {
            output,
            staging,
            count: 0,
        })
    }

    pub fn write(&mut self, p: &Packet) -> io::Result<()> {
        match &mut self.output {
            Output::Capture(w) => w.write(&p.frame)?,
            Output::Csv(w) => {
                fn list<T: Serialize>(values: &[T]) -> io::Result<Cow<'static, str>> {
                    Ok(if values.is_empty() {
                        Cow::Borrowed("[]")
                    } else {
                        Cow::Owned(serde_json::to_string(values)?)
                    })
                }
                w.serialize(Summary::new(
                    p,
                    p.parsed.vlans.to_string(),
                    list(&p.parsed.dns)?,
                    list(p.parsed.ip_fragment_frames())?,
                ))?
            }
            Output::Json(w) => {
                w.write_all(if self.count == 0 { b"\n" } else { b",\n" })?;
                serde_json::to_writer(w, &summary(p))?;
            }
        }
        self.count += 1;
        Ok(())
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// Synchronize off the UI thread. The caller retains the publication decision.
    pub fn start_sync(self) -> io::Result<ExportSync> {
        crate::staged::SyncJob::start(move || self.sync())
    }

    /// Flush, synchronize and close the writer without exposing the target.
    pub fn sync(self) -> io::Result<PendingExport> {
        if self.count == 0 {
            return Err(io::Error::other("no packets matched; no file created"));
        }
        match self.output {
            Output::Capture(mut w) => w.finish()?,
            Output::Csv(mut w) => {
                w.flush()?;
                w.get_ref().sync_all()?;
            }
            Output::Json(mut w) => {
                w.write_all(b"\n]\n")?;
                w.flush()?;
                w.get_ref().sync_all()?;
            }
        }
        Ok(PendingExport {
            staging: self.staging,
            count: self.count,
        })
    }

    pub fn finish(self) -> io::Result<u64> {
        self.sync()?.publish()
    }
}

struct BatchInput {
    file: File,
    stamp: Option<Source>,
}

impl BatchInput {
    fn new(file: File) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                GetFileType, FILE_TYPE_CHAR, FILE_TYPE_PIPE,
            };

            // Windows streams need not support file metadata.
            // SAFETY: file owns this handle for the duration of the query.
            let kind = unsafe { GetFileType(file.as_raw_handle()) };
            if matches!(kind, FILE_TYPE_PIPE | FILE_TYPE_CHAR) {
                return Ok(Self { file, stamp: None });
            }
        }
        let meta = file.metadata()?;
        let stamp = meta.is_file().then(|| Source::new(&meta));
        Ok(Self { file, stamp })
    }

    fn convert(
        self,
        output: &Path,
        filter: &DisplayFilter,
        local: &[IpAddr],
        level: AnalysisLevel,
    ) -> io::Result<u64> {
        let input = BufReader::with_capacity(256 * 1024, &self.file);
        let mut reader = CaptureReader::new(input)?;
        let mut writer = Exporter::create(output)?;
        let mut analyzer = flow::Analyzer::new(MAX_FLOWS, level);
        while let Some((frame, _)) = reader.next_frame()? {
            let p = analyzer.process(frame, local);
            if filter.matches(&p) {
                writer.write(&p)?;
            }
        }
        // A truncation between records looks like clean EOF. Check the
        // original handle after the potentially slow sync, not the path.
        let pending = writer.sync()?;
        if let Some(stamp) = self.stamp {
            stamp.check(&self.file)?;
        }
        pending.publish()
    }
}

/// Noninteractive exports need neither an index nor a terminal. Analyze every
/// packet before applying the display predicate (RTT may need a hidden peer).
pub fn convert(
    input: &Path,
    output: &Path,
    filter: &DisplayFilter,
    local: &[IpAddr],
    level: AnalysisLevel,
) -> io::Result<u64> {
    filter.validate_level(level).map_err(io::Error::other)?;
    BatchInput::new(File::open(input)?)?.convert(output, filter, local, level)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn two_packets(path: &Path) -> u64 {
        let mut recording = Recording::create(path, &[], 0, 0).unwrap();
        let frame = crate::model::Frame {
            iface: "eth0".into(),
            linktype: 1,
            original_len: 1,
            data: [42].into(),
            ..Default::default()
        };
        recording.write(&frame).unwrap();
        let boundary = recording.bytes();
        recording.write(&frame).unwrap();
        recording.finish().unwrap();
        boundary
    }

    fn convert_all(input: BatchInput, output: &Path) -> io::Result<u64> {
        input.convert(
            output,
            &DisplayFilter::default(),
            &[],
            AnalysisLevel::Capture,
        )
    }

    #[test]
    fn batch_rejects_boundary_truncation_and_same_size_changes() {
        for truncate in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("in.pcap");
            let output = temp.path().join("out.json");
            let boundary = two_packets(&path);
            let input = BatchInput::new(File::open(&path).unwrap()).unwrap();

            // Mutate after taking the stamp but before BufReader can read
            // ahead, so the truncated capture really ends after packet one.
            let file = File::options().write(true).open(&path).unwrap();
            let modified = file.metadata().unwrap().modified().unwrap();
            if truncate {
                file.set_len(boundary).unwrap();
                file.set_modified(modified).unwrap();
            } else {
                let earlier = modified - std::time::Duration::from_secs(86_400);
                file.set_modified(earlier).unwrap();
            }
            drop(file);

            let error = convert_all(input, &output).unwrap_err();
            assert!(error.to_string().contains("capture changed"));
            assert!(!output.exists());
            assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn batch_reads_and_checks_the_open_file_not_its_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("in.pcap");
        two_packets(&path);
        let input = BatchInput::new(File::open(&path).unwrap()).unwrap();
        fs::rename(&path, temp.path().join("moved.pcap")).unwrap();
        fs::write(&path, b"replacement").unwrap();
        let output = temp.path().join("out.json");
        assert_eq!(convert_all(input, &output).unwrap(), 2);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn batch_accepts_a_capture_streamed_through_a_pipe() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("in.pcap");
        two_packets(&path);
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&fs::read(path).unwrap()).unwrap();
        drop(writer);
        #[cfg(unix)]
        let file = File::from(std::os::fd::OwnedFd::from(reader));
        #[cfg(windows)]
        let file = File::from(std::os::windows::io::OwnedHandle::from(reader));
        let input = BatchInput::new(file).unwrap();
        let output = temp.path().join("out.json");
        assert_eq!(convert_all(input, &output).unwrap(), 2);
    }

    #[test]
    fn synced_export_can_be_discarded_without_publishing() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["out.pcap", "out.csv", "out.json"] {
            let path = temp.path().join(name);
            let mut writer = Exporter::create(&path).unwrap();
            writer.write(&Packet::default()).unwrap();
            let pending = writer.sync().unwrap();
            assert!(!path.exists());
            drop(pending);
            assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
        }
    }

    #[test]
    fn csv_and_json_preserve_quoting_timing_and_null_values() {
        let temp = tempfile::tempdir().unwrap();
        let mut p = Packet::default();
        p.frame.ts_ns = 1_700_000_000_123_456_789;
        p.frame.iface = "eth,0".into();
        p.parsed.info = "two, \"words\"\n".into();
        p.parsed.src = Some("2001:db8::1".parse().unwrap());
        p.analysis.rtt_ns = Some(0);
        let json = temp.path().join("out.json");
        let csv = temp.path().join("out.csv");
        for path in [&csv, &json] {
            let mut e = Exporter::create(path).unwrap();
            for id in [3, 6] {
                p.frame.id = id;
                e.write(&p).unwrap();
            }
            e.finish().unwrap();
        }
        let rows: serde_json::Value = serde_json::from_reader(File::open(json).unwrap()).unwrap();
        assert_eq!(rows[0]["number"], 3);
        assert_eq!(rows[1]["timestamp_ns"].as_u64(), Some(p.frame.ts_ns));
        assert!(rows[0]["dns_response_ns"].is_null());
        let mut reader = csv::Reader::from_path(csv).unwrap();
        let row: std::collections::HashMap<String, String> =
            reader.deserialize().next().unwrap().unwrap();
        assert_eq!(row["interface"], "eth,0");
        assert_eq!(row["info"], p.parsed.info);
        assert_eq!(row["rtt_ns"], "0");
        assert_eq!(row["src"], "2001:db8::1");
        assert_eq!(row["dns_messages"], "[]");
    }
    #[test]
    fn coalesced_dns_keeps_the_timed_response_and_its_id_together() {
        let mut p = Packet::default();
        p.parsed.dns = vec![
            DnsMeta {
                id: 9,
                ..Default::default()
            },
            DnsMeta {
                id: 12,
                response: true,
                rcode: 3,
                response_ns: Some(0),
                question_key: std::num::NonZeroU64::new(42),
                ..Default::default()
            },
        ];
        p.analysis.dns_ns = Some(0);
        let row = serde_json::to_value(summary(&p)).unwrap();
        assert_eq!(row["dns_id"], 12);
        assert_eq!(row["dns_rcode"], 3);
        assert_eq!(row["dns_response_ns"], 0);
        assert_eq!(row["dns_messages"][0]["id"], 9);
        assert!(row["dns_messages"][1].get("question_key").is_none());
    }

    #[test]
    fn untimed_packet_is_not_epoch_zero_in_structured_output() {
        let tmp = tempfile::tempdir().unwrap();
        let mut packet = Packet::default();
        let path = tmp.path().join("time.json");
        let mut output = Exporter::create(&path).unwrap();
        output.write(&packet).unwrap();
        packet.frame.timestamp_missing = true;
        output.write(&packet).unwrap();
        output.finish().unwrap();
        let values: serde_json::Value = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        assert_eq!(values[0]["timestamp_ns"], 0);
        assert!(values[1]["timestamp_ns"].is_null());
    }

    #[test]
    fn partial_or_racing_export_never_clobbers_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out.pcap");
        let mut p = Packet::default();
        p.frame.iface = "eth0".into();
        let mut writer = Exporter::create(&path).unwrap();
        writer.write(&p).unwrap();
        p.frame.iface = "eth1".into();
        assert!(writer.write(&p).is_err());
        drop(writer);
        assert!(!path.exists());
        let mut writer = Exporter::create(&path).unwrap();
        writer.write(&p).unwrap();
        let pending = writer.sync().unwrap();
        fs::write(&path, b"important").unwrap();
        assert!(pending.publish().is_err());
        assert_eq!(fs::read(path).unwrap(), b"important");
    }
}

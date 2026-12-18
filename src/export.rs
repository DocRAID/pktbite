//! A new export becomes visible only after every matching row has been written
//! and synchronized. Cancel, disk errors and mixed classic-pcap inputs leave no
//! misleading partial file under the requested name.
use crate::{
    filter::DisplayFilter,
    flow, function,
    live::MAX_FLOWS,
    model::Packet,
    parse,
    pcap_io::{self, CaptureReader, Recording},
};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    net::IpAddr,
    path::{Path, PathBuf},
};

fn direction<S: serde::Serializer>(
    value: &crate::model::Direction,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[derive(Serialize)]
struct Summary<'a> {
    number: u64,
    timestamp_ns: u64,
    interface: &'a str,
    linktype: u32,
    #[serde(serialize_with = "direction")]
    direction: crate::model::Direction,
    wire_len: u32,
    captured_len: usize,
    protocol: &'static str,
    application: Option<&'static str>,
    src: Option<IpAddr>,
    src_port: Option<u16>,
    dst: Option<IpAddr>,
    dst_port: Option<u16>,
    vlan: Option<u16>,
    session: Option<u64>,
    tcp_seq: Option<u32>,
    tcp_ack: Option<u32>,
    tcp_flags: Option<u16>,
    tcp_window: Option<u16>,
    retransmission: bool,
    duplicate_ack: bool,
    out_of_order: bool,
    zero_window: bool,
    rtt_ns: Option<u64>,
    dns_id: Option<u16>,
    dns_response_ns: Option<u64>,
    info: &'a str,
    expert: Option<String>,
}

impl<'a> From<&'a Packet> for Summary<'a> {
    fn from(p: &'a Packet) -> Self {
        let d = &p.parsed;
        let a = p.analysis;
        Self {
            number: p.frame.id,
            timestamp_ns: p.frame.ts_ns,
            interface: &p.frame.iface,
            linktype: p.frame.linktype,
            direction: p.frame.direction,
            wire_len: p.frame.original_len,
            captured_len: p.frame.data.len(),
            protocol: d.protocol.name(),
            application: d.application,
            src: d.src,
            src_port: d.src_port,
            dst: d.dst,
            dst_port: d.dst_port,
            vlan: d.vlan,
            session: (a.session != 0).then_some(a.session),
            tcp_seq: d.tcp.map(|t| t.seq),
            tcp_ack: d.tcp.map(|t| t.ack),
            tcp_flags: d.tcp.map(|t| t.flags),
            tcp_window: d.tcp.map(|t| t.window),
            retransmission: a.retransmission,
            duplicate_ack: a.duplicate_ack,
            out_of_order: a.out_of_order,
            zero_window: a.zero_window,
            rtt_ns: a.rtt_ns,
            dns_id: d.dns.map(|d| d.id),
            dns_response_ns: a.dns_ns,
            info: &d.info,
            expert: flow::expert(p),
        }
    }
}

pub fn packet_text(packet: &Packet) -> io::Result<String> {
    use std::fmt::Write;
    let mut text = serde_json::to_string_pretty(&Summary::from(packet))?;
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

pub struct Exporter {
    output: Output,
    target: PathBuf,
    staging: tempfile::TempDir,
    count: u64,
}

impl Exporter {
    pub fn create(path: &Path) -> io::Result<Self> {
        if path.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", path.display()),
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let stage = tempfile::Builder::new()
            .prefix(".pktbite-export-")
            .tempdir_in(parent)?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("choose an output filename"))?;
        let file = stage.path().join(name);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let output = match ext.as_str() {
            "pcap" | "pcapng" => Output::Capture(Recording::create(&file, &[], 0, 0)?),
            "csv" => Output::Csv(csv::Writer::from_writer(pcap_io::create_new(&file)?)),
            "json" => {
                let mut out = BufWriter::new(pcap_io::create_new(&file)?);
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
            target: path.into(),
            staging: stage,
            count: 0,
        })
    }

    pub fn write(&mut self, p: &Packet) -> io::Result<()> {
        match &mut self.output {
            Output::Capture(w) => w.write(&p.frame)?,
            Output::Csv(w) => w.serialize(Summary::from(p))?,
            Output::Json(w) => {
                w.write_all(if self.count == 0 { b"\n" } else { b",\n" })?;
                serde_json::to_writer(w, &Summary::from(p))?;
            }
        }
        self.count += 1;
        Ok(())
    }

    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn finish(self) -> io::Result<u64> {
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
        let staged = self.staging.path().join(self.target.file_name().unwrap());
        tempfile::TempPath::try_from_path(staged)?
            .persist_noclobber(&self.target)
            .map_err(|e| e.error)?;
        Ok(self.count)
    }
}

/// Noninteractive exports need neither an index nor a terminal. Analyze every
/// packet before applying the display predicate (RTT may need a hidden peer).
pub fn convert(
    input: &Path,
    output: &Path,
    filter: &DisplayFilter,
    local: &[IpAddr],
) -> io::Result<u64> {
    let mut reader = CaptureReader::new(BufReader::with_capacity(256 * 1024, File::open(input)?))?;
    let mut writer = Exporter::create(output)?;
    let mut analyzer = flow::Analyzer::new(MAX_FLOWS);
    while let Some((frame, _)) = reader.next_frame()? {
        let mut p = parse::decode(frame);
        function::infer_direction(&mut p, local);
        analyzer.observe(&mut p);
        if filter.matches(&p) {
            writer.write(&p)?;
        }
    }
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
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
        fs::write(&path, b"important").unwrap();
        assert!(writer.finish().is_err());
        assert_eq!(fs::read(path).unwrap(), b"important");
    }
}

//! End-to-end local diagnostics for installations without a capture driver.
use crate::{
    export,
    filter::DisplayFilter,
    model::{AnalysisLevel, Direction, Frame},
    offline::Offline,
    parse,
    pcap_io::Recording,
};
use std::{io, sync::Arc};

#[cfg_attr(test, test)]
pub fn run() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut data = vec![
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 57, 0, 1, 0x40, 0, 64, 17, 0,
        0, 192, 0, 2, 1, 192, 0, 2, 53, 0xc0, 0, 0, 53, 0, 37, 0, 0, 0x12, 0x34, 1, 0, 0, 1, 0, 0,
        0, 0, 0, 0,
    ];
    data.extend_from_slice(b"\x07example\x03org\x00\x00\x01\x00\x01");
    let sum: u32 = data[14..34]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u32::from(u16::from_be_bytes(b)))
        .sum();
    let check = !((sum as u16).wrapping_add((sum >> 16) as u16));
    data[24..26].copy_from_slice(&check.to_be_bytes());
    let frame = Frame {
        id: 1,
        ts_ns: 1_700_000_012_345_678_901,
        timestamp_missing: false,
        iface: Arc::from("diagnostic"),
        linktype: 1,
        snaplen: 262_144,
        first_iface: None,
        original_len: data.len() as u32,
        direction: Direction::Outbound,
        data: Arc::from(data),
    };
    let filter = DisplayFilter::parse("dns and udp.dstport == 53").map_err(io::Error::other)?;
    for ext in ["pcap", "pcapng"] {
        let path = dir.path().join(format!("test.{ext}"));
        let mut recorder = Recording::create(&path, &[], 0, 0)?;
        recorder.write(&frame)?;
        recorder.finish()?;
        let mut file = Offline::open(
            &path,
            vec!["192.0.2.1".parse().unwrap()],
            AnalysisLevel::Standard,
        )?;
        while file.loading() {
            file.step(|_| {})?;
        }
        let p = file.packet(1)?;
        if p.frame.ts_ns != frame.ts_ns
            || p.frame.data != frame.data
            || !filter.matches(&p)
            || p.parsed.problem.is_some()
            || p.frame.direction != Direction::Outbound
            || p.analysis.session != 1
            || p.parsed
                .dns
                .first()
                .is_none_or(|d| d.id != 0x1234 || d.response)
            || !p.parsed.info.contains("example.org")
            || !parse::layers(&p).iter().any(|l| l.name == "DNS")
        {
            return Err(io::Error::other(format!(
                "{ext}: metadata, DNS or flow mismatch: {}",
                p.parsed.info
            )));
        }
        let json = path.with_extension(format!("{ext}.json"));
        export::convert(&path, &json, &filter, &[], AnalysisLevel::Standard)?;
        let rows: serde_json::Value = serde_json::from_reader(std::fs::File::open(json)?)?;
        if rows[0]["application"] != "DNS" || rows[0]["timestamp_ns"].as_u64() != Some(frame.ts_ns)
        {
            return Err(io::Error::other(format!("{ext}: export mismatch")));
        }
    }
    Ok(())
}

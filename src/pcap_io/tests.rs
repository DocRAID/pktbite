use super::*;
use crate::model::{Direction, Frame, SourceInterface};
use std::{
    fs,
    io::{BufReader, Cursor, Read, Seek, SeekFrom},
    sync::Arc,
};
use tempfile::tempdir;

fn hex(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for group in text.split_ascii_whitespace() {
        assert_eq!(group.len() % 2, 0);
        for i in (0..group.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&group[i..i + 2], 16).unwrap());
        }
    }
    bytes
}

fn next<R: Read>(reader: &mut CaptureReader<R>) -> (Frame, u64) {
    reader.next_frame().unwrap().unwrap()
}

#[test]
fn classic_byte_order_precision_fcs_bits_and_unaligned_second_record() {
    for (magic, little, scale) in [
        ("a1b2c3d4", false, 1000),
        ("d4c3b2a1", true, 1000),
        ("a1b23c4d", false, 1),
        ("4d3cb2a1", true, 1),
    ] {
        let mut bytes = hex(magic);
        bytes.extend(hex(if little {
            "02000400 00000000 00000000 ffff0000 65000024
             02000000 40e20100 03000000 63000000 aa01bb
             03000000 01000000 02000000 02000000 7777"
        } else {
            "00020004 00000000 00000000 0000ffff 24000065
             00000002 0001e240 00000003 00000063 aa01bb
             00000003 00000001 00000002 00000002 7777"
        }));
        let mut reader = CaptureReader::new(BufReader::new(bytes.as_slice())).unwrap();
        let (a, offset) = next(&mut reader);
        assert_eq!((a.id, offset, a.linktype, a.original_len), (1, 40, 101, 99));
        assert_eq!(a.snaplen, 65_535);
        assert_eq!(a.ts_ns, 2 * SECOND + 123456 * scale);
        assert_eq!(&*a.data, &bytes[40..43]);
        let (b, offset) = next(&mut reader);
        assert_eq!((b.id, offset, b.ts_ns), (2, 59, 3 * SECOND + scale));
        assert!(Arc::ptr_eq(&a.iface, &b.iface));
        assert!(reader.next_frame().unwrap().is_none());
    }
}

const SHB: &str = "0a0d0d0a 1c000000 4d3c2b1a 01000000 ffffffff ffffffff 1c000000";
const IDB: &str = "01000000 14000000 65000000 00000000 14000000";

#[test]
fn section_switch_binary_resolution_negative_offset_and_legacy_blocks() {
    // Big-endian section of known length. Interface 0 has snaplen 3;
    // interface 1 has 2^-10 s ticks, a -1s offset, and no snap limit.
    let mut bytes = hex("
        0a0d0d0a 0000001c 1a2b3c4d 00010000 00000000 000000c0 0000001c
        00000001 00000014 00010000 00000003 00000014
        00000001 00000034 01140000 00000000 00020003 77616e00
                 00090001 8a000000 000e0008 ffffffff ffffffff 00000000 00000034
        0000ffaa 00000010 12345678 00000010
        00000006 00000030 00000001 00000000 00000600 00000004 00000008
                 12345678 00020004 00000009 00000000 00000030
        00000002 00000024 0000ffff 00000000 00000001 00000001 00000001 41000000 00000024
        00000003 00000014 00000005 01020300 00000014");
    bytes.extend(hex(SHB));
    bytes.extend(hex(IDB));
    bytes.extend(hex("03000000 14000000 01000000 9a000000 14000000"));
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    let (epb, offset) = next(&mut reader);
    assert_eq!((offset, epb.ts_ns, epb.linktype), (144, 500_000_000, 276));
    assert_eq!((&*epb.iface, epb.direction), ("wan", Direction::Inbound));
    let (legacy, offset) = next(&mut reader);
    assert_eq!(
        (offset, legacy.ts_ns, &*legacy.data),
        (192, 1000, &b"A"[..])
    );
    let (simple, offset) = next(&mut reader);
    assert_eq!(
        (offset, simple.original_len, simple.timestamp()),
        (212, 5, None)
    );
    assert_eq!(legacy.timestamp(), Some(1000));
    assert_eq!(&*simple.data, &[1, 2, 3]);
    assert!(Arc::ptr_eq(&legacy.iface, &simple.iface));
    let (last, offset) = next(&mut reader);
    assert_eq!((offset, last.id, last.linktype), (280, 4, 101));
    assert_eq!(last.timestamp(), None);
    assert_ne!(last.iface, simple.iface);
    assert!(reader.next_frame().unwrap().is_none());
}

fn push_block(bytes: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let len = 12 + body.len() as u32;
    bytes.extend(kind.to_le_bytes());
    bytes.extend(len.to_le_bytes());
    bytes.extend(body);
    bytes.extend(len.to_le_bytes());
}

fn pending(reader: &mut CaptureReader<impl Read>) -> u64 {
    match reader.step().unwrap() {
        ReadStep::Pending(offset) => offset,
        other => panic!("expected partial progress, got {other:?}"),
    }
}

#[test]
fn metadata_runs_and_tail_yield_at_block_boundaries_without_consuming_ids() {
    let mut bytes = hex(SHB);
    bytes.extend(hex(IDB));
    for _ in 0..16 {
        push_block(&mut bytes, 0xBAD, &[0; 4]);
    }
    let offset = bytes.len() as u64 + 12;
    push_block(&mut bytes, SIMPLE, &hex("03000000 01020300"));
    push_block(&mut bytes, 0xBAD, &[0; 4]);
    push_block(&mut bytes, 0xBAD, &[0; 4]);
    let mut reader = CaptureReader::new(BufReader::new(bytes.as_slice())).unwrap();
    for n in 0..=16 {
        assert_eq!(pending(&mut reader), 48 + n * 16);
    }
    let ReadStep::Frame(packet, pos) = reader.step().unwrap() else {
        panic!("expected a simple packet");
    };
    assert_eq!((packet.id, pos), (1, offset));
    assert_eq!(pending(&mut reader), bytes.len() as u64 - 16);
    assert_eq!(pending(&mut reader), bytes.len() as u64);
    assert!(matches!(reader.step().unwrap(), ReadStep::Eof));
}

#[test]
fn custom_block_progress_is_bounded_and_its_trailer_is_mandatory() {
    let mut bytes = hex(SHB);
    bytes.extend(hex(IDB));
    push_block(&mut bytes, SIMPLE, &hex("00000000"));
    push_block(&mut bytes, 0xBAD, &vec![0; 384 * 1024]);
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    assert_eq!(next(&mut reader).0.id, 1);
    let mut pos = 64;
    while pos < bytes.len() as u64 {
        let progress = pending(&mut reader);
        assert!((1..=128 * 1024).contains(&(progress - pos)));
        pos = progress;
    }
    assert_eq!(pos, bytes.len() as u64);
    assert!(matches!(reader.step().unwrap(), ReadStep::Eof));

    *bytes.last_mut().unwrap() ^= 1;
    for (missing, kind) in [
        (0, io::ErrorKind::InvalidData),
        (8, io::ErrorKind::UnexpectedEof),
    ] {
        let mut reader = CaptureReader::new(&bytes[..bytes.len() - missing]).unwrap();
        assert_eq!(next(&mut reader).0.id, 1);
        assert!(pending(&mut reader) < bytes.len() as u64);
        let error = reader.next_frame().unwrap_err();
        assert_eq!(error.kind(), kind);
        assert!(error.to_string().contains("#2"));
    }
}

#[test]
fn section_and_interface_options_resume_before_the_declared_section_end() {
    let mut idb = hex("65000000 00000000 02000300 77616e00");
    idb.extend([42, 0, 0, 0].repeat(1500));
    idb.extend(hex("09000100 09000000"));
    let mut contents = Vec::new();
    push_block(&mut contents, INTERFACE, &idb);
    push_block(
        &mut contents,
        ENHANCED,
        &hex("00000000 00000000 07000000 00000000 00000000"),
    );
    let mut shb = hex("4d3c2b1a 01000000");
    shb.extend((contents.len() as i64).to_le_bytes());
    // End-of-options: all remaining bytes must be skipped, not parsed.
    shb.extend([0; 4]);
    shb.resize(300 * 1024, 0xff);
    let mut bytes = Vec::new();
    push_block(&mut bytes, SECTION, &shb);
    let idb_start = bytes.len() as u64;
    bytes.extend(contents);
    bytes.extend(hex(SHB));
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    assert!(pending(&mut reader) < idb_start);
    assert_eq!(pending(&mut reader), idb_start);
    assert!(pending(&mut reader) < idb_start + idb.len() as u64);
    let (frame, _) = next(&mut reader);
    assert_eq!((&*frame.iface, frame.ts_ns, frame.id), ("wan", 7, 1));
    assert_eq!(pending(&mut reader), bytes.len() as u64);
    assert!(matches!(reader.step().unwrap(), ReadStep::Eof));

    // A known section size cannot be crossed, even after yielding.
    bytes[16..24].copy_from_slice(&((idb.len() + 12) as i64).to_le_bytes());
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    assert_eq!(
        reader.next_frame().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn packet_payload_and_options_resume_without_publishing_a_partial_frame() {
    let mut bytes = hex(SHB);
    bytes.extend(hex(IDB));
    let mut body = hex("00000000 00000000 01000000 01000200 01000200");
    body.resize(20 + 131_073, 0x77);
    body.extend([0; 3]);
    body.extend([42, 0, 0, 0].repeat(1500));
    body.extend(hex("02000400 02000000"));
    push_block(&mut bytes, ENHANCED, &body);
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    assert_eq!(pending(&mut reader), 48);
    let before_options = pending(&mut reader);
    assert!(before_options < 76 + 131_073);
    assert!(pending(&mut reader) > 76 + 131_073);
    let (packet, offset) = next(&mut reader);
    assert_eq!(
        (packet.id, offset, packet.direction),
        (1, 76, Direction::Outbound)
    );
    assert_eq!(packet.data.len(), 131_073);
    assert!(packet.data.iter().all(|&b| b == 0x77));
    assert!(reader.next_frame().unwrap().is_none());

    // An option length that crosses the trailer is still checked on resume.
    let end = bytes.len();
    bytes[end - 10] = 8;
    let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
    let error = reader.next_frame().unwrap_err();
    assert!(error.to_string().contains("option extends beyond"));
    assert!(error.to_string().contains("#1"));
}

#[test]
fn truncated_payload_reports_the_record_and_absolute_offset_after_buffering() {
    let bytes = hex("d4c3b2a1 02000400 00000000 00000000 ffff0000 01000000
                   01000000 00000000 01000000 01000000 aa
                   02000000 00000000 04000000 04000000 beef");
    let mut reader = CaptureReader::new(BufReader::new(bytes.as_slice())).unwrap();
    assert_eq!(next(&mut reader).0.id, 1);
    let error = reader.next_frame().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    let message = error.to_string();
    assert!(
        message.contains("#2") && message.contains("offset 57"),
        "{message}"
    );
}

#[test]
fn malformed_length_trailer_option_interface_and_partial_eof_fail() {
    assert!(CaptureReader::new(&[][..]).is_err());
    for tail in [
        "aa",
        "06000000 07000000",
        "ab000000 0e000000",
        "ab000000 fcffffff",
        "03000000 14000000 03000000 deadbe00 10000000",
        "03000000 14000000 ffffffff deadbe00 14000000",
        "01000000 18000000 65000000 00000000 0200ffff 18000000",
        "06000000 20000000 01000000 00000000 00000000 00000000 00000000 20000000",
        "06000000 20000000 00000000 00000000 00000000 01000000 01000000 20000000",
    ] {
        let mut bytes = hex(SHB);
        bytes.extend(hex(IDB));
        bytes.extend(hex(tail));
        let mut reader = CaptureReader::new(bytes.as_slice()).unwrap();
        assert!(reader.next_frame().is_err(), "accepted {tail}");
    }
    let classic = hex("d4c3b2a1 02000400 00000000 00000000 ffffffff 01000000
                       00000000 00000000 ffffffff ffffffff");
    let mut reader = CaptureReader::new(classic.as_slice()).unwrap();
    assert_eq!(
        reader.next_frame().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

fn frame(name: &str, linktype: u32, ts_ns: u64, direction: Direction) -> Frame {
    Frame {
        iface: name.into(),
        linktype,
        ts_ns,
        direction,
        original_len: 92,
        data: Arc::from([0xf0, 0, 0x33]),
        ..Frame::default()
    }
}

#[test]
fn ng_dynamic_interfaces_nanoseconds_and_disk_lazy_offsets() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("export.PCAPNG");
    let frames = [
        frame("lan", 1, 7, Direction::Inbound),
        frame("tuné", 101, SECOND + 1, Direction::Outbound),
        frame("lan", 1, 0, Direction::Unknown),
        frame("loop", 0, u64::MAX, Direction::Local),
    ];
    let mut out = Recording::create(&path, &[], 0, 0).unwrap();
    for f in &frames {
        out.write(f).unwrap();
    }
    out.finish().unwrap();
    assert_eq!(out.bytes(), fs::metadata(&path).unwrap().len());
    let mut disk = fs::File::open(&path).unwrap();
    let mut reader = CaptureReader::new(BufReader::new(fs::File::open(&path).unwrap())).unwrap();
    for (i, expected) in frames.iter().enumerate() {
        let (f, offset) = next(&mut reader);
        assert_eq!(f.id, i as u64 + 1);
        assert_eq!(
            (f.timestamp(), f.direction),
            (Some(expected.ts_ns), expected.direction)
        );
        assert_eq!(
            (f.iface, f.linktype),
            (expected.iface.clone(), expected.linktype)
        );
        assert_eq!(f.original_len, expected.original_len);
        disk.seek(SeekFrom::Start(offset)).unwrap();
        let mut bytes = [0; 3];
        disk.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes[..], &*expected.data);
        assert_eq!(f.data, expected.data);
    }
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn simple_packets_round_trip_between_timed_interfaces_and_sections() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("mixed.pcapng");
    let mut out = Recording::create(&path, &[], 0, 0).unwrap();
    let epoch = frame("eth", 1, 0, Direction::Inbound);
    let mut raw = frame("raw", 101, 13, Direction::Unknown);
    let mut simple = raw.clone();
    simple.timestamp_missing = true;
    // The first SPB needs to move raw from ID 1 to ID 0 with snaplen 3.
    // The next EPB for eth must get a new index. A larger raw EPB then
    // requires a section where ID 0 no longer limits captures to 3 bytes.
    raw.data = Arc::from([1, 2, 3, 4, 5]);
    let mut full = simple.clone();
    full.original_len = 3;
    let packets = [&epoch, &raw, &simple, &epoch, &simple, &raw, &full, &epoch];
    for packet in packets {
        out.write(packet).unwrap();
    }
    out.finish().unwrap();
    assert_eq!(out.written_bytes(), fs::metadata(&path).unwrap().len());
    let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
    for (i, expected) in packets.into_iter().enumerate() {
        let (packet, _) = next(&mut reader);
        assert_eq!(packet.id, i as u64 + 1);
        assert_eq!(packet.timestamp(), expected.timestamp());
        assert_eq!(packet.linktype, expected.linktype);
        assert_eq!(packet.direction, expected.direction);
        assert_eq!(packet.data, expected.data);
        assert_eq!(packet.original_len, expected.original_len);
        // Repeated names in different sections receive a disambiguating suffix.
        assert_eq!(packet.iface.split('#').next().unwrap(), &*expected.iface);
    }
    assert!(reader.next_frame().unwrap().is_none());
}

// A raw-IP DNS exchange around an unrelated SPB. The first packet can
// reference a later IDB, but the SPB always uses the 51-byte limit on IDB 0.
fn mixed_dns(second_idb: bool) -> Vec<u8> {
    let mut bytes = hex(SHB);
    bytes.extend(hex("01000000 14000000 65000000 33000000 14000000"));
    if second_idb {
        bytes.extend(hex(IDB));
    }
    for reply in [false, true] {
        bytes.extend(hex("06000000 50000000"));
        bytes.extend(u32::from(second_idb).to_le_bytes());
        bytes.extend(hex("00000000"));
        let ticks: u32 = if reply { 5 } else { 1 };
        bytes.extend(ticks.to_le_bytes());
        bytes.extend(hex("2f000000 2f000000 4500002f 00000000 40110000"));
        bytes.extend(hex(if reply {
            "c0000202 c0000201 003504d2 001b0000 12348180"
        } else {
            "c0000201 c0000202 04d20035 001b0000 12340100"
        }));
        bytes.extend(hex("00010000 00000000 016100 00010001 00 50000000"));
        if !reply {
            bytes.extend(hex("03000000 44000000 80000000"));
            bytes.extend([0; 52]);
            bytes.extend(hex("44000000"));
        }
    }
    bytes
}

#[test]
fn export_preserves_dns_timing_across_a_snapshot_truncated_simple_packet() {
    use crate::{flow::Analyzer, model::AnalysisLevel};

    for second_idb in [false, true] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("dns.pcapng");
        let mut source = CaptureReader::new(Cursor::new(mixed_dns(second_idb))).unwrap();
        let mut out = Recording::create(&path, &[], 0, 0).unwrap();
        while let Some((packet, _)) = source.next_frame().unwrap() {
            out.write(&packet).unwrap();
        }
        out.finish().unwrap();
        let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
        let mut analyzer = Analyzer::new(8, AnalysisLevel::Standard);
        let query = analyzer.process(next(&mut reader).0, &[]);
        let other = analyzer.process(next(&mut reader).0, &[]);
        let reply = analyzer.process(next(&mut reader).0, &[]);
        assert_eq!(query.frame.snaplen, if second_idb { 0 } else { 51 });
        assert_eq!(reply.frame.snaplen, query.frame.snaplen);
        assert!(Arc::ptr_eq(&query.frame.iface, &reply.frame.iface));
        assert_eq!(query.frame.iface != other.frame.iface, second_idb);
        assert_eq!(&*other.frame.iface, "if0");
        assert_eq!(other.frame.timestamp(), None);
        assert_eq!(
            (
                other.frame.snaplen,
                other.frame.data.len(),
                other.frame.original_len
            ),
            (51, 51, 128)
        );
        assert_eq!(reply.analysis.dns_ns, Some(4_000));
        assert!(reader.next_frame().unwrap().is_none());
    }
}

#[test]
fn source_sections_stay_distinct_and_rotation_repeats_the_original_first_idb() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("sections.pcapng");
    let mut source = CaptureReader::new(Cursor::new(mixed_dns(true).repeat(2))).unwrap();
    let mut out = Recording::create(&path, &[], 0, 0).unwrap();
    let mut rotated = Recording::create(&dir.path().join("split.pcapng"), &[], 1, 0).unwrap();
    let classic = dir.path().join("one.pcap");
    let mut selected = Recording::create(&classic, &[], 0, 0).unwrap();
    while let Some((packet, _)) = source.next_frame().unwrap() {
        if packet.id == 1 {
            selected.write(&packet).unwrap();
        }
        rotated.write(&packet).unwrap();
        out.write(&packet).unwrap();
    }
    out.finish().unwrap();
    rotated.finish().unwrap();
    selected.finish().unwrap();
    let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
    for (first, second) in [("if0", "if1"), ("if0#2", "if1#2")] {
        for expected in [second, first, second] {
            let packet = next(&mut reader).0;
            assert_eq!(&*packet.iface, expected);
            assert_eq!(&*packet.first_iface.unwrap().name, first);
        }
    }
    let second = dir.path().join("split.0002.pcapng");
    let mut reader = CaptureReader::new(fs::File::open(second).unwrap()).unwrap();
    let simple = next(&mut reader).0;
    assert_eq!(
        (&*simple.iface, simple.snaplen, simple.data.len()),
        ("if0", 51, 51)
    );
    let mut reader = CaptureReader::new(fs::File::open(classic).unwrap()).unwrap();
    let packet = next(&mut reader).0;
    assert_eq!((packet.linktype, packet.data.len()), (101, 47));
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn interface_count_includes_predeclared_and_implicit_idbs_across_sections() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("interfaces.pcapng");
    let name: Arc<str> = "eth".into();
    let table: Vec<_> = (0..(MAX_INTERFACES - 1) as u32)
        .map(|link| (name.clone(), link))
        .collect();
    let mut out = Recording::create(&path, &table, 0, 0).unwrap();
    drop(table);

    // Only one slot remains, but exporting this EPB needs IDB 0 as well.
    let mut later = frame("other", 101, 0, Direction::Unknown);
    later.first_iface = Some(Arc::new(SourceInterface {
        name,
        linktype: 1,
        snaplen: 3,
    }));
    let before = out.bytes();
    assert_eq!(
        out.write(&later).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(out.bytes(), before);

    let mut simple = frame("eth", 1, 0, Direction::Unknown);
    simple.timestamp_missing = true;
    simple.snaplen = 3;
    simple.first_iface = later.first_iface.clone();
    out.write(&simple).unwrap();
    let full = out.bytes();
    assert!(out.write(&later).is_err());
    later.first_iface = None;
    later.timestamp_missing = true;
    assert!(out.write(&later).is_err());
    assert_eq!((out.count(), out.bytes()), (1, full));
    out.write(&simple).unwrap();
    out.finish().unwrap();
    drop(out);

    let mut reader = CaptureReader::new(BufReader::new(fs::File::open(path).unwrap())).unwrap();
    let expected = format!("eth#{MAX_INTERFACES}");
    for _ in 0..2 {
        let packet = next(&mut reader).0;
        assert_eq!(&*packet.iface, expected);
        assert_eq!(packet.timestamp(), None);
    }
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn name_budget_uses_reopened_suffixes_and_resets_only_on_file_rotation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("names.pcapng");
    // Leave ten bytes. The next two occurrences of if0 will need five
    // and six bytes, even when both IDBs belong to the very same packet.
    let width = u16::MAX as usize;
    let mut table: Vec<(Arc<str>, u32)> = (0..MAX_NAME_BYTES / width)
        .map(|i| (format!("{i:0width$}").into(), 1))
        .collect();
    table.push(("if0".into(), 1));
    table.extend((2..=8).map(|i| (format!("if0#{i}").into(), 1)));
    let used: usize = table.iter().map(|(name, _)| name.len()).sum();
    table.push(("x".repeat(MAX_NAME_BYTES - used - 10).into(), 1));
    let n = table.len();
    table.extend([("if0".into(), 2), ("if0".into(), 3)]);
    assert!(Recording::create(&path, &table, 0, 0).is_err());
    assert!(!path.exists());
    table.truncate(n);

    let mut out = Recording::create(&path, &table, 0, 1).unwrap();
    drop(table);
    out.write(&frame("if0", 1, 0, Direction::Unknown)).unwrap();
    let before = out.bytes();
    // Rotating now would repeat the whole table, not free up any bytes.
    let next_part = frame("elevenbytes", 1, SECOND, Direction::Unknown);
    assert!(out.write(&next_part).is_err());
    let mut packet = frame("if0", 101, 0, Direction::Unknown);
    packet.first_iface = Some(Arc::new(SourceInterface {
        name: "\0".into(), // trimmed to empty, then named if0 in the new section
        linktype: 1,
        snaplen: 3,
    }));
    assert!(out.write(&packet).is_err());
    assert_eq!((out.files(), out.bytes(), out.count()), (1, before, 1));

    packet.iface = "other".into();
    out.write(&packet).unwrap(); // if0#9 + other fits exactly
    assert!(out.write(&frame("x", 1, 0, Direction::Unknown)).is_err());
    out.write(&next_part).unwrap(); // only the new section's two IDBs repeat
    out.finish().unwrap();
    assert_eq!((out.files(), out.count()), (2, 3));

    let mut reader = CaptureReader::new(BufReader::new(fs::File::open(path).unwrap())).unwrap();
    assert_eq!(&*next(&mut reader).0.iface, "if0");
    let last = next(&mut reader).0;
    assert_eq!(&*last.first_iface.unwrap().name, "if0#9");
    assert_eq!(&*last.iface, "other");
    assert!(reader.next_frame().unwrap().is_none());
    let second = dir.path().join("names.0002.pcapng");
    let mut reader = CaptureReader::new(fs::File::open(second).unwrap()).unwrap();
    let rotated = next(&mut reader).0;
    assert_eq!(&*rotated.first_iface.unwrap().name, "if0");
    assert_eq!(rotated.iface, next_part.iface);
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn invalid_snapshot_lengths_cannot_rotate_or_corrupt_a_recording() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("snapshot.pcapng");
    let mut out = Recording::create(&path, &[], 1, 0).unwrap();
    let mut packet = frame("raw", 101, 0, Direction::Unknown);
    packet.snaplen = 32;
    out.write(&packet).unwrap();
    packet.timestamp_missing = true;
    assert!(out.write(&packet).is_err());
    packet.snaplen = 2;
    assert!(out.write(&packet).is_err());
    out.finish().unwrap();
    assert_eq!((out.files(), out.count()), (1, 1));
    let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
    assert_eq!(next(&mut reader).0.snaplen, 32);
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn classic_rejects_missing_time_but_accepts_the_epoch() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("epoch.pcap");
    let mut out = Recording::create(&path, &[], 0, 0).unwrap();
    let mut packet = frame("eth", 1, 0, Direction::Unknown);
    packet.timestamp_missing = true;
    let error = out.write(&packet).unwrap_err();
    assert!(error.to_string().contains("timestamp"));
    assert!(error.to_string().contains(".pcapng"));
    assert_eq!((out.count(), out.bytes()), (0, 0));
    packet.timestamp_missing = false;
    out.write(&packet).unwrap();
    out.finish().unwrap();
    let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
    assert_eq!(next(&mut reader).0.timestamp(), Some(0));
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn untimed_rotation_uses_size_but_only_timed_packets_drive_the_clock() {
    let dir = tempdir().unwrap();
    let mut simple = frame("raw", 101, 0, Direction::Unknown);
    simple.timestamp_missing = true;
    let path = dir.path().join("bytes.pcapng");
    // SHB + IDB + two SPBs exactly.
    let mut out = Recording::create(&path, &[], 28 + 40 + 2 * 20, 0).unwrap();
    out.write(&simple).unwrap();
    out.write(&simple).unwrap();
    assert_eq!(out.files(), 1);
    out.write(&simple).unwrap();
    assert_eq!((out.files(), out.written(), out.synced()), (2, 2, 2));
    assert_eq!(out.written_bytes(), 108);
    out.finish().unwrap();
    let second = dir.path().join("bytes.0002.pcapng");
    let mut reader = CaptureReader::new(fs::File::open(second).unwrap()).unwrap();
    let (packet, _) = next(&mut reader);
    assert_eq!(packet.timestamp(), None);
    assert_eq!(packet.data, simple.data);
    assert_eq!(packet.original_len, 92);

    let mut out = Recording::create(&dir.path().join("time.pcapng"), &[], 0, 1).unwrap();
    out.write(&simple).unwrap();
    out.write(&frame("raw", 101, 5 * SECOND, Direction::Unknown))
        .unwrap();
    simple.ts_ns = u64::MAX;
    out.write(&simple).unwrap();
    assert_eq!(out.files(), 1);
    out.write(&frame("raw", 101, 6 * SECOND, Direction::Unknown))
        .unwrap();
    assert_eq!((out.files(), out.synced()), (2, 3));
    out.finish().unwrap();
}

#[test]
fn flush_checkpoint_and_finish_confirm_distinct_prefixes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("prefix.pcapng");
    let mut out = Recording::create(&path, &[], 0, 0).unwrap();
    let packet = frame("eth", 1, 0, Direction::Unknown);
    out.write(&packet).unwrap();
    assert_eq!(
        (
            out.count(),
            out.written(),
            out.synced(),
            out.written_bytes()
        ),
        (1, 0, 0, 0)
    );
    out.flush().unwrap();
    let first = fs::metadata(&path).unwrap().len();
    assert_eq!(
        (out.written(), out.synced(), out.written_bytes()),
        (1, 0, first)
    );
    out.write(&packet).unwrap();
    assert_eq!(out.written_bytes(), first);
    out.checkpoint().unwrap();
    assert_eq!((out.written(), out.synced()), (2, 2));
    assert_eq!(out.written_bytes(), fs::metadata(&path).unwrap().len());
    out.write(&packet).unwrap();
    assert_eq!((out.count(), out.written(), out.synced()), (3, 2, 2));
    out.finish().unwrap();
    assert_eq!((out.written(), out.synced()), (3, 3));
    assert_eq!(out.written_bytes(), out.bytes());
    assert_eq!(out.written_bytes(), fs::metadata(path).unwrap().len());
}

#[test]
fn classic_rotation_exact_size_no_mixed_names_or_overwrite() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("capture.pcap");
    let mut out = Recording::create(&path, &[], 24 + 2 * 19, 0).unwrap();
    let mut one = frame("one", 276, 9_123_456_789, Direction::Unknown);
    one.snaplen = 64;
    out.write(&one).unwrap();
    out.write(&one).unwrap();
    assert_eq!((out.files(), out.bytes()), (1, 62));
    let err = out
        .write(&frame("two", 276, 0, Direction::Unknown))
        .unwrap_err();
    assert!(err.to_string().contains(".pcapng"));
    assert_eq!(out.files(), 1);
    out.write(&one).unwrap();
    out.finish().unwrap();
    assert_eq!((out.files(), out.count(), out.bytes()), (2, 3, 105));
    assert_eq!(
        (out.written(), out.synced(), out.written_bytes()),
        (3, 3, 105)
    );
    let mut reader =
        CaptureReader::new(fs::File::open(dir.path().join("capture.0002.pcap")).unwrap()).unwrap();
    let (f, offset) = next(&mut reader);
    assert_eq!(
        (offset, f.ts_ns, f.linktype, f.original_len),
        (40, one.ts_ns, 276, 92)
    );
    assert_eq!(f.snaplen, 64);
    assert!(reader.next_frame().unwrap().is_none());
    assert_eq!(
        create_new(&path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::metadata(path).unwrap().len(), 62);
}

#[test]
fn time_rotation_repeats_idbs_and_preserves_existing_segment_on_collision() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("trace.pcapng");
    let blocked = dir.path().join("trace.0003.pcapng");
    fs::write(&blocked, b"keep").unwrap();
    let mut out =
        Recording::create(&path, &[("eth".into(), 1), ("raw".into(), 101)], 0, 1).unwrap();
    for ts in [5, 0, SECOND + 4, SECOND + 5] {
        out.write(&frame("raw", 101, ts, Direction::Unknown))
            .unwrap();
    }
    assert_eq!((out.files(), out.count()), (2, 4));
    assert_eq!((out.written(), out.synced()), (3, 3));
    let bytes = out.bytes();
    let err = out
        .write(&frame("eth", 1, 2 * SECOND + 5, Direction::Unknown))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(out
        .write(&frame("raw", 101, 0, Direction::Unknown))
        .is_err());
    assert!(out.checkpoint().is_err());
    assert!(out.finish().is_err());
    assert_eq!((out.count(), out.written(), out.synced()), (4, 4, 4));
    assert_eq!((out.files(), out.written_bytes()), (2, bytes));
    assert_eq!(fs::read(blocked).unwrap(), b"keep");
    let data = fs::read(dir.path().join("trace.0002.pcapng")).unwrap();
    let mut reader = CaptureReader::new(Cursor::new(data)).unwrap();
    let (f, _) = next(&mut reader);
    assert_eq!((&*f.iface, f.ts_ns), ("raw", SECOND + 5));
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn empty_classic_requires_a_real_linktype() {
    let dir = tempdir().unwrap();
    let mut out = Recording::create(&dir.path().join("unknown.pcap"), &[], 0, 0).unwrap();
    assert!(out.finish().unwrap_err().to_string().contains("LINKTYPE"));
    let path = dir.path().join("known.pcap");
    let mut out = Recording::create(&path, &[("eth".into(), 1)], 0, 0).unwrap();
    out.finish().unwrap();
    let mut reader = CaptureReader::new(fs::File::open(path).unwrap()).unwrap();
    assert!(reader.next_frame().unwrap().is_none());
}

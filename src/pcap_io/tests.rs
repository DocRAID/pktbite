use super::*;
use crate::model::{Direction, Frame};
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
    assert_eq!((offset, simple.original_len, simple.ts_ns), (212, 5, 0));
    assert_eq!(&*simple.data, &[1, 2, 3]);
    assert!(Arc::ptr_eq(&legacy.iface, &simple.iface));
    let (last, offset) = next(&mut reader);
    assert_eq!((offset, last.id, last.linktype), (280, 4, 101));
    assert_ne!(last.iface, simple.iface);
    assert!(reader.next_frame().unwrap().is_none());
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
        assert_eq!((f.ts_ns, f.direction), (expected.ts_ns, expected.direction));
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
fn classic_rotation_exact_size_no_mixed_names_or_overwrite() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("capture.pcap");
    let mut out = Recording::create(&path, &[], 24 + 2 * 19, 0).unwrap();
    let one = frame("one", 276, 9_123_456_789, Direction::Unknown);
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
    let mut reader =
        CaptureReader::new(fs::File::open(dir.path().join("capture.0002.pcap")).unwrap()).unwrap();
    let (f, offset) = next(&mut reader);
    assert_eq!(
        (offset, f.ts_ns, f.linktype, f.original_len),
        (40, one.ts_ns, 276, 92)
    );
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
    let err = out
        .write(&frame("eth", 1, 2 * SECOND + 5, Direction::Unknown))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(out.finish().is_err());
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

use super::{Action, StreamBuilder, StreamView};
use crate::model::*;
use crossterm::event::KeyCode;
use std::{fs, io::ErrorKind, net::Ipv4Addr, sync::Arc};

fn tcp(id: u64, seq: u32, flags: u16, payload: &[u8]) -> Packet {
    Packet {
        frame: Frame {
            id,
            data: Arc::from(payload),
            ..Frame::default()
        },
        parsed: Parsed {
            protocol: Protocol::Tcp,
            src: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
            dst: Some(Ipv4Addr::new(192, 0, 2, 2).into()),
            src_port: Some(4000),
            dst_port: Some(5000),
            tcp: Some(TcpMeta {
                seq,
                flags,
                payload_len: payload.len() as u32,
                ..TcpMeta::default()
            }),
            payload: 0..payload.len(),
            ..Parsed::default()
        },
        analysis: Analysis {
            session: 1,
            ..Analysis::default()
        },
    }
}

fn reverse(mut packet: Packet) -> Packet {
    let p = &mut packet.parsed;
    std::mem::swap(&mut p.src, &mut p.dst);
    std::mem::swap(&mut p.src_port, &mut p.dst_port);
    packet
}

fn udp(id: u64, payload: &[u8], declared: u16) -> Packet {
    let mut packet = tcp(id, 0, 0, &[]);
    let mut frame = vec![0; 8];
    frame[4..6].copy_from_slice(&(declared + 8).to_be_bytes());
    frame.extend_from_slice(payload);
    packet.parsed.protocol = Protocol::Udp;
    packet.parsed.tcp = None;
    packet.parsed.payload = 8..frame.len();
    packet.frame.data = frame.into();
    packet
}

fn follow(packets: &[Packet]) -> StreamView {
    let mut builder = StreamBuilder::new(&packets[0]).unwrap();
    for p in packets {
        builder.push(p).unwrap();
    }
    builder.finish().unwrap()
}

fn exported(view: &StreamView) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bytes");
    let written = view.save(&path).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(written, bytes.len() as u64);
    bytes
}

#[test]
fn tcp_first_seen_wins_across_wrap_and_reused_tuple() {
    let mut later = tcp(8, 4, 0, b"next session");
    later.analysis.session = 8;
    let mut other = tcp(9, 4, 0, b"other VLAN");
    other.parsed.vlan = Some(10);
    let mut view = follow(&[
        tcp(1, u32::MAX - 3, 2, b""),
        reverse(tcp(2, 70, 2, b"\0\xff")),
        tcp(3, 0, 0, b"de"),
        tcp(4, u32::MAX - 2, 0, b"abcXXfg"),
        tcp(5, u32::MAX, 0, b"YYYY"),
        tcp(6, 4, 1, b""),
        tcp(7, 5, 16, b""),
        later,
        other,
    ]);
    assert_eq!(view.data.missing, [0, 0]);
    assert_eq!(exported(&view), b"abcdefg\0\xff");
    assert!(view.search("hex:67 00").is_err()); // never cross directions
    view.key(KeyCode::Tab);
    assert_eq!(exported(&view), b"abcdefg");
    view.key(KeyCode::Tab);
    assert_eq!(exported(&view), b"\0\xff");
    assert!(view.search("abc").is_err());
}

#[test]
fn snaplen_holes_are_fillable_but_not_searchable_or_padded() {
    let mut short = tcp(2, 10, 0, b"ab");
    short.parsed.tcp.as_mut().unwrap().payload_len = 4;
    let mut view = follow(&[
        tcp(1, 9, 2, b""),
        short,
        tcp(3, 11, 0, b"Xc"),
        tcp(4, 15, 0, b"\xff"),
        tcp(5, 18, 1, b""),
    ]);
    assert_eq!(view.data.missing[0], 4);
    assert_eq!(view.data.runs[0].gap, 2);
    assert_eq!(view.data.runs[1].gap, 2);
    assert_eq!(exported(&view), b"abc\xff");
    view.search("bc").unwrap();
    assert!(view.search("hex:63 ff").is_err());
}

#[test]
fn partial_start_before_zero_and_overlapping_cross_chunk_search() {
    let mut view = follow(&[
        tcp(1, 0, 0, b"a\xff"),
        tcp(2, u32::MAX - 1, 0, b"b\0"),
        tcp(3, 2, 0, b"ba"),
        tcp(4, 4, 0, b"baba"),
    ]);
    assert!(view.data.partial[0]);
    assert_eq!(exported(&view), b"b\0a\xffbababa");
    view.search("hex:00 61FF").unwrap();
    assert_eq!(view.hit.unwrap().byte, 1);
    view.search("aba").unwrap();
    assert_eq!(view.hit.unwrap().byte, 5);
    view.key(KeyCode::Char('n'));
    assert_eq!(view.hit.unwrap().byte, 7);
    view.key(KeyCode::Char('N'));
    assert_eq!(view.hit.unwrap().byte, 5);
    assert!(matches!(view.key(KeyCode::Char('N')), Action::Message(_)));
    assert_eq!(view.hit.unwrap().byte, 7);
    assert!(view.search("hex:7").is_err());
    assert!(view.search("hex: ").is_err());
    assert!(view.search("hex:zz").is_err());
}

#[test]
fn udp_preserves_datagrams_capture_order_and_exclusive_output() {
    let mut view = follow(&[
        udp(1, b"AB", 2),
        reverse(udp(2, b"C\0", 2)),
        udp(3, b"AB", 2),
        udp(4, b"", 3),
        udp(5, b"", 0),
    ]);
    assert_eq!(view.data.missing[0], 3);
    assert_eq!(view.data.runs[4].label, 5);
    assert!(view.search("BC").is_err());
    assert_eq!(exported(&view), b"ABC\0AB");
    view.key(KeyCode::Char('1'));
    assert!(view.search("BA").is_err());
    assert_eq!(exported(&view), b"ABAB");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raw");
    fs::write(&path, b"existing").unwrap();
    assert_eq!(
        view.save(&path).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(path).unwrap(), b"existing");
}

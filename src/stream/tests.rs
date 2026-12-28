use super::{Action, StreamBuilder, StreamJob, StreamView, STEP_BYTES, STEP_RUNS};
use crate::model::*;
use crossterm::event::KeyCode;
use std::{fs, io, net::Ipv4Addr, sync::Arc};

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
    packet.parsed.udp_payload_len = Some(u32::from(declared));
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

fn complete(view: &mut StreamView, mut job: StreamJob) -> io::Result<String> {
    loop {
        if let Some(message) = job.step(view)? {
            return Ok(message);
        }
        std::thread::yield_now();
    }
}

fn search(view: &mut StreamView, query: &str) -> bool {
    let job = view.start_search(query).unwrap();
    complete(view, job).unwrap();
    view.hit.is_some()
}

fn repeat(view: &mut StreamView, key: char) -> StreamJob {
    let Action::Job(job) = view.key(KeyCode::Char(key)) else {
        panic!("expected a repeat search");
    };
    *job
}

fn exported(view: &mut StreamView) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bytes");
    let job = view.start_save(&path).unwrap();
    complete(view, job).unwrap();
    fs::read(path).unwrap()
}

#[test]
fn tcp_first_seen_wins_across_wrap_and_reused_tuple() {
    let mut later = tcp(8, 4, 0, b"next session");
    later.analysis.session = 8;
    let mut other = tcp(9, 4, 0, b"other VLAN");
    other.parsed.vlans = VlanStack::One(10);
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
    assert_eq!(exported(&mut view), b"abcdefg\0\xff");
    assert!(!search(&mut view, "hex:67 00")); // never cross directions
    view.key(KeyCode::Tab);
    assert_eq!(exported(&mut view), b"abcdefg");
    view.key(KeyCode::Tab);
    assert_eq!(exported(&mut view), b"\0\xff");
    assert!(!search(&mut view, "abc"));
}

#[test]
fn probes_at_the_syn_position_are_neither_bytes_nor_gaps() {
    for isn in [100u32, u32::MAX] {
        for reordered in [false, true] {
            let mut short = tcp(3, isn, 16, b"");
            short.parsed.tcp.as_mut().unwrap().payload_len = 1;
            let mut packets = [
                tcp(1, isn, 2, b""),
                tcp(2, isn, 16, b"!"),
                short,
                tcp(4, isn.wrapping_add(3), 16, b"cd"),
                tcp(5, isn.wrapping_add(1), 16, b"ab"),
            ];
            if reordered {
                packets.swap(0, 1);
            }
            let mut view = follow(&packets);
            assert_eq!(view.data.missing[0], 0);
            assert_eq!(view.data.captured[0], 4);
            assert_eq!(exported(&mut view), b"abcd");
            assert!(!search(&mut view, "!"));
            assert!(search(&mut view, "abcd"));
        }
    }
}

#[test]
fn late_syn_clips_only_the_probe_byte_and_preserves_data_and_snaplen_holes() {
    let mut short = tcp(3, 4, 16, b"ef");
    short.parsed.tcp.as_mut().unwrap().payload_len = 4;
    let mut view = follow(&[
        tcp(1, u32::MAX, 16, b"!ab"),
        tcp(2, u32::MAX, 2, b"XYcd"),
        short,
        tcp(4, 8, 16, b"g"),
    ]);
    assert_eq!(view.data.missing[0], 2);
    assert_eq!(exported(&mut view), b"abcdefg");
    assert!(search(&mut view, "abcdef"));
    assert!(!search(&mut view, "!"));
    assert!(!search(&mut view, "fg"));
}

#[test]
fn truncated_syn_anchors_the_payload_without_fabricating_a_segment() {
    let mut syn = tcp(1, u32::MAX, 2, b"");
    syn.parsed.tcp = None;
    syn.parsed.tcp_prefix = Some(Box::new(TcpPrefix {
        seq: Some(u32::MAX),
        flags: Some(2),
        ..TcpPrefix::default()
    }));
    let mut view = follow(&[syn, tcp(2, u32::MAX, 16, b"!"), tcp(3, 0, 16, b"ok")]);
    assert_eq!(view.data.skipped[0], 1);
    assert_eq!(view.data.missing[0], 0);
    assert_eq!(exported(&mut view), b"ok");
    assert!(!search(&mut view, "!"));
}

#[test]
fn a_later_sequence_epoch_can_carry_data_at_the_raw_isn() {
    let mut view = follow(&[
        tcp(1, 0, 2, b""),
        tcp(2, 0x4000_0000, 16, b""),
        tcp(3, 0x8000_0000, 16, b""),
        tcp(4, 0xc000_0000, 16, b""),
        tcp(5, 0, 16, b"Z"),
    ]);
    assert_eq!(view.data.missing[0], u64::from(u32::MAX));
    assert_eq!(exported(&mut view), b"Z");
    assert!(search(&mut view, "Z"));
}

#[test]
fn identical_inner_vlan_cannot_mix_streams_between_outer_tags_or_devices() {
    let row = |id, seq, index, outer, data: &[u8]| {
        let mut p = tcp(id, seq, 0, data);
        p.parsed.if_index = Some(index);
        p.parsed.vlans = VlanStack::Pair([outer, 10]);
        p
    };
    let mut view = follow(&[
        row(1, 0, 3, 100, b"start"),
        row(2, 5, 3, 200, b"outer"),
        row(3, 5, 4, 100, b"index"),
        row(4, 5, 3, 100, b"end"),
    ]);
    assert_eq!(exported(&mut view), b"startend");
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
    assert_eq!(exported(&mut view), b"abc\xff");
    assert!(search(&mut view, "bc"));
    assert!(!search(&mut view, "hex:63 ff"));
}

#[test]
fn stream_matches_stay_in_view_after_notice_and_hex_reflow_but_not_forced_scroll() {
    use ratatui::{backend::TestBackend, style::Color, Terminal};
    let mut payload = vec![b'.'; 600];
    payload.extend_from_slice(b"get ");
    let mut view = follow(&[udp(24, &payload, payload.len() as u16)]);
    let paint = |v: &mut StreamView, height| {
        let mut term = Terminal::new(TestBackend::new(70, height)).unwrap();
        term.draw(|f| v.render(f, f.area())).unwrap();
        term.backend()
            .buffer()
            .content
            .iter()
            .any(|cell| cell.bg == Color::Yellow)
    };
    assert!(!paint(&mut view, 12));
    let job = view.start_search("GET ").unwrap();
    let notice = complete(&mut view, job).unwrap();
    assert!(notice.contains("frame #24 +600"));
    assert!(paint(&mut view, 11));
    view.key(KeyCode::Char('x'));
    assert!(paint(&mut view, 9));
    view.key(KeyCode::Home);
    assert!(!paint(&mut view, 8));
    assert!(search(&mut view, "HEX:67:65 74 20"));
    assert!(!search(&mut view, "hex:47:45 54 20"));
    assert!(!search(&mut view, " GET"));
    assert!(view.start_search("hex:6 7").is_err());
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
    assert_eq!(exported(&mut view), b"b\0a\xffbababa");
    assert!(search(&mut view, "hex:00 61FF"));
    assert_eq!(view.hit.unwrap().byte, 1);
    assert!(search(&mut view, "aba"));
    assert_eq!(view.hit.unwrap().byte, 5);
    let next = repeat(&mut view, 'n');
    complete(&mut view, next).unwrap();
    assert_eq!(view.hit.unwrap().byte, 7);
    let previous = repeat(&mut view, 'N');
    complete(&mut view, previous).unwrap();
    assert_eq!(view.hit.unwrap().byte, 5);
    let wrap = repeat(&mut view, 'N');
    assert!(complete(&mut view, wrap).unwrap().contains("wrapped"));
    assert_eq!(view.hit.unwrap().byte, 7);
    assert!(view.start_search("hex:7").is_err());
    assert!(view.start_search("hex: ").is_err());
    assert!(view.start_search("hex:zz").is_err());
}

#[test]
fn udp_jumbo_missing_bytes_exclude_both_extension_and_udp_headers() {
    let mut data = vec![0; 56];
    data[0] = 0x60;
    data[40..44].copy_from_slice(&[17, 0, 194, 4]);
    data[44..48].copy_from_slice(&70_008u32.to_be_bytes());
    data[48..52].copy_from_slice(&[0x10, 0x01, 0x20, 0x02]);
    let frame = Frame {
        id: 1,
        linktype: 229,
        original_len: 70_048,
        data: data.into(),
        ..Default::default()
    };
    let packet = crate::flow::Analyzer::new(4, AnalysisLevel::Deep).process(frame, &[]);
    let view = follow(&[packet]);
    assert_eq!(view.data.missing, [69_992, 0]);
    assert_eq!(view.data.captured, [0, 0]);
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
    assert!(!search(&mut view, "BC"));
    assert_eq!(exported(&mut view), b"ABC\0AB");
    view.key(KeyCode::Char('1'));
    assert!(!search(&mut view, "BA"));
    assert_eq!(exported(&mut view), b"ABAB");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raw");
    fs::write(&path, b"existing").unwrap();
    let Err(error) = view.start_save(&path) else {
        panic!("opened an existing destination");
    };
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(path).unwrap(), b"existing");
}

#[test]
fn pure_acks_track_a_full_sequence_epoch_without_extending_the_tail() {
    let mut view = follow(&[
        tcp(1, 1, 0, b"A"),
        tcp(2, 0x4000_0001, 16, b""),
        tcp(3, 0x8000_0001, 16, b""),
        tcp(4, 0xc000_0001, 16, b""),
        tcp(5, 1, 0, b"B"),
        tcp(6, 500, 16, b""),
    ]);
    assert_eq!(view.data.missing[0], u64::from(u32::MAX));
    assert_eq!(exported(&mut view), b"AB");
    assert!(!search(&mut view, "AB"));
}

#[test]
fn reset_diagnostics_are_not_stream_data_or_missing_bytes() {
    let mut view = follow(&[tcp(1, 10, 0, b"ok"), tcp(2, 12, 4 | 16, b"diagnostic")]);
    assert_eq!(view.data.missing[0], 0);
    assert_eq!(exported(&mut view), b"ok");
    assert!(!search(&mut view, "diagnostic"));
}

#[test]
fn unsequenced_packets_are_selectable_but_do_not_imply_continuity() {
    let mut short = tcp(1, 0, 0, &[0; 12]);
    short.parsed.tcp = None;
    short.parsed.payload = 0..0;
    let mut another = short.clone();
    another.frame.id = 3;
    let mut view = follow(&[short, tcp(2, 10, 0, b"ab"), another, tcp(4, 12, 0, b"cd")]);
    assert_eq!(view.data.skipped, [2, 0]);
    assert!(view.save_description().contains("skipped"));
    assert_eq!(view.data.missing, [0, 0]); // no guessed gap size
    assert_eq!(exported(&mut view), b"abcd");
    assert!(search(&mut view, "cd"));
    assert!(!search(&mut view, "bc"));
}

#[test]
fn truncated_udp_header_does_not_create_an_empty_datagram() {
    let mut short = udp(1, b"", 0);
    short.frame.data = Arc::from(&short.frame.data[..6]);
    short.parsed.payload = 0..0;
    let mut view = follow(&[short, udp(2, b"", 0), reverse(udp(3, b"ok", 2))]);
    assert_eq!(view.data.skipped, [1, 0]);
    assert_eq!(view.data.runs[0].label, 2);
    assert_eq!(exported(&mut view), b"ok");
    view.key(KeyCode::Char('2'));
    assert!(!view.save_description().contains("skipped"));
}

#[test]
fn search_and_repeats_resume_mid_match_in_both_directions() {
    let first = STEP_BYTES - 2;
    let last = 2 * STEP_BYTES - 3;
    let mut bytes = vec![b'.'; last + 4];
    bytes[first..first + 4].copy_from_slice(b"abcd");
    bytes[last..].copy_from_slice(b"abcd");
    let mut view = follow(&[
        tcp(1, 0, 0, &bytes[..STEP_BYTES]),
        tcp(2, STEP_BYTES as u32, 0, &bytes[STEP_BYTES..]),
    ]);
    let mut job = view.start_search("abcd").unwrap();
    assert!(job.step(&mut view).unwrap().is_none());
    assert!(view.hit.is_none());
    complete(&mut view, job).unwrap();
    assert_eq!(view.hit.unwrap().byte, first);

    let mut cancelled = view.start_search("not here").unwrap();
    assert!(cancelled.step(&mut view).unwrap().is_none());
    drop(cancelled);
    assert_eq!(view.hit.unwrap().byte, first);
    for (key, position) in [('n', last), ('N', first)] {
        let mut job = repeat(&mut view, key);
        assert!(job.step(&mut view).unwrap().is_none());
        complete(&mut view, job).unwrap();
        assert_eq!(view.hit.unwrap().byte, position);
    }
    let wrap = repeat(&mut view, 'N');
    assert!(complete(&mut view, wrap).unwrap().contains("wrapped"));
    assert_eq!(view.hit.unwrap().byte, last);
}

#[test]
fn a_gap_exactly_on_a_step_boundary_resets_a_partial_match() {
    let mut data = vec![b'.'; STEP_BYTES];
    data[STEP_BYTES - 2..].copy_from_slice(b"ab");
    let mut view = follow(&[
        tcp(1, 0, 0, &data),
        tcp(2, STEP_BYTES as u32 + 1, 0, b"cd.."),
    ]);
    assert!(!search(&mut view, "abcd"));
}

#[test]
fn empty_datagrams_also_yield_between_steps() {
    let mut empty = udp(1, b"", 0);
    let mut builder = StreamBuilder::new(&empty).unwrap();
    for id in 1..=STEP_RUNS as u64 {
        empty.frame.id = id;
        builder.push(&empty).unwrap();
    }
    builder
        .push(&udp(STEP_RUNS as u64 + 1, b"found", 5))
        .unwrap();
    let mut view = builder.finish().unwrap();
    let mut job = view.start_search("found").unwrap();
    assert!(job.step(&mut view).unwrap().is_none());
    complete(&mut view, job).unwrap();
    assert_eq!(view.hit.unwrap().run, STEP_RUNS);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload");
    let mut save = view.start_save(&path).unwrap();
    assert!(save.step(&mut view).unwrap().is_none());
    assert!(!path.exists());
    complete(&mut view, save).unwrap();
    assert_eq!(fs::read(path).unwrap(), b"found");
}

#[test]
fn save_cancellation_and_destination_races_never_publish_partial_data() {
    let mut bytes = vec![0xab; STEP_BYTES + 3];
    bytes[STEP_BYTES..].copy_from_slice(b"end");
    let mut view = follow(&[tcp(1, 0, 0, &bytes)]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raw");

    let mut cancelled = view.start_save(&path).unwrap();
    assert!(cancelled.step(&mut view).unwrap().is_none());
    assert!(!path.exists());
    drop(cancelled);
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());

    let mut syncing = view.start_save(&path).unwrap();
    assert!(syncing.step(&mut view).unwrap().is_none());
    assert!(syncing.step(&mut view).unwrap().is_none());
    drop(syncing);
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());

    let mut save = view.start_save(&path).unwrap();
    assert!(save.step(&mut view).unwrap().is_none());
    assert!(save.step(&mut view).unwrap().is_none()); // syncing, not published
    assert!(!path.exists());
    fs::write(&path, b"other writer").unwrap();
    assert!(complete(&mut view, save).is_err());
    assert_eq!(fs::read(path).unwrap(), b"other writer");
    assert_eq!(exported(&mut view), bytes);
}

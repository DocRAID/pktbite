use super::*;

fn packet(id: u64, ts_ns: u64, reverse: bool, protocol: Protocol) -> Packet {
    let (a, b) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
    Packet {
        frame: Frame {
            id,
            ts_ns,
            iface: "eth".into(),
            original_len: 64,
            data: Arc::from([0u8; 64]),
            direction: if reverse {
                Direction::Inbound
            } else {
                Direction::Outbound
            },
            ..Frame::default()
        },
        parsed: Parsed {
            src: Some(if reverse { b } else { a }),
            dst: Some(if reverse { a } else { b }),
            src_port: Some(if reverse { 53 } else { 1024 }),
            dst_port: Some(if reverse { 1024 } else { 53 }),
            protocol,
            ..Parsed::default()
        },
        analysis: Analysis::default(),
    }
}

fn segment(
    a: &mut Analyzer,
    id: u64,
    reverse: bool,
    seq: u32,
    size: u32,
    ack: u32,
    flags: u16,
) -> Analysis {
    let mut p = packet(id, id * 10, reverse, Protocol::Tcp);
    p.parsed.tcp = Some(TcpMeta {
        seq,
        ack,
        flags,
        window: 4096,
        payload_len: size,
    });
    a.observe(&mut p);
    p.analysis
}

fn tcp_bytes(reverse: bool, seq: u32, ack: u32, flags: u8) -> [u8; 32] {
    let mut tcp = [0; 32];
    let (src, dst) = if reverse {
        (5000u16, 4000u16)
    } else {
        (4000, 5000)
    };
    tcp[..2].copy_from_slice(&src.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp[14] = 16;
    tcp
}

fn ip_frame(id: u64, v6: bool, reverse: bool, offset: u16, more: bool, part: &[u8]) -> Frame {
    let (src, dst) = if reverse { (2, 1) } else { (1, 2) };
    let mut bytes = if v6 {
        let mut ip = vec![0; 48];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(8 + part.len() as u16).to_be_bytes());
        ip[6] = 44;
        ip[23] = src;
        ip[39] = dst;
        ip[40] = 6;
        ip[42..44].copy_from_slice(&(offset | u16::from(more)).to_be_bytes());
        ip
    } else {
        let mut ip = vec![0; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(20 + part.len() as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&((offset / 8) | (u16::from(more) << 13)).to_be_bytes());
        ip[9] = 6;
        ip[15] = src;
        ip[19] = dst;
        ip
    };
    bytes.extend_from_slice(part);
    Frame {
        id,
        ts_ns: id * 10,
        linktype: 101,
        original_len: bytes.len() as u32,
        data: bytes.into(),
        ..Frame::default()
    }
}

#[test]
fn reassembly_charges_every_wire_frame_to_one_transport_observation() {
    use crate::extension::{channel, Interests};
    let cases: &[(bool, &[u16])] = &[
        (false, &[0, 24]),
        (false, &[24, 0]),
        (false, &[0, 0, 24]),
        (false, &[24, 24, 0]),
        (true, &[0, 24]),
        (true, &[24, 0]),
    ];
    for &(v6, order) in cases {
        let (tx, rx) = channel(
            Interests {
                sessions: true,
                ..Default::default()
            },
            2,
        );
        let mut a = Analyzer::with_events(8, AnalysisLevel::Deep, tx);
        let opener = ip_frame(1, v6, false, 0, false, &tcp_bytes(false, 10, 0, 2));
        let sent = u64::from(opener.original_len);
        a.process(opener, &[]);
        assert_eq!(
            rx.try_recv()
                .unwrap()
                .session
                .unwrap()
                .activity
                .total
                .packets,
            1
        );

        let rst = tcp_bytes(true, 50, 23, 20);
        let mut received = 0;
        for (i, &offset) in order.iter().enumerate() {
            let head = offset == 0;
            let part = if head { &rst[..24] } else { &rst[24..] };
            let mut f = ip_frame(i as u64 + 2, v6, true, offset, head, part);
            // A complete IP fragment can still have uncaptured link bytes.
            f.original_len = if head { 100 } else { 80 };
            received += u64::from(f.original_len);
            let p = a.process(f, &[]);
            let complete = i + 1 == order.len();
            assert_eq!(p.analysis.session, u64::from(complete));
            if complete {
                assert_eq!(
                    p.parsed.ip_fragment_frames(),
                    (2..=i as u64 + 2).collect::<Vec<_>>()
                );
            } else {
                assert!(p.parsed.ip_fragment_frames().is_empty());
            }
            let issue = expert(&p).unwrap();
            assert!(issue.contains("Capture truncated"));
            assert_eq!(issue.contains("TCP reset"), complete);
        }
        let s = a.snapshot(0, 8);
        let n = order.len() as u64;
        assert_eq!((s.counters.truncated, s.counters.ip_reassembled), (n, 1));
        assert_eq!((s.counters.tcp_packets, s.counters.resets), (2, 1));
        assert_eq!(s.counters.sessions, 1);
        assert_eq!((s.total.packets, s.total.bytes), (n + 1, sent + received));
        assert_eq!(s.flows.len(), 1);
        let event = rx.try_recv().unwrap().session.unwrap();
        assert_eq!(event.id, 1);
        for activity in [s.flows[0].activity, event.activity] {
            assert_eq!((activity.tx.packets, activity.tx.bytes), (1, sent));
            assert_eq!((activity.rx.packets, activity.rx.bytes), (n, received));
            assert_eq!(activity.total.packets, s.total.packets);
            assert_eq!(activity.total.bytes, s.total.bytes);
            assert_eq!(activity.findings, s.counters.findings);
        }
        assert_eq!(s.endpoints.len(), 2);
        for endpoint in s.endpoints {
            assert_eq!(endpoint.activity.total.packets, s.total.packets);
            assert_eq!(endpoint.activity.total.bytes, s.total.bytes);
            assert_eq!(endpoint.activity.findings, s.counters.findings);
        }
    }
}

#[test]
fn duplicate_ipv6_fragment_rejects_transport_but_keeps_frame_problems() {
    let mut a = Analyzer::new(8, AnalysisLevel::Deep);
    let rst = tcp_bytes(false, 10, 0, 4);
    for id in 1..=2 {
        a.process(ip_frame(id, true, false, 0, true, &rst[..24]), &[]);
    }
    a.process(ip_frame(3, true, false, 24, false, &rst[24..]), &[]);
    let s = a.snapshot(0, 8);
    assert_eq!((s.total.packets, s.counters.problems), (3, 2));
    assert_eq!((s.counters.tcp_packets, s.counters.resets), (0, 0));
    assert_eq!(s.flow_count, 0);
    assert_eq!(s.endpoints[0].activity.total.packets, 3);
}

#[test]
fn session_feed_resets_on_reuse_and_can_disconnect_without_losing_analysis() {
    use crate::extension::{channel, Interests};
    let (tx, rx) = channel(
        Interests {
            sessions: true,
            protocols: true,
            findings: true,
            ..Default::default()
        },
        1,
    );
    let mut a = Analyzer::with_events(10, AnalysisLevel::Standard, tx);
    for (id, ts, session, packets) in [(1, 0, 1, 1), (2, 1, 1, 2), (3, 61 * SECOND, 3, 1)] {
        let mut p = packet(id, ts, id == 2, Protocol::Udp);
        p.parsed.dns.push(DnsMeta {
            id: 1,
            response: id == 2,
            rcode: if id == 2 { 3 } else { 0 },
            ..Default::default()
        });
        a.observe(&mut p);
        let e = rx.try_recv().unwrap();
        let s = e.session.unwrap();
        assert_eq!((s.id, s.activity.total.packets), (session, packets));
        assert!(e.metadata.is_none());
        assert_eq!(e.finding.is_some(), id == 2);
        assert_eq!(
            e.protocol.unwrap().dns[0].response_ns,
            (id == 2).then_some(1)
        );
    }
    drop(rx);
    a.observe(&mut packet(4, 62 * SECOND, false, Protocol::Udp));
    assert_eq!(a.snapshot(0, 1).flows[0].activity.total.packets, 4);
}
#[test]
fn fills_holes_across_wrap_without_mistaking_them_for_retries() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    segment(&mut a, 1, false, u32::MAX - 9, 8, 0, 0);
    segment(&mut a, 2, false, 2, 4, 0, 0);
    let gap = segment(&mut a, 3, false, u32::MAX - 1, 4, 0, 0);
    assert!(gap.out_of_order && !gap.retransmission);
    let retry = segment(&mut a, 4, false, u32::MAX, 5, 0, 0);
    assert!(retry.retransmission && !retry.out_of_order);
    let next = segment(&mut a, 5, false, 6, 8, 0, 0);
    assert!(!next.out_of_order && !next.retransmission);
    let stats = a.snapshot(50, 1).counters;
    assert_eq!((stats.out_of_order, stats.retransmissions), (1, 1));
}

#[test]
fn rtt_uses_advancing_acks_and_excludes_ambiguous_flights() {
    let mut a = Analyzer::new(2, AnalysisLevel::Standard);
    segment(&mut a, 1, false, u32::MAX, 0, 0, 2);
    let synack = segment(&mut a, 2, true, 20, 0, 0, 18);
    assert_eq!(synack.rtt_ns, Some(10));
    assert_eq!(segment(&mut a, 3, false, 0, 0, 21, 16).rtt_ns, Some(10));
    segment(&mut a, 4, false, 0, 10, 21, 16);
    assert!(segment(&mut a, 5, false, 0, 10, 21, 16).retransmission);
    segment(&mut a, 6, false, 10, 10, 21, 16);
    assert_eq!(segment(&mut a, 7, true, 21, 0, 20, 16).rtt_ns, None);
    let dup = segment(&mut a, 8, true, 21, 0, 20, 16);
    assert!(dup.duplicate_ack && dup.rtt_ns.is_none());
    segment(&mut a, 9, false, 20, 10, 21, 16);
    assert_eq!(segment(&mut a, 10, true, 21, 0, 30, 16).rtt_ns, Some(10));
    let snap = a.snapshot(100, 1);
    assert_eq!(snap.counters.rtt.samples, 3);
    assert_eq!(snap.flows[0].activity.rtt.mean_ns(), Some(10));
    assert_eq!(snap.endpoints[0].activity.rtt.samples, 3);
}

#[test]
fn first_midstream_ack_is_a_baseline_even_without_sender_data() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    segment(&mut a, 1, true, 42, 0, 110, 16);
    segment(&mut a, 2, false, 100, 10, 42, 16);
    let repeated = segment(&mut a, 3, true, 42, 0, 110, 16);
    assert!(repeated.duplicate_ack && repeated.rtt_ns.is_none());
}

#[test]
fn untimed_segments_contribute_bytes_but_never_create_timing_samples() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    let mut p = packet(1, 0, false, Protocol::Tcp);
    p.frame.timestamp_missing = true;
    p.parsed.tcp = Some(TcpMeta {
        seq: 11,
        payload_len: 12,
        ..TcpMeta::default()
    });
    a.observe(&mut p);
    let s = a.snapshot(0, 1);
    assert_eq!((s.total.packets, s.pps, s.counters.untimed), (1, 0, 1));
    let mut ack = packet(2, 1_740_000_000 * SECOND, true, Protocol::Tcp);
    ack.parsed.tcp = Some(TcpMeta {
        flags: 16,
        ack: 23,
        ..TcpMeta::default()
    });
    a.observe(&mut ack);
    assert_eq!(ack.analysis.session, 1);
    assert_eq!(ack.analysis.rtt_ns, None);
    let mut q = packet(3, 0, false, Protocol::Udp);
    q.parsed.dns.push(DnsMeta {
        id: 2,
        response: false,
        ..DnsMeta::default()
    });
    q.frame.timestamp_missing = true;
    a.observe(&mut q);
    let mut r = packet(4, 0, true, Protocol::Udp);
    r.parsed.dns.push(DnsMeta {
        id: 2,
        response: true,
        ..DnsMeta::default()
    });
    a.observe(&mut r);
    assert_eq!(r.analysis.dns_ns, None);
    q.frame.id = 5;
    q.frame.timestamp_missing = false;
    a.observe(&mut q);
    r.frame.id = 6;
    a.observe(&mut r);
    assert_eq!(r.analysis.dns_ns, Some(0));
}

#[test]
fn dns_ambiguity_and_timeouts_follow_the_capture_clock_not_traffic_on_one_tuple() {
    for level in [AnalysisLevel::Standard, AnalysisLevel::Deep] {
        for initial_timed in [false, true] {
            let mut a = Analyzer::new(4, level);
            let mut exchange = |id, response, timed: bool| {
                let mut p = packet(id, SECOND * id, response, Protocol::Udp);
                p.frame.timestamp_missing = !timed;
                p.parsed.dns.push(DnsMeta {
                    id: 14,
                    response,
                    ..Default::default()
                });
                a.observe(&mut p);
                p.analysis.dns_ns
            };
            if initial_timed {
                exchange(1, false, true);
            }
            exchange(2, false, false);
            exchange(3, false, true);
            assert_eq!(exchange(4, true, true), None);
            exchange(5, false, true);
            assert_eq!(exchange(6, true, true), Some(SECOND));
            exchange(7, false, true);
            a.observe(&mut packet(8, 37 * SECOND, false, Protocol::Tcp));
            assert_eq!(a.snapshot(0, 0).counters.dns_pending, 1);
            a.observe(&mut packet(9, 37 * SECOND + 1, false, Protocol::Tcp));
            let c = a.snapshot(0, 0).counters;
            assert_eq!(
                (c.dns_pending, c.dns_timeouts, c.last_dns_timeout),
                (0, 1, Some(7))
            );
            assert_eq!(c.dns_latency.samples, 1);
        }
    }
}

#[test]
fn standard_tcp_retransmissions_remain_inspectable_without_double_timing_dns() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    for (n, reverse, seq) in [
        (1, false, 10),
        (2, true, 200),
        (3, false, 10),
        (4, true, 200),
        (5, false, 24),
        (6, true, 214),
    ] {
        let mut p = packet(n, n * 5, reverse, Protocol::Tcp);
        p.parsed.tcp = Some(TcpMeta {
            seq,
            payload_len: 14,
            ..Default::default()
        });
        p.parsed.dns.push(DnsMeta {
            id: 9,
            response: reverse,
            ..Default::default()
        });
        a.observe(&mut p);
        assert_eq!(p.analysis.fully_retransmitted, matches!(n, 3 | 4));
        assert_eq!(p.parsed.dns[0].response_ns, matches!(n, 2 | 6).then_some(5));
    }
    assert_eq!(a.snapshot(0, 0).counters.dns_latency.samples, 2);
}

#[test]
fn negotiated_options_survive_wire_dissection_filters_and_detail() {
    use crate::filter::DisplayFilter;
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    for (n, reverse, seq, ack, flags, shift) in
        [(1, false, 100, 0, 2, 5), (2, true, 300, 101, 18, 3)]
    {
        let mut tcp = tcp_bytes(reverse, seq, ack, flags);
        tcp[12] = 0x70;
        tcp[20..28].copy_from_slice(&[3, 3, shift, 4, 2, 1, 1, 0]);
        let p = a.process(ip_frame(n, false, reverse, 0, false, &tcp[..28]), &[]);
        assert_eq!(p.tcp_window_bytes(), Some(4096));
    }
    let tcp = tcp_bytes(false, 101, 301, 16);
    let p = a.process(ip_frame(3, false, false, 0, false, &tcp[..20]), &[]);
    assert_eq!(p.tcp_window_bytes(), Some(131072));
    let f = DisplayFilter::parse(
        "tcp.window_bytes == 131072 and tcp.relative_seq == 1 and tcp.relative_ack == 1",
    )
    .unwrap();
    assert!(f.matches(&p));
    assert!(f.validate_level(AnalysisLevel::Lightweight).is_err());
    let layers = crate::parse::layers(&p);
    assert!(layers
        .iter()
        .flat_map(|l| &l.fields)
        .any(|f| f.name == "Calculated window (bytes)"
            && f.value == "131072"
            && f.range.is_empty()));
    let mut sack = tcp_bytes(true, 301, 101, 16);
    sack[12] = 0x80;
    sack[20..32].copy_from_slice(&[5, 10, 0, 0, 0, 111, 0, 0, 0, 121, 0, 0]);
    let p = a.process(ip_frame(4, false, true, 0, false, &sack), &[]);
    assert_eq!(p.parsed.tcp_options.unwrap().sacks, vec![(111, 121)]);
}

#[test]
fn indexed_fragments_export_all_wire_ids_without_converting_them_to_transport_frames() {
    use crate::{export, filter::DisplayFilter, offline::Offline, pcap_io::Recording};
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("fragments.pcapng");
    let mut recording = Recording::create(&input, &[], 0, 0).unwrap();
    let tcp = tcp_bytes(false, 10, 0, 2);
    for mut f in [
        ip_frame(1, false, false, 24, false, &tcp[24..]),
        ip_frame(2, false, false, 0, true, &tcp[..24]),
    ] {
        f.iface = "lan".into();
        recording.write(&f).unwrap();
    }
    recording.finish().unwrap();
    drop(recording);
    let mut file = Offline::open(&input, vec![], AnalysisLevel::Deep).unwrap();
    while file.loading() {
        file.step(|_| {}).unwrap();
    }
    assert_eq!(file.packet(2).unwrap().parsed.ip_fragment_frames(), &[1, 2]);
    assert!(file.packet(1).unwrap().parsed.src_port.is_none());
    let output = dir.path().join("result.json");
    let filter = DisplayFilter::parse("ip.reassembled").unwrap();
    assert_eq!(
        export::convert(&input, &output, &filter, &[], AnalysisLevel::Deep).unwrap(),
        1
    );
    let data: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(output).unwrap()).unwrap();
    assert_eq!(data[0]["number"], 2);
    assert_eq!(data[0]["ip_fragment_frames"], serde_json::json!([1, 2]));
}

#[test]
fn stale_dns_entries_cannot_evict_a_refreshed_query() {
    let mut a = Analyzer::new(1, AnalysisLevel::Standard);
    let mut exchange = |n, ts, id, response| {
        let mut p = packet(n, ts, response, Protocol::Udp);
        p.parsed.dns.push(DnsMeta {
            id,
            response,
            ..DnsMeta::default()
        });
        a.observe(&mut p);
        p.analysis.dns_ns
    };
    for n in 0..32 {
        exchange(n + 1, 0, n as u16, false);
    }
    exchange(33, 31 * SECOND, 0, false);
    exchange(34, 31 * SECOND, 32, false);
    assert_eq!(exchange(35, 31 * SECOND + 1, 0, true), Some(1));
}

#[test]
fn retried_syn_and_reused_tuple_have_different_histories() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    segment(&mut a, 1, false, 100, 0, 0, 2);
    let retry = segment(&mut a, 2, false, 100, 0, 0, 2);
    assert!(retry.retransmission && retry.session == 1);
    assert_eq!(segment(&mut a, 3, true, 50, 0, 101, 18).rtt_ns, None);
    segment(&mut a, 4, true, 51, 0, 101, 20);
    let fresh = segment(&mut a, 5, false, 100, 0, 0, 2);
    assert!(fresh.session == 5 && !fresh.retransmission);
    assert_eq!(segment(&mut a, 6, false, 120, 0, 0, 2).session, 6);
    let snap = a.snapshot(60, 1);
    assert_eq!((snap.flow_count, snap.counters.sessions), (1, 3));
    assert_eq!(snap.flows[0].activity.total.packets, 6);
}

#[test]
fn delayed_syn_keeps_established_history_until_close_or_a_different_isn() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    segment(&mut a, 1, false, u32::MAX, 0, 0, 2);
    segment(&mut a, 2, true, 50, 0, 0, 18);
    segment(&mut a, 3, false, 0, 0, 51, 16);
    segment(&mut a, 4, false, 0, 5, 51, 16);
    let late = segment(&mut a, 5, false, u32::MAX, 0, 0, 2);
    assert!(late.session == 1 && late.retransmission);
    assert!(segment(&mut a, 6, false, 0, 5, 51, 16).retransmission);
    segment(&mut a, 7, true, 51, 0, 5, 17);
    assert_eq!(segment(&mut a, 8, false, u32::MAX, 0, 0, 2).session, 8);
    assert_eq!(segment(&mut a, 9, false, 100, 0, 0, 2).session, 9);
}

#[test]
fn late_first_syn_ack_must_match_the_opening_exchange_not_later_acks() {
    for (final_seq, server_seq, server_ack, expected) in [
        (101, u32::MAX, 101, 1),
        (101, u32::MAX, 102, 5),
        (101, 0, 101, 5),
        (102, u32::MAX, 102, 5),
    ] {
        let mut a = Analyzer::new(4, AnalysisLevel::Standard);
        segment(&mut a, 1, false, 100, 0, 0, 2);
        segment(&mut a, 2, false, final_seq, 0, 0, 16);
        segment(&mut a, 3, true, 0, 5, 101, 16);
        segment(&mut a, 4, false, 101, 0, 5, 16);
        let reply = segment(&mut a, 5, true, server_seq, 0, server_ack, 18);
        assert_eq!(reply.session, expected);
        assert_eq!(segment(&mut a, 6, true, 77, 0, 101, 18).session, 6);
    }

    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    segment(&mut a, 1, false, 100, 3, 0, 2);
    segment(&mut a, 2, false, 104, 0, 55, 16);
    assert_eq!(segment(&mut a, 3, true, 50, 4, 104, 18).session, 1);
}

#[test]
fn truncated_control_headers_identify_sessions_without_inventing_segments() {
    for captured in [14, 15] {
        for close in [1, 4] {
            let mut a = Analyzer::new(4, AnalysisLevel::Standard);
            let mut send = |id, reverse, seq, ack, flags, short| {
                let tcp = tcp_bytes(reverse, seq, ack, flags);
                let mut frame = ip_frame(id, false, reverse, 0, false, &tcp[..20]);
                if short {
                    frame.data = Arc::from(&frame.data[..20 + captured]);
                }
                let p = a.process(frame, &[]);
                if short {
                    assert!(p.parsed.tcp.is_none());
                    assert_eq!(p.parsed.tcp_flags(), Some(u16::from(flags)));
                    let analysis = p.analysis;
                    assert!(!analysis.zero_window && !analysis.duplicate_ack);
                    assert!(!analysis.retransmission && !analysis.out_of_order);
                    assert!(analysis.rtt_ns.is_none());
                }
                p.analysis.session
            };
            assert_eq!(send(1, false, 100, 0, 2, true), 1);
            assert_eq!(send(2, false, 200, 0, 2, false), 2);
            assert_eq!(send(3, false, 201, 51, 16, true), 2);
            assert_eq!(send(4, true, 50, 201, 18, true), 2);
            assert_eq!(send(5, true, 50, 201, 18, false), 2);
            assert_eq!(send(6, false, 200, 0, 2, true), 2);
            assert_eq!(send(7, true, 51, 201, close, true), 2);
            assert_eq!(send(8, false, 200, 0, 2, false), 8);
            assert_eq!(send(9, false, 300, 0, 2, true), 9);
            assert_eq!(send(10, false, 300, 0, 2, false), 9);
            let s = a.snapshot(0, 1);
            assert_eq!(s.counters.sessions, 4);
            assert_eq!(s.counters.resets, u64::from(close == 4));
        }
    }
}

#[test]
fn window_changes_are_not_duplicate_acks_and_findings_are_actionable() {
    let mut a = Analyzer::new(8, AnalysisLevel::Standard);
    segment(&mut a, 1, false, 55, 0, 10, 16);
    let mut p = packet(2, 20, false, Protocol::Tcp);
    p.parsed.tcp = Some(TcpMeta {
        seq: 55,
        ack: 10,
        flags: 16,
        window: 0,
        payload_len: 0,
    });
    a.observe(&mut p);
    assert!(!p.analysis.duplicate_ack && p.analysis.zero_window);
    assert!(expert(&p).unwrap().contains("zero window"));
    assert_eq!(a.snapshot(20, 1).findings[0].id, 2);
    assert!(!segment(&mut a, 3, false, 55, 0, 10, 16).duplicate_ack);
}

#[test]
fn dns_pairs_by_direction_and_id_and_discards_ambiguous_times() {
    let mut a = Analyzer::new(4, AnalysisLevel::Standard);
    let mut dns = |id, ts, reverse, tx, response| {
        let mut p = packet(id, ts, reverse, Protocol::Udp);
        p.parsed.dns.push(DnsMeta {
            id: tx,
            response,
            ..DnsMeta::default()
        });
        a.observe(&mut p);
        p.analysis
    };
    assert_eq!(dns(1, 10, false, 7, false).session, 1);
    dns(2, 20, false, 8, false);
    assert_eq!(dns(3, 25, false, 7, true).dns_ns, None);
    assert_eq!(dns(4, 30, true, 8, true).dns_ns, Some(10));
    assert_eq!(dns(5, 60, true, 7, true).dns_ns, Some(50));
    dns(6, 80, false, 9, false);
    assert_eq!(dns(7, 70, true, 9, true).dns_ns, None);
    dns(8, 100, false, 42, false);
    dns(9, 110, false, 42, false);
    assert_eq!(dns(10, 120, true, 42, true).dns_ns, None);
    assert_eq!(dns(11, 61 * SECOND, false, 7, false).session, 11);
    let stats = a.snapshot(61 * SECOND, 1).counters.dns_latency;
    assert_eq!(
        (stats.min_ns, stats.mean_ns(), stats.max_ns),
        (10, Some(30), 50)
    );
}

#[test]
fn rates_slide_across_second_boundaries_and_clear_after_gaps() {
    let mut a = Analyzer::new(2, AnalysisLevel::Standard);
    a.observe(&mut packet(1, SECOND - 20_000_000, false, Protocol::Udp));
    a.observe(&mut packet(2, SECOND, true, Protocol::Udp));
    let s = a.snapshot(SECOND, 2);
    assert_eq!((s.pps, s.bps), (2, 1024));
    assert_eq!(s.history[HISTORY - 2].packets, 1);
    assert_eq!(a.snapshot(2 * SECOND - 10_000_000, 0).pps, 1);
    let gap = a.snapshot(62 * SECOND, 0);
    assert_eq!((gap.pps, gap.bps), (0, 0));
    assert!(gap.history.iter().all(|bin| bin.bytes == 0));
    a.observe(&mut packet(3, 61 * SECOND, true, Protocol::Udp));
    a.observe(&mut packet(4, SECOND, false, Protocol::Udp));
    let late = a.snapshot(SECOND, 2);
    assert_eq!(late.history.last().unwrap().packets, 1);
    assert_eq!((late.pps, late.total.packets), (1, 4));
}

#[test]
fn interface_rates_use_global_capture_clock_exclude_untimed_and_expire_independently() {
    let mut a = Analyzer::new(3, AnalysisLevel::Lightweight);
    for (id, index, time, missing) in [
        (1, 1, 0, false),
        (2, 2, SECOND / 2, false),
        (3, 2, 2 * SECOND, true),
        (4, 1, SECOND, false),
        (5, 1, 0, false),
    ] {
        let mut p = packet(id, time, false, Protocol::Udp);
        p.parsed.if_index = Some(index);
        p.frame.timestamp_missing = missing;
        p.frame.original_len = 100 * index;
        a.observe(&mut p);
    }
    let s = a.snapshot(0, 3);
    assert_eq!((s.total.packets, s.pps, s.bps), (5, 2, 2400));
    let row = |s: &Snapshot, index| {
        s.interfaces
            .iter()
            .find(|(_, i)| i.if_index == Some(index))
            .unwrap()
            .1
    };
    let first = row(&s, 1);
    let second = row(&s, 2);
    assert_eq!(
        (first.pps, first.bps, first.untimed, first.total.bytes),
        (1, 800, 0, 300)
    );
    assert_eq!(
        (second.pps, second.bps, second.untimed, second.total.bytes),
        (1, 1600, 1, 400)
    );
    let s = a.snapshot(SECOND + SECOND / 2, 3);
    assert_eq!((row(&s, 1).pps, row(&s, 2).pps), (1, 0));
    assert!(a
        .snapshot(2 * SECOND, 3)
        .interfaces
        .iter()
        .all(|(_, stats)| stats.bps == 0));
}
#[test]
fn ranking_eviction_and_direction_totals_use_wire_lengths() {
    let mut a = Analyzer::new(2, AnalysisLevel::Standard);
    for (i, tag) in [1, 2, 1, 3].into_iter().enumerate() {
        let id = i as u64 + 1;
        let mut p = packet(id, id, i == 2, Protocol::Udp);
        p.parsed.vlans = VlanStack::One(tag);
        if i == 1 {
            p.frame.direction = Direction::Unknown;
        }
        if i == 3 {
            p.frame.direction = Direction::Local;
            p.frame.original_len = 1500;
        }
        a.observe(&mut p);
    }
    let s = a.snapshot(4, 2);
    assert_eq!((s.flow_count, s.flow_evictions), (2, 1));
    assert_eq!(s.flows[0].key.vlans, VlanStack::One(3));
    assert_eq!(s.flows[1].session, 1);
    assert_eq!(
        (s.flows[1].activity.tx.bytes, s.flows[1].activity.rx.bytes),
        (64, 64)
    );
    assert_eq!(s.endpoints[0].activity.total.bytes, 1692);
    assert_eq!(s.interfaces[0].1.total.bytes, s.total.bytes);
    assert_eq!(s.directions.local.bytes, 1500);
    assert_eq!(s.directions.unknown.packets, 1);
    assert_eq!(s.directions.inbound.bytes, 64);
    assert_eq!(s.directions.outbound.bytes, 64);
    assert_eq!(a.snapshot(4, 1).flows[0].key.vlans, VlanStack::One(3));
}

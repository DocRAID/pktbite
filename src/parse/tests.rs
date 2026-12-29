use super::*;

fn frame(linktype: u32, data: &[u8]) -> Packet {
    decode(
        Frame {
            id: 1,
            linktype,
            original_len: data.len() as u32,
            data: data.into(),
            ..Frame::default()
        },
        AnalysisLevel::Standard,
    )
}

#[test]
fn capture_cut_and_contradictory_headers_have_distinct_filters_and_exports() {
    use crate::{export::packet_text, filter::DisplayFilter};
    let wire = tcp(80, b"GET /");
    let mut a = crate::flow::Analyzer::new(2, AnalysisLevel::Standard);
    let clipped = Frame {
        id: 1,
        linktype: 101,
        original_len: wire.len() as u32,
        data: wire[..34].into(),
        ..Default::default()
    };
    let capture_only = decode(clipped.clone(), AnalysisLevel::Capture);
    let truncated = DisplayFilter::parse("frame.truncated").unwrap();
    assert!(truncated.validate_level(AnalysisLevel::Capture).is_ok());
    assert!(truncated.matches(&capture_only));
    let short = a.process(clipped, &[]);
    assert!(DisplayFilter::parse(
        "problem and truncated and not malformed and not analysis.warning"
    )
    .unwrap()
    .matches(&short));
    let mut invalid = udp(53, &[]);
    invalid[24..26].copy_from_slice(&2u16.to_be_bytes());
    let broken = a.process(
        Frame {
            id: 2,
            linktype: 101,
            original_len: invalid.len() as u32,
            data: invalid.into(),
            ..Default::default()
        },
        &[],
    );
    assert!(
        DisplayFilter::parse("problem and malformed and not truncated")
            .unwrap()
            .matches(&broken)
    );
    assert!(packet_text(&short).unwrap().contains("\"truncated\": true"));
    assert!(packet_text(&broken)
        .unwrap()
        .contains("\"malformed\": true"));
    let counters = a.snapshot(0, 4).counters;
    assert_eq!(
        (
            counters.truncated,
            counters.malformed,
            counters.analysis_warnings
        ),
        (1, 1, 0)
    );
}

fn ipv4(proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![
        0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ];
    b[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    b.extend_from_slice(payload);
    b
}

fn tcp(port: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![
        0, 80, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x18, 1, 2, 0, 0, 0, 0,
    ];
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b.extend_from_slice(data);
    ipv4(6, &b)
}

fn udp(port: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![4, 210, 0, 0, 0, 0, 0, 0];
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    b.extend_from_slice(data);
    ipv4(17, &b)
}

fn field(p: &Packet, name: &str) -> Field {
    layers(p)
        .into_iter()
        .flat_map(|l| l.fields)
        .find(|f| f.name == name)
        .unwrap()
}

#[test]
fn qinq_udp_ignores_both_ip_trailer_and_link_padding() {
    let mut b = vec![0u8; 12];
    b.extend_from_slice(&[0x88, 0xa8, 0, 42, 0x81, 0, 0xe0, 123, 8, 0]);
    let mut ip = udp(5683, b"abc");
    ip[3] += 2;
    b.extend(ip);
    b.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let p = frame(1, &b);
    assert_eq!(p.parsed.vlans.ids(), [42, 123]);
    assert_eq!(p.parsed.protocol, Protocol::Udp);
    assert_eq!(p.parsed.payload, 50..53);
    assert_eq!(p.payload(), b"abc");
    assert_eq!(field(&p, "Destination port").range, 44..46);
    assert!(p.parsed.problem.is_none());
}

#[test]
fn ipv4_and_odd_udp_checksum_include_pseudo_header_not_padding() {
    let mut b = udp(5678, b"abc");
    b[10..12].copy_from_slice(&[0x8e, 0x97]);
    b[26..28].copy_from_slice(&[0x34, 0x3e]);
    b.extend_from_slice(&[0x7f; 8]);
    let statuses = |packet: &Packet| {
        layers(packet)
            .into_iter()
            .flat_map(|l| l.fields)
            .filter(|f| f.name == "Checksum status")
            .map(|f| f.value)
            .collect::<Vec<_>>()
    };
    assert_eq!(statuses(&frame(101, &b)), ["Correct", "Correct"]);
    b[30] ^= 1;
    assert!(statuses(&frame(228, &b))[1].contains("offload"));
}

#[test]
fn analysis_levels_leave_frame_bytes_untouched_and_gate_work() {
    use crate::flow::Analyzer;
    let bytes = udp(53, &[0x11, 0x22, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let input = frame(101, &bytes).frame;
    for level in [
        AnalysisLevel::Capture,
        AnalysisLevel::Lightweight,
        AnalysisLevel::Standard,
        AnalysisLevel::Deep,
    ] {
        let mut analyzer = Analyzer::new(4, level);
        let p = analyzer.process(input.clone(), &[]);
        assert_eq!(&*p.frame.data, &bytes);
        assert_eq!(
            p.parsed.dst_port.is_some(),
            level >= AnalysisLevel::Lightweight
        );
        assert_eq!(!p.parsed.dns.is_empty(), level >= AnalysisLevel::Standard);
        assert_eq!(
            p.analysis.session,
            u64::from(level >= AnalysisLevel::Standard)
        );
        assert_eq!(
            analyzer.snapshot(0, 1).flow_count,
            usize::from(level >= AnalysisLevel::Standard)
        );
        assert_eq!(p.parsed.suspect_checksum(), level == AnalysisLevel::Deep);
        assert_eq!(
            p.parsed.transport_checksum,
            (level == AnalysisLevel::Deep).then_some(Checksum::NotSupplied)
        );
        assert!(p.parsed.problem.is_none());
        assert_eq!(field(&p, "Destination port").value, "53");
    }
}

#[test]
fn link_headers_do_not_depend_on_host_endianness() {
    let ip = ipv4(1, &[8, 0, 0, 0, 0xab, 0xcd, 0, 7]);
    for (link, mut prefix) in [
        (0, vec![2, 0, 0, 0]),
        (0, vec![0, 0, 0, 2]),
        (108, vec![0, 0, 0, 2]),
        (113, vec![0; 16]),
        (276, vec![0; 20]),
    ] {
        if link == 113 {
            prefix[14] = 8;
        }
        if link == 276 {
            prefix[0] = 8;
        }
        let seq = prefix.len() + 26;
        prefix.extend_from_slice(&ip);
        let p = frame(link, &prefix);
        assert_eq!(p.parsed.protocol, Protocol::Icmp);
        assert_eq!(field(&p, "Sequence number").range, seq..seq + 2);
        assert!(p.parsed.info.contains("seq=7"));
    }
}

#[test]
fn stacked_tags_and_sll2_indices_partition_sessions_and_filters() {
    use crate::filter::DisplayFilter;
    let mut analyzer = crate::flow::Analyzer::new(8, AnalysisLevel::Standard);
    let mut first = None;
    for (id, outer, index, session) in [
        (1, 100, 3, 1),
        (2, 200, 3, 2),
        (3, 100, 4, 3),
        (4, 100, 3, 1),
    ] {
        let mut b = vec![0; 20];
        b[..2].copy_from_slice(&[0x88, 0xa8]);
        b[7] = index;
        b.extend_from_slice(&[0, outer, 0x81, 0, 0, 10, 8, 0]);
        b.extend_from_slice(&tcp(53, &[]));
        let mut p = frame(276, &b);
        p.frame.id = id;
        analyzer.observe(&mut p);
        assert_eq!(p.analysis.session, session);
        let key = first.get_or_insert_with(|| p.flow_key().unwrap());
        assert_eq!(p.in_flow(key), session == 1);
        let matches = |text| DisplayFilter::parse(text).unwrap().matches(&p);
        assert!(matches("vlan.id == 10 and vlan.id != 0"));
        assert!(!matches("vlan.id != 10"));
        assert_eq!(matches("sll.ifindex == 3 and vlan.id == 100"), session == 1);
    }
    let snap = analyzer.snapshot(0, 8);
    assert_eq!((snap.flow_count, snap.interface_count), (3, 2));
}

#[test]
fn short_tcp_headers_publish_only_complete_fields_and_never_payload() {
    let bytes = tcp(22, b"abc");
    for n in 0..20 {
        let p = frame(101, &bytes[..20 + n]);
        assert_eq!(p.parsed.dst_port, (n >= 4).then_some(22));
        assert_eq!(p.parsed.tcp_seq(), (n >= 8).then_some(1));
        assert_eq!(p.parsed.tcp_ack(), (n >= 12).then_some(2));
        assert_eq!(p.parsed.tcp_flags(), (n >= 14).then_some(0x18));
        assert_eq!(
            p.parsed.tcp.map(|t| (t.window, t.payload_len)),
            (n >= 16).then_some((258, 3))
        );
        assert!(p.payload().is_empty());
        assert!(p.parsed.problem.is_some());
        let filter =
            crate::filter::DisplayFilter::parse("tcp.seq==1 && tcp.ack==2 && tcp.flags.push")
                .unwrap();
        assert_eq!(filter.matches(&p), n >= 14);
        let deep = decode(p.frame, AnalysisLevel::Deep);
        assert_ne!(deep.parsed.transport_checksum, Some(Checksum::Correct));
    }
}

#[test]
fn tcp_options_and_snaplen_preserve_declared_sequence_extent() {
    let mut b = tcp(
        8080,
        &[2, 4, 5, 180, 3, 3, 7, 1, 4, 2, 0, 0, b'a', b'b', b'c'],
    );
    b[32] = 0x80;
    b.truncate(53);
    let p = frame(101, &b);
    let meta = p.parsed.tcp.unwrap();
    assert_eq!(
        (
            meta.seq,
            meta.ack,
            meta.flags,
            meta.window,
            meta.payload_len
        ),
        (1, 2, 0x18, 258, 3)
    );
    assert_eq!(p.payload(), b"a");
    assert_eq!(field(&p, "MSS").value, "1460");
    assert_eq!(field(&p, "Window scale").range, 46..47);
    assert!(p.parsed.problem.is_some());
    b[3] = 53;
    b[41] = 1;
    let broken = frame(101, &b);
    assert!(broken
        .parsed
        .problem
        .as_deref()
        .unwrap()
        .contains("TCP option"));
    assert_eq!(broken.payload(), b"a");
}

#[test]
fn fragments_and_extensions_never_invent_ports_from_noninitial_data() {
    let mut ip = udp(1234, b"abcdefgh");
    ip[7] = 1;
    let p = frame(101, &ip);
    assert_eq!(p.parsed.protocol, Protocol::Ipv4);
    assert!(p.parsed.src_port.is_none());
    let mut b = vec![0; 40];
    b[0] = 0x60;
    b[5] = 40;
    b.extend_from_slice(&[
        60, 0, 0, 0, 0, 0, 0, 0, 44, 0, 1, 4, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 1,
    ]);
    b.extend_from_slice(&ip[20..]);
    let atomic = frame(229, &b);
    assert_eq!(atomic.payload(), b"abcdefgh");
    assert_eq!(atomic.parsed.dst_port, Some(1234));
    b[59] = 8;
    let tail = frame(229, &b);
    assert_eq!(tail.parsed.protocol, Protocol::Ipv6);
    assert_eq!(tail.parsed.payload, 64..80);
    assert!(tail.parsed.dst_port.is_none());
    b[59] = 1;
    b[69] = 40;
    let first = frame(229, &b);
    assert_eq!(first.parsed.dst_port, Some(1234));
    assert_eq!(first.payload(), b"abcdefgh");
    assert!(first.parsed.problem.is_none());
}

const DNS: &[u8] = b"\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0\x03www\x07example\x03org\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01";

fn fragment_pair(v6: bool) -> [Frame; 2] {
    let ip = udp(53, DNS);
    let fragment = |offset: usize, more: bool, data: &[u8]| {
        let mut bytes = if v6 {
            let mut b = vec![0; 48];
            b[0] = 0x60;
            b[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
            b[6] = 44;
            b[23] = 1;
            b[39] = 2;
            b[40] = 17;
            b[42..44].copy_from_slice(&((offset as u16) | u16::from(more)).to_be_bytes());
            b[47] = 99;
            b.extend_from_slice(data);
            b
        } else {
            let mut b = ipv4(17, data);
            b[5] = 99;
            b[6] = u8::from(more) << 5;
            b[7] = (offset / 8) as u8;
            b
        };
        Frame {
            original_len: bytes.len() as u32,
            data: std::mem::take(&mut bytes).into(),
            iface: "trace".into(),
            linktype: 101,
            ..Frame::default()
        }
    };
    [
        fragment(0, true, &ip[20..36]),
        fragment(16, false, &ip[36..]),
    ]
}

#[test]
fn complete_ipv4_and_ipv6_datagrams_replay_without_fabricating_wire_bytes() {
    use crate::{
        filter::DisplayFilter, offline::Offline, pcap_io::Recording, stream::StreamBuilder,
    };
    for v6 in [false, true] {
        for reversed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fragments.pcapng");
            let mut w = Recording::create(&path, &[], 0, 0).unwrap();
            let mut pieces = fragment_pair(v6);
            if reversed {
                pieces.reverse();
            }
            for f in &pieces {
                w.write(f).unwrap();
            }
            w.finish().unwrap();
            let mut file = Offline::open(&path, vec![], AnalysisLevel::Deep).unwrap();
            while file.loading() {
                file.step(|_| {}).unwrap();
            }
            let p = file.packet(2).unwrap();
            assert_eq!(p.frame.data, pieces[1].data);
            assert_eq!(p.parsed.ip_reassembled_from(), Some(1));
            assert!(
                DisplayFilter::parse("ip.reassembled && dns.id == 0x1234 && udp.port == 53")
                    .unwrap()
                    .matches(&p)
            );
            assert_eq!(p.payload(), DNS);
            assert_eq!(field(&p, "IPv4 address").range, 0..0);
            assert_eq!(file.packet(1).unwrap().analysis.session, 0);
            let s = file.snapshot(0);
            assert_eq!(
                (
                    s.total.packets,
                    s.counters.ip_reassembled,
                    s.counters.dns_responses
                ),
                (2, 1, 1)
            );
            let mut builder = StreamBuilder::new(&p).unwrap();
            builder.push(&p).unwrap();
            let mut stream = builder.finish().unwrap();
            let output = dir.path().join("datagram.raw");
            let mut save = stream.start_save(&output).unwrap();
            while save.step(&mut stream).unwrap().is_none() {
                std::thread::yield_now();
            }
            assert_eq!(std::fs::read(output).unwrap(), DNS);
        }
    }
}

#[test]
fn ip_fragments_cannot_cross_capture_interfaces_or_overlap() {
    for v6 in [false, true] {
        let mut analyzer = crate::flow::Analyzer::new(8, AnalysisLevel::Deep);
        let [mut head, mut tail] = fragment_pair(v6);
        head.id = 1;
        tail.id = 2;
        tail.iface = "elsewhere".into();
        assert!(analyzer.process(head.clone(), &[]).parsed.dns.is_empty());
        assert!(analyzer.process(tail.clone(), &[]).parsed.dns.is_empty());
        tail.id = 3;
        tail.iface = head.iface;
        let bytes = std::sync::Arc::make_mut(&mut tail.data);
        if v6 {
            bytes[43] = 8;
        } else {
            bytes[7] = 1;
        }
        let p = analyzer.process(tail, &[]);
        assert!(p.parsed.problem.unwrap().contains("Overlapping"));
        assert!(p.parsed.dns.is_empty());
    }
}
#[test]
fn compressed_dns_spans_cover_encoded_pointer_not_target() {
    let p = frame(101, &udp(5353, DNS));
    assert_eq!(p.parsed.application, Some("mDNS"));
    assert_eq!(p.parsed.dns[0].id, 0x1234);
    let name = field(&p, "Answer");
    assert_eq!(name.value, "www.example.org");
    assert_eq!(&p.frame.data[name.range], &[0xc0, 12]);
    assert_eq!(field(&p, "IPv4 address").value, "192.0.2.1");
    let mut stream = (DNS.len() as u16).to_be_bytes().to_vec();
    stream.extend_from_slice(DNS);
    let dns = frame(101, &tcp(53, &stream));
    assert_eq!(field(&dns, "Question").range, 54..71);
    assert!(dns.parsed.dns[0].response);
    assert_eq!(dns.payload(), stream);
    let partial = frame(101, &tcp(53, &stream[..10]));
    assert!(partial.parsed.dns.is_empty() && partial.parsed.problem.is_none());
}

#[test]
fn dns_rejects_pointer_loops_reserved_labels_and_truncated_answers() {
    for bad in [
        &[0xc0, 12][..],
        &[0xc0, 20],
        &[1, b'a', 0xc0, 12],
        &[64],
        &[0xc0],
    ] {
        let mut msg = DNS[..12].to_vec();
        msg.extend_from_slice(bad);
        let p = frame(101, &udp(53, &msg));
        assert!(p.parsed.problem.unwrap().contains("DNS name"));
    }
    let p = frame(101, &udp(53, &DNS[..DNS.len() - 1]));
    assert!(p.parsed.problem.unwrap().contains("record data"));
}

fn hello() -> Vec<u8> {
    let mut data = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
    data.extend_from_slice(&[0; 32]);
    data.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 20, 0, 0, 0, 16, 0, 14, 0, 0, 11]);
    data.extend_from_slice(b"example.org");
    data[4] = (data.len() - 5) as u8;
    data[8] = (data.len() - 9) as u8;
    tcp(443, &data)
}

fn record(body: &[u8]) -> Vec<u8> {
    let mut data = vec![22, 3, 3];
    data.extend_from_slice(&(body.len() as u16).to_be_bytes());
    data.extend_from_slice(body);
    data
}

#[test]
fn every_record_cut_including_the_handshake_header_recovers_the_same_sni() {
    let data = hello();
    let body = &data[45..];
    for cut in 1..body.len() {
        let mut tls = record(&body[..cut]);
        tls.extend(record(&body[cut..]));
        let p = frame(101, &tcp(443, &tls));
        assert_eq!(p.parsed.info, "ClientHello SNI=example.org", "cut {cut}");
        assert!(p.parsed.problem.is_none());
        assert_eq!(field(&p, "Server name (SNI)").range, 0..0);
        let tree = layers(&p);
        assert_eq!(tree.iter().filter(|l| l.name == "TLS record").count(), 2);
        assert_eq!(
            tree.iter()
                .filter(|l| l.name.contains("(reassembled)"))
                .count(),
            1
        );
    }
}

#[test]
fn opaque_split_handshake_cannot_create_a_false_server_hello() {
    let mut tls = record(&[11, 0, 0, 8, 9, 8, 7, 6]);
    tls.extend(record(&[2, 0, 0, 0]));
    let p = frame(101, &tcp(443, &tls));
    assert!(p.parsed.problem.is_none());
    assert!(!p.parsed.info.contains("ServerHello"));
    tls.extend(record(&hello()[45..]));
    assert_eq!(
        frame(101, &tcp(443, &tls)).parsed.info,
        "ClientHello SNI=example.org"
    );
}
fn stream_segment(port: u16, seq: u32, id: u64, bytes: &[u8]) -> Frame {
    let mut b = tcp(port, bytes);
    b[24..28].copy_from_slice(&seq.to_be_bytes());
    Frame {
        id,
        ts_ns: 1000 * id,
        original_len: b.len() as u32,
        linktype: 101,
        data: b.into(),
        iface: "test".into(),
        ..Default::default()
    }
}

fn stream_syn(port: u16) -> Frame {
    let mut syn = stream_segment(port, 99, 1, b"");
    std::sync::Arc::make_mut(&mut syn.data)[33] = 2;
    syn
}

#[test]
fn clipped_reset_clears_both_directions_only_when_flags_were_captured() {
    fn reverse(mut f: Frame) -> Frame {
        let bytes = std::sync::Arc::make_mut(&mut f.data);
        bytes[12..20].rotate_left(4);
        bytes[20..24].rotate_left(2);
        f
    }

    for n in [13, 14, 15, 20] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        a.process(stream_segment(8080, 100, 1, b"GET /"), &[]);
        a.process(reverse(stream_segment(8080, 500, 2, b"HTTP/1.")), &[]);
        let mut reset = stream_segment(8080, 105, 3, b"");
        std::sync::Arc::make_mut(&mut reset.data)[33] = 4;
        reset.data = reset.data[..20 + n].into();
        a.process(reset, &[]);
        let request = a.process(stream_segment(8080, 105, 4, b" HTTP/1.1\r\n"), &[]);
        let response = a.process(reverse(stream_segment(8080, 507, 5, b"1 204 OK\r\n")), &[]);
        for (p, first) in [(request, 1), (response, 2)] {
            assert_eq!(p.parsed.application, (n < 14).then_some("HTTP"), "{n}");
            assert_eq!(p.tcp_reassembled_from(), (n < 14).then_some(first));
        }
    }
}

#[test]
fn clipped_syn_anchors_the_gap_without_claiming_unseen_payload() {
    for n in [14, 15] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        let mut syn = stream_segment(8080, u32::MAX, 1, b"GET /");
        std::sync::Arc::make_mut(&mut syn.data)[33] = 2;
        syn.data = syn.data[..20 + n].into();
        let start = a.process(syn, &[]);
        assert!(start.parsed.tcp.is_none());
        a.process(stream_segment(8080, 5, 2, b" HTTP/1.1\r\n"), &[]);
        let filled = a.process(stream_segment(8080, 0, 3, b"GET /"), &[]);
        assert_eq!(filled.parsed.info, "GET HTTP/1.1");
        assert_eq!(filled.tcp_reassembled_from(), Some(2));
    }
}

#[test]
fn queued_segments_keep_packet_only_dissections() {
    for (port, bytes, app, key, value) in [
        (
            1883,
            b"\xc0\0".as_slice(),
            "MQTT",
            "Control packet",
            "PINGREQ",
        ),
        (
            22,
            b"SSH-2.0-test\r\n",
            "SSH",
            "Identification",
            "SSH-2.0-test",
        ),
        (
            3389,
            b"\x03\0\0\x07\x02\xf0\x80",
            "RDP",
            "TPDU type",
            "Data",
        ),
        (
            8080,
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            "HTTP/2",
            "Preface",
            "PRI * HTTP/2.0",
        ),
    ] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        a.process(stream_syn(port), &[]);
        let queued = a.process(stream_segment(port, 101, 2, bytes), &[]);
        assert_eq!(queued.parsed.application, Some(app));
        // IPv4 also has an Identification field. Inspect the application
        // bytes rather than the first similarly named field on any layer.
        let payload = &queued.parsed.payload;
        let detail = layers(&queued)
            .into_iter()
            .flat_map(|l| l.fields)
            .find(|f| f.name == key && payload.contains(&f.range.start))
            .unwrap();
        assert_eq!(detail.value, value);
        assert!(!detail.range.is_empty() && detail.range.end <= payload.end);
        let gap = a.process(stream_segment(port, 100, 3, &[0]), &[]);
        assert!(gap.parsed.application.is_none());
    }
}

#[test]
fn every_tcp_cut_in_dns_tls_and_http_uses_only_contiguous_payload() {
    use crate::{filter::DisplayFilter, flow::Analyzer};
    let mut dns = (DNS.len() as u16).to_be_bytes().to_vec();
    dns.extend_from_slice(DNS);
    let hello = hello();
    let tls = [
        record(&hello[45..47]),
        record(&hello[47..94]),
        record(&hello[94..]),
    ]
    .concat();
    for (port, bytes, name, summary) in [
        (53, dns.as_slice(), "DNS", "www.example.org"),
        (443, tls.as_slice(), "TLS", "ClientHello SNI=example.org"),
        (
            8080,
            b"GET /private HTTP/1.1\r\n".as_slice(),
            "HTTP",
            "GET HTTP/1.1",
        ),
    ] {
        for cut in 1..bytes.len() {
            let mut a = Analyzer::new(4, AnalysisLevel::Deep);
            let base = u32::MAX - 5;
            let head = a.process(stream_segment(port, base, 1, &bytes[..cut]), &[]);
            assert!(head.parsed.dns.is_empty());
            let p = a.process(
                stream_segment(port, base.wrapping_add(cut as u32), 2, &bytes[cut..]),
                &[],
            );
            assert_eq!(p.parsed.application, Some(name), "{name}, {cut}");
            assert!(
                p.parsed.info.contains(summary),
                "{name}, {cut}: {}",
                p.parsed.info
            );
            assert!(
                p.parsed.problem.is_none(),
                "{name}, {cut}: {:?}",
                p.parsed.problem
            );
            assert_eq!(p.tcp_reassembled_from(), Some(1), "{name}, {cut}");
            assert!(DisplayFilter::parse("tcp.reassembled").unwrap().matches(&p));
            assert!(layers(&p)
                .iter()
                .any(|l| l.name == "Reassembled TCP messages" && l.range.is_empty()));
            if port == 443 {
                assert_eq!(field(&p, "Server name (SNI)").range, 0..0);
            }
        }
    }
}

#[test]
fn server_hello_finishes_before_a_new_certificate_fragment_across_tcp_cuts() {
    let mut server = vec![2, 0, 0, 38, 3, 3];
    server.extend_from_slice(&[0; 32]);
    server.extend_from_slice(&[0, 0, 0x2f, 0]);
    let first = record(&server[..17]);
    let cert = [11, 0, 0, 9, 0, 0, 6, 0, 0, 3, 1, 2, 3];
    for part in [1, 4, 7] {
        let middle = record(&[&server[17..], &cert[..part]].concat());
        let boundary = middle.len() - part;
        for cut in 0..middle.len() {
            let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
            a.process(stream_segment(443, 100, 1, &first), &[]);
            let seq = 100 + first.len() as u32;
            let id = if cut == 0 {
                2
            } else {
                a.process(stream_segment(443, seq, 2, &middle[..cut]), &[]);
                3
            };
            let hello = a.process(
                stream_segment(443, seq + cut as u32, id, &middle[cut..]),
                &[],
            );
            assert_eq!(hello.parsed.info, "ServerHello");
            assert_eq!(hello.tcp_reassembled_from(), Some(1));
            assert!(hello.parsed.problem.is_none());
            let tail = a.process(
                stream_segment(
                    443,
                    seq + middle.len() as u32,
                    id + 1,
                    &record(&cert[part..]),
                ),
                &[],
            );
            let origin = if cut <= boundary { id } else { 2 };
            assert_eq!(
                tail.tcp_reassembled_from(),
                Some(origin),
                "part={part}, cut={cut}"
            );
            assert!(tail.parsed.problem.is_none());
        }
    }
}

#[test]
fn tls_after_change_cipher_spec_has_only_record_details_live_and_on_replay() {
    use crate::{flow::Analyzer, offline::Offline, pcap_io::Recording};

    fn opaque(p: &Packet) {
        assert_eq!(p.parsed.application, Some("TLS"));
        assert!(p.parsed.problem.is_none());
        assert!(!p.parsed.info.contains("Hello"));
        let tree = layers(p);
        assert!(tree.iter().any(|l| l.name == "TLS record"));
        assert!(!tree.iter().any(|l| l.name.starts_with("TLS handshake")));
        assert_eq!(field(p, "Content type").range, 40..41);
    }

    // A complete non-Hello and a partial header have identical wire and
    // ordered summaries. A Hello would also falsely expose a server name.
    let encrypted = record(&[14, 0, 0, 0]);
    let short = record(&[11, 0]);
    let fake_hello = hello();
    let ccs = [20, 3, 3, 0, 1, 1];
    let plain = frame(101, &tcp(443, &encrypted));
    assert_eq!(field(&plain, "Handshake type").value, "ServerHelloDone");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("opaque.pcapng");
    let mut w = Recording::create(&path, &[], 0, 0).unwrap();
    let mut a = Analyzer::new(4, AnalysisLevel::Deep);
    let mut seq = 100;
    for (id, bytes) in [
        (1, ccs.as_slice()),
        (2, &encrypted),
        (3, &short),
        (4, &fake_hello[40..]),
        (5, &fake_hello[40..]),
    ] {
        let f = stream_segment(443, seq, id, bytes);
        w.write(&f).unwrap();
        let p = a.process(f, &[]);
        if id == 2 {
            assert_eq!(p.parsed.info, plain.parsed.info);
        }
        if id > 1 {
            opaque(&p);
        }
        if id < 4 {
            seq += bytes.len() as u32;
        }
    }
    w.finish().unwrap();
    let mut file = Offline::open(&path, vec![], AnalysisLevel::Deep).unwrap();
    while file.loading() {
        file.step(|_| {}).unwrap();
    }
    for id in [5, 3, 4, 2] {
        opaque(&file.packet(id).unwrap());
    }
}

#[test]
fn bad_tls_record_length_preserves_completed_hello_and_field_origins() {
    let mut bytes = hello()[40..].to_vec();
    let end = bytes.len();
    bytes.extend_from_slice(&[22, 3, 3, 0xff, 0xff]);
    for cut in [0, 2, end - 1] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        if cut != 0 {
            a.process(stream_segment(443, 100, 1, &bytes[..cut]), &[]);
        }
        let p = a.process(stream_segment(443, 100 + cut as u32, 2, &bytes[cut..]), &[]);
        assert_eq!(p.parsed.info, "ClientHello SNI=example.org");
        assert_eq!(p.tcp_reassembled_from(), (cut != 0).then_some(1));
        let sni = field(&p, "Server name (SNI)");
        assert_eq!(sni.value, "example.org");
        let problem = field(&p, "Problem");
        assert_eq!(problem.value, "Invalid TLS record length");
        assert_eq!(p.parsed.problem.as_deref(), Some(problem.value.as_str()));
        if cut == 0 {
            assert_eq!(&p.frame.data[sni.range], b"example.org");
            assert_eq!(problem.range, 40 + end + 3..40 + end + 5);
        } else {
            assert_eq!(sni.range, 0..0);
            assert_eq!(problem.range, 0..0);
        }
    }
}

#[test]
fn malformed_tls_record_does_not_reenable_handshake_dissection() {
    let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
    let ccs = [20, 3, 3, 0, 1, 1];
    let fake = hello();
    let mut damaged = fake[40..].to_vec();
    damaged.extend_from_slice(&[22, 3, 3, 0xff, 0xff]);
    a.process(stream_segment(443, 100, 1, &ccs), &[]);
    let seq = 100 + ccs.len() as u32;
    let bad = a.process(stream_segment(443, seq, 2, &damaged), &[]);
    assert_eq!(
        bad.parsed.problem.as_deref(),
        Some("Invalid TLS record length")
    );
    let next = a.process(
        stream_segment(443, seq + damaged.len() as u32, 3, &fake[40..]),
        &[],
    );
    for p in [bad, next] {
        assert_eq!(p.parsed.application, Some("TLS"));
        assert!(!p.parsed.info.contains("Hello"));
        let tree = layers(&p);
        assert!(tree.iter().any(|l| l.name == "TLS record"));
        assert!(!tree.iter().any(|l| l.name.starts_with("TLS handshake")));
    }
}

#[test]
fn each_handshake_in_a_record_counts_toward_the_message_budget() {
    let chunk = record(&[14, 0, 0, 0].repeat(64));
    let mut bytes = chunk.repeat(4);
    bytes.extend(record(&hello()[45..]));
    let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
    a.process(stream_segment(443, 100, 1, &bytes[..2]), &[]);
    let p = a.process(stream_segment(443, 102, 2, &bytes[2..]), &[]);
    assert_eq!(p.tcp_reassembled_from(), Some(1));
    assert_eq!(
        p.parsed.problem.as_deref(),
        Some("Application message analysis limit reached")
    );
    assert!(!p.parsed.info.contains("SNI="));
}

#[test]
fn tentative_body_bytes_do_not_consume_the_next_http_response() {
    let headers = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n";
    let next = b"HTTP/1.1 204 No Content\r\n\r\n";
    for prefix in [22, b'H'] {
        for cut in [0, 1, 8] {
            let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
            a.process(stream_segment(80, 100, 1, headers), &[]);
            let seq = 100 + headers.len() as u32;
            let body = a.process(stream_segment(80, seq, 2, &[prefix]), &[]);
            assert!(body.parsed.application.is_none());
            if cut != 0 {
                a.process(stream_segment(80, seq + 1, 3, &next[..cut]), &[]);
            }
            let p = a.process(
                stream_segment(80, seq + 1 + cut as u32, 4, &next[cut..]),
                &[],
            );
            assert_eq!(p.parsed.application, Some("HTTP"));
            assert_eq!(p.parsed.info, "HTTP/1.1 204");
            assert!(p.parsed.problem.is_none());
            assert_eq!(p.tcp_reassembled_from(), (cut != 0).then_some(3));
            if cut == 0 {
                assert_eq!(field(&p, "Status").value, "204");
            }
        }
    }
}

#[test]
fn tls_probes_restart_at_the_next_piece_and_confirmed_headers_report_bad_lengths() {
    let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
    a.process(stream_segment(443, 100, 1, &[22, 3]), &[]);
    let hello = hello();
    for i in 0..5 {
        a.process(
            stream_segment(443, 102 + i as u32, 2 + i as u64, &hello[40 + i..41 + i]),
            &[],
        );
    }
    let p = a.process(stream_segment(443, 107, 7, &hello[45..]), &[]);
    assert_eq!(p.parsed.info, "ClientHello SNI=example.org");
    assert_eq!(p.tcp_reassembled_from(), Some(2));
    let seq = 102 + (hello.len() - 40) as u32;
    let p = a.process(stream_segment(443, seq, 8, &[22, 3, 3, 0xff, 0xff]), &[]);
    assert_eq!(
        p.parsed.problem.as_deref(),
        Some("Invalid TLS record length")
    );
}

#[test]
fn queued_dns_prefix_only_contributes_when_its_own_message_finishes() {
    let mut dns = (DNS.len() as u16).to_be_bytes().to_vec();
    dns.extend_from_slice(DNS);
    let mut next = dns.clone();
    next[2..4].copy_from_slice(&0x5678u16.to_be_bytes());
    let seq = 100 + dns.len() as u32;
    let filter = crate::filter::DisplayFilter::parse("tcp.reassembled").unwrap();
    for cut in [1, 2, next.len() - 1] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        a.process(stream_syn(53), &[]);
        a.process(stream_segment(53, seq, 2, &next[..cut]), &[]);
        let first = a.process(stream_segment(53, 100, 3, &dns), &[]);
        assert_eq!(first.parsed.dns[0].id, 0x1234);
        assert!(!filter.matches(&first));
        assert_eq!(field(&first, "Question").range, 54..71);
        let second = a.process(stream_segment(53, seq + cut as u32, 4, &next[cut..]), &[]);
        assert_eq!(second.parsed.dns[0].id, 0x5678);
        assert!(filter.matches(&second));
        assert_eq!(second.tcp_reassembled_from(), Some(2));
    }
}

#[test]
fn deep_dns_limit_preserves_the_same_valid_prefix_as_standard() {
    let mut bytes = Vec::new();
    for id in 0..=256u16 {
        bytes.extend_from_slice(&(DNS.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&id.to_be_bytes());
        bytes.extend_from_slice(&DNS[2..]);
    }
    let standard = frame(101, &tcp(53, &bytes));
    let last = crate::filter::DisplayFilter::parse("dns.id == 255 && dns.id != 256").unwrap();
    for cut in [0, 1] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        if cut > 0 {
            a.process(stream_segment(53, 100, 1, &bytes[..cut]), &[]);
        }
        let p = a.process(stream_segment(53, 100 + cut as u32, 2, &bytes[cut..]), &[]);
        assert_eq!(p.parsed.dns.len(), 256);
        assert_eq!(p.parsed.dns, standard.parsed.dns);
        assert_eq!(p.parsed.info, standard.parsed.info);
        assert_eq!(
            p.parsed.problem.as_deref(),
            Some("DNS message analysis limit reached")
        );
        assert_eq!(p.tcp_reassembled_from(), (cut != 0).then_some(1));
        let limited = crate::filter::DisplayFilter::parse(
            "problem and analysis.warning and not malformed and not frame.truncated",
        )
        .unwrap();
        assert!(limited.matches(&p) && limited.matches(&standard));
        assert_eq!(a.snapshot(0, 4).counters.analysis_warnings, 1);
        assert!(last.matches(&p));
    }
}

#[test]
fn dns_limit_skips_excess_but_keeps_the_last_partial_message() {
    let mut dns = (DNS.len() as u16).to_be_bytes().to_vec();
    dns.extend_from_slice(DNS);
    let mut next = dns.clone();
    next[2..4].copy_from_slice(&0x5678u16.to_be_bytes());
    for (skipped, cut) in [(0, 1), (2, 2), (1, next.len() - 1)] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        let mut bytes = dns.repeat(256 + skipped);
        bytes.extend_from_slice(&next[..cut]);
        let first = a.process(stream_segment(53, 100, 1, &bytes), &[]);
        assert_eq!(first.parsed.dns.len(), 256);
        assert_eq!(
            first.parsed.problem.as_deref(),
            Some("DNS message analysis limit reached")
        );
        let last = a.process(
            stream_segment(53, 100 + bytes.len() as u32, 2, &next[cut..]),
            &[],
        );
        assert_eq!(last.parsed.dns.len(), 1);
        assert_eq!(last.parsed.dns[0].id, 0x5678);
        assert_eq!(last.tcp_reassembled_from(), Some(1));
        assert!(last.parsed.problem.is_none());
    }
}

#[test]
fn queued_dns_tail_cannot_exceed_the_gap_fillers_budget() {
    let mut dns = (DNS.len() as u16).to_be_bytes().to_vec();
    dns.extend_from_slice(DNS);
    let mut bytes = dns.repeat(256);
    bytes.push(dns[0]);
    let mut queued = dns[1..].to_vec();
    queued.push(dns[0]);
    let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
    a.process(stream_syn(53), &[]);
    let seq = 100 + bytes.len() as u32;
    a.process(stream_segment(53, seq, 2, &queued), &[]);
    let filled = a.process(stream_segment(53, 100, 3, &bytes), &[]);
    assert_eq!(filled.parsed.dns.len(), 256);
    assert_eq!(
        filled.parsed.problem.as_deref(),
        Some("DNS message analysis limit reached")
    );
    assert_eq!(filled.tcp_reassembled_from(), None);
    let last = a.process(
        stream_segment(53, seq + queued.len() as u32, 4, &dns[1..]),
        &[],
    );
    assert_eq!(last.parsed.dns[0].id, 0x1234);
    assert_eq!(last.tcp_reassembled_from(), Some(2));
}

#[test]
fn complete_malformed_dns_has_a_diagnostic_not_an_incomplete_label() {
    for (port, label) in [(53, "DNS"), (5355, "LLMNR")] {
        let mut a = crate::flow::Analyzer::new(4, AnalysisLevel::Deep);
        let head = a.process(stream_segment(port, 100, 1, &[0]), &[]);
        assert!(head.parsed.info.contains("incomplete"));
        assert!(head.parsed.problem.is_none());
        let p = a.process(stream_segment(port, 101, 2, &[3, 0x12, 0x34, 0]), &[]);
        assert_eq!(p.tcp_reassembled_from(), Some(1));
        assert_eq!(p.parsed.info, format!("{label} message (malformed)"));
        assert!(p.parsed.dns.is_empty());
        let problem = field(&p, "Problem");
        assert_eq!(problem.value, "Truncated DNS header");
        assert_eq!(problem.range, 0..0);
    }
}

#[test]
fn dns_hole_repair_then_retry_preserves_replay_and_does_not_double_count() {
    use crate::{filter::DisplayFilter, offline::Offline, pcap_io::Recording};
    let mut bytes = (DNS.len() as u16).to_be_bytes().to_vec();
    bytes.extend_from_slice(DNS);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stream.pcapng");
    let mut w = Recording::create(&path, &[], 0, 0).unwrap();
    for (id, seq, data) in [
        (1, 100, &bytes[..1]),
        (2, 130, &bytes[30..]),
        (3, 101, &bytes[1..30]),
        (4, 100, &bytes[..]),
    ] {
        w.write(&stream_segment(53, seq, id, data)).unwrap();
    }
    w.finish().unwrap();
    let mut file = Offline::open(&path, vec![], AnalysisLevel::Deep).unwrap();
    while file.loading() {
        file.step(|_| {}).unwrap();
    }
    let c = file.snapshot(0).counters;
    assert_eq!((c.dns_responses, c.tcp_reassembled), (1, 1));
    let selected = DisplayFilter::parse("tcp.reassembled && dns.id==0x1234").unwrap();
    for id in [4, 2, 3, 1] {
        let p = file.packet(id).unwrap();
        assert_eq!(selected.matches(&p), id == 3);
        assert_eq!(p.parsed.dns.is_empty(), id != 3);
        assert!(p.parsed.problem.is_none());
    }
}

#[test]
fn new_connection_and_reset_never_finish_an_earlier_http_line() {
    let mut a = crate::flow::Analyzer::new(8, AnalysisLevel::Deep);
    a.process(stream_segment(8080, 1, 1, b"GET /"), &[]);
    let mut reset = stream_segment(8080, 6, 2, b" HTTP/1.1\r\n");
    std::sync::Arc::make_mut(&mut reset.data)[33] = 4;
    assert!(a.process(reset, &[]).parsed.application.is_none());
    let mut syn = stream_segment(8080, 5, 3, b"");
    std::sync::Arc::make_mut(&mut syn.data)[33] = 2;
    a.process(syn, &[]);
    let p = a.process(stream_segment(8080, 6, 4, b" HTTP/1.1\r\n"), &[]);
    assert_eq!(p.analysis.session, 3);
    assert!(p.parsed.application.is_none());
}
#[test]
fn tls_sni_and_http_hints_are_bounded() {
    let mut data = hello();
    let p = frame(101, &data);
    assert_eq!(p.parsed.info, "ClientHello SNI=example.org");
    assert_eq!(
        &p.frame.data[field(&p, "Server name (SNI)").range],
        b"example.org"
    );
    let n = data.len();
    data[n - 12] = 13;
    let p = frame(101, &data);
    assert!(p.parsed.problem.as_deref().unwrap().contains("TLS name"));
    let p = frame(101, &tcp(80, b"GET /private?a=b HTTP/1.1\r\n\r\n"));
    assert_eq!(p.parsed.info, "GET HTTP/1.1");
    assert_eq!(field(&p, "Method").range, 40..43);
}

#[test]
fn arp_and_dhcp_decode_protocol_specific_addresses() {
    let mut arp = vec![0; 12];
    arp.extend_from_slice(&[
        8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 0, 1, 2, 3, 4, 5, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2,
        2,
    ]);
    let p = frame(1, &arp);
    assert_eq!(p.parsed.info, "Who has 192.0.2.2? Tell 192.0.2.1");
    let mut dhcp = vec![0; 236];
    dhcp[2] = 6;
    dhcp.extend_from_slice(&[99, 130, 83, 99, 53, 1, 1, 50, 4, 192, 0, 2, 1, 255]);
    let p = frame(101, &udp(67, &dhcp));
    assert!(p.parsed.info.starts_with("Discover"));
    assert_eq!(field(&p, "Requested address").value, "192.0.2.1");
}

#[test]
fn every_snaplen_keeps_payload_and_partial_fields_inside_capture() {
    let mut eth = vec![0; 12];
    eth.extend_from_slice(&[0x81, 0, 0, 1, 8, 0]);
    eth.extend(udp(53, DNS));
    for (link, bytes) in [(1, eth), (101, hello()), (101, udp(123, &[0x23; 48]))] {
        for n in 0..bytes.len() {
            let p = frame(link, &bytes[..n]);
            assert!(p.parsed.problem.is_some(), "link={link}, n={n}");
            assert!(p.frame.data.get(p.parsed.payload.clone()).is_some());
            for layer in layers(&p) {
                assert!(p.frame.data.get(layer.range.clone()).is_some());
                for f in layer.fields {
                    assert!(
                        layer.range.start <= f.range.start
                            && f.range.start <= f.range.end
                            && f.range.end <= layer.range.end
                    );
                }
            }
        }
    }
}

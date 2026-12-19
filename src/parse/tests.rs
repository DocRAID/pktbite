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
    assert_eq!(p.parsed.vlan, Some(123));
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
        assert_eq!(p.parsed.dns.is_some(), level >= AnalysisLevel::Standard);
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

#[test]
fn compressed_dns_spans_cover_encoded_pointer_not_target() {
    let p = frame(101, &udp(5353, DNS));
    assert_eq!(p.parsed.application, Some("mDNS"));
    assert_eq!(p.parsed.dns.unwrap().id, 0x1234);
    let name = field(&p, "Answer");
    assert_eq!(name.value, "www.example.org");
    assert_eq!(&p.frame.data[name.range], &[0xc0, 12]);
    assert_eq!(field(&p, "IPv4 address").value, "192.0.2.1");
    let mut stream = (DNS.len() as u16).to_be_bytes().to_vec();
    stream.extend_from_slice(DNS);
    let dns = frame(101, &tcp(53, &stream));
    assert_eq!(field(&dns, "Question").range, 54..71);
    assert!(dns.parsed.dns.unwrap().response);
    assert_eq!(dns.payload(), stream);
    let partial = frame(101, &tcp(53, &stream[..10]));
    assert!(partial.parsed.dns.is_none() && partial.parsed.problem.is_none());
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

use super::*;

fn packet() -> Packet {
    Packet {
        frame: Frame {
            id: 19,
            original_len: 200,
            iface: "LAN One".into(),
            data: b"HDR\xffhElLo\0pad".as_slice().into(),
            ..Frame::default()
        },
        parsed: Parsed {
            src: Some("2001:db8::1".parse().unwrap()),
            dst: Some("2001:db8::2".parse().unwrap()),
            src_port: Some(65535),
            dst_port: Some(443),
            protocol: Protocol::Tcp,
            application: Some("TLS"),
            info: "SNI=EXAMPLE.com (client)".into(),
            tcp: Some(TcpMeta {
                flags: 0x12,
                payload_len: 120,
                ..TcpMeta::default()
            }),
            payload: 3..9,
            ..Parsed::default()
        },
        analysis: Analysis {
            session: 12,
            retransmission: true,
            rtt_ns: Some(1_500_001),
            ..Analysis::default()
        },
    }
}

fn matches(p: &Packet, text: &str) -> bool {
    DisplayFilter::parse(text)
        .unwrap_or_else(|e| panic!("{text}: {e}"))
        .matches(p)
}

#[test]
fn mixed_terms_precedence_and_quoted_phrases() {
    let p = packet();
    assert!(matches(&p, "  "));
    assert!(matches(
        &p,
        "UDP OR TCP example.com 'LAN One' not (arp || dport 80)"
    ));
    assert!(matches(
        &p,
        r#"ssl && iface == "lan one" && info contains "COM (CLIENT)""#
    ));
    assert!(matches(&p, "udp tcp or !udp and tls"));
    assert!(!matches(&p, "(udp or tcp) and not tls"));
    assert!(!matches(&p, "example.com wan"));
    assert!(!matches(&p, "hello")); // Bare terms are not payload searches.
}

#[test]
fn addresses_and_multi_valued_inequality() {
    let mut p = packet();
    assert!(matches(
        &p,
        "ipv6 host 2001:db8::2 ipv6.src==2001:db8::1 sport 65535 dport 443"
    ));
    assert!(!matches(&p, "ipv4 or src 2001:db8::2 or udp.port==443"));
    assert!(!matches(&p, "port!=443 or ipv6.addr != 2001:db8::1"));
    assert!(matches(&p, "tcp.port > 65000 tcp.port!=0"));
    p.parsed.src = Some("192.0.2.5".parse().unwrap());
    p.parsed.dst = None;
    p.parsed.src_port = None;
    p.parsed.dst_port = Some(0);
    assert!(matches(&p, "ipv4 ip.addr == 192.0.2.5 port 0"));
    assert!(!matches(&p, "ip.dst != 192.0.2.1 or sport != 443"));
    p.parsed.protocol = Protocol::Arp;
    assert!(!matches(&p, "ip"));
    assert!(matches(&p, "arp host 192.0.2.5"));
}

#[test]
fn declared_lengths_presence_and_exact_timing() {
    let p = packet();
    assert!(matches(
        &p,
        "frame.len == 200 frame.cap_len == 13 tcp.len == 120 payload.len == 6"
    ));
    assert!(matches(
        &p,
        "tcp.flags==0x12 syn tcp.flags.ack==1 tcp.flags.reset==false"
    ));
    assert!(matches(
        &p,
        "tcp.analysis.retransmission tcp.stream == 12 !dupack"
    ));
    assert!(matches(
        &p,
        "tcp.analysis.ack_rtt==0.001500001 rtt>1.5 rtt<=1500.001us"
    ));
    assert!(!matches(
        &p,
        "rtt == 1.5ms or udp.stream == 12 or dns.flags.response == 0"
    ));
    assert!(!matches(
        &Packet::default(),
        "stream != 1 or rtt or syn == 0 or port != 80"
    ));
}

#[test]
fn dns_fields_match_only_decoded_dns() {
    let mut p = Packet::default();
    p.parsed.protocol = Protocol::Udp;
    p.parsed.application = Some("mDNS");
    p.parsed.dns.push(DnsMeta {
        id: 12,
        response: true,
        rcode: 3,
        response_ns: Some(120_000_000),
        ..DnsMeta::default()
    });
    p.parsed.info = "Printer.local".into();
    p.analysis.dns_ns = Some(120_000_000);
    assert!(matches(&p, "mdns dns contains printer dns.flags.response dns.flags.rcode == 3 dns.time==0.12 dns.id==12"));
    assert!(!matches(
        &p,
        "dns.query or dns.ms > 120 or tcp.flags.syn != 1"
    ));
}

#[test]
fn malformed_filters_are_not_silently_relaxed() {
    for text in [
        "tcp and",
        "not",
        "or udp",
        "tcp or or udp",
        "tcp & udp",
        "()",
        "(tcp",
        "udp)",
        "port",
        "port 65536",
        "sport -1",
        "udp.port contains 53",
        "tcp.port == 1x",
        "tcp.port === 443",
        "host 999.0.0.0",
        "src foo",
        "dst",
        "ipv6.addr == 10.0.0.1",
        "tcp.flags.syn == 2",
        "tcp.unknown == 9",
        "stream x",
        "info contains",
        "info < a",
        "iface == ''",
        "'unclosed",
        "\"a\"b",
        "foo==bar",
        "rtt > NaN",
        "rtt > 0.1ns",
        "dns.time > 18446744074s",
        "frame.len == 4294967296",
    ] {
        assert!(DisplayFilter::parse(text).is_err(), "{text}");
    }
    assert!(DisplayFilter::parse(&format!("{}tcp{}", "(".repeat(64), ")".repeat(64))).is_err());
    assert!(matches(
        &packet(),
        &format!("{}{}", "!".repeat(2048), "tcp ".repeat(2048))
    ));
}

#[test]
fn long_overlapping_needles_fold_ascii_only_and_keep_hex_exact() {
    let mut p = packet();
    let mut data = [0xff, 0x80].to_vec();
    data.extend_from_slice(&b"aA".repeat(4096));
    data.extend_from_slice(b"Bx\x80");
    p.parsed.payload = 2..data.len();
    p.frame.data = data.into();
    let needle = "Aa".repeat(512);
    let filter = DisplayFilter::parse(&format!("payload contains '{needle}bX'")).unwrap();
    assert!(filter.matches(&p));
    assert!(Search::parse(&format!("{needle}bx")).unwrap().matches(&p));
    assert!(!Search::parse(&format!("{needle}c")).unwrap().matches(&p));
    assert!(!Search::parse("hex:61 41 62 78 80").unwrap().matches(&p));
    assert!(Search::parse("hex:61 41 42 78 80").unwrap().matches(&p));
    p.parsed.payload.end -= 2;
    assert!(!filter.matches(&p));
    assert!(matches(&p, "frame contains 'AAAbx'"));
}
#[test]
fn literal_search_preserves_leading_trailing_and_only_spaces() {
    let mut p = packet();
    p.frame.data = b"GETX  GET / HTTP".as_slice().into();
    p.parsed.payload = 0..4;
    assert!(!Search::parse("GET ").unwrap().matches(&p));
    assert!(!Search::parse(" GET").unwrap().matches(&p));
    p.parsed.payload.end = p.frame.data.len();
    for query in ["get ", " GET", "  ", "HEX:47:45 54 20"] {
        assert!(Search::parse(query).unwrap().matches(&p));
    }
}

#[test]
fn search_scopes_and_invalid_hex() {
    let p = packet();
    for s in [
        "tls",
        "LAN one",
        "[2001:db8::2]:443",
        "hello",
        "HEX:48 44:52ff",
        "hex:6f 00",
        "filter:tls && payload contains HELLO",
    ] {
        assert!(Search::parse(s).unwrap().matches(&p), "{s}");
    }
    for s in ["hdr", "pad", "hex:48656c6c6f", "filter:udp"] {
        assert!(!Search::parse(s).unwrap().matches(&p), "{s}");
    }
    for s in [
        "",
        "filter:  ",
        "filter:port",
        "hex:",
        "hex:00:",
        "hex:0 0",
        "hex:ff::aa",
        "hex:ó",
        "hex:zz",
    ] {
        assert!(Search::parse(s).is_err(), "{s}");
    }
}

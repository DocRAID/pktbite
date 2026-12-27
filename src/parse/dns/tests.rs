use super::*;
use crate::{filter::DisplayFilter, flow, offline::Offline, pcap_io::Recording};

fn datagram(message: &[u8]) -> Packet {
    let mut parser = Parser::<false> {
        data: message,
        p: Parsed {
            payload: 0..message.len(),
            ..Parsed::default()
        },
        layers: Vec::new(),
        level: AnalysisLevel::Standard,
    };
    parser.dns("DNS", false);
    Packet {
        parsed: parser.p,
        ..Packet::default()
    }
}

fn update(section: usize, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 5, 0x28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 1];
    b[5 + 2 * section] = 1;
    b.extend_from_slice(&[0, 0, 1]);
    b.extend_from_slice(&class.to_be_bytes());
    b.extend_from_slice(&ttl.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    b.extend_from_slice(data);
    b
}

#[test]
fn update_prerequisites_set_deletion_and_individual_values_have_distinct_rules() {
    for (section, class, ttl, size, valid) in [
        (1, 255, 0, 0, true),
        (1, 254, 0, 0, true),
        (1, 1, 0, 4, true),
        (1, 1, 5, 4, false),
        (1, 255, 0, 4, false),
        (2, 255, 0, 0, true),
        (2, 254, 0, 4, true),
        (2, 1, 60, 4, true),
        (2, 255, 1, 0, false),
        (2, 254, 0, 0, false),
        (2, 1, 0, 0, false),
        (2, 3, 0, 4, false),
        (3, 255, 0, 0, false),
    ] {
        let b = update(section, class, ttl, &[192, 0, 2, 1][..size]);
        let p = datagram(&b);
        assert_eq!(
            p.parsed.problem.is_none(),
            valid,
            "{section} {class} {ttl} {size}"
        );
        assert_eq!(
            DisplayFilter::parse("dns.opcode == 5").unwrap().matches(&p),
            valid
        );
    }
    let mut request = update(2, 255, 0, &[]);
    request[14] = 1;
    assert!(datagram(&request).parsed.problem.is_some());
    request[2] = 0x80;
    assert!(datagram(&request)
        .parsed
        .problem
        .unwrap()
        .contains("address length"));
}

fn message(id: u16, response: bool, rcode: u16) -> Vec<u8> {
    let mut b = vec![0; 12];
    b[..2].copy_from_slice(&id.to_be_bytes());
    b[2] = u8::from(response) << 7;
    b[3] = (rcode & 15) as u8;
    if rcode > 15 {
        b[11] = 1;
        b.extend_from_slice(&[0, 0, 41, 4, 208, (rcode >> 4) as u8, 0, 128, 0, 0, 0]);
    }
    b
}

#[test]
fn opt_extension_is_twelve_bits_and_malformed_options_never_mean_success() {
    for code in [16, 23, 256, 4095] {
        let p = datagram(&message(55, true, code));
        assert_eq!(p.parsed.dns[0].rcode, code);
        assert!(DisplayFilter::parse(&format!("dns.rcode == {code}"))
            .unwrap()
            .matches(&p));
        assert!(!p.parsed.info.contains("NOERROR"));
        assert!(p.parsed.info.contains(&format!("RCODE {code}")));
        assert!(p.parsed.info.contains("answers=0"));
    }
    let mut duplicate = message(5, true, 16);
    duplicate[11] = 2;
    duplicate.extend_from_within(12..);
    assert!(datagram(&duplicate)
        .parsed
        .problem
        .unwrap()
        .contains("duplicate"));
    let mut broken = message(5, true, 16);
    broken[22] = 4;
    broken.extend_from_slice(&[0, 10, 0, 1]);
    assert!(datagram(&broken).parsed.dns.is_empty());
    assert!(DisplayFilter::parse("dns.rcode == 4096").is_err());
}

fn frame(ts: u64, reverse: bool, seq: u32, messages: &[Vec<u8>]) -> Frame {
    let mut b = vec![0; 40];
    b[0] = 0x45;
    b[9] = 6;
    b[15] = if reverse { 2 } else { 1 };
    b[19] = if reverse { 1 } else { 2 };
    b[21] = if reverse { 53 } else { 80 };
    b[23] = if reverse { 80 } else { 53 };
    b[24..28].copy_from_slice(&seq.to_be_bytes());
    b[32] = 0x50;
    b[34] = 1;
    for m in messages {
        b.extend_from_slice(&(m.len() as u16).to_be_bytes());
        b.extend_from_slice(m);
    }
    let len = b.len();
    b[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    Frame {
        ts_ns: ts,
        linktype: 101,
        original_len: len as u32,
        data: b.into(),
        iface: "test".into(),
        ..Frame::default()
    }
}

fn question(response: bool, label: u8, opcode: u8, ty: u8, class: u8) -> Vec<u8> {
    let mut b = message(7, response, 0);
    b[2] |= opcode << 3;
    b[5] = 1;
    b.extend_from_slice(&[1, label, 0, 0, ty, 0, class]);
    b
}

fn add_answer(b: &mut Vec<u8>, ty: u16, class: u16, data: &[u8]) -> usize {
    let count = u16be(b, 6) + 1;
    b[6..8].copy_from_slice(&count.to_be_bytes());
    b.extend_from_slice(&[0xc0, 12]);
    b.extend_from_slice(&ty.to_be_bytes());
    b.extend_from_slice(&class.to_be_bytes());
    b.extend_from_slice(&60u32.to_be_bytes());
    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
    let start = b.len();
    b.extend_from_slice(data);
    start
}

fn detail<'a>(b: &'a [u8], label: &'static str) -> Parser<'a, true> {
    let mut parser = Parser::<true> {
        data: b,
        p: Parsed {
            payload: 0..b.len(),
            ..Parsed::default()
        },
        layers: Vec::new(),
        level: AnalysisLevel::Standard,
    };
    parser.dns(label, false);
    for field in &parser.layers[0].fields {
        assert!(b.get(field.range.clone()).is_some(), "{}", field.name);
    }
    parser
}

#[test]
fn rdata_names_use_encoded_spans_and_soa_numbers_follow_both_names() {
    let mut b = question(true, b'x', 0, 6, 1);
    let mut soa = vec![2, b'n', b's', 0xc0, 12, 0xc0, 12];
    for value in [u32::MAX, 3600, 600, 86400, 60] {
        soa.extend_from_slice(&value.to_be_bytes());
    }
    let start = add_answer(&mut b, 6, 1, &soa);
    let mx = add_answer(&mut b, 15, 1, &[0, 7, 0xc0, start as u8]);
    for ty in [2, 5, 12] {
        add_answer(&mut b, ty, 1, &[0xc0, start as u8]);
    }
    let p = detail(&b, "DNS");
    assert!(p.p.problem.is_none());
    let field = |name: &str| p.layers[0].fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(field("SOA primary name server").range, start..start + 5);
    assert_eq!(field("SOA responsible mailbox").range, start + 5..start + 7);
    assert_eq!(field("SOA serial").value, "4294967295");
    assert_eq!(field("SOA minimum (s)").value, "60");
    assert_eq!(field("MX preference").value, "7");
    assert_eq!(field("Mail exchange").range, mx + 2..mx + 4);
    for name in [
        "Mail exchange",
        "Name server",
        "Canonical name",
        "Pointer domain name",
    ] {
        assert_eq!(field(name).value, "ns.x");
    }
}

#[test]
fn bad_rdata_does_not_borrow_from_the_next_record_or_publish_success() {
    for (ty, value) in [
        (5, &[0xc0][..]),
        (2, &[0xc0, 12, 0]),
        (15, &[0, 1]),
        (6, &[0; 21]),
        (6, &[0; 23]),
        (16, &[]),
        (16, &[1, b'x', 2, b'y']),
        (28, &[0; 15]),
        (257, &[0, 2, b'a']),
        (257, &[0, 1, b'-']),
        (52, &[3, 1, 1, 0]),
        (52, &[3, 1, 2, 0]),
    ] {
        let mut b = question(true, b'x', 0, 1, 1);
        add_answer(&mut b, 1, 1, &[192, 0, 2, 7]);
        let start = add_answer(&mut b, ty, 1, value);
        let end = b.len();
        add_answer(&mut b, 1, 1, &[192, 0, 2, 8]);
        let p = detail(&b, "DNS");
        let summary = datagram(&b).parsed;
        assert_eq!(summary.problem, p.p.problem);
        assert!(summary.dns.is_empty() && p.p.dns.is_empty(), "type {ty}");
        let fields = &p.layers[0].fields;
        let problem = fields.iter().find(|f| f.name == "Problem").unwrap();
        assert!(problem.range.start >= start && problem.range.end <= end);
        assert!(fields.iter().any(|f| f.value == "192.0.2.7"));
        assert!(!fields.iter().any(|f| f.value == "192.0.2.8"));
    }
}

#[test]
fn srv_compression_and_cache_flush_are_specific_to_mdns() {
    let mut b = question(true, b'x', 0, 33, 1);
    add_answer(&mut b, 33, 1, &[0, 2, 0, 9, 1, 187, 1, b'y', 0xc0, 12]);
    assert!(datagram(&b).parsed.problem.is_some());
    add_answer(&mut b, 1, 0x8001, &[192, 0, 2, 3]);
    let p = detail(&b, "mDNS");
    assert!(p.p.problem.is_none());
    for (name, value) in [
        ("SRV port", "443"),
        ("SRV target", "y.x"),
        ("Cache flush", "true"),
        ("IPv4 address", "192.0.2.3"),
    ] {
        assert!(p.layers[0]
            .fields
            .iter()
            .any(|f| f.name == name && f.value == value));
    }
}

#[test]
fn update_deletions_take_address_format_from_zone_not_none() {
    let mut b = update(2, 254, 0, &[192, 0, 2, 4]);
    for response in [0, 128] {
        b[2] = 0x28 | response;
        let p = detail(&b, "DNS");
        assert!(p.layers[0]
            .fields
            .iter()
            .any(|f| f.name == "IPv4 address" && f.value == "192.0.2.4"));
    }
    b[16] = 3;
    let p = detail(&b, "DNS");
    assert!(p.p.problem.is_none());
    assert!(p.layers[0].fields.iter().all(|f| f.name != "IPv4 address"));
}

#[test]
fn modern_record_values_keep_individual_wire_ranges() {
    let mut b = question(true, b'x', 0, 65, 1);
    add_answer(&mut b, 16, 1, b"\x03one\0\x03two");
    add_answer(&mut b, 257, 1, b"\x80\x05issueca.example");
    let mut tlsa = vec![3, 1, 1];
    tlsa.extend_from_slice(&[0xaa; 32]);
    let tls = add_answer(&mut b, 52, 1, &tlsa);
    add_answer(
        &mut b,
        65,
        1,
        &[
            0, 1, 0, 0, 0, 0, 4, 0, 1, 0, 3, 0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3', 0, 2, 0, 0,
            0, 3, 0, 2, 1, 187, 0, 4, 0, 4, 192, 0, 2, 5,
        ],
    );
    let p = detail(&b, "DNS");
    assert!(p.p.problem.is_none());
    let fields = &p.layers[0].fields;
    let values = |name: &str| {
        fields
            .iter()
            .filter(|f| f.name == name)
            .map(|f| f.value.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(values("TXT string"), ["one", "", "two"]);
    assert_eq!(values("CAA issuer critical"), ["true"]);
    assert_eq!(values("CAA tag"), ["issue"]);
    assert_eq!(values("CAA value"), ["ca.example"]);
    assert_eq!(
        fields
            .iter()
            .find(|f| f.name == "TLSA association data")
            .unwrap()
            .range,
        tls + 3..tls + 35
    );
    assert_eq!(values("SVCB ALPN"), ["h2", "h3"]);
    assert_eq!(values("SVCB port"), ["443"]);
    assert_eq!(values("SVCB IPv4 hint"), ["192.0.2.5"]);
}

#[test]
fn svcb_rejects_compression_and_invalid_service_parameters() {
    for data in [
        &[0, 1, 0xc0, 12][..],
        &[0, 1, 0, 0, 3, 0, 2, 0],
        &[0, 1, 0, 0, 3, 0, 2, 0, 80, 0, 3, 0, 2, 0, 81],
        &[0, 1, 0, 0, 0, 0, 2, 0, 1],
        &[0, 1, 0, 0, 1, 0, 1, 0],
        &[0, 1, 0, 0, 2, 0, 0],
        &[0, 1, 0, 0, 4, 0, 1, 0],
    ] {
        let mut b = question(true, b'x', 0, 64, 1);
        add_answer(&mut b, 64, 1, data);
        assert!(
            datagram(&b).parsed.problem.unwrap().contains("SVCB"),
            "{data:?}"
        );
    }
}

#[test]
fn detail_limit_preserves_validation_of_later_records() {
    let mut b = question(true, b'x', 0, 16, 1);
    add_answer(&mut b, 16, 1, &[0; MAX_DISPLAY_FIELDS * 2]);
    let p = detail(&b, "DNS");
    assert_eq!(p.p.dns.len(), 1);
    let fields = &p.layers[0].fields;
    assert!(fields.len() <= MAX_DISPLAY_FIELDS + 2);
    assert!(fields.iter().any(|f| f.name == "DNS display limit"));
    add_answer(&mut b, 16, 1, &[4, 1]);
    let p = detail(&b, "DNS");
    assert!(p.p.problem.unwrap().contains("TXT"));
    assert!(p.layers[0].fields.iter().any(|f| f.name == "Problem"));
    assert!(datagram(&b).parsed.dns.is_empty());
}

#[test]
fn delayed_duplicates_and_id_reuse_match_normalized_question_and_opcode() {
    for mode in [AnalysisLevel::Standard, AnalysisLevel::Deep] {
        let mut analyzer = flow::Analyzer::new(8, mode);
        let mut next = [1, 1];
        let mut deliver = |time, reverse, m: Vec<u8>| {
            let seq = &mut next[usize::from(reverse)];
            let length = m.len() as u32 + 2;
            let mut f = frame(time, reverse, *seq, &[m]);
            f.id = time;
            *seq += length;
            analyzer.process(f, &[]).analysis.dns_ns
        };
        deliver(1, false, question(false, b'a', 0, 1, 1));
        assert_eq!(deliver(2, true, question(true, b'A', 0, 1, 1)), Some(1));
        deliver(3, false, question(false, b'b', 0, 1, 1));
        for (time, m) in [
            (4, question(true, b'a', 0, 1, 1)),
            (5, question(true, b'b', 2, 1, 1)),
            (6, question(true, b'b', 0, 28, 1)),
            (7, question(true, b'b', 0, 1, 3)),
            (8, message(7, true, 0)),
        ] {
            assert_eq!(deliver(time, true, m), None);
        }
        assert_eq!(deliver(10, true, question(true, b'B', 0, 1, 1)), Some(7));
        deliver(11, false, question(false, b'a', 0, 1, 1));
        deliver(12, false, question(false, b'B', 0, 28, 1));
        assert_eq!(deliver(13, true, question(true, b'b', 0, 28, 1)), Some(1));
        assert_eq!(deliver(14, true, question(true, b'a', 0, 1, 1)), Some(3));
        assert_eq!(analyzer.snapshot(0, 0).counters.dns_latency.samples, 4);
    }
}

#[test]
fn compressed_question_sections_match_expanded_names_but_not_a_different_second_question() {
    let mut query = question(false, b'a', 0, 1, 1);
    query[5] = 2;
    query.extend_from_slice(&[1, b'B', 1, b'a', 0, 0, 28, 0, 1]);
    let mut answer = question(true, b'A', 0, 1, 1);
    answer[5] = 2;
    answer.extend_from_slice(&[1, b'b', 0xc0, 12, 0, 28, 0, 1]);
    let key = |b: &[u8]| datagram(b).parsed.dns[0].question_key.unwrap();
    assert_eq!(key(&query), key(&answer));
    answer[18] = b'c';
    assert_ne!(key(&query), key(&answer));
}

#[test]
fn reversed_dns_ids_have_separate_timings_in_stats_filters_and_random_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dns.pcapng");
    let mut w = Recording::create(&path, &[], 0, 0).unwrap();
    for f in [
        frame(20, false, 1, &[message(1, false, 0), message(2, false, 0)]),
        frame(30, false, 29, &[message(3, false, 0)]),
        frame(70, true, 1, &[message(3, true, 0), message(1, true, 16)]),
        frame(80, true, 40, &[message(2, true, 3)]),
    ] {
        w.write(&f).unwrap();
    }
    w.finish().unwrap();
    for level in [AnalysisLevel::Standard, AnalysisLevel::Deep] {
        let mut file = Offline::open(&path, vec![], level).unwrap();
        while file.loading() {
            file.step(|_| {}).unwrap();
        }
        let stats = file.snapshot(10);
        let c = stats.counters;
        assert_eq!((c.dns_queries, c.dns_responses, c.dns_errors), (3, 3, 2));
        assert_eq!(
            (c.dns_latency.samples, c.dns_latency.mean_ns()),
            (3, Some(50))
        );
        assert_eq!(stats.flows[0].activity.dns_latency.samples, 3);
        assert_eq!(file.packet(4).unwrap().parsed.dns[0].response_ns, Some(60));
        let p = file.packet(3).unwrap();
        assert_eq!(p.parsed.dns[1].response_ns, Some(50));
        assert!(p.parsed.info.contains("BADVERS"));
        assert!(flow::expert(&p).unwrap().contains("RCODE 16"));
        assert!(DisplayFilter::parse(
            "dns.id == 1 and dns.rcode == 16 and dns.time == 0.000000050"
        )
        .unwrap()
        .matches(&p));
        assert!(!DisplayFilter::parse("dns.id != 1 or dns.rcode != 0")
            .unwrap()
            .matches(&p));
        let fields = layers(&p)
            .into_iter()
            .flat_map(|l| l.fields)
            .filter(|f| f.name == "DNS response time (ns)")
            .map(|f| f.value)
            .collect::<Vec<_>>();
        assert_eq!(fields, ["40", "50"]);
        assert!(DisplayFilter::parse("dns.id == 2")
            .unwrap()
            .matches(&file.packet(1).unwrap()));
    }
}

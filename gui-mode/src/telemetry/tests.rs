use super::*;
use crate::Query;
use pktbite::model::Protocol;

fn packet(id: u64, sec: u64, session: u64, len: u32) -> Packet {
    let mut p = Packet::default();
    p.frame.id = id;
    p.frame.ts_ns = sec * SECOND;
    p.frame.original_len = len;
    p.analysis.session = session;
    p.parsed.src = Some([10, 0, 0, 1].into());
    p.parsed.dst = Some([192, 0, 2, session as u8].into());
    p.parsed.src_port = Some(44000);
    p.parsed.dst_port = Some(443);
    p.parsed.protocol = Protocol::Tcp;
    p
}

#[test]
fn signal_drills_match_the_correct_session_and_inclusive_bin() {
    let mut data = Vec::new();
    for t in 100..=106 {
        let mut slow = packet(data.len() as u64 + 1, t, 1, 100);
        slow.analysis.rtt_ns = Some(if t == 105 { 90_000_000 } else { 10_000_000 });
        data.push(slow);
        let mut steady = packet(data.len() as u64 + 1, t, 2, 200);
        steady.analysis.rtt_ns = Some(200_000_000);
        data.push(steady);
        if t == 104 {
            for _ in 0..4 {
                let mut p = packet(data.len() as u64 + 1, t, 3, 700);
                p.frame.ts_ns += SECOND - 1;
                p.analysis.retransmission = true;
                data.push(p);
            }
        }
    }
    let mut ledger = Ledger::default();
    for p in &data {
        ledger.add(p);
    }
    let report = Report::build(&Arc::new(ledger), 300);
    for (title, second, session, count) in [
        ("Traffic spike", 104, 3, 4),
        ("RTT increase", 105, 1, 1),
        ("Retry burst", 104, 3, 4),
        ("New endpoint", 104, 3, 4),
    ] {
        let s = report.signals.iter().find(|s| s.title == title).unwrap();
        assert_eq!((s.range, s.packets), (span(second, second), count));
        let mut q = Query::default();
        q.narrow(Scope::Time(s.range.0, s.range.1), None);
        q.narrow(s.scope.clone().unwrap(), None);
        let found: Vec<_> = data
            .iter()
            .filter(|p| q.matches(p))
            .map(|p| p.analysis.session)
            .collect();
        assert_eq!(found, vec![session; count as usize], "{title}");
    }
}

#[test]
fn wrapped_focus_merges_both_sides_without_guessing_direction() {
    let mut ledger = Ledger::default();
    for (i, (sec, dir)) in [
        (119, Direction::Inbound),
        (120, Direction::Outbound),
        (142, Direction::Unknown),
        (178, Direction::Local),
    ]
    .into_iter()
    .enumerate()
    {
        let mut p = packet(i as u64 + 1, sec, 1, (i as u32 + 1) * 100);
        p.frame.direction = dir;
        if dir == Direction::Inbound {
            std::mem::swap(&mut p.parsed.src, &mut p.parsed.dst);
            std::mem::swap(&mut p.parsed.src_port, &mut p.parsed.dst_port);
        }
        ledger.add(&p);
    }
    let report = Report::build(&Arc::new(ledger), 60);
    assert_eq!(report.bins.len(), 60);
    assert_eq!(report.range, span(119, 178));
    let d = report.detail(&[span(178, 178), span(119, 120)]);
    assert_eq!(
        (
            d.totals.bytes,
            d.totals.inbound,
            d.totals.outbound,
            d.totals.local,
            d.totals.unknown
        ),
        (700, 100, 200, 400, 0)
    );
    assert_eq!(d.top_ip, Some([10, 0, 0, 1].into()));
    assert_eq!((d.sessions, d.service), (1, Some("HTTPS")));
    let series = &report.flows[0];
    let c = report.connection(&series.key, series.session).unwrap();
    assert_eq!((c.totals.unknown, c.totals.packets), (300, 4));
    assert_eq!(series.samples.iter().sum::<u64>(), c.totals.bytes);
    assert!(report.connection(&series.key, 99).is_none());
}

#[test]
fn partial_and_expired_counts_update_while_frozen_without_dropping_statistics() {
    let mut live = Arc::new(Ledger::default());
    let mut filtered = live.filtered();
    for id in 1..=15_000 {
        let p = packet(id, 500 + id / 500, 1, 90);
        Arc::make_mut(&mut live).add(&p);
        if id % 2 == 0 {
            filtered.add(&p);
        }
    }
    let frozen = Report::build(&Arc::new(filtered), 60);
    let range = span(500, 502);
    assert_eq!(frozen.availability(range), Availability::Full);
    Arc::make_mut(&mut live).add(&packet(15_001, 531, 1, 90));
    live.retain_from(1001);
    assert_eq!(frozen.availability(range), Availability::Partial);
    live.retain_from(5002);
    assert_eq!(frozen.availability(range), Availability::Expired);
    assert_eq!(frozen.detail(&[range]).totals.packets, 749);
    assert_eq!(frozen.totals.packets, 7500);
    assert_eq!(Report::build(&live, 60).totals.packets, 15_001);
}

#[test]
fn hour_and_previous_window_are_separate_and_bounded() {
    let mut ledger = Ledger::default();
    for sec in 0..(2 * HOUR + 100) {
        ledger.add(&packet(sec + 1, sec, 1, if sec < 3700 { 100 } else { 200 }));
    }
    assert_eq!(ledger.ticks.len(), (2 * HOUR) as usize);
    let ledger = Arc::new(ledger);
    for seconds in [60, 300, 900, 3600] {
        let r = Report::build(&ledger, seconds);
        assert_eq!(r.totals.bytes, seconds * 200);
        assert!(r.bins.len() <= 150);
        assert_eq!(r.flows[0].samples.iter().sum::<u64>(), r.totals.bytes);
        assert_eq!(r.previous_range().unwrap().1 + 1, r.range.0);
    }
    let r = Report::build(&ledger, HOUR);
    assert_eq!(r.previous.unwrap().bytes, 360_000);
    assert_eq!(r.totals.packets, 3600);
}

#[test]
fn idle_seconds_missing_times_out_of_order_and_max_timestamp() {
    let mut l = Ledger::default();
    let mut p = packet(1, 0, 1, 700);
    p.frame.timestamp_missing = true;
    l.add(&p);
    assert!(Report::build(&Arc::new(l.clone()), 60).bins.is_empty());
    l.add(&packet(2, 6, 1, 200));
    l.add(&packet(3, 0, 1, 100));
    let r = Report::build(&Arc::new(l.clone()), 60);
    assert_eq!(
        (r.bins[0].totals.bytes, r.bins.len(), r.untimed),
        (100, 7, 1)
    );
    assert!(r.previous.is_none());
    l.advance(68);
    let idle = Report::build(&Arc::new(l.clone()), 60);
    assert_eq!(idle.totals.packets, 0);
    assert_eq!(idle.bins.len(), 60);
    p.frame.timestamp_missing = false;
    p.frame.ts_ns = u64::MAX;
    l.add(&p);
    l.add(&packet(4, 1, 1, 1));
    assert_eq!(l.ticks.len(), 1);
    let r = Report::build(&Arc::new(l), 60);
    assert_eq!((r.range.1, r.totals.bytes), (u64::MAX, 700));
}

#[test]
fn ranking_limits_do_not_change_packet_totals_or_weighted_latency() {
    let mut l = Ledger::default();
    for id in 1..=300 {
        let mut p = packet(
            id,
            100 + u64::from(id > 298),
            id,
            if id == 280 { 10000 } else { 50 },
        );
        p.analysis.rtt_ns = Some(if id > 298 { 100_000_000 } else { 5_000_000 });
        l.add(&p);
    }
    let r = Report::build(&Arc::new(l), 60);
    assert!(r.partial);
    assert_eq!(r.flows.len(), 30);
    assert_eq!(r.flows[0].session, 280);
    assert_eq!(r.totals.p95_ms, Some(5.));
    assert_eq!(r.totals.packets, 300);
    assert_eq!(r.mix, [("HTTPS", 24_950)]);
    assert_eq!(r.protocols, [("TCP", 24_950)]);
    assert_eq!(r.detail(&[r.range]).protocol, Some("TCP"));
}

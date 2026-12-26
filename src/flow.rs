//! Passive analysis. Totals cover the complete capture, even after a tuple,
//! endpoint, interface or finding leaves its bounded working set.
mod applications;
mod datagrams;
mod fragments;
mod segments;
mod table;
mod tcp;
#[cfg(test)]
mod tests;

use crate::{extension::Publisher, model::*};
use std::collections::VecDeque;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;
use table::Table;
use tcp::Connection;

const SECOND: u64 = 1_000_000_000;
const HISTORY: usize = 60;
const RATE_SLICES: usize = 100;
const DNS_PENDING: usize = 32;
const DNS_TIMEOUT: u64 = 30 * SECOND;

#[derive(Clone, Copy, Debug, Default)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
}

impl Traffic {
    fn add(&mut self, bytes: u64) {
        self.merge(Self { packets: 1, bytes });
    }

    fn merge(&mut self, other: Self) {
        self.packets += other.packets;
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Directions {
    pub inbound: Traffic,
    pub outbound: Traffic,
    pub local: Traffic,
    pub unknown: Traffic,
}

impl Directions {
    fn add(&mut self, direction: Direction, bytes: u64) {
        match direction {
            Direction::Inbound => &mut self.inbound,
            Direction::Outbound => &mut self.outbound,
            Direction::Local => &mut self.local,
            Direction::Unknown => &mut self.unknown,
        }
        .add(bytes);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Latency {
    pub samples: u64,
    pub min_ns: u64,
    pub max_ns: u64,
    pub last_ns: u64,
    sum_ns: u128,
}

impl Latency {
    fn add(&mut self, ns: Option<u64>) {
        if let Some(ns) = ns {
            self.min_ns = if self.samples == 0 {
                ns
            } else {
                self.min_ns.min(ns)
            };
            self.max_ns = self.max_ns.max(ns);
            self.last_ns = ns;
            self.samples += 1;
            self.sum_ns += u128::from(ns);
        }
    }

    pub fn mean_ns(self) -> Option<u64> {
        self.sum_ns
            .checked_div(u128::from(self.samples))
            .map(|n| n as u64)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub untimed: u64,
    pub sessions: u64,
    pub tcp_packets: u64,
    pub retransmissions: u64,
    pub out_of_order: u64,
    pub duplicate_acks: u64,
    pub zero_windows: u64,
    pub resets: u64,
    pub rtt: Latency,
    pub dns_queries: u64,
    pub dns_responses: u64,
    pub dns_errors: u64,
    pub dns_latency: Latency,
    pub problems: u64,
    pub truncated: u64,
    pub suspect_checksums: u64,
    pub ip_reassembled: u64,
    pub tcp_reassembled: u64,
    pub findings: u64,
}

impl Counters {
    fn observe(&mut self, p: &Packet, finding: Finding, warning: bool) {
        let a = p.analysis;
        self.untimed += u64::from(p.frame.timestamp_missing);
        self.sessions += u64::from(a.session != 0 && a.session == p.frame.id);
        self.tcp_packets +=
            u64::from(p.parsed.protocol == Protocol::Tcp && fragments::transport_ready(p));
        self.retransmissions += u64::from(a.retransmission);
        self.out_of_order += u64::from(a.out_of_order);
        self.duplicate_acks += u64::from(a.duplicate_ack);
        self.zero_windows += u64::from(a.zero_window);
        self.resets += u64::from(finding.reset);
        self.rtt.add(a.rtt_ns);
        for dns in &p.parsed.dns {
            self.dns_queries += u64::from(!dns.response);
            self.dns_responses += u64::from(dns.response);
            self.dns_errors += u64::from(dns.response && dns.rcode != 0);
            self.dns_latency.add(dns.response_ns);
        }
        self.problems += u64::from(finding.problem);
        self.truncated += u64::from(finding.truncated);
        self.suspect_checksums += u64::from(finding.checksum);
        self.ip_reassembled += u64::from(p.parsed.datagram().is_some());
        self.tcp_reassembled += u64::from(p.tcp_reassembled_from().is_some());
        self.findings += u64::from(warning);
    }
}

// No payload, formatted strings, or packet references are kept for the expert log.
#[derive(Clone, Copy)]
pub struct Finding {
    pub id: u64,
    problem: bool,
    truncated: bool,
    checksum: bool,
    reset: bool,
    retransmission: bool,
    out_of_order: bool,
    duplicate_ack: bool,
    zero_window: bool,
    rcode: u16,
}

impl Finding {
    pub fn for_packet(p: &Packet) -> Option<Self> {
        let finding = Self::new(p);
        finding.any().then_some(finding)
    }

    fn new(p: &Packet) -> Self {
        Self {
            id: p.frame.id,
            problem: p.parsed.problem.is_some(),
            truncated: p.frame.data.len() < p.frame.original_len as usize,
            checksum: p.parsed.suspect_checksum(),
            reset: fragments::transport_ready(p)
                && p.parsed.tcp_flags().is_some_and(|flags| flags & 4 != 0),
            retransmission: p.analysis.retransmission,
            out_of_order: p.analysis.out_of_order,
            duplicate_ack: p.analysis.duplicate_ack,
            zero_window: p.analysis.zero_window,
            rcode: p
                .parsed
                .dns
                .iter()
                .find(|d| d.response && d.rcode != 0)
                .map_or(0, |d| d.rcode),
        }
    }

    fn any(self) -> bool {
        self.problem
            || self.truncated
            || self.checksum
            || self.reset
            || self.retransmission
            || self.out_of_order
            || self.duplicate_ack
            || self.zero_window
            || self.rcode != 0
    }

    pub fn summary(self) -> String {
        self.describe(None)
    }

    fn describe(self, detail: Option<&str>) -> String {
        let mut text = String::new();
        for (show, reason) in [
            (self.problem, detail.unwrap_or("Dissection warning")),
            (self.truncated, "Capture truncated"),
            (self.checksum, "Suspect checksum (possible offload)"),
            (self.reset, "TCP reset"),
            (self.retransmission, "Suspected TCP retransmission"),
            (self.out_of_order, "TCP out-of-order segment"),
            (self.duplicate_ack, "TCP duplicate ACK"),
            (self.zero_window, "TCP zero window"),
        ] {
            if show {
                if !text.is_empty() {
                    text.push_str("; ");
                }
                text.push_str(reason);
            }
        }
        if self.rcode != 0 {
            if !text.is_empty() {
                text.push_str("; ");
            }
            let _ = write!(text, "DNS error (RCODE {})", self.rcode);
        }
        text
    }
}

pub fn expert(p: &Packet) -> Option<String> {
    Finding::for_packet(p).map(|f| f.describe(p.parsed.problem.as_deref()))
}

#[derive(Clone, Copy, Default)]
pub struct Activity {
    pub total: Traffic,
    /// A to B for tuples, sent by this IP for endpoints.
    pub tx: Traffic,
    pub rx: Traffic,
    pub rtt: Latency,
    pub dns_latency: Latency,
    pub findings: u64,
    pub last_id: u64,
}

impl Activity {
    fn add(&mut self, p: &Packet, traffic: Traffic, tx: bool, rx: bool, findings: u64) {
        self.total.merge(traffic);
        if tx {
            self.tx.merge(traffic);
        }
        if rx {
            self.rx.merge(traffic);
        }
        self.rtt.add(p.analysis.rtt_ns);
        for dns in &p.parsed.dns {
            self.dns_latency.add(dns.response_ns);
        }
        self.findings += findings;
        self.last_id = p.frame.id;
    }
}

#[derive(Clone)]
pub struct Conversation {
    pub key: FlowKey,
    pub session: u64,
    pub activity: Activity,
}

#[derive(Clone)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub activity: Activity,
}

#[derive(Clone, Copy, Default)]
pub struct InterfaceStats {
    pub if_index: Option<u32>,
    pub pps: u64,
    pub bps: u64,
    pub untimed: u64,
    pub total: Traffic,
    pub directions: Directions,
    pub last_id: u64,
}

#[derive(Default)]
struct Interface {
    stats: InterfaceStats,
    slices: Option<Box<[Bin; RATE_SLICES]>>,
}

impl Interface {
    fn snapshot(&self, if_index: Option<u32>, tick: u64) -> InterfaceStats {
        let rate = self
            .slices
            .as_deref()
            .map_or_else(Traffic::default, |bins| Bin::rate(bins, tick));
        InterfaceStats {
            if_index,
            pps: rate.packets,
            bps: rate.bytes.saturating_mul(8),
            ..self.stats
        }
    }
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub level: AnalysisLevel,
    pub first_timestamp: Option<u64>,
    pub pps: u64,
    pub bps: u64,
    pub total: Traffic,
    pub directions: Directions,
    pub counters: Counters,
    /// One-second bins oldest first, including the current partial second.
    pub history: Vec<Traffic>,
    pub flow_count: usize,
    pub endpoint_count: usize,
    pub interface_count: usize,
    pub flow_evictions: u64,
    pub endpoint_evictions: u64,
    pub interface_evictions: u64,
    pub flows: Vec<Conversation>,
    pub endpoints: Vec<Endpoint>,
    pub interfaces: Vec<(Arc<str>, InterfaceStats)>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Copy, Default)]
struct Bin {
    tick: u64,
    traffic: Traffic,
}

impl Bin {
    fn rate(bins: &[Bin; RATE_SLICES], tick: u64) -> Traffic {
        let mut rate = Traffic::default();
        for bin in bins {
            if tick - bin.tick < RATE_SLICES as u64 {
                rate.packets += bin.traffic.packets;
                rate.bytes = rate.bytes.saturating_add(bin.traffic.bytes);
            }
        }
        rate
    }

    fn record(bins: &mut [Bin], tick: u64, bytes: u64) {
        let index = (tick % bins.len() as u64) as usize;
        let slot = &mut bins[index];
        if slot.tick > tick {
            return;
        }
        if slot.tick != tick {
            *slot = Self {
                tick,
                traffic: Traffic::default(),
            };
        }
        slot.traffic.add(bytes);
    }
}

struct Query {
    id: u16,
    opcode: u8,
    question_key: Option<std::num::NonZeroU64>,
    side: usize,
    ts: u64,
    repeated: bool,
}

#[derive(Default)]
struct Flow {
    activity: Activity,
    session_activity: Option<Box<Activity>>,
    session: u64,
    last_ts: Option<u64>,
    tcp: Option<Box<Connection>>,
    queries: VecDeque<Query>,
}

impl Flow {
    fn analyze(
        &mut self,
        p: &mut Packet,
        side: usize,
        applications: Option<&mut applications::Applications>,
    ) {
        let parsed = &p.parsed;
        if parsed.src_port.is_none() || parsed.dst_port.is_none() {
            return;
        }
        let timeout = match parsed.protocol {
            Protocol::Tcp => 300 * SECOND,
            Protocol::Udp => 60 * SECOND,
            _ => return,
        };
        let now = p.frame.timestamp();
        let header = tcp::Header::from_parsed(parsed);
        if self.session == 0
            || now
                .zip(self.last_ts)
                .is_some_and(|(t, last)| t.saturating_sub(last) >= timeout)
            || self
                .tcp
                .as_ref()
                .zip(header)
                .is_some_and(|(conn, t)| conn.reused(side, t))
        {
            self.session = p.frame.id;
            self.session_activity = None;
            self.tcp = None;
            self.queries.clear();
            self.last_ts = now;
        }
        self.last_ts = self.last_ts.max(now);
        p.analysis.session = self.session;
        if let Some(header) = header {
            self.tcp
                .get_or_insert_with(Box::default)
                .observe(side, header, now, &mut p.analysis);
            if let Some(applications) = applications {
                applications.observe(p, side);
            }
        }
        for d in &mut p.parsed.dns {
            d.response_ns = self.dns(side, *d, now);
            p.analysis.dns_ns = p.analysis.dns_ns.or(d.response_ns);
        }
    }

    fn dns(&mut self, side: usize, d: DnsMeta, now: Option<u64>) -> Option<u64> {
        let sender = if d.response { 1 - side } else { side };
        if let Some(t) = now {
            self.queries
                .retain(|q| t.saturating_sub(q.ts) <= DNS_TIMEOUT);
        }
        // A late duplicate must not consume a newer question that reused the
        // transaction ID. Questionless traffic only matches its own cohort.
        let index = self.queries.iter().position(|q| {
            q.id == d.id
                && q.side == sender
                && q.opcode == d.opcode
                && q.question_key == d.question_key
        });
        // An untimed reply consumes the outstanding query. An untimed retry
        // also invalidates it; neither establishes a new timing reference.
        if d.response || now.is_none() {
            let q = self.queries.remove(index?)?;
            let now = now?;
            return now
                .checked_sub(q.ts)
                .filter(|&elapsed| !q.repeated && elapsed <= DNS_TIMEOUT);
        }
        let now = now?;
        if let Some(i) = index {
            self.queries.remove(i);
        } else if self.queries.len() == DNS_PENDING {
            self.queries.pop_front();
        }
        self.queries.push_back(Query {
            id: d.id,
            opcode: d.opcode,
            question_key: d.question_key,
            side,
            ts: now,
            repeated: index.is_some(),
        });
        None
    }
}

pub struct Analyzer {
    events: Option<Publisher>,
    level: AnalysisLevel,
    first_timestamp: Option<u64>,
    latest: u64,
    total: Traffic,
    directions: Directions,
    counters: Counters,
    flows: Table<FlowKey, Flow>,
    fragments: fragments::Fragments,
    applications: Option<applications::Applications>,
    endpoints: Table<IpAddr, Activity>,
    interfaces: Table<(Arc<str>, Option<u32>), Interface>,
    finding_capacity: usize,
    findings: VecDeque<Finding>,
    seconds: [Bin; HISTORY],
    slices: [Bin; RATE_SLICES],
}

impl Drop for Analyzer {
    fn drop(&mut self) {
        self.finish_events(
            None,
            if std::thread::panicking() {
                crate::extension::EndReason::Failed
            } else {
                crate::extension::EndReason::Complete
            },
        );
    }
}

impl Analyzer {
    pub fn new(capacity: usize, level: AnalysisLevel) -> Self {
        Self::configured(capacity, level, None)
    }

    pub fn with_events(capacity: usize, level: AnalysisLevel, events: Publisher) -> Self {
        Self::configured(capacity, level, Some(events))
    }

    pub(crate) fn reset(&mut self, capacity: usize, after_frame: u64) {
        if let Some(feed) = &mut self.events {
            feed.reset(after_frame);
        }
        *self = Self::configured(capacity, self.level, self.events.take());
    }

    pub(crate) fn configured(
        capacity: usize,
        level: AnalysisLevel,
        events: Option<Publisher>,
    ) -> Self {
        Self {
            events,
            level,
            first_timestamp: None,
            latest: 0,
            total: Traffic::default(),
            directions: Directions::default(),
            counters: Counters::default(),
            flows: Table::new(capacity),
            fragments: fragments::Fragments::new(capacity),
            applications: (level == AnalysisLevel::Deep)
                .then(|| applications::Applications::new(capacity)),
            endpoints: Table::new(capacity.saturating_mul(2)),
            interfaces: Table::new(capacity.min(256)),
            finding_capacity: capacity.min(1024),
            findings: VecDeque::new(),
            seconds: [Bin::default(); HISTORY],
            slices: [Bin::default(); RATE_SLICES],
        }
    }

    pub fn level(&self) -> AnalysisLevel {
        self.level
    }

    /// Live, indexed and one-pass export ingestion share the same pipeline.
    pub fn process(&mut self, frame: Frame, local: &[IpAddr]) -> Packet {
        let mut p = crate::parse::decode(frame, self.level);
        crate::function::infer_direction(&mut p, local);
        self.observe(&mut p);
        p
    }

    pub fn observe(&mut self, p: &mut Packet) {
        p.analysis = Analysis::default();
        if self.events.as_ref().is_some_and(Publisher::closed) {
            self.events = None;
        }
        let direction = p.frame.direction;
        let bytes = u64::from(p.frame.original_len).max(p.frame.data.len() as u64);
        self.total.add(bytes);
        self.directions.add(direction, bytes);
        let tick = p.frame.timestamp().map(|now| {
            self.first_timestamp.get_or_insert(now);
            self.latest = self.latest.max(now);
            Bin::record(&mut self.seconds, now / SECOND, bytes);
            let tick = now / (SECOND / RATE_SLICES as u64);
            Bin::record(&mut self.slices, tick, bytes);
            tick
        });
        if let Some(iface) = self
            .interfaces
            .touch(&(p.frame.iface.clone(), p.parsed.if_index))
        {
            iface.stats.total.add(bytes);
            iface.stats.directions.add(direction, bytes);
            iface.stats.last_id = p.frame.id;
            if let Some(tick) = tick {
                let bins = iface
                    .slices
                    .get_or_insert_with(|| Box::new([Bin::default(); RATE_SLICES]));
                Bin::record(&mut bins[..], tick, bytes);
            } else {
                iface.stats.untimed += 1;
            }
        }

        if self.level < AnalysisLevel::Standard {
            self.counters.untimed += u64::from(p.frame.timestamp_missing);
            self.counters.tcp_packets += u64::from(p.parsed.protocol == Protocol::Tcp);
            self.counters.problems += u64::from(p.parsed.problem.is_some());
            self.counters.truncated +=
                u64::from(p.frame.data.len() < p.frame.original_len as usize);
            if let Some(feed) = &mut self.events {
                feed.packet(p, None, None);
            }
            return;
        }
        let frame = Traffic { packets: 1, bytes };
        let ready = if self.level == AnalysisLevel::Deep && p.parsed.fragment.is_some() {
            self.fragments.accept(p, bytes)
        } else {
            Some((frame, 0))
        };
        let current = ready.and_then(|(traffic, prior_findings)| {
            let key = p.flow_key()?;
            let side = usize::from(p.parsed.source() != Some(key.a));
            let flow = self.flows.touch(&key)?;
            flow.analyze(p, side, self.applications.as_mut());
            Some((flow, side, traffic, prior_findings))
        });
        let finding = Finding::new(p);
        let warning = finding.any();
        self.counters.observe(p, finding, warning);
        if warning && self.finding_capacity != 0 {
            if self.findings.len() == self.finding_capacity {
                self.findings.pop_front();
            }
            self.findings.push_back(finding);
        }
        let mut session = None;
        if let Some((flow, side, traffic, prior_findings)) = current {
            let findings = prior_findings + u64::from(warning);
            flow.activity
                .add(p, traffic, side == 0, side == 1, findings);
            if p.analysis.session != 0 && self.events.as_ref().is_some_and(Publisher::sessions) {
                let activity = flow.session_activity.get_or_insert_with(Box::default);
                activity.add(p, traffic, side == 0, side == 1, findings);
                session = flow.session_activity.as_deref();
            }
        }
        if let Some(feed) = &mut self.events {
            feed.packet(p, session, warning.then_some(finding));
        }
        let (src, dst) = (p.parsed.src, p.parsed.dst);
        if let Some(a) = src.and_then(|ip| self.endpoints.touch(&ip)) {
            a.add(p, frame, true, src == dst, u64::from(warning));
        }
        if src != dst {
            if let Some(b) = dst.and_then(|ip| self.endpoints.touch(&ip)) {
                b.add(p, frame, false, true, u64::from(warning));
            }
        }
    }

    pub(crate) fn finish_events(
        &mut self,
        snapshot: Option<&Snapshot>,
        reason: crate::extension::EndReason,
    ) {
        let Some(feed) = self.events.take() else {
            return;
        };
        if feed.statistics() && !feed.closed() {
            match snapshot {
                Some(s) => feed.finish(s),
                None => feed.finish(&self.snapshot(0, 0)),
            }
        }
        feed.end(reason);
        // Dropping the sole publisher disconnects only after the final sample.
    }

    pub(crate) fn publish_progress(&self) {
        if self.events.as_ref().is_some_and(Publisher::statistics) {
            self.snapshot(0, 0);
        }
    }

    /// `now_ns` is in capture time. The sliding one-second rate has 10 ms
    /// resolution; gaps cost no extra work and stale ring entries read as zero.
    pub fn snapshot(&self, now_ns: u64, limit: usize) -> Snapshot {
        let now = now_ns.max(self.latest);
        let tick = now / (SECOND / RATE_SLICES as u64);
        let rate = Bin::rate(&self.slices, tick);
        let history = (0..HISTORY as u64)
            .rev()
            .map(|age| {
                let Some(tick) = (now / SECOND).checked_sub(age) else {
                    return Traffic::default();
                };
                let bin = self.seconds[(tick % HISTORY as u64) as usize];
                if bin.tick == tick {
                    bin.traffic
                } else {
                    Traffic::default()
                }
            })
            .collect();
        let result = Snapshot {
            level: self.level,
            first_timestamp: self.first_timestamp,
            pps: rate.packets,
            bps: rate.bytes.saturating_mul(8),
            total: self.total,
            directions: self.directions,
            counters: self.counters,
            history,
            flow_count: self.flows.len(),
            endpoint_count: self.endpoints.len(),
            interface_count: self.interfaces.len(),
            flow_evictions: self.flows.evictions,
            endpoint_evictions: self.endpoints.evictions,
            interface_evictions: self.interfaces.evictions,
            flows: self.flows.top(
                limit,
                |flow| flow.activity.total.bytes,
                |key, flow| Conversation {
                    key: key.clone(),
                    session: flow.session,
                    activity: flow.activity,
                },
            ),
            endpoints: self.endpoints.top(
                limit,
                |a| a.total.bytes,
                |ip, a| Endpoint {
                    ip: *ip,
                    activity: *a,
                },
            ),
            interfaces: self.interfaces.top(
                limit,
                |i| i.stats.total.bytes,
                |(name, index), iface| (name.clone(), iface.snapshot(*index, tick)),
            ),
            findings: self.findings.iter().rev().take(limit).copied().collect(),
        };
        if let Some(feed) = &self.events {
            feed.snapshot(&result);
        }
        result
    }
}

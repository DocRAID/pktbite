//! Packet-free capture-clock history shared by Pulse and Orbit. The worker owns
//! the newest second; published and frozen views share all unchanged seconds.
use crate::{AppView, Scope, Source, View, analytics::service};
use gpui::Context;
use pktbite::model::{Direction, FlowKey, Packet};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub const SECOND: u64 = 1_000_000_000;
const HOUR: u64 = 3600;
const FLOW_LIMIT: usize = 64;
pub type Span = (u64, u64);
type Key = (FlowKey, u64);

fn scaled(mut n: f64, units: &[&str]) -> String {
    let mut i = 0;
    while n >= 1000. && i + 1 < units.len() {
        n /= 1000.;
        i += 1;
    }
    if i == 0 || n >= 1000. || n.fract() < 0.05 {
        format!("{n:.0} {}", units[i])
    } else {
        format!("{n:.1} {}", units[i])
    }
}

pub fn rate(bytes_per_second: f64) -> String {
    scaled(
        bytes_per_second * 8.,
        &["bps", "kbps", "Mbps", "Gbps", "Tbps"],
    )
}

pub fn bytes(n: u64) -> String {
    scaled(n as f64, &["B", "kB", "MB", "GB", "TB"])
}

pub fn packets(n: f64) -> String {
    scaled(n, &["pkt/s", "kpkt/s", "Mpkt/s", "Gpkt/s"])
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Totals {
    pub bytes: u64,
    pub packets: u64,
    pub inbound: u64,
    pub outbound: u64,
    pub local: u64,
    pub unknown: u64,
    pub retries: u64,
    pub p95_ms: Option<f64>,
    pub seconds: f64,
}

impl Totals {
    fn add(&mut self, p: &Packet) {
        let wire = u64::from(p.frame.original_len);
        self.bytes += wire;
        self.packets += 1;
        self.retries += u64::from(p.analysis.retransmission);
        let lane = match p.frame.direction {
            Direction::Inbound => &mut self.inbound,
            Direction::Outbound => &mut self.outbound,
            Direction::Local => &mut self.local,
            Direction::Unknown => &mut self.unknown,
        };
        *lane += wire;
    }

    fn merge(&mut self, other: Self) {
        self.bytes += other.bytes;
        self.packets += other.packets;
        self.inbound += other.inbound;
        self.outbound += other.outbound;
        self.local += other.local;
        self.unknown += other.unknown;
        self.retries += other.retries;
    }
}

// Preserve exact small samples. At high cardinality round to six significant
// binary digits (<= 1.6% error), not an unbounded list of individual RTTs.
#[derive(Default, Clone)]
struct Latency {
    counts: BTreeMap<u64, u64>,
    n: u64,
}

impl Latency {
    fn record(&mut self, ns: u64, n: u64) {
        let ns = if self.counts.len() >= 128 {
            let shift = (64 - ns.leading_zeros()).saturating_sub(6);
            ns.saturating_add((1u64 << shift) / 2) >> shift << shift
        } else {
            ns
        };
        *self.counts.entry(ns).or_default() += n;
        self.n += n;
    }
    fn merge(&mut self, other: &Self) {
        for (&ns, &n) in &other.counts {
            self.record(ns, n);
        }
    }
    fn p95(&self) -> Option<f64> {
        let mut rank = self.n - self.n / 20;
        self.counts.iter().find_map(|(&ns, &n)| {
            rank = rank.saturating_sub(n);
            (rank == 0).then_some(ns as f64 / 1e6)
        })
    }
}

#[derive(Default, Clone)]
struct Reading {
    totals: Totals,
    latency: Latency,
}

impl Reading {
    fn include(&mut self, r: &Self) {
        self.totals.merge(r.totals);
        self.latency.merge(&r.latency);
    }
    fn result(&self, seconds: u64) -> Totals {
        Totals {
            seconds: seconds.max(1) as f64,
            p95_ms: self.latency.p95(),
            ..self.totals
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Volume {
    packets: u64,
    bytes: u64,
    from_a: u64,
    inbound: u64,
    outbound: u64,
    local: u64,
    retries: u64,
    a_first: bool,
    label: &'static str,
    highest_rtt: Option<u64>,
}

impl Volume {
    fn include(&mut self, v: &Self) {
        if self.packets == 0 {
            self.a_first = v.a_first;
            self.label = v.label;
        }
        self.packets += v.packets;
        self.bytes += v.bytes;
        self.from_a += v.from_a;
        self.inbound += v.inbound;
        self.outbound += v.outbound;
        self.local += v.local;
        self.retries += v.retries;
        self.highest_rtt = self.highest_rtt.max(v.highest_rtt);
    }
}

#[derive(Default, Clone)]
struct Tick {
    reading: Reading,
    services: HashMap<(&'static str, &'static str), u64>,
    connections: HashMap<Key, Volume>,
    first_id: u64,
    last_id: u64,
    partial: bool,
}

impl Tick {
    fn add(&mut self, p: &Packet) {
        let len = u64::from(p.frame.original_len);
        if self.reading.totals.packets == 0 {
            self.first_id = p.frame.id;
        }
        self.last_id = p.frame.id;
        self.reading.totals.add(p);
        if let Some(ns) = p.analysis.rtt_ns {
            self.reading.latency.record(ns, 1);
        }
        let label = service(p);
        *self
            .services
            .entry((label, p.parsed.protocol.name()))
            .or_default() += len;
        let Some(key) = p.flow_key() else { return };
        let from_a = p.parsed.source() == Some(key.a);
        let v = self
            .connections
            .entry((key, p.analysis.session))
            .or_default();
        if v.packets == 0 {
            v.a_first = from_a;
            v.label = label;
        }
        if p.parsed.application.is_some() {
            v.label = label;
        }
        v.bytes += len;
        v.packets += 1;
        if from_a {
            v.from_a += len;
        }
        v.retries += u64::from(p.analysis.retransmission);
        match p.frame.direction {
            Direction::Inbound => v.inbound += len,
            Direction::Outbound => v.outbound += len,
            Direction::Local => v.local += len,
            Direction::Unknown => {}
        }
        v.highest_rtt = v.highest_rtt.max(p.analysis.rtt_ns);
        if self.connections.len() >= FLOW_LIMIT * 2 {
            // Only rankings are bounded. Direction, service and rate totals
            // include all packets even under a one-packet-per-peer workload.
            let mut weights: Vec<_> = self.connections.values().map(|v| v.bytes).collect();
            let cut = *weights.select_nth_unstable(FLOW_LIMIT).1;
            let mut ties = FLOW_LIMIT - weights.iter().filter(|&&n| n > cut).count();
            self.connections.retain(|_, v| {
                if v.bytes == cut && ties > 0 {
                    ties -= 1;
                    true
                } else {
                    v.bytes > cut
                }
            });
            self.partial = true;
        }
    }
}

#[derive(Default, Clone)]
pub struct Ledger {
    ticks: BTreeMap<u64, Arc<Tick>>,
    first: Option<u64>,
    end: u64,
    untimed: u64,
    missed: Option<u64>,
    // Freeze pins statistics, not what the capture worker can still retrieve.
    raw_first: Arc<AtomicU64>,
}

impl Ledger {
    pub fn add(&mut self, p: &Packet) {
        let Some(ts) = p.frame.timestamp() else {
            self.untimed += 1;
            return;
        };
        let s = ts / SECOND;
        self.first = Some(self.first.map_or(s, |n| n.min(s)));
        self.advance(s);
        if s + 2 * HOUR <= self.end {
            return;
        }
        let tick = Arc::make_mut(self.ticks.entry(s).or_default());
        tick.add(p);
    }

    pub fn advance(&mut self, second: u64) {
        if second <= self.end {
            return;
        }
        let floor = (second + 1).saturating_sub(2 * HOUR);
        while self
            .ticks
            .first_key_value()
            .is_some_and(|(&sec, _)| sec < floor)
        {
            self.ticks.pop_first();
        }
        // Only totals and latency are needed for the previous hour.
        let from = (self.end + 1).saturating_sub(HOUR);
        let to = (second + 1).saturating_sub(HOUR);
        for (_, tick) in self.ticks.range_mut(from..to) {
            let t = Arc::make_mut(tick);
            t.connections = HashMap::new();
            t.services = HashMap::new();
        }
        self.end = second;
    }
    pub fn filtered(&self) -> Self {
        Self {
            raw_first: Arc::clone(&self.raw_first),
            ..Self::default()
        }
    }
    pub fn retain_from(&self, id: u64) {
        self.raw_first.store(id, Ordering::Relaxed);
    }
    pub fn gap(&mut self) {
        self.missed = Some(self.end);
    }
    pub fn end(&self) -> u64 {
        self.end
    }
    fn seconds(&self, r: Span) -> impl Iterator<Item = (u64, &Tick)> {
        self.ticks
            .range(r.0 / SECOND..=r.1 / SECOND)
            .map(|(&t, b)| (t, b.as_ref()))
    }
    fn reading(&self, span: Span) -> Totals {
        let mut r = Reading::default();
        for (_, t) in self.seconds(span) {
            r.include(&t.reading);
        }
        r.result(span.1 / SECOND - span.0 / SECOND + 1)
    }
    fn availability(&self, span: Span) -> Availability {
        let first = self.raw_first.load(Ordering::Relaxed);
        if first <= 1 {
            return Availability::Full;
        }
        let mut missing = false;
        let mut retained = false;
        for (_, t) in self.seconds(span) {
            missing |= t.first_id < first;
            retained |= t.last_id >= first;
        }
        match (missing, retained) {
            (true, false) => Availability::Expired,
            (true, true) => Availability::Partial,
            _ => Availability::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Full,
    Partial,
    Expired,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Bin {
    pub range: Span,
    pub totals: Totals,
}

#[derive(Clone)]
pub struct Series {
    pub key: FlowKey,
    pub session: u64,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub label: &'static str,
    pub bytes: u64,
    pub packets: u64,
    pub samples: Vec<u64>,
}

#[derive(Clone)]
pub struct Signal {
    pub title: &'static str,
    pub detail: String,
    pub range: Span,
    pub scope: Option<Scope>,
    pub packets: u64,
}

#[derive(Default, Clone)]
pub struct Detail {
    pub totals: Totals,
    pub top_ip: Option<IpAddr>,
    pub service: Option<&'static str>,
    pub protocol: Option<&'static str>,
    pub sessions: usize,
}

#[derive(Default, Clone)]
pub struct Report {
    ledger: Arc<Ledger>,
    seconds: u64,
    ranked: bool,
    pub range: Span,
    pub bins: Vec<Bin>,
    pub totals: Totals,
    pub previous: Option<Totals>,
    pub flows: Vec<Series>,
    pub mix: Vec<(&'static str, u64)>,
    pub protocols: Vec<(&'static str, u64)>,
    pub signals: Vec<Signal>,
    pub partial: bool,
    pub untimed: u64,
}

fn span(from: u64, to: u64) -> Span {
    (
        from * SECOND,
        to.saturating_mul(SECOND).saturating_add(SECOND - 1),
    )
}

impl Report {
    pub(crate) fn build(ledger: &Arc<Ledger>, seconds: u64) -> Self {
        Self::summarize(ledger, seconds, true)
    }
    fn summarize(ledger: &Arc<Ledger>, seconds: u64, ranked: bool) -> Self {
        let mut result = Report {
            ledger: Arc::clone(ledger),
            ranked,
            seconds,
            untimed: ledger.untimed,
            ..Default::default()
        };
        let Some(first) = ledger.first else {
            return result;
        };
        let end = ledger.end;
        let start = (end + 1).saturating_sub(seconds);
        // The clock always has 60 ticks. Longer Pulse views expand short files
        // to the observed interval rather than drawing minutes of blank space.
        let left = if seconds == 60 {
            start
        } else {
            start.max(first)
        };
        result.range = span(left, end);
        result.previous = result.previous_range().map(|range| ledger.reading(range));
        result.partial = ledger.missed.is_some_and(|t| t >= start);
        let width = (end - left + 1).div_ceil(150);
        let mut totals = Reading::default();
        let mut mix = HashMap::new();
        let mut protocols = HashMap::new();
        let mut flows = HashMap::<&Key, Volume>::new();
        let mut current = left;
        while current <= end {
            let last = (current + width - 1).min(end);
            let range = span(current, last);
            let mut r = Reading::default();
            for (_, tick) in ledger.seconds(range) {
                r.include(&tick.reading);
                result.partial |= tick.partial;
                if !ranked {
                    continue;
                }
                for (&(label, protocol), &n) in &tick.services {
                    *mix.entry(label).or_insert(0u64) += n;
                    *protocols.entry(protocol).or_insert(0u64) += n;
                }
                for (k, v) in &tick.connections {
                    flows.entry(k).or_default().include(v);
                }
            }
            totals.include(&r);
            result.bins.push(Bin {
                range,
                totals: r.result(last - current + 1),
            });
            current = last + 1;
        }
        result.totals = totals.result(end + 1 - start.max(first));
        if !ranked {
            return result;
        }
        result.mix = mix.into_iter().collect();
        result.mix.sort_unstable_by_key(|&(k, n)| (Reverse(n), k));
        result.protocols = protocols.into_iter().collect();
        result
            .protocols
            .sort_unstable_by_key(|&(k, n)| (Reverse(n), k));
        let mut ranked: Vec<_> = flows.into_iter().collect();
        let order = |&(key, v): &(&Key, Volume), &(key2, v2): &(&Key, Volume)| {
            v2.bytes.cmp(&v.bytes).then_with(|| key.cmp(key2))
        };
        if ranked.len() > 30 {
            ranked.select_nth_unstable_by(30, order);
            ranked.truncate(30);
        }
        ranked.sort_unstable_by(order);
        for (k, v) in ranked {
            let (key, session) = k;
            let (src, dst) = if v.a_first {
                (key.a, key.b)
            } else {
                (key.b, key.a)
            };
            let samples = result
                .bins
                .iter()
                .map(|bin| {
                    ledger
                        .seconds(bin.range)
                        .filter_map(|(_, t)| t.connections.get(k).map(|d| d.bytes))
                        .sum()
                })
                .collect();
            result.flows.push(Series {
                key: key.clone(),
                session: *session,
                src,
                dst,
                label: v.label,
                bytes: v.bytes,
                packets: v.packets,
                samples,
            });
        }
        result.signals = signals(&result);
        result
    }
    pub fn previous_range(&self) -> Option<Span> {
        let start = (self.range.0 / SECOND).checked_sub(self.seconds)?;
        if self.ledger.first? > start {
            return None;
        }
        Some(span(start, start + self.seconds - 1))
    }
    pub fn availability(&self, span: Span) -> Availability {
        self.ledger.availability(span)
    }
    pub fn raw_first(&self) -> u64 {
        self.ledger.raw_first.load(Ordering::Relaxed)
    }

    pub fn connection(&self, key: &FlowKey, session: u64) -> Option<Detail> {
        let k = (key.clone(), session);
        let mut v = Volume::default();
        for (_, tick) in self.ledger.seconds(self.range) {
            if let Some(current) = tick.connections.get(&k) {
                v.include(current);
            }
        }
        if v.packets == 0 {
            return None;
        }
        let totals = Totals {
            bytes: v.bytes,
            packets: v.packets,
            seconds: self.totals.seconds,
            inbound: v.inbound,
            outbound: v.outbound,
            local: v.local,
            unknown: v.bytes - v.inbound - v.outbound - v.local,
            retries: v.retries,
            p95_ms: None,
        };
        Some(Detail {
            totals,
            top_ip: Some(
                if v.from_a >= v.bytes - v.from_a {
                    key.a
                } else {
                    key.b
                }
                .ip(),
            ),
            service: Some(v.label),
            protocol: Some(key.protocol.name()),
            sessions: usize::from(session != 0),
        })
    }
    pub fn detail(&self, spans: &[Span]) -> Detail {
        let mut reading = Reading::default();
        let mut senders = HashMap::new();
        let mut sessions = HashSet::new();
        let mut services = HashMap::new();
        let mut protocols = HashMap::new();
        let mut seconds = 0;
        for &s in spans {
            seconds += s.1 / SECOND - s.0 / SECOND + 1;
            for (_, tick) in self.ledger.seconds(s) {
                reading.include(&tick.reading);
                for (&(service, protocol), &n) in &tick.services {
                    *services.entry(service).or_insert(0u64) += n;
                    *protocols.entry(protocol).or_insert(0u64) += n;
                }
                for (k, v) in &tick.connections {
                    *senders.entry(k.0.a.ip()).or_insert(0u64) += v.from_a;
                    *senders.entry(k.0.b.ip()).or_insert(0u64) += v.bytes - v.from_a;
                    if k.1 != 0 {
                        sessions.insert(k.1);
                    }
                }
            }
        }
        Detail {
            totals: reading.result(seconds),
            top_ip: senders
                .into_iter()
                .max_by_key(|&(k, n)| (n, k))
                .map(|(k, _)| k),
            protocol: protocols
                .into_iter()
                .max_by_key(|&(k, n)| (n, k))
                .map(|(k, _)| k),
            service: services
                .into_iter()
                .max_by_key(|&(k, n)| (n, k))
                .map(|(k, _)| k),
            sessions: sessions.len(),
        }
    }
}

mod playback;
pub use playback::Telemetry;
mod signals;
use signals::signals;
#[cfg(test)]
mod tests;

use crate::{AppView, Scope, View, button, ui_px};
use gpui::{prelude::FluentBuilder, *};
use pktbite::model::{Direction, FlowKey, Packet, Protocol};
use std::{
    cell::Cell,
    cmp::Reverse,
    collections::{HashMap, HashSet},
    hash::Hash,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    sync::Arc,
};

const MINT: u32 = 0x52e3b6;
const GOLD: u32 = 0xf5bf51;
const BLUE: u32 = 0x58bce6;
const PURPLE: u32 = 0x928cff;
const DIM: u32 = 0x8b949e;
const LINE: u32 = 0x29313a;
const PANEL: u32 = 0x10151b;
const PALETTE: [u32; 7] = [GOLD, MINT, 0x5593ef, 0x35c8bf, PURPLE, BLUE, DIM];
const DIRECTIONS: [(&str, u32); 4] = [
    ("RX", MINT),
    ("TX", PURPLE),
    ("Local", BLUE),
    ("Unknown", GOLD),
];
const NS: u64 = 1_000_000_000;
const HEAT_ROW: f32 = 17.;
const EVENTS: usize = 6;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Metric {
    #[default]
    Bytes,
    Packets,
}

impl Metric {
    fn get(self, count: Count) -> u64 {
        match self {
            Self::Bytes => count.bytes,
            Self::Packets => count.packets,
        }
    }

    fn format(self, amount: u64) -> String {
        match self {
            Self::Bytes => scaled(amount as f64, ["B", "kB", "MB", "GB", "TB"]),
            Self::Packets => format!("{amount} pkts"),
        }
    }

    fn rate(self, amount: u64, seconds: f64) -> f64 {
        match self {
            Self::Bytes => amount as f64 * 8. / seconds,
            Self::Packets => amount as f64 / seconds,
        }
    }

    fn format_rate(self, rate: f64) -> String {
        match self {
            Self::Bytes => scaled(rate, ["bps", "kbps", "Mbps", "Gbps", "Tbps"]),
            Self::Packets => scaled(rate, ["pkt/s", "kpkt/s", "Mpkt/s", "Gpkt/s", "Tpkt/s"]),
        }
    }
}

fn scaled(mut value: f64, units: [&str; 5]) -> String {
    for unit in units {
        if value < 1000. || unit == units[4] {
            return if value < 10. && unit != units[0] {
                format!("{value:.1} {unit}")
            } else {
                format!("{value:.0} {unit}")
            };
        }
        value /= 1000.;
    }
    unreachable!()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Dashboard,
    Flows,
    Heatmap,
}

#[derive(Default)]
pub struct Analytics {
    cache: Option<(u64, Mode, Rc<Data>)>,
    flow_metric: Metric,
    heat_metric: Metric,
    window_seconds: Option<u64>,
    heat_bucket: u64,
    heat: HeatFilter,
    flow_protocol: Option<&'static str>,
    all_flow_protocols: Vec<&'static str>,
    hover: Option<(Mode, usize, Option<usize>)>,
    brush: Option<(u64, u64)>,
    drag_anchor: Option<(u64, bool)>,
}

impl Analytics {
    fn changed(&mut self) {
        self.cache = None;
        self.hover = None;
        self.drag_anchor = None;
    }

    fn scopes(
        &self,
        view: View,
        scope: Scope,
        grid: Option<Grid>,
        event_service: Option<&'static str>,
    ) -> impl Iterator<Item = Scope> + use<> {
        // Freeze the rendered window, not a new "last 5 min" ending at the filtered packet.
        let time = self
            .window_seconds
            .and(grid)
            .map(|g| Scope::Time(g.start, g.end));
        let filter = match view {
            View::Flows if !matches!(scope, Scope::Band(_)) => {
                self.flow_protocol.map(Scope::FlowLabel)
            }
            View::Heatmap if event_service.is_some() || self.heat.active() => {
                Some(Scope::Heat(Arc::new(HeatFilter {
                    only_service: event_service,
                    ..self.heat.clone()
                })))
            }
            _ => None,
        };
        std::iter::once(scope).chain(time).chain(filter)
    }

    fn brush_in(&self, grid: Option<Grid>) -> Option<(u64, u64)> {
        // Back can render the filtered page before the original page arrives.
        let (from, to) = self.brush?;
        grid.map(|g| (from.max(g.start), to.min(g.end)))
            .filter(|(a, b)| a <= b)
    }
}

#[derive(Clone, Copy, Default)]
struct Count {
    bytes: u64,
    packets: u64,
}

impl Count {
    fn add(&mut self, bytes: u64) {
        self.bytes += bytes;
        self.packets += 1;
    }
}

#[derive(Clone, Copy)]
struct Grid {
    start: u64,
    end: u64,
    width: u64,
    len: usize,
}

impl Grid {
    fn new(start: u64, end: u64, requested: u64, limit: usize) -> Self {
        let width = ((end - start) / limit as u64 + 1)
            .max(requested)
            .max(1_000_000);
        let len = ((end - start) / width + 1).min(limit as u64) as usize;
        Self {
            start,
            end,
            width,
            len,
        }
    }

    fn index(self, ns: u64) -> usize {
        ((ns.saturating_sub(self.start) / self.width) as usize).min(self.len - 1)
    }

    fn range(self, col: usize) -> (u64, u64) {
        let start = self.start + col as u64 * self.width;
        (start, start.saturating_add(self.width - 1).min(self.end))
    }

    fn seconds(self) -> f64 {
        self.width as f64 / NS as f64
    }

    fn duration(self) -> f64 {
        (self.end - self.start).saturating_add(1).max(1_000_000) as f64 / NS as f64
    }
}

#[derive(Clone, Copy, Default)]
struct Sample {
    count: Count,
    example: Option<(u64, IpAddr)>,
    frame: Option<u64>,
}

impl Sample {
    fn add(&mut self, bytes: u64, packet: &Packet) {
        self.count.add(bytes);
        self.frame.get_or_insert(packet.frame.id);
        if let Some(ip) = packet.parsed.src {
            self.example.get_or_insert((packet.frame.id, ip));
        }
    }
}

#[derive(Default)]
struct Bin {
    total: Sample,
    directions: [Count; 4],
    latency: Latency,
}

#[derive(Default)]
struct Latency {
    sum: f64,
    count: u64,
    frame: Option<u64>,
}

impl Latency {
    fn add(&mut self, ms: f64, frame: u64) {
        self.sum += ms;
        self.count += 1;
        self.frame.get_or_insert(frame);
    }

    fn mean(&self) -> Option<f64> {
        (self.count != 0).then(|| self.sum / self.count as f64)
    }
}

struct Data {
    grid: Option<Grid>,
    bins: Vec<Bin>,
    total: Count,
    timed: [Count; 4],
    latency: Latency,
    content: Content,
}

impl Data {
    fn timed_total(&self, metric: Metric) -> u64 {
        self.timed.iter().map(|&v| metric.get(v)).sum()
    }
}

enum Content {
    Dashboard(Dashboard),
    Flows(Sankey),
    Heatmap(Heatmap),
}

#[derive(Default)]
struct Dashboard {
    protocols: Vec<(Protocol, u64)>,
    connections: Vec<Connection>,
    events: Vec<Event>,
}

#[derive(PartialEq, Eq, Hash)]
enum ConnectionKey {
    Session(u64),
    Tuple(FlowKey),
}

struct Connection {
    frame: u64,
    src: (Option<IpAddr>, Option<u16>),
    dst: (Option<IpAddr>, Option<u16>),
    protocol: &'static str,
    count: Count,
    timed_bytes: u64,
}

#[derive(Clone, Copy)]
struct Event {
    range: (u64, u64),
    frame: Option<u64>,
    source: Option<IpAddr>,
    label: &'static str,
    kind: EventKind,
}

#[derive(Clone, Copy)]
enum EventKind {
    Spike { ratio: f64, amount: Count },
    Latency { ratio: f64, ms: f64 },
    Syn,
}

impl Event {
    fn warning(self) -> bool {
        !matches!(self.kind, EventKind::Syn)
    }

    fn detail(self) -> String {
        match self.kind {
            EventKind::Spike { ratio, .. } => format!("Traffic spike · {ratio:.1}× baseline"),
            EventKind::Latency { ratio, ms } => {
                format!("TCP RTT spike · {ms:.1} ms ({ratio:.1}× baseline)")
            }
            EventKind::Syn => "TCP connection attempt".into(),
        }
    }
}

fn direction_index(direction: Direction) -> usize {
    match direction {
        Direction::Inbound => 0,
        Direction::Outbound => 1,
        Direction::Local => 2,
        Direction::Unknown => 3,
    }
}

fn spike(index: usize, value: impl Fn(usize) -> f64) -> Option<f64> {
    let current = value(index);
    if current <= 0. {
        return None;
    }
    let mut history = [0.; 12];
    let mut len = 0;
    for i in index.saturating_sub(history.len())..index {
        let sample = value(i);
        if sample > 0. {
            history[len] = sample;
            len += 1;
        }
    }
    if len < 3 {
        return None;
    }
    history[..len].sort_unstable_by(f64::total_cmp);
    let ratio = current / history[len / 2];
    (ratio >= 3.).then_some(ratio)
}

fn traffic_event(grid: Grid, col: usize, label: &'static str, sample: Sample, ratio: f64) -> Event {
    Event {
        range: grid.range(col),
        frame: sample.example.map(|(frame, _)| frame).or(sample.frame),
        source: sample.example.map(|(_, ip)| ip),
        label,
        kind: EventKind::Spike {
            ratio,
            amount: sample.count,
        },
    }
}

fn latest(events: &mut Vec<Event>) {
    events.sort_unstable_by_key(|e| (Reverse(e.range.0), Reverse(e.warning()), e.label, e.frame));
    events.truncate(EVENTS);
}

fn service(p: &Packet) -> &'static str {
    if let Some(app) = p.parsed.application {
        return app;
    }
    let by_port = |port| match (p.parsed.protocol, port) {
        (Protocol::Tcp, 20 | 21) => Some("FTP"),
        (Protocol::Tcp, 22) => Some("SSH"),
        (Protocol::Tcp, 25 | 465 | 587) => Some("SMTP"),
        (Protocol::Tcp | Protocol::Udp, 53) => Some("DNS"),
        (Protocol::Udp, 67 | 68 | 546 | 547) => Some("DHCP"),
        (Protocol::Tcp, 80 | 8080) => Some("HTTP"),
        (Protocol::Udp, 123) => Some("NTP"),
        (Protocol::Tcp, 143 | 993) => Some("IMAP"),
        (Protocol::Udp, 161 | 162) => Some("SNMP"),
        (Protocol::Tcp | Protocol::Udp, 389 | 636) => Some("LDAP"),
        (Protocol::Tcp, 443) => Some("HTTPS"),
        (Protocol::Udp, 443) => Some("UDP/443"),
        (Protocol::Tcp, 445) => Some("SMB"),
        (Protocol::Tcp | Protocol::Udp, 3389) => Some("RDP"),
        (Protocol::Tcp, 1883 | 8883) => Some("MQTT"),
        _ => None,
    };
    p.parsed
        .dst_port
        .and_then(by_port)
        .or_else(|| p.parsed.src_port.and_then(by_port))
        .unwrap_or(p.parsed.protocol.name())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeatFilter {
    direction: Option<Direction>,
    hidden_services: HashSet<&'static str>,
    hidden_protocols: HashSet<Protocol>,
    only_service: Option<&'static str>,
}

impl HeatFilter {
    fn active(&self) -> bool {
        self.direction.is_some()
            || !self.hidden_protocols.is_empty()
            || !self.hidden_services.is_empty()
    }

    fn allows_direction(&self, p: &Packet) -> bool {
        self.direction.is_none_or(|d| p.frame.direction == d)
    }

    fn allows_service(&self, label: &'static str) -> bool {
        self.only_service.is_none_or(|s| s == label) && !self.hidden_services.contains(label)
    }

    pub fn matches(&self, p: &Packet) -> bool {
        self.allows_direction(p)
            && !self.hidden_protocols.contains(&p.parsed.protocol)
            && self.allows_service(service(p))
    }

    pub fn summary(&self) -> String {
        let mut terms = Vec::new();
        if let Some(d) = self.direction {
            terms.push(DIRECTIONS[direction_index(d)].0.to_owned());
        }
        if let Some(label) = self.only_service {
            terms.push(format!("service {label}"));
        }
        terms.extend(
            self.hidden_protocols
                .iter()
                .map(|p| format!("not {}", p.name())),
        );
        terms.extend(
            self.hidden_services
                .iter()
                .map(|s| format!("not service {s}")),
        );
        terms.sort_unstable();
        terms.join(" · ")
    }
}

#[derive(Default)]
struct Heatmap {
    rows: Vec<HeatRow>,
    events: Vec<Event>,
    services: Vec<&'static str>,
    protocols: Vec<(Protocol, u64)>,
    max: u64,
}

struct HeatRow {
    label: &'static str,
    samples: Vec<Sample>,
    peaks: Vec<Option<f64>>,
    volume: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group<T> {
    Item(T),
    Other,
}

struct Node<T> {
    group: Group<T>,
    amount: u64,
    start: f32,
    height: f32,
}

struct Ribbon {
    from: usize,
    to: usize,
    origin: f32,
    target: f32,
    height: f32,
    color: u32,
}

#[derive(Default)]
struct Sankey {
    sources: Vec<Node<Option<IpAddr>>>,
    protocols: Vec<Node<&'static str>>,
    destinations: Vec<Node<Option<IpAddr>>>,
    inbound: Vec<Ribbon>,
    outbound: Vec<Ribbon>,
    talkers: Vec<(IpAddr, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Band {
    pub label: String,
    source: bool,
    hosts: Vec<Option<IpAddr>>,
    other_hosts: bool,
    protocols: Vec<&'static str>,
    other_protocols: bool,
}

impl Band {
    pub fn matches(&self, p: &Packet) -> bool {
        let ip = if self.source {
            p.parsed.src
        } else {
            p.parsed.dst
        };
        self.hosts.contains(&ip) != self.other_hosts
            && self.protocols.contains(&p.parsed.label()) != self.other_protocols
    }
}

fn members<T: Copy>(nodes: &[Node<T>], index: usize) -> (Vec<T>, bool) {
    match nodes[index].group {
        Group::Item(item) => (vec![item], false),
        Group::Other => (
            nodes
                .iter()
                .filter_map(|node| match node.group {
                    Group::Item(item) => Some(item),
                    Group::Other => None,
                })
                .collect(),
            true,
        ),
    }
}

impl Sankey {
    fn band(&self, source: bool, x: f32, y: f32) -> Option<Band> {
        let ribbons = if source {
            &self.inbound
        } else {
            &self.outbound
        };
        // Invert the horizontal cubic used by paint_ribbons, then interpolate its vertical span.
        let (mut lo, mut hi) = (0., 1.);
        for _ in 0..16 {
            let t = (lo + hi) * 0.5;
            if t * (1.5 + t * (t - 1.5)) < x {
                lo = t;
            } else {
                hi = t;
            }
        }
        let ratio = lo * lo * (3. - 2. * lo);
        let r = ribbons.iter().rev().find(|r| {
            let top = r.origin + (r.target - r.origin) * ratio;
            y >= top && y <= top + r.height
        })?;
        let (endpoints, h, p) = if source {
            (&self.sources, r.from, r.to)
        } else {
            (&self.destinations, r.to, r.from)
        };
        let (hosts, other_hosts) = members(endpoints, h);
        let (protocols, other_protocols) = members(&self.protocols, p);
        let host = host_label(endpoints[h].group);
        let protocol = protocols
            .first()
            .filter(|_| !other_protocols)
            .copied()
            .unwrap_or("Other");
        let label = if source {
            format!("{host} → {protocol}")
        } else {
            format!("{protocol} → {host}")
        };
        Some(Band {
            label,
            source,
            hosts,
            other_hosts,
            protocols,
            other_protocols,
        })
    }
}

#[derive(Default)]
struct FlowCounts {
    sources: HashMap<Option<IpAddr>, u64>,
    protocols: HashMap<&'static str, u64>,
    destinations: HashMap<Option<IpAddr>, u64>,
    inbound: HashMap<(Option<IpAddr>, &'static str), u64>,
    outbound: HashMap<(&'static str, Option<IpAddr>), u64>,
    talkers: HashMap<IpAddr, u64>,
    total: u64,
}

impl FlowCounts {
    fn add(&mut self, p: &Packet, amount: u64) {
        if amount == 0 {
            return;
        }
        let (src, protocol, dst) = (p.parsed.src, p.parsed.label(), p.parsed.dst);
        *self.sources.entry(src).or_default() += amount;
        *self.protocols.entry(protocol).or_default() += amount;
        *self.destinations.entry(dst).or_default() += amount;
        *self.inbound.entry((src, protocol)).or_default() += amount;
        *self.outbound.entry((protocol, dst)).or_default() += amount;
        if let Some(ip) = src {
            *self.talkers.entry(ip).or_default() += amount;
        }
        if let Some(ip) = dst.filter(|_| dst != src) {
            *self.talkers.entry(ip).or_default() += amount;
        }
        self.total += amount;
    }

    fn layout(self) -> Sankey {
        if self.total == 0 {
            return Sankey::default();
        }
        const TOP: usize = 6;
        const GAP: f32 = 0.071;
        let rows = [
            self.sources.len(),
            self.protocols.len(),
            self.destinations.len(),
        ]
        .into_iter()
        .max()
        .unwrap()
        .min(TOP + 1);
        let scale = (1. - (rows - 1) as f32 * GAP) / self.total as f32;
        let sources = nodes(self.sources, TOP, self.total, scale, GAP);
        let protocols = nodes(self.protocols, TOP, self.total, scale, GAP);
        let destinations = nodes(self.destinations, TOP, self.total, scale, GAP);
        let inbound = ribbons(&sources, &protocols, self.inbound, scale, true);
        let outbound = ribbons(&protocols, &destinations, self.outbound, scale, false);
        let talkers = ranked(self.talkers, 8);
        Sankey {
            sources,
            protocols,
            destinations,
            inbound,
            outbound,
            talkers,
        }
    }
}

fn ranked<T: Ord>(map: HashMap<T, u64>, limit: usize) -> Vec<(T, u64)> {
    let mut entries: Vec<_> = map.into_iter().collect();
    let compare = |(a, n): &(T, u64), (b, m): &(T, u64)| m.cmp(n).then_with(|| a.cmp(b));
    if entries.len() > limit {
        entries.select_nth_unstable_by(limit, compare);
        entries.truncate(limit);
    }
    entries.sort_unstable_by(compare);
    entries
}

fn nodes<T: Ord>(
    totals: HashMap<T, u64>,
    top: usize,
    total: u64,
    scale: f32,
    gap: f32,
) -> Vec<Node<T>> {
    let mut groups: Vec<_> = ranked(totals, top)
        .into_iter()
        .map(|(key, amount)| (Group::Item(key), amount))
        .collect();
    let other = total - groups.iter().map(|(_, amount)| amount).sum::<u64>();
    if other != 0 {
        groups.push((Group::Other, other));
    }
    let mut start = (1. - total as f32 * scale - (groups.len() - 1) as f32 * gap) / 2.;
    groups
        .into_iter()
        .map(|(group, amount)| {
            let height = amount as f32 * scale;
            let node = Node {
                group,
                amount,
                start,
                height,
            };
            start += height + gap;
            node
        })
        .collect()
}

fn ribbons<A: Copy + Eq + Hash, B: Copy + Eq + Hash>(
    origin: &[Node<A>],
    target: &[Node<B>],
    pairs: HashMap<(A, B), u64>,
    scale: f32,
    protocol_at_target: bool,
) -> Vec<Ribbon> {
    let origins: HashMap<_, _> = origin
        .iter()
        .enumerate()
        .filter_map(|(i, n)| match n.group {
            Group::Item(key) => Some((key, i)),
            Group::Other => None,
        })
        .collect();
    let targets: HashMap<_, _> = target
        .iter()
        .enumerate()
        .filter_map(|(i, n)| match n.group {
            Group::Item(key) => Some((key, i)),
            Group::Other => None,
        })
        .collect();
    let mut weights = vec![0; origin.len() * target.len()];
    for ((a, b), amount) in pairs {
        let a = origins.get(&a).copied().unwrap_or(origin.len() - 1);
        let b = targets.get(&b).copied().unwrap_or(target.len() - 1);
        weights[a * target.len() + b] += amount;
    }
    let mut end: Vec<_> = target.iter().map(|node| node.start).collect();
    let mut result = Vec::new();
    for (a, source) in origin.iter().enumerate() {
        let mut start = source.start;
        for (b, stop) in end.iter_mut().enumerate() {
            let amount = weights[a * target.len() + b];
            if amount == 0 {
                continue;
            }
            let height = amount as f32 * scale;
            let color = PALETTE[if protocol_at_target { b } else { a }];
            result.push(Ribbon {
                from: a,
                to: b,
                origin: start,
                target: *stop,
                height,
                color,
            });
            start += height;
            *stop += height;
        }
    }
    result
}

impl AppView {
    fn analytics_data(&mut self, mode: Mode) -> Rc<Data> {
        if let Some((revision, cached_mode, data)) = &self.analytics.cache
            && *revision == self.revision
            && *cached_mode == mode
        {
            return Rc::clone(data);
        }
        let mut bounds: Option<(u64, u64)> = None;
        for p in self.visible.iter().map(|&i| &self.packets[i]) {
            if let Some(ts) = p.frame.timestamp() {
                let (start, end) = bounds.get_or_insert((ts, ts));
                *start = (*start).min(ts);
                *end = (*end).max(ts);
            }
        }
        let grid = bounds.map(|(first, end)| {
            let start = self
                .analytics
                .window_seconds
                .map_or(first, |seconds| first.max(end.saturating_sub(seconds * NS)));
            let (requested, limit) = if mode == Mode::Heatmap {
                (self.analytics.heat_bucket * NS, 96)
            } else {
                (0, 64)
            };
            Grid::new(start, end, requested, limit)
        });
        let mut bins: Vec<_> = (0..grid.map_or(0, |g| g.len))
            .map(|_| Bin::default())
            .collect();
        let mut total = Count::default();
        let mut timed = [Count::default(); 4];
        let mut latency = Latency::default();
        let mut protocols = HashMap::new();
        let mut connections = HashMap::new();
        let mut events = Vec::new();
        let mut flows = FlowCounts::default();
        let mut service_totals = HashMap::new();
        let mut service_bins = HashMap::new();
        let metric = self.analytics.heat_metric;
        for p in self.visible.iter().map(|&i| &*self.packets[i]) {
            let ts = p.frame.timestamp();
            if self.analytics.window_seconds.is_some()
                && !ts.zip(grid).is_some_and(|(ts, g)| ts >= g.start)
            {
                continue;
            }
            let bytes = u64::from(p.frame.original_len);
            let mut heat_label = None;
            match mode {
                Mode::Dashboard => {
                    *protocols.entry(p.parsed.protocol).or_default() += bytes;
                    let key = if p.analysis.session != 0 {
                        Some(ConnectionKey::Session(p.analysis.session))
                    } else {
                        p.flow_key().map(ConnectionKey::Tuple)
                    };
                    if let Some(key) = key {
                        let connection = connections.entry(key).or_insert_with(|| Connection {
                            frame: p.frame.id,
                            src: (p.parsed.src, p.parsed.src_port),
                            dst: (p.parsed.dst, p.parsed.dst_port),
                            protocol: p.parsed.label(),
                            count: Count::default(),
                            timed_bytes: 0,
                        });
                        connection.count.add(bytes);
                        if ts.is_some() {
                            connection.timed_bytes += bytes;
                        }
                    }
                    if let Some(ts) = ts
                        && p.parsed.tcp.is_some_and(|tcp| tcp.syn() && !tcp.has_ack())
                        && !p.analysis.retransmission
                    {
                        // Keep a bounded log even when the capture contains many SYNs.
                        let event = Event {
                            range: (ts, ts),
                            frame: Some(p.frame.id),
                            source: p.parsed.src,
                            label: "TCP",
                            kind: EventKind::Syn,
                        };
                        events.push(event);
                        if events.len() >= 2 * EVENTS {
                            latest(&mut events);
                        }
                    }
                }
                Mode::Flows => {
                    if self
                        .analytics
                        .flow_protocol
                        .is_some_and(|label| p.parsed.label() != label)
                    {
                        continue;
                    }
                    flows.add(
                        p,
                        self.analytics.flow_metric.get(Count { bytes, packets: 1 }),
                    );
                }
                Mode::Heatmap => {
                    let filter = &self.analytics.heat;
                    if !filter.allows_direction(p) {
                        continue;
                    }
                    *protocols.entry(p.parsed.protocol).or_default() +=
                        metric.get(Count { bytes, packets: 1 });
                    if filter.hidden_protocols.contains(&p.parsed.protocol) {
                        continue;
                    }
                    let label = service(p);
                    *service_totals.entry(label).or_default() +=
                        metric.get(Count { bytes, packets: 1 });
                    if !filter.allows_service(label) {
                        continue;
                    }
                    heat_label = Some(label);
                }
            }
            total.add(bytes);
            if let Some((ts, g)) = ts.zip(grid) {
                let dir = direction_index(p.frame.direction);
                let col = g.index(ts);
                timed[dir].add(bytes);
                let bin = &mut bins[col];
                bin.total.add(bytes, p);
                bin.directions[dir].add(bytes);
                if mode == Mode::Dashboard
                    && let Some(rtt) = p.analysis.rtt_ns
                {
                    let ms = rtt as f64 / 1e6;
                    latency.add(ms, p.frame.id);
                    bin.latency.add(ms, p.frame.id);
                }
                if let Some(label) = heat_label {
                    let row = service_bins
                        .entry(label)
                        .or_insert_with(|| vec![Sample::default(); g.len]);
                    row[col].add(bytes, p);
                }
            } else if mode == Mode::Dashboard
                && let Some(rtt) = p.analysis.rtt_ns
            {
                latency.add(rtt as f64 / 1e6, p.frame.id);
            }
        }
        let content = match mode {
            Mode::Dashboard => {
                let mut connections: Vec<_> = connections.into_values().collect();
                let order = |a: &Connection, b: &Connection| {
                    b.count
                        .bytes
                        .cmp(&a.count.bytes)
                        .then_with(|| a.frame.cmp(&b.frame))
                };
                if connections.len() > 8 {
                    connections.select_nth_unstable_by(8, order);
                    connections.truncate(8);
                }
                connections.sort_unstable_by(order);
                if let Some(g) = grid {
                    for (i, bin) in bins.iter().enumerate() {
                        if let Some(ratio) = spike(i, |j| bins[j].total.count.bytes as f64) {
                            events.push(traffic_event(g, i, "All traffic", bin.total, ratio));
                        }
                        if let Some(ratio) = spike(i, |j| bins[j].latency.mean().unwrap_or(0.)) {
                            events.push(Event {
                                range: g.range(i),
                                frame: bin.latency.frame,
                                source: None,
                                label: "TCP",
                                kind: EventKind::Latency {
                                    ratio,
                                    ms: bin.latency.mean().unwrap_or(0.),
                                },
                            });
                        }
                    }
                }
                latest(&mut events);
                Content::Dashboard(Dashboard {
                    protocols: ranked(protocols, 9),
                    connections,
                    events,
                })
            }
            Mode::Flows => {
                let layout = flows.layout();
                if self.analytics.flow_protocol.is_none() {
                    self.analytics.all_flow_protocols = layout
                        .protocols
                        .iter()
                        .filter_map(|node| match node.group {
                            Group::Item(label) => Some(label),
                            Group::Other => None,
                        })
                        .collect();
                }
                Content::Flows(layout)
            }
            Mode::Heatmap => {
                if grid.is_none() {
                    self.analytics.drag_anchor = None;
                }
                let protocols = ranked(protocols, 9);
                let services: Vec<_> = ranked(service_totals, usize::MAX)
                    .into_iter()
                    .map(|(label, _)| label)
                    .collect();
                let mut heat = Heatmap {
                    protocols,
                    services,
                    ..Heatmap::default()
                };
                if let Some(g) = grid {
                    for (label, samples) in service_bins {
                        let mut volume = 0;
                        let peaks = samples
                            .iter()
                            .enumerate()
                            .map(|(i, &sample)| {
                                let amount = metric.get(sample.count);
                                volume += amount;
                                heat.max = heat.max.max(amount);
                                let ratio = spike(i, |j| metric.get(samples[j].count) as f64);
                                if let Some(ratio) = ratio {
                                    heat.events.push(traffic_event(g, i, label, sample, ratio));
                                }
                                ratio
                            })
                            .collect();
                        heat.rows.push(HeatRow {
                            label,
                            samples,
                            peaks,
                            volume,
                        });
                    }
                }
                heat.rows
                    .sort_unstable_by_key(|row| (Reverse(row.volume), row.label));
                latest(&mut heat.events);
                Content::Heatmap(heat)
            }
        };
        let data = Rc::new(Data {
            grid,
            bins,
            total,
            timed,
            latency,
            content,
        });
        self.analytics.cache = Some((self.revision, mode, Rc::clone(&data)));
        data
    }
}

fn column() -> Div {
    div().flex().flex_col().min_w_0().min_h_0()
}

fn row() -> Div {
    div().flex().items_center().min_w_0().gap_2()
}

fn panel() -> Div {
    column()
        .rounded_sm()
        .border_1()
        .border_color(rgb(LINE))
        .bg(rgb(PANEL))
        .p_3()
        .gap_2()
}

fn title(label: impl Into<SharedString>) -> Div {
    div().font_weight(FontWeight::SEMIBOLD).child(label.into())
}

fn muted(label: impl Into<SharedString>) -> Div {
    div().text_xs().text_color(rgb(DIM)).child(label.into())
}

fn display_endpoint((ip, port): (Option<IpAddr>, Option<u16>)) -> String {
    match (ip, port) {
        (Some(ip), Some(port)) => SocketAddr::new(ip, port).to_string(),
        (Some(ip), None) => ip.to_string(),
        _ => "—".into(),
    }
}

fn spread() -> Div {
    div().flex_1().min_w_0()
}

fn dot(color: u32) -> Div {
    div()
        .size(px(8.))
        .rounded_sm()
        .flex_shrink_0()
        .bg(rgb(color))
}

fn bar(amount: f32, color: u32) -> Div {
    div()
        .h(px(6.))
        .w_full()
        .rounded_sm()
        .bg(rgb(LINE))
        .overflow_hidden()
        .child(div().h_full().w(relative(amount)).bg(rgb(color)))
}

fn clock(ns: u64, base: u64, millis: bool) -> String {
    let secs = ns / NS % 86400;
    let hour = secs / 3600;
    let min = secs / 60 % 60;
    let sec = secs % 60;
    let day = ns / (86400 * NS) - base.min(ns) / (86400 * NS);
    let mut text = if day == 0 {
        format!("{hour:02}:{min:02}:{sec:02}")
    } else {
        format!("+{day}d {hour:02}:{min:02}:{sec:02}")
    };
    if millis {
        use std::fmt::Write;
        let _ = write!(text, ".{:03}", ns / 1_000_000 % 1000);
    }
    text
}

fn clock_axis(grid: Grid) -> Div {
    let count = grid.len.min(5);
    row().justify_between().children((0..count).map(|i| {
        let ts = if i == count - 1 && count > 1 {
            grid.end
        } else {
            grid.start
                + ((grid.end - grid.start) as u128 * i as u128
                    / count.saturating_sub(1).max(1) as u128) as u64
        };
        muted(clock(ts, grid.start, grid.end - grid.start < NS)).truncate()
    }))
}

fn draw_rect(w: &mut Window, x: f32, y: f32, width: f32, height: f32, color: Hsla) {
    if width > 0. && height > 0. {
        w.paint_quad(fill(
            Bounds::new(point(px(x), px(y)), size(px(width), px(height))),
            color,
        ));
    }
}

fn paint_line(
    w: &mut Window,
    bounds: Bounds<Pixels>,
    values: &[Option<f64>],
    max: f64,
    color: u32,
) {
    let x = f32::from(bounds.origin.x);
    let y = f32::from(bounds.origin.y);
    let width = f32::from(bounds.size.width);
    let height = f32::from(bounds.size.height);
    if width <= 0. || height <= 0. || values.is_empty() {
        return;
    }
    let x_at = |col: usize| x + col as f32 * width / values.len() as f32;
    let coord = |col: usize, v: f64| {
        point(
            px((x_at(col) + x_at(col + 1)) / 2.),
            px(y + (1. - (v / max) as f32) * height),
        )
    };
    let color: Hsla = rgb(color).into();
    let mut start = 0;
    while start < values.len() {
        let Some(first) = values[start] else {
            start += 1;
            continue;
        };
        let mut end = start;
        let mut area = PathBuilder::fill();
        let mut line = PathBuilder::stroke(px(1.5));
        let a = coord(start, first);
        area.move_to(point(px(x_at(start)), px(y + height)));
        area.line_to(point(px(x_at(start)), a.y));
        line.move_to(point(px(x_at(start)), a.y));
        area.line_to(a);
        line.line_to(a);
        let mut last = a;
        while let Some(Some(v)) = values.get(end + 1) {
            end += 1;
            last = coord(end, *v);
            area.line_to(last);
            line.line_to(last);
        }
        let edge = point(px(x_at(end + 1)), last.y);
        area.line_to(edge);
        line.line_to(edge);
        area.line_to(point(edge.x, px(y + height)));
        area.close();
        if let Ok(path) = area.build() {
            w.paint_path(path, color.opacity(0.14));
        }
        if let Ok(path) = line.build() {
            w.paint_path(path, color);
        }
        start = end + 1;
    }
}

fn paint_grid(w: &mut Window, bounds: Bounds<Pixels>) {
    let (x, y) = (f32::from(bounds.origin.x), f32::from(bounds.origin.y));
    let (width, height) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
    for step in 0..5 {
        let f = step as f32 / 4.;
        draw_rect(w, x, y + f * (height - 1.), width, 1., rgb(LINE).into());
        draw_rect(w, x + f * (width - 1.), y, 1., height, rgb(LINE).into());
    }
}

fn paint_selection(
    w: &mut Window,
    bounds: Bounds<Pixels>,
    grid: Grid,
    hover: Option<usize>,
    brush: Option<(u64, u64)>,
) {
    let (x, y) = (f32::from(bounds.origin.x), f32::from(bounds.origin.y));
    let unit = f32::from(bounds.size.width) / grid.len as f32;
    let height = f32::from(bounds.size.height);
    if let Some((from, to)) = brush {
        let a = grid.index(from);
        let b = grid.index(to) + 1;
        let color: Hsla = rgb(GOLD).into();
        draw_rect(
            w,
            x + a as f32 * unit,
            y,
            (b - a) as f32 * unit,
            height,
            color.opacity(0.16),
        );
        draw_rect(w, x + a as f32 * unit, y, 1., height, color);
        draw_rect(w, x + b as f32 * unit - 1., y, 1., height, color);
    }
    if let Some(col) = hover.filter(|&i| i < grid.len) {
        draw_rect(
            w,
            x + (col as f32 + 0.5) * unit,
            y,
            1.,
            height,
            rgb(GOLD).into(),
        );
    }
}

impl AppView {
    fn focus_analytics(
        &mut self,
        scope: Scope,
        grid: Option<Grid>,
        view: View,
        cx: &mut Context<Self>,
    ) {
        let scopes = self.analytics.scopes(self.view, scope, grid, None);
        self.focus_scopes(scopes, view, None, cx);
    }

    fn open_analytics_range(
        &mut self,
        (from, to): (u64, u64),
        frame: Option<u64>,
        event_service: Option<&'static str>,
        cx: &mut Context<Self>,
    ) {
        let scopes = self
            .analytics
            .scopes(self.view, Scope::Time(from, to), None, event_service);
        self.focus_scopes(scopes, View::Packets, frame, cx);
    }

    fn analytics_header(
        &mut self,
        heading: &'static str,
        mode: Mode,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut header = row()
            .flex_shrink_0()
            .flex_wrap()
            .justify_between()
            .child(title(heading).text_size(ui_px(22.)))
            .child(spread())
            .child(
                row()
                    .child(muted("Current packet window"))
                    .child(self.range_controls(cx)),
            );
        if mode == Mode::Flows {
            header = header.child(self.metric_controls(mode, cx));
        }
        header
    }

    fn range_controls(&mut self, cx: &mut Context<Self>) -> Div {
        row().children(
            [
                (None, "All"),
                (Some(300), "5 min"),
                (Some(3600), "1 h"),
                (Some(86400), "24 h"),
            ]
            .into_iter()
            .map(|(range, label)| {
                button(
                    format!("analytics-range-{label}"),
                    label,
                    self.analytics.window_seconds == range,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.analytics.window_seconds != range {
                        this.analytics.brush = None;
                        this.analytics.window_seconds = range;
                        this.analytics.changed();
                    }
                    cx.notify();
                }))
            }),
        )
    }

    fn metric_controls(&mut self, mode: Mode, cx: &mut Context<Self>) -> Div {
        let current = if mode == Mode::Heatmap {
            self.analytics.heat_metric
        } else {
            self.analytics.flow_metric
        };
        row().children(
            [(Metric::Bytes, "Bytes"), (Metric::Packets, "Packets")]
                .into_iter()
                .map(|(metric, label)| {
                    button(format!("analytics-unit-{label}"), label, current == metric).on_click(
                        cx.listener(move |this, _, _, cx| {
                            if mode == Mode::Heatmap {
                                this.analytics.heat_metric = metric;
                            } else {
                                this.analytics.flow_metric = metric;
                            }
                            this.analytics.changed();
                            cx.notify();
                        }),
                    )
                }),
        )
    }

    fn probe(&self, mode: Mode) -> Option<(usize, Option<usize>)> {
        self.analytics
            .hover
            .filter(|&(view, ..)| view == mode)
            .map(|(_, col, service)| (col, service))
    }

    fn chart_interaction(
        &mut self,
        body: Div,
        data: Rc<Data>,
        bounds: Rc<Cell<Bounds<Pixels>>>,
        mode: Mode,
        service_rows: usize,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let grid = data.grid.expect("chart has a time grid");
        let services = service_rows != 0;
        let hit = move |position: Point<Pixels>| {
            let chart = bounds.get();
            let x = f32::from(position.x - chart.origin.x);
            let width = f32::from(chart.size.width);
            let col = ((x / width.max(1.)) * grid.len as f32).floor() as usize;
            let row = services.then(|| {
                let y = f32::from(position.y - chart.origin.y);
                (y / f32::from(chart.size.height).max(1.) * service_rows as f32) as usize
            });
            (col.min(grid.len - 1), row)
        };
        let moving = hit.clone();
        let press = hit.clone();
        let release = hit.clone();
        let click = hit.clone();
        body.id(("analytics-plot", if services { 3 } else { mode as usize }))
            .cursor_crosshair()
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                let (col, service) = moving(event.position);
                let hover = Some((mode, col, service));
                let brush = this
                    .analytics
                    .drag_anchor
                    .filter(|&(_, on_services)| mode == Mode::Heatmap && services == on_services)
                    .map(|(anchor, _)| {
                        let (a, b) = grid.range(col);
                        let (start, end) = grid.range(grid.index(anchor));
                        (start.min(a), end.max(b))
                    });
                if this.analytics.hover != hover
                    || brush.is_some_and(|brush| this.analytics.brush != Some(brush))
                {
                    this.analytics.hover = hover;
                    if brush.is_some() {
                        this.analytics.brush = brush;
                    }
                    cx.notify();
                }
            }))
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                if !*hovered
                    && this.analytics.hover.is_some_and(|(current, _, row)| {
                        current == mode && row.is_some() == services
                    })
                {
                    this.analytics.hover = None;
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    if mode == Mode::Heatmap {
                        let (col, _) = press(event.position);
                        let range = grid.range(col);
                        this.analytics.drag_anchor = Some((range.0, services));
                        this.analytics.brush = Some(range);
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseUpEvent, _, cx| {
                    if let Some((anchor, _)) =
                        this.analytics.drag_anchor.filter(|&(_, on_services)| {
                            mode == Mode::Heatmap && services == on_services
                        })
                    {
                        this.analytics.drag_anchor = None;
                        let (col, _) = release(event.position);
                        let (a, b) = grid.range(col);
                        let (start, end) = grid.range(grid.index(anchor));
                        this.analytics.brush = Some((start.min(a), end.max(b)));
                        cx.notify();
                    }
                }),
            )
            .when(mode == Mode::Heatmap, |body| {
                body.on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, event: &MouseUpEvent, _, cx| {
                        let (col, _) = hit(event.position);
                        if let Some((anchor, _)) = this
                            .analytics
                            .drag_anchor
                            .filter(|&(_, on_services)| services == on_services)
                        {
                            this.analytics.drag_anchor = None;
                            let (a, b) = grid.range(col);
                            let (start, end) = grid.range(grid.index(anchor));
                            this.analytics.brush = Some((start.min(a), end.max(b)));
                            cx.notify();
                        }
                    }),
                )
            })
            .when(mode != Mode::Heatmap, |body| {
                body.on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                    let (col, _) = click(event.position());
                    if let Some(frame) = data.bins[col].total.frame {
                        this.open_analytics_range(grid.range(col), Some(frame), None, cx);
                    }
                }))
            })
    }

    fn traffic_chart(
        &mut self,
        data: Rc<Data>,
        mode: Mode,
        metric: Metric,
        cx: &mut Context<Self>,
    ) -> Div {
        let Some(grid) = data.grid else {
            return column()
                .flex_1()
                .justify_center()
                .items_center()
                .child(muted("No timestamped packets to chart"));
        };
        let total_only = mode == Mode::Heatmap;
        let width = grid.seconds();
        let value = move |b: &Bin, i: usize| {
            let amount = metric.get(if total_only {
                b.total.count
            } else {
                b.directions[i]
            });
            metric.rate(amount, width)
        };
        let colors = if total_only {
            &[("Total", MINT)][..]
        } else {
            &DIRECTIONS[..]
        };
        let peak = data
            .bins
            .iter()
            .map(|bin| (0..colors.len()).map(|i| value(bin, i)).fold(0., f64::max))
            .fold(0., f64::max);
        let step = 10_f64.powf(peak.max(1.).log10().floor()) / 2.;
        let max = (peak.max(1.) / step).ceil() * step;
        let hovered = self.probe(mode).filter(|&(col, _)| col < grid.len);
        let brush = if total_only {
            self.analytics.brush_in(data.grid)
        } else {
            None
        };
        let bounds = Rc::new(Cell::new(Bounds::default()));
        let paint_bounds = Rc::clone(&bounds);
        let paint_data = Rc::clone(&data);
        let plot = canvas(
            move |bounds, _, _| paint_bounds.set(bounds),
            move |bounds, _, w, _| {
                paint_grid(w, bounds);
                let mut values = [None; 96];
                let samples = &mut values[..grid.len];
                for (i, &(_, color)) in colors.iter().enumerate() {
                    let mut seen = false;
                    for (sample, bin) in samples.iter_mut().zip(&paint_data.bins) {
                        let rate = value(bin, i);
                        *sample = Some(rate);
                        seen |= rate > 0.;
                    }
                    if seen {
                        paint_line(w, bounds, samples, max, color);
                    }
                }
                paint_selection(w, bounds, grid, hovered.map(|(col, _)| col), brush);
            },
        )
        .size_full();
        let interactive = self.chart_interaction(
            div().flex_1().min_h_0().min_w_0().child(plot),
            Rc::clone(&data),
            bounds,
            mode,
            0,
            cx,
        );
        let scale = column()
            .w(ui_px(66.))
            .flex_shrink_0()
            .justify_between()
            .children(
                (0..5)
                    .rev()
                    .map(|i| muted(metric.format_rate(max * f64::from(i) / 4.)).truncate()),
            );
        let hover_text = if let Some((col, _)) = hovered {
            let sample = &data.bins[col];
            let ts = clock(grid.range(col).0, grid.start, true);
            if total_only {
                format!(
                    "{ts} UTC  ·  {}  ·  {}",
                    Metric::Bytes.format(sample.total.count.bytes),
                    Metric::Packets.format(sample.total.count.packets)
                )
            } else {
                let values = DIRECTIONS
                    .iter()
                    .enumerate()
                    .map(|(i, &(name, _))| {
                        format!(
                            "{name} {}",
                            metric
                                .format_rate(metric.rate(metric.get(sample.directions[i]), width))
                        )
                    })
                    .collect::<Vec<_>>();
                format!("{ts} UTC  ·  {}", values.join("  ·  "))
            }
        } else if total_only {
            "Drag across time to select a packet range".into()
        } else {
            "Hover to inspect; click a populated bucket for packets".into()
        };
        column()
            .flex_1()
            .min_h(ui_px(142.))
            .gap_1()
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .gap_2()
                    .child(scale)
                    .child(interactive),
            )
            .child(
                row()
                    .child(div().w(ui_px(66.)))
                    .child(clock_axis(grid).flex_1()),
            )
            .child(muted(hover_text).truncate().h(ui_px(18.)))
    }

    fn event_rows(
        &mut self,
        events: &[Event],
        grid: Option<Grid>,
        heat: bool,
        metric: Metric,
        cx: &mut Context<Self>,
    ) -> Div {
        let base = grid.map_or(0, |g| g.start);
        let mut list = column().child(
            row()
                .pb_1()
                .child(title(if heat { "Events" } else { "Event log" }))
                .child(spread())
                .child(muted("UTC")),
        );
        if events.is_empty() {
            return list.child(muted("No traffic spikes or other events in this window"));
        }
        if heat {
            list = list.child(
                row()
                    .px_1()
                    .py_1()
                    .bg(rgb(LINE))
                    .child(muted("Time").w(ui_px(112.)))
                    .child(muted("Severity").w(ui_px(80.)))
                    .child(muted("Service").w(ui_px(68.)))
                    .child(muted("Event").flex_1())
                    .child(muted("Example source").w(ui_px(126.)))
                    .child(muted("Volume").w(ui_px(75.))),
            );
        }
        list.children(events.iter().copied().enumerate().map(|(i, event)| {
            let time = clock(event.range.0, base, true);
            let color = if event.warning() { GOLD } else { MINT };
            let source = event.source.map_or_else(|| "—".into(), |ip| ip.to_string());
            let mut entry = row()
                .border_t_1()
                .border_color(rgb(LINE))
                .px_1()
                .py_1()
                .text_xs()
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x1d2832)))
                .child(div().w(ui_px(112.)).flex_shrink_0().truncate().child(time));
            if heat {
                let amount = match event.kind {
                    EventKind::Spike { amount, .. } => metric.format(metric.get(amount)),
                    _ => "—".into(),
                };
                entry = entry
                    .child(
                        row()
                            .w(ui_px(80.))
                            .flex_shrink_0()
                            .child(dot(color))
                            .child(if event.warning() { "Warning" } else { "Info" }),
                    )
                    .child(
                        div()
                            .w(ui_px(68.))
                            .flex_shrink_0()
                            .truncate()
                            .child(event.label),
                    )
                    .child(div().flex_1().min_w_0().truncate().child(event.detail()))
                    .child(
                        div()
                            .w(ui_px(126.))
                            .flex_shrink_0()
                            .truncate()
                            .child(source),
                    )
                    .child(div().w(ui_px(75.)).flex_shrink_0().truncate().child(amount));
            } else {
                let detail = if event.source.is_some() {
                    format!("{} · {source}", event.detail())
                } else {
                    event.detail()
                };
                entry = entry
                    .child(dot(color))
                    .child(div().flex_1().min_w_0().truncate().child(detail));
            }
            entry
                .id(("analytics-event", i))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.open_analytics_range(
                        event.range,
                        event.frame,
                        heat.then_some(event.label),
                        cx,
                    )
                }))
        }))
    }
}

fn number_card(
    label: &str,
    value: String,
    detail: String,
    samples: Vec<Option<f64>>,
    color: u32,
) -> Div {
    let peak = samples
        .iter()
        .flatten()
        .copied()
        .fold(0., f64::max)
        .max(1e-9);
    let mut card = panel().flex_1().px_3().py_2().gap_1().child(
        row()
            .flex_wrap()
            .justify_between()
            .child(
                column()
                    .flex_grow(1.)
                    .flex_basis(ui_px(110.))
                    .child(muted(SharedString::from(label.to_owned())))
                    .child(title(value).text_size(ui_px(23.)).truncate()),
            )
            .when(!samples.is_empty(), |r| {
                r.child(
                    canvas(
                        |_, _, _| (),
                        move |b, _, w, _| paint_line(w, b, &samples, peak, color),
                    )
                    .w(relative(0.35))
                    .h(px(38.))
                    .flex_shrink_0(),
                )
            }),
    );
    if !detail.is_empty() {
        card = card.child(muted(detail).truncate());
    }
    card
}

impl AppView {
    pub fn dashboard(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let data = self.analytics_data(Mode::Dashboard);
        let Content::Dashboard(dashboard) = &data.content else {
            unreachable!();
        };
        let grid = data.grid;
        let duration = grid.map(Grid::duration);
        let rate = |metric: Metric, amount| {
            duration.map_or_else(
                || "—".into(),
                |seconds| metric.format_rate(metric.rate(amount, seconds)),
            )
        };
        let samples = |metric: Metric| {
            data.bins
                .iter()
                .map(|bin| Some(metric.get(bin.total.count) as f64))
                .collect()
        };
        let missing = data.total.packets - data.timed_total(Metric::Packets);
        let live = self
            .meta
            .rate
            .filter(|_| self.meta.query.is_empty() && self.analytics.window_seconds.is_none());
        let metrics = row()
            .flex_shrink_0()
            .items_stretch()
            .child(number_card(
                "Throughput",
                live.map_or_else(
                    || rate(Metric::Bytes, data.timed_total(Metric::Bytes)),
                    |r| Metric::Bytes.format_rate(r.bytes as f64 * 8.),
                ),
                if live.is_some() {
                    "Live · last second".into()
                } else {
                    format!("{} on wire", Metric::Bytes.format(data.total.bytes))
                },
                samples(Metric::Bytes),
                MINT,
            ))
            .child(number_card(
                "Packets/s",
                live.map_or_else(
                    || rate(Metric::Packets, data.timed_total(Metric::Packets)),
                    |r| Metric::Packets.format_rate(r.packets as f64),
                ),
                if live.is_some() {
                    "Live · last second".into()
                } else if missing > 0 {
                    format!("{missing} without timestamps")
                } else {
                    format!("{} observed", data.total.packets)
                },
                samples(Metric::Packets),
                PURPLE,
            ))
            .child(number_card(
                "Kernel drop rate",
                self.meta
                    .drop_percent()
                    .map_or_else(|| "—".into(), |p| format!("{p:.2}%")),
                if self.meta.kernel.has_totals() {
                    format!(
                        "{} dropped · {} at NIC",
                        self.meta.kernel.dropped, self.meta.kernel.interface_dropped
                    )
                } else {
                    "No kernel measurements".into()
                },
                Vec::new(),
                GOLD,
            ))
            .child(number_card(
                "Latency · TCP RTT",
                data.latency
                    .mean()
                    .map_or_else(|| "—".into(), |ms| format!("{ms:.2} ms")),
                if data.latency.count == 0 {
                    "No TCP RTT samples".into()
                } else {
                    format!("{} samples · mean", data.latency.count)
                },
                data.bins.iter().map(|bin| bin.latency.mean()).collect(),
                BLUE,
            ));
        let legend = row()
            .flex_wrap()
            .children(DIRECTIONS.iter().enumerate().map(|(i, &(name, color))| {
                row().child(dot(color)).child(muted(format!(
                    "{name} {}",
                    rate(Metric::Bytes, data.timed[i].bytes)
                )))
            }));
        let graph = panel()
            .flex_1()
            .child(
                row()
                    .flex_wrap()
                    .justify_between()
                    .child(title("Network traffic"))
                    .child(legend),
            )
            .child(self.traffic_chart(Rc::clone(&data), Mode::Dashboard, Metric::Bytes, cx));
        let protocols = panel()
            .w(relative(0.33))
            .flex_shrink_0()
            .child(
                row()
                    .justify_between()
                    .child(title("Protocol distribution"))
                    .child(muted("By wire bytes")),
            )
            .when(dashboard.protocols.is_empty(), |p| {
                p.child(muted("No packets match this view"))
            })
            .children(
                dashboard
                    .protocols
                    .iter()
                    .enumerate()
                    .map(|(i, &(protocol, bytes))| {
                        let fraction = bytes as f32 / data.total.bytes.max(1) as f32;
                        let label = protocol.name();
                        row()
                            .id(("overview-protocol", i))
                            .cursor_pointer()
                            .rounded_sm()
                            .hover(|s| s.bg(rgb(0x1d2832)))
                            .child(div().w(ui_px(51.)).text_xs().truncate().child(label))
                            .child(
                                div()
                                    .flex_1()
                                    .child(bar(fraction, PALETTE[i % PALETTE.len()])),
                            )
                            .child(
                                muted(format!("{:.1}%", fraction * 100.))
                                    .w(ui_px(48.))
                                    .flex_shrink_0()
                                    .text_right(),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.focus_analytics(
                                    Scope::Protocol(label),
                                    grid,
                                    View::Dashboard,
                                    cx,
                                )
                            }))
                    }),
            );
        let top = panel()
            .flex_1()
            .child(
                row()
                    .justify_between()
                    .child(title("Top connections"))
                    .child(muted("By wire bytes")),
            )
            .child(connection_line(
                ["Source", "Destination", "Protocol", "Rate", "Packets"],
                false,
            ))
            .when(dashboard.connections.is_empty(), |p| {
                p.child(muted("No decoded IP connections"))
            })
            .children(dashboard.connections.iter().map(|conn| {
                let id = conn.frame;
                let speed = rate(Metric::Bytes, conn.timed_bytes);
                let packets = conn.count.packets.to_string();
                connection_line(
                    [
                        &display_endpoint(conn.src),
                        &display_endpoint(conn.dst),
                        conn.protocol,
                        &speed,
                        &packets,
                    ],
                    true,
                )
                .id(("analytics-connection", id))
                .when(self.selected == Some(id), |r| {
                    r.bg(rgb(0x382e1c)).border_color(rgb(GOLD))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.focus_analytics(Scope::Session(id), grid, View::Packets, cx);
                }))
            }));
        let event_log = panel()
            .w(relative(0.46))
            .flex_shrink_0()
            .child(self.event_rows(&dashboard.events, data.grid, false, Metric::Bytes, cx));
        column()
            .id("dashboard-scroll")
            .flex_1()
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .p_3()
            .gap_3()
            .child(self.analytics_header("Overview", Mode::Dashboard, cx))
            .child(metrics)
            .child(
                div()
                    .flex()
                    .gap_3()
                    .min_h(ui_px(240.))
                    .flex_auto()
                    .flex_shrink_0()
                    .child(graph)
                    .child(protocols),
            )
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .gap_3()
                    .child(top)
                    .child(event_log),
            )
            .into_any_element()
    }
}

fn connection_line(fields: [&str; 5], clickable: bool) -> Div {
    let [source, destination, protocol, rate, packets] =
        fields.map(|field| SharedString::from(field.to_owned()));
    row()
        .border_t_1()
        .border_color(rgb(LINE))
        .px_1()
        .py_1()
        .text_xs()
        .when(clickable, |r| {
            r.cursor_pointer().hover(|s| s.bg(rgb(0x1d2832)))
        })
        .child(div().flex_1().min_w_0().truncate().child(source))
        .child(div().flex_1().min_w_0().truncate().child(destination))
        .child(div().w(ui_px(54.)).truncate().child(protocol))
        .child(div().w(ui_px(68.)).truncate().child(rate))
        .child(div().w(ui_px(64.)).truncate().text_right().child(packets))
}

fn paint_ribbons(
    w: &mut Window,
    bounds: Bounds<Pixels>,
    ribbons: &[Ribbon],
    left: f32,
    right: f32,
) {
    let x = f32::from(bounds.origin.x);
    let y = f32::from(bounds.origin.y);
    let width = f32::from(bounds.size.width);
    let height = f32::from(bounds.size.height);
    let l = x + left * width;
    let r = x + right * width;
    let mid = (l + r) / 2.;
    for ribbon in ribbons {
        let y0 = y + ribbon.origin * height;
        let y1 = y + ribbon.target * height;
        let h = ribbon.height * height;
        let p = |x, y| point(px(x), px(y));
        let mut path = PathBuilder::fill();
        path.move_to(p(l, y0));
        path.cubic_bezier_to(p(r, y1), p(mid, y0), p(mid, y1));
        path.line_to(p(r, y1 + h));
        path.cubic_bezier_to(p(l, y0 + h), p(mid, y1 + h), p(mid, y0 + h));
        path.close();
        let color: Hsla = rgb(ribbon.color).into();
        if let Ok(path) = path.build() {
            w.paint_path(path, color.opacity(0.46));
        }
    }
}

fn paint_nodes<T>(
    w: &mut Window,
    bounds: Bounds<Pixels>,
    nodes: &[Node<T>],
    x: f32,
    color: impl Fn(usize) -> u32,
) {
    let l = f32::from(bounds.origin.x) + x * f32::from(bounds.size.width);
    let top = f32::from(bounds.origin.y);
    let height = f32::from(bounds.size.height);
    for (i, node) in nodes.iter().enumerate() {
        draw_rect(
            w,
            l - 3.,
            top + node.start * height,
            6.,
            node.height * height,
            rgb(color(i)).into(),
        );
    }
}

fn flow_node<T>(
    node: &Node<T>,
    x: f32,
    width: f32,
    label: String,
    metric: Metric,
    center: bool,
) -> Div {
    let top = node.start + node.height / 2.;
    row()
        .absolute()
        .top(relative(top))
        .mt(ui_px(-10.))
        .left(relative(x))
        .w(relative(width))
        .h(ui_px(20.))
        .px_1()
        .rounded_sm()
        .text_xs()
        .min_w_0()
        .when(center, |r| {
            r.bg(rgb(0x161f27)).border_1().border_color(rgb(LINE))
        })
        .child(div().truncate().flex_1().min_w_0().child(label))
        .child(muted(metric.format(node.amount)).truncate().flex_shrink_0())
}

fn host_label(group: Group<Option<IpAddr>>) -> String {
    match group {
        Group::Item(Some(ip)) => ip.to_string(),
        Group::Item(None) => "Unknown address".into(),
        Group::Other => "Other".into(),
    }
}

impl AppView {
    pub fn flows(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let data = self.analytics_data(Mode::Flows);
        let Content::Flows(flow) = &data.content else {
            unreachable!();
        };
        let metric = self.analytics.flow_metric;
        let grid = data.grid;
        const LEFT: f32 = 0.22;
        const CENTER: f32 = 0.50;
        const RIGHT: f32 = 0.78;
        let paint_data = Rc::clone(&data);
        let bounds = Rc::new(Cell::new(Bounds::default()));
        let measured = bounds.clone();
        let graph = canvas(
            move |b, _, _| measured.set(b),
            move |bounds, _, w, _| {
                let Content::Flows(flow) = &paint_data.content else {
                    unreachable!();
                };
                paint_ribbons(w, bounds, &flow.inbound, LEFT, CENTER);
                paint_ribbons(w, bounds, &flow.outbound, CENTER, RIGHT);
                paint_nodes(w, bounds, &flow.sources, LEFT, |_| MINT);
                paint_nodes(w, bounds, &flow.protocols, CENTER, |i| PALETTE[i]);
                paint_nodes(w, bounds, &flow.destinations, RIGHT, |_| BLUE);
            },
        )
        .size_full();
        let click_data = data.clone();
        let graph = div()
            .id("flow-bands")
            .size_full()
            .child(graph)
            .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                let Content::Flows(flow) = &click_data.content else {
                    return;
                };
                let b = bounds.get();
                let local = event.position() - b.origin;
                let x = f32::from(local.x) / f32::from(b.size.width);
                let y = f32::from(local.y) / f32::from(b.size.height);
                if !(LEFT..=RIGHT).contains(&x) {
                    return;
                }
                let source = x < CENTER;
                let ratio = if source {
                    (x - LEFT) / (CENTER - LEFT)
                } else {
                    (x - CENTER) / (RIGHT - CENTER)
                };
                if let Some(band) = flow.band(source, ratio, y) {
                    this.focus_analytics(Scope::Band(band), grid, View::Packets, cx);
                }
            }));
        let labeled = div()
            .relative()
            .flex_1()
            .min_h(ui_px(320.))
            .min_w_0()
            .child(graph)
            .when(flow.protocols.is_empty(), |r| {
                r.child(
                    div()
                        .absolute()
                        .top(relative(0.45))
                        .w_full()
                        .text_center()
                        .child(muted("No flow volume in this window")),
                )
            })
            .children(flow.sources.iter().enumerate().map(|(i, node)| {
                let el = flow_node(
                    node,
                    0.,
                    LEFT - 0.012,
                    host_label(node.group),
                    metric,
                    false,
                )
                .id(("flow-source", i));
                if let Group::Item(Some(ip)) = node.group {
                    el.cursor_pointer()
                        .hover(|s| s.bg(rgb(0x1d2832)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.focus_analytics(Scope::Host(ip), grid, View::Flows, cx)
                        }))
                } else {
                    el
                }
            }))
            .children(flow.protocols.iter().enumerate().map(|(i, node)| {
                let label = match node.group {
                    Group::Item(label) => label,
                    Group::Other => "Other",
                };
                let el = flow_node(node, CENTER - 0.10, 0.20, label.into(), metric, true)
                    .id(("flow-protocol-node", i));
                if let Group::Item(label) = node.group {
                    el.cursor_pointer()
                        .hover(|s| s.border_color(rgb(PALETTE[i])))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.analytics.flow_protocol =
                                (this.analytics.flow_protocol != Some(label)).then_some(label);
                            this.analytics.changed();
                            cx.notify();
                        }))
                } else {
                    el
                }
            }))
            .children(flow.destinations.iter().enumerate().map(|(i, node)| {
                let el = flow_node(
                    node,
                    RIGHT + 0.012,
                    1. - RIGHT - 0.012,
                    host_label(node.group),
                    metric,
                    false,
                )
                .id(("flow-destination", i));
                if let Group::Item(Some(ip)) = node.group {
                    el.cursor_pointer()
                        .hover(|s| s.bg(rgb(0x1d2832)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.focus_analytics(Scope::Host(ip), grid, View::Flows, cx)
                        }))
                } else {
                    el
                }
            }));
        let chips = row()
            .flex_shrink_0()
            .flex_wrap()
            .child(
                button(
                    "flow-show-all",
                    "All traffic",
                    self.analytics.flow_protocol.is_none(),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.analytics.flow_protocol = None;
                    this.analytics.changed();
                    cx.notify();
                })),
            )
            .children(
                self.analytics
                    .all_flow_protocols
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(i, protocol)| {
                        button(
                            ("flow-proto-chip", i),
                            protocol,
                            self.analytics.flow_protocol == Some(protocol),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.analytics.flow_protocol = (this.analytics.flow_protocol
                                != Some(protocol))
                            .then_some(protocol);
                            this.analytics.changed();
                            cx.notify();
                        }))
                    }),
            );
        let columns = column()
            .flex_1()
            .gap_2()
            .p_2()
            .child(
                row()
                    .justify_between()
                    .child(muted("SOURCES"))
                    .child(muted("PROTOCOLS"))
                    .child(muted("DESTINATIONS")),
            )
            .child(labeled)
            .child(chips);
        let talker_max = flow.talkers.first().map_or(1, |(_, n)| *n);
        let talks = panel()
            .w(relative(0.24))
            .flex_shrink_0()
            .child(title("Top talkers"))
            .child(muted("Endpoint volume · sent + received"))
            .when(flow.talkers.is_empty(), |r| {
                r.child(muted("No known IP endpoints"))
            })
            .children(flow.talkers.iter().enumerate().map(|(i, &(ip, amount))| {
                column()
                    .id(("flow-talker", i))
                    .flex_none()
                    .gap_1()
                    .py_1()
                    .px_1()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x1d2832)))
                    .child(
                        row()
                            .text_xs()
                            .child(muted(format!("{}.", i + 1)))
                            .child(div().truncate().flex_1().min_w_0().child(ip.to_string()))
                            .child(div().flex_shrink_0().child(metric.format(amount))),
                    )
                    .child(bar(
                        amount as f32 / talker_max as f32,
                        if i == 0 { GOLD } else { MINT },
                    ))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.focus_analytics(Scope::Host(ip), grid, View::Flows, cx)
                    }))
            }));
        let direction_legend = row().flex_wrap().children(
            DIRECTIONS
                .into_iter()
                .map(|(name, color)| row().child(dot(color)).child(muted(name))),
        );
        column()
            .id("flows-scroll")
            .flex_1()
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .p_3()
            .gap_3()
            .child(self.analytics_header("Flow graph", Mode::Flows, cx))
            .child(
                div()
                    .flex()
                    .flex_auto()
                    .flex_shrink_0()
                    .min_h(ui_px(392.))
                    .gap_3()
                    .child(columns)
                    .child(talks),
            )
            .child(
                panel()
                    .flex_shrink_0()
                    .child(
                        row()
                            .flex_wrap()
                            .justify_between()
                            .child(title("Traffic over time"))
                            .child(direction_legend),
                    )
                    .child(self.traffic_chart(Rc::clone(&data), Mode::Flows, metric, cx)),
            )
            .into_any_element()
    }
}

const HEAT_COLORS: [u32; 8] = [
    0x102025, 0x103035, 0x134944, 0x19695a, 0x258c71, 0x36b38f, 0x51d4a7, 0x8bf5c9,
];

fn paint_heatmap(
    w: &mut Window,
    bounds: Bounds<Pixels>,
    heat: &Heatmap,
    grid: Grid,
    metric: Metric,
    hover: Option<(usize, Option<usize>)>,
    brush: Option<(u64, u64)>,
) {
    let (x, y) = (f32::from(bounds.origin.x), f32::from(bounds.origin.y));
    let width = f32::from(bounds.size.width) / grid.len as f32;
    let cell_width = (width - 1.).max(width * 0.65);
    let row_height = f32::from(bounds.size.height) / heat.rows.len() as f32;
    for (row, service) in heat.rows.iter().enumerate() {
        let top = y + row as f32 * row_height;
        for (col, (&sample, &peak)) in service.samples.iter().zip(&service.peaks).enumerate() {
            let amount = metric.get(sample.count);
            let intensity = if amount > 0 && heat.max > 0 {
                (1 + ((amount as f64 / heat.max as f64).sqrt() * 6.) as usize)
                    .min(HEAT_COLORS.len() - 1)
            } else {
                0
            };
            let color = if peak.is_some() {
                GOLD
            } else {
                HEAT_COLORS[intensity]
            };
            draw_rect(
                w,
                x + col as f32 * width,
                top,
                cell_width,
                row_height - 2.,
                rgb(color).into(),
            );
        }
    }
    paint_selection(w, bounds, grid, hover.map(|(col, _)| col), brush);
    if let Some((col, Some(row))) =
        hover.filter(|&(_, row)| row.is_some_and(|r| r < heat.rows.len()))
    {
        let left = x + col as f32 * width;
        let top = y + row as f32 * row_height;
        let color = rgb(GOLD).into();
        draw_rect(w, left, top, cell_width, 1., color);
        draw_rect(w, left, top + row_height - 2., cell_width, 1., color);
    }
}

impl AppView {
    fn heat_filters(&mut self, heat: &Heatmap, cx: &mut Context<Self>) -> Stateful<Div> {
        let direction = self.analytics.heat.direction;
        let total: u64 = heat.protocols.iter().map(|&(_, n)| n).sum();
        let filters = column()
            .flex_none()
            .gap_2()
            .child(row().justify_between().child(title("Filters")).child(
                button("reset-heat-filters", "Reset", false).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.analytics.window_seconds = None;
                        this.analytics.heat = HeatFilter::default();
                        this.analytics.brush = None;
                        this.analytics.changed();
                        cx.notify();
                    },
                )),
            ))
            .child(muted("Time range"))
            .child(self.range_controls(cx).flex_wrap())
            .child(muted("Direction").pt_2())
            .child(
                row().flex_wrap().children(
                    [
                        (None, "All"),
                        (Some(Direction::Inbound), "RX"),
                        (Some(Direction::Outbound), "TX"),
                        (Some(Direction::Local), "Local"),
                        (Some(Direction::Unknown), "Unknown"),
                    ]
                    .into_iter()
                    .map(|(choice, name)| {
                        button(format!("heat-direction-{name}"), name, direction == choice)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.analytics.heat.direction = choice;
                                this.analytics.changed();
                                cx.notify();
                            }))
                    }),
                ),
            )
            .child(muted("Protocols").pt_2())
            .children(
                heat.protocols
                    .iter()
                    .enumerate()
                    .map(|(i, &(protocol, amount))| {
                        let enabled = !self.analytics.heat.hidden_protocols.contains(&protocol);
                        row()
                            .id(("heat-transport", i))
                            .text_xs()
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(LINE)))
                            .child(
                                div()
                                    .text_color(rgb(if enabled { MINT } else { DIM }))
                                    .child(if enabled { "☑" } else { "☐" }),
                            )
                            .child(protocol.name())
                            .child(spread())
                            .child(muted(format!(
                                "{:.1}%",
                                100. * amount as f64 / total.max(1) as f64
                            )))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this.analytics.heat.hidden_protocols.remove(&protocol) {
                                    this.analytics.heat.hidden_protocols.insert(protocol);
                                }
                                this.analytics.changed();
                                cx.notify();
                            }))
                    }),
            )
            .child(muted("Services · decoded or inferred by port").pt_2())
            .children(
                heat.services
                    .iter()
                    .copied()
                    .enumerate()
                    .map(|(i, service)| {
                        let enabled = !self.analytics.heat.hidden_services.contains(service);
                        row()
                            .id(("heat-service", i))
                            .text_xs()
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(LINE)))
                            .child(
                                div()
                                    .text_color(rgb(if enabled { MINT } else { DIM }))
                                    .child(if enabled { "☑" } else { "☐" }),
                            )
                            .child(service)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this.analytics.heat.hidden_services.remove(service) {
                                    this.analytics.heat.hidden_services.insert(service);
                                }
                                this.analytics.changed();
                                cx.notify();
                            }))
                    }),
            );
        panel()
            .id("heat-filters")
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .w(ui_px(190.))
            .flex_shrink_0()
            .child(filters)
    }

    fn heat_cells(&mut self, data: Rc<Data>, heat: &Heatmap, cx: &mut Context<Self>) -> Div {
        let Some(grid) = data.grid.filter(|_| !heat.rows.is_empty()) else {
            return column()
                .items_center()
                .py_8()
                .child(muted("No timestamped traffic matches these filters"));
        };
        let metric = self.analytics.heat_metric;
        let brush = self.analytics.brush_in(data.grid);
        let hovered = self.probe(Mode::Heatmap);
        let bounds = Rc::new(Cell::new(Bounds::default()));
        let paint_bounds = Rc::clone(&bounds);
        let paint_data = Rc::clone(&data);
        let cells = canvas(
            move |bounds, _, _| paint_bounds.set(bounds),
            move |bounds, _, w, _| {
                let Content::Heatmap(heat) = &paint_data.content else {
                    unreachable!();
                };
                paint_heatmap(w, bounds, heat, grid, metric, hovered, brush);
            },
        )
        .size_full();
        let interaction = self.chart_interaction(
            div()
                .h(ui_px(HEAT_ROW * heat.rows.len() as f32))
                .flex_1()
                .min_w_0()
                .child(cells),
            data,
            bounds,
            Mode::Heatmap,
            heat.rows.len(),
            cx,
        );
        let hovered = hovered.and_then(|(col, row)| {
            let row = heat.rows.get(row?)?;
            let sample = row.samples.get(col)?;
            let peak = row.peaks[col]
                .map_or_else(String::new, |ratio| format!("  ·  ⚠ {ratio:.1}× baseline"));
            Some(format!(
                "{}  {} UTC  ·  {}  ·  {}{peak}",
                row.label,
                clock(grid.range(col).0, grid.start, true),
                Metric::Bytes.format(sample.count.bytes),
                Metric::Packets.format(sample.count.packets)
            ))
        });
        let labels = column().w(ui_px(66.)).flex_shrink_0().children(
            heat.rows
                .iter()
                .map(|row| muted(row.label).h(ui_px(HEAT_ROW)).truncate()),
        );
        let legend = row()
            .child(muted("Low"))
            .children(HEAT_COLORS.into_iter().map(dot))
            .child(muted("High"))
            .child(dot(GOLD))
            .child(muted("Spike"));
        let bucket = if grid.width < NS {
            format!("{:.1} ms", grid.width as f64 / 1e6)
        } else if grid.width >= 60 * NS {
            format!("{:.1} min", grid.seconds() / 60.)
        } else {
            format!("{:.1} s", grid.seconds())
        };
        column()
            .gap_1()
            .child(div().flex().gap_2().child(labels).child(interaction))
            .child(
                row()
                    .child(div().w(ui_px(66.)))
                    .child(clock_axis(grid).flex_1()),
            )
            .child(
                row()
                    .justify_between()
                    .child(
                        muted(hovered.unwrap_or_else(|| format!("{bucket} buckets · UTC")))
                            .truncate(),
                    )
                    .child(legend),
            )
    }

    pub fn heatmap(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let data = self.analytics_data(Mode::Heatmap);
        let Content::Heatmap(heat) = &data.content else {
            unreachable!();
        };
        let metric = self.analytics.heat_metric;
        let filter = self.heat_filters(heat, cx);
        let buckets = row().children(
            [(0, "Auto"), (60, "1 min"), (900, "15 min")]
                .into_iter()
                .map(|(seconds, name)| {
                    button(
                        format!("heat-bucket-{seconds}"),
                        name,
                        self.analytics.heat_bucket == seconds,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.analytics.heat_bucket = seconds;
                        this.analytics.changed();
                        cx.notify();
                    }))
                }),
        );
        let header = row()
            .flex_shrink_0()
            .flex_wrap()
            .child(title("Heatmap").text_size(ui_px(22.)))
            .child(spread())
            .child(self.metric_controls(Mode::Heatmap, cx))
            .child(buckets);
        let total = column()
            .flex_shrink_0()
            .child(title("Total traffic"))
            .child(self.traffic_chart(Rc::clone(&data), Mode::Heatmap, metric, cx));
        let brush = if let Some((from, to)) = self.analytics.brush_in(data.grid) {
            row()
                .flex_wrap()
                .child(muted(format!(
                    "Selected · {}–{} UTC",
                    clock(from, from, true),
                    clock(to, from, true)
                )))
                .child(
                    button("open-heat-range", "Open packets", true).on_click(cx.listener(
                        move |this, _, _, cx| {
                            let frame = this
                                .visible
                                .iter()
                                .map(|&i| &this.packets[i])
                                .find(|p| {
                                    p.frame.timestamp().is_some_and(|ts| ts >= from && ts <= to)
                                        && this.analytics.heat.matches(p)
                                })
                                .map(|p| p.frame.id);
                            this.open_analytics_range((from, to), frame, None, cx);
                        },
                    )),
                )
                .child(
                    button("clear-heat-range", "Clear", false).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.analytics.brush = None;
                            cx.notify();
                        },
                    )),
                )
        } else {
            muted("Drag across the chart or service cells to select a time range")
        };
        let cells = self.heat_cells(Rc::clone(&data), heat, cx);
        let events = self.event_rows(&heat.events, data.grid, true, metric, cx);
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .p_3()
            .gap_3()
            .child(filter)
            .child(
                column()
                    .id("heatmap-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
                    .gap_2()
                    .child(header)
                    .child(total)
                    .child(cells.flex_shrink_0())
                    .child(brush.flex_shrink_0())
                    .child(
                        panel()
                            .id("heat-events")
                            .flex_shrink_0()
                            .overflow_x_scroll()
                            .restrict_scroll_to_axis()
                            .child(events.when(!heat.events.is_empty(), |s| s.min_w(ui_px(664.)))),
                    ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn ribbon_pick_honors_direction_and_grouped_remainder() {
        let mut counts = FlowCounts::default();
        let mut p = Packet::default();
        p.parsed.dst = Some("10.0.0.1".parse().unwrap());
        for i in 1..=8 {
            p.parsed.src = Some(IpAddr::from([192, 0, 2, i]));
            counts.add(&p, 10 - i as u64);
        }
        let flow = counts.layout();
        let last = flow.inbound.last().unwrap();
        let hit = flow
            .band(true, 0.5, (last.origin + last.target + last.height) * 0.5)
            .unwrap();
        assert!(hit.matches(&p));
        p.parsed.src = Some(IpAddr::from([192, 0, 2, 7]));
        assert!(hit.matches(&p));
        p.parsed.src = Some(IpAddr::from([192, 0, 2, 1]));
        assert!(!hit.matches(&p));
    }
    #[test]
    fn flow_drilldown_uses_the_displayed_interval_and_decoded_label() {
        let mut p = Packet::default();
        p.parsed.src = Some(IpAddr::from([192, 0, 2, 1]));
        p.parsed.protocol = Protocol::Udp;
        p.parsed.application = Some("DNS");
        let mut counts = FlowCounts::default();
        counts.add(&p, 1);
        let band = counts.layout().band(true, 0.5, 0.5).unwrap();
        let analytics = Analytics {
            window_seconds: Some(300),
            flow_protocol: Some("DNS"),
            ..Default::default()
        };
        let mut query = crate::Query::default();
        let grid = Grid::new(300 * NS, 600 * NS, 0, 64);
        for scope in analytics.scopes(View::Flows, Scope::Band(band), Some(grid), None) {
            query.narrow(scope, None);
        }
        for (time, expected) in [
            (grid.start - 1, false),
            (grid.start, true),
            (grid.end, true),
            (grid.end + 1, false),
        ] {
            p.frame.ts_ns = time;
            assert_eq!(query.matches(&p), expected);
        }
        let mut bucket = crate::Query::default();
        for scope in analytics.scopes(View::Flows, Scope::Time(0, NS), None, None) {
            bucket.narrow(scope, None);
        }
        p.frame.ts_ns = 0;
        assert!(bucket.matches(&p));
        p.parsed.application = None;
        assert!(!bucket.matches(&p));
    }

    #[test]
    fn heat_drilldown_freezes_direction_transport_and_inferred_service() {
        let mut analytics = Analytics::default();
        analytics.heat.direction = Some(Direction::Inbound);
        analytics.heat.hidden_protocols.insert(Protocol::Udp);
        analytics.heat.hidden_services.insert("SSH");
        let mut query = crate::Query::default();
        for scope in analytics.scopes(View::Heatmap, Scope::Time(0, NS), None, None) {
            query.narrow(scope, None);
        }
        analytics.heat = HeatFilter::default();
        let mut p = Packet::default();
        p.parsed.protocol = Protocol::Tcp;
        p.frame.direction = Direction::Inbound;
        p.parsed.src_port = Some(443);
        assert!(query.matches(&p));
        p.frame.direction = Direction::Outbound;
        assert!(!query.matches(&p));
        p.frame.direction = Direction::Inbound;
        p.parsed.src_port = Some(22);
        assert!(!query.matches(&p));
        p.parsed.src_port = Some(53);
        p.parsed.protocol = Protocol::Udp;
        assert!(!query.matches(&p));
        let mut event = crate::Query::default();
        for scope in analytics.scopes(View::Heatmap, Scope::Time(0, NS), None, Some("DNS")) {
            event.narrow(scope, None);
        }
        assert!(event.matches(&p));
        p.parsed.application = Some("DHCP");
        assert!(!event.matches(&p));
    }

    #[test]
    fn heat_selection_is_clipped_only_while_the_filtered_page_is_visible() {
        let analytics = Analytics {
            brush: Some((10, 50)),
            ..Default::default()
        };
        let selection = |start, end| analytics.brush_in(Some(Grid::new(start, end, 0, 96)));
        assert_eq!(selection(20, 40), Some((20, 40)));
        assert_eq!(selection(100, 200), None);
        assert_eq!(analytics.brush_in(None), None);
        assert_eq!(selection(0, 60), Some((10, 50)));
    }

    #[test]
    fn capped_buckets_keep_boundary_packets_and_support_inclusive_drilldown() {
        let grid = Grid::new(100 * NS, 12_000 * NS, NS, 96);
        assert_eq!(grid.len, 96);
        assert_eq!(grid.range(grid.index(grid.end)).1, grid.end);
        let boundary = grid.start + grid.width;
        assert_eq!(grid.range(grid.index(boundary)).0, boundary);
        assert_eq!(grid.range(grid.index(boundary - 1)).1 + 1, boundary);
    }

    #[test]
    fn other_preserves_band_weight_and_named_nodes() {
        let origin = nodes(
            HashMap::from([("a", 8), ("b", 4), ("c", 3)]),
            1,
            15,
            0.05,
            0.1,
        );
        let target = nodes(HashMap::from([("tls", 9), ("dns", 6)]), 1, 15, 0.05, 0.1);
        let links = ribbons(
            &origin,
            &target,
            HashMap::from([
                (("a", "tls"), 8),
                (("b", "dns"), 4),
                (("c", "dns"), 2),
                (("c", "tls"), 1),
            ]),
            0.05,
            true,
        );
        assert!(matches!(origin[1].group, Group::Other));
        assert_eq!(origin[1].amount, 7);
        assert_eq!(links.len(), 3);
        let heights: f32 = links.iter().map(|link| link.height).sum();
        assert!((heights - 0.75).abs() < 1e-6);
        assert!((links[2].height - 0.30).abs() < 1e-6);
    }

    #[test]
    fn spike_uses_observed_history_and_is_not_triggered_by_empty_bins() {
        let values = [0., 10., 12., 0., 11., 60., 0., 11.];
        assert_eq!(spike(2, |i| values[i]), None);
        assert_eq!(spike(5, |i| values[i]), Some(60. / 11.));
        assert_eq!(spike(7, |i| values[i]), None);
    }
}

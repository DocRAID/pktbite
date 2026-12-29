use crate::flow::{Activity, Directions, Snapshot, Traffic};
use crate::model::{AnalysisLevel, FlowKey};
use crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::Clear;
use ratatui::Frame;
use std::borrow::Cow;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;

pub enum Action {
    None,
    Back,
    Focus(FlowKey),
    Goto(u64),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Overview,
    Conversations,
    Endpoints,
    Interfaces,
    Latency,
    Expert,
}

const TABS: [Tab; 6] = [
    Tab::Overview,
    Tab::Conversations,
    Tab::Endpoints,
    Tab::Interfaces,
    Tab::Latency,
    Tab::Expert,
];

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Conversations => "Conversations",
            Self::Endpoints => "Endpoints",
            Self::Interfaces => "Interfaces",
            Self::Latency => "TCP / DNS",
            Self::Expert => "Expert",
        }
    }

    fn len(self, s: &Snapshot) -> usize {
        match self {
            Self::Conversations => s.flows.len(),
            Self::Endpoints => s.endpoints.len(),
            Self::Interfaces => s.interfaces.len(),
            Self::Expert => s.findings.len(),
            _ => 0,
        }
    }
}

// Keep the identity, not the changing byte rank or log position.
enum Selection {
    Flow(FlowKey),
    Ip(IpAddr),
    Interface(Arc<str>, Option<u32>),
    Finding(u64),
}

impl Selection {
    fn at(tab: Tab, s: &Snapshot, i: usize) -> Option<Self> {
        Some(match tab {
            Tab::Conversations => Self::Flow(s.flows.get(i)?.key.clone()),
            Tab::Endpoints => Self::Ip(s.endpoints.get(i)?.ip),
            Tab::Interfaces => {
                let (name, stats) = s.interfaces.get(i)?;
                Self::Interface(name.clone(), stats.if_index)
            }
            Tab::Expert => Self::Finding(s.findings.get(i)?.id),
            _ => return None,
        })
    }

    fn index(&self, s: &Snapshot, previous: usize) -> Option<usize> {
        fn locate<T>(items: &[T], previous: usize, matches: impl Fn(&T) -> bool) -> Option<usize> {
            if items.get(previous).is_some_and(&matches) {
                Some(previous)
            } else {
                items.iter().position(matches)
            }
        }
        match self {
            Self::Flow(key) => locate(&s.flows, previous, |f| &f.key == key),
            Self::Ip(ip) => locate(&s.endpoints, previous, |e| e.ip == *ip),
            Self::Interface(name, index) => locate(&s.interfaces, previous, |(n, stats)| {
                n == name && stats.if_index == *index
            }),
            Self::Finding(id) => locate(&s.findings, previous, |f| f.id == *id),
        }
    }
}

#[derive(Default)]
struct Cursor {
    index: usize,
    first: usize,
    rows: usize,
    selected: Option<Selection>,
}

impl Cursor {
    fn sync(&mut self, tab: Tab, s: &Snapshot) {
        if let Some(i) = self
            .selected
            .as_ref()
            .and_then(|sel| sel.index(s, self.index))
        {
            self.index = i;
        } else {
            self.select(tab, s, self.index);
        }
    }

    fn select(&mut self, tab: Tab, s: &Snapshot, index: usize) {
        self.index = index.min(tab.len(s).saturating_sub(1));
        self.selected = Selection::at(tab, s, self.index);
    }

    fn viewport(&mut self, len: usize, rows: usize) -> std::ops::Range<usize> {
        self.rows = rows;
        self.first = self.first.min(self.index).min(len.saturating_sub(rows));
        self.first = self.first.max((self.index + 1).saturating_sub(rows.max(1)));
        self.first..(self.first + rows).min(len)
    }
}

#[derive(Default)]
pub struct Dashboard {
    tab: Tab,
    cursors: [Cursor; TABS.len()],
}

impl Dashboard {
    pub fn open_flows(&mut self) {
        self.tab = Tab::Conversations;
    }
    pub fn open_overview(&mut self) {
        self.tab = Tab::Overview;
    }

    pub fn key(&mut self, code: KeyCode, snap: &Snapshot) -> Action {
        let tab = self.tab;
        match code {
            KeyCode::Esc | KeyCode::Char('q') => return Action::Back,
            KeyCode::Tab | KeyCode::Right => {
                self.tab = TABS[(tab as usize + 1) % TABS.len()];
                return Action::None;
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = TABS[(tab as usize + TABS.len() - 1) % TABS.len()];
                return Action::None;
            }
            _ => {}
        }
        if snap.rankings_pending {
            return Action::None;
        }
        let c = &mut self.cursors[tab as usize];
        c.sync(tab, snap);
        if c.selected.is_none() {
            return Action::None;
        }
        let index = match code {
            KeyCode::Char('j') | KeyCode::Down => c.index + 1,
            KeyCode::Char('k') | KeyCode::Up => c.index.saturating_sub(1),
            KeyCode::PageDown => c.index + c.rows.max(1),
            KeyCode::PageUp => c.index.saturating_sub(c.rows.max(1)),
            KeyCode::Home => 0,
            KeyCode::End => tab.len(snap) - 1,
            KeyCode::Enter => {
                return match tab {
                    Tab::Conversations => Action::Focus(snap.flows[c.index].key.clone()),
                    Tab::Endpoints => Action::Goto(snap.endpoints[c.index].activity.last_id),
                    Tab::Interfaces => Action::Goto(snap.interfaces[c.index].1.last_id),
                    Tab::Expert => Action::Goto(snap.findings[c.index].id),
                    _ => Action::None,
                }
            }
            _ => return Action::None,
        };
        c.select(tab, snap, index);
        Action::None
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect, snap: &Snapshot) {
        if area.is_empty() {
            return;
        }
        f.render_widget(Clear, area);
        tabs(f, area, self.tab);
        let body = below(area, 1);
        if snap.level < AnalysisLevel::Standard
            && !matches!(self.tab, Tab::Overview | Tab::Interfaces)
        {
            line(
                f,
                body,
                0,
                "This section requires --analysis standard or deep",
                Color::Yellow,
            );
            return;
        }
        match self.tab {
            Tab::Overview => overview(f, body, snap),
            Tab::Latency => latency(f, body, snap),
            _ if snap.rankings_pending => line(f, body, 0, "Loading rankings...", Color::Yellow),
            tab => {
                let c = &mut self.cursors[tab as usize];
                c.sync(tab, snap);
                listing(f, body, tab, snap, c);
            }
        }
    }
}

fn below(area: Rect, lines: u16) -> Rect {
    let skip = area.height.min(lines);
    Rect::new(area.x, area.y + skip, area.width, area.height - skip)
}

fn line(f: &mut Frame, area: Rect, row: u16, text: impl AsRef<str>, style: impl Into<Style>) {
    if row < area.height && area.width != 0 {
        f.buffer_mut().set_stringn(
            area.x,
            area.y + row,
            text.as_ref(),
            area.width as usize,
            style.into(),
        );
    }
}

fn highlight() -> Style {
    Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD)
}

fn tabs(f: &mut Frame, a: Rect, active: Tab) {
    let width = TABS.iter().map(|t| t.title().len() + 2).sum::<usize>();
    if width > a.width as usize {
        line(
            f,
            a,
            0,
            format!(
                "{}  {}/{}   Tab / arrows",
                active.title(),
                active as usize + 1,
                TABS.len()
            ),
            highlight(),
        );
        return;
    }
    let mut x = a.x;
    for tab in TABS {
        let style = if active == tab {
            highlight()
        } else {
            Style::default().fg(Color::Gray)
        };
        let label = format!(" {} ", tab.title());
        f.buffer_mut().set_string(x, a.y, &label, style);
        x += label.len() as u16;
    }
}

pub fn compact(value: u64) -> String {
    if value < 1_000_000 {
        return value.to_string();
    }
    let mut n = value as f64 / 1_000_000.0;
    for suffix in ["M", "G", "T", "P", "E"] {
        if n < 1000.0 {
            return format!("{n:.1}{suffix}");
        }
        n /= 1000.0;
    }
    unreachable!("u64 fits in exa units")
}

pub fn duration(ns: Option<u64>) -> String {
    match ns {
        None => "-".to_owned(),
        Some(n) if n < 1_000 => format!("{n}ns"),
        Some(n) if n < 1_000_000 => format!("{:.3}us", n as f64 / 1e3),
        Some(n) if n < 1_000_000_000 => format!("{:.3}ms", n as f64 / 1e6),
        Some(n) => format!("{:.3}s", n as f64 / 1e9),
    }
}

fn overview(f: &mut Frame, a: Rect, s: &Snapshot) {
    line(
        f,
        a,
        0,
        format!(
            "All packets: {}   {} bytes   |   {} pkt/s   {} bit/s",
            s.total.packets,
            s.total.bytes,
            compact(s.pps),
            compact(s.bps)
        ),
        Color::Cyan,
    );
    line(
        f,
        a,
        1,
        if s.level < AnalysisLevel::Standard {
            format!(
                "{} untimed   |   session analysis and expert findings disabled",
                s.counters.untimed
            )
        } else {
            format!(
                "{} sessions   {} retained tuples   {} expert packets   {} untimed",
                s.counters.sessions, s.flow_count, s.counters.findings, s.counters.untimed
            )
        },
        Color::Gray,
    );
    let mut body = below(a, 2);
    if body.height >= 8 {
        line(
            f,
            body,
            0,
            "Direction       Packets           Bytes    Byte share",
            Color::Cyan,
        );
        let d = s.directions;
        for (i, (name, t)) in [
            ("Inbound", d.inbound),
            ("Outbound", d.outbound),
            ("Local", d.local),
            ("Unknown", d.unknown),
        ]
        .into_iter()
        .enumerate()
        {
            let share = t.bytes as f64 * 100.0 / s.total.bytes.max(1) as f64;
            line(
                f,
                body,
                1 + i as u16,
                format!(
                    "{name:<10} {:>12} {:>15}    {share:>6.2}%",
                    t.packets, t.bytes
                ),
                Color::Gray,
            );
        }
        body = below(body, 5);
    } else if body.height > 2 {
        line(f, body, 0, direction_bytes(s.directions), Color::Gray);
        body = below(body, 1);
    }
    let first = if body.height >= 4 {
        body.height.div_ceil(2)
    } else {
        body.height
    };
    graph(
        f,
        Rect {
            height: first,
            ..body
        },
        &s.history,
        "bit/s",
        |t| t.bytes.saturating_mul(8),
        Color::Green,
    );
    graph(
        f,
        below(body, first),
        &s.history,
        "pkt/s",
        |t| t.packets,
        Color::Cyan,
    );
}

fn graph(
    f: &mut Frame,
    a: Rect,
    history: &[Traffic],
    unit: &str,
    value: fn(&Traffic) -> u64,
    color: Color,
) {
    if a.is_empty() || history.is_empty() {
        return;
    }
    let visible = history.len().min(a.width as usize);
    let bins = &history[history.len() - visible..];
    let peak = bins.iter().map(value).max().unwrap_or(0);
    line(
        f,
        a,
        0,
        format!(
            "I/O  {unit}   peak {}   |   {visible}s, 1s bins, newest partial at right",
            compact(peak)
        ),
        color,
    );
    let bars = below(a, 1);
    let levels = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    for x in 0..bars.width {
        let n = value(&bins[x as usize * visible / bars.width as usize]);
        let mut level =
            (u128::from(n) * u128::from(bars.height) * 8).div_ceil(u128::from(peak.max(1)));
        for y in (bars.y..bars.bottom()).rev() {
            let ch = if level == 0 {
                '·'
            } else {
                levels[level.min(8) as usize]
            };
            if let Some(cell) = f.buffer_mut().cell_mut((bars.x + x, y)) {
                cell.set_char(ch)
                    .set_fg(if level == 0 { Color::DarkGray } else { color });
            }
            if level <= 8 {
                break;
            }
            level -= 8;
        }
    }
}

fn latency(f: &mut Frame, a: Rect, s: &Snapshot) {
    let c = s.counters;
    line(
        f,
        a,
        0,
        "All packets  |  passive timing samples",
        Color::Cyan,
    );
    line(
        f,
        a,
        1,
        "              Samples      Mean       Min       Max      Last",
        Color::Gray,
    );
    for (y, name, l) in [(2, "TCP RTT", c.rtt), (3, "DNS reply", c.dns_latency)] {
        let sample = |ns| duration((l.samples > 0).then_some(ns));
        line(
            f,
            a,
            y,
            format!(
                "{name:<11} {:>9} {:>9} {:>9} {:>9} {:>9}",
                compact(l.samples),
                duration(l.mean_ns()),
                sample(l.min_ns),
                sample(l.max_ns),
                sample(l.last_ns)
            ),
            Color::Green,
        );
    }
    line(
        f,
        a,
        5,
        format!("TCP   {} packets", c.tcp_packets),
        Color::Cyan,
    );
    line(
        f,
        a,
        6,
        format!(
            "Retransmissions {} (fast {})   Out of order {}   SACK gaps {}",
            c.retransmissions, c.fast_retransmissions, c.out_of_order, c.sack_gaps
        ),
        Color::Gray,
    );
    line(
        f,
        a,
        7,
        format!(
            "Duplicate ACKs {}    Zero windows {}    Resets {}",
            c.duplicate_acks, c.zero_windows, c.resets
        ),
        Color::Gray,
    );
    line(
        f,
        a,
        9,
        format!(
            "DNS   {} queries    {} replies    {} errors",
            c.dns_queries, c.dns_responses, c.dns_errors
        ),
        Color::Cyan,
    );
    line(
        f,
        a,
        8,
        format!(
            "DNS pending {}   timeouts {}{}   evicted {}",
            c.dns_pending,
            c.dns_timeouts,
            c.last_dns_timeout
                .map_or_else(String::new, |id| format!(" (last #{id})")),
            c.dns_evictions
        ),
        if c.dns_timeouts > 0 {
            Color::Yellow
        } else {
            Color::Gray
        },
    );
    if s.level == AnalysisLevel::Deep {
        line(
            f,
            a,
            10,
            format!(
                "Reassembled: IP {}    TCP {} frames    Suspect checksums {}",
                c.ip_reassembled, c.tcp_reassembled, c.suspect_checksums
            ),
            Color::Cyan,
        );
    }
    line(
        f,
        a,
        11,
        "RTT: advancing ACKs, excluding ambiguous flights.",
        Color::Gray,
    );
    line(
        f,
        a,
        12,
        "DNS: session, ID, opcode and questions within 30s; retries excluded.",
        Color::Gray,
    );
    line(
        f,
        a,
        13,
        "Loss, reordering and capture position can affect estimates.",
        Color::Gray,
    );
}

fn interface_name(name: &str, index: Option<u32>) -> Cow<'_, str> {
    match index {
        Some(i) => format!("{name} [ifindex {i}]").into(),
        None => name.into(),
    }
}

fn direction_bytes(d: Directions) -> String {
    format!(
        "Bytes: in {}   out {}   local {}   unknown {}",
        d.inbound.bytes, d.outbound.bytes, d.local.bytes, d.unknown.bytes
    )
}

fn listing(f: &mut Frame, a: Rect, tab: Tab, s: &Snapshot, c: &mut Cursor) {
    let len = tab.len(s);
    let (retained, evicted, action) = match tab {
        Tab::Conversations => (s.flow_count, s.flow_evictions, "focus tuple"),
        Tab::Endpoints => (s.endpoint_count, s.endpoint_evictions, "last packet"),
        Tab::Interfaces => (s.interface_count, s.interface_evictions, "last packet"),
        Tab::Expert => {
            let n = s.counters;
            line(
                f,
                a,
                0,
                format!(
                    "Recent {len}/{}   {} malformed   {} truncated   {} analysis warnings   Enter: packet",
                    n.findings, n.malformed, n.truncated, n.analysis_warnings
                ),
                Color::Cyan,
            );
            (0, 0, "")
        }
        _ => unreachable!(),
    };
    if tab != Tab::Expert {
        line(
            f,
            a,
            0,
            format!(
                "Top {len}/{retained} retained by bytes   Enter: {action}   |   {evicted} evicted"
            ),
            Color::Cyan,
        );
    }
    if len == 0 {
        line(f, a, 1, "No entries in this capture", Color::Gray);
        return;
    }
    let details = if tab == Tab::Expert || a.height < 6 {
        0
    } else if a.height >= 9 {
        3
    } else {
        2
    };
    let head = if a.height >= 3 { 2 } else { 1 };
    let rows = a.height.saturating_sub(details + head);
    let body = below(a, head);
    let columns = Columns::new(a.width, tab);
    if head == 2 {
        if tab == Tab::Expert {
            line(f, a, 1, "     Packet   Finding", Color::Yellow);
        } else {
            let label = match tab {
                Tab::Conversations => "A ↔ B",
                Tab::Endpoints => "IP address",
                _ => "Interface",
            };
            columns.row(
                f,
                a,
                1,
                label,
                &columns.header(tab),
                Style::default().fg(Color::Yellow),
            );
        }
    }
    for (row, i) in c.viewport(len, rows as usize).enumerate() {
        let y = row as u16;
        let style = if i == c.index {
            f.buffer_mut()
                .set_style(Rect::new(body.x, body.y + y, body.width, 1), highlight());
            highlight()
        } else {
            Style::default().fg(Color::Gray)
        };
        match tab {
            Tab::Conversations => {
                let flow = &s.flows[i];
                let k = &flow.key;
                let name = format!("{} {} ↔ {}", k.protocol, k.a, k.b);
                columns.row(f, body, y, &name, &columns.activity(&flow.activity), style);
            }
            Tab::Endpoints => {
                let e = &s.endpoints[i];
                columns.row(
                    f,
                    body,
                    y,
                    &e.ip.to_string(),
                    &columns.activity(&e.activity),
                    style,
                );
            }
            Tab::Interfaces => {
                let (name, iface) = &s.interfaces[i];
                let d = iface.directions;
                let mut text = columns.counts(iface.total);
                if columns.rates {
                    append_pair(&mut text, iface.pps, iface.bps);
                }
                if columns.split {
                    append_pair(&mut text, d.inbound.bytes, d.outbound.bytes);
                }
                if columns.extra {
                    let _ = write!(
                        text,
                        "{:>10}{:>10}",
                        compact(d.local.bytes),
                        compact(d.unknown.bytes)
                    );
                }
                columns.row(
                    f,
                    body,
                    y,
                    &interface_name(name, iface.if_index),
                    &text,
                    style,
                );
            }
            Tab::Expert => {
                let finding = s.findings[i];
                line(
                    f,
                    body,
                    y,
                    format!("{:>11}   {}", finding.id, finding.summary()),
                    style,
                );
            }
            _ => unreachable!(),
        }
    }
    if details != 0 {
        selected(f, below(body, rows), tab, s, c.index);
    }
}

struct Columns {
    name_width: u16,
    counts_visible: bool,
    rates: bool,
    split: bool,
    extra: bool,
}

impl Columns {
    fn new(width: u16, tab: Tab) -> Self {
        let min_name = if tab == Tab::Conversations { 34 } else { 16 };
        let counts_visible = width >= 30;
        let rates = tab == Tab::Interfaces && width >= min_name + 34;
        let width = if rates { width - 18 } else { width };
        let split = width >= min_name + 34;
        let extra = width >= min_name + 54;
        let metrics = if extra {
            54
        } else if split {
            34
        } else if counts_visible {
            16
        } else {
            0
        };
        Self {
            name_width: width - metrics,
            counts_visible,
            rates,
            split,
            extra,
        }
    }

    fn row(&self, f: &mut Frame, a: Rect, y: u16, name: &str, metrics: &str, style: Style) {
        line(
            f,
            Rect {
                width: self.name_width,
                ..a
            },
            y,
            name,
            style,
        );
        if self.counts_visible {
            let right = Rect::new(
                a.x + self.name_width,
                a.y,
                a.width - self.name_width,
                a.height,
            );
            line(f, right, y, metrics, style);
        }
    }

    fn header(&self, tab: Tab) -> String {
        let mut text = String::from(" Packets   Bytes");
        if self.rates {
            let _ = write!(text, "{:>9}{:>9}", "pkt/s", "bit/s");
        }
        if self.split {
            let (a, b) = match tab {
                Tab::Interfaces => ("In B", "Out B"),
                Tab::Endpoints => ("Tx B", "Rx B"),
                _ => ("A→B B", "B→A B"),
            };
            let _ = write!(text, "{a:>9}{b:>9}");
        }
        if self.extra {
            let (a, b) = if tab == Tab::Interfaces {
                ("Local B", "Unknown B")
            } else {
                ("Mean RTT", "Mean DNS")
            };
            let _ = write!(text, "{a:>10}{b:>10}");
        }
        text
    }

    fn counts(&self, t: Traffic) -> String {
        if !self.counts_visible {
            return String::new();
        }
        format!("{:>8}{:>8}", compact(t.packets), compact(t.bytes))
    }

    fn activity(&self, a: &Activity) -> String {
        let mut text = self.counts(a.total);
        if self.split {
            append_pair(&mut text, a.tx.bytes, a.rx.bytes);
        }
        if self.extra {
            let _ = write!(
                text,
                "{:>10}{:>10}",
                duration(a.rtt.mean_ns()),
                duration(a.dns_latency.mean_ns())
            );
        }
        text
    }
}

fn append_pair(text: &mut String, a: u64, b: u64) {
    let _ = write!(text, "{:>9}{:>9}", compact(a), compact(b));
}

fn selected(f: &mut Frame, a: Rect, tab: Tab, s: &Snapshot, i: usize) {
    let (label, stats) = match tab {
        Tab::Conversations => {
            let flow = &s.flows[i];
            let mut label = flow.key.to_string();
            if flow.session != 0 {
                let _ = write!(label, "   latest session #{}", flow.session);
            }
            (label, &flow.activity)
        }
        Tab::Endpoints => {
            let e = &s.endpoints[i];
            (e.ip.to_string(), &e.activity)
        }
        Tab::Interfaces => {
            let (name, stats) = &s.interfaces[i];
            line(
                f,
                a,
                0,
                format!(
                    "{}   {} packets   {} bytes",
                    interface_name(name, stats.if_index),
                    stats.total.packets,
                    stats.total.bytes
                ),
                Color::Cyan,
            );
            line(
                f,
                a,
                1,
                format!(
                    "{} pkt/s   {} bit/s   {} untimed   last #{}",
                    stats.pps, stats.bps, stats.untimed, stats.last_id
                ),
                Color::Green,
            );
            if a.height >= 3 {
                line(f, a, 2, direction_bytes(stats.directions), Color::Gray);
            }
            return;
        }
        _ => unreachable!(),
    };
    line(f, a, 0, label, Color::Cyan);
    line(
        f,
        a,
        1,
        format!(
            "{} packets   {} bytes   {} expert   |   mean RTT {}   DNS {}",
            stats.total.packets,
            stats.total.bytes,
            stats.findings,
            duration(stats.rtt.mean_ns()),
            duration(stats.dns_latency.mean_ns())
        ),
        Color::Gray,
    );
    if a.height >= 3 {
        let (tx, rx) = if tab == Tab::Conversations {
            ("A→B", "B→A")
        } else {
            ("Tx", "Rx")
        };
        line(
            f,
            a,
            2,
            format!(
                "{tx} {} pkt / {} B   {rx} {} pkt / {} B   last #{}",
                stats.tx.packets, stats.tx.bytes, stats.rx.packets, stats.rx.bytes, stats.last_id
            ),
            Color::Gray,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{Analyzer, Conversation};
    use crate::model::{Packet, Protocol};
    use std::net::SocketAddr;

    fn conversation(port: u16) -> Conversation {
        Conversation {
            key: FlowKey {
                iface: "eth0".into(),
                vlans: Default::default(),
                if_index: None,
                linktype: 1,
                protocol: Protocol::Tcp,
                a: SocketAddr::from(([192, 0, 2, 1], port)),
                b: SocketAddr::from(([192, 0, 2, 2], 443)),
            },
            session: u64::from(port),
            activity: Activity::default(),
        }
    }

    #[test]
    fn enter_tracks_the_selected_tuple_after_ranking_changes() {
        let mut d = Dashboard::default();
        d.open_flows();
        let mut s = Snapshot {
            flows: vec![conversation(100), conversation(101), conversation(102)],
            ..Snapshot::default()
        };
        d.key(KeyCode::Down, &s);
        let pending = Snapshot {
            rankings_pending: true,
            ..Snapshot::default()
        };
        for key in [KeyCode::Enter, KeyCode::End, KeyCode::Down] {
            assert!(matches!(d.key(key, &pending), Action::None));
        }
        s.flows.swap(0, 1);
        assert!(matches!(d.key(KeyCode::Enter, &s), Action::Focus(k) if k.a.port() == 101));
        d.key(KeyCode::Char('j'), &s);
        assert!(matches!(d.key(KeyCode::Enter, &s), Action::Focus(k) if k.a.port() == 100));
        s.flows.clear();
        assert!(matches!(d.key(KeyCode::Enter, &s), Action::None));
    }

    #[test]
    fn timing_keeps_fractional_seconds_and_a_missing_sample_is_not_zero() {
        assert_eq!(duration(Some(1_900_000_000)), "1.900s");
        assert_eq!(duration(Some(1_235_000)), "1.235ms");
        assert_eq!(duration(Some(1_234)), "1.234us");
        assert_eq!(duration(Some(0)), "0ns");
        assert_eq!(duration(None), "-");
    }

    #[test]
    fn interface_cursor_tracks_the_cooked_index_when_ranks_change() {
        let mut d = Dashboard {
            tab: Tab::Interfaces,
            ..Default::default()
        };
        let mut a = Analyzer::new(5, AnalysisLevel::Lightweight);
        let mut p = Packet::default();
        p.frame.iface = "any".into();
        for id in [1, 2] {
            p.frame.id = id;
            p.frame.original_len = 42;
            p.parsed.if_index = Some(id as u32);
            a.observe(&mut p);
        }
        d.key(KeyCode::Down, &a.snapshot(0, 5));
        p.frame.id = 3;
        a.observe(&mut p);
        assert!(matches!(
            d.key(KeyCode::Enter, &a.snapshot(0, 5)),
            Action::Goto(3)
        ));
    }

    #[test]
    fn expert_selection_survives_new_findings_and_maps_to_frame_id() {
        let mut analyzer = Analyzer::new(4, crate::model::AnalysisLevel::Standard);
        let mut p = Packet::default();
        p.parsed.problem = Some("bad header".to_owned());
        p.frame.id = 123;
        analyzer.observe(&mut p);
        let mut d = Dashboard::default();
        let old = analyzer.snapshot(0, 4);
        d.key(KeyCode::BackTab, &old);
        d.key(KeyCode::Home, &old);
        p.frame.id = 456;
        analyzer.observe(&mut p);
        let new = analyzer.snapshot(0, 4);
        assert!(matches!(d.key(KeyCode::Enter, &new), Action::Goto(123)));
        d.key(KeyCode::Home, &new);
        assert!(matches!(d.key(KeyCode::Enter, &new), Action::Goto(456)));
        assert!(matches!(d.key(KeyCode::Esc, &new), Action::Back));
    }
}

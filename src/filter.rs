//! Capture presets are BPF; display filters and searches only inspect decoded packets.
use crate::{model::*, pattern::Pattern};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

mod parser;
#[cfg(test)]
mod tests;

pub const CAPTURE_PRESETS: &[(&str, &str)] = &[
    ("All traffic", ""),
    ("DNS", "port 53"),
    ("HTTP", "tcp port 80"),
    ("HTTPS", "port 443"),
    ("ARP", "arp"),
    ("ICMP", "icmp or icmp6"),
    ("SSH", "tcp port 22"),
    (
        "DHCP / DHCPv6",
        "udp and (port 67 or port 68 or port 546 or port 547)",
    ),
    ("TCP", "tcp"),
    ("UDP", "udp"),
    ("Custom BPF", "__custom__"),
];

#[derive(Clone, Debug, Default)]
pub struct DisplayFilter {
    raw: String,
    expression: Option<Expr>,
}

impl DisplayFilter {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(Self::default());
        }
        Ok(Self {
            expression: Some(parser::parse(text)?),
            raw: text.to_owned(),
        })
    }

    pub fn validate_level(&self, level: AnalysisLevel) -> Result<(), String> {
        if let Some(expr) = &self.expression {
            let required = expr.minimum();
            if level < required {
                return Err(format!(
                    "Filter requires --analysis {} or higher (current: {})",
                    required.name(),
                    level.name()
                ));
            }
        }
        Ok(())
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }
    pub fn is_empty(&self) -> bool {
        self.expression.is_none()
    }
    pub fn matches(&self, p: &Packet) -> bool {
        self.expression.as_ref().is_none_or(|expr| expr.matches(p))
    }
}

#[derive(Clone, Debug)]
enum Expr {
    All(Vec<Expr>),
    Any(Vec<Expr>),
    Not(Box<Expr>),
    Term(Scope, Test),
}

impl Expr {
    fn minimum(&self) -> AnalysisLevel {
        use AnalysisLevel::*;
        match self {
            Self::All(terms) | Self::Any(terms) => {
                terms.iter().map(Self::minimum).max().unwrap_or(Capture)
            }
            Self::Not(expr) => expr.minimum(),
            Self::Term(
                _,
                Test::Flag(Flag::Checksum | Flag::Reassembled | Flag::TcpReassembled, ..),
            ) => Deep,
            Self::Term(Scope::Application(_), _)
            | Self::Term(_, Test::Text(Text::App, ..))
            | Self::Term(
                _,
                Test::Number(
                    Number::Stream
                    | Number::WindowBytes
                    | Number::RelativeSeq
                    | Number::RelativeAck
                    | Number::Rtt
                    | Number::DnsId
                    | Number::DnsTime
                    | Number::Opcode
                    | Number::Rcode,
                    _,
                ),
            )
            | Self::Term(
                _,
                Test::Flag(
                    Flag::Retransmission
                    | Flag::FastRetransmission
                    | Flag::FullyRetransmitted
                    | Flag::SackGap
                    | Flag::OutOfOrder
                    | Flag::ZeroWindow
                    | Flag::DuplicateAck
                    | Flag::DnsResponse
                    | Flag::DnsQuery,
                    ..,
                ),
            ) => Standard,
            Self::Term(
                Scope::Any,
                Test::Number(Number::Id | Number::WireLen | Number::CapLen, _),
            )
            | Self::Term(Scope::Any, Test::Flag(Flag::Truncated, ..))
            | Self::Term(Scope::Any, Test::Text(Text::Interface | Text::Frame, ..)) => Capture,
            Self::Term(..) => Lightweight,
        }
    }

    fn matches(&self, p: &Packet) -> bool {
        match self {
            Self::All(terms) => terms.iter().all(|t| t.matches(p)),
            Self::Any(terms) => terms.iter().any(|t| t.matches(p)),
            Self::Not(expr) => !expr.matches(p),
            Self::Term(scope, test) => scope.matches(&p.parsed) && test.matches(p),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Scope {
    Any,
    Transport(Protocol),
    Ipv4,
    Ipv6,
    Application(&'static str),
}

impl Scope {
    fn matches(self, p: &Parsed) -> bool {
        match self {
            Self::Any => true,
            Self::Transport(proto) => p.protocol == proto,
            Self::Ipv4 => {
                p.protocol == Protocol::Ipv4
                    || (p.protocol != Protocol::Arp
                        && p.src.or(p.dst).is_some_and(|ip| ip.is_ipv4()))
            }
            Self::Ipv6 => {
                p.protocol == Protocol::Ipv6 || p.src.or(p.dst).is_some_and(|ip| ip.is_ipv6())
            }
            Self::Application(app) => {
                (app == "DNS" && !p.dns.is_empty())
                    || p.application
                        .is_some_and(|label| label.eq_ignore_ascii_case(app))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
}

impl Op {
    fn number(self, a: u64, b: u64) -> bool {
        match self {
            Self::Eq => a == b,
            Self::Ne => a != b,
            Self::Lt => a < b,
            Self::Le => a <= b,
            Self::Gt => a > b,
            Self::Ge => a >= b,
            Self::Contains => unreachable!("contains requires a text field"),
        }
    }

    fn text(self, value: &[u8], needle: &Pattern) -> bool {
        match self {
            Self::Contains => needle.contains(value),
            Self::Eq => value.eq_ignore_ascii_case(needle.bytes()),
            Self::Ne => !value.eq_ignore_ascii_case(needle.bytes()),
            _ => unreachable!("ordering requires a numeric field"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Side {
    Either,
    Src,
    Dst,
}

impl Side {
    // != means no present endpoint equals the value; absent fields never satisfy !=.
    fn matches<T>(
        self,
        src: Option<T>,
        dst: Option<T>,
        op: Op,
        compare: impl Fn(T) -> bool,
    ) -> bool {
        match self {
            Self::Src => src.is_some_and(compare),
            Self::Dst => dst.is_some_and(compare),
            Self::Either if op == Op::Ne => {
                (src.is_some() || dst.is_some())
                    && src.is_none_or(&compare)
                    && dst.is_none_or(compare)
            }
            Self::Either => src.is_some_and(&compare) || dst.is_some_and(compare),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Number {
    Id,
    WireLen,
    CapLen,
    PayloadLen,
    Vlan,
    InterfaceIndex,
    Stream,
    TcpFlags,
    Seq,
    Ack,
    Window,
    WindowBytes,
    RelativeSeq,
    RelativeAck,
    TcpLen,
    Rtt,
    DnsId,
    Opcode,
    Rcode,
    DnsTime,
}

impl Number {
    fn matches(self, p: &Packet, cmp: Option<(Op, u64)>) -> bool {
        let d = &p.parsed;
        let value = match self {
            Self::Vlan => return any_number(d.vlans.ids().iter().copied().map(u64::from), cmp),
            Self::DnsId => return any_number(d.dns.iter().map(|m| u64::from(m.id)), cmp),
            Self::Rcode => return any_number(d.dns.iter().map(|m| u64::from(m.rcode)), cmp),
            Self::Opcode => return any_number(d.dns.iter().map(|m| u64::from(m.opcode)), cmp),
            Self::DnsTime => return any_number(d.dns.iter().filter_map(|m| m.response_ns), cmp),
            Self::Id => Some(p.frame.id),
            Self::WireLen => Some(p.frame.original_len.into()),
            Self::CapLen => Some(p.frame.data.len() as u64),
            Self::PayloadLen => Some(p.payload().len() as u64),
            Self::InterfaceIndex => d.if_index.map(u64::from),
            Self::Stream => (p.analysis.session != 0).then_some(p.analysis.session),
            Self::TcpFlags => d.tcp_flags().map(u64::from),
            Self::Seq => d.tcp_seq().map(u64::from),
            Self::Ack => d.tcp_ack().map(u64::from),
            Self::Window => d.tcp.map(|t| t.window.into()),
            Self::WindowBytes => p.tcp_window_bytes().map(u64::from),
            Self::RelativeSeq => p.analysis.relative_seq.map(u64::from),
            Self::RelativeAck => p.analysis.relative_ack.map(u64::from),
            Self::TcpLen => d.tcp.map(|t| t.payload_len.into()),
            Self::Rtt => p.analysis.rtt_ns,
        };
        value.is_some_and(|v| cmp.is_none_or(|(op, expected)| op.number(v, expected)))
    }
}

#[derive(Clone, Copy, Debug)]
enum Flag {
    Reassembled,
    TcpReassembled,
    Checksum,
    Tcp(u16),
    Retransmission,
    FastRetransmission,
    FullyRetransmitted,
    SackGap,
    DuplicateAck,
    OutOfOrder,
    ZeroWindow,
    DnsResponse,
    DnsQuery,
    Problem,
    Malformed,
    Truncated,
    AnalysisWarning,
}

impl Flag {
    fn matches(self, p: &Packet, op: Op, expected: bool) -> bool {
        let value = match self {
            Self::Tcp(mask) => {
                return p
                    .parsed
                    .tcp_flags()
                    .is_some_and(|flags| (flags & mask != 0) == (expected == (op == Op::Eq)))
            }
            Self::Retransmission => p.analysis.retransmission,
            Self::FastRetransmission => p.analysis.fast_retransmission,
            Self::FullyRetransmitted => p.analysis.fully_retransmitted,
            Self::SackGap => p.analysis.sack_gap,
            Self::DuplicateAck => p.analysis.duplicate_ack,
            Self::OutOfOrder => p.analysis.out_of_order,
            Self::ZeroWindow => p.analysis.zero_window,
            Self::DnsResponse | Self::DnsQuery => {
                let response = matches!(self, Self::DnsResponse);
                return any_number(
                    p.parsed
                        .dns
                        .iter()
                        .map(|m| u64::from(m.response == response)),
                    Some((op, u64::from(expected))),
                );
            }
            Self::Reassembled => p.parsed.ip_reassembled_from().is_some(),
            Self::TcpReassembled => p.tcp_reassembled_from().is_some(),
            Self::Checksum => {
                let parsed = &p.parsed;
                if !parsed.suspect_checksum()
                    && ![parsed.network_checksum, parsed.transport_checksum]
                        .contains(&Some(Checksum::Correct))
                {
                    return false;
                }
                parsed.suspect_checksum()
            }
            Self::Problem => p.parsed.problem.is_some(),
            Self::Malformed => p.malformed(),
            Self::Truncated => p.truncated(),
            Self::AnalysisWarning => p.analysis_warning(),
        };
        value == (expected == (op == Op::Eq))
    }
}

#[derive(Clone, Copy, Debug)]
enum Text {
    Info,
    Interface,
    App,
    Protocol,
    Payload,
    Frame,
    Summary,
    Free,
}

#[derive(Clone, Debug)]
enum Test {
    Present,
    Address(Side, Op, IpAddr),
    Port(Side, Op, u16),
    Number(Number, Option<(Op, u64)>),
    Flag(Flag, Op, bool),
    Text(Text, Op, Arc<Pattern>),
}

// Like address/port comparisons, inequality requires at least one value and
// rejects the packet if *any* of its occurrences equals the operand.
fn any_number(mut values: impl Iterator<Item = u64>, cmp: Option<(Op, u64)>) -> bool {
    match cmp {
        None => values.next().is_some(),
        Some((Op::Ne, value)) => {
            values.next().is_some_and(|n| n != value) && values.all(|n| n != value)
        }
        Some((op, value)) => values.any(|n| op.number(n, value)),
    }
}

impl Test {
    fn matches(&self, p: &Packet) -> bool {
        let d = &p.parsed;
        match *self {
            Self::Present => true,
            Self::Address(side, op, addr) => {
                side.matches(d.src, d.dst, op, |ip| (ip == addr) == (op == Op::Eq))
            }
            Self::Port(side, op, port) => side.matches(d.src_port, d.dst_port, op, |v| {
                op.number(v.into(), port.into())
            }),
            Self::Number(field, cmp) => field.matches(p, cmp),
            Self::Flag(flag, op, value) => flag.matches(p, op, value),
            Self::Text(field, op, ref s) => match field {
                Text::Info => op.text(d.info.as_bytes(), s),
                Text::Interface => op.text(p.frame.iface.as_bytes(), s),
                Text::App => d.application.is_some_and(|app| op.text(app.as_bytes(), s)),
                Text::Protocol => op.text(d.protocol.name().as_bytes(), s),
                Text::Payload => op.text(p.payload(), s),
                Text::Frame => op.text(&p.frame.data, s),
                Text::Summary => s.contains(d.info.as_bytes()) || s.contains(p.payload()),
                Text::Free => s.contains(d.info.as_bytes()) || s.contains(p.frame.iface.as_bytes()),
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct Search(Query);

#[derive(Clone, Debug)]
enum Query {
    Text {
        pattern: Arc<Pattern>,
        numeric: bool,
    },
    Hex(Arc<Pattern>),
    Filter(DisplayFilter),
}

pub(crate) fn search_hex(text: &str) -> Result<Option<Arc<Pattern>>, String> {
    let Some((prefix, value)) = text.split_once(':') else {
        return Ok(None);
    };
    if !prefix.eq_ignore_ascii_case("hex") {
        return Ok(None);
    }
    Ok(Some(Arc::new(Pattern::exact(parser::hex_bytes(value)?))))
}

impl Search {
    pub fn validate_level(&self, level: AnalysisLevel) -> Result<(), String> {
        if let Query::Filter(expr) = &self.0 {
            expr.validate_level(level)?;
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Err("Enter a search term".into());
        }
        if let Some((prefix, value)) = text.split_once(':') {
            if prefix.eq_ignore_ascii_case("filter") {
                let filter = DisplayFilter::parse(value)?;
                if filter.is_empty() {
                    return Err("Expected a display filter after filter:".into());
                }
                return Ok(Self(Query::Filter(filter)));
            }
        }
        if let Some(pattern) = search_hex(text)? {
            return Ok(Self(Query::Hex(pattern)));
        }
        let numeric = text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b".:[]".contains(&b));
        Ok(Self(Query::Text {
            pattern: Pattern::text(text.to_owned()),
            numeric,
        }))
    }

    pub(crate) fn raw_pattern(&self) -> Option<&Pattern> {
        match &self.0 {
            Query::Hex(p) => Some(p),
            _ => None,
        }
    }

    pub fn matches(&self, p: &Packet) -> bool {
        match &self.0 {
            Query::Filter(filter) => filter.matches(p),
            Query::Hex(pattern) => pattern.contains(&p.frame.data),
            Query::Text { pattern, numeric } => {
                let d = &p.parsed;
                pattern.contains(d.info.as_bytes())
                    || pattern.contains(p.frame.iface.as_bytes())
                    || pattern.contains(d.protocol.name().as_bytes())
                    || d.application
                        .is_some_and(|app| pattern.contains(app.as_bytes()))
                    || d.problem
                        .as_ref()
                        .is_some_and(|issue| pattern.contains(issue.as_bytes()))
                    || pattern.contains(p.payload())
                    || (*numeric && numeric_metadata(p, pattern))
            }
        }
    }
}

fn numeric_metadata(p: &Packet, needle: &Pattern) -> bool {
    // Format one endpoint at a time, including brackets for IPv6 with a port.
    let mut buf = [0; 64];
    let d = &p.parsed;
    for (ip, port) in [(d.src, d.src_port), (d.dst, d.dst_port)] {
        let mut out = &mut buf[..];
        match (ip, port) {
            (Some(ip), Some(port)) => write!(out, "{}", SocketAddr::new(ip, port)),
            (Some(ip), None) => write!(out, "{ip}"),
            (None, Some(port)) => write!(out, "{port}"),
            (None, None) => continue,
        }
        .expect("a socket address fits in 64 bytes");
        let remaining = out.len();
        if needle.contains(&buf[..buf.len() - remaining]) {
            return true;
        }
    }
    false
}

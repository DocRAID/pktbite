//! A single walker serves both capture-time summaries and on-demand dissection.
//! Offsets on the wire are absolute; field offsets are relative to their layer.
use crate::model::*;
use std::fmt::{self, Display, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

/// Do not evaluate field expressions (including formatting and checksum walks)
/// in the summary path, or read a value that straddles the capture boundary.
macro_rules! fields {
    ($s:ident, $bytes:ident; $($name:expr, $range:expr, $value:expr;)+) => {
        if DETAIL {
            $(let span = $range;
            if span.end <= $bytes.len() {
                $s.field($name, span, $value);
            })+
        }
    };
}

mod app;
mod dns;
mod llc;
pub(crate) mod messages;
mod network;
#[cfg(test)]
mod tests;
mod transport;

pub(crate) fn endpoints(frame: &Frame) -> (Option<IpAddr>, Option<IpAddr>) {
    let mut parser = Parser::<false> {
        data: &frame.data,
        p: Parsed::default(),
        layers: Vec::new(),
        level: AnalysisLevel::Capture,
    };
    parser.link(frame.linktype);
    (parser.p.src, parser.p.dst)
}

pub fn decode(frame: Frame, level: AnalysisLevel) -> Packet {
    let parsed = if level == AnalysisLevel::Capture {
        Parsed {
            protocol: Protocol::Raw,
            ..Parsed::default()
        }
    } else {
        Parser::<false>::walk(&frame, level, None).p
    };
    Packet {
        frame,
        parsed,
        analysis: Analysis::default(),
    }
}

fn datagram_parser<'a, const DETAIL: bool>(
    d: &Parsed,
    bytes: &'a [u8],
    pseudo_known: bool,
) -> Parser<'a, DETAIL> {
    let ipv6 = d.src.is_some_and(|ip| ip.is_ipv6());
    let next = d.fragment.as_ref().unwrap().next;
    let mut parser = Parser {
        data: bytes,
        p: Parsed {
            src: d.src,
            dst: d.dst,
            protocol: if ipv6 { Protocol::Ipv6 } else { Protocol::Ipv4 },
            stream: d.stream,
            ..Parsed::default()
        },
        layers: Vec::new(),
        level: if DETAIL {
            detail_level(d.stream)
        } else {
            AnalysisLevel::Deep
        },
    };
    parser.extensions(
        network::Segment {
            start: 0,
            end: bytes.len(),
            declared: bytes.len(),
            more: false,
            pseudo_known,
        },
        next,
        ipv6,
        true,
    );
    parser
}

pub(crate) fn attach_datagram(
    packet: &mut Packet,
    first: u64,
    bytes: std::sync::Arc<[u8]>,
    pseudo_known: bool,
    frames: Box<[u64]>,
) {
    let d = &mut packet.parsed;
    let decoded = datagram_parser::<false>(d, &bytes, pseudo_known).p;
    d.src_port = decoded.src_port;
    d.dst_port = decoded.dst_port;
    d.tcp = decoded.tcp;
    d.tcp_options = decoded.tcp_options;
    d.udp_payload_len = decoded.udp_payload_len;
    d.tcp_prefix = decoded.tcp_prefix;
    d.transport_checksum = decoded.transport_checksum;
    d.protocol = decoded.protocol;
    d.application = decoded.application;
    d.dns = decoded.dns;
    d.info = decoded.info;
    if d.problem.is_none() {
        d.application_problem = decoded.application_problem;
        d.problem_kind = decoded.problem_kind;
    }
    d.problem = d.problem.take().or(decoded.problem);
    let f = d.fragment.as_mut().unwrap();
    f.pseudo_known = pseudo_known;
    f.complete = Some(Datagram {
        first,
        frames,
        bytes,
        payload: decoded.payload,
    });
}

fn detail_level(stream: Option<StreamInfo>) -> AnalysisLevel {
    // Continuations need synthetic details. Complete opaque TLS records
    // still have wire-backed headers, but must skip handshake dissection.
    if stream.is_some_and(|s| !s.opaque_tls) {
        AnalysisLevel::Lightweight
    } else {
        AnalysisLevel::Deep
    }
}

pub fn layers(packet: &Packet) -> Vec<Layer> {
    let stream = packet.parsed.stream;
    let mut layers = Parser::<true>::walk(&packet.frame, detail_level(stream), stream).layers;
    if let Some(ip) = packet.parsed.datagram() {
        let d = &packet.parsed;
        let pseudo_known = d.fragment.as_ref().unwrap().pseudo_known;
        let logical = datagram_parser::<true>(d, &ip.bytes, pseudo_known);
        layers.push(Layer {
            name: "Reassembled IP datagram".into(),
            range: 0..0,
            fields: vec![
                Field {
                    name: "First fragment frame",
                    value: ip.first.to_string(),
                    range: 0..0,
                },
                Field {
                    name: "Contributing frames",
                    value: format!("{:?}", ip.frames),
                    range: 0..0,
                },
                Field {
                    name: "Reassembled bytes",
                    value: ip.bytes.len().to_string(),
                    range: 0..0,
                },
            ],
        });
        for mut layer in logical.layers {
            layer.range = 0..0;
            for f in &mut layer.fields {
                f.range = 0..0;
            }
            layers.push(layer);
        }
    }
    if let Some(stream) = stream.filter(|s| !s.opaque_tls) {
        messages::layers(packet, stream, &mut layers);
    }
    let a = packet.analysis;
    if packet.parsed.protocol == Protocol::Tcp && a.session != 0 {
        let mut fields = Vec::new();
        for (name, value) in [
            ("Relative sequence", a.relative_seq),
            ("Relative acknowledgment", a.relative_ack),
            ("Effective window shift", a.window_scale.map(u32::from)),
            ("Calculated window (bytes)", packet.tcp_window_bytes()),
        ] {
            if let Some(value) = value {
                fields.push(Field {
                    name,
                    value: value.to_string(),
                    range: 0..0,
                });
            }
        }
        for (name, present) in [
            ("SACK gap", a.sack_gap),
            ("Suspected fast retransmission", a.fast_retransmission),
            ("Fully retransmitted", a.fully_retransmitted),
        ] {
            if present {
                fields.push(Field {
                    name,
                    value: "true".into(),
                    range: 0..0,
                });
            }
        }
        if !fields.is_empty() {
            layers.push(Layer {
                name: "TCP analysis".into(),
                fields,
                range: 0..0,
            });
        }
    }
    let mut messages = packet.parsed.dns.iter();
    for layer in &mut layers {
        if matches!(layer.name.as_str(), "DNS" | "LLMNR" | "mDNS")
            && layer
                .fields
                .iter()
                .any(|field| field.name == "Response code")
        {
            if let Some(ns) = messages.next().and_then(|m| m.response_ns) {
                layer.fields.push(Field {
                    name: "DNS response time (ns)",
                    range: 0..0,
                    value: ns.to_string(),
                });
            }
        }
    }
    layers
}

struct Parser<'a, const DETAIL: bool> {
    data: &'a [u8],
    p: Parsed,
    layers: Vec<Layer>,
    level: AnalysisLevel,
}

impl<'a, const DETAIL: bool> Parser<'a, DETAIL> {
    fn walk(f: &'a Frame, level: AnalysisLevel, stream: Option<StreamInfo>) -> Self {
        let mut s = Self {
            data: &f.data,
            p: Parsed {
                stream,
                ..Parsed::default()
            },
            layers: Vec::new(),
            level,
        };
        let len = s.data.len();
        if DETAIL {
            s.layer("Frame", 0..len);
            s.field("Number", 0..0, f.id);
            if let Some(ts) = f.timestamp() {
                s.field(
                    "Timestamp (epoch)",
                    0..0,
                    format_args!("{}.{:09}", ts / 1_000_000_000, ts % 1_000_000_000),
                );
            } else {
                s.field("Timestamp (epoch)", 0..0, "Unavailable");
            }
            s.field("Interface", 0..0, &f.iface);
            s.field("Direction", 0..0, f.direction);
            s.field("Link type", 0..0, f.linktype);
            s.field("Original length", 0..0, f.original_len);
            s.field("Captured length", 0..0, len);
        }
        s.link(f.linktype);
        if len < f.original_len as usize {
            if DETAIL {
                s.layers[0].fields.push(Field {
                    name: "Capture truncated",
                    value: format!("{} bytes missing", f.original_len as usize - len),
                    range: 0..0,
                });
            }
            s.p.report(ProblemKind::Incomplete, "Truncated capture");
        }
        if s.p.info.is_empty() {
            s.p.info
                .push_str(s.p.problem.as_deref().unwrap_or(s.p.protocol.name()));
        }
        s
    }

    fn layer(&mut self, name: &str, range: Range<usize>) {
        if DETAIL {
            self.layers.push(Layer {
                name: name.into(),
                range,
                fields: Vec::new(),
            });
        }
    }

    fn field(&mut self, name: &'static str, span: Range<usize>, value: impl Display) {
        if DETAIL {
            let l = self.layers.last_mut().unwrap();
            let base = l.range.start;
            debug_assert!(span.start <= span.end && span.end <= l.range.len());
            l.fields.push(Field {
                name,
                range: base + span.start..base + span.end,
                value: value.to_string(),
            });
        }
    }

    fn issue(&mut self, kind: ProblemKind, message: &str, span: Range<usize>) {
        if self.p.problem.is_none() {
            self.p.application_problem = self.p.application.is_some();
        }
        self.p.report(kind, message);
        self.field("Problem", span, message);
    }

    fn bad(&mut self, message: &str, span: Range<usize>) {
        self.issue(ProblemKind::Malformed, message, span);
    }

    fn short(&mut self, message: &str, span: Range<usize>) {
        self.issue(ProblemKind::Incomplete, message, span);
    }

    fn limit(&mut self, message: &str, span: Range<usize>) {
        self.issue(ProblemKind::Analysis, message, span);
    }

    fn header(&mut self, name: &str, start: usize, size: usize, end: usize) -> &'a [u8] {
        let stop = end.min(start + size);
        self.layer(name, start..stop);
        let b = &self.data[start..stop];
        if b.len() < size {
            let message = format!("Truncated {name} header");
            self.field("Problem", 0..b.len(), &message);
            if self.p.problem.is_none() {
                self.p.problem_kind = ProblemKind::Incomplete;
                self.p.problem = Some(message);
            }
        }
        b
    }

    fn link(&mut self, link: u32) {
        let len = self.data.len();
        let (mut off, mut kind) = match link {
            1 => {
                let b = self.header("Ethernet", 0, 14, len);
                fields!(self, b;
                    "Destination", 0..6, Octets(&b[..6]);
                    "Source", 6..12, Octets(&b[6..12]);
                    "Type / length", 12..14, format_args!("0x{:04x}", u16be(b, 12));
                );
                if b.len() < 14 {
                    return;
                }
                (14, u16be(b, 12))
            }
            113 => {
                let b = self.header("Linux cooked capture (SLL)", 0, 16, len);
                fields!(self, b;
                    "Packet type", 0..2, u16be(b, 0);
                    "Hardware type", 2..4, u16be(b, 2);
                    "Address length", 4..6, u16be(b, 4);
                    "Protocol", 14..16, format_args!("0x{:04x}", u16be(b, 14));
                );
                if b.len() < 16 {
                    return;
                }
                let end = 6 + usize::from(u16be(b, 4)).min(8);
                self.field("Address", 6..end, Octets(&b[6..end]));
                (16, u16be(b, 14))
            }
            276 => {
                let b = self.header("Linux cooked capture v2 (SLL2)", 0, 20, len);
                fields!(self, b;
                    "Protocol", 0..2, format_args!("0x{:04x}", u16be(b, 0));
                    "Interface index", 4..8, u32be(b, 4);
                    "Hardware type", 8..10, u16be(b, 8);
                    "Packet type", 10..11, b[10];
                    "Address length", 11..12, b[11];
                );
                if b.len() >= 8 {
                    self.p.if_index = Some(u32be(b, 4));
                }
                if b.len() < 20 {
                    return;
                }
                let end = 12 + usize::from(b[11]).min(8);
                self.field("Address", 12..end, Octets(&b[12..end]));
                (20, u16be(b, 0))
            }
            0 | 108 => {
                let b = self.header(
                    if link == 0 {
                        "Loopback (NULL)"
                    } else {
                        "Loopback (LOOP)"
                    },
                    0,
                    4,
                    len,
                );
                if b.len() < 4 {
                    return;
                }
                let mut family = u32be(b, 0);
                // NULL is in the capturing host's byte order; LOOP is network order.
                if link == 0 && family > 255 {
                    family = family.swap_bytes();
                }
                self.field("Address family", 0..4, family);
                match family {
                    2 => (4, 0x0800),
                    10 | 23 | 24 | 28 | 30 => (4, 0x86dd),
                    _ => {
                        self.p.info = format!("Loopback family {family}");
                        return;
                    }
                }
            }
            101 => match self.data.first().map(|v| v >> 4) {
                Some(4) => (0, 0x0800),
                Some(6) => (0, 0x86dd),
                _ => {
                    if len == 0 {
                        self.short("Missing raw IP version", 0..0);
                    } else {
                        self.bad("Missing or invalid raw IP version", 0..1);
                    }
                    return;
                }
            },
            228 => (0, 0x0800),
            229 => (0, 0x86dd),
            _ => {
                self.p.info = format!("Link type {link} ({len} bytes)");
                return;
            }
        };
        let mut tags = 0;
        let mut ids = [0; 16];
        while matches!(kind, 0x8100 | 0x88a8 | 0x9100 | 0x9200) {
            if tags == 16 {
                self.limit("Excessive VLAN nesting", 2..4);
                break;
            }
            let b = self.header("802.1Q VLAN", off, 4, len);
            fields!(self, b;
                "Priority", 0..1, b[0] >> 5;
                "Drop eligible", 0..1, b[0] & 16 != 0;
                "VLAN ID", 0..2, u16be(b, 0) & 0xfff;
                "Encapsulated type", 2..4, format_args!("0x{:04x}", u16be(b, 2));
            );
            if b.len() >= 2 {
                ids[tags] = u16be(b, 0) & 0xfff;
                tags += 1;
            }
            if b.len() < 4 {
                break;
            }
            kind = u16be(b, 2);
            off += 4;
        }
        self.p.vlans = match &ids[..tags] {
            [] => VlanStack::Untagged,
            [one] => VlanStack::One(*one),
            [outer, inner] => VlanStack::Pair([*outer, *inner]),
            many => VlanStack::Nested(many.into()),
        };
        if matches!(kind, 0x8100 | 0x88a8 | 0x9100 | 0x9200) {
            return; // The next type/length is missing or beyond the nesting limit.
        }
        if link == 1 && kind <= 1500 {
            self.ieee8023(off, usize::from(kind));
        } else {
            self.ethertype(off, kind);
        }
    }

    fn ethertype(&mut self, off: usize, kind: u16) {
        let len = self.data.len();
        match kind {
            0x0800 => self.ipv4(off),
            0x86dd => self.ipv6(off),
            0x0806 => self.arp(off),
            _ => {
                self.p.info = format!("Link protocol 0x{kind:04x}");
                self.p.payload = off..len;
                self.layer("Data", off..len);
            }
        }
    }

    fn arp(&mut self, off: usize) {
        self.p.protocol = Protocol::Arp;
        let data = &self.data[off..];
        let (h, p) = if data.len() >= 6 {
            (data[4] as usize, data[5] as usize)
        } else {
            (0, 0)
        };
        let b = self.header("ARP", off, 8 + 2 * (h + p), self.data.len());
        fields!(self, b;
            "Hardware type", 0..2, u16be(b, 0);
            "Protocol type", 2..4, format_args!("0x{:04x}", u16be(b, 2));
            "Hardware length", 4..5, h;
            "Protocol length", 5..6, p;
            "Operation", 6..8, u16be(b, 6);
        );
        if b.len() < 8 {
            return;
        }
        if h == 0 || p == 0 {
            self.bad("Invalid ARP address length", 4..6);
            return;
        }
        let op = u16be(b, 6);
        for (i, hw, net) in [
            (8, "Sender hardware", "Sender protocol"),
            (8 + h + p, "Target hardware", "Target protocol"),
        ] {
            let j = i + h;
            let k = j + p;
            if j > b.len() {
                return;
            }
            self.field(hw, i..j, Octets(&b[i..j]));
            if k > b.len() {
                return;
            }
            if p == 4 && u16be(b, 2) == 0x0800 {
                let ip = ip4(b, j);
                if i == 8 {
                    self.p.src = Some(ip);
                } else {
                    self.p.dst = Some(ip);
                }
                self.field(net, j..k, ip);
            } else {
                self.field(net, j..k, Octets(&b[j..k]));
            }
        }
        if self.level == AnalysisLevel::Capture {
            return;
        }
        self.p.info = match (op, self.p.src, self.p.dst) {
            (1, Some(src), Some(dst)) => format!("Who has {dst}? Tell {src}"),
            (2, Some(src), _) => format!("{src} is at {}", Octets(&b[8..8 + h])),
            _ => format!("ARP operation {op}"),
        };
        self.trailer(off + b.len());
    }

    fn trailer(&mut self, end: usize) {
        if DETAIL && end < self.data.len() {
            let n = self.data.len() - end;
            self.layer("Link padding / trailer", end..self.data.len());
            self.field("Bytes", 0..n, n);
        }
    }
}

fn u16be(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn u32be(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
fn ip4(b: &[u8], i: usize) -> IpAddr {
    Ipv4Addr::from(u32be(b, i)).into()
}
fn ip6(b: &[u8], i: usize) -> IpAddr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16]).unwrap()).into()
}

struct Octets<'a>(&'a [u8]);
impl Display for Octets<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, v) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{v:02x}")?;
        }
        Ok(())
    }
}

/// Terminal-safe bounded text for names and protocol identifiers only.
struct Text<'a>(&'a [u8]);
impl Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for v in self.0.iter().take(255) {
            f.write_char(if v.is_ascii_graphic() || *v == b' ' {
                *v as char
            } else {
                '.'
            })?;
        }
        if self.0.len() > 255 {
            f.write_str("…")?;
        }
        Ok(())
    }
}

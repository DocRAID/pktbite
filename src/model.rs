//! Capture metadata is kept independent of dissection and of how bytes are stored.
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, clap::ValueEnum)]
pub enum AnalysisLevel {
    /// Record frames and count traffic without dissecting network headers.
    Capture,
    /// Decode link, network and transport headers without tracking sessions.
    Lightweight,
    /// Decode applications, sessions, timing and expert findings.
    #[default]
    Standard,
    /// Also verify checksums and track cross-packet application messages.
    Deep,
}

impl AnalysisLevel {
    pub fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Lightweight => "lightweight",
            Self::Standard => "standard",
            Self::Deep => "deep",
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Checksum {
    Correct,
    Suspect,
    NotSupplied,
    Fragment,
    Truncated,
    AddressOptions,
    ZeroIpv6,
}

impl Checksum {
    pub fn suspect(self) -> bool {
        matches!(self, Self::Suspect | Self::ZeroIpv6)
    }
}

impl fmt::Display for Checksum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Correct => "Correct",
            Self::Suspect => "Incorrect (possible checksum offload)",
            Self::NotSupplied => "Not supplied (IPv4 UDP)",
            Self::Fragment => "Unverified (fragment)",
            Self::Truncated => "Unverified (truncated)",
            Self::AddressOptions => "Unverified (address options)",
            Self::ZeroIpv6 => "Zero UDP checksum (IPv6; possible offload or tunnel)",
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
    Local,
    #[default]
    Unknown,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inbound => "in",
            Self::Outbound => "out",
            Self::Local => "local",
            Self::Unknown => "unknown",
        })
    }
}

/// A section's simple packets implicitly use its first interface.
#[derive(Debug, Clone)]
pub struct SourceInterface {
    pub name: Arc<str>,
    pub linktype: u32,
    pub snaplen: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Frame {
    /// Assigned by the single ingest owner, in recording order, starting at 1.
    pub id: u64,
    /// Only meaningful when `timestamp_missing` is false. Zero is a valid epoch.
    pub ts_ns: u64,
    pub timestamp_missing: bool,
    pub iface: Arc<str>,
    /// Portable pcap LINKTYPE, not the platform-specific DLT value.
    pub linktype: u32,
    /// Snapshot length from the source interface. Zero means unlimited or unspecified.
    pub snaplen: u32,
    pub first_iface: Option<Arc<SourceInterface>>,
    pub original_len: u32,
    pub direction: Direction,
    pub data: Arc<[u8]>,
}

impl Frame {
    pub fn timestamp(&self) -> Option<u64> {
        (!self.timestamp_missing).then_some(self.ts_ns)
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Protocol {
    Raw,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Arp,
    Ipv4,
    Ipv6,
    #[default]
    Other,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "Frame",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Icmp => "ICMP",
            Self::Icmpv6 => "ICMPv6",
            Self::Arp => "ARP",
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
            Self::Other => "Other",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpMeta {
    pub seq: u32,
    pub ack: u32,
    pub flags: u16,
    pub window: u16,
    /// Payload length declared by the network/transport headers, before snaplen truncation.
    pub payload_len: u32,
}

impl TcpMeta {
    pub fn syn(self) -> bool {
        self.flags & 2 != 0
    }
    pub fn fin(self) -> bool {
        self.flags & 1 != 0
    }
    pub fn rst(self) -> bool {
        self.flags & 4 != 0
    }
    pub fn has_ack(self) -> bool {
        self.flags & 16 != 0
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DnsMeta {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    /// The 4 header bits plus the 8 extended bits from an EDNS OPT record.
    pub rcode: u16,
    pub response_ns: Option<u64>,
    /// Per-process correlation key for the normalized question section.
    /// Not exported: a consumer must not use this as a stable name identifier.
    #[serde(skip)]
    pub question_key: Option<std::num::NonZeroU64>,
}

/// No heap allocation for untagged, VLAN or QinQ traffic. Ordering is
/// outside-to-inside; [100, 10] and [200, 10] are distinct broadcast domains.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum VlanStack {
    #[default]
    Untagged,
    One(u16),
    Pair([u16; 2]),
    Nested(Arc<[u16]>),
}

impl VlanStack {
    pub fn ids(&self) -> &[u16] {
        match self {
            Self::Untagged => &[],
            Self::One(id) => std::slice::from_ref(id),
            Self::Pair(pair) => pair,
            Self::Nested(tags) => tags,
        }
    }
}

impl fmt::Display for VlanStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, id) in self.ids().iter().enumerate() {
            if i != 0 {
                f.write_str(".")?;
            }
            write!(f, "{id}")?;
        }
        Ok(())
    }
}

/// Retained only when SYN negotiation or SACK evidence is present, or
/// option truncation makes the absence of an offer inconclusive.
#[derive(Debug, Clone, Default)]
pub struct TcpOptions {
    pub complete: bool,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub sacks: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Default)]
pub struct TcpPrefix {
    pub seq: Option<u32>,
    pub ack: Option<u32>,
    pub flags: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct IpFragment {
    pub id: u32,
    pub next: u8,
    pub offset: usize,
    pub more: bool,
    pub declared: usize,
    pub bytes: Range<usize>,
    pub(crate) pseudo_known: bool,
    pub(crate) prefix_len: usize,
    pub(crate) complete: Option<Datagram>,
}

#[derive(Debug, Clone)]
pub(crate) struct Datagram {
    pub first: u64,
    pub frames: Box<[u64]>,
    pub bytes: Arc<[u8]>,
    pub payload: Range<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MessageKind {
    Dns,
    Llmnr,
    Tls,
    Http,
    Unknown,
}

impl MessageKind {
    pub(crate) fn label(self) -> Option<&'static str> {
        match self {
            Self::Dns => Some("DNS"),
            Self::Llmnr => Some("LLMNR"),
            Self::Tls => Some("TLS"),
            Self::Http => Some("HTTP"),
            Self::Unknown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct StreamInfo {
    pub first: u64,
    pub kind: MessageKind,
    pub complete: bool,
    /// Wire-backed TLS records that begin after a cipher-state transition.
    pub(crate) opaque_tls: bool,
}

/// Source of the first dissection diagnostic. A short field is not evidence
/// of malformed wire data when the capture itself was clipped.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProblemKind {
    #[default]
    Malformed,
    Incomplete,
    Analysis,
}

#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub protocol: Protocol,
    pub application: Option<&'static str>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub vlans: VlanStack,
    pub if_index: Option<u32>,
    pub tcp: Option<TcpMeta>,
    pub tcp_options: Option<Box<TcpOptions>>,
    /// Includes the effective Jumbo Payload extension, excludes the UDP header.
    pub udp_payload_len: Option<u32>,
    /// Header fields captured before the window; never sufficient to infer sequence extent.
    pub tcp_prefix: Option<Box<TcpPrefix>>,
    pub fragment: Option<Box<IpFragment>>,
    pub stream: Option<StreamInfo>,
    pub application_problem: bool,
    pub network_checksum: Option<Checksum>,
    pub transport_checksum: Option<Checksum>,
    pub dns: Vec<DnsMeta>,
    pub info: String,
    /// Absolute, captured payload bytes only, excluding link padding and transport headers.
    pub payload: Range<usize>,
    pub problem: Option<String>,
    pub problem_kind: ProblemKind,
}

impl Parsed {
    pub(crate) fn report(&mut self, kind: ProblemKind, message: &str) {
        if self.problem.is_none() {
            self.problem_kind = kind;
            self.problem = Some(message.into());
        }
    }

    pub(crate) fn replace_application(
        &mut self,
        stream: StreamInfo,
        info: String,
        problem: Option<String>,
        problem_kind: ProblemKind,
        dns: Vec<DnsMeta>,
    ) {
        self.stream = Some(stream);
        self.application = stream.kind.label();
        self.info = info;
        self.dns = dns;
        if self.problem.is_none() || self.application_problem {
            self.application_problem = problem.is_some();
            self.problem = problem;
            self.problem_kind = problem_kind;
        }
    }
    pub(crate) fn datagram(&self) -> Option<&Datagram> {
        self.fragment.as_ref()?.complete.as_ref()
    }
    pub fn ip_reassembled_from(&self) -> Option<u64> {
        Some(self.datagram()?.first)
    }
    pub fn ip_fragment_frames(&self) -> &[u64] {
        self.datagram().map_or(&[], |ip| &ip.frames)
    }

    pub fn tcp_seq(&self) -> Option<u32> {
        self.tcp
            .map(|t| t.seq)
            .or_else(|| self.tcp_prefix.as_ref()?.seq)
    }
    pub fn tcp_ack(&self) -> Option<u32> {
        self.tcp
            .map(|t| t.ack)
            .or_else(|| self.tcp_prefix.as_ref()?.ack)
    }
    pub fn tcp_flags(&self) -> Option<u16> {
        self.tcp
            .map(|t| t.flags)
            .or_else(|| self.tcp_prefix.as_ref()?.flags)
    }

    pub fn suspect_checksum(&self) -> bool {
        self.network_checksum.is_some_and(Checksum::suspect)
            || self.transport_checksum.is_some_and(Checksum::suspect)
    }

    pub fn label(&self) -> &'static str {
        self.application.unwrap_or(self.protocol.name())
    }
    pub fn source(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.src?, self.src_port.unwrap_or(0)))
    }
    pub fn destination(&self) -> Option<SocketAddr> {
        Some(SocketAddr::new(self.dst?, self.dst_port.unwrap_or(0)))
    }
    pub fn src_display(&self) -> String {
        address(self.src, self.src_port)
    }
    pub fn dst_display(&self) -> String {
        address(self.dst, self.dst_port)
    }
}

fn address(ip: Option<IpAddr>, port: Option<u16>) -> String {
    match (ip, port) {
        (Some(ip), Some(port)) => SocketAddr::new(ip, port).to_string(),
        (Some(ip), None) => ip.to_string(),
        _ => "-".into(),
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct FlowKey {
    pub iface: Arc<str>,
    pub linktype: u32,
    pub vlans: VlanStack,
    pub if_index: Option<u32>,
    pub protocol: Protocol,
    pub a: SocketAddr,
    pub b: SocketAddr,
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.protocol, self.iface)?;
        if let Some(index) = self.if_index {
            write!(f, "#{index}")?;
        }
        if !self.vlans.ids().is_empty() {
            write!(f, ".{}", self.vlans)?;
        }
        write!(f, " {} ↔ {}", self.a, self.b)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Analysis {
    /// ID of the first observed frame of this transport session (0 if not applicable).
    pub session: u64,
    pub retransmission: bool,
    pub fully_retransmitted: bool,
    pub fast_retransmission: bool,
    pub sack_gap: bool,
    pub window_scale: Option<u8>,
    pub relative_seq: Option<u32>,
    pub relative_ack: Option<u32>,
    pub duplicate_ack: bool,
    pub out_of_order: bool,
    pub zero_window: bool,
    pub rtt_ns: Option<u64>,
    pub dns_ns: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Packet {
    pub frame: Frame,
    pub parsed: Parsed,
    pub analysis: Analysis,
}

impl Packet {
    pub fn truncated(&self) -> bool {
        self.frame.data.len() < self.frame.original_len as usize
    }

    pub fn malformed(&self) -> bool {
        self.parsed.problem.is_some()
            && match self.parsed.problem_kind {
                ProblemKind::Malformed => true,
                ProblemKind::Incomplete => !self.truncated(),
                ProblemKind::Analysis => false,
            }
    }

    pub fn analysis_warning(&self) -> bool {
        self.parsed.problem.is_some() && self.parsed.problem_kind == ProblemKind::Analysis
    }

    pub fn tcp_window_bytes(&self) -> Option<u32> {
        u32::from(self.parsed.tcp?.window).checked_shl(u32::from(self.analysis.window_scale?))
    }

    pub fn tcp_reassembled_from(&self) -> Option<u64> {
        self.parsed
            .stream
            .filter(|s| s.complete && s.first != self.frame.id)
            .map(|s| s.first)
    }
    pub fn flow_key(&self) -> Option<FlowKey> {
        let p = &self.parsed;
        let (a, b) = (p.source()?, p.destination()?);
        Some(FlowKey {
            iface: Arc::clone(&self.frame.iface),
            linktype: self.frame.linktype,
            vlans: p.vlans.clone(),
            if_index: p.if_index,
            protocol: p.protocol,
            a: a.min(b),
            b: a.max(b),
        })
    }

    pub fn in_flow(&self, key: &FlowKey) -> bool {
        let p = &self.parsed;
        if self.frame.iface != key.iface
            || self.frame.linktype != key.linktype
            || p.if_index != key.if_index
            || p.protocol != key.protocol
            || p.vlans != key.vlans
        {
            return false;
        }
        let pair = (p.source(), p.destination());
        pair == (Some(key.a), Some(key.b)) || pair == (Some(key.b), Some(key.a))
    }

    /// Addressing for logical transport data is separate from captured-frame
    /// field spans. A completed IP datagram never replaces frame.data.
    pub(crate) fn payload_storage(&self) -> (&Arc<[u8]>, Range<usize>) {
        match self.parsed.datagram() {
            Some(d) => (&d.bytes, d.payload.clone()),
            None => (&self.frame.data, self.parsed.payload.clone()),
        }
    }

    pub fn payload(&self) -> &[u8] {
        let (data, range) = self.payload_storage();
        data.get(range).unwrap_or_default()
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.frame.data.len()
            + self
                .parsed
                .datagram()
                .map_or(0, |d| d.bytes.len() + std::mem::size_of_val(&*d.frames))
            + self.parsed.tcp_options.as_ref().map_or(0, |o| {
                std::mem::size_of::<TcpOptions>()
                    + o.sacks.capacity() * std::mem::size_of::<(u32, u32)>()
            })
            + self.parsed.dns.capacity() * std::mem::size_of::<DnsMeta>()
            + self.parsed.info.capacity()
            + self.parsed.problem.as_ref().map_or(0, String::capacity)
    }
}

/// Layer and field spans are half-open absolute offsets in the captured frame.
#[derive(Debug, Clone)]
pub struct Layer {
    pub name: String,
    pub range: Range<usize>,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: &'static str,
    pub value: String,
    pub range: Range<usize>,
}

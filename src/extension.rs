//! Read-only inputs for local analysis consumers. No packet or UI back-references,
//! free-form summaries, host names, or automatic raw-byte access.
mod feed;
pub use feed::{
    channel, EndReason, Event, Interests, MissedEvents, Publisher, Reset, Subscription,
};

/// Version of packet, reset and statistics records emitted by this library.
pub const EVENT_VERSION: u16 = 2;

use crate::{
    flow::{Activity, Counters, Directions, Snapshot, Traffic},
    model::{Analysis, Checksum, Direction, DnsMeta, Packet, Protocol, StreamInfo, VlanStack},
};
use std::{net::IpAddr, ops::Range, sync::Arc};

#[derive(Clone, Debug)]
pub struct PacketMetadata {
    pub id: u64,
    pub timestamp_ns: Option<u64>,
    pub interface: Option<Arc<str>>,
    pub if_index: Option<u32>,
    pub linktype: u32,
    pub vlans: Option<VlanStack>,
    pub direction: Direction,
    pub wire_len: u32,
    pub captured_len: usize,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub application: Option<&'static str>,
    pub session: Option<u64>,
}

impl From<&Packet> for PacketMetadata {
    fn from(p: &Packet) -> Self {
        Self::project(p, false)
    }
}

impl PacketMetadata {
    /// Identifying metadata requires a separate opt-in from packet counts,
    /// protocol labels and lengths. Never retain unapproved interface data.
    pub fn project(p: &Packet, identifiers: bool) -> Self {
        let d = &p.parsed;
        Self {
            id: p.frame.id,
            timestamp_ns: p.frame.timestamp(),
            interface: identifiers.then(|| p.frame.iface.clone()),
            if_index: d.if_index.filter(|_| identifiers),
            linktype: p.frame.linktype,
            vlans: identifiers.then(|| d.vlans.clone()),
            direction: p.frame.direction,
            wire_len: p.frame.original_len,
            captured_len: p.frame.data.len(),
            src: d.src.filter(|_| identifiers),
            dst: d.dst.filter(|_| identifiers),
            src_port: d.src_port.filter(|_| identifiers),
            dst_port: d.dst_port.filter(|_| identifiers),
            protocol: d.protocol,
            application: d.application,
            session: (p.analysis.session != 0).then_some(p.analysis.session),
        }
    }
}

#[derive(Debug)]
pub struct ProtocolAnalysis {
    pub truncated: bool,
    pub malformed: bool,
    pub analysis_warning: bool,
    pub transport: Protocol,
    pub application: Option<&'static str>,
    pub network_checksum: Option<Checksum>,
    pub transport_checksum: Option<Checksum>,
    pub tcp_flags: Option<u16>,
    pub ip_reassembled_from: Option<u64>,
    pub ip_fragment_frames: Box<[u64]>,
    pub tcp_window_bytes: Option<u32>,
    pub stream: Option<StreamInfo>,
    pub analysis: Analysis,
    pub dns: Box<[DnsMeta]>,
}

impl From<&Packet> for ProtocolAnalysis {
    fn from(p: &Packet) -> Self {
        let d = &p.parsed;
        Self {
            truncated: p.truncated(),
            malformed: p.malformed(),
            analysis_warning: p.analysis_warning(),
            transport: d.protocol,
            application: d.application,
            network_checksum: d.network_checksum,
            transport_checksum: d.transport_checksum,
            tcp_flags: d.tcp_flags(),
            ip_reassembled_from: d.ip_reassembled_from(),
            ip_fragment_frames: d.ip_fragment_frames().into(),
            tcp_window_bytes: p.tcp_window_bytes(),
            stream: d.stream,
            analysis: p.analysis,
            dns: d
                .dns
                .iter()
                .map(|message| DnsMeta {
                    question_key: None,
                    ..*message
                })
                .collect(),
        }
    }
}

/// Unlike a conversation, a session never spans reuse of a transport tuple.
#[derive(Clone, Copy)]
pub struct SessionSummary {
    pub id: u64,
    pub activity: Activity,
}

/// No endpoint lists, names, or per-packet findings in an aggregate subscription.
#[derive(Clone, Copy)]
pub struct Statistics {
    pub version: u16,
    pub generation: u64,
    pub first_timestamp: Option<u64>,
    pub pps: u64,
    pub bps: u64,
    pub total: Traffic,
    pub directions: Directions,
    pub counters: Counters,
    pub flow_count: usize,
    pub endpoint_count: usize,
    pub interface_count: usize,
}

impl From<&Snapshot> for Statistics {
    fn from(s: &Snapshot) -> Self {
        Self {
            version: EVENT_VERSION,
            generation: 0,
            first_timestamp: s.first_timestamp,
            pps: s.pps,
            bps: s.bps,
            total: s.total,
            directions: s.directions,
            counters: s.counters,
            flow_count: s.flow_count,
            endpoint_count: s.endpoint_count,
            interface_count: s.interface_count,
        }
    }
}

/// Explicit handoff only. Copy exactly the approved wire span, not a shared
/// handle to the surrounding capture or any derived reassembly buffer.
pub struct SelectedBytes {
    pub frame_id: u64,
    pub offset: usize,
    pub bytes: Box<[u8]>,
}

impl SelectedBytes {
    pub fn new(p: &Packet, span: Range<usize>) -> Option<Self> {
        if span.is_empty() {
            return None;
        }
        let offset = span.start;
        Some(Self {
            frame_id: p.frame.id,
            offset,
            bytes: p.frame.data.get(span)?.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Frame;

    #[test]
    fn network_identifiers_require_explicit_consent_in_addition_to_metadata() {
        use crate::{flow::Analyzer, model::AnalysisLevel};
        for identifiers in [false, true] {
            let (tx, rx) = channel(
                Interests {
                    metadata: true,
                    identifiers,
                    ..Default::default()
                },
                1,
            );
            let mut analyzer = Analyzer::with_events(4, AnalysisLevel::Standard, tx);
            let mut p = Packet::default();
            p.frame.id = 1;
            p.frame.iface = "private-net".into();
            p.parsed.src = Some("192.0.2.1".parse().unwrap());
            p.parsed.dst = Some("192.0.2.2".parse().unwrap());
            p.parsed.src_port = Some(5000);
            p.parsed.dst_port = Some(53);
            p.parsed.if_index = Some(3);
            p.parsed.vlans = VlanStack::One(81);
            analyzer.observe(&mut p);
            let m = rx.try_recv().unwrap().metadata.unwrap();
            assert_eq!(m.interface.as_deref(), identifiers.then_some("private-net"));
            assert_eq!(m.src, identifiers.then_some(p.parsed.src.unwrap()));
            assert_eq!(m.dst, identifiers.then_some(p.parsed.dst.unwrap()));
            assert_eq!(m.src_port, identifiers.then_some(5000));
            assert_eq!(m.dst_port, identifiers.then_some(53));
            assert_eq!(m.if_index, identifiers.then_some(3));
            assert_eq!(m.vlans, identifiers.then_some(VlanStack::One(81)));
        }
    }

    #[test]
    fn summaries_do_not_keep_capture_memory_and_raw_selection_never_expands() {
        let mut p = Packet {
            frame: Frame {
                id: 35,
                timestamp_missing: true,
                data: Arc::from(&b"prefixOKprivate"[..]),
                ..Default::default()
            },
            ..Default::default()
        };
        p.parsed.info = "ClientHello SNI=private".into();
        p.parsed.dns.push(DnsMeta {
            id: 123,
            response_ns: Some(0),
            question_key: std::num::NonZeroU64::new(42),
            ..Default::default()
        });
        let data = Arc::downgrade(&p.frame.data);
        let meta = PacketMetadata::from(&p);
        let analysis = ProtocolAnalysis::from(&p);
        let selection = SelectedBytes::new(&p, 6..8).unwrap();
        assert!(SelectedBytes::new(&p, 0..0).is_none());
        assert!(SelectedBytes::new(&p, 6..16).is_none());
        drop(p);
        assert!(data.upgrade().is_none());
        assert_eq!((meta.timestamp_ns, meta.session), (None, None));
        assert_eq!(
            (selection.frame_id, selection.offset, &selection.bytes[..]),
            (35, 6, &b"OK"[..])
        );
        assert_eq!(analysis.dns[0].response_ns, Some(0));
        assert!(analysis.dns[0].question_key.is_none());
        assert!(!format!("{meta:?} {analysis:?}").contains("private"));
    }
}

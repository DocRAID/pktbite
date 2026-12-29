use super::{
    datagrams::{Datagram, Part},
    table::Table,
    Finding, Traffic,
};
use crate::{
    model::{Packet, ProblemKind, VlanStack},
    parse,
};
use std::{net::IpAddr, sync::Arc};

// At most 128 * 64 KiB of fragment data, separately from packet retention.
const ACTIVE: usize = 128;

#[derive(Clone, Hash, Eq, PartialEq)]
struct Key {
    iface: Arc<str>,
    linktype: u32,
    if_index: Option<u32>,
    vlans: VlanStack,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    next: u8,
}

#[derive(Default)]
struct Set {
    payload: Datagram,
    prefix_len: usize,
    pseudo_known: bool,
}

pub(super) struct Fragments(Table<Key, Set>);

// Deep dissection exposes fields from the opening fragment for inspection,
// but only the completed datagram represents a transport observation.
pub(super) fn transport_ready(p: &Packet) -> bool {
    p.parsed.fragment.is_none() || p.parsed.datagram().is_some()
}

impl Fragments {
    pub(super) fn new(capacity: usize) -> Self {
        Self(Table::new(capacity.min(ACTIVE)))
    }

    /// On completion, attribute all wire traffic and earlier frame findings
    /// to the decoded tuple. Analyze the current frame's findings afterwards.
    pub(super) fn accept(&mut self, p: &mut Packet, wire_len: u64) -> Option<(Traffic, u64)> {
        let parsed = &p.parsed;
        let f = parsed.fragment.as_ref()?;
        let (src, dst) = (parsed.src?, parsed.dst?);
        let key = Key {
            iface: p.frame.iface.clone(),
            linktype: p.frame.linktype,
            if_index: parsed.if_index,
            vlans: parsed.vlans.clone(),
            src,
            dst,
            id: f.id,
            next: f.next,
        };
        let set = self.0.touch(&key)?;
        if f.offset == 0 {
            set.prefix_len = f.prefix_len;
            set.pseudo_known = f.pseudo_known;
        }
        let result = set.payload.push(Part {
            frame: p.frame.id,
            wire_len,
            warning: Finding::for_packet(p).is_some(),
            timestamp: p.frame.timestamp(),
            ipv6: src.is_ipv6(),
            offset: f.offset,
            more: f.more,
            declared: f.declared,
            bytes: &p.frame.data[f.bytes.clone()],
        });
        let (kind, problem) = match result {
            Ok(None) => return None,
            Ok(Some(done)) => {
                let set = self.0.remove(&key).expect("completed fragment set");
                if done.bytes.len() + set.prefix_len <= usize::from(u16::MAX) {
                    parse::attach_datagram(
                        p,
                        done.first,
                        done.bytes.into(),
                        set.pseudo_known,
                        done.frames,
                    );
                    return Some((done.traffic, done.prior_findings));
                }
                (
                    ProblemKind::Malformed,
                    "Reassembled IP datagram exceeds maximum length",
                )
            }
            Err(reason) => reason,
        };
        p.parsed.report(kind, problem);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AnalysisLevel, Frame};

    fn receive(sets: &mut Fragments, id: u64, key: u8, head: bool) -> Packet {
        let mut data = [0; 56];
        data[0] = 0x60;
        data[5] = 16;
        data[6] = 44;
        data[23] = 1;
        data[39] = 2;
        data[40] = 253;
        data[43] = if head { 1 } else { 8 };
        data[47] = key;
        let frame = Frame {
            id,
            ts_ns: id,
            linktype: 101,
            original_len: data.len() as u32,
            data: Arc::from(data),
            ..Frame::default()
        };
        let mut packet = parse::decode(frame, AnalysisLevel::Deep);
        let _ = sets.accept(&mut packet, data.len() as u64);
        packet
    }

    #[test]
    fn completed_sets_leave_capacity_for_live_sets_and_key_reuse() {
        let mut sets = Fragments::new(2);
        receive(&mut sets, 1, b'A', true);
        receive(&mut sets, 2, b'B', true);
        let b = receive(&mut sets, 3, b'B', false);
        assert_eq!(b.parsed.ip_fragment_frames(), &[2, 3]);
        receive(&mut sets, 4, b'C', true);
        let c = receive(&mut sets, 5, b'C', false);
        assert_eq!(c.parsed.ip_fragment_frames(), &[4, 5]);
        let a = receive(&mut sets, 6, b'A', false);
        assert_eq!(a.parsed.ip_fragment_frames(), &[1, 6]);
        assert_eq!(sets.0.evictions, 0);
        assert_eq!(sets.0.len(), 0);

        receive(&mut sets, 7, b'A', false);
        let reused = receive(&mut sets, 8, b'A', true);
        assert_eq!(reused.parsed.ip_fragment_frames(), &[7, 8]);
    }

    #[test]
    fn completed_sets_do_not_displace_quarantine() {
        let mut sets = Fragments::new(2);
        receive(&mut sets, 1, b'A', true);
        let duplicate = receive(&mut sets, 2, b'A', true);
        assert_eq!(
            duplicate.parsed.problem.as_deref(),
            Some("Overlapping IP fragments")
        );
        receive(&mut sets, 3, b'B', true);
        receive(&mut sets, 4, b'B', false);
        receive(&mut sets, 5, b'C', true);
        receive(&mut sets, 6, b'C', false);
        let rejected = receive(&mut sets, 7, b'A', false);
        assert_eq!(
            rejected.parsed.problem.as_deref(),
            Some("Discarded IP fragment set")
        );
        assert!(rejected.parsed.ip_fragment_frames().is_empty());
        assert_eq!(sets.0.evictions, 0);
    }
}

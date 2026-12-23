use super::{
    datagrams::{Datagram, Part},
    table::Table,
    Finding, Traffic,
};
use crate::{
    model::{Packet, VlanStack},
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
        let problem = match result {
            Ok(None) => return None,
            Ok(Some(done)) if done.bytes.len() + set.prefix_len <= usize::from(u16::MAX) => {
                parse::attach_datagram(p, done.first, done.bytes.into(), set.pseudo_known);
                return Some((done.traffic, done.prior_findings));
            }
            Ok(Some(_)) => "Reassembled IP datagram exceeds maximum length",
            Err(reason) => reason,
        };
        p.parsed.problem.get_or_insert_with(|| problem.into());
        None
    }
}

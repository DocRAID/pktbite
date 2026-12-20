use super::{
    datagrams::{Datagram, Part},
    table::Table,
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

impl Fragments {
    pub(super) fn new(capacity: usize) -> Self {
        Self(Table::new(capacity.min(ACTIVE)))
    }

    /// Count each captured frame, but feed transport state exactly once, on
    /// completion. Never present a fragment's length as the TCP sequence span.
    pub(super) fn accept(&mut self, p: &mut Packet) -> bool {
        let parsed = &p.parsed;
        let Some(f) = &parsed.fragment else {
            return true;
        };
        let (Some(src), Some(dst)) = (parsed.src, parsed.dst) else {
            return false;
        };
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
        let Some(set) = self.0.touch(&key) else {
            return false;
        };
        if f.offset == 0 {
            set.prefix_len = f.prefix_len;
            set.pseudo_known = f.pseudo_known;
        }
        let result = set.payload.push(Part {
            frame: p.frame.id,
            timestamp: p.frame.timestamp(),
            ipv6: src.is_ipv6(),
            offset: f.offset,
            more: f.more,
            declared: f.declared,
            bytes: &p.frame.data[f.bytes.clone()],
        });
        let problem = match result {
            Ok(None) => return false,
            Ok(Some(done)) if done.bytes.len() + set.prefix_len <= usize::from(u16::MAX) => {
                parse::attach_datagram(p, done.first, done.bytes.into(), set.pseudo_known);
                return true;
            }
            Ok(Some(_)) => "Reassembled IP datagram exceeds maximum length",
            Err(reason) => reason,
        };
        p.parsed.problem.get_or_insert_with(|| problem.into());
        false
    }
}

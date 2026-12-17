use crate::model::Packet;
use std::{collections::VecDeque, sync::Arc};

pub const DEFAULT_BUFFER_CAPACITY: usize = 10_000;
pub const MAX_BUFFER_CAPACITY: usize = 1_000_000;
pub const LIVE_PAYLOAD_BUDGET: usize = 256 * 1024 * 1024;

/// The producer alone assigns dense IDs. Eviction never changes an ID, even on clear.
/// Readers keep immutable packet references, so a frozen view needs no byte copies.
#[derive(Default)]
pub struct Window {
    entries: VecDeque<Arc<Packet>>,
}

impl Window {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn first_id(&self) -> Option<u64> {
        self.entries.front().map(|p| p.frame.id)
    }
    pub fn last_id(&self) -> Option<u64> {
        self.entries.back().map(|p| p.frame.id)
    }

    pub fn get(&self, id: u64) -> Option<&Arc<Packet>> {
        let pos = usize::try_from(id.checked_sub(self.first_id()?)?).ok()?;
        self.entries.get(pos)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Arc<Packet>> {
        self.entries.iter()
    }

    /// Incrementally bring a reader up to date. Even after a long freeze the cost
    /// is bounded by the retained windows, not the number of packets captured.
    pub fn sync_from(&mut self, current: &Self) -> bool {
        if self.last_id() == current.last_id() && self.first_id() == current.first_id() {
            return false;
        }
        let Some(first) = current.first_id() else {
            self.entries.clear();
            return true;
        };
        let expired = first.saturating_sub(self.first_id().unwrap_or(first));
        self.entries
            .drain(..expired.min(self.len() as u64) as usize);
        self.entries
            .extend(current.entries.range(self.len()..).cloned());
        true
    }
}

pub struct PacketBuffer {
    pub window: Window,
    capacity: usize,
    byte_limit: usize,
    bytes: usize,
}

impl PacketBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            window: Window::default(),
            capacity,
            bytes: 0,
            byte_limit: LIVE_PAYLOAD_BUDGET,
        }
    }

    /// Pass evictions back to the recording thread: never perform disk I/O while
    /// holding the publication lock shared with the terminal.
    pub fn push(&mut self, packet: Arc<Packet>, evicted: &mut Vec<Arc<Packet>>) {
        debug_assert!(self
            .window
            .last_id()
            .is_none_or(|id| packet.frame.id == id + 1));
        self.bytes += packet.frame.data.len();
        self.window.entries.push_back(packet);
        while self.window.len() > self.capacity || self.bytes > self.byte_limit {
            let old = self.window.entries.pop_front().expect("nonempty overflow");
            self.bytes -= old.frame.data.len();
            evicted.push(old);
        }
    }

    pub fn clear(&mut self) {
        self.window.entries.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Frame;

    fn packet(id: u64) -> Arc<Packet> {
        Arc::new(Packet {
            frame: Frame {
                id,
                data: Arc::from([id as u8; 8]),
                ..Frame::default()
            },
            ..Packet::default()
        })
    }

    #[test]
    fn freeze_keeps_identity_then_resynchronizes_after_wrap_and_clear() {
        let mut ring = PacketBuffer::new(2);
        let mut old = Vec::new();
        let mut screen = Window::default();
        ring.push(packet(1), &mut old);
        ring.push(packet(2), &mut old);
        screen.sync_from(&ring.window);
        ring.push(packet(3), &mut old);
        assert_eq!(screen.get(1).unwrap().frame.data[0], 1);
        let selected = screen.get(2).unwrap().clone();
        screen.sync_from(&ring.window);
        assert!(screen.get(1).is_none());
        assert!(Arc::ptr_eq(screen.get(2).unwrap(), &selected));
        for id in 4..=9 {
            ring.push(packet(id), &mut old);
        }
        screen.sync_from(&ring.window);
        assert_eq!(screen.first_id(), Some(8));
        assert_eq!(
            old.iter().map(|p| p.frame.id).collect::<Vec<_>>(),
            (1..8).collect::<Vec<_>>()
        );
        ring.clear();
        screen.sync_from(&ring.window);
        assert!(screen.get(8).is_none());
        ring.push(packet(10), &mut old);
        screen.sync_from(&ring.window);
        assert_eq!(screen.get(10).unwrap().frame.id, 10);
    }

    #[test]
    fn byte_limit_evicts_in_order_even_before_capacity() {
        let mut ring = PacketBuffer::new(5);
        ring.byte_limit = 16;
        let mut old = Vec::new();
        for id in 1..=4 {
            ring.push(packet(id), &mut old);
        }
        assert_eq!(old.iter().map(|p| p.frame.id).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(ring.window.get(3).unwrap().frame.data[0], 3);
    }
}

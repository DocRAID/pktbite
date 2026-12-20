use crate::model::Packet;
use std::{collections::VecDeque, sync::Arc};

pub const DEFAULT_BUFFER_CAPACITY: usize = 10_000;
pub const MAX_BUFFER_CAPACITY: usize = 1_000_000;
pub const LIVE_PAYLOAD_BUDGET: usize = 256 * 1024 * 1024;

/// The producer alone assigns dense IDs. Eviction never changes an ID, even on clear.
/// Readers keep immutable packet references, so a frozen view needs no byte copies.
#[derive(Clone, Default)]
pub struct Window {
    pages: VecDeque<Arc<Page>>,
    len: usize,
}

// Only the front and back pages can be partial. Snapshots pin pages rather
// than touching one reference counter per packet under the publication lock.
type Page = VecDeque<Arc<Packet>>;
const PAGE: usize = 128;

impl Window {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn first_id(&self) -> Option<u64> {
        self.pages.front()?.front().map(|p| p.frame.id)
    }
    pub fn last_id(&self) -> Option<u64> {
        self.pages.back()?.back().map(|p| p.frame.id)
    }

    pub fn get(&self, id: u64) -> Option<&Arc<Packet>> {
        let pos = usize::try_from(id.checked_sub(self.first_id()?)?).ok()?;
        let first = self.pages.front()?;
        if pos < first.len() {
            return first.get(pos);
        }
        let pos = pos - first.len();
        self.pages.get(1 + pos / PAGE)?.get(pos % PAGE)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Packet>> {
        self.pages.iter().flat_map(|page| page.iter())
    }

    pub fn sync_from(&mut self, current: &Self) -> bool {
        if self.last_id() == current.last_id() && self.first_id() == current.first_id() {
            return false;
        }
        self.clone_from(current);
        true
    }

    fn push(&mut self, packet: Arc<Packet>) {
        if self.pages.back().is_none_or(|page| page.len() == PAGE) {
            self.pages.push_back(Arc::new(Page::with_capacity(PAGE)));
        }
        Arc::make_mut(self.pages.back_mut().unwrap()).push_back(packet);
        self.len += 1;
    }

    fn pop(&mut self) -> Arc<Packet> {
        let page = Arc::make_mut(self.pages.front_mut().unwrap());
        let packet = page.pop_front().unwrap();
        if page.is_empty() {
            self.pages.pop_front();
        }
        self.len -= 1;
        packet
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
        self.bytes += packet.retained_bytes();
        self.window.push(packet);
        while self.window.len() > self.capacity || self.bytes > self.byte_limit {
            let old = self.window.pop();
            self.bytes -= old.retained_bytes();
            evicted.push(old);
        }
    }

    /// Transfer the old pages to the caller for disposal outside any shared lock.
    pub fn clear(&mut self) -> Window {
        self.bytes = 0;
        std::mem::take(&mut self.window)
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
    fn head_and_tail_mutation_never_changes_a_published_page() {
        let mut ring = PacketBuffer::new(PAGE * 2 + 9);
        let mut old = Vec::new();
        for id in 1..=400 {
            ring.push(packet(id), &mut old);
        }
        let saved = ring.window.clone();
        for id in 401..=688 {
            ring.push(packet(id), &mut old);
        }
        for (window, last) in [(&saved, 400), (&ring.window, 688)] {
            let first = last - (PAGE * 2 + 8) as u64;
            assert_eq!(window.first_id(), Some(first));
            assert_eq!(window.last_id(), Some(last));
            assert!(window.get(first - 1).is_none() && window.get(last + 1).is_none());
            for (packet, id) in window.iter().zip(first..=last) {
                assert_eq!(packet.frame.id, id);
                assert!(Arc::ptr_eq(packet, window.get(id).unwrap()));
            }
        }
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

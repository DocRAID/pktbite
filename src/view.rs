//! Display membership is updated on append/eviction, not rebuilt on every tick.
use crate::{
    buffer::Window,
    filter::{DisplayFilter, Search},
    model::{FlowKey, Packet},
    offline::Offline,
};
use std::{
    collections::{BTreeSet, VecDeque},
    io,
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};

pub enum Store {
    Live(Window),
    Offline(Box<Offline>),
}

impl Store {
    pub fn ids(&self) -> Range<u64> {
        match self {
            Self::Live(w) => w.first_id().unwrap_or(1)..w.last_id().unwrap_or(0) + 1,
            Self::Offline(f) => 1..f.len() + 1,
        }
    }
    pub fn packet(&mut self, id: u64) -> io::Result<Arc<Packet>> {
        match self {
            Self::Live(w) => w
                .get(id)
                .cloned()
                .ok_or_else(|| io::Error::other(format!("packet #{id} expired"))),
            Self::Offline(f) => f.packet(id),
        }
    }
    pub fn visit(
        &mut self,
        id: u64,
        session: Option<u64>,
        mut f: impl FnMut(&Packet) -> io::Result<()>,
    ) -> io::Result<()> {
        match self {
            Self::Live(w) => {
                let p = w
                    .get(id)
                    .ok_or_else(|| io::Error::other(format!("packet #{id} expired")))?;
                if session.is_none_or(|s| p.analysis.session == s) {
                    f(p)?;
                }
                Ok(())
            }
            Self::Offline(file) => file.visit(id, session, f),
        }
    }
    pub fn check_source(&self) -> io::Result<()> {
        if let Self::Offline(file) = self {
            file.check_source()?;
        }
        Ok(())
    }
    pub fn loading(&self) -> bool {
        matches!(self,Self::Offline(file) if file.loading())
    }
}

pub struct View {
    first: u64,
    next: u64,
    filter: DisplayFilter,
    focus: Option<FlowKey>,
    marked_only: bool,
    marks: BTreeSet<u64>,
    matches: VecDeque<u64>,
    selected: Option<u64>,
    restore: Option<u64>,
    pub follow: bool,
    pub top: usize,
    pub rows: usize,
}

impl View {
    pub fn new(filter: DisplayFilter, follow: bool) -> Self {
        Self {
            first: 1,
            next: 1,
            filter,
            focus: None,
            marked_only: false,
            marks: BTreeSet::new(),
            matches: VecDeque::new(),
            selected: None,
            restore: None,
            follow,
            top: 0,
            rows: 1,
        }
    }
    pub fn filter(&self) -> &DisplayFilter {
        &self.filter
    }
    pub fn focus(&self) -> Option<&FlowKey> {
        self.focus.as_ref()
    }
    pub fn marked_only(&self) -> bool {
        self.marked_only
    }
    pub fn marked(&self, id: u64) -> bool {
        self.marks.contains(&id)
    }
    pub fn mark_count(&self) -> usize {
        self.marks.len()
    }
    pub fn selected(&self) -> Option<u64> {
        self.selected
    }
    pub fn pending(&self, store: &Store) -> bool {
        self.next < store.ids().end
    }
    fn narrowed(&self) -> bool {
        !self.filter.is_empty() || self.focus.is_some() || self.marked_only
    }
    pub fn len(&self) -> usize {
        if self.narrowed() {
            self.matches.len()
        } else {
            (self.next - self.first) as usize
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn id(&self, index: usize) -> Option<u64> {
        if self.narrowed() {
            self.matches.get(index).copied()
        } else {
            (index < self.len()).then(|| self.first + index as u64)
        }
    }
    fn position(&self, id: u64) -> Option<usize> {
        if self.narrowed() {
            self.matches.binary_search(&id).ok()
        } else {
            (self.first..self.next)
                .contains(&id)
                .then(|| (id - self.first) as usize)
        }
    }
    pub fn current(&self) -> Option<usize> {
        self.selected.and_then(|id| self.position(id))
    }
    pub fn select_id(&mut self, id: u64) -> bool {
        if self.position(id).is_none() {
            return false;
        }
        self.select(Some(id));
        true
    }
    fn select(&mut self, id: Option<u64>) {
        self.follow = false;
        self.restore = None;
        self.selected = id;
    }
    pub fn move_by(&mut self, delta: isize) {
        let index = self
            .current()
            .unwrap_or(0)
            .saturating_add_signed(delta)
            .min(self.len().saturating_sub(1));
        self.select(self.id(index));
    }
    pub fn end(&mut self, follow: bool) {
        self.select(self.id(self.len().saturating_sub(1)));
        self.follow = follow;
    }
    pub fn viewport(&mut self, rows: usize) -> Range<usize> {
        self.rows = rows.max(1);
        let index = self.current().unwrap_or(0);
        self.top = self
            .top
            .min(index)
            .max((index + 1).saturating_sub(self.rows))
            .min(self.len().saturating_sub(self.rows));
        self.top..(self.top + rows).min(self.len())
    }
    fn rebuild(&mut self) {
        self.next = self.first;
        self.matches.clear();
        self.restore = self.selected.take();
        self.top = 0;
    }
    pub fn set_filter(&mut self, text: &str) -> Result<(), String> {
        let parsed = DisplayFilter::parse(text)?;
        self.filter = parsed;
        self.rebuild();
        Ok(())
    }
    pub fn focus_on(&mut self, flow: Option<FlowKey>) {
        self.focus = flow;
        self.follow = false;
        self.rebuild();
    }
    pub fn toggle_marked_only(&mut self) {
        self.marked_only = !self.marked_only;
        self.follow = false;
        self.rebuild();
    }
    pub fn toggle_mark(&mut self) -> Option<bool> {
        let id = self.selected?;
        if self.marks.insert(id) {
            return Some(true);
        }
        self.marks.remove(&id);
        if self.marked_only {
            let i = self.position(id)?;
            self.matches.remove(i);
            self.select(self.id(i.min(self.len().saturating_sub(1))));
        }
        Some(false)
    }
    pub fn clear(&mut self) {
        self.focus = None;
        self.marks.clear();
        self.marked_only = false;
        self.selected = None;
        self.rebuild();
    }

    fn observe(&mut self, p: &Packet) {
        let id = p.frame.id;
        if self.narrowed()
            && (!self.marked_only || self.marks.contains(&id))
            && self.focus.as_ref().is_none_or(|key| p.in_flow(key))
            && self.filter.matches(p)
        {
            self.matches.push_back(id);
        }
        self.next = id + 1;
    }

    /// One bounded quantum of filtering or indexing. A second pass over newly
    /// indexed packets is unnecessary, even when a profile sets a startup filter.
    /// A frozen window may still be re-filtered without reading another frame.
    pub fn sync(&mut self, store: &mut Store, advance_source: bool) -> io::Result<Option<u64>> {
        let range = store.ids();
        let expired = self.selected.filter(|id| !range.contains(id));
        if range.is_empty() {
            self.first = range.start;
            self.next = range.start;
            self.matches.clear();
            self.marks.clear();
        } else {
            self.first = range.start;
            self.next = self.next.max(range.start);
            while self.matches.front().is_some_and(|&id| id < range.start) {
                self.matches.pop_front();
            }
            while self.marks.first().is_some_and(|&id| id < range.start) {
                self.marks.pop_first();
            }
        }
        if !self.narrowed() {
            self.next = range.end;
        }
        let start = Instant::now();
        while self.next < range.end {
            store.visit(self.next, None, |p| {
                self.observe(p);
                Ok(())
            })?;
            if start.elapsed() >= Duration::from_millis(8) {
                break;
            }
        }
        if advance_source && self.next == range.end {
            if let Store::Offline(file) = store {
                if file.loading() {
                    file.step(|p| self.observe(p))?;
                }
            }
        }
        if self.follow {
            self.selected = self.id(self.len().saturating_sub(1));
            self.restore = None;
        } else {
            if let Some(wanted) = self.restore {
                if wanted < self.next || self.next >= range.end {
                    if self.position(wanted).is_some() {
                        self.selected = Some(wanted);
                    }
                    self.restore = None;
                }
            }
            if self.current().is_none() {
                self.selected = self.id(0);
            }
        }
        Ok(expired)
    }
}

pub struct Find {
    pub query: Search,
    next: usize,
    remaining: usize,
    backwards: bool,
}

impl Find {
    pub fn new(query: Search, view: &View, backwards: bool) -> Self {
        Self {
            query,
            next: view.current().unwrap_or(0),
            remaining: view.len(),
            backwards,
        }
    }
    /// A search wraps once. The source and membership are held fixed until done.
    pub fn step(&mut self, view: &mut View, store: &mut Store) -> io::Result<Option<bool>> {
        let started = Instant::now();
        while self.remaining > 0 {
            self.next = if self.backwards {
                (self.next + view.len() - 1) % view.len()
            } else {
                (self.next + 1) % view.len()
            };
            self.remaining -= 1;
            let id = view.id(self.next).unwrap();
            let mut matched = false;
            store.visit(id, None, |p| {
                matched = self.query.matches(p);
                Ok(())
            })?;
            if matched {
                view.select_id(id);
                return Ok(Some(true));
            }
            if started.elapsed() >= Duration::from_millis(8) {
                return Ok(None);
            }
        }
        Ok(Some(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        buffer::PacketBuffer,
        model::{Frame, Protocol},
    };
    fn append(ring: &mut PacketBuffer, id: u64) {
        let mut p = Packet {
            frame: Frame {
                id,
                data: Arc::from([id as u8]),
                ..Frame::default()
            },
            ..Packet::default()
        };
        p.parsed.protocol = if id % 2 == 1 {
            Protocol::Tcp
        } else {
            Protocol::Udp
        };
        ring.push(Arc::new(p), &mut Vec::new());
    }
    #[test]
    fn filter_error_keeps_selection_and_eviction_is_explicit() {
        let mut ring = PacketBuffer::new(4);
        for i in 1..=4 {
            append(&mut ring, i);
        }
        let mut store = Store::Live(Window::default());
        let mut view = View::new(DisplayFilter::parse("tcp").unwrap(), false);
        let sync = |v: &mut View, s: &mut Store, r: &PacketBuffer| {
            if let Store::Live(w) = s {
                w.sync_from(&r.window);
            }
            v.sync(s, true).unwrap()
        };
        sync(&mut view, &mut store, &ring);
        assert!(view.select_id(3));
        assert!(view.set_filter("port 90000").is_err());
        assert_eq!(view.filter().raw(), "tcp");
        append(&mut ring, 5);
        assert_eq!(sync(&mut view, &mut store, &ring), None);
        assert_eq!((view.selected(), view.current()), (Some(3), Some(0)));
        view.set_filter("").unwrap();
        sync(&mut view, &mut store, &ring);
        assert_eq!((view.selected(), view.current()), (Some(3), Some(1)));
        append(&mut ring, 6);
        append(&mut ring, 7);
        assert_eq!(sync(&mut view, &mut store, &ring), Some(3));
        assert_eq!(view.selected(), Some(4));
    }
    #[test]
    fn marked_only_and_wrapping_byte_search_use_frame_identity() {
        let mut ring = PacketBuffer::new(8);
        for i in 1..=8 {
            append(&mut ring, i);
        }
        let mut store = Store::Live(ring.window);
        let mut view = View::new(DisplayFilter::default(), true);
        view.sync(&mut store, true).unwrap();
        view.toggle_mark();
        let mut find = Find::new(Search::parse("hex:02").unwrap(), &view, false);
        assert_eq!(find.step(&mut view, &mut store).unwrap(), Some(true));
        assert_eq!(view.selected(), Some(2));
        view.toggle_mark();
        view.toggle_marked_only();
        view.sync(&mut store, true).unwrap();
        assert_eq!((view.len(), view.id(0), view.id(1)), (2, Some(2), Some(8)));
        view.toggle_mark();
        assert_eq!((view.len(), view.selected()), (1, Some(8)));
        view.toggle_mark();
        assert!(view.is_empty() && view.selected().is_none());
    }
}

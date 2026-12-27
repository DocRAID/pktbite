//! Display membership is updated on append/eviction, not rebuilt on every tick.
use crate::{
    buffer::Window,
    filter::{DisplayFilter, Search},
    model::{AnalysisLevel, FlowKey, Packet},
    offline::Offline,
};
use std::{
    io,
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};

mod marks;
mod matches;
mod visibility;
use marks::Marks;
use matches::Matches;
use visibility::Visibility;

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

// A selection changes only on navigation, rebuild or eviction. Repainting the
// viewport and checking progress never need to page in its rank.
#[derive(Clone, Copy)]
struct Selection {
    id: u64,
    index: usize,
}

struct Focus {
    key: FlowKey,
    visible: Visibility,
    // A completion can touch widely separated cold pages. Leave `next` on
    // that packet and resume at this contributor, not the first one.
    resolved: usize,
}

// A display edit keeps the committed rank index by ownership, not by copying
// packet IDs or re-reading the file. Subsequent edits share the same checkpoint.
struct Checkpoint {
    filter: DisplayFilter,
    matches: Matches,
    next: u64,
    focus: Option<Box<Focus>>,
    marked_only: bool,
    marks_changed: bool,
    selection: Option<Selection>,
    restore: Option<u64>,
    top: usize,
    follow: bool,
}

pub struct View {
    checkpoint: Option<Box<Checkpoint>>,
    first: u64,
    next: u64,
    filter: DisplayFilter,
    focus: Option<Box<Focus>>,
    marked_only: bool,
    marks: Marks,
    matches: Matches,
    selection: Option<Selection>,
    restore: Option<u64>,
    pub follow: bool,
    pub top: usize,
    pub rows: usize,
}

impl View {
    pub fn new(filter: DisplayFilter, follow: bool) -> Self {
        Self {
            checkpoint: None,
            first: 1,
            next: 1,
            filter,
            focus: None,
            marked_only: false,
            marks: Marks::default(),
            matches: Matches::default(),
            selection: None,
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
        self.focus.as_ref().map(|f| &f.key)
    }
    pub fn marked_only(&self) -> bool {
        self.marked_only
    }
    pub fn marked(&self, id: u64) -> bool {
        self.marks.contains(id)
    }
    pub fn mark_count(&self) -> usize {
        self.marks.len()
    }
    pub fn selected(&self) -> Option<u64> {
        self.selection.map(|s| s.id)
    }
    pub fn scanned(&self) -> u64 {
        self.next - self.first
    }
    pub fn pending(&self, store: &Store) -> bool {
        self.next < store.ids().end
    }
    fn sparse_marks(&self) -> bool {
        self.marked_only && self.focus.is_none()
    }
    pub fn len(&self) -> usize {
        if let Some(focus) = &self.focus {
            focus.visible.len()
        } else if self.marked_only {
            self.marks.visible()
        } else if !self.filter.is_empty() {
            self.matches.len()
        } else {
            self.scanned() as usize
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn id(&mut self, index: usize) -> io::Result<Option<u64>> {
        if let Some(focus) = &mut self.focus {
            match focus.visible.candidate(index)? {
                Some(slot) => self.matches.id(slot),
                None => Ok(None),
            }
        } else if self.marked_only {
            Ok(self.marks.id(index, self.next))
        } else if !self.filter.is_empty() {
            self.matches.id(index)
        } else {
            Ok((index < self.len()).then(|| self.first + index as u64))
        }
    }
    fn position(&mut self, id: u64) -> io::Result<Option<usize>> {
        if !(self.first..self.next).contains(&id) {
            return Ok(None);
        }
        if let Some(focus) = &mut self.focus {
            match self.matches.position(id)? {
                Some(slot) => focus.visible.position(slot),
                None => Ok(None),
            }
        } else if self.marked_only {
            Ok(self.marks.position(id))
        } else if !self.filter.is_empty() {
            self.matches.position(id)
        } else {
            Ok(Some((id - self.first) as usize))
        }
    }
    pub fn current(&self) -> Option<usize> {
        self.selection.map(|s| s.index)
    }
    pub fn select_id(&mut self, id: u64) -> io::Result<bool> {
        let Some(index) = self.position(id)? else {
            return Ok(false);
        };
        self.select(Some(Selection { id, index }));
        Ok(true)
    }
    fn select(&mut self, selection: Option<Selection>) {
        self.follow = false;
        self.restore = None;
        self.selection = selection;
    }
    fn row(&mut self, index: usize) -> io::Result<Option<Selection>> {
        Ok(self.id(index)?.map(|id| Selection { id, index }))
    }
    pub fn move_by(&mut self, delta: isize) -> io::Result<()> {
        let index = self
            .current()
            .unwrap_or(0)
            .saturating_add_signed(delta)
            .min(self.len().saturating_sub(1));
        let row = self.row(index)?;
        self.select(row);
        Ok(())
    }
    pub fn end(&mut self, follow: bool) -> io::Result<()> {
        let row = self.row(self.len().saturating_sub(1))?;
        self.select(row);
        self.follow = follow;
        Ok(())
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
    pub fn rebuilding(&self) -> bool {
        self.checkpoint.is_some()
    }

    fn begin_change(&mut self, filter: Option<DisplayFilter>) {
        let old = filter.map(|f| std::mem::replace(&mut self.filter, f));
        if self.checkpoint.is_none() && self.scanned() != 0 {
            self.checkpoint = Some(Box::new(Checkpoint {
                filter: old.unwrap_or_else(|| self.filter.clone()),
                matches: std::mem::take(&mut self.matches),
                next: self.next,
                focus: self.focus.as_mut().map(|f| {
                    Box::new(Focus {
                        key: f.key.clone(),
                        visible: std::mem::take(&mut f.visible),
                        resolved: std::mem::take(&mut f.resolved),
                    })
                }),
                marked_only: self.marked_only,
                marks_changed: false,
                selection: self.selection,
                restore: self.restore,
                top: self.top,
                follow: self.follow,
            }));
        }
        self.rebuild();
    }

    pub fn cancel_rebuild(&mut self) -> bool {
        let Some(saved) = self.checkpoint.take() else {
            return false;
        };
        self.filter = saved.filter;
        self.focus = saved.focus;
        self.marked_only = saved.marked_only;
        self.restore = saved.restore;
        self.selection = saved.selection;
        self.follow = saved.follow;
        self.matches = saved.matches;
        self.next = saved.next;
        // Sparse mark ranks are shared between passes; a saved focus owns
        // its ranks and can reuse them unless a mark actually changed.
        if self.marked_only && (self.focus.is_none() || saved.marks_changed) {
            self.rebuild();
        }
        self.top = saved.top;
        true
    }

    fn rebuild(&mut self) {
        self.next = self.first;
        self.matches = Matches::default();
        if let Some(focus) = &mut self.focus {
            focus.visible = Visibility::default();
            focus.resolved = 0;
        }
        self.marks.reset();
        // Until a pass reaches the requested ID, row zero is only provisional.
        // Explicit navigation clears restore in select().
        self.restore = self.restore.or(self.selected());
        self.selection = None;
        self.top = 0;
    }
    pub fn set_filter(&mut self, text: &str, level: AnalysisLevel) -> Result<(), String> {
        let parsed = DisplayFilter::parse(text)?;
        parsed.validate_level(level)?;
        if self.filter.raw() != parsed.raw() {
            self.begin_change(Some(parsed));
        }
        Ok(())
    }
    pub fn focus_on(&mut self, flow: Option<FlowKey>) {
        self.begin_change(None);
        self.focus = flow.map(|key| {
            Box::new(Focus {
                key,
                visible: Visibility::default(),
                resolved: 0,
            })
        });
        self.follow = false;
    }
    pub fn toggle_marked_only(&mut self) {
        self.begin_change(None);
        self.marked_only = !self.marked_only;
        self.follow = false;
    }
    pub fn toggle_mark(&mut self) -> io::Result<Option<bool>> {
        let Some(selection) = self.selection else {
            return Ok(None);
        };
        let sparse = self.sparse_marks();
        if self.marked_only && !sparse {
            // Resolve the replacement before modifying either the mark or the
            // visibility bit. Both candidate and rank pages can be on disk.
            let row = if selection.index + 1 < self.len() {
                self.row(selection.index + 1)?.map(|s| Selection {
                    index: selection.index,
                    ..s
                })
            } else if selection.index > 0 {
                self.row(selection.index - 1)?
            } else {
                None
            };
            let slot = self.matches.position(selection.id)?.unwrap();
            self.focus.as_mut().unwrap().visible.set(slot, false)?;
            self.select(row);
        }
        let marked = self.marks.toggle(selection.id, sparse, self.next);
        if let Some(saved) = &mut self.checkpoint {
            saved.marks_changed = true;
        }
        if sparse {
            let index = selection.index.min(self.len().saturating_sub(1));
            self.select(
                self.marks
                    .id(index, self.next)
                    .map(|id| Selection { id, index }),
            );
        }
        Ok(Some(marked))
    }
    pub fn clear(&mut self) {
        self.checkpoint = None;
        self.focus = None;
        self.marks = Marks::default();
        self.marked_only = false;
        self.selection = None;
        self.restore = None;
        self.rebuild();
    }

    fn observe(&mut self, p: &Packet, started: Instant) -> io::Result<()> {
        let id = p.frame.id;
        if let Some(focus) = &mut self.focus {
            let direct = p.in_flow(&focus.key);
            // The completion resolves the tuple even if this particular
            // frame is filtered out or unmarked. Older candidates have
            // already passed the display filter on their own packet.
            if direct && !p.parsed.ip_fragment_frames().is_empty() {
                for (i, &prior) in p
                    .parsed
                    .ip_fragment_frames()
                    .iter()
                    .enumerate()
                    .skip(focus.resolved)
                {
                    if prior < self.first
                        || prior == id
                        || (self.marked_only && !self.marks.contains(prior))
                    {
                        continue;
                    }
                    if let Some(slot) = self.matches.position(prior)? {
                        if focus.visible.set(slot, true)? {
                            if let Some(s) = self.selection.as_mut().filter(|s| prior < s.id) {
                                s.index += 1;
                            }
                        }
                    }
                    if started.elapsed() >= Duration::from_millis(8) {
                        focus.resolved = i + 1;
                        return Ok(());
                    }
                }
                focus.resolved = 0;
            }
            if (direct || p.parsed.fragment.is_some())
                && (!self.marked_only || self.marks.contains(id))
                && self.filter.matches(p)
            {
                focus.visible.push(&mut self.matches, id, direct)?;
            }
        } else if !self.marked_only && !self.filter.is_empty() && self.filter.matches(p) {
            self.matches.push(id)?;
        }
        self.next = id + 1;
        Ok(())
    }

    fn scan(&mut self, store: &mut Store, end: u64) -> io::Result<()> {
        if self.sparse_marks() {
            let filter = &self.filter;
            self.marks.scan(&mut self.next, end, |id| {
                if filter.is_empty() {
                    return Ok(true);
                }
                let mut matched = false;
                store.visit(id, None, |p| {
                    matched = filter.matches(p);
                    Ok(())
                })?;
                Ok(matched)
            })?;
        } else if self.focus.is_none() && self.filter.is_empty() {
            self.next = end;
        } else {
            let start = Instant::now();
            while self.next < end {
                // Unmarked frames matter only if a hidden marked fragment
                // could be resolved by a subsequent completion.
                if self.marked_only
                    && self
                        .focus
                        .as_ref()
                        .is_some_and(|f| f.resolved == 0 && self.matches.len() == f.visible.len())
                {
                    self.next = self.marks.next(self.next).unwrap_or(end).min(end);
                    if self.next == end {
                        break;
                    }
                }
                store.visit(self.next, None, |p| self.observe(p, start))?;
                if start.elapsed() >= Duration::from_millis(8) {
                    break;
                }
            }
        }
        Ok(())
    }

    /// One bounded quantum of filtering or indexing. A second pass over newly
    /// indexed packets is unnecessary, even when a profile sets a startup filter.
    /// A frozen window may still be re-filtered without reading another frame.
    pub fn sync(&mut self, store: &mut Store, advance_source: bool) -> io::Result<Option<u64>> {
        let range = store.ids();
        let expired = self.selected().filter(|id| !range.contains(id));
        if self.first != range.start {
            self.checkpoint = None;
        }
        if range.is_empty() {
            self.first = range.start;
            self.next = range.start;
            self.matches = Matches::default();
            if let Some(focus) = &mut self.focus {
                focus.visible = Visibility::default();
                focus.resolved = 0;
            }
            self.marks = Marks::default();
            self.selection = None;
        } else if self.first != range.start {
            self.marks
                .evict_before(range.start, self.sparse_marks(), self.next);
            let previous = self.matches.len();
            self.matches.evict_before(range.start);
            if let Some(focus) = &mut self.focus {
                focus.visible.evict(previous - self.matches.len());
                if self.next < range.start {
                    focus.resolved = 0;
                }
            }
            self.first = range.start;
            self.next = self.next.max(range.start);
            if let Some(id) = self.selected() {
                self.selection = self.position(id)?.map(|index| Selection { id, index });
            }
        }
        if self.next < range.end {
            self.scan(store, range.end)?;
        }
        if self.next == range.end {
            self.checkpoint = None;
        }
        if advance_source && self.next == range.end {
            if let Store::Offline(file) = store {
                if file.loading() {
                    // An infallible observer cannot stop the reader. Leave
                    // `next` at the first failed or partially resolved packet.
                    let mut observed = Ok(());
                    let started = Instant::now();
                    let indexed = file.step(|p| {
                        if observed.is_ok() && self.next == p.frame.id {
                            observed = self.observe(p, started);
                        }
                    });
                    observed?;
                    indexed?;
                }
            }
        }
        if self.follow {
            if self.current() != self.len().checked_sub(1) {
                self.selection = self.row(self.len().saturating_sub(1))?;
            }
            self.restore = None;
        } else {
            if let Some(wanted) = self.restore {
                if wanted < self.next || self.next >= range.end {
                    if let Some(index) = self.position(wanted)? {
                        self.selection = Some(Selection { id: wanted, index });
                        self.restore = None;
                    } else if self.focus.is_none() || (!self.pending(store) && !store.loading()) {
                        // A later completion may still expose the wanted row.
                        self.restore = None;
                    }
                }
            }
            if self.selection.is_none() {
                self.selection = self.row(0)?;
            }
        }
        Ok(expired)
    }
}

const SEARCH_BYTES: usize = 128 * 1024;

pub struct Find {
    pub query: Search,
    scratch: Vec<u8>,
    offset: usize,
    captured: usize,
    prefix: usize,
    next: usize,
    remaining: usize,
    backwards: bool,
}

impl Find {
    pub fn new(query: Search, view: &View, backwards: bool) -> Self {
        Self {
            query,
            scratch: Vec::new(),
            offset: 0,
            captured: 0,
            prefix: 0,
            next: view.current().unwrap_or(0),
            remaining: view.len(),
            backwards,
        }
    }
    pub fn remaining(&self) -> usize {
        self.remaining
    }
    pub fn partial_bytes(&self) -> Option<(usize, usize)> {
        (self.offset != 0).then_some((self.offset, self.captured))
    }

    fn scan_raw(
        &mut self,
        store: &mut Store,
        id: u64,
        budget: &mut usize,
    ) -> io::Result<Option<bool>> {
        let offset = self.offset;
        let (piece, len) = match store {
            Store::Offline(file) => file.raw_piece(id, offset, *budget, &mut self.scratch)?,
            Store::Live(window) => {
                let data = &window
                    .get(id)
                    .ok_or_else(|| io::Error::other(format!("packet #{id} expired")))?
                    .frame
                    .data;
                (&data[offset..data.len().min(offset + *budget)], data.len())
            }
        };
        *budget -= piece.len();
        let needle = self.query.raw_pattern().unwrap();
        let found = if offset == 0 && piece.len() == len {
            needle.contains(piece)
        } else {
            needle
                .locate(piece.iter().copied(), false, &mut self.prefix)
                .is_some()
        };
        if !found && offset + piece.len() < len {
            self.offset += piece.len();
            self.captured = len;
            return Ok(None);
        }
        self.offset = 0;
        self.prefix = 0;
        Ok(Some(found))
    }

    /// A search wraps once. The source and membership are held fixed until done.
    pub fn step(&mut self, view: &mut View, store: &mut Store) -> io::Result<Option<bool>> {
        let started = Instant::now();
        let mut budget = SEARCH_BYTES;
        while self.remaining > 0 {
            if self.offset == 0 {
                self.next = if self.backwards {
                    self.next.checked_sub(1).unwrap_or(view.len() - 1)
                } else {
                    (self.next + 1) % view.len()
                };
            }
            let row = view.row(self.next)?.unwrap();
            let matched = if self.query.raw_pattern().is_some() {
                let Some(found) = self.scan_raw(store, row.id, &mut budget)? else {
                    return Ok(None);
                };
                found
            } else {
                let mut found = false;
                store.visit(row.id, None, |p| {
                    found = self.query.matches(p);
                    Ok(())
                })?;
                found
            };
            self.remaining -= 1;
            if matched {
                view.select(Some(row));
                return Ok(Some(true));
            }
            if budget == 0 || started.elapsed() >= Duration::from_millis(8) {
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
        assert!(view.select_id(3).unwrap());
        assert!(view
            .set_filter("port 90000", AnalysisLevel::Standard)
            .is_err());
        assert!(view
            .set_filter("not (udp or dns)", AnalysisLevel::Lightweight)
            .is_err());
        assert_eq!(view.filter().raw(), "tcp");
        append(&mut ring, 5);
        assert_eq!(sync(&mut view, &mut store, &ring), None);
        assert_eq!((view.selected(), view.current()), (Some(3), Some(0)));
        view.set_filter("", AnalysisLevel::Standard).unwrap();
        sync(&mut view, &mut store, &ring);
        assert_eq!((view.selected(), view.current()), (Some(3), Some(1)));
        append(&mut ring, 6);
        append(&mut ring, 7);
        assert_eq!(sync(&mut view, &mut store, &ring), Some(3));
        assert_eq!(view.selected(), Some(4));
    }
    fn finish(view: &mut View, store: &mut Store) {
        while view.pending(store) {
            view.sync(store, false).unwrap();
        }
    }

    fn udp_frames() -> [Frame; 8] {
        let frame = |id, set: u8, flags: u16, data: &[u8]| {
            let mut ip = vec![
                0x45, 0, 0, 0, 0, set, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ];
            ip[2..4].copy_from_slice(&(20 + data.len() as u16).to_be_bytes());
            ip[6..8].copy_from_slice(&flags.to_be_bytes());
            ip.extend_from_slice(data);
            Frame {
                id,
                iface: "capture".into(),
                linktype: 101,
                original_len: ip.len() as u32,
                data: ip.into(),
                ..Frame::default()
            }
        };
        let udp = [0x11, 0x5c, 0x15, 0xb3, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let tail = [0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
        [
            frame(1, 7, 1, &tail),
            frame(2, 8, 1, b"separate"),
            frame(3, 7, 1, &tail), // Exact IPv4 duplicate: a distinct wire frame.
            frame(4, 9, 0, &udp),
            frame(5, 7, 0x2000, &udp[..8]),
            frame(6, 8, 0x2000, &[0x11, 0x5c, 0x15, 0xb4, 0, 16, 0, 0]),
            frame(7, 10, 0x2000, &udp[..8]), // Already matches before completion.
            frame(8, 10, 1, &udp[8..]),
        ]
    }

    fn assert_rows(view: &mut View, ids: &[u64]) {
        assert_eq!(view.len(), ids.len());
        for (i, &id) in ids.iter().enumerate() {
            assert_eq!(view.id(i).unwrap(), Some(id));
            assert_eq!(view.position(id).unwrap(), Some(i));
        }
        assert_eq!(view.id(ids.len()).unwrap(), None);
    }

    #[test]
    fn offline_focus_resolves_only_its_datagrams_and_filters_original_frames() {
        use crate::pcap_io::Recording;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fragments.pcapng");
        let frames = udp_frames();
        let key = crate::parse::decode(frames[3].clone(), AnalysisLevel::Deep)
            .flow_key()
            .unwrap();
        let mut recording = Recording::create(&path, &[], 0, 0).unwrap();
        for f in &frames {
            recording.write(f).unwrap();
        }
        recording.finish().unwrap();
        let file = Offline::open(&path, vec![], AnalysisLevel::Deep).unwrap();
        let mut store = Store::Offline(Box::new(file));
        let mut view = View::new(DisplayFilter::default(), false);
        view.focus_on(Some(key.clone()));
        while store.loading() || view.pending(&store) {
            view.sync(&mut store, true).unwrap();
        }
        assert_rows(&mut view, &[1, 3, 4, 5, 7, 8]);
        assert!(!view.select_id(2).unwrap());
        assert!(view.select_id(8).unwrap());
        for (backwards, wanted) in [(false, 1), (true, 3)] {
            let mut find = Find::new(Search::parse("hex:de ad be ef").unwrap(), &view, backwards);
            while find.step(&mut view, &mut store).unwrap().is_none() {}
            assert_eq!(view.selected(), Some(wanted));
        }

        view.set_filter("frame.number < 4", AnalysisLevel::Deep)
            .unwrap();
        while view.next < 5 {
            view.scan(&mut store, 5).unwrap();
        }
        assert!(view.is_empty());
        // Force a yield inside #5. The first revealed row is navigable
        // while the completion is pending, and the whole pass can be dropped.
        let expired = Instant::now() - Duration::from_secs(1);
        store.visit(5, None, |p| view.observe(p, expired)).unwrap();
        assert_eq!(view.next, 5);
        assert_rows(&mut view, &[1]);
        view.focus_on(None);
        assert!(view.cancel_rebuild());
        assert_eq!(view.focus(), Some(&key));
        assert_eq!((view.selected(), view.current()), (Some(3), Some(1)));
        assert_rows(&mut view, &[1, 3, 4, 5, 7, 8]);

        // Replayed notes must resolve #1/#3 even though #5 fails the filter.
        view.set_filter("frame.number < 4", AnalysisLevel::Deep)
            .unwrap();
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[1, 3]);
        view.set_filter("port 5555", AnalysisLevel::Deep).unwrap();
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[4, 5, 7, 8]);
        view.focus_on(None);
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[4, 5, 7, 8]);
    }

    #[test]
    fn live_focus_keeps_retained_contributors_and_adjusts_selection_on_late_insertion() {
        let mut analyzer = crate::flow::Analyzer::new(8, AnalysisLevel::Deep);
        let mut ring = PacketBuffer::new(4);
        let mut frames = udp_frames().into_iter();
        let mut push = |ring: &mut PacketBuffer| {
            let packet = analyzer.process(frames.next().unwrap(), &[]);
            ring.push(Arc::new(packet), &mut Vec::new());
        };
        for _ in 0..4 {
            push(&mut ring);
        }
        let mut store = Store::Live(ring.window.clone());
        let mut view = View::new(DisplayFilter::default(), false);
        view.focus_on(ring.window.get(4).unwrap().flow_key());
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[4]);
        push(&mut ring);
        store = Store::Live(ring.window.clone());
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[3, 4, 5]);
        assert_eq!((view.selected(), view.current()), (Some(4), Some(1)));
        view.move_by(-1).unwrap();
        assert_eq!(view.selected(), Some(3));
        push(&mut ring);
        push(&mut ring);
        store = Store::Live(ring.window.clone());
        assert_eq!(view.sync(&mut store, false).unwrap(), Some(3));
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[4, 5, 7]);
        assert_eq!(view.selected(), Some(4));
        view.end(true).unwrap();
        push(&mut ring);
        store = Store::Live(ring.window);
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[5, 7, 8]);
        assert_eq!((view.selected(), view.current()), (Some(8), Some(2)));
    }

    #[test]
    fn focused_marks_resolve_through_unmarked_completions_and_survive_cancel() {
        let mut analyzer = crate::flow::Analyzer::new(8, AnalysisLevel::Deep);
        let mut ring = PacketBuffer::new(8);
        for f in udp_frames() {
            ring.push(Arc::new(analyzer.process(f, &[])), &mut Vec::new());
        }
        let key = ring.window.get(5).unwrap().flow_key();
        let mut store = Store::Live(ring.window);
        let mut view = View::new(DisplayFilter::default(), false);
        finish(&mut view, &mut store);
        for id in [4, 1] {
            assert!(view.select_id(id).unwrap());
            assert_eq!(view.toggle_mark().unwrap(), Some(true));
        }
        view.toggle_marked_only();
        view.focus_on(key);
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[1, 4]);
        assert_eq!(view.selected(), Some(1));
        view.toggle_marked_only();
        while view.next < 6 {
            view.scan(&mut store, 6).unwrap();
        }
        assert!(view.select_id(3).unwrap());
        assert_eq!(view.toggle_mark().unwrap(), Some(true));
        assert!(view.cancel_rebuild());
        finish(&mut view, &mut store);
        assert_rows(&mut view, &[1, 3, 4]);
        assert_eq!(view.selected(), Some(1));
        assert_eq!(view.toggle_mark().unwrap(), Some(false));
        assert_eq!((view.selected(), view.current()), (Some(3), Some(0)));
        view.set_filter("frame.number == 4", AnalysisLevel::Deep)
            .unwrap();
        assert!(view.cancel_rebuild());
        assert!(!view.pending(&store));
        assert_rows(&mut view, &[3, 4]);
        view.end(false).unwrap();
        assert_eq!(view.toggle_mark().unwrap(), Some(false));
        assert_eq!(view.selected(), Some(3));
        assert_eq!(view.toggle_mark().unwrap(), Some(false));
        assert_eq!((view.selected(), view.mark_count()), (None, 0));
    }

    #[test]
    fn cancelling_superseded_passes_recovers_ranks_and_current_marks_without_rescanning() {
        let mut ring = PacketBuffer::new(64);
        for id in 1..=64 {
            append(&mut ring, id);
        }
        let mut store = Store::Live(ring.window);
        let mut v = View::new(DisplayFilter::parse("tcp").unwrap(), false);
        finish(&mut v, &mut store);
        v.select_id(49).unwrap();
        v.toggle_mark().unwrap();
        v.viewport(5);
        let top = v.top;
        v.set_filter("udp", AnalysisLevel::Standard).unwrap();
        v.scan(&mut store, 11).unwrap();
        v.select_id(8).unwrap();
        v.toggle_mark().unwrap();
        v.set_filter("frame.number < 4", AnalysisLevel::Standard)
            .unwrap();
        v.scan(&mut store, 7).unwrap();
        assert!(v.cancel_rebuild());
        assert!(!v.pending(&store));
        assert_eq!(
            (v.filter().raw(), v.len(), v.selected(), v.top),
            ("tcp", 32, Some(49), top)
        );
        assert_eq!(v.id(24).unwrap(), Some(49));
        assert!(v.marked(49) && v.marked(8));
        v.toggle_marked_only();
        finish(&mut v, &mut store);
        v.set_filter("udp", AnalysisLevel::Standard).unwrap();
        v.scan(&mut store, 11).unwrap();
        assert!(v.cancel_rebuild());
        finish(&mut v, &mut store);
        assert_eq!(
            (v.marked_only(), v.len(), v.selected()),
            (true, 1, Some(49))
        );
        assert!(!v.cancel_rebuild());
    }

    #[test]
    fn replacement_and_cancel_keep_the_original_target_past_provisional_rows() {
        let mut ring = PacketBuffer::new(8);
        for id in 1..=8 {
            append(&mut ring, id);
        }
        let mut store = Store::Live(ring.window);
        let mut v = View::new(DisplayFilter::default(), false);
        finish(&mut v, &mut store);
        for id in [1, 7] {
            v.select_id(id).unwrap();
            v.toggle_mark().unwrap();
        }
        v.set_filter("tcp", AnalysisLevel::Standard).unwrap();
        // Stop before #7, as sync does when a filtering quantum runs out.
        v.scan(&mut store, 4).unwrap();
        v.selection = v.row(0).unwrap();
        assert_eq!(v.selected(), Some(1));
        v.set_filter("frame.number < 8", AnalysisLevel::Standard)
            .unwrap();
        finish(&mut v, &mut store);
        assert_eq!(v.selected(), Some(7));

        // Restoring marks-only also requires a pass over the current marks.
        v.toggle_marked_only();
        finish(&mut v, &mut store);
        v.set_filter("udp", AnalysisLevel::Standard).unwrap();
        assert!(v.cancel_rebuild());
        v.scan(&mut store, 4).unwrap();
        v.selection = v.row(0).unwrap();
        v.set_filter("tcp", AnalysisLevel::Standard).unwrap();
        assert!(v.cancel_rebuild());
        finish(&mut v, &mut store);
        assert_eq!((v.selected(), v.current()), (Some(7), Some(1)));
    }

    #[test]
    fn wrapped_window_rebuild_and_mark_removal_track_real_packet_ids() {
        let mut ring = PacketBuffer::new(10);
        for i in 1..=14 {
            append(&mut ring, i);
        }
        let mut store = Store::Live(Window::default());
        let refresh = |store: &mut Store, ring: &PacketBuffer| {
            if let Store::Live(window) = store {
                window.sync_from(&ring.window);
            }
        };
        refresh(&mut store, &ring);
        let mut view = View::new(DisplayFilter::default(), true);
        finish(&mut view, &mut store);
        for id in [11, 6, 8, 7, 13, 14, 9] {
            assert!(view.select_id(id).unwrap());
            assert_eq!(view.toggle_mark().unwrap(), Some(true));
        }
        assert!(!view.follow);
        view.toggle_marked_only();
        view.set_filter("tcp", AnalysisLevel::Standard).unwrap();
        assert_eq!(view.scanned(), 0);
        finish(&mut view, &mut store);
        assert_eq!(
            (view.scanned(), view.len(), view.selected()),
            (10, 4, Some(9))
        );
        assert!(!view.select_id(8).unwrap());
        assert_eq!(view.toggle_mark().unwrap(), Some(false));
        assert_eq!((view.current(), view.selected()), (Some(1), Some(11)));
        view.move_by(isize::MIN).unwrap();
        assert_eq!(view.selected(), Some(7));
        let mut find = Find::new(Search::parse("hex:0d").unwrap(), &view, true);
        assert_eq!(find.remaining(), 3);
        assert_eq!(find.step(&mut view, &mut store).unwrap(), Some(true));
        assert_eq!((find.remaining(), view.selected()), (2, Some(13)));

        for i in 15..=17 {
            append(&mut ring, i);
        }
        refresh(&mut store, &ring);
        finish(&mut view, &mut store);
        assert_eq!(
            (view.len(), view.current(), view.id(0).unwrap()),
            (2, Some(1), Some(11))
        );
        view.set_filter("udp", AnalysisLevel::Standard).unwrap();
        finish(&mut view, &mut store);
        assert_eq!(
            (view.scanned(), view.len(), view.selected()),
            (10, 2, Some(8))
        );
        view.move_by(isize::MAX).unwrap();
        assert_eq!(view.selected(), Some(14));
        for i in 18..=27 {
            append(&mut ring, i);
        }
        refresh(&mut store, &ring);
        assert_eq!(view.sync(&mut store, false).unwrap(), Some(14));
        assert_eq!(
            (view.len(), view.mark_count(), view.selected()),
            (0, 0, None)
        );
        view.toggle_marked_only();
        finish(&mut view, &mut store);
        assert_eq!(
            (view.scanned(), view.len(), view.selected()),
            (10, 5, Some(18))
        );
        view.end(true).unwrap();
        assert_eq!(view.selected(), Some(26));
        view.move_by(-2).unwrap();
        assert_eq!((view.selected(), view.current()), (Some(22), Some(2)));
    }

    #[test]
    fn raw_search_yields_within_a_packet_never_joins_frames_and_resumes_across_the_cut() {
        use crate::pcap_io::Recording;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("search.pcapng");
        let mut w = Recording::create(&path, &[], 0, 0).unwrap();
        let mut ring = PacketBuffer::new(4);
        let mut large = vec![0xff; SEARCH_BYTES - 2];
        large.extend_from_slice(&[0, 0x80, 0x1f, 0xee]);
        for (i, data) in [vec![0x44, 0xca], vec![0xfe, 0x42], vec![], large]
            .into_iter()
            .enumerate()
        {
            let f = Frame {
                id: i as u64 + 1,
                original_len: data.len() as u32,
                iface: "capture".into(),
                linktype: 147,
                data: data.into(),
                ..Default::default()
            };
            w.write(&f).unwrap();
            ring.push(
                Arc::new(Packet {
                    frame: f,
                    ..Default::default()
                }),
                &mut Vec::new(),
            );
        }
        w.finish().unwrap();
        let mut file = Offline::open(&path, vec![], AnalysisLevel::Deep).unwrap();
        while file.loading() {
            file.step(|_| {}).unwrap();
        }
        for mut store in [Store::Offline(Box::new(file)), Store::Live(ring.window)] {
            let mut view = View::new(DisplayFilter::default(), false);
            finish(&mut view, &mut store);
            for backwards in [false, true] {
                let origin = if backwards { 1 } else { 3 };
                assert!(view.select_id(origin).unwrap());
                let query = Search::parse("hex:00 80 1f ee").unwrap();
                let mut find = Find::new(query.clone(), &view, backwards);
                assert_eq!(find.step(&mut view, &mut store).unwrap(), None);
                assert_eq!(find.partial_bytes(), Some((SEARCH_BYTES, SEARCH_BYTES + 2)));
                drop(find);
                assert_eq!(view.selected(), Some(origin));
                let mut find = Find::new(query, &view, backwards);
                while find.step(&mut view, &mut store).unwrap().is_none() {}
                assert_eq!(view.selected(), Some(4));
                let mut miss = Find::new(Search::parse("hex:ca fe").unwrap(), &view, backwards);
                let result = loop {
                    if let Some(found) = miss.step(&mut view, &mut store).unwrap() {
                        break found;
                    }
                };
                assert!(!result);
                assert_eq!(view.selected(), Some(4));
            }
        }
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
        view.toggle_mark().unwrap();
        let mut find = Find::new(Search::parse("hex:02").unwrap(), &view, false);
        assert_eq!(find.step(&mut view, &mut store).unwrap(), Some(true));
        assert_eq!(view.selected(), Some(2));
        view.toggle_mark().unwrap();
        view.toggle_marked_only();
        view.sync(&mut store, true).unwrap();
        assert_eq!(
            (view.len(), view.id(0).unwrap(), view.id(1).unwrap()),
            (2, Some(2), Some(8))
        );
        view.toggle_mark().unwrap();
        assert_eq!((view.len(), view.selected()), (1, Some(8)));
        view.toggle_mark().unwrap();
        assert!(view.is_empty() && view.selected().is_none());
    }
}

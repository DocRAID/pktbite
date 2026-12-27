use std::{
    collections::VecDeque,
    io,
    ops::Range,
    time::{Duration, Instant},
};

struct Mark {
    id: u64,
    through: usize,
}

/// User marks, ordered by packet ID. Keep the number of visible marks up to
/// each mark alongside the ID: marks-only rows don't need a second result set
/// or edits to sealed disk pages. Only IDs below `next` have current ranks.
#[derive(Default)]
pub(super) struct Marks {
    entries: VecDeque<Mark>,
    visible: Range<usize>,
}

impl Marks {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn visible(&self) -> usize {
        self.visible.len()
    }

    pub(super) fn reset(&mut self) {
        self.visible = 0..0;
    }

    fn index(&self, id: u64) -> Result<usize, usize> {
        self.entries.binary_search_by_key(&id, |m| m.id)
    }

    pub(super) fn contains(&self, id: u64) -> bool {
        self.index(id).is_ok()
    }

    pub(super) fn next(&self, from: u64) -> Option<u64> {
        let i = self.entries.partition_point(|m| m.id < from);
        self.entries.get(i).map(|m| m.id)
    }

    pub(super) fn toggle(&mut self, id: u64, marked_only: bool, next: u64) -> bool {
        let i = match self.index(id) {
            Err(i) => {
                self.entries.insert(i, Mark { id, through: 0 });
                return true;
            }
            Ok(i) => i,
        };
        self.entries.remove(i);
        if marked_only {
            // Only a visible mark can be selected for removal.
            self.visible.end -= 1;
            for m in self.entries.range_mut(i..).take_while(|m| m.id < next) {
                m.through -= 1;
            }
        }
        false
    }

    pub(super) fn evict_before(&mut self, first: u64, marked_only: bool, next: u64) {
        while self.entries.front().is_some_and(|m| m.id < first) {
            let m = self.entries.pop_front().unwrap();
            if marked_only && m.id < next {
                self.visible.start = m.through;
            }
        }
    }

    pub(super) fn id(&self, index: usize, next: u64) -> Option<u64> {
        if index >= self.visible() {
            return None;
        }
        let rank = self.visible.start + index;
        let i = self
            .entries
            .partition_point(|m| m.id < next && m.through <= rank);
        Some(self.entries[i].id)
    }

    pub(super) fn position(&self, id: u64) -> Option<usize> {
        let i = self.index(id).ok()?;
        let before = if i == 0 {
            self.visible.start
        } else {
            self.entries[i - 1].through
        };
        (self.entries[i].through != before).then(|| before - self.visible.start)
    }

    pub(super) fn scan(
        &mut self,
        next: &mut u64,
        end: u64,
        mut accepts: impl FnMut(u64) -> io::Result<bool>,
    ) -> io::Result<()> {
        let start = Instant::now();
        let from = self.entries.partition_point(|m| m.id < *next);
        for m in self.entries.range_mut(from..).take_while(|m| m.id < end) {
            self.visible.end += usize::from(accepts(m.id)?);
            m.through = self.visible.end;
            *next = m.id + 1;
            if start.elapsed() >= Duration::from_millis(8) {
                return Ok(());
            }
        }
        *next = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_rebuild_visits_only_marks_and_resumes_after_a_read_error() {
        let mut marks = Marks::default();
        let last = 1 << 40;
        for id in [last, 12, 3] {
            marks.toggle(id, false, 1);
        }
        let mut next = 1;
        let mut visited = Vec::new();
        loop {
            let scan = marks.scan(&mut next, last + 1, |id| {
                visited.push(id);
                if id == last {
                    Err(io::Error::other("packet unavailable"))
                } else {
                    Ok(id != 12)
                }
            });
            if scan.is_err() {
                break;
            }
            assert!(next <= last);
        }
        assert_eq!(visited, [3, 12, last]);
        assert_eq!(marks.id(0, next), Some(3));
        assert_eq!(marks.id(1, next), None);
        assert_eq!(marks.position(12), None);
        marks.toggle(3, true, next);
        while next <= last {
            marks
                .scan(&mut next, last + 1, |id| {
                    assert_eq!(id, last);
                    Ok(true)
                })
                .unwrap();
        }
        assert_eq!(marks.id(0, next), Some(last));
        assert_eq!(marks.position(last), Some(0));
    }
}

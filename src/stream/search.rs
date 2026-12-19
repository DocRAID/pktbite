use super::{Action, Position, StreamJob, StreamView, STEP_BYTES, STEP_RUNS};
use std::{
    ops::Range,
    sync::{Arc, OnceLock},
};

// Repeats share the original query. Build each KMP table at most once,
// without reversing or replacing the active query during a pending search.
pub(super) struct Pattern {
    bytes: Vec<u8>,
    prefix: [OnceLock<Vec<usize>>; 2],
}

impl Pattern {
    fn parse(query: &str) -> Result<Self, String> {
        if query.len() > 64 * 1024 {
            return Err("Search query exceeds 64 KiB".into());
        }
        let bytes = if let Some(hex) = query.strip_prefix("hex:") {
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            let mut high = None;
            for b in hex.bytes().filter(|b| !b.is_ascii_whitespace()) {
                let digit = (b as char).to_digit(16).ok_or("Invalid hex digit")? as u8;
                if let Some(value) = high.take() {
                    bytes.push(value | digit);
                } else {
                    high = Some(digit << 4);
                }
            }
            if high.is_some() {
                return Err("Hex search needs complete byte pairs (hex:de ad)".into());
            }
            bytes
        } else {
            query.as_bytes().to_vec()
        };
        if bytes.is_empty() {
            return Err("Enter text or a hex: query".into());
        }
        Ok(Self {
            bytes,
            prefix: Default::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }

    // Return the index of the completing byte in this slice, not the
    // starting byte: a prefix may already have matched in an earlier step.
    fn locate(
        &self,
        mut bytes: impl Iterator<Item = u8>,
        reverse: bool,
        matched: &mut usize,
    ) -> Option<usize> {
        let at = |i: usize| self.bytes[if reverse { self.len() - 1 - i } else { i }];
        let advance = |mut count: usize, b: u8, prefix: &[usize]| {
            while count > 0 && at(count) != b {
                count = prefix[count - 1];
            }
            count + usize::from(at(count) == b)
        };
        let prefix = self.prefix[usize::from(reverse)].get_or_init(|| {
            let mut table = vec![0; self.len()];
            for i in 1..self.len() {
                table[i] = advance(table[i - 1], at(i), &table);
            }
            table
        });
        bytes.position(|b| {
            *matched = advance(*matched, b, prefix);
            *matched == self.len()
        })
    }
}

impl StreamView {
    pub fn start_search(&mut self, text: &str) -> Result<StreamJob, String> {
        let pattern = Arc::new(Pattern::parse(text)?);
        Ok(StreamJob::search(Search::new(self, pattern, None, false)))
    }

    pub(super) fn repeat(&self, reverse: bool) -> Action {
        let Some(pattern) = &self.search else {
            return Action::Find;
        };
        let search = Search::new(self, Arc::clone(pattern), self.hit, reverse);
        Action::Job(Box::new(StreamJob::search(search)))
    }
}

pub(super) struct Search {
    pattern: Arc<Pattern>,
    origin: Option<Position>,
    reverse: bool,
    wrapped: bool,
    run: usize,
    left: usize,
    consumed: usize,
    matched: usize,
    checked: u64,
    total: u64,
}

impl Search {
    fn new(
        view: &StreamView,
        pattern: Arc<Pattern>,
        origin: Option<Position>,
        reverse: bool,
    ) -> Self {
        let overlap = origin.map_or(0, |_| pattern.len() - 1);
        Self {
            pattern,
            origin,
            reverse,
            wrapped: false,
            run: origin.map_or(0, |p| p.run),
            left: view.data.runs.len() + usize::from(origin.is_some()),
            consumed: 0,
            matched: 0,
            checked: 0,
            total: view.selected(view.data.captured) + overlap as u64,
        }
    }

    pub(super) fn progress(&self) -> String {
        let direction = if self.reverse { " backward" } else { "" };
        format!(
            "Searching{direction}: {}/{} B, {} ranges left",
            self.checked, self.total, self.left
        )
    }

    fn interval(&self, len: usize) -> Range<usize> {
        // Move one byte past the previous match, so overlaps are searchable.
        // The final interval on wrap includes the original match.
        let Some(hit) = self.origin.filter(|p| p.run == self.run) else {
            return 0..len;
        };
        match (self.reverse, self.wrapped) {
            (false, false) => hit.byte + 1..len,
            (true, false) => 0..hit.byte + self.pattern.len() - 1,
            (false, true) => 0..hit.byte + self.pattern.len(),
            (true, true) => hit.byte..len,
        }
    }

    pub(super) fn step(&mut self, view: &mut StreamView) -> Option<String> {
        let mut budget = STEP_BYTES;
        for _ in 0..self.left.min(STEP_RUNS) {
            let run = &view.data.runs[self.run];
            if view.includes(run) {
                let range = self.interval(run.len);
                if range.len() >= self.pattern.len() {
                    let count = budget.min(range.len() - self.consumed);
                    let hit = if self.reverse {
                        let end = range.end - self.consumed;
                        let bytes = view.data.bytes(run, end - count..end);
                        self.pattern
                            .locate(bytes.rev(), true, &mut self.matched)
                            .map(|i| end - 1 - i)
                    } else {
                        let start = range.start + self.consumed;
                        let bytes = view.data.bytes(run, start..start + count);
                        self.pattern
                            .locate(bytes, false, &mut self.matched)
                            .map(|i| start + i + 1 - self.pattern.len())
                    };
                    if let Some(byte) = hit {
                        view.search = Some(Arc::clone(&self.pattern));
                        view.highlight(Position {
                            run: self.run,
                            byte,
                        });
                        return Some(
                            if self.wrapped {
                                "Search wrapped"
                            } else {
                                "Match found"
                            }
                            .into(),
                        );
                    }
                    self.consumed += count;
                    self.checked += count as u64;
                    budget -= count;
                    if self.consumed < range.len() {
                        return None;
                    }
                } else {
                    self.checked += range.len() as u64;
                }
            }

            // Only a step boundary may carry a partial match. Never join
            // directions, datagrams or bytes on opposite sides of a hole.
            self.matched = 0;
            self.consumed = 0;
            self.left -= 1;
            if self.reverse {
                if self.run == 0 {
                    self.wrapped = true;
                    self.run = view.data.runs.len();
                }
                self.run -= 1;
            } else {
                self.run += 1;
                if self.run == view.data.runs.len() {
                    self.wrapped = true;
                    self.run = 0;
                }
            }
            if budget == 0 {
                break;
            }
        }
        if self.left != 0 {
            return None;
        }
        view.search = None;
        view.hit = None;
        Some("No match in the selected direction(s)".into())
    }
}

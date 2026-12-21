//! Literal matching on arbitrary bytes. Reuse the failure table across frames
//! and job steps; only contiguous slices may carry a partial match.
use std::sync::{Arc, OnceLock};

#[derive(Debug)]
pub(crate) struct Pattern {
    bytes: Vec<u8>,
    fold: bool,
    prefix: [OnceLock<Vec<usize>>; 2],
}

impl Pattern {
    pub(crate) fn exact(bytes: Vec<u8>) -> Self {
        debug_assert!(!bytes.is_empty());
        Self {
            bytes,
            fold: false,
            prefix: Default::default(),
        }
    }

    pub(crate) fn text(mut text: String) -> Arc<Self> {
        text.make_ascii_lowercase();
        let mut pattern = Self::exact(text.into_bytes());
        pattern.fold = true;
        Arc::new(pattern)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn contains(&self, data: &[u8]) -> bool {
        if data.len() < self.len() {
            return false;
        }
        if self.len() == 1 && (!self.fold || !self.bytes[0].is_ascii_alphabetic()) {
            return data.contains(&self.bytes[0]);
        }
        // Small fields (ports, labels, addresses) need no prefix allocation.
        if data.len() <= 96 {
            return data.windows(self.len()).any(|w| {
                if self.fold {
                    w.eq_ignore_ascii_case(&self.bytes)
                } else {
                    w == self.bytes
                }
            });
        }
        self.locate(data.iter().copied(), false, &mut 0).is_some()
    }

    /// Return the completing byte's position within this piece. The caller
    /// starts a new match after a hit, gap, or change of logical record.
    pub(crate) fn locate(
        &self,
        bytes: impl Iterator<Item = u8>,
        reverse: bool,
        matched: &mut usize,
    ) -> Option<usize> {
        if self.fold {
            self.scan(bytes.map(|b| b.to_ascii_lowercase()), reverse, matched)
        } else {
            self.scan(bytes, reverse, matched)
        }
    }

    fn scan(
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

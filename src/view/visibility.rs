//! A focused pass appends direct hits and filter-eligible fragments to Matches
//! in capture order. One bit per candidate lets a later datagram expose an
//! earlier row without moving IDs, re-reading packets, or rebuilding the pass.
use super::Matches;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
};

const WORDS: usize = 128;
const BITS: usize = WORDS * 64;
// More than the largest live window, including a partially evicted page.
const HOT: usize = 128;

struct Page {
    words: Box<[[u8; 8]; WORDS]>,
    count: usize,
}

impl Page {
    fn new() -> Self {
        Self {
            words: Box::new([[0; 8]; WORDS]),
            count: 0,
        }
    }

    fn bit(&self, i: usize) -> bool {
        u64::from_ne_bytes(self.words[i / 64]) & (1 << (i % 64)) != 0
    }

    fn set(&mut self, i: usize, show: bool) -> bool {
        if self.bit(i) == show {
            return false;
        }
        let word = &mut self.words[i / 64];
        *word = (u64::from_ne_bytes(*word) ^ (1 << (i % 64))).to_ne_bytes();
        self.count = adjusted(self.count, show);
        true
    }

    fn before(&self, i: usize) -> usize {
        if self.count == BITS {
            return i;
        }
        let full = self.words[..i / 64]
            .iter()
            .map(|&w| u64::from_ne_bytes(w).count_ones())
            .sum::<u32>();
        let mask = (1u64 << (i % 64)) - 1;
        (full + (u64::from_ne_bytes(self.words[i / 64]) & mask).count_ones()) as usize
    }

    fn select(&self, mut rank: usize) -> usize {
        if self.count == BITS {
            return rank;
        }
        for (i, &bytes) in self.words.iter().enumerate() {
            let mut word = u64::from_ne_bytes(bytes);
            let n = word.count_ones() as usize;
            if rank < n {
                for _ in 0..rank {
                    word &= word - 1;
                }
                return i * 64 + word.trailing_zeros() as usize;
            }
            rank -= n;
        }
        unreachable!("rank outside visibility page")
    }
}

fn adjusted(n: usize, show: bool) -> usize {
    if show {
        n + 1
    } else {
        n - 1
    }
}

// A timestamped fragment may complete arbitrarily far into a file. Store
// cold pages with a Fenwick count in each header: edits, rank and selection
// touch at most logarithmically many headers, with no resident directory.
struct Cold {
    file: File,
    pages: usize,
    count: usize,
    cache: Option<(usize, usize, Page)>, // page index and preceding row count
}

impl Cold {
    fn seek(&mut self, page: usize) -> io::Result<()> {
        self.file
            .seek(SeekFrom::Start(page as u64 * (WORDS as u64 + 1) * 8))?;
        Ok(())
    }

    fn header(&mut self, node: usize) -> io::Result<usize> {
        self.seek(node - 1)?;
        let mut bytes = [0; 8];
        self.file.read_exact(&mut bytes)?;
        Ok(u64::from_ne_bytes(bytes) as usize)
    }

    fn prefix(&mut self, mut n: usize) -> io::Result<usize> {
        let mut sum = 0;
        while n != 0 {
            sum += self.header(n)?;
            n &= n - 1;
        }
        Ok(sum)
    }

    fn append(&mut self, page: &Page) -> io::Result<()> {
        let node = self.pages + 1;
        let count = self.count + page.count;
        let subtree = count - self.prefix(node & (node - 1))?;
        self.seek(self.pages)?;
        self.file.write_all(&(subtree as u64).to_ne_bytes())?;
        self.file.write_all(page.words.as_flattened())?;
        self.pages = node;
        self.count = count;
        Ok(())
    }

    fn load(&mut self, i: usize, before: usize) -> io::Result<()> {
        let mut page = self.cache.take().map_or_else(Page::new, |(_, _, p)| p);
        self.seek(i)?;
        self.file.seek_relative(8)?;
        self.file.read_exact(page.words.as_flattened_mut())?;
        page.count = page
            .words
            .iter()
            .map(|&w| u64::from_ne_bytes(w).count_ones() as usize)
            .sum();
        self.cache = Some((i, before, page));
        Ok(())
    }

    fn page(&mut self, i: usize) -> io::Result<&(usize, usize, Page)> {
        if self
            .cache
            .as_ref()
            .is_none_or(|(cached, _, _)| *cached != i)
        {
            let before = self.prefix(i)?;
            self.load(i, before)?;
        }
        Ok(self.cache.as_ref().unwrap())
    }

    fn select(&mut self, rank: usize) -> io::Result<usize> {
        if self
            .cache
            .as_ref()
            .is_none_or(|(_, before, p)| !(*before..*before + p.count).contains(&rank))
        {
            let (mut i, mut before) = (0, 0);
            let mut stride = self.pages.next_power_of_two();
            while stride != 0 {
                let next = i + stride;
                if next <= self.pages {
                    let end = before + self.header(next)?;
                    if end <= rank {
                        i = next;
                        before = end;
                    }
                }
                stride >>= 1;
            }
            self.load(i, before)?;
        }
        let (i, before, page) = self.cache.as_ref().unwrap();
        Ok(*i * BITS + page.select(rank - *before))
    }

    fn set(&mut self, i: usize, bit: usize, show: bool) -> io::Result<bool> {
        if self.page(i)?.2.bit(bit) == show {
            return Ok(false);
        }
        let (_, before, mut page) = self.cache.take().unwrap();
        page.set(bit, show);
        self.seek(i)?;
        self.file.seek_relative(8 + (bit / 64) as i64 * 8)?;
        self.file.write_all(&page.words[bit / 64])?;
        let mut node = i + 1;
        while node <= self.pages {
            let n = adjusted(self.header(node)?, show);
            self.seek(node - 1)?;
            self.file.write_all(&(n as u64).to_ne_bytes())?;
            node += node & node.wrapping_neg();
        }
        self.cache = Some((i, before, page));
        self.count = adjusted(self.count, show);
        Ok(true)
    }
}

#[derive(Default)]
pub(super) struct Visibility {
    tail: VecDeque<Page>,
    cold: Option<Cold>,
    count: usize,
    // Evicted candidate slots and visible rows within the first live page.
    front: usize,
    skipped: usize,
}

impl Visibility {
    pub(super) fn len(&self) -> usize {
        self.count - self.skipped
    }

    fn saved(&self) -> usize {
        self.cold.as_ref().map_or(0, |disk| disk.pages)
    }

    pub(super) fn push(&mut self, candidates: &mut Matches, id: u64, show: bool) -> io::Result<()> {
        let slot = self.front + candidates.len();
        if slot / BITS == self.saved() + self.tail.len() {
            if self.tail.len() == HOT {
                if self.cold.is_none() {
                    self.cold = Some(Cold {
                        file: tempfile::tempfile()?,
                        pages: 0,
                        count: 0,
                        cache: None,
                    });
                }
                self.cold.as_mut().unwrap().append(&self.tail[0])?;
                self.tail.pop_front();
            }
            self.tail.push_back(Page::new());
        }
        candidates.push(id)?;
        if show {
            self.tail.back_mut().unwrap().set(slot % BITS, true);
            self.count += 1;
        }
        Ok(())
    }

    pub(super) fn set(&mut self, candidate: usize, show: bool) -> io::Result<bool> {
        let slot = self.front + candidate;
        let (i, bit) = (slot / BITS, slot % BITS);
        let saved = self.saved();
        let changed = if i < saved {
            self.cold.as_mut().unwrap().set(i, bit, show)?
        } else {
            self.tail[i - saved].set(bit, show)
        };
        if changed {
            self.count = adjusted(self.count, show);
        }
        Ok(changed)
    }

    pub(super) fn position(&mut self, candidate: usize) -> io::Result<Option<usize>> {
        let slot = self.front + candidate;
        let (i, bit) = (slot / BITS, slot % BITS);
        let saved = self.saved();
        let (before, page) = if i < saved {
            let (_, before, page) = self.cold.as_mut().unwrap().page(i)?;
            (*before, page)
        } else {
            let idx = i - saved;
            let after = self.tail.range(idx..).map(|p| p.count).sum::<usize>();
            (self.count - after, &self.tail[idx])
        };
        Ok(page
            .bit(bit)
            .then(|| before + page.before(bit) - self.skipped))
    }

    pub(super) fn candidate(&mut self, index: usize) -> io::Result<Option<usize>> {
        if index >= self.len() {
            return Ok(None);
        }
        let mut rank = self.skipped + index;
        if let Some(cold) = &mut self.cold {
            if rank < cold.count {
                return cold.select(rank).map(Some);
            }
            rank -= cold.count;
        }
        for (i, page) in self.tail.iter().enumerate() {
            if rank < page.count {
                return Ok(Some(
                    (self.saved() + i) * BITS + page.select(rank) - self.front,
                ));
            }
            rank -= page.count;
        }
        unreachable!("rank outside visible candidates")
    }

    pub(super) fn evict(&mut self, candidates: usize) {
        debug_assert!(self.cold.is_none());
        self.front += candidates;
        while self.front >= BITS {
            self.count -= self.tail.pop_front().unwrap().count;
            self.front -= BITS;
        }
        self.skipped = self.tail.front().map_or(0, |page| page.before(self.front));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_visibility_crosses_spilled_pages_including_empty_prefixes() {
        let mut disk = Cold {
            file: tempfile::tempfile().unwrap(),
            pages: 0,
            count: 0,
            cache: None,
        };
        for i in 0..9 {
            let mut page = Page::new();
            if i == 1 || i == 6 {
                page.set(64, true);
            }
            disk.append(&page).unwrap();
        }
        let mut rows = Visibility {
            count: disk.count,
            cold: Some(disk),
            ..Default::default()
        };
        assert_eq!(rows.candidate(1).unwrap(), Some(6 * BITS + 64));
        for slot in [7 * BITS + 5, BITS - 1, 3 * BITS, 63] {
            assert!(rows.set(slot, true).unwrap());
            assert!(!rows.set(slot, true).unwrap());
        }
        assert!(rows.set(BITS + 64, false).unwrap());
        assert_eq!(rows.position(BITS + 64).unwrap(), None);
        let expected = [63, BITS - 1, 3 * BITS, 6 * BITS + 64, 7 * BITS + 5];
        for (rank, slot) in expected.into_iter().enumerate().rev() {
            assert_eq!(rows.candidate(rank).unwrap(), Some(slot));
            assert_eq!(rows.position(slot).unwrap(), Some(rank));
        }
        assert_eq!(rows.candidate(expected.len()).unwrap(), None);
    }

    #[test]
    fn partial_eviction_translates_sparse_slots_across_page_boundaries() {
        let mut candidates = Matches::default();
        let mut rows = Visibility::default();
        for i in 0..BITS + 3 {
            rows.push(&mut candidates, i as u64 * 4096, i % 2 == 1)
                .unwrap();
        }
        rows.evict(BITS - 1);
        candidates.evict_before((BITS - 1) as u64 * 4096);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.candidate(1).unwrap(), Some(2));
        assert!(rows.set(1, true).unwrap());
        assert_eq!(rows.position(2).unwrap(), Some(2));
        rows.evict(2);
        candidates.evict_before((BITS + 1) as u64 * 4096);
        rows.push(&mut candidates, (BITS + 3) as u64 * 4096, true)
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.position(0).unwrap(), Some(0));
        assert_eq!(rows.candidate(1).unwrap(), Some(2));
    }
}

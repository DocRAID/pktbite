//! Append-only display results. A page starts as sorted IDs; if more than a
//! page of them fit in the same bitmap, switch representations. Both forms
//! occupy exactly one fixed-size disk record when sealed. Even the directory
//! (ID bounds and cumulative ranks) stays on disk for the cold prefix.
use std::{
    cmp::Ordering,
    collections::VecDeque,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Range,
};

const WORDS: usize = 512;
const SPAN: u64 = WORDS as u64 * 64;
// Consecutive pages start at least SPAN IDs apart, so even the largest
// live window fits in the tail and only offline captures need scratch I/O.
const RESIDENT: usize = 128;
const CACHE: usize = 8;
type Word = [u8; 8];
const RECORD_BYTES: u64 = (4 + WORDS) as u64 * 8;

#[derive(Clone, Copy)]
enum Key {
    Id(u64),
    Rank(usize),
}

struct Bounds {
    first: u64,
    last: u64,
    start: usize,
    len: usize,
}

impl Bounds {
    fn compare(&self, key: Key) -> Ordering {
        match key {
            Key::Id(id) => id.clamp(self.first, self.last).cmp(&id),
            Key::Rank(i) => i.clamp(self.start, self.start + self.len - 1).cmp(&i),
        }
    }
}

struct Page {
    bounds: Bounds,
    words: Vec<Word>,
    // Empty for sparse pages. For bitmaps, the number of set bits preceding
    // each used word. The last possible prefix is SPAN - 64, which fits u16.
    prefix: Vec<u16>,
}

impl Page {
    fn new(id: u64, start: usize) -> Self {
        Self {
            bounds: Bounds {
                first: id,
                last: id,
                start,
                len: 1,
            },
            words: vec![id.to_ne_bytes()],
            prefix: Vec::new(),
        }
    }

    fn set_bit(&mut self, id: u64, prior: usize) {
        let offset = (id - self.bounds.first) as usize;
        let i = offset / 64;
        self.prefix.resize(i + 1, prior as u16);
        let word = &mut self.words[i];
        *word = (u64::from_ne_bytes(*word) | (1 << (offset % 64))).to_ne_bytes();
    }

    fn try_push(&mut self, id: u64) -> bool {
        debug_assert!(id > self.bounds.last);
        if self.bounds.len < WORDS {
            self.words.push(id.to_ne_bytes());
        } else {
            if id - self.bounds.first >= SPAN {
                return false;
            }
            if self.bounds.len == WORDS {
                let sparse = std::mem::replace(&mut self.words, vec![[0; 8]; WORDS]);
                self.prefix.reserve_exact(WORDS);
                for (i, word) in sparse.into_iter().enumerate() {
                    self.set_bit(u64::from_ne_bytes(word), i);
                }
            }
            self.set_bit(id, self.bounds.len);
        }
        self.bounds.last = id;
        self.bounds.len += 1;
        true
    }

    fn id(&self, rank: usize) -> u64 {
        let rank = rank - self.bounds.start;
        if self.prefix.is_empty() {
            return u64::from_ne_bytes(self.words[rank]);
        }
        let i = self.prefix.partition_point(|&n| n as usize <= rank) - 1;
        let skip = rank - self.prefix[i] as usize;
        let mut word = u64::from_ne_bytes(self.words[i]);
        let bit = if word == u64::MAX {
            skip
        } else {
            for _ in 0..skip {
                word &= word - 1;
            }
            word.trailing_zeros() as usize
        };
        self.bounds.first + (i * 64 + bit) as u64
    }

    // As with binary_search, a miss returns the insertion point. The live
    // window can therefore drop a partial page without shifting any bits.
    fn rank(&self, id: u64) -> Result<usize, usize> {
        let start = self.bounds.start;
        if self.prefix.is_empty() {
            return self
                .words
                .binary_search_by_key(&id, |&word| u64::from_ne_bytes(word))
                .map(|i| start + i)
                .map_err(|i| start + i);
        }
        let offset = (id - self.bounds.first) as usize;
        let i = offset / 64;
        let word = u64::from_ne_bytes(self.words[i]);
        let bit = 1 << (offset % 64);
        let rank = start + self.prefix[i] as usize + (word & (bit - 1)).count_ones() as usize;
        if word & bit != 0 {
            Ok(rank)
        } else {
            Err(rank)
        }
    }

    fn read(bounds: Bounds, file: &mut File) -> io::Result<Self> {
        let mut words = vec![[0; 8]; WORDS];
        file.read_exact(words.as_flattened_mut())?;
        let mut prefix = Vec::new();
        if bounds.len > WORDS {
            let used = (bounds.last - bounds.first) as usize / 64 + 1;
            prefix.reserve_exact(used);
            let mut rank = 0;
            for &word in &words[..used] {
                prefix.push(rank);
                rank += u64::from_ne_bytes(word).count_ones() as u16;
            }
        }
        Ok(Self {
            bounds,
            words,
            prefix,
        })
    }
}

struct Disk {
    file: File,
    pages: u64,
    cache: VecDeque<Page>,
}

impl Disk {
    fn append(&mut self, page: &Page) -> io::Result<()> {
        let b = &page.bounds;
        let header = [b.first, b.last, b.start as u64, b.len as u64].map(u64::to_ne_bytes);
        self.file.seek(SeekFrom::Start(self.pages * RECORD_BYTES))?;
        self.file.write_all(header.as_flattened())?;
        self.file.write_all(page.words.as_flattened())?;
        self.pages += 1;
        Ok(())
    }

    fn find(&mut self, key: Key) -> io::Result<Option<&Page>> {
        if let Some(i) = self
            .cache
            .iter()
            .position(|p| p.bounds.compare(key).is_eq())
        {
            return Ok(Some(&self.cache[i]));
        }
        let (mut lo, mut hi) = (0, self.pages);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            self.file.seek(SeekFrom::Start(mid * RECORD_BYTES))?;
            let mut header = [[0; 8]; 4];
            self.file.read_exact(header.as_flattened_mut())?;
            let [first, last, start, len] = header.map(u64::from_ne_bytes);
            let bounds = Bounds {
                first,
                last,
                start: start as usize,
                len: len as usize,
            };
            match bounds.compare(key) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    let page = Page::read(bounds, &mut self.file)?;
                    if self.cache.len() == CACHE {
                        self.cache.pop_front();
                    }
                    self.cache.push_back(page);
                    return Ok(self.cache.back());
                }
            }
        }
        Ok(None)
    }
}

#[derive(Default)]
pub(super) struct Matches {
    ranks: Range<usize>,
    tail: VecDeque<Page>,
    disk: Option<Disk>,
}

impl Matches {
    pub(super) fn len(&self) -> usize {
        self.ranks.len()
    }

    pub(super) fn push(&mut self, id: u64) -> io::Result<()> {
        if !self.tail.back_mut().is_some_and(|page| page.try_push(id)) {
            if self.tail.len() == RESIDENT {
                if self.disk.is_none() {
                    self.disk = Some(Disk {
                        file: tempfile::tempfile()?,
                        pages: 0,
                        cache: VecDeque::new(),
                    });
                }
                self.disk.as_mut().unwrap().append(&self.tail[0])?;
                self.tail.pop_front();
            }
            self.tail.push_back(Page::new(id, self.ranks.end));
        }
        self.ranks.end += 1;
        Ok(())
    }

    fn find(&mut self, key: Key) -> io::Result<Option<&Page>> {
        if self
            .tail
            .front()
            .is_some_and(|p| p.bounds.compare(key).is_gt())
        {
            if let Some(disk) = &mut self.disk {
                return disk.find(key);
            }
            return Ok(None);
        }
        let i = self.tail.partition_point(|p| p.bounds.compare(key).is_lt());
        Ok(self.tail.get(i).filter(|p| p.bounds.compare(key).is_eq()))
    }

    pub(super) fn id(&mut self, index: usize) -> io::Result<Option<u64>> {
        if index >= self.len() {
            return Ok(None);
        }
        let rank = self.ranks.start + index;
        Ok(self.find(Key::Rank(rank))?.map(|p| p.id(rank)))
    }

    pub(super) fn position(&mut self, id: u64) -> io::Result<Option<usize>> {
        let start = self.ranks.start;
        Ok(self
            .find(Key::Id(id))?
            .and_then(|p| p.rank(id).ok()?.checked_sub(start)))
    }

    pub(super) fn evict_before(&mut self, first: u64) {
        debug_assert!(self.disk.is_none());
        while self.tail.front().is_some_and(|p| p.bounds.last < first) {
            self.tail.pop_front();
        }
        if let Some(page) = self.tail.front() {
            self.ranks.start = if first <= page.bounds.first {
                page.bounds.start
            } else {
                page.rank(first).unwrap_or_else(|i| i)
            };
        } else {
            self.ranks = 0..0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_and_bitmap_pages_round_trip_both_directions_across_spill() {
        let mut matches = Matches::default();
        // Set bits around word boundaries, with empty words between groups.
        let mut ids = vec![9, 72, 73, 200];
        ids.extend(1024..2000);
        ids.push(9 + SPAN - 1);
        let border = ids.len();
        // Widely spaced matches cannot be represented by a single bitmap.
        ids.extend((0..WORDS).map(|i| 9 + SPAN + i as u64 * 1024));
        let next = ids.last().unwrap() + 1;
        for i in 0..RESIDENT + CACHE + 1 {
            let base = next + SPAN * i as u64;
            ids.extend(base..base + WORDS as u64 + 1);
        }
        for &id in &ids {
            matches.push(id).unwrap();
        }
        for i in (0..ids.len()).rev().chain(0..ids.len()) {
            assert_eq!(matches.id(i).unwrap(), Some(ids[i]));
            assert_eq!(matches.position(ids[i]).unwrap(), Some(i));
        }
        assert_eq!(matches.id(ids.len()).unwrap(), None);
        for id in [
            8,
            10,
            74,
            150,
            201,
            2000,
            ids[border] + 1,
            next + WORDS as u64 + 1,
        ] {
            assert_eq!(matches.position(id).unwrap(), None);
        }
    }

    #[test]
    fn partial_eviction_skips_holes_and_preserves_incoming_rank() {
        let mut matches = Matches::default();
        for id in (1..=SPAN).step_by(2).chain([SPAN + 1, SPAN + 7]) {
            matches.push(id).unwrap();
        }
        matches.evict_before(64);
        assert_eq!(matches.position(63).unwrap(), None);
        assert_eq!(matches.position(65).unwrap(), Some(0));
        assert_eq!(matches.id(0).unwrap(), Some(65));
        matches.evict_before(SPAN - 1);
        assert_eq!(matches.len(), 3);
        assert_eq!(matches.id(1).unwrap(), Some(SPAN + 1));
        matches.evict_before(SPAN + 2);
        matches.push(SPAN + 10).unwrap();
        assert_eq!(matches.id(0).unwrap(), Some(SPAN + 7));
        assert_eq!(matches.position(SPAN + 10).unwrap(), Some(1));
    }

    #[test]
    fn scratch_read_failure_is_not_an_empty_result_or_a_cached_row() {
        let mut matches = Matches::default();
        for i in 0..=(RESIDENT * WORDS) as u64 {
            matches.push(1 + i * SPAN).unwrap();
        }
        let disk = matches.disk.as_ref().unwrap();
        disk.file.set_len(RECORD_BYTES - 1).unwrap();
        assert_eq!(
            matches.id(0).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(matches.position(1).is_err());
    }
}

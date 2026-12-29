use super::Traffic;
use crate::model::ProblemKind::{self, Analysis, Incomplete, Malformed};

type Rejection = (ProblemKind, &'static str);

const TIMEOUT: u64 = 60 * super::SECOND;
const MAX_FRAME_DISTANCE: u64 = 65_536;
const MAX_FRAGMENTS: usize = 256;
// Keep a separate budget for wire frames: IPv4 duplicates need IDs but
// consume no range slots. Allow a full set to be seen twice.
const MAX_FRAMES: usize = 2 * MAX_FRAGMENTS;

pub(super) struct Part<'a> {
    pub(super) frame: u64,
    pub(super) wire_len: u64,
    pub(super) warning: bool,
    pub(super) timestamp: Option<u64>,
    pub(super) ipv6: bool,
    pub(super) offset: usize,
    pub(super) more: bool,
    pub(super) declared: usize,
    pub(super) bytes: &'a [u8],
}

pub(super) struct Completed {
    pub(super) first: u64,
    pub(super) frames: Box<[u64]>,
    pub(super) traffic: Traffic,
    pub(super) prior_findings: u64,
    pub(super) bytes: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Datagram {
    window: Option<Window>,
    // A live window without fragments quarantines a rejected ID. In particular,
    // a later first fragment cannot resurrect the tail of an overlapping set.
    fragments: Option<Fragments>,
}

struct Window {
    first: u64,
    times: Option<(u64, u64)>,
    untimed: bool,
}

impl Window {
    // Use the full span, not an idle timeout. Capture clocks can run backwards
    // and an untimed fragment must not erase an earlier clock observation.
    fn include(&mut self, part: &Part<'_>) -> bool {
        self.untimed |= part.timestamp.is_none();
        if self.untimed && part.frame.abs_diff(self.first) >= MAX_FRAME_DISTANCE {
            return false;
        }
        if let Some(now) = part.timestamp {
            let (low, high) = self.times.get_or_insert((now, now));
            *low = (*low).min(now);
            *high = (*high).max(now);
            if *high - *low >= TIMEOUT {
                return false;
            }
        }
        self.first = self.first.min(part.frame);
        true
    }
}

impl Datagram {
    pub(super) fn push(&mut self, part: Part<'_>) -> Result<Option<Completed>, Rejection> {
        if self.window.as_mut().is_none_or(|w| !w.include(&part)) {
            self.window = Some(Window {
                first: part.frame,
                times: part.timestamp.map(|t| (t, t)),
                untimed: part.timestamp.is_none(),
            });
            self.fragments = Some(Fragments {
                ipv6: part.ipv6,
                ..Fragments::default()
            });
        }
        let fragments = self
            .fragments
            .as_mut()
            .ok_or((Analysis, "Discarded IP fragment set"))?;
        let complete = match fragments.insert(&part) {
            Ok(complete) => complete,
            Err(reason) => {
                self.fragments = None;
                return Err(reason);
            }
        };
        // Exact IPv4 duplicates contribute traffic and frame IDs but no coverage.
        fragments.traffic.add(part.wire_len);
        fragments.frames.push(part.frame);
        if !complete {
            fragments.prior_findings += u64::from(part.warning);
            return Ok(None);
        }
        let first = self.window.take().expect("active fragment window").first;
        let fragments = self.fragments.take().expect("complete fragments");
        Ok(Some(fragments.complete(first)))
    }
}

#[derive(Default)]
struct Fragments {
    traffic: Traffic,
    frames: Vec<u64>,
    prior_findings: u64,
    ipv6: bool,
    final_end: Option<usize>,
    // Sorted and disjoint. Keep original boundaries to distinguish an exact
    // IPv4 duplicate from an overlap, even if the overlapping bytes agree.
    ranges: Vec<Span>,
    // Packed in arrival order. Sparse offsets cost no space and ordered
    // fragments can hand the buffer straight to the decoder on completion.
    bytes: Vec<u8>,
    reorder: bool,
}

struct Span {
    start: u16,
    end: u16,
    at: u16,
}

impl Span {
    fn stored<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        let at = usize::from(self.at);
        &bytes[at..at + usize::from(self.end - self.start)]
    }
}

impl Fragments {
    fn insert(&mut self, part: &Part<'_>) -> Result<bool, Rejection> {
        if self.frames.len() == MAX_FRAMES {
            return Err((Analysis, "Too many IP fragment frames"));
        }
        if self.ipv6 != part.ipv6 {
            return Err((Malformed, "Inconsistent IP fragment version"));
        }
        if part.bytes.len() < part.declared {
            return Err((Incomplete, "Truncated IP fragment"));
        }
        if part.declared == 0 || part.bytes.len() != part.declared {
            return Err((Malformed, "Invalid IP fragment length"));
        }
        if part.offset % 8 != 0 || (part.more && part.declared % 8 != 0) {
            return Err((Malformed, "Unaligned IP fragment"));
        }
        if part.offset == 0 && !part.more {
            return Err((Malformed, "Unfragmented IP datagram"));
        }
        // IPv4 total length includes at least its base header. IPv6 payload
        // length excludes the base header, and the fragment header disappears
        // on reassembly but still has to fit on each individual packet.
        let limit = usize::from(u16::MAX) - if self.ipv6 { 0 } else { 20 };
        let end = part.offset.saturating_add(part.declared);
        if end > limit || (self.ipv6 && part.declared > limit - 8) {
            return Err((Malformed, "Oversized IP fragment set"));
        }
        let start = part.offset as u16;
        let end = end as u16;
        let i = self.ranges.partition_point(|r| r.start < start);
        if let Some(next) = self.ranges.get(i) {
            if !self.ipv6
                && next.start == start
                && next.end == end
                && part.more == (self.final_end != Some(usize::from(end)))
                && next.stored(&self.bytes) == part.bytes
            {
                return Ok(false);
            }
            if next.start < end {
                return Err((Malformed, "Overlapping IP fragments"));
            }
        }
        if i != 0 && self.ranges[i - 1].end > start {
            return Err((Malformed, "Overlapping IP fragments"));
        }
        // A terminal fragment must be unique and rightmost. No new range
        // can follow it, even if separated from it by a hole.
        if self.ranges.len() == MAX_FRAGMENTS {
            return Err((Analysis, "Too many IP fragments"));
        }
        if let Some(total) = self.final_end {
            if !part.more || usize::from(end) >= total {
                return Err((Malformed, "Inconsistent IP fragment end"));
            }
        } else if !part.more {
            if i != self.ranges.len() {
                return Err((Malformed, "IP fragment beyond final length"));
            }
            self.final_end = Some(usize::from(end));
        }
        let at = self.bytes.len();
        self.reorder |= at != part.offset;
        self.ranges.insert(
            i,
            Span {
                start,
                end,
                at: at as u16,
            },
        );
        // Disjoint ranges below 65536 bound the sum. Round the required size
        // rather than doubling an arbitrary capacity past the 64 KiB cap.
        let needed = at + part.declared;
        if needed > self.bytes.capacity() {
            self.bytes.reserve_exact(needed.next_power_of_two() - at);
        }
        self.bytes.extend_from_slice(part.bytes);
        // Within [0, final_end), equality of covered length proves no holes.
        Ok(self.final_end == Some(needed))
    }

    fn complete(self, first: u64) -> Completed {
        let bytes = if self.reorder {
            let mut ordered = Vec::with_capacity(self.bytes.len());
            for range in self.ranges {
                ordered.extend_from_slice(range.stored(&self.bytes));
            }
            ordered
        } else {
            self.bytes
        };
        Completed {
            first,
            frames: self.frames.into_boxed_slice(),
            traffic: self.traffic,
            prior_findings: self.prior_findings,
            bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(frame: u64, offset: usize, more: bool, bytes: &[u8]) -> Part<'_> {
        Part {
            frame,
            wire_len: 20 + bytes.len() as u64,
            warning: false,
            timestamp: None,
            ipv6: false,
            offset,
            more,
            declared: bytes.len(),
            bytes,
        }
    }

    #[test]
    fn tail_first_waits_for_interior_hole_and_allows_id_reuse() {
        let mut d = Datagram::default();
        for first in [1, 5] {
            let tail = if first == 1 { b"old" } else { b"new" };
            assert!(d.push(part(first, 16, false, tail)).unwrap().is_none());
            let head = part(first + 1, 0, true, b"abcdefgh");
            assert!(d.push(head).unwrap().is_none());
            let middle = part(first + 2, 8, true, b"ijklmnop");
            let done = d.push(middle).unwrap().unwrap();
            assert_eq!(done.first, first);
            assert_eq!(&*done.frames, &[first, first + 1, first + 2]);
            assert_eq!(&done.bytes[..16], b"abcdefghijklmnop");
            assert_eq!(&done.bytes[16..], tail);
        }
    }

    #[test]
    fn ipv4_duplicates_do_not_add_coverage_or_change_first() {
        let mut d = Datagram::default();
        for frame in 1..=2 {
            assert!(d.push(part(frame, 0, true, b"abcdefgh")).unwrap().is_none());
        }
        for frame in 3..=4 {
            assert!(d.push(part(frame, 16, false, b"q")).unwrap().is_none());
        }
        let done = d.push(part(5, 8, true, b"ijklmnop")).unwrap().unwrap();
        assert_eq!(done.first, 1);
        assert_eq!((done.traffic.packets, done.traffic.bytes), (5, 126));
        assert_eq!(&*done.frames, &[1, 2, 3, 4, 5]);
        assert_eq!(done.bytes, b"abcdefghijklmnopq");
    }

    #[test]
    fn ipv6_even_identical_overlap_quarantines_until_expiry() {
        let mut d = Datagram::default();
        let head = |frame| Part {
            ipv6: true,
            ..part(frame, 0, true, b"abcdefgh")
        };
        let tail = |frame| Part {
            ipv6: true,
            ..part(frame, 8, false, b"end")
        };
        assert!(d.push(head(1)).unwrap().is_none());
        assert!(d.push(head(2)).is_err());
        assert!(d.push(tail(3)).is_err());
        assert!(d.push(head(4)).is_err());
        assert!(d.push(tail(1 + MAX_FRAME_DISTANCE)).unwrap().is_none());
        let done = d.push(head(2 + MAX_FRAME_DISTANCE)).unwrap().unwrap();
        assert_eq!(done.first, 1 + MAX_FRAME_DISTANCE);
        assert_eq!(
            &*done.frames,
            &[1 + MAX_FRAME_DISTANCE, 2 + MAX_FRAME_DISTANCE]
        );
        assert_eq!(done.bytes, b"abcdefghend");
    }

    #[test]
    fn rejects_conflicts_partial_overlaps_and_inconsistent_ends() {
        for (a, b) in [
            (part(1, 0, true, &[1; 8]), part(2, 0, true, &[2; 8])),
            (part(1, 0, true, &[1; 16]), part(2, 8, false, &[1; 9])),
            (part(1, 8, true, &[1; 8]), part(2, 0, true, &[1; 16])),
            (part(1, 8, true, &[1; 8]), part(2, 8, false, &[1; 8])),
            (part(1, 8, false, &[1; 8]), part(2, 24, false, &[2; 3])),
            (part(1, 8, false, &[1; 8]), part(2, 24, true, &[2; 8])),
            (part(1, 24, true, &[1; 8]), part(2, 8, false, &[2; 8])),
        ] {
            let mut d = Datagram::default();
            assert!(d.push(a).unwrap().is_none());
            assert!(d.push(b).is_err());
            assert!(d.push(part(3, 0, true, &[1; 8])).is_err());
        }
    }

    #[test]
    fn rejects_malformed_lengths_alignment_and_offsets() {
        for bad in [
            part(1, 8, false, &[]),
            part(1, 1, false, &[1]),
            part(1, 0, true, &[1; 7]),
            Part {
                declared: usize::MAX,
                ..part(1, 8, false, &[1])
            },
            Part {
                declared: 1,
                ..part(1, 8, false, &[1; 2])
            },
            part(1, usize::MAX - 7, false, &[1; 8]),
            part(1, 65_512, false, &[1; 4]),
            Part {
                ipv6: true,
                ..part(1, 65_528, false, &[1; 8])
            },
            Part {
                ipv6: true,
                ..part(1, 0, true, &[1; 65_528])
            },
        ] {
            assert!(Datagram::default().push(bad).is_err());
        }
    }

    #[test]
    fn largest_ipv6_payload_can_end_on_an_odd_byte() {
        let mut d = Datagram::default();
        let head = Part {
            ipv6: true,
            ..part(1, 0, true, &[1; 65_520])
        };
        let tail = Part {
            ipv6: true,
            ..part(2, 65_520, false, &[2; 15])
        };
        assert!(d.push(head).unwrap().is_none());
        let done = d.push(tail).unwrap().unwrap();
        assert_eq!(done.bytes.len(), 65_535);
        assert_eq!(&done.bytes[65_519..65_521], &[1, 2]);
    }

    #[test]
    fn fragment_budget_counts_only_unique_ranges() {
        let mut d = Datagram::default();
        for i in 0..MAX_FRAGMENTS {
            let p = part(i as u64, i * 8, true, &[1; 8]);
            assert!(d.push(p).unwrap().is_none());
        }
        assert!(d.push(part(300, 0, true, &[1; 8])).unwrap().is_none());
        assert!(d.push(part(301, MAX_FRAGMENTS * 8, false, &[2])).is_err());
    }

    #[test]
    fn duplicate_flood_cannot_publish_partial_frame_lists() {
        let mut d = Datagram::default();
        let head = |frame| part(frame, 0, true, b"abcdefgh");
        let tail = |frame| part(frame, 8, false, b"end");
        let limit = MAX_FRAMES as u64;
        for frame in 1..limit {
            assert!(d.push(head(frame)).unwrap().is_none());
        }
        let done = d.push(tail(limit)).unwrap().unwrap();
        assert_eq!(done.traffic.packets, limit);
        assert!(done.frames.iter().copied().eq(1..=limit));

        for frame in limit + 1..=2 * limit {
            assert!(d.push(head(frame)).unwrap().is_none());
        }
        assert!(d.push(tail(2 * limit + 1)).is_err());
        assert!(d.push(head(2 * limit + 2)).is_err());
    }

    #[test]
    fn timestamp_expiry_is_not_extended_by_intermediate_fragments() {
        let mut d = Datagram::default();
        let timed = |timestamp, p| Part {
            timestamp: Some(timestamp),
            ..p
        };
        for start in [0, 2 * TIMEOUT] {
            let old = timed(start, part(1, 0, true, b"obsolete"));
            assert!(d.push(old).unwrap().is_none());
            assert!(d.push(part(2, 8, true, b"old data")).unwrap().is_none());
            let end = timed(TIMEOUT, part(3, 16, false, b"end"));
            assert!(d.push(end).unwrap().is_none());
            let new = timed(TIMEOUT + 1, part(4, 0, true, b"fresh fresh data"));
            let done = d.push(new).unwrap().unwrap();
            assert_eq!(done.first, 3);
            assert_eq!(&*done.frames, &[3, 4]);
            assert_eq!((done.traffic.packets, done.traffic.bytes), (2, 59));
            assert_eq!(done.bytes, b"fresh fresh dataend");
        }
    }
}

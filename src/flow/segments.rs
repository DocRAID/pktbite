use crate::model::TcpMeta;
use std::collections::VecDeque;
use std::ops::Range;

const WINDOW: usize = 64 * 1024;
const MAX_PIECES: usize = 64;

#[derive(Default)]
pub(super) struct Sequence {
    next: Option<u32>,
    // Disjoint captured ranges, sorted by distance ahead of next. Keeping
    // every range inside one window bounds both holes and total owned bytes.
    queued: VecDeque<Piece>,
}

struct Piece {
    id: u64,
    seq: u32,
    bytes: Box<[u8]>,
}

impl Piece {
    fn relative(&self, next: u32) -> Range<usize> {
        let start = self.seq.wrapping_sub(next) as usize;
        start..start + self.bytes.len()
    }
}

impl Sequence {
    pub(super) fn anchor_syn(&mut self, seq: u32) {
        // A repeated SYN must not rewind bytes already delivered.
        self.next.get_or_insert(seq.wrapping_add(1));
    }

    pub(super) fn waiting(&self) -> bool {
        !self.queued.is_empty()
    }

    pub(super) fn push(
        &mut self,
        id: u64,
        tcp: TcpMeta,
        data: &[u8],
        mut deliver: impl FnMut(u64, &[u8]),
    ) -> Result<(), &'static str> {
        if tcp.rst() {
            return Ok(());
        }
        if data.len() > tcp.payload_len as usize {
            return Err("Captured TCP payload exceeds declared length");
        }
        if !tcp.syn() && tcp.payload_len == 0 {
            return Ok(());
        }

        // Even a completely clipped first payload establishes a hole. Only
        // captured bytes can advance the cursor, never the declared length.
        let start = tcp.seq.wrapping_add(u32::from(tcp.syn()));
        let mut next = *self.next.get_or_insert(start);
        let delta = start.wrapping_sub(next) as i32;
        if delta == i32::MIN || tcp.payload_len > i32::MAX as u32 {
            return Err("Ambiguous TCP sequence range");
        }
        if data.is_empty() {
            return Ok(());
        }
        if delta > 0 {
            return self.queue(id, next, delta as usize, data);
        }

        let skip = delta.unsigned_abs() as usize;
        if skip >= data.len() {
            return Ok(());
        }
        let mut fresh = &data[skip..];
        // Fill only the gaps from this frame. First observation wins even if
        // a retry spans several queued pieces or ends partway through one.
        while let Some(piece) = self.queued.front() {
            let span = piece.relative(next);
            if span.start > fresh.len() {
                break;
            }
            if span.start != 0 {
                deliver(id, &fresh[..span.start]);
            }
            deliver(piece.id, &piece.bytes);
            next = next.wrapping_add(span.end as u32);
            fresh = &fresh[span.end.min(fresh.len())..];
            self.queued.pop_front();
        }
        if !fresh.is_empty() {
            deliver(id, fresh);
            next = next.wrapping_add(fresh.len() as u32);
        }
        self.next = Some(next);
        Ok(())
    }

    fn queue(
        &mut self,
        id: u64,
        next: u32,
        offset: usize,
        data: &[u8],
    ) -> Result<(), &'static str> {
        let end = offset + data.len();
        if end > WINDOW {
            return Err("TCP reassembly gap and data exceed the 64 KiB window");
        }
        let mut at = self
            .queued
            .partition_point(|p| p.relative(next).end <= offset);
        let mut pos = offset;
        while pos < end {
            // Copy only the uncovered prefix before the next older piece.
            let old = self.queued.get(at).map_or(end..end, |p| p.relative(next));
            let stop = old.start.min(end);
            if pos < stop {
                if self.queued.len() == MAX_PIECES {
                    return Err("TCP reassembly queued range limit reached");
                }
                self.queued.insert(
                    at,
                    Piece {
                        id,
                        seq: next.wrapping_add(pos as u32),
                        bytes: data[pos - offset..stop - offset].into(),
                    },
                );
                at += 1;
            }
            pos = old.end;
            at += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Trace {
        stream: Sequence,
        out: Vec<(u64, Vec<u8>)>,
    }

    impl Trace {
        fn push(
            &mut self,
            id: u64,
            seq: u32,
            flags: u16,
            payload_len: u32,
            data: &[u8],
        ) -> Result<(), &'static str> {
            let tcp = TcpMeta {
                seq,
                flags,
                payload_len,
                ..TcpMeta::default()
            };
            self.stream.push(id, tcp, data, |source, bytes| {
                self.out.push((source, bytes.to_vec()));
            })
        }
    }

    #[test]
    fn filling_a_hole_keeps_first_observed_bytes_and_frame_ids() {
        let mut t = Trace::default();
        t.push(1, 99, 2, 0, b"").unwrap();
        t.push(2, 108, 0, 2, b"ij").unwrap();
        t.push(3, 104, 0, 2, b"ef").unwrap();
        t.push(4, 102, 0, 9, b"cdXXghYYk").unwrap();
        assert!(t.out.is_empty());
        t.push(5, 100, 0, 3, b"ab!").unwrap();
        assert_eq!(
            t.out,
            [
                (5, b"ab".to_vec()),
                (4, b"cd".to_vec()),
                (3, b"ef".to_vec()),
                (4, b"gh".to_vec()),
                (2, b"ij".to_vec()),
                (4, b"k".to_vec()),
            ]
        );
    }

    #[test]
    fn clipped_payloads_leave_holes_until_a_captured_retry() {
        let mut t = Trace::default();
        t.push(1, 80, 16, 0, b"").unwrap();
        t.push(2, 100, 16, 5, b"").unwrap();
        t.push(3, 105, 16, 2, b"fg").unwrap();
        assert!(t.out.is_empty());
        t.push(4, 100, 16, 5, b"ab").unwrap();
        t.push(5, 107, 16, 0, b"").unwrap();
        assert_eq!(t.out, [(4, b"ab".to_vec())]);
        t.push(6, 101, 16, 4, b"bcde").unwrap();
        assert_eq!(
            t.out,
            [
                (4, b"ab".to_vec()),
                (6, b"cde".to_vec()),
                (3, b"fg".to_vec())
            ]
        );
    }

    #[test]
    fn syn_payload_and_partial_retries_across_wrap_are_delivered_once() {
        let mut t = Trace::default();
        t.push(1, u32::MAX - 2, 2, 1, b"a").unwrap();
        t.push(2, 1, 0, 2, b"de").unwrap();
        t.push(3, u32::MAX - 1, 0, 6, b"XbcYYf").unwrap();
        t.push(4, u32::MAX - 2, 2, 1, b"a").unwrap();
        t.push(5, 1, 0, 3, b"def").unwrap();
        t.push(6, 3, 0, 2, b"fg").unwrap();
        assert_eq!(
            t.out,
            [
                (1, b"a".to_vec()),
                (3, b"bc".to_vec()),
                (2, b"de".to_vec()),
                (3, b"f".to_vec()),
                (6, b"g".to_vec()),
            ]
        );
    }

    #[test]
    fn reset_payload_cannot_release_queued_data() {
        let mut t = Trace::default();
        t.push(1, 10, 0, 1, b"a").unwrap();
        t.push(2, 12, 0, 1, b"c").unwrap();
        t.push(3, 11, 4, 1, b"b").unwrap();
        assert_eq!(t.out, [(1, b"a".to_vec())]);
    }

    #[test]
    fn bounds_include_the_gap_and_count_only_unique_ranges() {
        let mut t = Trace::default();
        t.push(1, 0, 2, 0, b"").unwrap();
        t.push(2, WINDOW as u32, 0, 1, b"x").unwrap();
        let err = t.push(3, WINDOW as u32, 0, 2, b"xy").unwrap_err();
        assert!(err.contains("64 KiB"));
        assert!(t.out.is_empty());

        let mut t = Trace::default();
        t.push(1, 0, 2, 0, b"").unwrap();
        for n in 0..MAX_PIECES {
            t.push(n as u64 + 2, n as u32 + 2, 0, 1, b"x").unwrap();
        }
        t.push(100, 2, 0, 1, b"x").unwrap();
        let err = t.push(101, MAX_PIECES as u32 + 2, 0, 1, b"y").unwrap_err();
        assert!(err.contains("range limit"));
        assert!(t.out.is_empty());
    }

    #[test]
    fn half_space_is_not_silently_treated_as_a_retransmission() {
        let mut t = Trace::default();
        t.push(1, u32::MAX, 2, 0, b"").unwrap();
        let err = t.push(2, 1 << 31, 0, 1, b"x").unwrap_err();
        assert!(err.contains("Ambiguous"));
        assert!(t.out.is_empty());
    }
}

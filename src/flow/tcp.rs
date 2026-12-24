use crate::model::*;
use std::collections::VecDeque;
use std::ops::Range;

const MAX_RANGES: usize = 16;
const MAX_PROBES: usize = 32;

// Sequence and flags are available two bytes before the complete window.
// A prefix can identify a connection but cannot supply a segment extent.
#[derive(Clone, Copy)]
pub(super) struct Header<'a> {
    seq: u32,
    ack: Option<u32>,
    syn: bool,
    closes: bool,
    segment: Option<&'a TcpMeta>,
}

impl<'a> Header<'a> {
    pub(super) fn from_parsed(parsed: &'a Parsed) -> Option<Self> {
        let flags = parsed.tcp_flags()?;
        Some(Self {
            seq: parsed.tcp_seq()?,
            ack: parsed.tcp_ack().filter(|_| flags & 16 != 0),
            syn: flags & 2 != 0,
            closes: flags & (1 | 4) != 0,
            segment: parsed.tcp.as_ref(),
        })
    }
}

#[derive(Default)]
pub(super) struct Connection {
    half: [Sender; 2],
    established: bool,
    closing: bool,
    // The initiator's (SEQ, ACK) when the final ACK preceded the SYN+ACK.
    // Later data ACKs must not replace this handshake evidence.
    final_ack: Option<(u32, u32)>,
}

impl Connection {
    pub fn reused(&self, side: usize, header: Header<'_>) -> bool {
        if !header.syn {
            return false;
        }
        if self.closing {
            return true;
        }
        if let Some(isn) = self.half[side].isn {
            return isn != header.seq;
        }
        if !self.established {
            return false;
        }
        // Accept a late first SYN+ACK only when it matches both sides of
        // the final ACK, including any acknowledged data carried on the SYN.
        let Some((seq, ack)) = self.final_ack else {
            return true;
        };
        let first = header.seq.wrapping_add(1);
        let matches_ack = ack == first
            || header
                .segment
                .is_some_and(|tcp| ack == first.wrapping_add(tcp.payload_len));
        header.ack != Some(seq) || !matches_ack
    }

    pub fn observe(
        &mut self,
        side: usize,
        header: Header<'_>,
        now: Option<u64>,
        out: &mut Analysis,
    ) {
        if header.syn {
            self.half[side].isn = Some(header.seq);
        } else if !self.established {
            self.established = true;
            let sender = &self.half[side];
            if let (Some(isn), None, Some(ack)) = (sender.isn, self.half[1 - side].isn, header.ack)
            {
                // Before the first non-SYN the sender's only possible
                // sequence extent is the opening SYN and its optional data.
                if header.seq == isn.wrapping_add(1)
                    || sender.reference.is_some_and(|end| header.seq == end as u32)
                {
                    self.final_ack = Some((header.seq, ack));
                }
            }
        }
        self.closing |= header.closes;
        let Some(&tcp) = header.segment else {
            self.half[side].previous_ack = None;
            return;
        };
        let control = header.syn || header.closes;
        out.zero_window = tcp.window == 0 && !control;
        if tcp.has_ack() && !tcp.rst() {
            out.rtt_ns = self.half[1 - side].acknowledge(tcp.ack, now);
        }
        let sender = &mut self.half[side];
        let pure_ack = tcp.has_ack() && !control && tcp.payload_len == 0 && tcp.window != 0;
        let signature = (tcp.seq, tcp.ack, tcp.window);
        out.duplicate_ack = pure_ack && sender.previous_ack == Some(signature);
        sender.previous_ack = pure_ack.then_some(signature);
        let length = i64::from(tcp.payload_len) + i64::from(tcp.syn()) + i64::from(tcp.fin());
        if !tcp.rst() {
            let start = sender.unwrap_seq(tcp.seq);
            let end = start + length;
            sender.reference = Some(sender.reference.map_or(end, |r| r.max(end)));
            if length != 0 {
                sender.segment(start, end, now, out);
            }
        }
    }
}

#[derive(Default)]
struct Sender {
    isn: Option<u32>,
    previous_ack: Option<(u32, u32, u16)>,
    // Sorted, disjoint, coalesced sequence intervals, including ACKed data.
    seen: Vec<Range<i64>>,
    forgotten: Option<i64>,
    acked: Option<i64>,
    reference: Option<i64>,
    // Candidate cumulative ACK boundaries and their transmit timestamps.
    probes: VecDeque<(i64, u64)>,
    ambiguous_until: Option<i64>,
}

// Serial-number arithmetic: choose the sequence number nearest the high water
// mark. A wrap changes the epoch, not the ordering within the TCP window.
fn extend(raw: u32, reference: i64) -> i64 {
    reference + i64::from(raw.wrapping_sub(reference as u32) as i32)
}

impl Sender {
    fn unwrap_seq(&self, raw: u32) -> i64 {
        self.reference
            .max(self.acked)
            .map_or(i64::from(raw), |reference| extend(raw, reference))
    }

    fn segment(&mut self, start: i64, end: i64, now: Option<u64>, out: &mut Analysis) {
        let next = self.seen.last().map_or(start, |r| r.end);
        if let Some(last) = self.seen.last_mut().filter(|r| r.end == start) {
            last.end = end;
        } else if start >= next {
            if self.seen.len() == MAX_RANGES {
                self.forgotten = Some(self.seen.remove(0).end);
            }
            self.seen.push(start..end);
        } else {
            // Falling behind next isn't enough to infer a retransmission:
            // unseen bytes can be filling a gap left by an earlier segment.
            let first = self.seen.partition_point(|r| r.end < start);
            let mut merged = start..end;
            let mut after = first;
            for r in &self.seen[first..] {
                if r.start > end {
                    break;
                }
                out.retransmission |= r.start < end && r.end > start;
                merged.start = merged.start.min(r.start);
                merged.end = merged.end.max(r.end);
                after += 1;
            }
            out.out_of_order = !out.retransmission && self.forgotten.is_none_or(|old| start >= old);
            if after > first {
                self.seen[first] = merged;
                self.seen.drain(first + 1..after);
            } else if self.seen.len() < MAX_RANGES {
                self.seen.insert(first, merged);
            } else if first != 0 {
                self.forgotten = Some(self.seen.remove(0).end);
                self.seen.insert(first - 1, merged);
            }
        }

        if self.acked.is_some_and(|ack| end <= ack) {
            return;
        }
        // Karn's rule: neither a retransmitted range nor a cumulative ACK
        // spanning the ambiguous flight provides an unambiguous RTT sample.
        if start != next {
            self.probes.clear();
            self.ambiguous_until = Some(next.max(end));
        } else if let Some(now) = now {
            if self.probes.len() == MAX_PROBES {
                self.probes.pop_front();
            }
            self.probes.push_back((end, now));
        }
    }

    fn acknowledge(&mut self, raw: u32, now: Option<u64>) -> Option<u64> {
        // Midstream captures may start with an ACK for unseen data. Retain
        // that baseline so a repeated ACK cannot also contribute an RTT.
        let ack = self.unwrap_seq(raw);
        if self.acked.is_some_and(|prev| ack <= prev) {
            return None;
        }
        self.acked = Some(ack);
        let mut sample = None;
        while let Some(&(end, sent)) = self.probes.front() {
            if end > ack {
                break;
            }
            self.probes.pop_front();
            if end == ack {
                sample = now.and_then(|t| t.checked_sub(sent));
            }
        }
        if let Some(boundary) = self.ambiguous_until {
            if ack >= boundary {
                self.ambiguous_until = None;
            }
            return None;
        }
        sample
    }
}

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
    rst: bool,
    segment: Option<&'a TcpMeta>,
    options: Option<&'a TcpOptions>,
}

impl<'a> Header<'a> {
    pub(super) fn from_parsed(parsed: &'a Parsed) -> Option<Self> {
        let flags = parsed.tcp_flags()?;
        Some(Self {
            seq: parsed.tcp_seq()?,
            ack: parsed.tcp_ack().filter(|_| flags & 16 != 0),
            syn: flags & 2 != 0,
            closes: flags & (1 | 4) != 0,
            rst: flags & 4 != 0,
            segment: parsed.tcp.as_ref(),
            options: parsed.tcp_options.as_deref(),
        })
    }
}

#[derive(Clone, Copy)]
struct Offer {
    scale: Option<u8>,
    sack: bool,
}

#[derive(Clone, Copy)]
struct Syn {
    isn: u32,
    ack: Option<u32>,
    payload_len: Option<u32>,
    offer: Option<Offer>,
}

impl Syn {
    fn new(header: Header<'_>) -> Self {
        let complete = header.segment.is_some() && header.options.is_none_or(|o| o.complete);
        Self {
            isn: header.seq,
            ack: header.ack,
            payload_len: header.segment.map(|t| t.payload_len),
            offer: complete.then(|| Offer {
                scale: header
                    .options
                    .and_then(|o| o.window_scale)
                    .map(|n| n.min(14)),
                sack: header.options.is_some_and(|o| o.sack_permitted),
            }),
        }
    }

    // Fast Open data can be accepted or the SYN alone can be acknowledged.
    fn acknowledged_by(self, ack: u32) -> bool {
        let first = self.isn.wrapping_add(1);
        ack == first
            || self
                .payload_len
                .is_some_and(|n| ack == first.wrapping_add(n))
    }
}

#[derive(Default)]
enum Phase {
    #[default]
    Opening,
    // Only the first non-SYN can establish evidence for a missing opener.
    // Subsequent data ACKs must not move either handshake boundary.
    MissingSyn(u32),
    MissingSynAck {
        seq: u32,
        ack: u32,
    },
    Established,
    Closing,
    Reset,
}

#[derive(Default)]
pub(super) struct Connection {
    half: [Sender; 2],
    phase: Phase,
    scales: Option<[u8; 2]>,
}

impl Connection {
    pub fn reused(&self, side: usize, header: Header<'_>) -> bool {
        if !header.syn {
            return false;
        }
        if matches!(self.phase, Phase::Closing | Phase::Reset) {
            return true;
        }
        if let Some(syn) = self.half[side].syn {
            return syn.isn != header.seq;
        }
        match self.phase {
            Phase::Opening => false,
            Phase::MissingSyn(seq) => {
                header.ack.is_some() || !Syn::new(header).acknowledged_by(seq)
            }
            Phase::MissingSynAck { seq, ack } => {
                header.ack != Some(seq) || !Syn::new(header).acknowledged_by(ack)
            }
            _ => true,
        }
    }

    fn opening(&mut self, side: usize, header: Header<'_>) {
        let syn = Syn::new(header);
        // A full retransmission may fill a truncated opening, but must not
        // replace its original ACK, Fast Open extent or negotiated options.
        if let Some(first) = self.half[side].syn {
            if first.offer.is_some()
                || first.ack != syn.ack
                || first
                    .payload_len
                    .is_some_and(|n| Some(n) != syn.payload_len)
            {
                return;
            }
        }
        self.half[side].syn = Some(syn);
        let (Some(a), Some(b)) = (self.half[0].syn, self.half[1].syn) else {
            return;
        };
        self.phase = Phase::Established;
        let (Some(left), Some(right)) = (a.offer, b.offer) else {
            return;
        };
        let (client, server) = if a.ack.is_none() { (a, b) } else { (b, a) };
        if client.ack.is_none() && server.ack.is_some_and(|ack| client.acknowledged_by(ack)) {
            self.scales = Some(match (left.scale, right.scale) {
                (Some(x), Some(y)) => [x, y],
                _ => [0, 0],
            });
        }
    }

    fn first_non_syn(&self, side: usize, header: Header<'_>) -> Phase {
        match (self.half[side].syn, self.half[1 - side].syn, header.ack) {
            (Some(client), None, Some(ack))
                if client.ack.is_none() && client.acknowledged_by(header.seq) =>
            {
                Phase::MissingSynAck {
                    seq: header.seq,
                    ack,
                }
            }
            (None, Some(server), Some(ack))
                if server.ack == Some(header.seq) && server.acknowledged_by(ack) =>
            {
                Phase::MissingSyn(header.seq)
            }
            _ => Phase::Established,
        }
    }

    pub fn observe(
        &mut self,
        side: usize,
        header: Header<'_>,
        now: Option<u64>,
        out: &mut Analysis,
    ) {
        if header.rst {
            self.phase = Phase::Reset;
        } else if header.syn {
            self.opening(side, header);
        } else if matches!(self.phase, Phase::Opening) {
            self.phase = self.first_non_syn(side, header);
        }
        out.relative_seq = self.half[side]
            .syn
            .map(|syn| header.seq.wrapping_sub(syn.isn));
        out.relative_ack = header
            .ack
            .zip(self.half[1 - side].syn)
            .map(|(ack, syn)| ack.wrapping_sub(syn.isn));
        out.window_scale = if header.syn {
            Some(0)
        } else {
            self.scales.map(|s| s[side])
        };

        if matches!(self.phase, Phase::Reset) {
            return;
        }
        if header.closes {
            self.phase = Phase::Closing;
        }
        self.half[1 - side].feedback(header, now, out);
        let Some(&tcp) = header.segment else {
            return;
        };
        out.zero_window = tcp.window == 0 && !header.syn && !header.closes;
        let sender = &mut self.half[side];
        let start = sender.unwrap_seq(tcp.seq);
        let end = start + i64::from(tcp.payload_len) + i64::from(tcp.syn()) + i64::from(tcp.fin());
        sender.reference = Some(sender.reference.map_or(end, |r| r.max(end)));
        if end != start {
            sender.segment(tcp, start, end, now, out);
        }
    }
}

#[derive(Default)]
struct Sender {
    syn: Option<Syn>,
    // Feedback from the peer about this sender's sequence space.
    previous_ack: Option<(u32, u16)>,
    duplicates: u8,
    sack_gap: bool,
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

    fn segment(
        &mut self,
        tcp: TcpMeta,
        start: i64,
        end: i64,
        now: Option<u64>,
        out: &mut Analysis,
    ) {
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
                if r.start < end && r.end > start {
                    out.retransmission = true;
                    // Test the original ranges, not the union after filling a
                    // hole. SYN and FIN each occupy a non-payload position.
                    if tcp.payload_len != 0 {
                        out.fully_retransmitted |= r.start <= start + i64::from(tcp.syn())
                            && end - i64::from(tcp.fin()) <= r.end;
                        out.fast_retransmission |= !tcp.syn()
                            && r.start <= start
                            && self.acked == Some(start)
                            && (self.duplicates >= 3 || self.sack_gap);
                    }
                }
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

        if out.fast_retransmission {
            self.duplicates = 0;
            self.sack_gap = false;
        }
        if self.acked.is_some_and(|ack| end <= ack) {
            return;
        }
        // Karn's rule: neither a retransmitted range nor a cumulative ACK
        // spanning the ambiguous flight provides an unambiguous RTT sample.
        if start != next {
            self.probes.clear();
            self.ambiguous_until = self.ambiguous_until.max(Some(next.max(end)));
        } else if let Some(now) = now {
            if self.probes.len() == MAX_PROBES {
                self.probes.pop_front();
            }
            self.probes.push_back((end, now));
        }
    }

    fn feedback(&mut self, header: Header<'_>, now: Option<u64>, out: &mut Analysis) {
        let previous = self.previous_ack.take();
        let duplicates = std::mem::take(&mut self.duplicates);
        let Some(raw) = header.ack else {
            return;
        };
        let ack = self.unwrap_seq(raw);
        if self.acked.is_some_and(|old| ack < old) {
            return;
        }
        let repeated = self.acked == Some(ack);
        if !repeated {
            // A 14–15 byte prefix already proves cumulative delivery. It can
            // retire probes and set a midstream baseline, never time them.
            self.acked = Some(ack);
            self.sack_gap = false;
            out.rtt_ns = self.retire(ack, header.segment.and(now));
        }
        let Some(tcp) = header.segment else {
            return;
        };
        if !header.syn && !header.closes && tcp.payload_len == 0 && tcp.window != 0 {
            let signature = (tcp.seq, tcp.window);
            self.previous_ack = Some(signature);
            if repeated && previous == Some(signature) {
                out.duplicate_ack = true;
                self.duplicates = duplicates.saturating_add(1);
            }
        }
        if tcp.window == 0 {
            self.sack_gap = false;
        }
        let Some(opts) = header
            .options
            .filter(|o| !header.syn && o.complete && !o.sacks.is_empty())
        else {
            return;
        };
        if let Some(high) = self.selective_end(ack, &opts.sacks) {
            out.sack_gap = true;
            self.sack_gap = tcp.window != 0;
            // A later cumulative ACK of already delivered bytes can't time
            // their original transmission. Do not advance acked: the hole
            // itself is still outstanding.
            self.ambiguous_until = self.ambiguous_until.max(Some(high));
        }
    }

    fn selective_end(&self, ack: i64, blocks: &[(u32, u32)]) -> Option<i64> {
        // SACK-permitted on this sender's SYN authorizes the peer's blocks.
        // Without that SYN, require the reported bytes in captured history.
        let permitted = self.syn.and_then(|s| s.offer).map(|o| o.sack);
        if permitted == Some(false) {
            return None;
        }
        let mut high = None;
        for &(left, right) in blocks {
            let left = extend(left, ack);
            let right = extend(right, ack);
            // Exclude D-SACK below the cumulative boundary, empty/reversed
            // blocks and ambiguous half-space distances, including at wrap.
            if left <= ack || right <= left {
                continue;
            }
            if permitted.is_none() && !self.seen.iter().any(|r| r.start <= left && right <= r.end) {
                continue;
            }
            high = high.max(Some(right));
        }
        high
    }

    fn retire(&mut self, ack: i64, now: Option<u64>) -> Option<u64> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(seq: u32, ack: u32, flags: u16, payload_len: u32) -> Parsed {
        Parsed {
            tcp: Some(TcpMeta {
                seq,
                ack,
                flags,
                payload_len,
                window: 4096,
            }),
            ..Parsed::default()
        }
    }

    fn prefix(seq: u32, ack: u32, flags: u16) -> Parsed {
        Parsed {
            tcp_prefix: Some(Box::new(TcpPrefix {
                seq: Some(seq),
                ack: Some(ack),
                flags: Some(flags),
            })),
            ..Parsed::default()
        }
    }

    fn offer(mut packet: Parsed, scale: u8) -> Parsed {
        packet.tcp_options = Some(Box::new(TcpOptions {
            complete: true,
            window_scale: Some(scale),
            sack_permitted: true,
            ..TcpOptions::default()
        }));
        packet
    }

    fn sack(ack: u32, blocks: &[(u32, u32)]) -> Parsed {
        let mut packet = segment(71, ack, 16, 0);
        packet.tcp_options = Some(Box::new(TcpOptions {
            complete: true,
            sacks: blocks.to_vec(),
            ..TcpOptions::default()
        }));
        packet
    }

    #[derive(Default)]
    struct Trace {
        connection: Connection,
        now: u64,
    }

    impl Trace {
        fn send(&mut self, side: usize, packet: Parsed) -> Analysis {
            let header = Header::from_parsed(&packet).unwrap();
            assert!(!self.connection.reused(side, header));
            self.now += 10;
            let mut analysis = Analysis::default();
            self.connection
                .observe(side, header, Some(self.now), &mut analysis);
            analysis
        }

        fn starts_new(&self, side: usize, packet: Parsed) -> bool {
            self.connection
                .reused(side, Header::from_parsed(&packet).unwrap())
        }
    }

    #[test]
    fn prefix_retires_probes_through_wrap_and_reset_ends_timing() {
        for reset in [prefix(71, 8, 20), segment(71, 8, 20, 0)] {
            let mut t = Trace::default();
            t.send(0, segment(u32::MAX - 3, 0, 0, 4));
            t.send(0, segment(0, 0, 0, 4));
            assert_eq!(t.send(1, prefix(71, 0, 16)).rtt_ns, None);
            let repeated = t.send(1, segment(71, 0, 16, 0));
            assert!(!repeated.duplicate_ack && repeated.rtt_ns.is_none());
            assert_eq!(t.send(1, segment(71, 4, 16, 0)).rtt_ns, Some(30));
            t.send(0, segment(4, 0, 0, 4));
            assert_eq!(t.send(1, reset).rtt_ns, None);
            assert_eq!(t.send(1, segment(71, 8, 16, 0)).rtt_ns, None);
            assert!(t.starts_new(0, segment(9, 0, 2, 0)));
        }
    }

    #[test]
    fn missing_client_syn_requires_both_original_fast_open_boundaries() {
        let isn = u32::MAX - 2;
        for (seq, ack, late_seq, len, flags, new) in [
            (2, 2, isn, 4, 2, false),
            (2, 2, 1, 0, 2, false),
            (2, u32::MAX, isn, 4, 2, false),
            (3, 2, isn, 5, 2, true),
            (2, 3, isn, 4, 2, true),
            (2, 2, isn, 3, 2, true),
            (2, 2, isn, 4, 18, true),
        ] {
            let mut t = Trace::default();
            t.send(1, segment(u32::MAX - 1, 2, 18, 3));
            // Neither a changed SYN+ACK retry nor subsequent data can
            // validate a late SYN that contradicts the opening exchange.
            t.send(1, segment(u32::MAX - 1, 3, 18, 4));
            t.send(0, segment(seq, ack, 16, 0));
            t.send(0, segment(3, 3, 16, 1));
            t.send(1, segment(3, 4, 16, 1));
            assert_eq!(t.starts_new(0, segment(late_seq, 3, flags, len)), new);
        }
    }

    #[test]
    fn late_syn_enables_directional_scales_and_only_observed_relative_numbers() {
        let mut t = Trace::default();
        let reply = t.send(0, offer(segment(80, 0, 18, 0), 7));
        assert_eq!(
            (reply.relative_seq, reply.relative_ack, reply.window_scale),
            (Some(0), None, Some(0))
        );
        let final_ack = t.send(1, prefix(0, 81, 16));
        assert_eq!(
            (
                final_ack.relative_seq,
                final_ack.relative_ack,
                final_ack.window_scale
            ),
            (None, Some(1), None)
        );
        let late = t.send(1, offer(segment(u32::MAX, 0, 2, 0), 4));
        assert_eq!(
            (late.relative_seq, late.relative_ack, late.window_scale),
            (Some(0), None, Some(0))
        );
        let retry = t.send(1, offer(segment(u32::MAX, 81, 2, 0), 9));
        assert!(retry.retransmission && !retry.fully_retransmitted);
        assert_eq!(retry.relative_ack, None);
        let client = t.send(1, segment(0, 81, 16, 2));
        let server = t.send(0, segment(81, 2, 16, 0));
        assert_eq!(
            (client.relative_seq, client.window_scale),
            (Some(1), Some(4))
        );
        assert_eq!(
            (server.relative_ack, server.window_scale),
            (Some(3), Some(7))
        );
    }

    #[test]
    fn incomplete_offers_are_not_an_unscaled_negotiation() {
        let mut malformed = offer(segment(10, 0, 2, 0), 3);
        malformed.tcp_options.as_mut().unwrap().complete = false;
        for syn in [malformed, prefix(10, 0, 2)] {
            let mut t = Trace::default();
            t.send(0, syn);
            t.send(1, offer(segment(70, 11, 18, 0), 7));
            assert_eq!(t.send(0, segment(11, 71, 16, 0)).window_scale, None);
            t.send(0, offer(segment(10, 0, 2, 0), 3));
            assert_eq!(t.send(0, segment(11, 71, 16, 0)).window_scale, Some(3));
        }
        let mut t = Trace::default();
        t.send(0, segment(10, 0, 2, 0));
        t.send(1, offer(segment(70, 11, 18, 0), 7));
        assert_eq!(t.send(0, segment(11, 71, 16, 0)).window_scale, Some(0));
        assert_eq!(t.send(1, segment(71, 11, 16, 0)).window_scale, Some(0));
    }

    #[test]
    fn selective_delivery_across_wrap_does_not_become_a_late_rtt_sample() {
        let mut t = Trace::default();
        let first = u32::MAX - 6;
        t.send(0, offer(segment(first - 1, 0, 2, 0), 4));
        t.send(1, offer(segment(70, first, 18, 0), 7));
        t.send(0, segment(first, 71, 16, 4));
        // Capture order can put the SACK before its reported data.
        let gap = t.send(1, sack(first, &[(first + 4, 4)]));
        assert!(gap.sack_gap && !gap.duplicate_ack && gap.rtt_ns.is_none());
        t.send(0, segment(first + 4, 71, 16, 7));
        let delivered = t.send(1, segment(71, 4, 16, 0));
        assert!(!delivered.duplicate_ack && delivered.rtt_ns.is_none());
        t.send(0, segment(4, 71, 16, 5));
        assert_eq!(t.send(1, segment(71, 9, 16, 0)).rtt_ns, Some(10));
    }

    #[test]
    fn observed_sack_marks_only_a_retransmission_at_the_outstanding_hole() {
        let mut t = Trace::default();
        t.send(0, segment(100, 0, 0, 40));
        let gap = t.send(1, sack(100, &[(80, 90), (120, 140)]));
        assert!(gap.sack_gap);
        assert_eq!(
            (gap.relative_seq, gap.relative_ack, gap.window_scale),
            (None, None, None)
        );
        let other = t.send(0, segment(120, 0, 0, 20));
        assert!(other.retransmission && !other.fast_retransmission);
        let retry = t.send(0, segment(100, 0, 0, 10));
        assert!(retry.fast_retransmission && retry.fully_retransmitted);
        assert!(!t.send(0, segment(100, 0, 0, 10)).fast_retransmission);
    }

    #[test]
    fn stale_invalid_unobserved_and_unpermitted_blocks_are_not_gap_evidence() {
        let mut t = Trace::default();
        t.send(0, offer(segment(99, 0, 2, 0), 1));
        t.send(1, offer(segment(70, 100, 18, 0), 1));
        t.send(0, segment(100, 71, 16, 40));
        assert!(!t.send(1, sack(99, &[(120, 140)])).sack_gap);
        assert!(
            !t.send(
                1,
                sack(100, &[(90, 95), (100, 120), (120, 120), (130, 120)])
            )
            .sack_gap
        );
        assert!(!t.send(1, sack(100, &[(110, 100 + (1 << 31))])).sack_gap);
        let mut incomplete = sack(100, &[(120, 140)]);
        incomplete.tcp_options.as_mut().unwrap().complete = false;
        assert!(!t.send(1, incomplete).sack_gap);

        let mut t = Trace::default();
        t.send(0, segment(100, 0, 0, 20));
        assert!(!t.send(1, sack(100, &[(120, 140)])).sack_gap);
        let mut t = Trace::default();
        t.send(0, segment(99, 0, 2, 0));
        t.send(1, segment(70, 100, 18, 0));
        t.send(0, segment(100, 71, 16, 40));
        assert!(!t.send(1, sack(100, &[(120, 140)])).sack_gap);
    }

    #[test]
    fn fast_retry_requires_three_duplicate_acks_without_a_window_update() {
        for (count, update, fast) in [(2, false, false), (3, true, false), (3, false, true)] {
            let mut t = Trace::default();
            t.send(0, segment(100, 0, 0, 20));
            t.send(1, segment(71, 100, 16, 0));
            for i in 0..count {
                let mut ack = segment(71, 100, 16, 0);
                if update && i == 1 {
                    ack.tcp.as_mut().unwrap().window += 1;
                }
                t.send(1, ack);
            }
            let retry = t.send(0, segment(100, 0, 0, 10));
            assert_eq!(retry.fast_retransmission, fast);
            assert!(retry.retransmission);
        }
    }

    #[test]
    fn full_overlap_requires_all_payload_before_filling_the_gap() {
        let mut t = Trace::default();
        t.send(0, segment(u32::MAX - 5, 0, 0, 4));
        t.send(0, segment(2, 0, 0, 4));
        let partial = t.send(0, segment(u32::MAX - 3, 0, 0, 8));
        assert!(partial.retransmission && !partial.fully_retransmitted);
        let full = t.send(0, segment(u32::MAX - 4, 0, 0, 10));
        assert!(full.retransmission && full.fully_retransmitted);
        let tail = t.send(0, segment(4, 0, 0, 4));
        assert!(tail.retransmission && !tail.fully_retransmitted);
    }
}

use super::{segments::Sequence, table::Table};
use crate::{
    model::Packet,
    parse::messages::{Decoder, Messages},
};

// The session ID is the first frame number; a reused tuple is never allowed
// to continue an old decoder. Bound independently from the flow summary table.
const DIRECTIONS: usize = 128;

#[derive(Default)]
struct State {
    sequence: Sequence,
    decoder: Decoder,
}

pub(super) struct Applications(Table<(u64, usize), State>);

impl Applications {
    pub(super) fn new(capacity: usize) -> Self {
        Self(Table::new(capacity.saturating_mul(2).min(DIRECTIONS)))
    }

    pub(super) fn observe(&mut self, p: &mut Packet, side: usize) {
        let Some(flags) = p.parsed.tcp_flags() else {
            return;
        };
        let session = p.analysis.session;
        if flags & 4 != 0 {
            for direction in 0..2 {
                if let Some(state) = self.0.touch(&(session, direction)) {
                    *state = State::default();
                }
            }
            return;
        }
        if flags & 2 == 0 && p.parsed.tcp.is_none_or(|tcp| tcp.payload_len == 0) {
            return;
        }
        let Some(state) = self.0.touch(&(session, side)) else {
            return;
        };
        let Some(tcp) = p.parsed.tcp else {
            // Captured SYN and SEQ, but not enough header to infer an extent.
            state.sequence.anchor_syn(p.parsed.tcp_seq().unwrap());
            return;
        };
        let ports = [p.parsed.src_port.unwrap(), p.parsed.dst_port.unwrap()];
        let opaque_tls = state.decoder.opaque_tls() && p.parsed.application == Some("TLS");
        let mut messages = Messages::default();
        let mut delivered = false;
        let mut parsed = Ok(());
        let payload = p.payload();
        let direct = !state.sequence.waiting() && state.decoder.standalone(p);
        let result = state.sequence.push(p.frame.id, tcp, payload, |id, data| {
            delivered = true;
            if direct && data.len() == payload.len() {
                return;
            }
            if parsed.is_ok() {
                parsed = state.decoder.accept(id, data, ports, &mut messages);
            }
        });
        use crate::model::ProblemKind;
        let error = result
            .err()
            .map(|e| (e, ProblemKind::Analysis))
            .or_else(|| parsed.err().map(|e| (e, ProblemKind::Malformed)));
        if let Some((reason, kind)) = error {
            state.sequence = Sequence::default();
            state.decoder.reset_framing();
            messages.failed(p, reason, kind, opaque_tls);
        } else if delivered {
            messages.apply(p, opaque_tls);
        } else if !p.payload().is_empty() {
            // A complete retransmission is still inspectable on the wire. It
            // must never consume another DNS query or double-count a response.
            if p.analysis.retransmission {
                if ports.contains(&53) || ports.contains(&5355) {
                    Messages::unavailable(p, "Retransmitted DNS bytes", None);
                } else if opaque_tls {
                    Messages::opaque_retry(p);
                }
            } else {
                Messages::unavailable(p, "TCP segment awaiting earlier bytes", None);
            }
        }
    }
}

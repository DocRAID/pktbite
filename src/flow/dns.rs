//! A response may never arrive on this tuple. Order expirations across the
//! whole capture, without scanning all retained flows on every packet.
use super::{Counters, Packet, SECOND};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    num::NonZeroU64,
};

const TIMEOUT: u64 = 30 * SECOND;
const PER_SESSION: usize = 32;
const MAX_PENDING: usize = 32_768;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    id: u16,
    opcode: u8,
    question: Option<NonZeroU64>,
    side: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Request {
    // Untimed requests are ambiguity markers, never a basis for a timer.
    stamp: u64,
    frame: u64,
    message: usize,
    session: u64,
}

struct Query {
    key: Key,
    request: Request,
    ambiguous: bool,
}

#[derive(Default)]
pub(super) struct Transactions {
    sessions: HashMap<u64, VecDeque<Query>>,
    deadlines: BTreeSet<Request>,
    // Avoid a tree descent on every unrelated packet.
    earliest: Option<u64>,
}

impl Transactions {
    fn remove(&mut self, request: Request) {
        self.deadlines.remove(&request);
        let entries = self.sessions.get_mut(&request.session).unwrap();
        entries.retain(|q| q.request != request);
        if entries.is_empty() {
            self.sessions.remove(&request.session);
        }
    }

    pub(super) fn expire(&mut self, now: u64, counters: &mut Counters) {
        if self
            .earliest
            .is_none_or(|t| now.saturating_sub(t) <= TIMEOUT)
        {
            return;
        }
        while let Some(&first) = self.deadlines.first() {
            if now.saturating_sub(first.stamp) <= TIMEOUT {
                break;
            }
            self.remove(first);
            counters.dns_timeouts += 1;
            counters.last_dns_timeout = Some(first.frame);
        }
        self.earliest = self.deadlines.first().map(|r| r.stamp);
        counters.dns_pending = self.deadlines.len() as u64;
    }

    pub(super) fn observe(&mut self, p: &mut Packet, side: usize, counters: &mut Counters) {
        let session = p.analysis.session;
        let now = p.frame.timestamp();
        for (message, d) in p.parsed.dns.iter_mut().enumerate() {
            d.response_ns = None;
            if session == 0 || p.analysis.fully_retransmitted {
                continue;
            }
            let key = Key {
                id: d.id,
                opcode: d.opcode,
                question: d.question_key,
                side: if d.response { 1 - side } else { side },
            };
            let previous = self.sessions.get_mut(&session).and_then(|entries| {
                let index = entries.iter().position(|q| q.key == key)?;
                entries.remove(index)
            });
            if let Some(q) = &previous {
                self.deadlines.remove(&q.request);
            }
            if d.response {
                if let Some(q) = previous {
                    if self.sessions[&session].is_empty() {
                        self.sessions.remove(&session);
                    }
                    if !q.ambiguous {
                        d.response_ns = now
                            .and_then(|t| t.checked_sub(q.request.stamp))
                            .filter(|elapsed| *elapsed <= TIMEOUT);
                        p.analysis.dns_ns = p.analysis.dns_ns.or(d.response_ns);
                    }
                }
                continue;
            }
            if self.deadlines.len() == MAX_PENDING {
                // Prefer recycling an untimed marker to dropping a timed request.
                let oldest = self
                    .deadlines
                    .last()
                    .filter(|r| r.stamp == u64::MAX)
                    .or_else(|| self.deadlines.first())
                    .copied()
                    .unwrap();
                self.remove(oldest);
                counters.dns_evictions += 1;
            }
            let entries = self.sessions.entry(session).or_default();
            if entries.len() == PER_SESSION {
                self.deadlines.remove(&entries.pop_front().unwrap().request);
                counters.dns_evictions += 1;
            }
            // A retry with no timestamp invalidates the sample but cannot
            // reset a known deadline, nor let the next retry appear fresh.
            let stamp = now
                .or_else(|| previous.as_ref().map(|q| q.request.stamp))
                .unwrap_or(u64::MAX);
            let request = Request {
                stamp,
                frame: p.frame.id,
                message,
                session,
            };
            self.deadlines.insert(request);
            entries.push_back(Query {
                key,
                request,
                ambiguous: previous.is_some() || now.is_none(),
            });
        }
        self.earliest = self.deadlines.first().map(|r| r.stamp);
        counters.dns_pending = self.deadlines.len() as u64;
    }
}

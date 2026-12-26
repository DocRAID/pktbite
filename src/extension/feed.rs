use super::{PacketMetadata, ProtocolAnalysis, SessionSummary, Statistics, EVENT_VERSION};
use crate::{
    flow::{Activity, Finding, Snapshot},
    model::Packet,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError},
    Arc, Mutex, OnceLock,
};

/// All categories are opt-in. Raw bytes are deliberately not a category.
#[derive(Clone, Copy, Default)]
pub struct Interests {
    pub metadata: bool,
    /// Include network addresses, ports, VLANs and interface identities
    /// in requested metadata only after the operator has approved them.
    pub identifiers: bool,
    pub protocols: bool,
    pub sessions: bool,
    pub findings: bool,
    pub statistics: bool,
    /// Independent reset notifications, even if the event queue is full.
    pub resets: bool,
}

/// Bounds of missed *subscribed events*. A sparse subscription may skip
/// unrelated frames between these IDs; only `count` reports actual loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissedEvents {
    pub generation: u64,
    pub first_frame: u64,
    pub last_frame: u64,
    pub count: u64,
}

/// No host paths or raw OS messages cross the subscription boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    Complete,
    Partial,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reset {
    pub version: u16,
    pub generation: u64,
    pub after_frame: u64,
}

pub struct Event {
    pub version: u16,
    pub generation: u64,
    pub missed_before: Option<MissedEvents>,
    pub frame_id: u64,
    pub metadata: Option<PacketMetadata>,
    pub protocol: Option<ProtocolAnalysis>,
    pub session: Option<SessionSummary>,
    pub finding: Option<Finding>,
}

#[derive(Default)]
struct Shared {
    queued: AtomicUsize,
    dropped: AtomicU64,
    closed: AtomicBool,
    latest: Mutex<Option<Statistics>>,
    // Written once before disconnect. Never contend with a subscriber that
    // happens to be copying a periodic sample during final publication.
    final_stats: OnceLock<Statistics>,
    trailing_loss: OnceLock<MissedEvents>,
    end: OnceLock<EndReason>,
    lost_summaries: AtomicU64,
    reset: Mutex<Option<Reset>>,
}

pub struct Publisher {
    tx: SyncSender<Event>,
    shared: Arc<Shared>,
    capacity: usize,
    interests: Interests,
    generation: u64,
    missed: Option<MissedEvents>,
    generation_loss: Option<MissedEvents>,
    losses: SyncSender<MissedEvents>,
}

pub struct Subscription {
    rx: Receiver<Event>,
    losses: Receiver<MissedEvents>,
    shared: Arc<Shared>,
}

/// Create one bounded local feed. A full queue discards new events, never
/// captured packets. No consumer code runs on the producer thread.
pub fn channel(interests: Interests, capacity: usize) -> (Publisher, Subscription) {
    let capacity = capacity.clamp(1, 1024);
    let (tx, rx) = mpsc::sync_channel(capacity);
    // Reset barriers coalesce, loss summaries must not. Keep the slow
    // subscriber bounded even across arbitrarily many clears.
    let (loss_tx, losses) = mpsc::sync_channel(64);
    let shared = Arc::<Shared>::default();
    (
        Publisher {
            tx,
            shared: shared.clone(),
            capacity,
            interests,
            generation: 0,
            missed: None,
            generation_loss: None,
            losses: loss_tx,
        },
        Subscription { rx, shared, losses },
    )
}

impl Subscription {
    pub fn try_recv(&self) -> Result<Event, TryRecvError> {
        let event = self.rx.try_recv()?;
        self.shared.queued.fetch_sub(1, Ordering::Release);
        Ok(event)
    }

    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    pub fn end_reason(&self) -> Option<EndReason> {
        self.shared.end.get().copied()
    }

    /// One total for each ended generation with missed events. These count
    /// the same losses as `dropped`, not additional dropped packets.
    pub fn try_generation_loss(&self) -> Result<MissedEvents, TryRecvError> {
        self.losses.try_recv()
    }

    pub fn lost_generation_summaries(&self) -> u64 {
        self.shared.lost_summaries.load(Ordering::Relaxed)
    }

    /// A final gap cannot be attached to a subsequent packet. Available
    /// after disconnection, independently of buffered events.
    pub fn trailing_loss(&self) -> Option<MissedEvents> {
        self.shared.trailing_loss.get().copied()
    }

    /// Take the newest clear barrier. Multiple clears coalesce; generation
    /// changes also identify pre-clear events still waiting in the queue.
    pub fn try_reset(&self) -> Option<Reset> {
        self.shared.reset.lock().unwrap().take()
    }

    /// Latest published aggregate, independent of event-queue pressure.
    pub fn statistics(&self) -> Option<Statistics> {
        self.shared
            .final_stats
            .get()
            .copied()
            .or_else(|| *self.shared.latest.lock().unwrap())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        if let Some(gap) = self.missed {
            let _ = self.shared.trailing_loss.set(gap);
        }
        self.close_generation();
        self.end(if std::thread::panicking() {
            EndReason::Failed
        } else {
            EndReason::Cancelled
        });
    }
}

impl Publisher {
    pub(crate) fn closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    pub(crate) fn sessions(&self) -> bool {
        self.interests.sessions
    }
    pub(crate) fn statistics(&self) -> bool {
        self.interests.statistics
    }

    fn close_generation(&mut self) {
        if let Some(loss) = self.generation_loss.take() {
            if self.losses.try_send(loss).is_err() {
                self.shared.lost_summaries.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.missed = None;
    }

    pub(crate) fn end(&self, reason: EndReason) {
        let _ = self.shared.end.set(reason);
    }

    pub(crate) fn reset(&mut self, after_frame: u64) {
        self.close_generation();
        self.generation += 1;
        if self.statistics() {
            *self.shared.latest.lock().unwrap() = None;
        }
        if self.interests.resets {
            *self.shared.reset.lock().unwrap() = Some(Reset {
                version: EVENT_VERSION,
                generation: self.generation,
                after_frame,
            });
        }
    }

    fn aggregate(&self, s: &Snapshot) -> Statistics {
        Statistics {
            generation: self.generation,
            ..s.into()
        }
    }

    pub(crate) fn finish(&self, s: &Snapshot) {
        let _ = self.shared.final_stats.set(self.aggregate(s));
    }

    pub(crate) fn snapshot(&self, s: &Snapshot) {
        if self.statistics() {
            if let Ok(mut latest) = self.shared.latest.try_lock() {
                *latest = Some(self.aggregate(s));
            }
        }
    }

    fn missed(&mut self, id: u64) {
        for gap in [&mut self.missed, &mut self.generation_loss] {
            let gap = gap.get_or_insert(MissedEvents {
                generation: self.generation,
                first_frame: id,
                last_frame: id,
                count: 0,
            });
            gap.last_frame = id;
            gap.count += 1;
        }
        self.shared.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn packet(
        &mut self,
        p: &Packet,
        activity: Option<&Activity>,
        finding: Option<Finding>,
    ) {
        let i = self.interests;
        let finding = finding.filter(|_| i.findings);
        if !i.metadata && !i.protocols && activity.is_none() && finding.is_none() {
            return;
        }
        // Single producer: no other publisher can take the last slot. Check
        // capacity before copying DNS results or retaining interface metadata.
        if self.shared.queued.load(Ordering::Acquire) >= self.capacity {
            self.missed(p.frame.id);
            return;
        }
        let event = Event {
            version: EVENT_VERSION,
            generation: self.generation,
            missed_before: self.missed,
            frame_id: p.frame.id,
            metadata: i
                .metadata
                .then(|| PacketMetadata::project(p, i.identifiers)),
            protocol: i.protocols.then(|| p.into()),
            session: activity.map(|a| SessionSummary {
                id: p.analysis.session,
                activity: *a,
            }),
            finding,
        };
        self.shared.queued.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(event).is_err() {
            self.shared.queued.fetch_sub(1, Ordering::Release);
            self.missed(p.frame.id);
        } else {
            self.missed = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        flow::Analyzer,
        model::{AnalysisLevel, Frame},
    };

    #[test]
    fn queued_events_retain_generation_and_report_interior_and_trailing_loss() {
        let (tx, rx) = channel(
            Interests {
                metadata: true,
                statistics: true,
                resets: true,
                ..Default::default()
            },
            1,
        );
        let mut analyzer = Analyzer::with_events(8, AnalysisLevel::Capture, tx);
        let push = |analyzer: &mut Analyzer, id| {
            analyzer.process(
                Frame {
                    id,
                    ..Frame::default()
                },
                &[],
            );
        };
        push(&mut analyzer, 1);
        push(&mut analyzer, 2);
        push(&mut analyzer, 5);
        analyzer.reset(8, 5);
        analyzer.reset(8, 5);
        assert_eq!(
            rx.try_reset(),
            Some(Reset {
                version: EVENT_VERSION,
                generation: 2,
                after_frame: 5
            })
        );
        assert!(rx.try_reset().is_none());
        let first = rx.try_recv().unwrap();
        assert_eq!((first.frame_id, first.generation), (1, 0));
        push(&mut analyzer, 8);
        push(&mut analyzer, 10);
        drop(analyzer);
        let event = rx.try_recv().unwrap();
        assert_eq!(
            (event.version, event.generation, event.frame_id),
            (EVENT_VERSION, 2, 8)
        );
        assert_eq!(
            rx.try_generation_loss().unwrap(),
            MissedEvents {
                generation: 0,
                first_frame: 2,
                last_frame: 5,
                count: 2
            }
        );
        assert!(event.missed_before.is_none());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
        assert_eq!(rx.end_reason(), Some(EndReason::Complete));
        assert_eq!(
            rx.trailing_loss(),
            Some(MissedEvents {
                generation: 2,
                first_frame: 10,
                last_frame: 10,
                count: 1
            })
        );
        assert_eq!(rx.try_generation_loss().ok(), rx.trailing_loss());
        assert_eq!(rx.lost_generation_summaries(), 0);
        assert_eq!(rx.dropped(), 3);
        let final_stats = rx.statistics().unwrap();
        assert_eq!(
            (
                final_stats.version,
                final_stats.generation,
                final_stats.total.packets
            ),
            (EVENT_VERSION, 2, 2)
        );
    }

    #[test]
    fn last_statistics_survive_contention_queue_pressure_and_disconnect() {
        let (tx, rx) = channel(
            Interests {
                metadata: true,
                statistics: true,
                ..Default::default()
            },
            1,
        );
        let mut analyzer = Analyzer::with_events(4, AnalysisLevel::Capture, tx);
        analyzer.process(
            Frame {
                id: 1,
                original_len: 45,
                ..Default::default()
            },
            &[],
        );
        analyzer.snapshot(0, 0);
        let reading = rx.shared.latest.lock().unwrap();
        assert_eq!(reading.as_ref().unwrap().total.packets, 1);
        analyzer.process(
            Frame {
                id: 2,
                original_len: 65,
                ..Default::default()
            },
            &[],
        );
        analyzer.snapshot(0, 0);
        drop(analyzer);
        drop(reading);
        assert_eq!(rx.try_recv().unwrap().frame_id, 1);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
        let total = rx.statistics().unwrap().total;
        assert_eq!((total.packets, total.bytes, rx.dropped()), (2, 110, 1));
    }
}

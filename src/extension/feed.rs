use super::{PacketMetadata, ProtocolAnalysis, SessionSummary, Statistics};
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
    pub protocols: bool,
    pub sessions: bool,
    pub findings: bool,
    pub statistics: bool,
}

pub struct Event {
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
}

pub struct Publisher {
    tx: SyncSender<Event>,
    shared: Arc<Shared>,
    capacity: usize,
    interests: Interests,
}

pub struct Subscription {
    rx: Receiver<Event>,
    shared: Arc<Shared>,
}

/// Create one bounded local feed. A full queue discards new events, never
/// captured packets. No consumer code runs on the producer thread.
pub fn channel(interests: Interests, capacity: usize) -> (Publisher, Subscription) {
    let capacity = capacity.clamp(1, 1024);
    let (tx, rx) = mpsc::sync_channel(capacity);
    let shared = Arc::<Shared>::default();
    (
        Publisher {
            tx,
            shared: shared.clone(),
            capacity,
            interests,
        },
        Subscription { rx, shared },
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

    pub(crate) fn finish(&self, s: &Snapshot) {
        let _ = self.shared.final_stats.set(s.into());
    }

    pub(crate) fn snapshot(&self, s: &Snapshot) {
        if self.statistics() {
            if let Ok(mut latest) = self.shared.latest.try_lock() {
                *latest = Some(s.into());
            }
        }
    }

    pub(crate) fn packet(&self, p: &Packet, activity: Option<&Activity>, finding: Option<Finding>) {
        let i = self.interests;
        let finding = finding.filter(|_| i.findings);
        if !i.metadata && !i.protocols && activity.is_none() && finding.is_none() {
            return;
        }
        // Single producer: no other publisher can take the last slot. Check
        // capacity before copying DNS results or retaining interface metadata.
        if self.shared.queued.load(Ordering::Acquire) >= self.capacity {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let event = Event {
            frame_id: p.frame.id,
            metadata: i.metadata.then(|| p.into()),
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
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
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

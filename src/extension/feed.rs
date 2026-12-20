use super::{PacketMetadata, ProtocolAnalysis, SessionSummary, Statistics};
use crate::{
    flow::{Activity, Finding, Snapshot},
    model::Packet,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError},
    Arc, Mutex,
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
        *self.shared.latest.lock().unwrap()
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

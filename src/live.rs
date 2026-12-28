//! Capture pumps → optional ordered recorder → analysis → published pages.
//! Only closed, drained queues end normal shutdown, not the stop request.
mod meter;
mod queue;
mod recorder;
use crate::{
    buffer::{PacketBuffer, Window},
    extension::Publisher,
    flow::{Analyzer, Snapshot, Traffic},
    function::{self, CaptureConfig, KernelStats, OpenDevice},
    model::{AnalysisLevel, Frame, Packet},
    pcap_io::{Playback, Recording},
    spill::{SpillStats, SpillStore, Tail},
};
pub use queue::{FrameSender, Pressure};
use std::{
    io,
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const TOP_ROWS: usize = 256;
pub const MAX_FLOWS: usize = 16_384;
const PUBLISH_INTERVAL: Duration = Duration::from_millis(500);

pub struct Options {
    pub analysis: AnalysisLevel,
    pub capture: CaptureConfig,
    pub capacity: usize,
    pub path: Option<PathBuf>,
    pub rotate_bytes: u64,
    pub rotate_seconds: u64,
    pub spill_dir: Option<PathBuf>,
    /// Do not write a second copy of an eviction already synced by --write.
    pub spill_unsynced_only: bool,
    pub local: Vec<IpAddr>,
}

#[derive(Clone, Default)]
pub struct Status {
    pub running: bool,
    pub stopping: bool,
    pub draining: bool,
    pub syncing: bool,
    /// Wire packets and bytes handed off during the last wall-clock second.
    pub capture_rate: Traffic,
    /// Processing throughput, including recording replay, on the same clock.
    pub analysis_rate: Traffic,
    /// Capture-clock distance from the latest analyzed frame to the input head.
    pub lag_ns: Option<u64>,
    pub received: u64,
    pub analyzed: u64,
    pub capture_queue: Pressure,
    pub analysis_queue: Pressure,
    pub accepted: u64,
    pub written: u64,
    pub synced: u64,
    pub bytes: u64,
    pub files: u64,
    pub spill: SpillStats,
    pub discarded: u64,
    pub recording_only: u64,
    pub cleared: u64,
    pub warning: Option<Arc<str>>,
    pub fatal: Option<Arc<str>>,
    pub recording_error: Option<Arc<str>>,
    pub analysis_error: Option<Arc<str>>,
    pub stats: Arc<Snapshot>,
}

/// Terminal status and rescuable originals must be returned together, even
/// when the recording is incomplete. Only failure to join loses the owner.
#[must_use = "check status.fatal and save unconfirmed frames before dropping the tail"]
pub struct Completion {
    pub status: Status,
    pub spill: Option<SpillStore>,
    pub tail: Tail,
    /// Unconfirmed recording IDs unavailable from RAM or spill. These are
    /// not the same as ordinary live-window evictions or driver drops.
    pub missing: Vec<std::ops::RangeInclusive<u64>>,
}

enum Fault {
    Capture,
    Recording,
    Analysis,
}

struct Publication {
    ring: PacketBuffer,
    status: Status,
    processed: meter::Meter,
    capture: Option<queue::Monitor>,
    analysis: Option<queue::Monitor>,
}

struct Shared {
    published: Mutex<Publication>,
    emergency: Mutex<std::collections::VecDeque<Frame>>,
    stop: AtomicBool,
    shutdown: AtomicBool,
    clear: AtomicBool,
    dashboard: AtomicBool,
    kernel: Vec<(String, Mutex<KernelStats>)>,
}

impl Shared {
    fn fail(&self, fault: Fault, message: String) {
        self.stop.store(true, Ordering::Release);
        let mut p = self.published.lock().expect("capture publication");
        let message: Arc<str> = message.into();
        match fault {
            Fault::Recording => {
                p.status
                    .recording_error
                    .get_or_insert_with(|| message.clone());
            }
            Fault::Analysis => {
                p.status
                    .analysis_error
                    .get_or_insert_with(|| message.clone());
            }
            Fault::Capture => {}
        }
        p.status.fatal.get_or_insert(message);
    }
}

struct Ingest {
    sequence: u64,
    recorder: Option<Recording>,
    spill: Option<SpillStore>,
    spill_failed: bool,
    spill_unsynced_only: bool,
    last_spilled: u64,
    cleared_through: u64,
    discarded: u64,
    evicted: Vec<Arc<Packet>>,
    analyzer: Analyzer,
    local: Vec<IpAddr>,
    shared: Arc<Shared>,
}

impl Ingest {
    fn spill_error(&mut self, err: io::Error) {
        self.spill_failed = true;
        let mut p = self.shared.published.lock().expect("capture publication");
        p.status.warning = Some(format!("spill stopped; check retained files: {err}").into());
    }

    fn accept(
        &mut self,
        frames: &mut Vec<Frame>,
        packets: &mut Vec<Arc<Packet>>,
        pressure: Pressure,
        recording: bool,
    ) {
        for mut frame in frames.drain(..) {
            self.sequence += 1;
            frame.id = self.sequence;
            packets.push(Arc::new(self.analyzer.process(frame, &self.local)));
        }
        let synced = {
            let mut p = self.shared.published.lock().expect("capture publication");
            p.processed
                .record(packets.iter().map(|packet| &packet.frame));
            for packet in packets.drain(..) {
                p.ring.push(packet, &mut self.evicted);
            }
            p.status.analyzed = self.sequence;
            if recording {
                p.status.analysis_queue = pressure;
            } else {
                p.status.received = self.sequence;
                p.status.capture_queue = pressure;
            }
            if self.spill_unsynced_only {
                let synced = p.status.synced;
                p.status.recording_only +=
                    self.evicted.partition_point(|p| p.frame.id <= synced) as u64;
                synced
            } else {
                0
            }
        };
        for old in self.evicted.drain(..) {
            if old.frame.id <= synced {
                continue;
            }
            if let Some(s) = self.spill.as_mut().filter(|_| !self.spill_failed) {
                if let Err(err) = s.push(&old.frame) {
                    self.spill_failed = true;
                    let mut p = self.shared.published.lock().expect("capture publication");
                    p.status.warning =
                        Some(format!("spill disabled after write failure: {err}").into());
                    self.discarded += 1;
                } else {
                    self.last_spilled = old.frame.id;
                }
            } else {
                self.discarded += 1;
            }
        }
    }

    fn flush(&mut self) {
        if let Some(s) = self.spill.as_mut().filter(|_| !self.spill_failed) {
            if let Err(e) = s.flush() {
                self.spill_error(e);
            }
        }
    }

    fn publish(&self, running: bool) {
        // Rankings and graph bins follow the capture clock of analyzed packets,
        // not wall time at replay. Live throughput is sampled independently.
        let full = !running || self.shared.dashboard.load(Ordering::Relaxed);
        let snapshot = Arc::new(self.analyzer.snapshot(0, if full { TOP_ROWS } else { 0 }));
        let mut p = self.shared.published.lock().expect("capture publication");
        if !running {
            if let Some(monitor) = p.capture.take() {
                let Publication {
                    status, processed, ..
                } = &mut *p;
                monitor.sample(status, processed);
            }
            if let Some(monitor) = p.analysis.take() {
                let Publication {
                    status, processed, ..
                } = &mut *p;
                monitor.sample(status, processed);
            }
        }
        let status = &mut p.status;
        status.running = running;
        status.draining = false;
        let previous = std::mem::replace(&mut status.stats, snapshot);
        status.discarded = self.discarded;
        if let Some(w) = &self.recorder {
            recorder::counters(status, w);
        }
        if let Some(s) = &self.spill {
            status.spill = s.stats();
        }
        drop(p);
        drop(previous);
    }

    fn clear(&mut self) {
        self.cleared_through = self.sequence;
        self.analyzer.reset(MAX_FLOWS, self.sequence);
        self.analyzer.publish_progress();
        let empty = Arc::default();
        let mut p = self.shared.published.lock().expect("capture publication");
        let removed = p.ring.clear();
        p.status.cleared += removed.len() as u64;
        let previous = std::mem::replace(&mut p.status.stats, empty);
        // A refresh must see either the pending barrier or the cleared state.
        self.shared.clear.store(false, Ordering::Release);
        drop(p);
        drop((removed, previous));
    }

    fn drain(&mut self, rx: queue::Receiver, mut playback: Option<Playback>) {
        let mut frames = Vec::with_capacity(queue::BATCH);
        let mut packets = Vec::with_capacity(queue::BATCH);
        let mut last_flush = Instant::now();
        let mut last_publish = last_flush;
        let mut dashboard = false;
        let mut recorded = None;
        let mut pressure = Pressure::default();
        loop {
            if recorded.is_none() {
                let Some(delivery) = rx.receive(&mut frames) else {
                    break;
                };
                pressure = delivery.pressure;
                recorded = delivery.recorded;
            }
            // During an external shutdown the recorder remains responsible for
            // all acquired originals, including failed writes in its rescue tail.
            // Consume handoffs to unblock it, but skip potentially long disk replay.
            if playback.is_some() && self.shared.shutdown.load(Ordering::Acquire) {
                recorded = None;
                frames.clear();
                continue;
            }
            if let Some(span) = &mut recorded {
                let reader = playback.as_mut().expect("recorded handoff");
                let mut bytes = 0;
                while frames.len() < queue::BATCH && bytes < queue::BATCH_BYTES {
                    match reader.next(span) {
                        Ok(frame) => {
                            bytes += queue::cost(&frame);
                            frames.push(frame);
                        }
                        Err(err) => {
                            self.shared.fail(
                                Fault::Analysis,
                                format!("cannot replay recorded packets for analysis: {err}"),
                            );
                            self.flush();
                            return;
                        }
                    }
                    if span.start == span.end {
                        recorded = None;
                        break;
                    }
                }
            }
            if self.shared.clear.load(Ordering::Acquire) {
                self.clear();
            }
            if !frames.is_empty() {
                self.accept(&mut frames, &mut packets, pressure, playback.is_some());
            }
            if last_flush.elapsed() >= Duration::from_secs(1) {
                self.flush();
                last_flush = Instant::now();
            }
            let interested = self.shared.dashboard.load(Ordering::Relaxed);
            if (interested && !dashboard) || last_publish.elapsed() >= PUBLISH_INTERVAL {
                self.publish(true);
                last_publish = Instant::now();
            }
            dashboard = interested;
        }
        self.flush();
    }

    fn run(&mut self, inputs: Vec<OpenDevice>) {
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let shared = Arc::clone(&self.shared);
        let mut recorder = self.recorder.take();
        thread::scope(|scope| {
            let _guard = StopOnDrop(&shared.stop);
            let (tx, rx) = queue::channel(queue::BUDGET);
            shared.published.lock().unwrap().capture = Some(rx.monitor(Some(self.sequence)));
            let playback = recorder.as_ref().map(Recording::playback);
            let rx = if let Some(writer) = recorder.as_mut() {
                let (output, analysis) = queue::channel(queue::BUDGET);
                shared.published.lock().unwrap().analysis = Some(analysis.monitor(None));
                let state = &shared;
                let local = if self.analyzer.level() == AnalysisLevel::Capture {
                    Vec::new()
                } else {
                    self.local.clone()
                };
                let sequence = self.sequence;
                let result = thread::Builder::new()
                    .name("pktbite-record".into())
                    .spawn_scoped(scope, move || {
                        recorder::run(state, writer, rx, output, &local, sequence)
                    });
                if let Err(e) = result {
                    shared.fail(Fault::Recording, format!("start recording worker: {e}"));
                    return;
                }
                analysis
            } else {
                rx
            };
            for (index, input) in inputs.into_iter().enumerate() {
                let output = tx.clone();
                let state = &shared;
                let name = input.iface;
                let result = thread::Builder::new()
                    .name(format!("capture-{name}"))
                    .spawn_scoped(scope, move || {
                        let _guard = StopOnDrop(&state.stop);
                        if let Err(e) = (input.pump)(&state.stop, output, &state.kernel[index].1) {
                            state.fail(Fault::Capture, format!("{name}: {e}"));
                        }
                    });
                if let Err(e) = result {
                    shared.fail(Fault::Capture, format!("start capture worker: {e}"));
                    break;
                }
            }
            drop(tx);
            self.drain(rx, playback);
        });
        self.recorder = recorder;
        if let Some(spill) = &mut self.spill {
            if let Err(err) = spill.finish_segment() {
                self.spill_error(err);
            }
        }
        if self.shared.clear.load(Ordering::Acquire) {
            self.clear();
        }
        self.publish(false);
    }
}

fn local_addresses(options: &Options) -> Vec<IpAddr> {
    let mut local = options.local.clone();
    for d in &options.capture.devices {
        local.extend(&d.addresses);
    }
    local.sort_unstable();
    local.dedup();
    local
}

fn refreshed_capture(
    config: &CaptureConfig,
    available: &[function::Device],
) -> io::Result<CaptureConfig> {
    let mut updated = config.clone();
    for device in &mut updated.devices {
        let current = available
            .iter()
            .find(|d| d.name == device.name)
            .ok_or_else(|| {
                io::Error::other(format!("interface '{}' no longer available", device.name))
            })?;
        device.addresses.clone_from(&current.addresses);
    }
    Ok(updated)
}

pub struct Session {
    options: Options,
    links: Vec<(Arc<str>, u32)>,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<Box<Ingest>>>,
    idle: Option<Box<Ingest>>,
}

impl Session {
    pub fn start(options: Options) -> io::Result<Self> {
        let inputs = function::open(&options.capture)?;
        Self::from_inputs(options, inputs, None)
    }

    pub fn start_with_events(options: Options, events: Publisher) -> io::Result<Self> {
        let inputs = function::open(&options.capture)?;
        Self::from_inputs(options, inputs, Some(events))
    }

    fn from_inputs(
        options: Options,
        inputs: Vec<OpenDevice>,
        events: Option<Publisher>,
    ) -> io::Result<Self> {
        let links: Vec<_> = inputs
            .iter()
            .map(|i| (i.iface.clone(), i.linktype))
            .collect();
        let recorder = options
            .path
            .as_deref()
            .map(|path| {
                Recording::with_snaplen(
                    path,
                    &links,
                    options.rotate_bytes,
                    options.rotate_seconds,
                    options.capture.snaplen as u32,
                )
            })
            .transpose()?;
        let shared = Arc::new(Shared {
            published: Mutex::new(Publication {
                ring: PacketBuffer::new(options.capacity),
                status: Status::default(),
                processed: meter::Meter::new(0),
                capture: None,
                analysis: None,
            }),
            emergency: Mutex::default(),
            stop: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            clear: AtomicBool::new(false),
            dashboard: AtomicBool::new(false),
            kernel: links
                .iter()
                .map(|(name, _)| (name.to_string(), Mutex::new(KernelStats::default())))
                .collect(),
        });
        let local = local_addresses(&options);
        let idle = Some(Box::new(Ingest {
            sequence: 0,
            recorder,
            spill: options.spill_dir.clone().map(SpillStore::new),
            spill_failed: false,
            spill_unsynced_only: options.spill_unsynced_only && options.spill_dir.is_some(),
            last_spilled: 0,
            cleared_through: 0,
            discarded: 0,
            evicted: Vec::new(),
            analyzer: Analyzer::configured(MAX_FLOWS, options.analysis, events),
            local,
            shared: shared.clone(),
        }));
        let mut session = Self {
            options,
            links,
            shared,
            worker: None,
            idle,
        };
        session.launch(inputs)?;
        Ok(session)
    }

    fn launch(&mut self, inputs: Vec<OpenDevice>) -> io::Result<()> {
        self.launch_on(thread::Builder::new().name("pktbite-ingest".into()), inputs)
    }

    fn launch_on(&mut self, builder: thread::Builder, inputs: Vec<OpenDevice>) -> io::Result<()> {
        let owner = self
            .idle
            .as_ref()
            .ok_or_else(|| io::Error::other("capture owner unavailable"))?;
        // Spawn consumes its closure even on failure. Keep the recording, spill
        // and analyzer here until the OS has actually created the new worker.
        let (send, receive) = mpsc::sync_channel::<Box<Ingest>>(1);
        let worker = builder.spawn(move || {
            let mut ingest = receive.recv().expect("session startup handoff");
            ingest.run(inputs);
            ingest
        })?;
        self.shared.stop.store(false, Ordering::Release);
        owner.publish(true);
        send.send(self.idle.take().unwrap())
            .expect("worker waiting for ingest");
        self.worker = Some(worker);
        Ok(())
    }

    pub fn level(&self) -> AnalysisLevel {
        self.options.analysis
    }

    pub fn dashboard(&self, visible: bool) {
        self.shared.dashboard.store(visible, Ordering::Relaxed);
    }

    pub fn refresh(&self, window: Option<&mut Window>) -> Status {
        let p = self.shared.published.lock().expect("capture publication");
        let mut status = p.status.clone();
        status.stopping = status.running && self.shared.stop.load(Ordering::Acquire);
        if let Some(monitor) = &p.capture {
            monitor.sample(&mut status, &p.processed);
        } else {
            status.capture_rate = Traffic::default();
        }
        if let Some(monitor) = &p.analysis {
            monitor.sample(&mut status, &p.processed);
        }
        status.analysis_rate = p.processed.rate();
        if self.shared.clear.load(Ordering::Acquire) {
            drop(p);
            status.stats = Arc::default();
            if let Some(window) = window {
                *window = Window::default();
            }
            return status;
        }
        if let Some(window) = window {
            let current = &p.ring.window;
            if window.last_id() != current.last_id() || window.first_id() != current.first_id() {
                let next = current.clone();
                drop(p);
                *window = next;
            }
        }
        status
    }

    pub fn kernel(&self) -> Vec<(String, KernelStats)> {
        self.shared
            .kernel
            .iter()
            .map(|(name, stats)| (name.clone(), stats.lock().expect("kernel stats").clone()))
            .collect()
    }

    pub fn clear(&mut self) {
        if let Some(ingest) = &mut self.idle {
            ingest.clear();
        } else {
            self.shared.clear.store(true, Ordering::Release);
        }
    }

    /// Request an ordered stop without waiting for disk replay or sync.
    /// Call `reap` from the UI tick or `stop` to wait for completion.
    pub fn request_stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
    }

    /// Terminal shutdown: retain and sync originals before spending time on
    /// optional recorded analysis. Unlike a normal stop this cannot be restarted.
    pub fn request_shutdown(&self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.request_stop();
    }

    pub fn stop(&mut self) -> io::Result<()> {
        self.request_stop();
        if let Some(worker) = self.worker.take() {
            let mut owner = worker
                .join()
                .map_err(|_| io::Error::other("capture worker panicked"))?;
            // A clear can arrive after the last receive, even after the worker
            // has exited but before the UI has reaped it. Never carry it over.
            if self.shared.clear.load(Ordering::Acquire) {
                owner.clear();
            }
            self.idle = Some(owner);
        }
        Ok(())
    }

    pub fn restart(&mut self) -> io::Result<()> {
        if self.shared.shutdown.load(Ordering::Acquire)
            || self.idle.is_none() && self.worker.is_none()
        {
            return Err(io::Error::other("session closed"));
        }
        self.stop()?;
        if let Some(error) = self.refresh(None).fatal {
            return Err(io::Error::other(error.to_string()));
        }
        let capture = refreshed_capture(&self.options.capture, &function::list_devices()?)?;
        let inputs = function::open(&capture)?;
        if !inputs
            .iter()
            .map(|s| (&s.iface, s.linktype))
            .eq(self.links.iter().map(|(name, link)| (name, *link)))
        {
            return Err(io::Error::other(
                "interface or LINKTYPE changed; start a new recording",
            ));
        }
        self.options.capture = capture;
        self.idle.as_mut().expect("stopped owner").local = local_addresses(&self.options);
        self.launch(inputs)
    }

    /// Reap a requested stop or unexpected worker exit without waiting.
    pub fn reap(&mut self) -> io::Result<()> {
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            self.stop()?;
        }
        Ok(())
    }

    pub fn finish(&mut self) -> io::Result<Completion> {
        self.stop()?;
        let mut owner = self
            .idle
            .take()
            .ok_or_else(|| io::Error::other("capture owner unavailable"))?;
        if let Some(w) = &mut owner.recorder {
            if let Err(err) = w.finish() {
                self.shared.fail(
                    Fault::Recording,
                    format!("recording failed; capture may be incomplete: {err}"),
                );
            }
        }
        if let Some(spill) = &mut owner.spill {
            if let Err(err) = spill.finish_segment() {
                owner.spill_error(err);
            }
        }
        owner.publish(false);
        let mut window = Window::default();
        let status = self.refresh(Some(&mut window));
        let reason = if status.fatal.is_some() {
            crate::extension::EndReason::Failed
        } else if status.analyzed < status.received {
            crate::extension::EndReason::Partial
        } else {
            crate::extension::EndReason::Complete
        };
        owner.analyzer.finish_events(Some(&status.stats), reason);
        let emergency = std::mem::take(&mut *self.shared.emergency.lock().unwrap());
        let confirmed = status.synced.max(owner.cleared_through);
        let (tail, missing) = if owner.recorder.is_some() {
            Tail::with_spill(
                window,
                emergency,
                confirmed,
                owner.last_spilled,
                status.spill,
                status.received,
            )
        } else {
            (Tail::from(window), Vec::new())
        };
        Ok(Completion {
            status,
            tail,
            missing,
            spill: owner.spill.take(),
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Normal callers explicitly finish and surface errors. During unwinding,
        // still stop producers and let the ingest owner drain every queued frame.
        if self.worker.is_some() || self.idle.is_some() {
            if let Err(err) = self.finish() {
                use std::io::Write;
                let _ = writeln!(io::stderr().lock(), "capture cleanup: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests;

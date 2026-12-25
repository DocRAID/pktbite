//! Capture pumps → optional ordered recorder → analysis → published pages.
//! Only closed, drained queues end normal shutdown, not the stop request.
mod queue;
mod recorder;
use crate::{
    buffer::{PacketBuffer, Window},
    extension::Publisher,
    flow::{Analyzer, Snapshot},
    function::{self, CaptureConfig, KernelStats, OpenDevice},
    model::{AnalysisLevel, Frame, Packet},
    pcap_io::{Playback, Recording},
    spill::{SpillStats, SpillStore},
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    pub local: Vec<IpAddr>,
}

#[derive(Clone, Default)]
pub struct Status {
    pub running: bool,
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
    pub cleared: u64,
    pub warning: Option<Arc<str>>,
    pub fatal: Option<Arc<str>>,
    pub stats: Arc<Snapshot>,
}

struct Publication {
    ring: PacketBuffer,
    status: Status,
}

struct Shared {
    published: Mutex<Publication>,
    stop: AtomicBool,
    clear: AtomicBool,
    dashboard: AtomicBool,
    kernel: Vec<(String, Mutex<KernelStats>)>,
}

impl Shared {
    fn fail(&self, message: String) {
        self.stop.store(true, Ordering::Release);
        let mut p = self.published.lock().expect("capture publication");
        p.status.fatal.get_or_insert_with(|| message.into());
    }
}

struct Ingest {
    sequence: u64,
    recorder: Option<Recording>,
    spill: Option<SpillStore>,
    spill_failed: bool,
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
        {
            let mut p = self.shared.published.lock().expect("capture publication");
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
        }
        for old in self.evicted.drain(..) {
            if let Some(s) = self.spill.as_mut().filter(|_| !self.spill_failed) {
                if let Err(err) = s.push(&old.frame) {
                    self.spill_failed = true;
                    let mut p = self.shared.published.lock().expect("capture publication");
                    p.status.warning =
                        Some(format!("spill disabled after write failure: {err}").into());
                    self.discarded += 1;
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let full = !running || self.shared.dashboard.load(Ordering::Relaxed);
        let snapshot = Arc::new(self.analyzer.snapshot(now, if full { TOP_ROWS } else { 0 }));
        let mut p = self.shared.published.lock().expect("capture publication");
        let status = &mut p.status;
        status.running = running;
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
                            self.shared.fail(format!(
                                "cannot replay recorded packets for analysis: {err}"
                            ));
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
            let playback = recorder.as_ref().map(Recording::playback);
            let rx = if let Some(writer) = recorder.as_mut() {
                let (output, analysis) = queue::channel(queue::BUDGET);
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
                    shared.fail(format!("start recording worker: {e}"));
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
                            state.fail(format!("{name}: {e}"));
                        }
                    });
                if let Err(e) = result {
                    shared.fail(format!("start capture worker: {e}"));
                    break;
                }
            }
            drop(tx);
            self.drain(rx, playback);
        });
        self.recorder = recorder;
        if self.shared.clear.load(Ordering::Acquire) {
            self.clear();
        }
        self.publish(false);
    }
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
            }),
            stop: AtomicBool::new(false),
            clear: AtomicBool::new(false),
            dashboard: AtomicBool::new(false),
            kernel: links
                .iter()
                .map(|(name, _)| (name.to_string(), Mutex::new(KernelStats::default())))
                .collect(),
        });
        let mut local = options.local.clone();
        for d in &options.capture.devices {
            local.extend(&d.addresses);
        }
        local.sort_unstable();
        local.dedup();
        let idle = Some(Box::new(Ingest {
            sequence: 0,
            recorder,
            spill: options.spill_dir.clone().map(SpillStore::new),
            spill_failed: false,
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

    pub fn stop(&mut self) -> io::Result<()> {
        self.shared.stop.store(true, Ordering::Release);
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
        self.stop()?;
        if let Some(error) = self.refresh(None).fatal {
            return Err(io::Error::other(error.to_string()));
        }
        let inputs = function::open(&self.options.capture)?;
        if !inputs
            .iter()
            .map(|s| (&s.iface, s.linktype))
            .eq(self.links.iter().map(|(name, link)| (name, *link)))
        {
            return Err(io::Error::other(
                "interface or LINKTYPE changed; start a new recording",
            ));
        }
        self.launch(inputs)
    }

    /// Reap an unexpected worker exit even when no key has been pressed.
    pub fn reap(&mut self) -> io::Result<()> {
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            self.stop()?;
        }
        Ok(())
    }

    pub fn finish(&mut self) -> io::Result<Option<SpillStore>> {
        self.stop()?;
        let mut owner = self
            .idle
            .take()
            .ok_or_else(|| io::Error::other("capture owner unavailable"))?;
        if let Some(w) = &mut owner.recorder {
            if let Err(err) = w.finish() {
                self.shared.fail(format!(
                    "recording failed; capture may be incomplete: {err}"
                ));
            }
        }
        if let Some(spill) = &mut owner.spill {
            if let Err(err) = spill.finish_segment() {
                owner.spill_error(err);
            }
        }
        owner.publish(false);
        let stats = self
            .shared
            .published
            .lock()
            .expect("capture publication")
            .status
            .stats
            .clone();
        owner.analyzer.finish_events(Some(&stats));
        Ok(owner.spill.take())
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

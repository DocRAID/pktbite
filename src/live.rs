//! A single ingest owner orders, records and analyzes frames. Capture workers
//! own libpcap; the terminal only borrows short-lived immutable snapshots.
use crate::{
    buffer::{PacketBuffer, Window},
    flow::{Analyzer, Snapshot},
    function::{self, CaptureConfig, KernelStats, OpenDevice},
    model::{Frame, Packet},
    parse,
    pcap_io::Recording,
    spill::{SpillStats, SpillStore},
};
use std::{
    io,
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const TOP_ROWS: usize = 256;
pub const MAX_FLOWS: usize = 16_384;
const PUBLISH_INTERVAL: Duration = Duration::from_millis(500);

pub struct Options {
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
    record_failed: bool,
    spill: Option<SpillStore>,
    spill_failed: bool,
    discarded: u64,
    evicted: Vec<Arc<Packet>>,
    analyzer: Analyzer,
    local: Vec<IpAddr>,
    shared: Arc<Shared>,
}

impl Ingest {
    fn record_error(&mut self, err: io::Error) {
        self.record_failed = true;
        self.shared.fail(format!(
            "recording failed; capture may be incomplete: {err}"
        ));
    }

    fn spill_error(&mut self, err: io::Error) {
        self.spill_failed = true;
        let mut p = self.shared.published.lock().expect("capture publication");
        p.status.warning = Some(format!("spill stopped; check retained files: {err}").into());
    }

    fn accept(&mut self, mut frame: Frame) {
        self.sequence += 1;
        frame.id = self.sequence;
        let mut packet = parse::decode(frame);
        function::infer_direction(&mut packet, &self.local);
        if !self.record_failed {
            if let Some(w) = &mut self.recorder {
                if let Err(e) = w.write(&packet.frame) {
                    self.record_error(e);
                }
            }
        }
        self.analyzer.observe(&mut packet);
        let packet = Arc::new(packet);
        {
            let mut p = self.shared.published.lock().expect("capture publication");
            p.ring.push(packet, &mut self.evicted);
            p.status.received = self.sequence;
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

    fn flush(&mut self, sync: bool) {
        if let Some(w) = self.recorder.as_mut().filter(|w| {
            !self.record_failed && w.count() > if sync { w.synced() } else { w.written() }
        }) {
            let result = if sync { w.checkpoint() } else { w.flush() };
            if let Err(e) = result {
                self.record_error(e);
            }
        }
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
        let snapshot = Arc::new(self.analyzer.snapshot(now, TOP_ROWS));
        let mut p = self.shared.published.lock().expect("capture publication");
        let status = &mut p.status;
        status.running = running;
        status.stats = snapshot;
        status.discarded = self.discarded;
        if let Some(w) = &self.recorder {
            status.accepted = w.count();
            status.written = w.written();
            status.synced = w.synced();
            status.files = w.files();
            status.bytes = w.written_bytes();
        }
        if let Some(s) = &self.spill {
            status.spill = s.stats();
        }
    }

    fn clear(&mut self) {
        self.analyzer = Analyzer::new(MAX_FLOWS);
        let mut p = self.shared.published.lock().expect("capture publication");
        p.status.cleared += p.ring.window.len() as u64;
        p.ring.clear();
        p.status.stats = Arc::new(Snapshot::default());
    }

    fn drain(&mut self, rx: Receiver<Frame>) {
        let mut last_flush = Instant::now();
        let mut last_sync = last_flush;
        let mut last_publish = last_flush;
        loop {
            if self.shared.clear.swap(false, Ordering::AcqRel) {
                self.clear();
            }
            // Do not break on the stop flag. Only disconnection proves that no
            // worker can still be sending its final packet to this bounded queue.
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(frame) => self.accept(frame),
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if last_flush.elapsed() >= Duration::from_secs(1) {
                let sync = last_sync.elapsed() >= Duration::from_secs(5);
                self.flush(sync);
                last_flush = Instant::now();
                if sync {
                    last_sync = last_flush;
                }
            }
            if last_publish.elapsed() >= PUBLISH_INTERVAL {
                self.publish(true);
                last_publish = Instant::now();
            }
        }
        self.flush(true);
    }

    fn run(&mut self, inputs: Vec<OpenDevice>, queue_len: usize) {
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let shared = Arc::clone(&self.shared);
        thread::scope(|scope| {
            let _guard = StopOnDrop(&shared.stop);
            let (tx, rx) = mpsc::sync_channel(queue_len);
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
            self.drain(rx);
        });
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
        Self::from_inputs(options, inputs)
    }

    fn from_inputs(options: Options, inputs: Vec<OpenDevice>) -> io::Result<Self> {
        let links: Vec<_> = inputs
            .iter()
            .map(|i| (i.iface.clone(), i.linktype))
            .collect();
        let recorder = options
            .path
            .as_deref()
            .map(|path| {
                Recording::create(path, &links, options.rotate_bytes, options.rotate_seconds)
            })
            .transpose()?;
        let shared = Arc::new(Shared {
            published: Mutex::new(Publication {
                ring: PacketBuffer::new(options.capacity),
                status: Status::default(),
            }),
            stop: AtomicBool::new(false),
            clear: AtomicBool::new(false),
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
            record_failed: false,
            spill: options.spill_dir.clone().map(SpillStore::new),
            spill_failed: false,
            discarded: 0,
            evicted: Vec::new(),
            analyzer: Analyzer::new(MAX_FLOWS),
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
        let capacity =
            ((64 * 1024 * 1024) / self.options.capture.snaplen.max(1) as usize).clamp(1, 4096);
        let mut ingest = self
            .idle
            .take()
            .ok_or_else(|| io::Error::other("capture owner unavailable"))?;
        self.shared.stop.store(false, Ordering::Release);
        ingest.publish(true);
        let result = thread::Builder::new()
            .name("pktbite-ingest".into())
            .spawn(move || {
                ingest.run(inputs, capacity);
                ingest
            });
        match result {
            Ok(worker) => {
                self.worker = Some(worker);
                Ok(())
            }
            Err(e) => {
                self.shared.fail(format!("start ingest: {e}"));
                self.shared.published.lock().unwrap().status.running = false;
                Err(e)
            }
        }
    }

    pub fn refresh(&self, window: Option<&mut Window>) -> Status {
        let p = self.shared.published.lock().expect("capture publication");
        if let Some(window) = window {
            window.sync_from(&p.ring.window);
        }
        p.status.clone()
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
            self.idle = Some(
                worker
                    .join()
                    .map_err(|_| io::Error::other("capture worker panicked"))?,
            );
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
                owner.record_error(err);
            }
        }
        if let Some(spill) = &mut owner.spill {
            if let Err(err) = spill.finish_segment() {
                owner.spill_error(err);
            }
        }
        owner.publish(false);
        Ok(owner.spill.take())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Normal callers explicitly finish and surface errors. During unwinding,
        // still stop producers and let the ingest owner drain every queued frame.
        if self.worker.is_some() || self.idle.is_some() {
            if let Err(err) = self.finish() {
                eprintln!("capture cleanup: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests;

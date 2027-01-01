use crate::{Query, telemetry::Ledger};
use pktbite::{
    buffer::{DEFAULT_BUFFER_CAPACITY, Window},
    function::{self, CaptureConfig, Device},
    live::{Options, Session, Status},
    model::{AnalysisLevel, Packet},
    offline::Offline,
    spill::{SpillStore, Tail},
    stream::{StreamBuilder, StreamView},
};
use std::{
    cmp::Reverse,
    collections::VecDeque,
    fs, io,
    ops::Range,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const PAGE_SIZE: usize = 4096;
const PAGE_BYTES: usize = 32 * 1024 * 1024;
const REFRESH: Duration = Duration::from_millis(150);
// Collect new frame IDs independently of the slower UI mailbox.
const SAMPLE: Duration = Duration::from_millis(25);
const QUANTUM: Duration = Duration::from_millis(8);
const TIME_BLOCK: u64 = 1024;
const LEVEL: AnalysisLevel = AnalysisLevel::Deep;

pub enum Command {
    Open(PathBuf),
    Devices,
    StartLive {
        device: String,
        bpf: String,
    },
    Stop,
    Shutdown,
    /// Replace the active query. Open/StartLive retain it, including scopes.
    Filter(Query),
    Page(u64),
    Previous,
    Jump(u64),
    SeekTime(u64),
    CancelFollow,
    FollowStream {
        generation: u64,
        packet: Arc<Packet>,
        request: u64,
    },
    SaveRecovery(PathBuf),
}

pub enum Event {
    Snapshot(Snapshot),
    Devices(Vec<Device>),
    Error(String),
    RecoverySaved(PathBuf),
    Stream {
        generation: u64,
        request: u64,
        result: Result<StreamView, String>,
    },
    Closed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Source {
    #[default]
    Empty,
    Offline(PathBuf),
    Live(String),
}

#[derive(Default)]
pub struct Snapshot {
    pub source: Source,
    /// Advances on each successful source open/start, even when reopening the same source.
    pub generation: u64,
    /// Exactly the query used for this snapshot, including during an offline rescan.
    /// A changed query replaces the old page before any new matches are published.
    pub query: Query,
    pub packets: Vec<Arc<Packet>>,
    pub ledger: Arc<Ledger>,
    /// Raw frame reached by the last explicit jump or time seek.
    pub landed: Option<u64>,
    pub offset: u64,
    pub total: u64,
    pub matched: u64,
    pub bytes: u64,
    pub kernel: function::KernelStats,
    pub rate: Option<pktbite::flow::Traffic>,
    pub lag_ns: Option<u64>,
    pub discarded: u64,
    pub time_range: Option<(u64, u64)>,
    pub timeline: crate::timeline::Histogram,
    pub running: bool,
    /// Offline indexing, filtering, or time navigation has work outstanding.
    /// While true, `matched` can be a lower bound.
    pub indexing: bool,
    pub progress: u64,
    pub warning: Option<String>,
    pub recovery_pending: bool,
}

impl Snapshot {
    pub fn drop_percent(&self) -> Option<f64> {
        // Linux libpcap counts packets dropped by the kernel in ps_recv, not NIC losses.
        let k = &self.kernel;
        (k.available && k.received > 0 && k.dropped <= k.received)
            .then(|| k.dropped as f64 * 100. / k.received as f64)
    }
}

#[derive(Default)]
struct Mailbox {
    latest: Option<Snapshot>,
    stream: Option<Event>,
    notices: VecDeque<Event>,
}

type Updates = Arc<Mutex<Mailbox>>;

pub struct Capture {
    commands: Sender<Command>,
    updates: Updates,
    abandoned: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Capture {
    pub fn new() -> io::Result<Self> {
        let (commands, receive) = mpsc::channel();
        let updates = Updates::default();
        let abandoned = Arc::new(AtomicBool::new(false));
        let worker = Worker {
            updates: updates.clone(),
            ..Worker::default()
        };
        let dropped = abandoned.clone();
        let worker = thread::Builder::new()
            .name("pktbite-gui-capture".into())
            .spawn(move || worker.run(receive, dropped))?;
        Ok(Self {
            commands,
            updates,
            abandoned,
            worker: Some(worker),
        })
    }

    pub fn send(&self, command: Command) -> io::Result<()> {
        self.commands
            .send(command)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "capture worker is closed"))
    }

    pub fn try_recv(&self) -> Option<Event> {
        let mut updates = self.updates.try_lock().ok()?;
        if !matches!(updates.notices.front(), Some(Event::Closed)) {
            if let Some(event) = updates.notices.pop_front() {
                return Some(event);
            }
        }
        updates
            .latest
            .take()
            .map(Event::Snapshot)
            .or_else(|| updates.stream.take())
            .or_else(|| updates.notices.pop_front())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // Explicit Shutdown is asynchronous. A UI teardown must still drain if it skipped it.
        self.abandoned.store(true, Ordering::Release);
        let _ = self.commands.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                eprintln!("capture worker panicked during shutdown");
            }
        }
    }
}

#[derive(Default)]
enum Engine {
    #[default]
    Empty,
    File(Box<FileState>),
    Live(Box<LiveState>),
}

#[derive(Default)]
struct Worker {
    engine: Engine,
    source: Source,
    generation: u64,
    filter: Query,
    updates: Updates,
    rescue: Option<Tail>,
    follow: Option<Follow>,
    shutting_down: bool,
}

impl Worker {
    fn emit(&self, event: Event) {
        let old = {
            let mut updates = self.updates.lock().unwrap();
            match event {
                Event::Snapshot(snapshot) => updates.latest.replace(snapshot).map(Event::Snapshot),
                stream @ Event::Stream { .. } => updates.stream.replace(stream),
                notice => {
                    updates.notices.push_back(notice);
                    None
                }
            }
        };
        drop(old);
    }

    fn error(&self, error: impl std::fmt::Display) {
        self.emit(Event::Error(error.to_string()));
    }

    fn run(mut self, commands: Receiver<Command>, abandoned: Arc<AtomicBool>) {
        let mut last_publish = Instant::now();
        loop {
            if abandoned.load(Ordering::Acquire) {
                break;
            }
            let working = self.follow.is_some()
                || matches!(&self.engine, Engine::File(file) if file.working());
            let live = matches!(&self.engine, Engine::Live(live) if live.session.is_some());
            let command = if working {
                match commands.try_recv() {
                    Ok(command) => Some(command),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Disconnected) => break,
                }
            } else if live {
                match commands
                    .recv_timeout(SAMPLE.min(REFRESH.saturating_sub(last_publish.elapsed())))
                {
                    Ok(command) => Some(command),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            } else {
                let Ok(command) = commands.recv() else { break };
                Some(command)
            };
            if abandoned.load(Ordering::Acquire) {
                break;
            }
            if let Some(command) = command {
                self.command(command);
                self.publish(false);
                last_publish = Instant::now();
                if self.shutting_down && self.rescue.is_none() {
                    self.emit(Event::Closed);
                    return;
                }
            } else if live && last_publish.elapsed() >= REFRESH {
                self.publish(true);
                last_publish = Instant::now();
            } else if let Engine::Live(live) = &mut self.engine
                && let Some(session) = &live.session
            {
                session.refresh(Some(&mut live.window));
                live.observe(&self.filter);
            }
            if let Engine::File(file) = &mut self.engine {
                if file.working() {
                    if let Err(error) = file.work(&self.filter) {
                        file.fail(error.to_string());
                        self.error(error);
                        self.publish(false);
                        last_publish = Instant::now();
                    } else if !file.working() || last_publish.elapsed() >= REFRESH {
                        self.publish(false);
                        last_publish = Instant::now();
                    }
                }
            }
            self.continue_follow();
        }
        self.stop_live(true);
        if let Some(tail) = self.rescue {
            let mut store = SpillStore::new(std::env::temp_dir());
            match store.preserve_tail(&tail) {
                Ok(path) => eprintln!("Recovered live capture: {}", path.display()),
                Err(error) => eprintln!("Could not rescue {} live frames: {error}", tail.len()),
            }
        }
    }

    fn command(&mut self, command: Command) {
        if self.shutting_down && !matches!(command, Command::SaveRecovery(_) | Command::Shutdown) {
            return;
        }
        match command {
            Command::Devices => match function::list_devices() {
                Ok(devices) => self.emit(Event::Devices(devices)),
                Err(error) => self.error(format!("List capture devices: {error}")),
            },
            Command::Open(path) => {
                if self.rescue.is_some() {
                    self.error("Save the pending capture recovery before changing sources");
                    return;
                }
                let file = fs::metadata(&path).and_then(|meta| {
                    if !meta.is_file() {
                        return Err(io::Error::other("capture source is not a regular file"));
                    }
                    Offline::open(&path, Vec::new(), LEVEL)
                });
                match file {
                    Ok(file) => {
                        self.stop_live(false);
                        if self.rescue.is_none() {
                            self.replace(
                                Source::Offline(path),
                                Engine::File(Box::new(FileState::new(file))),
                            );
                        }
                    }
                    Err(error) => self.error(format!("Open {}: {error}", path.display())),
                }
            }
            Command::StartLive { device, bpf } => {
                if self.rescue.is_some() {
                    self.error("Save the pending capture recovery before changing sources");
                    return;
                }
                let result = function::list_devices().and_then(|devices| {
                    devices
                        .into_iter()
                        .find(|d| d.name == device)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("capture device {device} is no longer available"),
                            )
                        })
                });
                let device_config = match result {
                    Ok(config) => config,
                    Err(error) => {
                        self.error(error);
                        return;
                    }
                };
                self.stop_live(false);
                if self.rescue.is_some() {
                    return;
                }
                let options = Options {
                    analysis: LEVEL,
                    capture: CaptureConfig {
                        devices: vec![device_config],
                        filter: bpf,
                        snaplen: 262_144,
                        kernel_buffer: 4_194_304,
                        promisc: false,
                    },
                    capacity: DEFAULT_BUFFER_CAPACITY,
                    path: None,
                    rotate_bytes: 0,
                    rotate_seconds: 0,
                    spill_dir: None,
                    spill_unsynced_only: false,
                    local: Vec::new(),
                };
                match Session::start(options) {
                    Ok(session) => self.replace(
                        Source::Live(device),
                        Engine::Live(Box::new(LiveState {
                            session: Some(session),
                            ..LiveState::default()
                        })),
                    ),
                    Err(error) => self.error(format!("Start capture on {device}: {error}")),
                }
            }
            Command::Stop => self.stop_live(false),
            Command::CancelFollow => self.follow = None,
            Command::Shutdown => {
                self.follow = None;
                self.stop_live(true);
                self.shutting_down = true;
            }
            Command::FollowStream {
                generation,
                packet,
                request,
            } => {
                if generation == self.generation {
                    self.follow = None;
                    match Follow::new(generation, request, packet, &self.engine) {
                        Ok(follow) => self.follow = Some(follow),
                        Err(error) => self.emit(Event::Stream {
                            generation,
                            request,
                            result: Err(error),
                        }),
                    }
                }
            }
            Command::SaveRecovery(path) => {
                if let Some(tail) = &self.rescue {
                    match SpillStore::save_tail(&path, tail) {
                        Ok(_) => {
                            self.rescue = None;
                            self.emit(Event::RecoverySaved(path));
                        }
                        Err(error) => {
                            self.error(format!("Save recovery to {}: {error}", path.display()))
                        }
                    }
                }
            }
            Command::Filter(filter) => {
                if !filter.is_empty() || !self.filter.is_empty() {
                    match &mut self.engine {
                        Engine::File(file) => file.reset_filter(&filter),
                        Engine::Live(live) => {
                            live.matches.clear();
                            live.tested = 0;
                            live.filtered = Arc::new(live.all.filtered());
                        }
                        Engine::Empty => {}
                    }
                }
                self.filter = filter;
            }
            task => {
                if let Engine::File(file) = &mut self.engine {
                    if file.failure.is_none() {
                        if let Err(error) = file.navigate(task, &self.filter) {
                            file.fail(error.to_string());
                            self.error(error);
                        }
                    }
                }
            }
        }
    }

    fn replace(&mut self, source: Source, engine: Engine) {
        self.filter.clear_scopes();
        self.follow = None;
        self.source = source;
        self.engine = engine;
        self.generation += 1;
    }

    fn continue_follow(&mut self) {
        let Some(mut follow) = self.follow.take() else {
            return;
        };
        let result = match follow.step(&mut self.engine) {
            Ok(false) => {
                self.follow = Some(follow);
                return;
            }
            Ok(true) => follow.builder.finish(),
            Err(error) => Err(error),
        };
        self.emit(Event::Stream {
            generation: follow.generation,
            request: follow.request,
            result,
        });
    }

    fn stop_live(&mut self, shutdown: bool) {
        let Engine::Live(live) = &mut self.engine else {
            return;
        };
        let Some(mut session) = live.session.take() else {
            return;
        };
        if shutdown {
            session.request_shutdown();
        } else {
            session.request_stop();
        }
        match session.finish() {
            Ok(done) => {
                live.refresh(&session);
                if let Some(error) = done.status.fatal {
                    if !done.tail.is_empty() {
                        self.rescue = Some(done.tail);
                    }
                    if done.missing.is_empty() {
                        live.warning = Some(error.to_string());
                    } else {
                        let missing: u64 =
                            done.missing.iter().map(|r| r.end() - r.start() + 1).sum();
                        live.warning =
                            Some(format!("{error}; {missing} frames could not be recovered"));
                    }
                }
            }
            Err(error) => self.rescue = live.failed(error.to_string()),
        }
        if let Some(error) = live.warning.clone() {
            self.error(error);
        }
    }

    fn publish(&mut self, idle_tick: bool) {
        let ended = if let Engine::Live(live) = &mut self.engine {
            if let Some(mut session) = live.session.take() {
                match session.reap() {
                    Ok(()) => {
                        let changed = live.refresh(&session);
                        live.session = Some(session);
                        if idle_tick && !changed && !live.dirty && live.status.running {
                            return;
                        }
                        !live.status.running
                    }
                    Err(error) => {
                        self.rescue = live.failed(error.to_string());
                        self.error(error);
                        false
                    }
                }
            } else {
                false
            }
        } else {
            false
        };
        if ended {
            self.stop_live(false);
        }
        let mut snapshot = Snapshot {
            source: self.source.clone(),
            generation: self.generation,
            query: self.filter.clone(),
            recovery_pending: self.rescue.is_some(),
            ..Snapshot::default()
        };
        match &mut self.engine {
            Engine::Empty => {}
            Engine::File(file) => {
                if let Err(error) = file.publish(&mut snapshot, &self.filter) {
                    file.fail(error.to_string());
                    snapshot.warning = file.failure.clone();
                    self.error(error);
                }
            }
            Engine::Live(live) => live.publish(&mut snapshot, &self.filter),
        }
        self.emit(Event::Snapshot(snapshot));
    }
}

struct Follow {
    generation: u64,
    request: u64,
    builder: StreamBuilder,
    session: u64,
    next: u64,
    live: Option<Window>,
    outside: Option<Arc<Packet>>,
}

impl Follow {
    fn new(
        generation: u64,
        request: u64,
        packet: Arc<Packet>,
        engine: &Engine,
    ) -> Result<Self, String> {
        let builder = StreamBuilder::new(&packet)?;
        let session = packet.analysis.session;
        let (live, next, outside) = match engine {
            Engine::Empty => return Err("No capture source is open".into()),
            Engine::File(_) => (None, 1, None),
            Engine::Live(live) => {
                let window = live.window.clone();
                let next = window.first_id().unwrap_or(1);
                let outside = window.get(packet.frame.id).is_none().then_some(packet);
                (Some(window), next, outside)
            }
        };
        Ok(Self {
            generation,
            request,
            builder,
            session,
            next,
            live,
            outside,
        })
    }

    fn step(&mut self, engine: &mut Engine) -> Result<bool, String> {
        let start = Instant::now();
        if let Some(window) = &self.live {
            if self
                .outside
                .as_ref()
                .is_some_and(|packet| packet.frame.id < self.next)
            {
                self.builder.push(&self.outside.take().unwrap())?;
            }
            while let Some(packet) = window.get(self.next) {
                self.builder.push(packet)?;
                self.next += 1;
                if start.elapsed() >= QUANTUM {
                    return Ok(false);
                }
            }
            if let Some(packet) = self.outside.take() {
                self.builder.push(&packet)?;
            }
            return Ok(true);
        }

        let Engine::File(file) = engine else {
            return Err("The offline capture is no longer open".into());
        };
        if let Some(error) = &file.failure {
            return Err(error.clone());
        }
        if file.file.loading() {
            return Ok(false);
        }
        file.file
            .check_source()
            .map_err(|error| error.to_string())?;
        while self.next <= file.file.len() {
            file.file
                .visit(self.next, Some(self.session), |packet| {
                    self.builder.push(packet).map_err(io::Error::other)
                })
                .map_err(|error| error.to_string())?;
            self.next += 1;
            if start.elapsed() >= QUANTUM {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[derive(Default)]
struct LiveState {
    session: Option<Session>,
    window: Window,
    matches: VecDeque<Arc<Packet>>,
    all: Arc<Ledger>,
    filtered: Arc<Ledger>,
    observed: u64,
    tested: u64,
    dirty: bool,
    status: Status,
    kernel: function::KernelStats,
    time_range: Option<(u64, u64)>,
    warning: Option<String>,
}

impl LiveState {
    fn failed(&mut self, message: String) -> Option<Tail> {
        self.status.running = false;
        self.warning = Some(message);
        (!self.window.is_empty()).then(|| Tail::from(self.window.clone()))
    }

    fn refresh(&mut self, session: &Session) -> bool {
        let last = self.window.last_id();
        let previous = std::mem::replace(&mut self.status, session.refresh(Some(&mut self.window)));
        // Each GUI session owns a single capture interface.
        let kernel = session.kernel().pop().map(|(_, k)| k).unwrap_or_default();
        let counters_changed = self.kernel.available != kernel.available
            || self.kernel.received != kernel.received
            || self.kernel.dropped != kernel.dropped
            || self.kernel.interface_dropped != kernel.interface_dropped
            || self.kernel.error != kernel.error;
        self.kernel = kernel;
        record_time(&mut self.time_range, self.status.stats.first_timestamp);
        if self.status.running
            && !self.window.is_empty()
            && let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH)
            && now.as_secs() > self.all.end()
        {
            Arc::make_mut(&mut self.all).advance(now.as_secs());
            self.dirty = true;
        }
        last != self.window.last_id()
            || counters_changed
            || previous.received != self.status.received
            || previous.analyzed != self.status.analyzed
            || previous.discarded != self.status.discarded
            || previous.lag_ns != self.status.lag_ns
            || previous.capture_rate.packets != self.status.capture_rate.packets
            || previous.capture_rate.bytes != self.status.capture_rate.bytes
            || previous.warning != self.status.warning
    }

    fn observe(&mut self, filter: &Query) {
        let (Some(first), Some(last)) = (self.window.first_id(), self.window.last_id()) else {
            return;
        };
        if self.observed < last {
            let ledger = Arc::make_mut(&mut self.all);
            ledger.retain_from(first);
            for id in (self.observed + 1).max(first)..=last {
                let packet = self.window.get(id).expect("dense live window");
                record_time(&mut self.time_range, packet.frame.timestamp());
                ledger.add(packet);
            }
            if first > self.observed + 1 {
                ledger.gap();
            }
            self.observed = last;
            self.dirty = true;
        }
        if filter.is_empty() || (self.tested == last && self.filtered.end() >= self.all.end()) {
            return;
        }
        let ledger = Arc::make_mut(&mut self.filtered);
        ledger.retain_from(first);
        while self.matches.front().is_some_and(|p| p.frame.id < first) {
            self.matches.pop_front();
        }
        for id in (self.tested + 1).max(first)..=last {
            let packet = self.window.get(id).expect("dense live window");
            if filter.matches(packet) {
                ledger.add(packet);
                self.matches.push_back(packet.clone());
            }
        }
        ledger.advance(self.all.end());
        if first > self.tested + 1 {
            ledger.gap();
        }
        self.tested = last;
    }

    fn publish(&mut self, out: &mut Snapshot, filter: &Query) {
        self.observe(filter);
        self.dirty = false;
        if filter.is_empty() {
            out.ledger = Arc::clone(&self.all);
            out.packets.extend(self.window.iter().cloned());
        } else {
            out.ledger = Arc::clone(&self.filtered);
            out.packets.extend(self.matches.iter().cloned());
        }
        for packet in &out.packets {
            out.timeline.add(packet);
        }
        out.matched = out.packets.len() as u64;
        out.total = self.status.received;
        out.bytes = self.status.stats.total.bytes;
        out.kernel.clone_from(&self.kernel);
        out.rate = self.status.running.then_some(self.status.capture_rate);
        out.lag_ns = self.status.lag_ns;
        out.discarded = self.status.discarded;
        out.time_range = self.time_range;
        out.running = self.status.running;
        out.progress = 100;
        out.warning = self
            .warning
            .clone()
            .or_else(|| self.status.warning.as_deref().map(str::to_owned))
            .or_else(|| self.kernel.error.clone());
    }
}

fn record_time(range: &mut Option<(u64, u64)>, timestamp: Option<u64>) {
    if let Some(timestamp) = timestamp {
        *range = Some(range.map_or((timestamp, timestamp), |(a, b)| {
            (a.min(timestamp), b.max(timestamp))
        }));
    }
}

// One mask and a rank per 64 frames; the unfiltered case needs neither.
#[derive(Default)]
struct Matches {
    words: Vec<(u64, u64)>,
    len: u64,
}

impl Matches {
    fn push(&mut self, id: u64) {
        let index = (id - 1) / 64;
        let bit = (id - 1) % 64;
        if self.words.len() <= index as usize {
            self.words.resize((index + 1) as usize, (0, self.len));
        }
        self.words[index as usize].0 |= 1 << bit;
        self.len += 1;
    }

    fn at(&self, offset: u64) -> Option<u64> {
        if offset >= self.len {
            return None;
        }
        let index = self.words.partition_point(|&(_, rank)| rank <= offset) - 1;
        let (mut mask, rank) = self.words[index];
        for _ in rank..offset {
            mask &= mask - 1;
        }
        Some(index as u64 * 64 + u64::from(mask.trailing_zeros()) + 1)
    }

    fn before(&self, id: u64) -> u64 {
        let index = id.saturating_sub(1);
        let Some(&(mask, rank)) = self.words.get((index / 64) as usize) else {
            return self.len;
        };
        rank + u64::from((mask & ((1 << (index % 64)) - 1)).count_ones())
    }
}

struct TimeSeek {
    timestamp: u64,
    block: usize,
    offsets: Range<u64>,
    fallback: bool,
    after: Option<(u64, u64)>,
    before: Option<(u64, Reverse<u64>)>,
}

impl TimeSeek {
    fn new(timestamp: u64) -> Self {
        Self {
            timestamp,
            block: 0,
            offsets: 0..0,
            fallback: false,
            after: None,
            before: None,
        }
    }

    fn exact(&self) -> bool {
        self.after
            .is_some_and(|(timestamp, _)| timestamp == self.timestamp)
    }

    fn inspect(&self, range: Option<(u64, u64)>) -> bool {
        range.is_some_and(|(low, high)| {
            if self.fallback {
                self.before.is_none_or(|(best, _)| high >= best)
            } else {
                high >= self.timestamp && self.after.is_none_or(|(best, _)| low < best)
            }
        })
    }

    fn observe(&mut self, timestamp: Option<u64>, offset: u64) {
        let Some(timestamp) = timestamp else { return };
        if timestamp >= self.timestamp {
            let value = (timestamp, offset);
            self.after = Some(self.after.map_or(value, |old| old.min(value)));
        } else {
            let value = (timestamp, Reverse(offset));
            self.before = Some(self.before.map_or(value, |old| old.max(value)));
        }
    }

    fn result(&self) -> Option<u64> {
        self.after
            .map(|(_, offset)| offset)
            .or_else(|| self.before.map(|(_, Reverse(offset))| offset))
    }
}

struct FileState {
    file: Offline,
    bytes: u64,
    time_range: Option<(u64, u64)>,
    time_blocks: Vec<Option<(u64, u64)>>,
    timeline: crate::timeline::Histogram,
    all: Arc<Ledger>,
    filtered: Arc<Ledger>,
    matches: Matches,
    scanned: u64,
    offset: u64,
    page: Vec<Arc<Packet>>,
    page_bytes: usize,
    page_full: bool,
    landed: Option<u64>,
    jump: Option<u64>,
    page_request: Option<u64>,
    seek: Option<TimeSeek>,
    failure: Option<String>,
}

impl FileState {
    fn new(file: Offline) -> Self {
        Self {
            file,
            bytes: 0,
            time_range: None,
            time_blocks: Vec::new(),
            timeline: Default::default(),
            all: Arc::default(),
            filtered: Arc::default(),
            matches: Matches::default(),
            scanned: 0,
            offset: 0,
            page: Vec::new(),
            page_bytes: 0,
            page_full: false,
            landed: None,
            jump: None,
            page_request: None,
            seek: None,
            failure: None,
        }
    }

    fn working(&self) -> bool {
        self.failure.is_none() && (self.indexing_matches() || self.seek.is_some())
    }

    fn indexing_matches(&self) -> bool {
        self.file.loading() || self.scanned < self.file.len()
    }

    fn count(&self, filter: &Query) -> u64 {
        if filter.is_empty() {
            self.file.len()
        } else {
            self.matches.len
        }
    }

    fn id_at(&self, offset: u64, filter: &Query) -> Option<u64> {
        if filter.is_empty() {
            (offset < self.file.len()).then_some(offset + 1)
        } else {
            self.matches.at(offset)
        }
    }

    fn before(&self, id: u64, filter: &Query) -> u64 {
        if filter.is_empty() {
            id.saturating_sub(1).min(self.file.len())
        } else {
            self.matches.before(id)
        }
    }

    fn set_offset(&mut self, offset: u64) {
        self.offset = offset;
        self.page.clear();
        self.page_bytes = 0;
        self.page_full = false;
        self.landed = None;
    }

    fn land(&mut self, offset: u64, filter: &Query) {
        self.set_offset(offset);
        self.landed = self.id_at(offset, filter);
    }

    fn fail(&mut self, error: String) {
        self.failure = Some(error);
        self.set_offset(0);
    }

    fn reset_filter(&mut self, filter: &Query) {
        self.matches = Matches::default();
        self.filtered = Arc::default();
        self.scanned = if filter.is_empty() {
            self.file.len()
        } else {
            0
        };
        self.jump = None;
        self.page_request = None;
        self.seek = None;
        self.set_offset(0);
    }

    fn navigate(&mut self, command: Command, filter: &Query) -> io::Result<()> {
        self.jump = None;
        self.page_request = None;
        self.seek = None;
        self.landed = None;
        match command {
            Command::Page(offset) => {
                self.page_request = Some(offset);
                self.resolve_page(filter);
            }
            Command::Previous if self.offset > 0 => {
                let end = self.offset;
                self.file.check_source()?;
                self.set_offset(end);
                while self.offset > 0 && self.page.len() < PAGE_SIZE {
                    let packet = self
                        .file
                        .packet(self.id_at(self.offset - 1, filter).unwrap())?;
                    if !self.can_add(&packet) {
                        break;
                    }
                    self.page_bytes += packet.frame.data.len();
                    self.page.push(packet);
                    self.offset -= 1;
                }
                self.page.reverse();
                self.page_full = true;
            }
            Command::Jump(id) => {
                self.jump = Some(id);
                self.resolve_jump(filter);
            }
            Command::SeekTime(timestamp) => {
                self.file.check_source()?;
                self.seek = Some(TimeSeek::new(timestamp));
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve_jump(&mut self, filter: &Query) {
        let Some(target) = self.jump else { return };
        let count = self.count(filter);
        let offset = self.before(target, filter);
        if offset < count || !self.indexing_matches() {
            self.land(offset.min(count.saturating_sub(1)), filter);
            self.jump = None;
        }
    }

    fn resolve_page(&mut self, filter: &Query) {
        let Some(offset) = self.page_request else {
            return;
        };
        let count = self.count(filter);
        if offset < count || !self.indexing_matches() {
            self.set_offset(offset.min(count.saturating_sub(1)));
            self.page_request = None;
        }
    }

    fn work(&mut self, filter: &Query) -> io::Result<()> {
        let start = Instant::now();
        if self.scanned < self.file.len() {
            self.file.check_source()?;
            let ledger = Arc::make_mut(&mut self.filtered);
            while self.scanned < self.file.len() && start.elapsed() < QUANTUM {
                let id = self.scanned + 1;
                self.file.visit(id, None, |packet| {
                    if filter.matches(packet) {
                        self.matches.push(id);
                        ledger.add(packet);
                    }
                    Ok(())
                })?;
                self.scanned = id;
            }
        } else if self.file.loading() {
            let all = Arc::make_mut(&mut self.all);
            let mut filtered = (!filter.is_empty()).then(|| Arc::make_mut(&mut self.filtered));
            self.file.step(|packet| {
                all.add(packet);
                self.bytes = self
                    .bytes
                    .saturating_add(u64::from(packet.frame.original_len));
                let timestamp = packet.frame.timestamp();
                record_time(&mut self.time_range, timestamp);
                self.timeline.add(packet);
                let block = ((packet.frame.id - 1) / TIME_BLOCK) as usize;
                if block == self.time_blocks.len() {
                    self.time_blocks.push(None);
                }
                record_time(&mut self.time_blocks[block], timestamp);
                if let Some(ledger) = &mut filtered
                    && filter.matches(packet)
                {
                    self.matches.push(packet.frame.id);
                    ledger.add(packet);
                }
            })?;
            self.scanned = self.file.len();
        } else if let Some(mut seek) = self.seek.take() {
            self.file.check_source()?;
            if self.seek_time(&mut seek, filter, start)? {
                if let Some(offset) = seek.result() {
                    self.land(offset, filter);
                }
            } else {
                self.seek = Some(seek);
            }
        }
        self.resolve_jump(filter);
        self.resolve_page(filter);
        Ok(())
    }

    fn seek_time(
        &mut self,
        seek: &mut TimeSeek,
        filter: &Query,
        start: Instant,
    ) -> io::Result<bool> {
        let blocks = self.time_blocks.len();
        while start.elapsed() < QUANTUM {
            if let Some(offset) = seek.offsets.next() {
                let id = self.id_at(offset, filter).unwrap();
                self.file.visit(id, None, |packet| {
                    seek.observe(packet.frame.timestamp(), offset);
                    Ok(())
                })?;
                if seek.exact() {
                    return Ok(true);
                }
                continue;
            }
            if seek.block == blocks {
                if seek.after.is_some() || seek.fallback {
                    return Ok(true);
                }
                seek.block = 0;
                seek.fallback = true;
                continue;
            }
            let block = if seek.fallback {
                blocks - 1 - seek.block
            } else {
                seek.block
            };
            seek.block += 1;
            if seek.inspect(self.time_blocks[block]) {
                let first_id = block as u64 * TIME_BLOCK + 1;
                seek.offsets =
                    self.before(first_id, filter)..self.before(first_id + TIME_BLOCK, filter);
            }
        }
        Ok(false)
    }

    fn can_add(&self, packet: &Packet) -> bool {
        self.page.is_empty() || self.page_bytes + packet.frame.data.len() <= PAGE_BYTES
    }

    fn publish(&mut self, out: &mut Snapshot, filter: &Query) -> io::Result<()> {
        out.total = self.file.len();
        out.ledger = Arc::clone(if filter.is_empty() {
            &self.all
        } else {
            &self.filtered
        });
        out.bytes = self.bytes;
        out.time_range = self.time_range;
        out.timeline.clone_from(&self.timeline);
        out.indexing = self.working();
        out.progress = if !self.file.loading() && self.scanned < self.file.len() {
            self.scanned.saturating_mul(100) / self.file.len()
        } else {
            self.file.percent()
        };
        out.warning = self
            .failure
            .clone()
            .or_else(|| self.file.warning().map(str::to_owned));
        if self.failure.is_none() {
            let matched = self.count(filter);
            let mut next = self.offset + self.page.len() as u64;
            if !self.page_full && next < matched {
                self.file.check_source()?;
                while self.page.len() < PAGE_SIZE {
                    let Some(id) = self.id_at(next, filter) else {
                        break;
                    };
                    let packet = self.file.packet(id)?;
                    if !self.can_add(&packet) {
                        self.page_full = true;
                        break;
                    }
                    self.page_bytes += packet.frame.data.len();
                    self.page.push(packet);
                    next += 1;
                }
                self.page_full |= self.page.len() == PAGE_SIZE;
            }
            out.matched = matched;
            out.offset = self.offset;
            out.landed = self.landed;
            out.packets.clone_from(&self.page);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::Report;
    use pktbite::{model::Frame, pcap_io::Recording};
    use std::{
        sync::atomic::AtomicU64,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static ID: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "pktbite-gui-capture-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn finish(file: &mut FileState, query: &Query) -> Snapshot {
        while file.working() {
            file.work(query).unwrap();
        }
        let mut result = Snapshot::default();
        file.publish(&mut result, query).unwrap();
        result
    }

    #[test]
    fn drop_rate_excludes_interface_losses_and_unavailable_samples() {
        let mut s = Snapshot::default();
        s.kernel.available = true;
        assert_eq!(s.drop_percent(), None);
        s.kernel.received = 200;
        s.kernel.dropped = 3;
        s.kernel.interface_dropped = 40;
        assert_eq!(s.drop_percent(), Some(1.5));
        s.kernel.available = false;
        assert_eq!(s.drop_percent(), None);
    }

    #[test]
    fn live_sample_and_filter_survive_raw_eviction_without_counting_twice() {
        use crate::telemetry::{Availability, SECOND};
        use pktbite::buffer::PacketBuffer;
        let mut live = LiveState::default();
        let mut ring = PacketBuffer::new(90);
        let mut old = vec![];
        let query = Query::parse("frame.number >= 11").unwrap();
        let mut frozen = Snapshot::default();
        for id in 1..=240 {
            let packet = Packet {
                frame: Frame {
                    id,
                    original_len: 64,
                    ts_ns: (id + 100) * SECOND,
                    ..Frame::default()
                },
                ..Packet::default()
            };
            ring.push(Arc::new(packet), &mut old);
            if id % 30 == 0 {
                live.window.sync_from(&ring.window);
                live.observe(&query);
            }
            if id == 60 {
                live.publish(&mut frozen, &query);
            }
        }
        let mut snapshot = Snapshot::default();
        live.publish(&mut snapshot, &query);
        assert_eq!(snapshot.packets.len(), 90);
        let report = Report::build(&snapshot.ledger, 300);
        assert_eq!(report.totals.packets, 230);
        assert_eq!(report.availability(report.range), Availability::Partial);
        let earlier = Report::build(&frozen.ledger, 300);
        assert_eq!(earlier.availability(earlier.range), Availability::Expired);
        assert_eq!(earlier.totals.packets, 50);
        let mut clear = Snapshot::default();
        live.publish(&mut clear, &Query::default());
        assert_eq!(Report::build(&clear.ledger, 300).totals.packets, 240);
        // A producer overrun, unlike ordinary raw expiry, loses observations.
        for id in 241..=350 {
            let p = Packet {
                frame: Frame {
                    id,
                    ts_ns: (id + 100) * SECOND,
                    ..Frame::default()
                },
                ..Packet::default()
            };
            ring.push(Arc::new(p), &mut old);
        }
        live.window.sync_from(&ring.window);
        live.observe(&Query::default());
        assert!(Report::build(&live.all, 300).partial);
    }

    #[test]
    fn filtered_offsets_cross_empty_words_and_jump_to_next_match() {
        let mut matches = Matches::default();
        let ids = [2, 64, 65, 193, 206, 1024];
        for id in ids {
            matches.push(id);
        }
        for (offset, id) in ids.into_iter().enumerate() {
            assert_eq!(matches.at(offset as u64), Some(id));
            assert_eq!(matches.before(id), offset as u64);
        }
        assert_eq!(matches.at(matches.before(128)), Some(193));
        assert_eq!(matches.at(matches.before(1025)), None);
    }

    #[test]
    fn full_capture_filter_pages_and_seeks_past_first_page() {
        let total = PAGE_SIZE as u64 + 5;
        let destination = total - 1;
        let scratch = Scratch::new();
        for ext in ["pcap", "pcapng"] {
            let path = scratch.0.join(format!("capture.{ext}"));
            let iface: Arc<str> = "probe".into();
            let data: Arc<[u8]> = Arc::from([0u8; 14]);
            let mut recording = Recording::create(&path, &[(iface.clone(), 1)], 0, 0).unwrap();
            for id in 1..=total {
                recording
                    .write(&Frame {
                        id,
                        ts_ns: match id {
                            2 => 2_500,
                            id if id == destination => 2_501,
                            id => 10_000 + id,
                        },
                        timestamp_missing: ext == "pcapng" && id == 4,
                        iface: iface.clone(),
                        linktype: 1,
                        original_len: 14,
                        data: data.clone(),
                        ..Frame::default()
                    })
                    .unwrap();
            }
            recording.finish().unwrap();
            drop(recording);

            let mut file = FileState::new(Offline::open(&path, Vec::new(), LEVEL).unwrap());
            let unfiltered = finish(&mut file, &Query::default());
            let missing = u64::from(ext == "pcapng");
            let full = Report::build(&unfiltered.ledger, 60);
            assert_eq!(full.totals.bytes, (total - missing) * 14);
            assert_eq!(full.untimed, missing);
            let query = Query::parse("frame.number >= 4").unwrap();
            file.reset_filter(&query);
            let page = finish(&mut file, &query);
            assert_eq!(
                (page.total, page.bytes, page.matched),
                (total, total * 14, total - 3)
            );
            assert_eq!(page.packets.first().unwrap().frame.id, 4);
            assert_eq!(page.packets.len(), PAGE_SIZE);
            let filtered = Report::build(&page.ledger, 3600);
            assert_eq!(filtered.totals.packets, total - 3 - missing);

            file.navigate(Command::Page(page.packets.len() as u64), &query)
                .unwrap();
            let next = finish(&mut file, &query);
            assert!(Arc::ptr_eq(&next.ledger, &page.ledger));
            assert_eq!(
                next.packets.iter().map(|p| p.frame.id).collect::<Vec<_>>(),
                [destination, total]
            );
            file.navigate(Command::Previous, &query).unwrap();
            let previous = finish(&mut file, &query);
            assert_eq!(previous.packets.first().unwrap().frame.id, 4);
            assert_eq!(previous.packets.last().unwrap().frame.id, destination - 1);

            for (command, expected) in [
                (Command::Jump(2), 4),
                (Command::SeekTime(2_500), destination),
                (Command::SeekTime(30_000), total),
            ] {
                file.navigate(command, &query).unwrap();
                let result = finish(&mut file, &query);
                assert_eq!(result.landed, Some(expected));
                assert_eq!(result.packets.first().unwrap().frame.id, expected);
            }
        }
    }

    #[test]
    fn follow_includes_frames_excluded_by_display_filter() {
        let scratch = Scratch::new();
        let path = scratch.0.join("udp.pcapng");
        let iface: Arc<str> = "probe".into();
        let mut recording = Recording::create(&path, &[(iface.clone(), 1)], 0, 0).unwrap();
        for (index, payload) in [b"one", b"two"].into_iter().enumerate() {
            let mut data = vec![
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, // Ethernet
                0x45, 0, 0, 31, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, // IPv4
                0x30, 0x39, 0x10, 0x04, 0, 11, 0, 0, // UDP
            ];
            data.extend_from_slice(payload);
            recording
                .write(&Frame {
                    ts_ns: (index + 1) as u64 * 1_000,
                    iface: iface.clone(),
                    linktype: 1,
                    original_len: data.len() as u32,
                    data: data.into(),
                    ..Frame::default()
                })
                .unwrap();
        }
        recording.finish().unwrap();
        drop(recording);

        let mut file = FileState::new(Offline::open(&path, Vec::new(), LEVEL).unwrap());
        let query = Query::parse("frame.number == 1").unwrap();
        let page = finish(&mut file, &query);
        assert_eq!(page.packets.len(), 1);
        let mut worker = Worker {
            engine: Engine::File(Box::new(file)),
            generation: 3,
            filter: query,
            ..Worker::default()
        };
        worker.command(Command::FollowStream {
            generation: 3,
            request: 7,
            packet: page.packets[0].clone(),
        });
        while worker.follow.is_some() {
            worker.continue_follow();
        }
        let Some(Event::Stream {
            generation: 3,
            request: 7,
            result,
        }) = worker.updates.lock().unwrap().stream.take()
        else {
            panic!("stream result does not match the request");
        };
        let mut view = result.unwrap();
        let target = scratch.0.join("stream.raw");
        let mut save = view.start_save(&target).unwrap();
        while save.step(&mut view).unwrap().is_none() {
            thread::yield_now();
        }
        assert_eq!(fs::read(target).unwrap(), b"onetwo");
    }
}

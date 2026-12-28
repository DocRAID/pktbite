mod editor;
mod keys;
mod render;
#[cfg(test)]
mod tests;

use crossterm::{
    cursor::{Hide, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use editor::{Editor, Input};
use pktbite::{
    buffer::Window,
    dashboard::{self, Dashboard},
    detail::{self, Detail},
    export::{self, Exporter},
    filter::{DisplayFilter, Search},
    flow::Snapshot,
    function::KernelStats,
    live::{Session, Status, TOP_ROWS},
    model::{AnalysisLevel, Packet},
    offline::Offline,
    profile::Profile,
    stream::{self, StreamBuilder, StreamView},
    view::{Find, Store, View},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::{
    io::{self, stdout},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const FRAME: Duration = Duration::from_millis(100);
const QUANTUM: Duration = Duration::from_millis(8);

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    List,
    Detail,
    Stats,
    Stream,
    Kernel,
    Help,
}

enum Job {
    Search(Find),
    Export(Box<Exporter>),
    SyncExport(export::ExportSync),
    StreamWork(Box<stream::StreamJob>),
    Stream {
        builder: Box<StreamBuilder>,
        session: u64,
        start: u64,
        next: u64,
    },
}

impl Job {
    fn waiting(&self) -> bool {
        match self {
            Self::SyncExport(worker) => !worker.is_finished(),
            Self::StreamWork(work) => work.waiting(),
            _ => false,
        }
    }
}

pub struct App {
    pub session: Option<Session>,
    pub store: Store,
    view: View,
    painted: Option<u64>,
    profile: Profile,
    source: String,
    bpf: String,
    recording: Option<PathBuf>,
    live_status: Option<Status>,
    kernel: Vec<(String, KernelStats)>,
    stats: Arc<Snapshot>,
    ranked: bool,
    mode: Mode,
    dashboard: Dashboard,
    detail: Detail,
    stream: Option<StreamView>,
    from_detail: bool,
    editor: Option<Editor>,
    job: Option<Job>,
    // Only one file sync may be outstanding, including cancelled work.
    cleanup: Option<Job>,
    last_find: Option<Search>,
    frozen: bool,
    message: Option<(String, bool)>,
    scroll: usize,
    first_column: usize,
    exit: bool,
}

impl App {
    fn new(store: Store, source: String, profile: Profile, filter: DisplayFilter) -> Self {
        let follow = matches!(store, Store::Live(_));
        Self {
            session: None,
            store,
            view: View::new(filter, follow),
            painted: None,
            profile,
            source,
            bpf: String::new(),
            recording: None,
            live_status: None,
            kernel: Vec::new(),
            stats: Arc::default(),
            ranked: false,
            mode: Mode::List,
            dashboard: Dashboard::default(),
            detail: Detail::default(),
            stream: None,
            from_detail: false,
            editor: None,
            job: None,
            cleanup: None,
            last_find: None,
            frozen: false,
            message: None,
            scroll: 0,
            first_column: 0,
            exit: false,
        }
    }
    pub fn file(file: Offline, source: String, profile: Profile, filter: DisplayFilter) -> Self {
        Self::new(Store::Offline(Box::new(file)), source, profile, filter)
    }
    pub fn live(
        session: Session,
        source: String,
        bpf: String,
        recording: Option<PathBuf>,
        profile: Profile,
        filter: DisplayFilter,
    ) -> Self {
        let mut app = Self::new(Store::Live(Window::default()), source, profile, filter);
        app.session = Some(session);
        app.bpf = bpf;
        app.recording = recording;
        app
    }
    fn note(&mut self, msg: impl Into<String>) {
        self.message = Some((msg.into(), false));
    }
    fn error(&mut self, msg: impl ToString) {
        self.message = Some((msg.to_string(), true));
    }
    fn level(&self) -> AnalysisLevel {
        match &self.store {
            Store::Offline(file) => file.level(),
            Store::Live(_) => self.session.as_ref().unwrap().level(),
        }
    }
    fn held(&self) -> bool {
        self.frozen
            || self.job.is_some()
            || self.editor.is_some()
            || matches!(self.mode, Mode::Detail | Mode::Stream)
    }
    fn busy(&self) -> bool {
        self.job.is_some()
            || self.view.pending(&self.store)
            || (!self.held() && self.store.loading())
    }
    fn current(&mut self) -> io::Result<Arc<Packet>> {
        let id = self
            .view
            .selected()
            .ok_or_else(|| io::Error::other("no packet selected"))?;
        if self.mode == Mode::Detail {
            if let Store::Offline(file) = &mut self.store {
                file.pin_selection(Some(id))?;
            }
        }
        self.store.packet(id)
    }
    fn refresh_live(&mut self) -> io::Result<()> {
        let hold = self.held() || self.view.pending(&self.store);
        let (Some(session), Store::Live(window)) = (&mut self.session, &mut self.store) else {
            return Ok(());
        };
        session.reap()?;
        session.dashboard(self.mode == Mode::Stats);
        let status = session.refresh((!hold).then_some(window));
        if !hold || self.mode == Mode::Stats {
            self.stats = status.stats.clone();
        }
        let stopped = self.live_status.as_ref().is_some_and(|s| s.stopping)
            && !status.running
            && status.fatal.is_none();
        self.live_status = Some(status);
        self.kernel = session.kernel();
        if stopped && !self.exit {
            self.note("Capture stopped and pending frames drained | r restart");
        }
        Ok(())
    }
    fn snapshot(&mut self) -> io::Result<()> {
        if let Store::Offline(file) = &self.store {
            file.check_source()?;
            let rank = self.mode == Mode::Stats;
            if self.stats.total.packets != file.len() || (rank && !self.ranked) {
                self.stats = Arc::new(file.snapshot(if rank { TOP_ROWS } else { 0 }));
                self.ranked = rank;
            }
        }
        Ok(())
    }
    fn cancel_job(&mut self) {
        match self.job.take() {
            Some(Job::Search(search)) => self.last_find = Some(search.query),
            Some(job) if job.waiting() => self.cleanup = Some(job),
            _ => {}
        }
    }

    fn reap_cleanup(&mut self) {
        if self.cleanup.as_ref().is_some_and(|job| !job.waiting()) {
            self.cleanup = None;
        }
    }

    fn wait_duration(&self, until_tick: Duration) -> Duration {
        if self.exit || self.job.as_ref().is_some_and(Job::waiting) {
            until_tick.min(Duration::from_millis(25))
        } else if self.busy() {
            Duration::ZERO
        } else {
            until_tick
        }
    }

    fn advance(&mut self) -> io::Result<()> {
        if let Some(job) = self.job.take() {
            match self.advance_job(job) {
                Ok(next) => self.job = next,
                Err(err) => self.error(err),
            }
        } else if self.view.pending(&self.store) || !self.held() {
            let advance_source = !self.held();
            let rebuilding = self.view.rebuilding();
            if let Some(expired) = self.view.sync(&mut self.store, advance_source)? {
                if !self.view.follow {
                    self.error(format!("Packet #{expired} expired from the live window"));
                }
            }
            if rebuilding && !self.view.rebuilding() {
                self.profile
                    .remember(self.view.filter())
                    .map_err(io::Error::other)?;
            }
        }
        Ok(())
    }
    fn advance_job(&mut self, mut job: Job) -> io::Result<Option<Job>> {
        let started = Instant::now();
        match &mut job {
            Job::Search(search) => {
                if let Some(found) = search.step(&mut self.view, &mut self.store)? {
                    if found {
                        self.note(format!(
                            "Found packet #{} | n next • N previous",
                            self.view.selected().unwrap()
                        ));
                    } else {
                        self.note("No matching packet in this view");
                    }
                    let Job::Search(done) = job else {
                        unreachable!()
                    };
                    self.last_find = Some(done.query);
                    return Ok(None);
                }
            }
            Job::Export(writer) => {
                while let Some(id) = self.view.id(writer.count() as usize)? {
                    self.store.visit(id, None, |p| writer.write(p))?;
                    if started.elapsed() >= QUANTUM {
                        return Ok(Some(job));
                    }
                }
                self.store.check_source()?;
                let Job::Export(writer) = job else {
                    unreachable!()
                };
                return Ok(Some(Job::SyncExport(writer.start_sync()?)));
            }
            Job::SyncExport(worker) => {
                if !worker.is_finished() {
                    return Ok(Some(job));
                }
                let Job::SyncExport(worker) = job else {
                    unreachable!()
                };
                let pending = worker.finish()?;
                self.store.check_source()?;
                let count = pending.publish()?;
                self.note(format!("Exported {count} packets"));
                return Ok(None);
            }
            Job::StreamWork(work) => {
                if let Some(message) = work.step(self.stream.as_mut().unwrap())? {
                    self.note(message);
                    return Ok(None);
                }
            }
            Job::Stream {
                builder,
                session,
                next,
                ..
            } => {
                let end = self.store.ids().end;
                while *next < end {
                    self.store.visit(*next, Some(*session), |p| {
                        builder.push(p).map_err(io::Error::other)
                    })?;
                    *next += 1;
                    if started.elapsed() >= QUANTUM {
                        return Ok(Some(job));
                    }
                }
                let Job::Stream { builder, .. } = job else {
                    unreachable!()
                };
                self.stream = Some(builder.finish().map_err(io::Error::other)?);
                self.from_detail = self.mode == Mode::Detail;
                self.mode = Mode::Stream;
                return Ok(None);
            }
        }
        Ok(Some(job))
    }
}

// Arm restoration before touching any terminal mode. Teardown is attempted on
// partial initialization, normal exit, errors and unwinding, not just on 'q'.
struct ScreenGuard(bool);
impl ScreenGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let guard = Self(true);
        execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste, Hide)?;
        Ok(guard)
    }
    fn restore(&mut self) -> io::Result<()> {
        let screen = execute!(stdout(), Show, DisableBracketedPaste, LeaveAlternateScreen);
        let raw = disable_raw_mode();
        self.0 = screen.is_err() || raw.is_err();
        screen.and(raw)
    }
}
impl Drop for ScreenGuard {
    fn drop(&mut self) {
        if self.0 {
            let _ = self.restore();
        }
    }
}

pub fn run(app: &mut App) -> io::Result<()> {
    let mut guard = ScreenGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout()))?;
    let mut tick = Instant::now();
    let mut dirty = true;
    let mut was_busy = false;
    while !crate::shutdown::requested() {
        let due = Instant::now() >= tick;
        app.reap_cleanup();
        if app.exit {
            app.cancel_job();
            app.editor = None;
            if let Some(session) = &app.session {
                session.request_stop();
            }
        }
        if (due || app.exit && dirty) && app.session.is_some() {
            app.refresh_live()?;
        }
        if app.exit {
            if app.cleanup.is_none() && !app.live_status.as_ref().is_some_and(|s| s.running) {
                break;
            }
            if dirty || due {
                app.note(if app.cleanup.is_some() {
                    "Closing: waiting for cancelled file sync and cleanup"
                } else {
                    "Closing: draining capture and synchronizing files"
                });
            }
        }
        let busy = !app.exit && app.busy();
        if !app.exit && (busy || dirty || due && app.session.is_some()) {
            app.advance()?;
        }
        let done = was_busy && !app.busy();
        if dirty || done || due && (app.session.is_some() || busy || was_busy) {
            app.snapshot()?;
            let mut drawn = Ok(());
            terminal.draw(|f| drawn = app.render(f))?;
            drawn?;
            dirty = false;
        }
        was_busy = !app.exit && app.busy();
        if due {
            tick = Instant::now() + FRAME;
        }
        let wait = app.wait_duration(tick.saturating_duration_since(Instant::now()));
        let ready = event::poll(wait);
        if crate::shutdown::requested() {
            break;
        }
        if !ready? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if !app.exit && key.kind != KeyEventKind::Release => {
                dirty = true;
                if let Err(e) = app.key(key) {
                    app.error(e);
                }
            }
            Event::Paste(text) => {
                if let Some(edit) = &mut app.editor {
                    edit.paste(&text);
                    dirty = true;
                }
            }
            Event::Resize(..) => dirty = true,
            _ => {}
        }
    }
    guard.restore()
}

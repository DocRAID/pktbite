mod analytics;
mod capture;
mod chrome;
mod geo;
mod inspector;
mod orbit;
mod pulse;
mod state;
mod telemetry;
mod theme;
mod timeline;

use capture::{Capture, Command, Event, Snapshot, Source};
use chrome::{Drawer, Resize, button};
use clap::Parser;
use gpui::{prelude::*, *};
use gpui_base::{
    Root,
    input::{InputEvent, InputState},
};
use pktbite::{function::Device, model::Packet};
use state::{Layout, Query, Scope, VIEWS, View};
use std::{collections::VecDeque, path::PathBuf, sync::Arc, time::Duration};

// Keep text and its layout in the same units at GPUI's default 16 px per rem.
const fn ui_px(value: f32) -> Rems {
    rems(value / Layout::DEFAULT_REM as f32)
}

#[derive(Parser)]
#[command(version, about = "Pktbite native packet analysis workspace")]
struct Args {
    /// PCAP or PCAPNG file
    file: Option<PathBuf>,
    /// Start live monitoring on this interface
    #[arg(short, long, conflicts_with = "file")]
    interface: Option<String>,
    /// Live capture filter (libpcap syntax)
    #[arg(long, requires = "interface")]
    bpf: Option<String>,
    /// Pktbite display filter
    #[arg(short, long, default_value = "")]
    filter: String,
    #[arg(long, value_enum)]
    view: Option<View>,
    /// Local City/Country or ASN database; repeat to supply both
    #[arg(long)]
    mmdb: Vec<PathBuf>,
}

struct History {
    view: View,
    query: Query,
    selected: Option<u64>,
    offset: u64,
    camera: geo::Bookmark,
}

struct AppView {
    capture: Capture,
    meta: Snapshot,
    packets: Vec<Arc<Packet>>,
    visible: Vec<usize>,
    selected: Option<u64>,
    revision: u64,
    query: Query,
    restore_frame: Option<u64>,
    view: View,
    motion: bool,
    layout: Layout,
    focus_handle: FocusHandle,
    filter: Entity<InputState>,
    bpf: Entity<InputState>,
    devices: Vec<Device>,
    history: VecDeque<History>,
    drawer: Option<Drawer>,
    resize: Option<Resize>,
    status: String,
    closing: bool,
    paused: bool,
    held: Option<Snapshot>,
    detached: Option<AnyWindowHandle>,
    timeline: timeline::Timeline,
    inspector: inspector::Inspector,
    analytics: analytics::Analytics,
    geo: geo::Geo,
    telemetry: telemetry::Telemetry,
    pulse: pulse::Pulse,
    orbit: orbit::Orbit,
}

impl AppView {
    fn new(args: Args, capture: Capture, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut status = String::new();
        let layout = Layout::load().unwrap_or_else(|e| {
            status = format!("Read layout: {e}");
            Layout::default()
        });
        let focus_handle = cx.focus_handle();
        focus_handle.focus(window, cx);
        let filter = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter packets…   e.g. tcp.port == 443   ·   #42 to jump")
        });
        let bpf =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional BPF, e.g. port 443"));
        if let Some(bpf_text) = &args.bpf {
            bpf.update(cx, |input, cx| {
                input.set_value(bpf_text.clone(), window, cx)
            });
        }
        cx.subscribe_in(
            &filter,
            window,
            |this, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit(window, cx);
                }
            },
        )
        .detach();
        let weak = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            weak.update(cx, |this, cx| this.close(cx)).is_err()
        });
        cx.spawn_in(window, async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(40))
                    .await;
                if weak.update(cx, |this, cx| this.poll(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        let mut this = Self {
            capture,
            meta: Snapshot::default(),
            packets: vec![],
            visible: vec![],
            selected: None,
            revision: 0,
            query: Query::default(),
            restore_frame: None,
            view: args.view.unwrap_or(layout.view),
            motion: layout.motion,
            layout,
            focus_handle,
            filter,
            bpf,
            devices: vec![],
            history: VecDeque::new(),
            drawer: None,
            resize: None,
            status,
            closing: false,
            paused: false,
            held: None,
            detached: None,
            timeline: Default::default(),
            inspector: Default::default(),
            analytics: Default::default(),
            geo: Default::default(),
            telemetry: Default::default(),
            pulse: Default::default(),
            orbit: Default::default(),
        };
        Self::load_mmdb(args.mmdb, cx);
        if !args.filter.is_empty() {
            this.set_input(args.filter.clone(), window, cx);
            match Query::parse(&args.filter) {
                Ok(q) => this.apply(q),
                Err(e) => {
                    this.status = e;
                    return this;
                }
            }
        }
        if let Some(file) = args.file {
            this.send(Command::Open(file));
        }
        if let Some(device) = args.interface {
            this.send(Command::StartLive {
                device,
                bpf: args.bpf.unwrap_or_default(),
            });
        }
        this
    }

    fn send(&mut self, command: Command) {
        if let Err(e) = self.capture.send(command) {
            self.status = e.to_string();
        }
    }
    fn close(&mut self, cx: &mut Context<Self>) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.paused = false;
        self.timeline.stop();
        if let Err(e) = self.capture.send(Command::Shutdown) {
            eprintln!("{e}");
            cx.quit();
        }
        cx.notify();
    }
    fn request_stream(&mut self, packet: Arc<Packet>, request: u64) -> Result<(), String> {
        self.capture
            .send(Command::FollowStream {
                generation: self.meta.generation,
                packet,
                request,
            })
            .map_err(|e| e.to_string())
    }
    fn load_mmdb(paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        if paths.is_empty() {
            return;
        }
        cx.spawn(async move |this, cx| {
            for path in paths {
                let db = cx
                    .background_executor()
                    .spawn(async move {
                        if !path.is_file() {
                            return Err(format!("Not a regular MMDB file: {}", path.display()));
                        }
                        maxminddb::Reader::open_readfile(&path)
                            .map_err(|e| format!("{}: {e}", path.display()))
                    })
                    .await;
                if this
                    .update(cx, |this, cx| {
                        if let Err(e) = db.and_then(|reader| this.geo.install(reader)) {
                            this.status = e;
                        }
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }
    fn poll(&mut self, cx: &mut Context<Self>) {
        while let Some(event) = self.capture.try_recv() {
            match event {
                Event::Devices(devices) => self.devices = devices,
                Event::Error(e) => self.status = e,
                Event::RecoverySaved(path) => {
                    self.status = format!("Recovery saved to {}", path.display())
                }
                Event::Closed => {
                    cx.quit();
                    return;
                }
                Event::Stream {
                    generation,
                    request,
                    result,
                } => {
                    if generation == self.meta.generation {
                        self.inspector.receive_stream(request, result);
                    }
                }
                Event::Snapshot(snapshot) => {
                    if self.paused
                        && snapshot.running
                        && snapshot.generation == self.meta.generation
                        && !snapshot.recovery_pending
                    {
                        let previous = self.held.as_ref().unwrap_or(&self.meta);
                        if previous.discarded != snapshot.discarded
                            && matches!(self.view, View::Dashboard | View::Orbit | View::Globe)
                        {
                            cx.notify();
                        }
                        self.held = Some(snapshot);
                        continue;
                    }
                    self.accept(snapshot);
                }
            }
            cx.notify();
        }
        self.advance_playback(cx);
        if self.sync_replay() && matches!(self.view, View::Dashboard | View::Orbit | View::Globe) {
            cx.notify();
        }
    }

    fn accept(&mut self, mut snapshot: Snapshot) {
        let new_source = self.meta.generation != snapshot.generation;
        if new_source {
            self.history.clear();
            self.restore_frame = None;
            self.query.clear_scopes();
            self.timeline = Default::default();
            self.inspector = Default::default();
            self.analytics = Default::default();
            self.geo.reset();
            self.telemetry = Default::default();
            self.pulse = Default::default();
            self.orbit = Default::default();
            self.selected = None;
            self.drawer = None;
        }
        self.held = None;
        self.paused = false;
        let new_page = new_source
            || self.meta.offset != snapshot.offset
            || !self.meta.query.same(&snapshot.query);
        let landed = if new_page || snapshot.landed != self.meta.landed {
            snapshot.landed
        } else {
            None
        };
        let changed = new_page
            || self.packets.len() != snapshot.packets.len()
            || self.packets.first().map(|p| p.frame.id)
                != snapshot.packets.first().map(|p| p.frame.id);
        let replay_page = self.timeline.page_arrived(snapshot.offset);
        if changed {
            let shown = if replay_page {
                0
            } else if self.timeline.replaying() {
                self.visible.len().min(snapshot.packets.len())
            } else {
                snapshot.packets.len()
            };
            self.packets = std::mem::take(&mut snapshot.packets);
            self.visible.clear();
            self.visible.extend(0..shown);
            self.revision += 1;
        }
        let restore = self
            .restore_frame
            .filter(|_| snapshot.query.same(&self.query));
        let restored = restore.filter(|&id| self.position(id).is_some());
        if restored.is_some() || restore.is_some() && !snapshot.indexing {
            self.restore_frame = None;
        }
        if let Some(id) = landed.or(restored) {
            self.selected = Some(id);
        }
        if self.current().is_none() {
            self.selected = self.visible.first().map(|&i| self.packets[i].frame.id);
        }
        if (new_page || landed.is_some() || restored.is_some())
            && let Some(i) = self.selected.and_then(|id| self.position(id))
        {
            self.inspector.scroll_to(i);
        }
        self.meta = snapshot;
    }

    fn position(&self, id: u64) -> Option<usize> {
        self.packets.binary_search_by_key(&id, |p| p.frame.id).ok()
    }
    fn current(&self) -> Option<&Packet> {
        Some(&self.packets[self.position(self.selected?)?])
    }
    fn pick(&mut self, id: u64, cx: &mut Context<Self>) {
        if let Some(i) = self.position(id) {
            self.selected = Some(id);
            if let Ok(row) = self.visible.binary_search(&i) {
                self.inspector.scroll_to(row);
            }
            cx.notify();
        }
    }
    fn remember(&mut self) {
        if self.history.len() >= 48 {
            self.history.pop_front();
        }
        self.history.push_back(History {
            view: self.view,
            query: self.query.clone(),
            selected: self.selected,
            offset: self.meta.offset,
            camera: self.geo.bookmark(),
        });
    }
    fn navigate(&mut self, view: View, cx: &mut Context<Self>) {
        if self.view != view {
            self.remember();
            self.view = view;
        }
        self.drawer = None;
        cx.notify();
    }
    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.history.pop_back() else {
            return;
        };
        self.stop_replay();
        self.leave_stream();
        self.view = state.view;
        self.geo.restore(state.camera);
        self.selected = state.selected;
        let changed = !self.query.same(&state.query);
        if changed {
            self.set_input(state.query.text().to_owned(), window, cx);
            self.apply(state.query);
        }
        if matches!(self.meta.source, Source::Offline(_))
            && (changed || self.meta.offset != state.offset)
        {
            self.restore_frame = state.selected;
            self.send(Command::Page(state.offset));
        }
        if let Some(id) = state.selected {
            self.pick(id, cx);
        }
        self.drawer = None;
        cx.notify();
    }
    fn apply(&mut self, query: Query) {
        self.stop_replay();
        self.leave_stream();
        self.restore_frame = self.selected;
        self.paused = false;
        self.held = None;
        self.send(Command::Filter(query.clone()));
        self.query = query;
    }
    fn focus(&mut self, scope: Scope, cx: &mut Context<Self>) {
        self.focus_in(scope, self.view, cx);
    }
    fn focus_in(&mut self, scope: Scope, view: View, cx: &mut Context<Self>) {
        self.focus_scopes([scope], view, None, cx);
    }
    fn focus_scopes(
        &mut self,
        scopes: impl IntoIterator<Item = Scope>,
        view: View,
        mut frame: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let mut q = self.query.clone();
        let mut changed = false;
        for scope in scopes {
            let representative = if let Scope::Session(id) = scope {
                let Some(i) = self.position(id) else { return };
                frame = Some(id);
                Some(&*self.packets[i])
            } else {
                None
            };
            changed |= q.narrow(scope, representative);
        }
        // A chart click is one history entry, including its time and local filters.
        if changed {
            self.remember();
        } else {
            self.navigate(view, cx);
        }
        if let Some(id) = frame {
            self.pick(id, cx);
        }
        if changed {
            self.apply(q);
            self.view = view;
            self.drawer = None;
            cx.notify();
        }
    }
    fn set_input(&self, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.filter
            .update(cx, |input, cx| input.set_value(text, window, cx));
    }
    fn clear_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember();
        self.set_input(String::new(), window, cx);
        self.status.clear();
        self.apply(Query::default());
        self.focus_handle.focus(window, cx);
        cx.notify();
    }
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let value = self.filter.read(cx).value();
        let text = value.trim();
        self.status.clear();
        if let Some(number) = text.strip_prefix('#') {
            if let Ok(id) = number.parse::<u64>()
                && id > 0
            {
                self.set_input(self.query.text().to_owned(), window, cx);
                self.stop_replay();
                self.leave_stream();
                self.navigate(View::Packets, cx);
                if self.position(id).is_some() {
                    self.pick(id, cx);
                } else if matches!(self.meta.source, Source::Offline(_)) {
                    self.meta.landed = None;
                    self.send(Command::Jump(id));
                } else {
                    self.status = "That frame is not in the visible live window".into();
                }
            } else {
                self.status = "Enter a positive frame number, e.g. #42".into();
            }
        } else if self.query.text() != text {
            match self.query.with_display(text) {
                Err(e) => self.status = e,
                Ok(q) => {
                    self.remember();
                    self.apply(q);
                }
            }
        }
        if self.status.is_empty() {
            self.focus_handle.focus(window, cx);
        }
        cx.notify();
    }
}

fn options(title: &'static str, width: f32, height: f32, cx: &App) -> WindowOptions {
    let bounds = Bounds::centered(None, size(px(width), px(height)), cx);
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some(title.into()),
            ..Default::default()
        }),
        app_id: Some("pktbite-gui".into()),
        window_min_size: Some(size(px(840.), px(560.))),
        ..Default::default()
    }
}

fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let capture = Capture::new()?;
    gpui_platform::application().run(move |cx| {
        gpui_base::init(cx);
        cx.open_window(options("Pktbite", 1420., 860., cx), move |window, cx| {
            let workspace = cx.new(|cx| AppView::new(args, capture, window, cx));
            cx.new(|cx| Root::new(workspace, window, cx))
        })
        .detach_and_log_err(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.activate(true);
    });
    Ok(())
}

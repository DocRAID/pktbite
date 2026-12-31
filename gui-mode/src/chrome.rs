use super::*;
use gpui_base::Input;
use std::path::Path;

const BG: u32 = 0x090d11;
const PANEL: u32 = 0x10151b;
const BORDER: u32 = 0x29313a;
const TEXT: u32 = 0xe6edf3;
const DIM: u32 = 0x98a6b8;
const MINT: u32 = 0x52e3b6;
const GOLD: u32 = 0xf5bf51;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Drawer {
    Devices,
    Settings,
}
#[derive(Clone, Copy)]
pub enum Resize {
    Width(Pixels, f32),
    Height(Pixels, f32),
}

fn row() -> Div {
    div().flex().items_center().min_w_0()
}
fn column() -> Div {
    div().flex().flex_col().min_w_0().min_h_0()
}
fn label(text: impl Into<SharedString>) -> Div {
    div().text_xs().text_color(rgb(DIM)).child(text.into())
}
fn heading(text: &'static str) -> Div {
    div()
        .font_weight(FontWeight::SEMIBOLD)
        .text_size(ui_px(15.))
        .child(text)
}
fn field(input: &Entity<InputState>) -> Div {
    row()
        .flex_1()
        .h(ui_px(31.))
        .bg(rgb(BG))
        .px_2()
        .border_1()
        .border_color(rgb(0x3e4b5b))
        .rounded_sm()
        .overflow_hidden()
        .child(Input::new(input))
}

pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
) -> Stateful<Div> {
    let label = label.into();
    row()
        .id(id)
        .tab_index(0)
        .role(Role::Button)
        .aria_label(label.clone())
        .flex_none()
        .justify_center()
        .h(ui_px(28.))
        .px_2()
        .border_1()
        .border_color(transparent_black())
        .rounded_sm()
        .cursor_pointer()
        .whitespace_nowrap()
        .text_xs()
        .text_color(rgb(if active { MINT } else { TEXT }))
        .bg(rgb(if active { 0x13342e } else { 0x172029 }))
        .hover(|s| s.bg(rgb(0x283847)))
        .focus_visible(|s| s.border_color(rgb(MINT)))
        .child(label)
}

fn icon(view: View, active: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, (), window, _| {
            let mut path = PathBuilder::stroke(px(1.5));
            let p = |x: f32, y: f32| b.origin + point(px(x), px(y));
            let mut draw = |pts: &[(f32, f32)]| {
                path.move_to(p(pts[0].0, pts[0].1));
                for &(x, y) in &pts[1..] {
                    path.line_to(p(x, y));
                }
            };
            match view {
                View::Dashboard => draw(&[
                    (1., 10.),
                    (5., 10.),
                    (8., 3.),
                    (12., 17.),
                    (15., 10.),
                    (19., 10.),
                ]),
                View::Map => {
                    draw(&[
                        (2., 4.),
                        (7., 2.),
                        (13., 5.),
                        (18., 3.),
                        (18., 16.),
                        (13., 18.),
                        (7., 15.),
                        (2., 17.),
                        (2., 4.),
                    ]);
                    draw(&[(7., 2.), (7., 15.)]);
                    draw(&[(13., 5.), (13., 18.)]);
                }
                View::Globe => {
                    for radius in [8., 3.5] {
                        let pts: [_; 25] = std::array::from_fn(|i| {
                            let t = i as f32 * std::f32::consts::TAU / 24.;
                            (10. + radius * t.cos(), 10. + 8. * t.sin())
                        });
                        draw(&pts);
                    }
                    draw(&[(2., 10.), (18., 10.)]);
                }
                View::Wiremap => {
                    draw(&[(10., 5.), (10., 10.), (4., 10.), (4., 14.)]);
                    draw(&[(10., 10.), (16., 10.), (16., 14.)]);
                    for (x, y) in [(10., 3.), (4., 16.), (16., 16.)] {
                        draw(&[
                            (x - 2., y - 2.),
                            (x + 2., y - 2.),
                            (x + 2., y + 2.),
                            (x - 2., y + 2.),
                            (x - 2., y - 2.),
                        ]);
                    }
                }
                View::Flows => {
                    draw(&[(1., 4.), (6., 4.), (14., 15.), (19., 15.)]);
                    draw(&[(1., 15.), (6., 15.), (14., 4.), (19., 4.)]);
                    draw(&[(16., 1.), (19., 4.), (16., 7.)]);
                }
                View::Heatmap => {
                    for y in [4., 10., 16.] {
                        for x in [3., 9., 15.] {
                            draw(&[(x, y), (x + 3., y)]);
                        }
                    }
                }
                View::Packets => {
                    draw(&[(2., 2.), (18., 2.), (18., 18.), (2., 18.), (2., 2.)]);
                    for y in [6., 10., 14.] {
                        draw(&[(5., y), (15., y)]);
                    }
                }
            }
            if let Ok(path) = path.build() {
                window.paint_path(path, rgb(if active { MINT } else { DIM }));
            }
        },
    )
    .w(px(20.))
    .h(px(20.))
    .flex_none()
}

impl AppView {
    fn open_dialog(&mut self, mmdb: bool, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: mmdb,
            prompt: Some(
                if mmdb {
                    "Load local MMDB"
                } else {
                    "Open capture"
                }
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(Ok(Some(paths))) => {
                        if mmdb {
                            Self::load_mmdb(paths, cx);
                        } else if let Some(path) = paths.into_iter().next() {
                            this.open_capture(path);
                        }
                    }
                    Ok(Ok(None)) => return,
                    Ok(Err(e)) => {
                        this.status =
                            format!("File dialog: {e}. Drop a file onto the window instead.")
                    }
                    Err(_) => {
                        this.status =
                            "File dialog unavailable. Drop a file onto the window instead.".into()
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn open_capture(&mut self, path: PathBuf) {
        self.status.clear();
        self.stop_replay();
        self.send(Command::Open(path));
    }
    fn save_recovery(&self, cx: &mut Context<Self>) {
        let path = cx.prompt_for_new_path(Path::new("."), Some("pktbite-recovery.pcapng"));
        cx.spawn(async move |this, cx| {
            let result = path.await;
            let _ = this.update(cx, |this, cx| {
                match result {
                    Ok(Ok(Some(path))) => this.send(Command::SaveRecovery(path)),
                    Ok(Ok(None)) => return,
                    Ok(Err(e)) => this.status = e.to_string(),
                    Err(_) => this.status = "Recovery dialog unavailable".into(),
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn toggle(&mut self, drawer: Drawer, cx: &mut Context<Self>) {
        self.drawer = (self.drawer != Some(drawer)).then_some(drawer);
        if self.drawer == Some(Drawer::Devices) {
            self.send(Command::Devices);
        }
        cx.notify();
    }
    fn detach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(handle) = self.detached {
            if handle == window.window_handle() {
                window.remove_window();
            } else {
                let _ = handle.update(cx, |_, window, _| window.remove_window());
            }
            return;
        }
        if self.closing || self.inspector.opening_detached {
            return;
        }
        self.inspector.opening_detached = true;
        let dock = window.window_handle();
        let owner = cx.entity();
        let opts = options("Pktbite · Packet inspector", 1060., 690., cx);
        let task = cx.open_window(opts, move |window, cx| {
            let handle = window.window_handle();
            owner.update(cx, |this, cx| {
                this.inspector.opening_detached = false;
                this.detached = Some(handle);
                this.inspector.focus_stream(window, cx);
                cx.notify();
            });
            cx.new(|cx| {
                cx.observe(&owner, |_, _, cx| cx.notify()).detach();
                cx.on_release(move |panel: &mut InspectorWindow, cx| {
                    panel.0.update(cx, |this, cx| {
                        if this.detached == Some(handle) {
                            this.detached = None;
                            if !this.closing {
                                let _ = dock.update(cx, |_, window, cx| {
                                    if this.view == View::Packets {
                                        this.inspector.focus_stream(window, cx);
                                    }
                                    window.activate_window();
                                });
                            }
                            cx.notify();
                        }
                    });
                })
                .detach();
                InspectorWindow(owner)
            })
        });
        cx.spawn(async move |this, cx| {
            if let Err(e) = task.await {
                let _ = this.update(cx, |this, cx| {
                    this.inspector.opening_detached = false;
                    this.status = e.to_string();
                    cx.notify();
                });
            }
        })
        .detach();
    }
    fn shortcuts(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        if mods.control {
            match key {
                "o" => self.open_dialog(false, cx),
                "f" | "l" => self.filter.update(cx, |input, cx| input.focus(window, cx)),
                "w" | "q" => self.close(cx),
                "b" => self.layout.sidebar = !self.layout.sidebar,
                "p" => self.pause_or_play(cx),
                "," => self.toggle(Drawer::Settings, cx),
                "1" | "2" | "3" | "4" | "5" | "6" | "7" => {
                    self.navigate(VIEWS[(key.as_bytes()[0] - b'1') as usize].0, cx)
                }
                _ => return,
            }
        } else if mods.alt && key == "left" {
            self.back(window, cx);
        } else if key == "escape"
            && (self.drawer.is_some() || self.filter.focus_handle(cx).is_focused(window))
        {
            self.drawer = None;
            self.focus_handle.focus(window, cx);
        } else {
            return;
        }
        cx.stop_propagation();
        window.prevent_default();
        cx.notify();
    }
    fn toolbar(&self, window: &Window, cx: &Context<Self>) -> Div {
        let compact = window.viewport_size().width < ui_px(760.).to_pixels(window.rem_size());
        let live = self.meta.running;
        let mode = if self.closing {
            "DRAINING"
        } else if self.paused {
            "FROZEN"
        } else if live {
            "LIVE"
        } else if self.playing() {
            "REPLAY"
        } else {
            match self.meta.source {
                Source::Empty => "IDLE",
                Source::Live(_) => "STOPPED",
                Source::Offline(_) => "FILE",
            }
        };
        let mut filter = row()
            .flex_1()
            .min_w(ui_px(if compact { 210. } else { 270. }))
            .gap_2()
            .when(compact, |s| s.gap_1())
            .child(field(&self.filter))
            .child(
                button("filter", "Apply", !self.query.text().is_empty())
                    .on_click(cx.listener(|this, _, w, cx| this.submit(w, cx))),
            );
        if !self.query.is_empty() {
            filter = filter.child(
                button("clear-filter", "Clear", false)
                    .on_click(cx.listener(|this, _, w, cx| this.clear_filter(w, cx))),
            );
        }
        let mut top = row()
            .flex_none()
            .flex_wrap()
            .min_h(ui_px(49.))
            .gap_2()
            .px_3()
            .py(ui_px(10.))
            .when(compact, |s| s.px_2().py_1().gap_1().min_h(ui_px(39.)))
            .bg(rgb(PANEL))
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(
                row()
                    .id("brand")
                    .tab_index(0)
                    .role(Role::Button)
                    .aria_label("Toggle navigation labels")
                    .flex_none()
                    .border_1()
                    .border_color(transparent_black())
                    .focus_visible(|s| s.border_color(rgb(MINT)))
                    .cursor_pointer()
                    .gap_2()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.layout.sidebar = !this.layout.sidebar;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_color(rgb(MINT))
                            .font_weight(FontWeight::BOLD)
                            .text_xl()
                            .child("≡"),
                    )
                    .when(!compact, |s| {
                        s.child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .text_base()
                                .child("PKTBITE"),
                        )
                    }),
            )
            .child(
                div()
                    .flex_none()
                    .px_1()
                    .text_size(ui_px(11.))
                    .text_color(rgb(if self.paused {
                        GOLD
                    } else if live || self.playing() {
                        MINT
                    } else {
                        DIM
                    }))
                    .child(mode),
            )
            .child(
                button("open", "Open", false)
                    .on_click(cx.listener(|this, _, _, cx| this.open_dialog(false, cx))),
            )
            .child(
                button(
                    "devices",
                    match &self.meta.source {
                        Source::Live(d) => d.clone(),
                        _ => "Capture".into(),
                    },
                    self.drawer == Some(Drawer::Devices),
                )
                .max_w(ui_px(122.))
                .overflow_hidden()
                .on_click(cx.listener(|this, _, _, cx| this.toggle(Drawer::Devices, cx))),
            )
            .child(filter);
        if live || matches!(self.meta.source, Source::Offline(_)) {
            top = top.child(
                button(
                    "pause",
                    if live {
                        if self.paused { "Resume" } else { "Freeze" }
                    } else if self.playing() {
                        "Pause"
                    } else {
                        "Play"
                    },
                    self.playing() || self.paused,
                )
                .on_click(cx.listener(|this, _, _, cx| this.pause_or_play(cx))),
            );
        }
        if live {
            top = top.child(
                button("stop", "Stop", false)
                    .text_color(rgb(0xff828c))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.paused = false;
                        this.send(Command::Stop);
                        cx.notify();
                    })),
            )
        }
        top.child(
            button(
                "settings",
                "Settings",
                self.drawer == Some(Drawer::Settings),
            )
            .on_click(cx.listener(|this, _, _, cx| this.toggle(Drawer::Settings, cx))),
        )
    }
    fn sidebar(&self, cx: &Context<Self>) -> Stateful<Div> {
        let wide = self.layout.sidebar;
        column()
            .id("navigation")
            .overflow_y_scroll()
            .flex_none()
            .w(ui_px(if wide { 146. } else { 49. }))
            .border_r_1()
            .border_color(rgb(BORDER))
            .bg(rgb(0x0d1218))
            .py_2()
            .gap_1()
            .child(
                row()
                    .px_2()
                    .flex_none()
                    .min_h(px(35.))
                    .when(!self.history.is_empty(), |s| {
                        s.child(
                            button("back", if wide { "‹  Back" } else { "‹" }, false)
                                .aria_label("Back")
                                .on_click(cx.listener(|this, _, window, cx| this.back(window, cx))),
                        )
                    })
                    .when(self.history.is_empty() && wide, |s| {
                        s.child(label("WORKSPACE").pl_1())
                    }),
            )
            .children(VIEWS.iter().enumerate().map(|(i, &(view, name, _))| {
                let active = view == self.view;
                row()
                    .id(("view", i))
                    .role(Role::Button)
                    .tab_index(0)
                    .aria_label(name)
                    .h(px(41.))
                    .min_h(ui_px(23.))
                    .gap_2()
                    .pl_3()
                    .cursor_pointer()
                    .border_l_2()
                    .border_color(rgb(if active { MINT } else { 0x0d1218 }))
                    .when(active, |s| s.bg(rgb(0x102f2c)).text_color(rgb(MINT)))
                    .hover(|s| s.bg(rgb(0x1c2a35)))
                    .child(icon(view, active))
                    .when(wide, |s| s.child(name))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.focus_handle.focus(window, cx);
                        this.navigate(view, cx);
                    }))
            }))
            .child(div().flex_1())
            .child(
                row().flex_none().justify_center().child(
                    button(
                        "detach",
                        if !wide {
                            "↗"
                        } else if self.detached.is_some() {
                            "Dock inspector"
                        } else {
                            "Pop out packets"
                        },
                        self.detached.is_some(),
                    )
                    .aria_label("Toggle separate packet window")
                    .on_click(cx.listener(|this, _, window, cx| this.detach(window, cx))),
                ),
            )
    }
    fn settings(&self, cx: &Context<Self>) -> Div {
        column().gap_3().child(heading("Workspace settings"))
            .child(button("motion",if self.motion{"Motion: on"}else{"Motion: reduced"},self.motion).on_click(cx.listener(|this,_,_,cx|{this.motion=!this.motion;cx.notify();})))
            .child(button("sidebar","Navigation labels",self.layout.sidebar).on_click(cx.listener(|this,_,_,cx|{this.layout.sidebar=!this.layout.sidebar;cx.notify();})))
            .child(button("detail","Map selection panel",self.layout.detail).on_click(cx.listener(|this,_,_,cx|{this.layout.detail=!this.layout.detail;cx.notify();})))
            .child(button("list","Map packet list",self.layout.list).on_click(cx.listener(|this,_,_,cx|{this.layout.list=!this.layout.list;cx.notify();})))
            .child(button("save-layout","Save layout and start view",false).on_click(cx.listener(|this,_,_,cx|{
                this.layout.view=this.view;this.layout.motion=this.motion;
                this.status=match this.layout.save(){Ok(())=>"Layout saved".into(),Err(e)=>format!("Save layout: {e}")};
                this.drawer=None;cx.notify();
            })))
            .child(heading("Local geolocation"))
            .child(label("Add a City or Country database and an optional ASN database. IP addresses stay on this machine."))
            .child(button("load-mmdb","Load MMDB…",false).on_click(cx.listener(|this,_,_,cx|{this.drawer=None;this.open_dialog(true,cx);cx.notify();})))
            .child(heading("Shortcuts"))
            .children(["Ctrl+1…7    Switch view","Ctrl++ / Ctrl+-    Increase / decrease font size","Ctrl+O    Open capture","Ctrl+F    Filter or #frame number","Ctrl+P    Freeze live / play file","Ctrl+D    Separate packet window","Alt+Left    Back","Esc    Close panel"].map(label))
    }
    fn drawer(&self, drawer: Drawer, cx: &Context<Self>) -> Stateful<Div> {
        let content = match drawer {
            Drawer::Settings => self.settings(cx),
            Drawer::Devices => column()
                .gap_3()
                .child(heading("Live monitor"))
                .child(label("Select a device to start. Traffic is kept in a rolling memory window, not recorded to disk."))
                .child(row().child(field(&self.bpf)))
                .child(button("refresh-devices", "Refresh interfaces", false).on_click(
                    cx.listener(|this, _, _, _| this.send(Command::Devices)),
                ))
                .when(self.devices.is_empty(), |s| s.child(label("No capture interfaces available")))
                .children(self.devices.iter().enumerate().map(|(i, d)| {
                    let device = d.name.clone();
                    column().flex_none().gap_1()
                        .child(button(("device", i), device.clone(), false).on_click(
                            cx.listener(move |this, _, _, cx| {
                                let bpf = this.bpf.read(cx).value().to_string();
                                this.drawer = None;
                                this.status.clear();
                                this.send(Command::StartLive { device: device.clone(), bpf });
                                cx.notify();
                            }),
                        ))
                        .child(label(d.label()))
                })),
        };
        column()
            .id(("drawer", drawer as usize))
            .absolute()
            .right_0()
            .top_0()
            .bottom_0()
            .w(ui_px(321.))
            .p_4()
            .gap_2()
            .bg(rgb(PANEL))
            .border_l_1()
            .border_color(rgb(BORDER))
            .occlude()
            .overflow_y_scroll()
            .child(row().flex_none().justify_end().child(
                button("close-drawer", "Close", false).on_click(cx.listener(|this, _, _, cx| {
                    this.drawer = None;
                    cx.notify();
                })),
            ))
            .child(content.flex_none())
    }
    fn welcome(&self, cx: &Context<Self>) -> Div {
        column()
            .flex_1()
            .justify_center()
            .items_center()
            .text_center()
            .px_3()
            .gap_4()
            .child(
                div()
                    .text_color(rgb(MINT))
                    .font_weight(FontWeight::BOLD)
                    .child("PKTBITE   /   PACKET ANALYSIS"),
            )
            .child(
                div()
                    .text_size(ui_px(28.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Choose a capture source"),
            )
            .child(label(
                "Drop a PCAP or PCAPNG file here, or start a live monitor.",
            ))
            .child(
                row()
                    .flex_wrap()
                    .justify_center()
                    .gap_3()
                    .child(
                        button("welcome-file", "Open capture  ·  Ctrl+O", true)
                            .on_click(cx.listener(|this, _, _, cx| this.open_dialog(false, cx))),
                    )
                    .child(
                        button("welcome-live", "Choose interface", false).on_click(
                            cx.listener(|this, _, _, cx| this.toggle(Drawer::Devices, cx)),
                        ),
                    ),
            )
            .child(label("Local analysis  ·  No external IP lookups"))
    }
    fn summary(&self, cx: &Context<Self>) -> Stateful<Div> {
        let panel = column()
            .id("selection")
            .bg(rgb(PANEL))
            .p_3()
            .gap_3()
            .h_full()
            .overflow_y_scroll()
            .child(heading("Selected flow").flex_none());
        let Some(p) = self.current() else {
            return panel.child(label("Select an endpoint, link or packet."));
        };
        let id = p.frame.id;
        let src = p.parsed.src_display();
        let dst = p.parsed.dst_display();
        let rtt = p.analysis.rtt_ns.map_or_else(
            || "Not measured".into(),
            |ns| format!("{:.3} ms", ns as f64 / 1e6),
        );
        panel
            .child(
                div()
                    .flex_none()
                    .text_color(rgb(GOLD))
                    .child(format!("{}   ·   #{id}", p.parsed.label())),
            )
            .children(
                [
                    ("Source", src),
                    ("Destination", dst),
                    ("Interface", p.frame.iface.to_string()),
                    (
                        "Session",
                        if p.analysis.session == 0 {
                            "—".into()
                        } else {
                            p.analysis.session.to_string()
                        },
                    ),
                    ("Frame", format!("{} bytes", p.frame.original_len)),
                    ("RTT", rtt),
                ]
                .map(|(key, value)| {
                    column()
                        .flex_none()
                        .gap_1()
                        .child(label(key))
                        .child(div().font_family("monospace").child(value))
                }),
            )
            .child(
                button("selection-detail", "Inspect packet", true)
                    .on_click(cx.listener(|this, _, _, cx| this.navigate(View::Packets, cx))),
            )
            .when(p.flow_key().is_some(), |panel| {
                panel.child(button("selection-flow", "Narrow to flow", false).on_click(
                    cx.listener(move |this, _, _, cx| this.focus(Scope::Session(id), cx)),
                ))
            })
    }
    fn geography_layout(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let viewport = window.viewport_size();
        let wide =
            self.layout.detail && viewport.width >= ui_px(1090.).to_pixels(window.rem_size());
        let width = self
            .layout
            .width
            .clamp(220., (f32::from(viewport.width) * 0.32).max(220.));
        let height = self
            .layout
            .height
            .clamp(95., (f32::from(viewport.height) * 0.4).max(95.));
        let mut area = div()
            .flex()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .child(self.geography(window, cx));
        if wide {
            area = area
                .child(
                    div()
                        .id("resize-x")
                        .w(px(5.))
                        .h_full()
                        .cursor(CursorStyle::ResizeLeftRight)
                        .bg(rgb(BORDER))
                        .hover(|s| s.bg(rgb(MINT)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, e: &MouseDownEvent, _, _| {
                                this.resize = Some(Resize::Width(e.position.x, width))
                            }),
                        ),
                )
                .child(column().flex_none().w(px(width)).child(self.summary(cx)));
        }
        let mut content = column().flex_1().child(area);
        if self.layout.list
            && self.detached.is_none()
            && self.view != View::Globe
            && viewport.height >= ui_px(500.).to_pixels(window.rem_size())
        {
            content = content
                .child(
                    div()
                        .id("resize-y")
                        .h(px(5.))
                        .w_full()
                        .cursor(CursorStyle::ResizeUpDown)
                        .bg(rgb(BORDER))
                        .hover(|s| s.bg(rgb(MINT)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, e: &MouseDownEvent, _, _| {
                                this.resize = Some(Resize::Height(e.position.y, height))
                            }),
                        ),
                )
                .child(
                    column()
                        .flex_none()
                        .h(px(height))
                        .child(self.packet_list(window, cx)),
                );
        }
        content.into_any_element()
    }
    fn statusbar(&self) -> Div {
        let source = match &self.meta.source {
            Source::Offline(p) => p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            Source::Live(name) => name.clone(),
            Source::Empty => "No source".into(),
        };
        let start = self.meta.offset + u64::from(!self.visible.is_empty());
        let end = self.meta.offset + self.visible.len() as u64;
        let stats = self.held.as_ref().unwrap_or(&self.meta);
        row()
            .min_h(ui_px(26.))
            .flex_none()
            .flex_wrap()
            .gap_x_4()
            .px_3()
            .bg(rgb(PANEL))
            .border_t_1()
            .border_color(rgb(BORDER))
            .text_size(ui_px(11.))
            .text_color(rgb(DIM))
            .child(
                div()
                    .flex_1()
                    .truncate()
                    .text_color(rgb(TEXT))
                    .child(source),
            )
            .when(self.meta.indexing, |s| {
                s.child(
                    div()
                        .text_color(rgb(GOLD))
                        .child(format!("Indexing {}%", self.meta.progress)),
                )
            })
            .child(format!("Total {}  ·  {} B", stats.total, stats.bytes))
            .child(format!(
                "View {start}–{end} / {} matches",
                self.meta.matched
            ))
            .when(matches!(self.meta.source, Source::Live(_)), |s| {
                s.child(format!(
                    "Kernel drops {}  ·  Discarded {}  ·  Lag {}",
                    if stats.kernel.has_totals() {
                        stats.kernel.dropped.to_string()
                    } else {
                        "—".into()
                    },
                    stats.discarded,
                    stats
                        .lag_ns
                        .map_or_else(|| "—".into(), |ns| format!("{:.1} ms", ns as f64 / 1e6))
                ))
            })
            .child("Local only")
    }
}

impl AppView {
    fn base(&self, window: &mut Window, cx: &Context<Self>) -> Stateful<Div> {
        window.set_rem_size(px(self.layout.font_size.into()));
        // Transient controls (like Dismiss or Stop) can disappear while focused.
        if !self.focus_handle.is_focused(window) {
            let root = self.focus_handle.clone();
            window.on_next_frame(move |w, cx| {
                if w.focused(cx).is_none_or(|f| !f.is_rendered(w)) {
                    root.focus(w, cx);
                }
            });
        }
        column()
            .id("workspace")
            .track_focus(&self.focus_handle)
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .text_size(ui_px(13.))
            .overflow_hidden()
            .capture_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let key = &event.keystroke;
                if !key.modifiers.control || key.modifiers.alt || key.modifiers.platform {
                    return;
                }
                let size = this.layout.font_size;
                match key.key.as_str() {
                    "d" => this.detach(window, cx),
                    "+" | "=" | "add" => this.layout.set_font_size(size + 1),
                    "-" | "subtract" => this.layout.set_font_size(size - 1),
                    _ => return,
                }
                cx.stop_propagation();
                window.prevent_default();
                cx.notify();
            }))
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let base = self.base(window, cx);
        let content = match self.view {
            View::Dashboard if self.meta.source == Source::Empty => {
                self.welcome(cx).into_any_element()
            }
            View::Dashboard => self.dashboard(window, cx),
            View::Flows => self.flows(window, cx),
            View::Heatmap => self.heatmap(window, cx),
            View::Map | View::Globe | View::Wiremap => self.geography_layout(window, cx),
            View::Packets if self.detached.is_some() => column()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_3()
                .child(heading("Packet inspector is in a separate window"))
                .child(
                    button("reattach", "Dock here", true)
                        .on_click(cx.listener(|this, _, window, cx| this.detach(window, cx))),
                )
                .into_any_element(),
            View::Packets => self.inspector(window, cx),
        };
        let mut main = column().flex_1().when(
            matches!(self.view, View::Flows | View::Heatmap)
                || (self.view == View::Dashboard && self.meta.source != Source::Empty),
            |s| s.min_w(ui_px(680.)),
        );
        if self.query.scoped() {
            main = main.child(
                row()
                    .px_3()
                    .h(ui_px(34.))
                    .flex_none()
                    .gap_2()
                    .bg(rgb(0x241f18))
                    .child(
                        div()
                            .flex_1()
                            .truncate()
                            .text_color(rgb(GOLD))
                            .child(self.query.summary()),
                    )
                    .child(
                        button("unfocus", "Remove scope", false).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.remember();
                                let mut query = this.query.clone();
                                query.clear_scopes();
                                this.apply(query);
                                cx.notify();
                            },
                        )),
                    ),
            );
        }
        if self.meta.recovery_pending {
            main = main.child(
                row()
                    .px_3()
                    .gap_3()
                    .flex_none()
                    .child("Unsaved frames after a capture failure")
                    .child(
                        button("recover", "Save recovery…", true)
                            .on_click(cx.listener(|this, _, _, cx| this.save_recovery(cx))),
                    ),
            );
        }
        if !self.status.is_empty() || self.meta.warning.is_some() {
            let text = if self.status.is_empty() {
                self.meta.warning.clone().unwrap_or_default()
            } else {
                self.status.clone()
            };
            main = main.child(
                row()
                    .px_3()
                    .py_1()
                    .gap_2()
                    .flex_none()
                    .bg(rgb(0x34281e))
                    .text_color(rgb(GOLD))
                    .child(
                        div()
                            .id("notice-text")
                            .flex_1()
                            .min_w_0()
                            .max_h(ui_px(72.))
                            .overflow_y_scroll()
                            .child(text),
                    )
                    .when(!self.status.is_empty(), |s| {
                        s.child(button("dismiss", "Dismiss", false).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.status.clear();
                                cx.notify();
                            },
                        )))
                    }),
            );
        }
        main = main.child(content);
        if self.meta.source != Source::Empty {
            main = main.child(self.timebar(cx));
        }
        base.capture_key_down(cx.listener(Self::shortcuts))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                let mut databases = Vec::new();
                let mut capture = None;
                for path in paths.paths() {
                    if path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("mmdb"))
                    {
                        databases.push(path.clone());
                    } else if capture.is_none() {
                        capture = Some(path.clone());
                    }
                }
                if let Some(path) = capture {
                    this.open_capture(path);
                }
                Self::load_mmdb(databases, cx);
                cx.notify();
            }))
            .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, window, cx| {
                if !e.dragging() {
                    this.resize = None;
                    return;
                }
                match this.resize {
                    Some(Resize::Width(x, width)) => {
                        this.layout.width = (width + f32::from(x - e.position.x)).clamp(
                            220.,
                            (f32::from(window.viewport_size().width) * 0.32).max(220.),
                        )
                    }
                    Some(Resize::Height(y, height)) => {
                        this.layout.height = (height + f32::from(y - e.position.y)).clamp(
                            95.,
                            (f32::from(window.viewport_size().height) * 0.4).max(95.),
                        )
                    }
                    None => return,
                }
                cx.notify();
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.resize = None),
            )
            .child(self.toolbar(window, cx))
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(self.sidebar(cx))
                    .child(
                        column()
                            .id("workspace-content")
                            .flex_1()
                            .overflow_x_scroll()
                            .restrict_scroll_to_axis()
                            .child(main),
                    )
                    .when_some(self.drawer, |s, d| s.child(self.drawer(d, cx))),
            )
            .child(self.statusbar())
    }
}

struct InspectorWindow(Entity<AppView>);
impl Render for InspectorWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.0.update(cx, |this, cx| {
            this.base(window, cx).child(this.inspector(window, cx))
        })
    }
}

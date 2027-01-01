use super::*;
use crate::state::GlobeStyle;
use crate::theme::{
    ACCENT, AMBER, BG, BORDER, CONTROL, DIM, GREEN, HOVER, MONO, PANEL, RAIL, RED, SELECTED, TEXT,
    button_base, column, heading, muted as label, primary, row,
};
use gpui_base::Input;
use std::path::Path;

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

struct Hint(SharedString);

impl Render for Hint {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("workspace-hint")
            .role(Role::Tooltip)
            .max_w(ui_px(380.))
            .max_h(ui_px(260.))
            .overflow_hidden()
            .px_3()
            .py_2()
            .bg(rgb(CONTROL))
            .border_1()
            .border_color(rgb(BORDER))
            .rounded_md()
            .shadow_md()
            .text_xs()
            .text_color(rgb(TEXT))
            .child(self.0.clone())
    }
}

pub(super) fn hint(
    text: impl Into<SharedString>,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |_, cx| cx.new(|_| Hint(text.clone())).into()
}

fn action(id: impl Into<ElementId>, name: impl Into<SharedString>) -> Stateful<Div> {
    button_base(id, name)
        .hover(|s| s.bg(rgb(HOVER)))
        .focus_visible(|s| s.border_color(rgb(ACCENT)))
}

pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
) -> Stateful<Div> {
    let label = label.into();
    action(id, label.clone())
        .h(ui_px(28.))
        .px_2()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(if active { ACCENT } else { TEXT }))
        .bg(rgb(if active { SELECTED } else { CONTROL }))
        .child(label)
}

#[derive(Clone, Copy)]
enum Glyph {
    Brand,
    Page(View),
    Folder,
    Sliders,
    Search,
    Close,
    Down,
    Pause,
    Play,
    Stop,
    Back,
    Detach,
    Shield,
}

fn icon(glyph: Glyph, color: u32, size: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, (), window, _| {
            let scale = f32::from(b.size.width) / 20.;
            let filled = matches!(glyph, Glyph::Brand);
            let mut path = if filled {
                PathBuilder::fill()
            } else {
                PathBuilder::stroke(px((1.55 * scale).max(1.25)))
            };
            let p = |x: f32, y: f32| b.origin + point(px(x * scale), px(y * scale));
            let mut draw = |pts: &[(f32, f32)]| {
                path.move_to(p(pts[0].0, pts[0].1));
                for &(x, y) in &pts[1..] {
                    path.line_to(p(x, y));
                }
                if filled {
                    path.close();
                }
            };
            let ellipse = |x: f32, y: f32, rx: f32, ry: f32| -> [(f32, f32); 25] {
                std::array::from_fn(|i| {
                    let t = i as f32 * std::f32::consts::TAU / 24.;
                    (x + rx * t.cos(), y + ry * t.sin())
                })
            };
            match glyph {
                Glyph::Brand => {
                    draw(&[
                        (0., 0.),
                        (15.7, 0.),
                        (20., 3.4),
                        (16.2, 7.),
                        (11.8, 4.),
                        (0., 4.),
                    ]);
                    draw(&[
                        (0., 6.6),
                        (9., 6.6),
                        (13.5, 10.),
                        (9.4, 13.6),
                        (0., 13.6),
                        (3.8, 10.),
                    ]);
                    draw(&[(0., 16.), (6.3, 16.), (2.1, 20.), (0., 20.)]);
                }
                Glyph::Page(View::Dashboard | View::Packets) => {
                    draw(&[
                        (2.5, 2.5),
                        (17.5, 2.5),
                        (17.5, 17.5),
                        (2.5, 17.5),
                        (2.5, 2.),
                    ]);
                    if matches!(glyph, Glyph::Page(View::Dashboard)) {
                        draw(&[(9., 3.), (9., 17.)]);
                        draw(&[(9., 9.), (17., 9.)]);
                    } else {
                        for y in [7.5, 12.5] {
                            draw(&[(3., y), (17., y)]);
                        }
                    }
                }
                Glyph::Page(View::Map) => {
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
                Glyph::Page(View::Globe) => {
                    draw(&ellipse(10., 10., 8., 8.));
                    draw(&ellipse(10., 10., 3.5, 8.));
                    draw(&[(2., 10.), (18., 10.)]);
                }
                Glyph::Page(View::Wiremap) => {
                    draw(&ellipse(10., 10., 2.5, 2.5));
                    for i in 0..6 {
                        let t = i as f32 * std::f32::consts::TAU / 6.;
                        let pos = |r| (10. + r * t.sin(), 10. + r * t.cos());
                        draw(&[pos(2.5), pos(6.4)]);
                        let (x, y) = pos(8.);
                        draw(&ellipse(x, y, 1.45, 1.45));
                    }
                }
                Glyph::Page(View::Flows) => {
                    draw(&[(1., 14.), (7., 7.), (12., 12.), (19., 4.)]);
                    for (x, y) in [(2., 13.), (7., 7.), (12., 12.), (18., 5.)] {
                        draw(&ellipse(x, y, 1., 1.));
                    }
                }
                Glyph::Page(View::Heatmap) => {
                    for (x, y) in [(3., 11.), (9., 3.), (15., 7.)] {
                        draw(&[(x, y), (x + 2., y), (x + 2., 17.), (x, 17.), (x, y)]);
                    }
                }
                Glyph::Page(View::Orbit) => {
                    draw(&ellipse(10., 10., 7.8, 7.8));
                    draw(&ellipse(10., 10., 2., 2.));
                    draw(&[(10., 0.), (10., 5.)]);
                    draw(&[(15., 10.), (20., 10.)]);
                    draw(&[(10., 15.), (10., 20.)]);
                    draw(&[(0., 10.), (5., 10.)]);
                }
                Glyph::Folder => {
                    draw(&[
                        (18., 6.),
                        (10., 6.),
                        (8., 4.),
                        (2., 4.),
                        (2., 17.),
                        (16., 17.),
                        (19., 9.),
                        (5., 9.),
                        (2., 17.),
                    ]);
                }
                Glyph::Sliders => {
                    for (x, y) in [(12., 4.), (7., 10.), (12., 16.)] {
                        draw(&[(2., y), (x - 2., y)]);
                        draw(&[(x + 2., y), (18., y)]);
                        draw(&[(x, y - 2.5), (x, y + 2.5)]);
                    }
                }
                Glyph::Search => {
                    draw(&ellipse(8., 8., 6., 6.));
                    draw(&[(12., 12.), (18., 18.)]);
                }
                Glyph::Down => draw(&[(3., 7.), (10., 14.), (17., 7.)]),
                Glyph::Close => {
                    draw(&[(4., 4.), (16., 16.)]);
                    draw(&[(4., 16.), (16., 4.)]);
                }
                Glyph::Pause => {
                    for x in [4., 12.] {
                        draw(&[(x, 4.), (x + 3., 4.), (x + 3., 16.), (x, 16.), (x, 4.)]);
                    }
                }
                Glyph::Play => draw(&[(5., 3.), (16., 10.), (5., 17.), (5., 3.)]),
                Glyph::Stop => draw(&[(4., 4.), (16., 4.), (16., 16.), (4., 16.), (4., 4.)]),
                Glyph::Back => {
                    draw(&[(9., 3.), (2., 10.), (9., 17.)]);
                    draw(&[(2., 10.), (18., 10.)]);
                }
                Glyph::Detach => {
                    draw(&[(9., 4.), (2., 4.), (2., 18.), (16., 18.), (16., 11.)]);
                    draw(&[(11., 2.), (18., 2.), (18., 9.)]);
                    draw(&[(18., 2.), (8., 12.)]);
                }
                Glyph::Shield => draw(&[
                    (10., 2.),
                    (17., 5.),
                    (16., 13.),
                    (13., 17.),
                    (10., 19.),
                    (7., 17.),
                    (4., 13.),
                    (3., 5.),
                    (10., 2.),
                ]),
            }
            if let Ok(path) = path.build() {
                window.paint_path(path, rgb(color));
            }
        },
    )
    .size(px(size))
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
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" => {
                    self.focus_handle.focus(window, cx);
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
        } else if key == "escape" && self.view == View::Orbit {
            self.orbit.reset();
        } else {
            return;
        }
        cx.stop_propagation();
        window.prevent_default();
        cx.notify();
    }
    fn toolbar(&self, width: f32, cx: &Context<Self>) -> Div {
        let compact = width < 890.;
        let wide = width >= 1200.;
        let live = self.meta.running;
        let offline = matches!(self.meta.source, Source::Offline(_));
        let (mode, color) = if self.closing {
            ("Draining", AMBER)
        } else if self.paused {
            ("Frozen", AMBER)
        } else if live {
            ("Live capture", GREEN)
        } else if self.playing() {
            ("Replay", GREEN)
        } else if self.timeline.replaying() {
            ("Paused", AMBER)
        } else {
            match self.meta.source {
                Source::Empty => ("Ready", DIM),
                Source::Live(_) => ("Stopped", DIM),
                Source::Offline(_) => ("Capture file", DIM),
            }
        };
        let device = match &self.meta.source {
            Source::Live(d) => d.as_str(),
            _ => "Interfaces",
        };
        let source = action("devices", format!("{mode} · {device} · Choose interface"))
            .tooltip(hint(format!(
                "{mode}  ·  {device}\nChoose a capture interface"
            )))
            .h(ui_px(36.))
            .gap_2()
            .px_1()
            .when(self.drawer == Some(Drawer::Devices), |s| {
                s.bg(rgb(SELECTED))
            })
            .on_click(cx.listener(|this, _, _, cx| this.toggle(Drawer::Devices, cx)))
            .child(
                row()
                    .size(ui_px(17.))
                    .justify_center()
                    .rounded_full()
                    .bg(rgb(color).alpha(0.18))
                    .child(div().size(ui_px(8.)).rounded_full().bg(rgb(color))),
            )
            .when(width >= 580., |s| {
                s.child(div().font_weight(FontWeight::MEDIUM).child(mode))
            })
            .when(wide, |s| {
                s.child(
                    div()
                        .max_w(ui_px(135.))
                        .ml_3()
                        .truncate()
                        .font_family(MONO)
                        .text_color(rgb(DIM))
                        .child(device.to_owned()),
                )
            })
            .child(icon(Glyph::Down, DIM, 13.));
        let filter = row()
            .flex_1()
            .h(ui_px(if compact { 34. } else { 41. }))
            .gap_1()
            .px_1()
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(if self.query.is_empty() {
                BORDER
            } else {
                ACCENT
            }))
            .rounded_lg()
            .child(
                action("filter", "Apply filter")
                    .size(ui_px(26.))
                    .tooltip(hint("Apply filter  ·  Enter"))
                    .child(icon(Glyph::Search, DIM, 16.))
                    .on_click(cx.listener(|this, _, w, cx| this.submit(w, cx))),
            )
            .child(
                row()
                    .flex_1()
                    .h_full()
                    .overflow_hidden()
                    .child(Input::new(&self.filter)),
            )
            .when(!self.query.is_empty(), |s| {
                s.child(
                    action("clear-filter", "Clear filter and scope")
                        .size(ui_px(26.))
                        .tooltip(hint("Clear filter and scope"))
                        .child(icon(Glyph::Close, TEXT, 15.))
                        .on_click(cx.listener(|this, _, w, cx| this.clear_filter(w, cx))),
                )
            })
            .when(wide && self.query.is_empty(), |s| {
                s.child(
                    action("focus-filter", "Focus filter")
                        .mr_1()
                        .px_1()
                        .rounded_sm()
                        .bg(rgb(CONTROL))
                        .border_color(rgb(BORDER))
                        .text_color(rgb(DIM))
                        .font_family(MONO)
                        .text_size(ui_px(11.))
                        .child("Ctrl F")
                        .on_click(cx.listener(|this, _, w, cx| {
                            this.filter.update(cx, |input, cx| input.focus(w, cx));
                        })),
                )
            });
        let mut top = row()
            .flex_1()
            .gap_2()
            .px_2()
            .when(!compact, |s| s.px_4().gap_3())
            .when(wide, |s| s.px_6().gap_4())
            .text_size(ui_px(14.))
            .whitespace_nowrap()
            .when(!compact, |s| {
                s.child(
                    action("wordmark", "Toggle navigation labels")
                        .px_1()
                        .text_size(ui_px(24.))
                        .font_weight(FontWeight::EXTRA_BOLD)
                        .tooltip(hint("Toggle navigation labels  ·  Ctrl+B"))
                        .child("pktbite")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.layout.sidebar = !this.layout.sidebar;
                            cx.notify();
                        })),
                )
                .child(div().w(px(1.)).h(ui_px(27.)).bg(rgb(BORDER)))
            })
            .child(source)
            .child(filter);
        if width >= 490. {
            top = top.children(self.elapsed().map(|clock| {
                clock
                    .text_size(ui_px(if compact { 12. } else { 14. }))
                    .when(wide, |s| s.ml_3())
            }));
        }
        top = top.child(
            action("settings", "Settings")
                .size(ui_px(32.))
                .tooltip(hint("Settings  ·  Ctrl+,"))
                .when(self.drawer == Some(Drawer::Settings), |s| {
                    s.bg(rgb(SELECTED))
                })
                .child(icon(Glyph::Sliders, DIM, 21.))
                .on_click(cx.listener(|this, _, _, cx| this.toggle(Drawer::Settings, cx))),
        );
        if live || offline {
            let (name, glyph) = if live {
                if self.paused {
                    ("Resume", Glyph::Play)
                } else {
                    ("Freeze", Glyph::Pause)
                }
            } else if self.playing() {
                ("Pause", Glyph::Pause)
            } else if self.timeline.replaying() {
                ("Resume", Glyph::Play)
            } else {
                ("Play", Glyph::Play)
            };
            top = top.child(
                action("pause", name)
                    .h(ui_px(if compact { 32. } else { 38. }))
                    .min_w(ui_px(32.))
                    .gap_2()
                    .bg(rgb(CONTROL))
                    .tooltip(hint(format!("{name}  ·  Ctrl+P")))
                    .child(icon(glyph, TEXT, 16.))
                    .when(!compact, |s| s.px_3().child(name))
                    .when(wide, |s| s.min_w(ui_px(116.)))
                    .on_click(cx.listener(|this, _, _, cx| this.pause_or_play(cx))),
            );
        }
        if live {
            top = top.child(
                action("stop", "Stop capture")
                    .h(ui_px(if compact { 32. } else { 38. }))
                    .min_w(ui_px(32.))
                    .gap_2()
                    .bg(rgb(ACCENT).alpha(0.09))
                    .border_color(rgb(ACCENT).alpha(0.3))
                    .text_color(rgb(RED))
                    .tooltip(hint("Stop capture"))
                    .child(icon(Glyph::Stop, RED, 16.))
                    .when(!compact, |s| {
                        s.px_3().child(if wide { "Stop capture" } else { "Stop" })
                    })
                    .when(wide, |s| s.min_w(ui_px(154.)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.paused = false;
                        this.send(Command::Stop);
                        cx.notify();
                    })),
            );
        }
        top
    }
    fn elapsed(&self) -> Option<Stateful<Div>> {
        let (a, b) = self.held.as_ref().unwrap_or(&self.meta).time_range?;
        let seconds = self
            .timeline
            .cursor_ns()
            .unwrap_or(b)
            .min(b)
            .saturating_sub(a)
            / 1_000_000_000;
        Some(
            div()
                .id("elapsed")
                .flex_none()
                .font_family(MONO)
                .text_color(rgb(DIM))
                .tooltip(hint("Elapsed capture time"))
                .child(format!(
                    "{:02}:{:02}:{:02}",
                    seconds / 3600,
                    seconds / 60 % 60,
                    seconds % 60
                )),
        )
    }
    fn sidebar(&self, window: &Window, cx: &Context<Self>) -> Stateful<Div> {
        let wide = self.layout.sidebar;
        let compact = window.viewport_size().height < px(740.);
        let rail_button =
            |id: ElementId, name: &'static str, glyph, active: bool, shortcut: &str| {
                let tip = SharedString::from(format!("{name}    {shortcut}"));
                row()
                    .id(id)
                    .role(Role::Button)
                    .tab_index(0)
                    .aria_label(tip.clone())
                    .aria_selected(active)
                    .tooltip(hint(tip))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(PANEL)))
                    .focus_visible(|s| s.bg(rgb(HOVER)))
                    .relative()
                    .flex_none()
                    .justify_center()
                    .h(px(if compact { 43. } else { 58. }))
                    .when(active, |s| {
                        s.child(
                            div()
                                .absolute()
                                .left_0()
                                .w(px(3.))
                                .h(px(31.))
                                .rounded_full()
                                .bg(rgb(ACCENT)),
                        )
                    })
                    .child(
                        row()
                            .justify_center()
                            .size(px(if compact { 37. } else { 44. }))
                            .gap_3()
                            .when(wide, |s| {
                                s.w_full().mx_2().pl_2().justify_start().whitespace_nowrap()
                            })
                            .rounded_lg()
                            .when(active, |s| s.bg(rgb(SELECTED)).text_color(rgb(ACCENT)))
                            .child(icon(glyph, if active { ACCENT } else { DIM }, 22.))
                            .when(wide, |s| s.child(div().text_xs().child(name))),
                    )
            };
        let detach = if self.detached.is_some() {
            "Dock inspector"
        } else {
            "Pop out packets"
        };
        column()
            .id("navigation")
            .overflow_y_scroll()
            .flex_none()
            .border_r_1()
            .border_color(rgb(BORDER))
            .bg(rgb(RAIL))
            .py_2()
            .children(VIEWS.iter().enumerate().map(|(i, &(view, name, _))| {
                rail_button(
                    ("view", i).into(),
                    name,
                    Glyph::Page(view),
                    view == self.view,
                    &format!("Ctrl+{}", i + 1),
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.focus_handle.focus(window, cx);
                    this.navigate(view, cx);
                }))
            }))
            .child(
                rail_button(
                    "open".into(),
                    "Open capture",
                    Glyph::Folder,
                    false,
                    "Ctrl+O",
                )
                .on_click(cx.listener(|this, _, _, cx| this.open_dialog(false, cx))),
            )
            .child(div().flex_1())
            .when(!self.history.is_empty(), |s| {
                s.child(
                    rail_button("back".into(), "Back", Glyph::Back, false, "Alt+Left")
                        .on_click(cx.listener(|this, _, w, cx| this.back(w, cx))),
                )
            })
            .child(
                rail_button(
                    "detach".into(),
                    detach,
                    Glyph::Detach,
                    self.detached.is_some(),
                    "Ctrl+D",
                )
                .on_click(cx.listener(|this, _, window, cx| this.detach(window, cx))),
            )
    }
    fn settings(&self, cx: &Context<Self>) -> Div {
        column().gap_3()
            .child(heading("Appearance"))
            .child(label("Globe style"))
            .children(GlobeStyle::ALL.chunks(2).map(|styles| {
                row().flex_none().gap_2().children(styles.iter().map(|&style| {
                    let selected = self.layout.globe_style == style;
                    action(("globe-style", style as usize), style.label())
                        .aria_selected(selected)
                        .flex_1().flex_col().gap_1().p_2().bg(rgb(BG))
                        .border_color(rgb(if selected { ACCENT } else { BORDER }))
                        .text_color(rgb(if selected { ACCENT } else { TEXT }))
                        .child(div().w_full().h(ui_px(72.)).flex_none().child(crate::geo::globe_preview(style)))
                        .child(style.label())
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.layout.globe_style = style;
                            cx.notify();
                        }))
                }))
            }))
            .child(button("motion", if self.motion { "Motion: on" } else { "Motion: reduced" }, self.motion)
                .on_click(cx.listener(|this, _, _, cx| { this.motion = !this.motion; cx.notify(); })))
            .child(button("sidebar", "Navigation labels", self.layout.sidebar)
                .on_click(cx.listener(|this, _, _, cx| { this.layout.sidebar = !this.layout.sidebar; cx.notify(); })))
            .child(button("detail", "Map selection panel", self.layout.detail)
                .on_click(cx.listener(|this, _, _, cx| { this.layout.detail = !this.layout.detail; cx.notify(); })))
            .child(button("list", "Map packet list", self.layout.list)
                .on_click(cx.listener(|this, _, _, cx| { this.layout.list = !this.layout.list; cx.notify(); })))
            .child(button("globe-list", "Globe packet list", self.layout.globe_list)
                .on_click(cx.listener(|this, _, _, cx| { this.layout.globe_list = !this.layout.globe_list; cx.notify(); })))
            .child(primary("save-layout", "Save layout and start view").on_click(cx.listener(|this, _, _, cx| {
                this.layout.view = this.view;
                this.layout.motion = this.motion;
                this.status = match this.layout.save() {
                    Ok(()) => "Layout saved".into(),
                    Err(e) => format!("Save layout: {e}"),
                };
                this.drawer = None;
                cx.notify();
            })))
            .child(heading("Local geolocation"))
            .child(label("Add a City or Country database and an optional ASN database. IP addresses stay on this machine."))
            .child(button("load-mmdb", "Load MMDB…", false).on_click(cx.listener(|this, _, _, cx| {
                this.drawer = None;
                this.open_dialog(true, cx);
                cx.notify();
            })))
            .child(heading("Shortcuts"))
            .children(["Ctrl+1…8    Switch view", "Ctrl+B    Navigation labels", "Ctrl++ / Ctrl+-    Increase / decrease font size",
                "Ctrl+O    Open capture", "Ctrl+F    Filter or #frame number", "Ctrl+P    Freeze live / play file",
                "Ctrl+D    Separate packet window", "Ctrl+,    Settings", "Shift+wheel    Scroll horizontally", "Alt+Left    Back", "Esc    Close panel"].map(label))
    }
    fn drawer(&self, drawer: Drawer, cx: &Context<Self>) -> Stateful<Div> {
        let content = match drawer {
            Drawer::Settings => self.settings(cx),
            Drawer::Devices => column()
                .gap_3()
                .child(label("Select a device to start. Traffic is kept in a rolling memory window, not recorded to disk."))
                .child(row().flex_none().h(ui_px(36.)).rounded_md().bg(rgb(BG)).border_1()
                    .border_color(rgb(BORDER)).px_2().overflow_hidden().child(Input::new(&self.bpf)))
                .child(button("refresh-devices", "Refresh interfaces", false).on_click(
                    cx.listener(|this, _, _, _| this.send(Command::Devices)),
                ))
                .when(self.devices.is_empty(), |s| s.child(label("No capture interfaces available")))
                .children(self.devices.iter().enumerate().map(|(i, d)| {
                    let device = d.name.clone();
                    column().flex_none().gap_1()
                        .child(action(("device", i), device.clone())
                            .bg(rgb(CONTROL)).text_color(rgb(TEXT)).h(ui_px(32.)).px_2()
                            .tooltip(hint(device.clone()))
                            .child(div().min_w_0().truncate().child(device.clone()))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let bpf = this.bpf.read(cx).value().to_string();
                                this.drawer = None;
                                this.status.clear();
                                this.send(Command::StartLive { device: device.clone(), bpf });
                                cx.notify();
                            })))
                        .child(label(d.label()))
                })),
        };
        column()
            .id(("drawer", drawer as usize))
            .absolute()
            .right_0()
            .top_0()
            .bottom_0()
            .w(ui_px(348.))
            .bg(rgb(PANEL))
            .border_l_1()
            .border_color(rgb(BORDER))
            .occlude()
            .child(
                row()
                    .flex_none()
                    .p_3()
                    .justify_between()
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .child(heading(if drawer == Drawer::Settings {
                        "Workspace settings"
                    } else {
                        "Live capture"
                    }))
                    .child(
                        action("close-drawer", "Close panel")
                            .size(ui_px(28.))
                            .child(icon(Glyph::Close, DIM, 18.))
                            .tooltip(hint("Close    Esc"))
                            .on_click(cx.listener(|this, _, w, cx| {
                                this.drawer = None;
                                this.focus_handle.focus(w, cx);
                                cx.notify();
                            })),
                    ),
            )
            .child(
                column()
                    .id(("drawer-content", drawer as usize))
                    .flex_1()
                    .p_4()
                    .overflow_scroll()
                    .child(content.flex_none()),
            )
    }
    fn welcome(&self, cx: &Context<Self>) -> Stateful<Div> {
        column()
            .id("welcome")
            .flex_1()
            .overflow_y_scroll()
            .child(div().flex_1())
            .child(
                column()
                    .flex_none()
                    .items_center()
                    .text_center()
                    .p_4()
                    .gap_4()
                    .child(icon(Glyph::Brand, ACCENT, 46.))
                    .child(
                        div()
                            .text_size(ui_px(28.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if self.view == View::Orbit {
                                "Start Orbit"
                            } else {
                                "Start Traffic Pulse"
                            }),
                    )
                    .child(label(
                        "Drop a PCAP or PCAPNG file here, or start a live capture.",
                    ))
                    .child(
                        row()
                            .flex_wrap()
                            .justify_center()
                            .gap_3()
                            .child(primary("welcome-file", "Open capture  ·  Ctrl+O").on_click(
                                cx.listener(|this, _, _, cx| this.open_dialog(false, cx)),
                            ))
                            .child(
                                button("welcome-live", "Choose interface", false)
                                    .h(ui_px(36.))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle(Drawer::Devices, cx)
                                    })),
                            ),
                    )
                    .child(label("Local analysis  ·  No external IP lookups")),
            )
            .child(div().flex_1())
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
                    .text_color(rgb(AMBER))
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
                    column().flex_none().gap_1().child(label(key)).child(
                        div()
                            .id(key)
                            .font_family(MONO)
                            .whitespace_nowrap()
                            .overflow_x_scroll()
                            .child(value),
                    )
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
        let min_split = if self.view != View::Globe {
            1090.
        } else if self.layout.sidebar {
            680.
        } else {
            550.
        };
        let wide =
            self.layout.detail && viewport.width >= ui_px(min_split).to_pixels(window.rem_size());
        let min_width = f32::from(ui_px(220.).to_pixels(window.rem_size())).max(220.);
        let width = self
            .layout
            .width
            .clamp(min_width, (f32::from(viewport.width) * 0.32).max(min_width));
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
                        .hover(|s| s.bg(rgb(ACCENT)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, e: &MouseDownEvent, _, _| {
                                this.resize = Some(Resize::Width(e.position.x, width))
                            }),
                        ),
                )
                .child(
                    column()
                        .flex_none()
                        .w(px(width))
                        .child(if self.view == View::Globe {
                            self.globe_summary(cx)
                        } else {
                            self.summary(cx)
                        }),
                );
        }
        let summary_below = self.view == View::Globe && self.layout.detail && !wide;
        let mut content = column()
            .id("map-workspace")
            .flex_1()
            .when(summary_below, |s| {
                s.overflow_y_scroll().restrict_scroll_to_axis()
            })
            .child(area.when(summary_below, |s| s.min_h(ui_px(218.))));
        let list = if self.view == View::Globe {
            self.layout.globe_list
        } else {
            self.layout.list
        };
        let show_list = list
            && self.detached.is_none()
            && viewport.height >= ui_px(500.).to_pixels(window.rem_size());
        if summary_below || show_list {
            content = content
                .child(
                    div()
                        .id("resize-y")
                        .h(px(5.))
                        .w_full()
                        .cursor(CursorStyle::ResizeUpDown)
                        .bg(rgb(BORDER))
                        .hover(|s| s.bg(rgb(ACCENT)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, e: &MouseDownEvent, _, _| {
                                this.resize = Some(Resize::Height(e.position.y, height))
                            }),
                        ),
                )
                .child(
                    column()
                        .h(px(height))
                        .min_h(if summary_below {
                            ui_px(154.).to_pixels(window.rem_size())
                        } else {
                            px(95.)
                        })
                        .flex_none()
                        .child(if summary_below {
                            self.globe_summary(cx).into_any_element()
                        } else {
                            self.packet_list(window, cx)
                        }),
                );
        }
        if summary_below && show_list {
            content = content.child(
                column()
                    .h(px(height))
                    .flex_none()
                    .child(self.packet_list(window, cx)),
            );
        }
        content.into_any_element()
    }
    fn statusbar(&self, width: f32, cx: &Context<Self>) -> Div {
        let stats = self.held.as_ref().unwrap_or(&self.meta);
        let start = self.meta.offset + u64::from(!self.visible.is_empty());
        let end = self.meta.offset + self.visible.len() as u64;
        let compact = width < 760.;
        let live = matches!(self.meta.source, Source::Live(_));
        let mut status = row()
            .flex_none()
            .h(ui_px(if compact { 32. } else { 46. }))
            .gap_3()
            .px_2()
            .when(!compact, |s| s.px_6().gap_6())
            .border_t_1()
            .border_color(rgb(BORDER))
            .text_xs()
            .text_color(rgb(DIM))
            .whitespace_nowrap()
            .child(
                row()
                    .id("privacy")
                    .flex_none()
                    .gap_2()
                    .tooltip(hint("Local analysis only · No external IP lookups"))
                    .child(icon(Glyph::Shield, DIM, 15.))
                    .when(!compact, |s| s.child("Local only")),
            )
            .when(self.meta.indexing, |s| {
                s.child(
                    div()
                        .flex_none()
                        .text_color(rgb(AMBER))
                        .child(format!("Indexing {}%", self.meta.progress)),
                )
            });
        if self.meta.source == Source::Empty {
            return status.child("No source");
        }
        let mut details = row()
            .id("status-details")
            .flex_1()
            .overflow_x_scroll()
            .restrict_scroll_to_axis()
            .gap_4()
            .font_family(MONO)
            .when(width < 490., |s| s.children(self.elapsed()));
        if let Source::Offline(path) = &self.meta.source {
            details = details.child(
                div()
                    .id("source-file")
                    .flex_none()
                    .max_w(ui_px(if compact { 128. } else { 240. }))
                    .truncate()
                    .text_color(rgb(TEXT))
                    .tooltip(hint(path.display().to_string()))
                    .child(
                        path.file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                    ),
            );
        }
        if let Source::Live(name) = &self.meta.source {
            if width < 1200. {
                details = details.child(div().flex_none().child(name.clone()));
            }
            let count = if self.meta.query.is_empty() {
                "frames in memory"
            } else {
                "matching frames in memory"
            };
            details = details.child(
                div()
                    .flex_none()
                    .child(format!("{} {count}", self.packets.len())),
            );
        }
        details = details
            .child(div().flex_none().child(format!(
                "Total {} · {}",
                stats.total,
                crate::telemetry::bytes(stats.bytes)
            )))
            .child(div().flex_none().child(format!(
                "View {start}–{end} / {} matches",
                self.meta.matched
            )));
        if live {
            let drops = if stats.kernel.has_totals() {
                stats.kernel.dropped.to_string()
            } else {
                "—".into()
            };
            let lag = stats
                .lag_ns
                .map_or_else(|| "—".into(), |ns| format!("{:.1} ms", ns as f64 / 1e6));
            details = details.child(
                div()
                    .flex_none()
                    .when(stats.kernel.dropped > 0 || stats.discarded > 0, |s| {
                        s.text_color(rgb(AMBER))
                    })
                    .child(format!(
                        "Kernel drops {drops} · Discarded {} · Lag {lag}",
                        stats.discarded
                    )),
            );
        }
        status = status.child(details);
        if live {
            status = status.child(
                row()
                    .flex_none()
                    .w(ui_px(if compact { 180. } else { 304. }))
                    .child(self.timebar(width, cx)),
            );
        }
        status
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
        let rail = if self.layout.sidebar {
            ui_px(164.).to_pixels(window.rem_size())
        } else if window.viewport_size().width < px(1100.) {
            px(56.)
        } else {
            px(73.)
        };
        let width = f32::from(window.viewport_size().width - rail)
            / f32::from(ui_px(1.).to_pixels(window.rem_size()));
        let content = match self.view {
            _ if !self.query.same(&self.meta.query) => column()
                .flex_1()
                .items_center()
                .justify_center()
                .child(label("Applying filter…"))
                .into_any_element(),
            View::Dashboard | View::Orbit if self.meta.source == Source::Empty => {
                self.welcome(cx).into_any_element()
            }
            View::Dashboard => self.pulse_view(window, cx),
            View::Orbit => self.orbit_view(window, cx),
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
        let mut main = column().flex_1().overflow_hidden();
        if self.query.scoped() {
            main = main.child(
                row()
                    .px_3()
                    .h(ui_px(34.))
                    .flex_none()
                    .gap_2()
                    .bg(rgb(SELECTED))
                    .child(
                        div()
                            .id("scope-description")
                            .flex_1()
                            .min_w_0()
                            .whitespace_nowrap()
                            .overflow_x_scroll()
                            .text_color(rgb(AMBER))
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
                    .flex_wrap()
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
                    .bg(rgb(SELECTED))
                    .text_color(rgb(AMBER))
                    .child(
                        div()
                            .id("notice-text")
                            .flex_1()
                            .min_w_0()
                            .max_h(ui_px(58.))
                            .overflow_scroll()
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
        if matches!(self.meta.source, Source::Offline(_)) {
            main = main.child(self.timebar(width, cx));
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
            .child(
                row()
                    .flex_none()
                    .h(ui_px(
                        if window.viewport_size().height < px(740.) || width < 890. {
                            46.
                        } else {
                            72.
                        },
                    ))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .child(
                        action("brand", "Toggle navigation labels")
                            .w(rail)
                            .h_full()
                            .rounded(px(0.))
                            .bg(rgb(RAIL))
                            .border_0()
                            .border_r_1()
                            .border_color(rgb(BORDER))
                            .tooltip(hint("Toggle navigation labels    Ctrl+B"))
                            .child(icon(Glyph::Brand, ACCENT, 30.))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.layout.sidebar = !this.layout.sidebar;
                                cx.notify();
                            })),
                    )
                    .child(self.toolbar(width, cx)),
            )
            .child(
                div()
                    .relative()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(self.sidebar(window, cx).w(rail))
                    .child(main.child(self.statusbar(width, cx)))
                    .when_some(self.drawer, |s, d| s.child(self.drawer(d, cx))),
            )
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

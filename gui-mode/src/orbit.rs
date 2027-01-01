use crate::{
    AppView, Source, button,
    state::clock,
    telemetry::{Availability, Bin, Detail, Report, SECOND, Span, Totals, bytes, rate},
    theme::{AMBER, BG, BORDER, DIM, GREEN, MONO, RED, TEXT, column, heading, muted, primary, row},
    ui_px,
};
use gpui::{prelude::*, *};
use std::{
    cell::{Cell, OnceCell},
    f32::consts::TAU,
    rc::Rc,
    sync::Arc,
};

mod dial;
use dial::{Geometry, paint};

const LIME: u32 = 0xc4f978;
const TEAL: u32 = 0x54d9b9;
const RETRY: u32 = 0xa6b4ff;
const ORANGE: u32 = 0xff9d53;

#[derive(Default)]
pub struct Orbit {
    minute: Option<Rc<Ring>>,
    peak: Option<Rc<Ring>>,
    pinned: Option<Rc<Ring>>,
    zoom: Option<Rc<Ring>>,
    drag: Option<Drag>,
    hover: Option<usize>,
    geometry: Rc<Cell<Option<Geometry>>>,
    grid: Rc<std::cell::RefCell<dial::Grid>>,
    focus: Option<FocusHandle>,
}

// Keep the snapshot and the clockwise ordering together: midnight, the live head
// and the seam of a zoomed interval need not be the same boundary.
struct Ring {
    report: Arc<Report>,
    order: Vec<usize>,
    spans: Vec<Span>,
    detail: OnceCell<Detail>,
}

fn intervals(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_unstable();
    spans.dedup_by(|next, prev| {
        if prev.1.checked_add(1) == Some(next.0) {
            prev.1 = next.1;
            true
        } else {
            false
        }
    });
    spans
}

fn clock_order(bins: &[Bin]) -> Vec<usize> {
    let mut order: Vec<_> = (0..bins.len()).collect();
    if let Some(zero) = bins.iter().position(|b| b.range.0 / SECOND % 60 == 0) {
        order.rotate_left(zero);
    }
    order
}

fn subset(order: &[usize], start: usize, len: usize) -> Vec<usize> {
    (0..len.min(order.len()))
        .map(|i| order[(start + i) % order.len()])
        .collect()
}

impl Ring {
    fn minute(report: Arc<Report>) -> Rc<Self> {
        let order = clock_order(&report.bins);
        let spans = if order.is_empty() {
            vec![]
        } else {
            vec![report.range]
        };
        Rc::new(Self {
            report,
            order,
            spans,
            detail: OnceCell::new(),
        })
    }

    fn selection(report: Arc<Report>, order: Vec<usize>) -> Rc<Self> {
        let spans = intervals(order.iter().map(|&i| report.bins[i].range).collect());
        Rc::new(Self {
            report,
            order,
            spans,
            detail: OnceCell::new(),
        })
    }

    fn select(&self, start: usize, len: usize) -> Rc<Self> {
        Self::selection(self.report.clone(), subset(&self.order, start, len))
    }

    fn peak(&self) -> Rc<Self> {
        let bins = &self.report.bins;
        let n = bins.len().min(5);
        let start = bins
            .windows(n)
            .enumerate()
            .max_by_key(|(_, w)| w.iter().map(|b| b.totals.bytes as u128).sum::<u128>())
            .map_or(0, |(i, _)| i);
        Self::selection(self.report.clone(), (start..start + n).collect())
    }

    fn bin(&self, slot: usize) -> Bin {
        self.report.bins[self.order[slot]]
    }

    fn contains(&self, bin: Bin) -> bool {
        self.spans
            .iter()
            .any(|&(a, b)| (a..=b).contains(&bin.range.0))
    }

    fn detail(&self) -> &Detail {
        self.detail.get_or_init(|| self.report.detail(&self.spans))
    }

    fn availability(&self) -> Availability {
        // A wrapped selection may include a wholly idle interval. It cannot
        // make the other interval's expired packets partially retrievable.
        let mut states = self
            .spans
            .iter()
            .filter(|&&(a, b)| {
                self.order.iter().any(|&i| {
                    let bin = &self.report.bins[i];
                    bin.totals.packets > 0 && (a..=b).contains(&bin.range.0)
                })
            })
            .map(|&s| self.report.availability(s));
        let first = states.next().unwrap_or(Availability::Expired);
        if states.all(|a| a == first) {
            first
        } else {
            Availability::Partial
        }
    }
}

// Work in unwrapped turns so reversing course shortens the selection, even
// after a sweep longer than half a turn or across the twelve o'clock seam.
#[derive(Clone, Copy)]
struct Sweep {
    start: f32,
    end: f32,
}

impl Sweep {
    fn advance(&mut self, turn: f32) {
        self.end = turn + (self.end - turn).round();
    }

    fn slots(self, n: usize) -> (usize, usize) {
        let a = (self.start * n as f32).floor() as i32;
        let b = (self.end * n as f32).floor() as i32;
        (
            a.min(b).rem_euclid(n as i32) as usize,
            (a.abs_diff(b) as usize + 1).min(n),
        )
    }
}

struct Drag {
    ring: Rc<Ring>,
    sweep: Sweep,
}

impl Orbit {
    pub(super) fn reset(&mut self) {
        self.pinned = None;
        self.zoom = None;
        self.drag = None;
        self.hover = None;
    }

    fn zoom(&mut self, selected: Rc<Ring>) {
        self.reset();
        self.zoom = Some(selected);
    }

    fn turn(&self, p: Point<Pixels>) -> Option<f32> {
        self.geometry.get()?.turn(p, self.drag.is_some())
    }

    fn move_to(&mut self, turn: Option<f32>, n: usize) -> bool {
        let slot = turn.map(|t| (t * n as f32) as usize % n);
        let changed = self.hover != slot;
        self.hover = slot;
        if let (Some(drag), Some(t)) = (&mut self.drag, turn) {
            let old = drag.sweep.slots(n);
            drag.sweep.advance(t);
            let (start, len) = drag.sweep.slots(n);
            if old != (start, len) {
                self.pinned = Some(drag.ring.select(start, len));
                return true;
            }
        }
        changed
    }

    fn view(&mut self, report: Arc<Report>) -> (Rc<Ring>, Option<Rc<Ring>>) {
        if self
            .minute
            .as_ref()
            .is_none_or(|r| !Arc::ptr_eq(&r.report, &report))
        {
            // While the complete selection is still visible, keep the active
            // second current. Once it rolls out, retain its original evidence.
            if self.drag.is_none()
                && self.zoom.is_none()
                && let Some(pin) = &self.pinned
                && !report.bins.is_empty()
                && let Some(order) = pin
                    .order
                    .iter()
                    .map(|&i| {
                        let stamp = pin.report.bins[i].range.0;
                        report.bins.binary_search_by_key(&stamp, |b| b.range.0).ok()
                    })
                    .collect::<Option<Vec<_>>>()
            {
                self.pinned = Some(Ring::selection(report.clone(), order));
            }
            self.minute = Some(Ring::minute(report));
            self.peak = None;
        }
        let minute = self.minute.as_ref().unwrap();
        let ring = self
            .drag
            .as_ref()
            .map(|d| &d.ring)
            .or(self.zoom.as_ref())
            .unwrap_or(minute)
            .clone();
        if self.hover.is_some_and(|i| i >= ring.order.len()) {
            self.hover = None;
        }
        let selected = if ring.order.is_empty() {
            None
        } else {
            Some(
                self.pinned
                    .clone()
                    .or_else(|| self.zoom.clone())
                    .unwrap_or_else(|| self.peak.get_or_insert_with(|| ring.peak()).clone()),
            )
        };
        (ring, selected)
    }
}

fn time(ns: u64) -> String {
    let mut text = clock(ns);
    text.truncate(8);
    text
}

fn range_label((start, end): Span) -> String {
    format!("{} – {}", time(start), time(end.saturating_add(1)))
}

fn times(ring: &Ring) -> Div {
    column()
        .flex_none()
        .font_family(MONO)
        .text_color(rgb(DIM))
        .text_size(ui_px(13.))
        .children(
            ring.spans
                .iter()
                .map(|&span| div().flex_none().child(range_label(span))),
        )
}

fn title(label: impl Into<SharedString>, size: f32) -> Div {
    heading(label)
        .text_size(ui_px(size))
        .line_height(ui_px(size * 1.23))
}

fn rule() -> Div {
    div().flex_none().h(px(1.)).w_full().bg(rgb(BORDER))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Track {
    In,
    Out,
    Unknown,
    Local,
    Retry,
}

impl Track {
    fn tracks(t: Totals) -> impl Iterator<Item = Self> {
        [Self::In, Self::Out, Self::Unknown, Self::Local, Self::Retry]
            .into_iter()
            .filter(move |kind| match kind {
                Self::In | Self::Out => t.inbound != 0 || t.outbound != 0,
                Self::Local => t.local != 0,
                Self::Unknown => t.unknown != 0,
                Self::Retry => true,
            })
    }
    fn label(self) -> &'static str {
        match self {
            Self::In => "Inbound",
            Self::Out => "Outbound",
            Self::Unknown => "Unknown direction",
            Self::Local => "Local",
            Self::Retry => "TCP retries",
        }
    }
    fn color(self) -> u32 {
        match self {
            Self::In => LIME,
            Self::Out => TEAL,
            Self::Unknown => 0xc7d2da,
            Self::Local => 0x8ecbff,
            Self::Retry => RETRY,
        }
    }
    fn value(self, t: Totals) -> u64 {
        match self {
            Self::In => t.inbound,
            Self::Out => t.outbound,
            Self::Unknown => t.unknown,
            Self::Local => t.local,
            Self::Retry => t.retries,
        }
    }
}

fn spark(ring: Rc<Ring>, track: Track, zoomed: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, (), window, _| {
            let n = ring.order.len();
            let value = |i| {
                track.value(
                    if zoomed {
                        ring.bin(i)
                    } else {
                        ring.report.bins[i]
                    }
                    .totals,
                ) as f32
            };
            let max = (0..n).map(value).fold(1., f32::max);
            let mut path = PathBuilder::stroke(px(1.35));
            for i in 0..n.max(2) {
                let x = i as f32 / (n.saturating_sub(1).max(1) as f32);
                let y = value(i.min(n - 1)) / max;
                let p = b.origin + point(b.size.width * x, b.size.height * (1. - y));
                if i == 0 {
                    path.move_to(p)
                } else {
                    path.line_to(p)
                }
            }
            paint(window, path, track.color(), 0.95);
        },
    )
    .h(ui_px(40.))
    .min_w(ui_px(65.))
    .flex_1()
}

fn legend(
    ring: Rc<Ring>,
    hover: Option<usize>,
    zoomed: bool,
    status: &'static str,
    compact: bool,
) -> Div {
    let all = if zoomed {
        ring.detail().totals
    } else {
        ring.report.totals
    };
    let shown = hover.map_or(all, |i| ring.bin(i).totals);
    let gap = if compact { 12. } else { 23. };
    let mut panel = column()
        .w_full()
        .flex_none()
        .gap(ui_px(gap))
        .py_3()
        .child(
            column()
                .flex_none()
                .gap_2()
                .child(
                    row().child(
                        muted(status)
                            .font_family(MONO)
                            .px_3()
                            .py_1()
                            .rounded_full()
                            .bg(rgb(0x2b2b25))
                            .text_color(rgb(if status == "LIVE" { GREEN } else { AMBER })),
                    ),
                )
                .child(title(
                    if zoomed { "Zoom scope" } else { "Minute scope" },
                    if compact { 25. } else { 34. },
                ))
                .child(times(&ring)),
        )
        .child(rule());
    for track in Track::tracks(all) {
        let value = track.value(shown);
        let text = if track == Track::Retry {
            format!("{value} frames")
        } else {
            rate(value as f64 / shown.seconds)
        };
        let (number, unit) = text.split_once(' ').unwrap_or((&text, ""));
        panel = panel
            .child(
                column()
                    .flex_none()
                    .gap_2()
                    .child(
                        row()
                            .gap_2()
                            .child(div().size(ui_px(9.)).rounded_full().bg(rgb(track.color())))
                            .child(heading(track.label())),
                    )
                    .child(
                        row()
                            .flex_wrap()
                            .gap_3()
                            .child(
                                row()
                                    .flex_wrap()
                                    .gap_2()
                                    .child(title(
                                        number.to_owned(),
                                        if compact { 22. } else { 28. },
                                    ))
                                    .child(muted(unit.to_owned()).text_size(ui_px(14.))),
                            )
                            .child(spark(ring.clone(), track, zoomed)),
                    ),
            )
            .child(rule());
    }
    panel = panel.child(
        column()
            .flex_none()
            .gap_1()
            .child(muted(format!(
                "Clockwise  /  {} s  /  UTC",
                ring.order.len()
            )))
            .child(muted(if let Some(i) = hover {
                format!(
                    "{}  ·  {} packets",
                    time(ring.bin(i).range.0),
                    shown.packets
                )
            } else {
                "Click a second or drag an arc".to_string()
            })),
    );
    if ring.report.partial {
        panel = panel.child(muted("Partial capture history").text_color(rgb(AMBER)));
    }
    if ring.report.untimed != 0 {
        panel = panel.child(muted(format!(
            "{} untimed packets excluded",
            ring.report.untimed
        )));
    }
    panel
}

fn histogram(selected: Rc<Ring>) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, (), window, _| {
            let bins = &selected.report.bins;
            let max = bins.iter().map(|b| b.totals.bytes).max().unwrap_or(0);
            if max == 0 {
                return;
            }
            let stride = f32::from(b.size.width) / bins.len() as f32;
            let h = f32::from(b.size.height);
            for (i, bin) in bins.iter().enumerate() {
                let value = bin.totals.bytes;
                if value == 0 {
                    continue;
                }
                let height = (value as f32 / max as f32 * h).max(1.);
                let p = b.origin + point(px(i as f32 * stride), px(h - height));
                let color = if selected.contains(*bin) {
                    ORANGE
                } else {
                    0x705441
                };
                window.paint_quad(fill(
                    Bounds::new(p, size(px((stride - 1.).max(1.)), px(height))),
                    rgb(color),
                ));
            }
            if let Some(previous) = selected.report.previous {
                let fraction = previous.bytes as f32 / previous.seconds as f32 / max as f32;
                if fraction <= 1. {
                    let p = b.origin + point(px(0.), b.size.height * (1. - fraction));
                    let mut line = PathBuilder::stroke(px(1.)).dash_array(&[px(4.), px(5.)]);
                    line.move_to(p);
                    line.line_to(p + point(b.size.width, px(0.)));
                    paint(window, line, DIM, 0.75);
                }
            }
        },
    )
    .w_full()
    .h(ui_px(60.))
    .flex_none()
}

fn fact(label: &'static str, value: impl Into<SharedString>) -> Div {
    row()
        .flex_none()
        .flex_wrap()
        .justify_between()
        .gap_1()
        .child(muted(label).text_size(ui_px(14.)))
        .child(
            div()
                .font_family(MONO)
                .text_size(ui_px(13.))
                .child(value.into()),
        )
}

fn focus_panel(
    selected: Rc<Ring>,
    pinned: bool,
    current: &Report,
    availability: Availability,
    actions: Div,
    compact: bool,
) -> Div {
    let detail = selected.detail();
    let t = detail.totals;
    let n = selected.order.len();
    let mut panel = column()
        .w_full()
        .py_3()
        .flex_none()
        .gap(ui_px(if compact { 12. } else { 22. }))
        .child(
            column()
                .flex_none()
                .gap_2()
                .child(
                    muted(if pinned {
                        "PINNED WINDOW"
                    } else {
                        "FOCUS WINDOW"
                    })
                    .font_family(MONO)
                    .text_color(rgb(ORANGE)),
                )
                .child(title(
                    if n == 1 {
                        "1 second".to_string()
                    } else {
                        format!("{n} seconds")
                    },
                    if compact { 26. } else { 34. },
                ))
                .child(times(&selected)),
        )
        .child(rule());
    if selected
        .spans
        .iter()
        .any(|s| s.0 < current.range.0 || s.1 > current.range.1)
    {
        panel = panel.child(muted("Saved outside the current minute").text_color(rgb(AMBER)));
    }
    let rate_now = t.bytes as f64 / t.seconds;
    let previous = selected.report.previous.map(|t| t.bytes as f64 / t.seconds);
    let label = if t.packets == 0 {
        "Idle interval"
    } else if pinned {
        "Selected traffic"
    } else if t.inbound > t.bytes / 2 {
        "Inbound peak"
    } else if t.outbound > t.bytes / 2 {
        "Outbound peak"
    } else {
        "Traffic peak"
    };
    let mut comparison = column().flex_none().gap_1().child(heading(label));
    if let Some(prior) = previous.filter(|&v| v > 0.) {
        comparison = comparison
            .child(
                row()
                    .flex_wrap()
                    .gap_2()
                    .child(title(format!("{:.1}×", rate_now / prior), 32.).text_color(rgb(ORANGE)))
                    .child(muted("previous minute")),
            )
            .child(muted(format!("{}  vs  {}", rate(rate_now), rate(prior))));
    } else {
        comparison = comparison
            .child(title(rate(rate_now), 25.).text_color(rgb(ORANGE)))
            .child(muted(if previous.is_some() {
                "Previous minute was idle"
            } else {
                "No prior minute available"
            }));
    }
    let mut ip = detail.top_ip.map_or_else(|| "—".into(), |a| a.to_string());
    if ip.len() > 20
        && let Some(at) = ip[..20].rfind(':')
    {
        ip.insert(at + 1, '\n');
    }
    panel = panel
        .child(comparison)
        .child(histogram(selected.clone()))
        .child(
            column()
                .flex_none()
                .gap_3()
                .child(fact("Top IP", ip))
                .child(fact("Protocol", detail.protocol.unwrap_or("—")))
                .child(fact("Service", detail.service.unwrap_or("—")))
                .child(fact("Sessions", detail.sessions.to_string()))
                .child(fact(
                    "Packets",
                    format!("{} · {}", t.packets, bytes(t.bytes)),
                )),
        );
    if t.packets > 0 {
        panel = match availability {
            Availability::Expired => panel.child(muted("Raw packets expired").text_color(rgb(RED))),
            Availability::Partial => {
                panel.child(muted("Some raw packets expired").text_color(rgb(AMBER)))
            }
            Availability::Full => panel,
        };
    }
    panel.child(actions)
}

fn side(id: &'static str, body: Div) -> Stateful<Div> {
    column()
        .id(id)
        .h_full()
        .overflow_y_scroll()
        .child(div().flex_1())
        .child(body)
        .child(div().flex_1())
}

impl AppView {
    pub fn orbit_view(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let current = self.report(60);
        let (ring, selected) = self.orbit.view(current.clone());
        let zoomed = self.orbit.zoom.is_some();
        let pinned = zoomed || self.orbit.pinned.is_some();
        let status = match self.meta.source {
            Source::Live(_) if self.paused => "FROZEN",
            Source::Live(_) if self.meta.running => "LIVE",
            Source::Live(_) => "STOPPED",
            Source::Offline(_) if self.playing() => "PLAYBACK",
            Source::Offline(_) if self.timeline.replaying() => "PAUSED",
            Source::Offline(_) if self.meta.indexing => "INDEXING",
            Source::Offline(_) => "FILE",
            Source::Empty => "NO SOURCE",
        };
        let Some(selected) = selected else {
            return column()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_2()
                .child(title("Minute scope", 28.))
                .child(muted(if current.untimed > 0 {
                    "Packets have no timestamps"
                } else if self.meta.indexing {
                    "Indexing packet times…"
                } else if !self.query.is_empty() {
                    "No traffic matches the current filter"
                } else if self.meta.running {
                    "Waiting for timestamped packets"
                } else {
                    "No packets in this capture"
                }))
                .into_any_element();
        };
        let hover = self.orbit.hover;
        let dial = self.orbit_dial(ring.clone(), selected.clone(), cx);
        let mut actions = column().flex_none().gap_2();
        let availability = selected.availability();
        if selected.detail().totals.packets > 0 && availability != Availability::Expired {
            let pick = selected.clone();
            actions = actions.child(
                primary("orbit-inspect", "Investigate burst")
                    .rounded_full()
                    .h(ui_px(42.))
                    .w_full()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if pick.availability() != Availability::Expired {
                            this.orbit.pinned = Some(pick.clone());
                            this.investigate(pick.spans.clone(), None, cx);
                        }
                    })),
            );
        }
        let mut controls = row().flex_none().flex_wrap().gap_2().justify_center();
        if selected.order.len() < ring.order.len() {
            let pick = selected.clone();
            controls = controls.child(button("orbit-zoom", "Zoom range", false).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.orbit.zoom(pick.clone());
                    cx.notify();
                }),
            ));
        }
        if pinned {
            controls = controls.child(button("orbit-reset", "Reset", false).on_click(cx.listener(
                |this, _, _, cx| {
                    this.orbit.reset();
                    cx.notify();
                },
            )));
        }
        actions = actions.child(controls);
        container_query(move |size, window, _| {
            let scale = f32::from(window.rem_size()) / 16.;
            let w = f32::from(size.width) / scale;
            let h = f32::from(size.height) / scale;
            let compact = w < 1230. || h < 635.;
            let left = legend(ring, hover, zoomed, status, compact);
            let right = focus_panel(selected, pinned, &current, availability, actions, compact);
            if w < 465. {
                return column()
                    .id("orbit-scroll")
                    .size_full()
                    .overflow_y_scroll()
                    .px_3()
                    .child(
                        div()
                            .w_full()
                            .flex_none()
                            .h(ui_px((w - 24.).min(h.max(250.))))
                            .child(dial),
                    )
                    .child(right)
                    .child(left)
                    .into_any_element();
            }
            let pad = if w < 930. { 10. } else { (w * 0.02).min(40.) };
            let side_width = (w * 0.195).clamp(if compact { 205. } else { 260. }, 348.);
            let body = row().size_full().px(ui_px(pad)).gap(ui_px(pad));
            let right = side("orbit-focus", right).flex_none().w(ui_px(side_width));
            if w < 930. {
                let diameter = (w - side_width - pad * 3.).min(h.max(240.));
                body.child(
                    column()
                        .id("orbit-stack")
                        .overflow_y_scroll()
                        .flex_1()
                        .h_full()
                        .child(div().flex_none().w_full().h(ui_px(diameter)).child(dial))
                        .child(left),
                )
                .child(right)
                .into_any_element()
            } else {
                body.child(side("orbit-legend", left).flex_none().w(ui_px(side_width)))
                    .child(div().h_full().flex_1().min_w_0().child(dial))
                    .child(right)
                    .into_any_element()
            }
        })
        .flex_1()
        .min_h_0()
        .into_any_element()
    }

    fn orbit_dial(
        &mut self,
        ring: Rc<Ring>,
        selected: Rc<Ring>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let geometry = self.orbit.geometry.clone();
        let grid = self.orbit.grid.clone();
        let hover = self.orbit.hover;
        let zoomed = self.orbit.zoom.is_some();
        let focus = self
            .orbit
            .focus
            .get_or_insert_with(|| cx.focus_handle().tab_stop(true))
            .clone();
        let mouse_ring = ring.clone();
        let keyboard = ring.clone();
        let highlight = selected.clone();
        let n = ring.order.len();
        div().id("orbit-dial").size_full().overflow_hidden().track_focus(&focus).cursor_pointer()
            .border_1().border_color(transparent_black()).focus_visible(|s| s.border_color(rgb(BORDER)))
            .aria_label("Orbit traffic clock")
            .aria_description("Click or drag an arc. Left and right select seconds. Plus zooms in. Escape resets the clock.")
            .child(canvas(move |b, window, _| {
                let shape = Geometry::new(b, f32::from(window.rem_size()));
                geometry.set(Some(shape));
                shape
            }, move |_, shape, window, cx| {
                shape.draw(&ring, &highlight, hover, zoomed, &mut grid.borrow_mut(), window, cx);
            }).size_full())
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, e: &MouseDownEvent, window, cx| {
                let orbit = &mut this.orbit;
                if let Some(turn) = orbit.turn(e.position) && n > 0 {
                    focus.focus(window, cx);
                    let sweep = Sweep { start: turn, end: turn };
                    let (slot, _) = sweep.slots(n);
                    orbit.pinned = Some(mouse_ring.select(slot, 1));
                    orbit.drag = Some(Drag { ring: mouse_ring.clone(), sweep });
                    orbit.hover = Some(slot);
                    cx.notify();
                }
            }))
            .on_mouse_move(cx.listener(move |this, e: &MouseMoveEvent, _, cx| {
                let orbit = &mut this.orbit;
                if !e.dragging() { orbit.drag = None; }
                if n > 0 && orbit.move_to(orbit.turn(e.position), n) { cx.notify(); }
            }))
            .on_hover(cx.listener(|this, inside: &bool, _, cx| {
                if !*inside && this.orbit.hover.take().is_some() { cx.notify(); }
            }))
            .on_mouse_up(MouseButton::Left, cx.listener(move |this, e: &MouseUpEvent, _, cx| {
                let orbit = &mut this.orbit;
                if orbit.drag.is_some() {
                    orbit.move_to(orbit.turn(e.position), n);
                    orbit.drag = None;
                    cx.notify();
                }
            }))
            .on_mouse_up_out(MouseButton::Left, cx.listener(|this, _, _, cx| {
                if this.orbit.drag.take().is_some() { cx.notify(); }
            }))
            .on_key_down(cx.listener(move |this, e: &KeyDownEvent, _, cx| {
                let orbit = &mut this.orbit;
                match e.keystroke.key.as_str() {
                    "left" | "right" if n > 0 => {
                        let pos = orbit.hover.or_else(|| (0..n).position(|i| selected.contains(keyboard.bin(i)))).unwrap_or(0);
                        let step = if e.keystroke.key.as_str() == "left" { n-1 } else { 1 };
                        let next = (pos+step)%n;
                        orbit.pinned = Some(keyboard.select(next, 1));
                        orbit.hover = Some(next);
                    }
                    "+" | "=" if selected.order.len() < n => orbit.zoom(selected.clone()),
                    "escape" | "0" => orbit.reset(),
                    _ => return,
                }
                cx.stop_propagation();
                cx.notify();
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    fn bucket(s: u64) -> Span {
        (s * SECOND, (s + 1) * SECOND - 1)
    }

    #[test]
    fn crossing_zero_in_either_direction_keeps_both_endpoints() {
        let turn = |s: usize| (s as f32 + 0.5) / 60.;
        for (a, b) in [(58, 2), (2, 58)] {
            let mut sweep = Sweep {
                start: turn(a),
                end: turn(a),
            };
            assert_eq!(sweep.slots(60), (a, 1));
            sweep.advance(turn(b));
            assert_eq!(sweep.slots(60), (58, 5));
            sweep.advance(turn(a));
            assert_eq!(sweep.slots(60), (a, 1));
        }
    }

    #[test]
    fn a_long_sweep_does_not_snap_to_the_shorter_arc() {
        let mut sweep = Sweep {
            start: 0.01,
            end: 0.01,
        };
        sweep.advance(0.4);
        sweep.advance(0.82);
        assert_eq!(sweep.slots(60), (0, 50));
        sweep.advance(0.06);
        assert_eq!(sweep.slots(60).1, 60);
    }

    #[test]
    fn clock_wrap_is_contiguous_but_rolling_seam_is_a_union() {
        let bins: Vec<_> = (32..92)
            .map(|s| Bin {
                range: bucket(s),
                ..Bin::default()
            })
            .collect();
        let order = clock_order(&bins);
        let spans = |first| {
            intervals(
                subset(&order, first, 4)
                    .iter()
                    .map(|&i| bins[i].range)
                    .collect(),
            )
        };
        assert_eq!(spans(58), [(58 * SECOND, 62 * SECOND - 1)]);
        assert_eq!(
            spans(30),
            [
                (32 * SECOND, 34 * SECOND - 1),
                (90 * SECOND, 92 * SECOND - 1)
            ]
        );
        assert_eq!(range_label(bucket(86399)), "23:59:59 – 00:00:00");
    }

    #[test]
    fn zooming_a_wrapped_arc_never_reintroduces_excluded_seconds() {
        let order: Vec<_> = (0..60).collect();
        let zoom = subset(&order, 58, 4);
        assert_eq!(zoom, [58, 59, 0, 1]);
        let mut sweep = Sweep {
            start: 0.99,
            end: 0.99,
        };
        sweep.advance(0.01);
        let (first, count) = sweep.slots(zoom.len());
        assert_eq!(subset(&zoom, first, count), [1, 58]);
        assert_eq!(subset(&zoom, 3, 60), [1, 58, 59, 0]);
        assert_eq!(sweep.slots(1), (0, 1));
    }
}

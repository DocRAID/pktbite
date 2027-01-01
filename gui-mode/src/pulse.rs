use crate::{
    AppView, Scope, Source, button,
    chrome::hint,
    state::clock,
    telemetry::{Availability, Bin, Report, Series, Span, Totals, bytes, packets, rate},
    theme::{
        ACCENT, AMBER, BG, BLUE, BORDER, CONTROL, DIM, GREEN, HOVER, MONO, RAIL, SELECTED, TEXT,
        column, heading, muted, primary, row,
    },
    ui_px,
};
use gpui::{prelude::FluentBuilder, *};
use std::{cell::Cell, rc::Rc, sync::Arc, time::Instant};

const WINDOWS: [(u64, &str); 4] = [(60, "1m"), (300, "5m"), (900, "15m"), (3600, "1h")];
const COLORS: [u32; 4] = [ACCENT, 0xffb775, BLUE, GREEN];

#[derive(Default)]
pub struct Pulse {
    plot: Option<Rc<Plot>>,
    transition: Option<(Rc<Plot>, Instant)>,
    bounds: Rc<Cell<Bounds<Pixels>>>,
    pointer: Option<Point<Pixels>>,
    drag: Option<Drag>,
    all: bool,
    compare: bool,
    protocols: bool,
}

struct Drag {
    frame: Frame,
    start: Point<Pixels>,
    hit: Hit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hit {
    bin: usize,
    layer: Option<usize>,
}

struct Plot {
    report: Arc<Report>,
    layers: Vec<Layer>,
    peak: Option<Hit>,
    flat: bool,
    availability: Availability,
    raw_first: u64,
    connections: Vec<(Span, Availability)>,
    trend: Option<Layer>,
}

struct Layer {
    base: f32,
    y: Vec<f32>,
    previous: Option<usize>,
}

#[derive(Clone)]
struct Frame {
    plot: Rc<Plot>,
    from: Option<Rc<Plot>>,
    progress: f32,
}

impl Plot {
    fn new(report: Arc<Report>, flat: bool, old: Option<&Plot>) -> Self {
        let n = report.bins.len();
        let flows = if flat {
            &[][..]
        } else {
            report.flows.as_slice()
        };
        let count = flows.len().max(1);
        let mut layers = Vec::with_capacity(count);
        let mut max = 0_f32;
        for i in 0..count {
            let flow = flows.get(i);
            let sample = |j: usize| {
                let bin = report.bins[j].totals;
                flow.map_or_else(|| bin.bytes, |f| f.samples[j]) as f32 / bin.seconds as f32
            };
            let y = (0..n)
                .map(|j| {
                    let v = if flat {
                        sample(j)
                    } else {
                        // A short symmetric kernel softens packet bursts without shifting their time.
                        (sample(j.saturating_sub(1)) + 2. * sample(j) + sample((j + 1).min(n - 1)))
                            * 0.25
                    };
                    max = max.max(v);
                    v
                })
                .collect();
            let previous = old.and_then(|old| match flow {
                Some(f) => old
                    .report
                    .flows
                    .iter()
                    .position(|p| p.session == f.session && p.key == f.key),
                None => (old.flat || old.report.flows.is_empty()).then_some(0),
            });
            layers.push(Layer {
                base: 0.,
                y,
                previous,
            });
        }
        let depth = if flat {
            0.
        } else {
            (0.1 * (count - 1) as f32).min(0.51)
        };
        let mut peak = None;
        let mut highest = 1.;
        for (i, layer) in layers.iter_mut().enumerate() {
            let near = i as f32 / count.saturating_sub(1).max(1) as f32;
            layer.base = 0.975 - depth * (1. - near);
            for (j, y) in layer.y.iter_mut().enumerate() {
                let value = *y / max.max(f32::EPSILON);
                let height = if flat { value } else { value.sqrt() };
                *y = layer.base - height * (0.94 - depth);
                if height > 0. && *y < highest {
                    highest = *y;
                    peak = Some(Hit {
                        layer: Some(i),
                        bin: j,
                    });
                }
            }
        }
        let availability = report.availability(report.range);
        let connections = report
            .flows
            .iter()
            .map(|flow| {
                let span = active_span(&report, flow);
                let state = if availability == Availability::Partial {
                    report.availability(span)
                } else {
                    availability
                };
                (span, state)
            })
            .collect();
        let trend = report.signals.first().map(|signal| {
            let mut y = report
                .bins
                .iter()
                .map(|bin| {
                    let totals = bin.totals;
                    match signal.title {
                        "RTT increase" => totals.p95_ms.unwrap_or(0.) as f32,
                        "Retry burst" => totals.retries as f32,
                        _ => (totals.bytes as f64 / totals.seconds) as f32,
                    }
                })
                .collect::<Vec<_>>();
            let max = y.iter().copied().fold(f32::EPSILON, f32::max);
            for value in &mut y {
                *value = 0.98 - 0.92 * *value / max;
            }
            Layer {
                base: 1.,
                previous: None,
                y,
            }
        });
        Self {
            raw_first: report.raw_first(),
            report,
            layers,
            peak,
            flat,
            availability,
            connections,
            trend,
        }
    }
}

impl Pulse {
    fn frame(&mut self, report: Arc<Report>, flat: bool, motion: bool) -> Frame {
        if let Some(drag) = &self.drag {
            return drag.frame.clone();
        }
        if !motion {
            self.transition = None;
        }
        if self.plot.as_ref().is_none_or(|p| {
            p.flat != flat
                || !Arc::ptr_eq(&report, &p.report)
                || (p.availability != Availability::Expired && p.raw_first != report.raw_first())
        }) {
            let old = self.plot.take().filter(|p| {
                motion
                    && p.flat == flat
                    && p.peak.is_some()
                    && p.report.range.0 <= report.range.0
                    && report.range.0 <= p.report.range.1
                    && p.report.range.1 <= report.range.1
            });
            self.plot = Some(Rc::new(Plot::new(report, flat, old.as_deref())));
            self.transition = old.map(|p| (p, Instant::now()));
        }
        let t = self.transition.as_ref().map_or(1., |(_, start)| {
            (start.elapsed().as_secs_f32() / 0.22).min(1.)
        });
        if t >= 1. {
            self.transition = None;
        }
        Frame {
            plot: self.plot.as_ref().unwrap().clone(),
            from: self.transition.as_ref().map(|(p, _)| p.clone()),
            progress: t * t * (3. - 2. * t),
        }
    }
}

// Painting and picking share the same monotone cubic, including mid-transition.
struct Wave<'a> {
    layer: &'a Layer,
    old: Option<&'a Layer>,
    t: f32,
}

impl Wave<'_> {
    fn y(&self, i: usize) -> f32 {
        let y = self.layer.y[i];
        if self.t == 1. {
            return y;
        }
        let start = self.old.map_or(self.layer.base, |old| {
            old.y[i * old.y.len() / self.layer.y.len()]
        });
        start + (y - start) * self.t
    }

    fn segment(&self, i: usize) -> [f32; 4] {
        let slope = |a: f32, b: f32| {
            if a * b <= 0. {
                0.
            } else {
                2. * a * b / (a + b)
            }
        };
        let a = self.y(i);
        let b = self.y(i + 1);
        let left = slope(a - self.y(i.saturating_sub(1)), b - a);
        let right = slope(b - a, self.y((i + 2).min(self.layer.y.len() - 1)) - b);
        [a, a + left / 3., b - right / 3., b]
    }

    fn at(&self, x: f32) -> f32 {
        let len = self.layer.y.len();
        let position = (x * len as f32 - 0.5).clamp(0., (len - 1) as f32);
        let i = position as usize;
        if i == len - 1 {
            return self.y(i);
        }
        let [a, b, c, d] = self.segment(i);
        let t = position.fract();
        let u = 1. - t;
        a * u * u * u + 3. * b * t * u * u + 3. * c * t * t * u + d * t * t * t
    }
}

// A nearby stroke wins over a translucent fill. Ties go to the frontmost flow.
fn pick(y: f32, tracks: impl DoubleEndedIterator<Item = (usize, f32, f32)>) -> Option<usize> {
    let mut distance = 7.;
    let mut layer = None;
    for (i, top, base) in tracks.rev() {
        let d = (top - y).abs();
        if d < distance {
            distance = d;
            layer = Some(i);
        } else if layer.is_none() && top < y && y <= base {
            layer = Some(i);
        }
    }
    layer
}

fn column_at(x: f32, len: usize) -> usize {
    ((x * len as f32) as usize).min(len - 1)
}

fn brushed(bins: &[Bin], a: usize, b: usize) -> Span {
    (bins[a.min(b)].range.0, bins[a.max(b)].range.1)
}

fn fraction(bounds: Bounds<Pixels>, p: Point<Pixels>) -> f32 {
    (f32::from(p.x - bounds.left()) / f32::from(bounds.size.width).max(1.)).clamp(0., 1.)
}

fn chart_bounds(mut b: Bounds<Pixels>, w: &Window) -> Bounds<Pixels> {
    let gap = ui_px(36.).to_pixels(w.rem_size());
    b.origin.y += gap;
    b.size.height -= gap;
    b
}

impl Frame {
    fn wave(&self, index: usize) -> Wave<'_> {
        let layer = &self.plot.layers[index];
        let old = self
            .from
            .as_ref()
            .and_then(|p| p.layers.get(layer.previous?));
        Wave {
            layer,
            old,
            t: self.progress,
        }
    }

    fn hit(&self, b: Bounds<Pixels>, p: Point<Pixels>) -> Hit {
        let x = fraction(b, p);
        let y = f32::from(p.y - b.top());
        let h = f32::from(b.size.height);
        let bin = column_at(x, self.plot.report.bins.len());
        if self.plot.flat {
            return Hit { bin, layer: None };
        }
        let tracks = (0..self.plot.layers.len()).filter_map(|i| {
            if self
                .plot
                .report
                .flows
                .get(i)
                .is_some_and(|f| f.samples[bin] == 0)
            {
                return None;
            }
            let wave = self.wave(i);
            Some((i, wave.at(x) * h, wave.layer.base * h))
        });
        let layer = pick(y, tracks);
        Hit { bin, layer }
    }
}

fn tint(color: u32, opacity: f32) -> Hsla {
    Hsla::from(rgb(color)).opacity(opacity)
}

fn gradient(top: Hsla, bottom: Hsla) -> Background {
    linear_gradient(
        180.,
        linear_color_stop(top, 0.),
        linear_color_stop(bottom, 1.),
    )
}

fn paint_wave(
    w: &mut Window,
    b: Bounds<Pixels>,
    wave: Wave<'_>,
    color: u32,
    alpha: f32,
    width: f32,
    filled: bool,
) {
    let n = wave.layer.y.len();
    let unit = f32::from(b.size.width) / n as f32;
    let at = |x: f32, y: f32| b.origin + point(px(x * unit), b.size.height * y);
    let mut line = PathBuilder::stroke(px(width));
    let mut area = filled.then(PathBuilder::fill);
    for path in std::iter::once(&mut line).chain(area.as_mut()) {
        path.move_to(at(0., wave.y(0)));
        path.line_to(at(0.5, wave.y(0)));
    }
    for i in 0..n - 1 {
        let x = i as f32 + 0.5;
        let [a, c1, c2, end] = wave.segment(i);
        let next = at(x + 1., end);
        for path in std::iter::once(&mut line).chain(area.as_mut()) {
            if a == end {
                path.line_to(next);
            } else {
                path.cubic_bezier_to(next, at(x + 1. / 3., c1), at(x + 2. / 3., c2));
            }
        }
    }
    let last = at(n as f32, wave.y(n - 1));
    line.line_to(last);
    if let Some(mut area) = area {
        area.line_to(last);
        area.line_to(at(n as f32, wave.layer.base));
        area.line_to(at(0., wave.layer.base));
        area.close();
        if let Ok(path) = area.build() {
            w.paint_path(
                path,
                gradient(tint(color, 0.19 * alpha), tint(0x211615, 0.26 * alpha)),
            );
        }
    }
    if let Ok(path) = line.build() {
        w.paint_path(
            path,
            gradient(
                tint(if filled { 0xff9a60 } else { color }, alpha),
                tint(color, alpha * 0.72),
            ),
        );
    }
}

fn time(ns: u64) -> String {
    let mut text = clock(ns);
    text.truncate(8);
    text
}

fn marker(w: &mut Window, cx: &mut App, b: Bounds<Pixels>, p: Point<Pixels>, label: String) {
    let run = TextRun {
        len: label.len(),
        font: w.text_style().font(),
        color: rgb(0x291710).into(),
        ..Default::default()
    };
    let font = ui_px(13.).to_pixels(w.rem_size());
    let line = w.text_system().shape_line(label.into(), font, &[run], None);
    let width = line.width() + font * 2.;
    let height = font * 2.;
    let left = (p.x - width * 0.5)
        .max(b.left())
        .min((b.right() - width).max(b.left()));
    let origin = point(left, p.y - height - font);
    for (r, opacity) in [(17., 0.09), (11., 0.24), (5., 1.)] {
        let radius = px(r);
        w.paint_quad(
            fill(
                Bounds::new(p - point(radius, radius), size(radius * 2., radius * 2.)),
                tint(AMBER, opacity),
            )
            .corner_radii(radius),
        );
    }
    w.paint_quad(
        fill(Bounds::new(origin, size(width, height)), rgb(0xffd1ae)).corner_radii(px(4.)),
    );
    let _ = line.paint(
        origin + point(font, px(0.)),
        height,
        TextAlign::Left,
        None,
        w,
        cx,
    );
}

impl Frame {
    fn paint(
        &self,
        b: Bounds<Pixels>,
        pointer: Option<Point<Pixels>>,
        start: Option<usize>,
        ticks: usize,
        w: &mut Window,
        cx: &mut App,
    ) {
        if !w.content_mask().bounds.intersects(&b) {
            return;
        }
        if self.from.is_some() && start.is_none() && w.is_visible() {
            w.request_animation_frame();
        }
        let report = &self.plot.report;
        let unit = b.size.width / report.bins.len() as f32;
        let mut grid = PathBuilder::stroke(px(0.8)).dash_array(&[px(2.), px(5.)]);
        for i in 0..=ticks {
            let x = b.left() + b.size.width * (i as f32 / ticks as f32);
            grid.move_to(point(x, b.top()));
            grid.line_to(point(x, b.bottom()));
        }
        if let Ok(path) = grid.build() {
            w.paint_path(path, tint(DIM, 0.21));
        }
        let hover = pointer.map(|p| self.hit(b, p));
        let active = hover.and_then(|hit| hit.layer);
        for i in 0..self.plot.layers.len() {
            let near = i as f32 / self.plot.layers.len() as f32;
            let show = active == Some(i);
            let color = if show { 0xffcf91 } else { ACCENT };
            let alpha = if show {
                1.
            } else if active.is_some() {
                0.42
            } else {
                0.98 - 0.4 * near
            };
            let width = if show {
                2.3
            } else if self.plot.flat || self.plot.layers.len() < 5 {
                1.7
            } else {
                1.1
            };
            paint_wave(w, b, self.wave(i), color, alpha, width, !self.plot.flat);
        }
        let Some(hit) = hover.or(self.plot.peak) else {
            return;
        };
        let bin = report.bins[hit.bin];
        let x = b.left() + unit * (hit.bin as f32 + 0.5);
        if let Some(a) = start {
            let first = a.min(hit.bin);
            let count = a.abs_diff(hit.bin) + 1;
            w.paint_quad(fill(
                Bounds::new(
                    point(b.left() + unit * first as f32, b.top()),
                    size(unit * count as f32, b.size.height),
                ),
                tint(AMBER, 0.2),
            ));
        }
        let top = if self.plot.flat {
            self.wave(0).y(hit.bin)
        } else {
            hit.layer.map_or(0., |i| self.wave(i).y(hit.bin))
        };
        let p = point(x, b.top() + b.size.height * top);
        if hover.is_some() {
            w.paint_quad(fill(
                Bounds::new(point(x, b.top()), size(px(1.), b.size.height)),
                tint(AMBER, 0.65),
            ));
        }
        let mut label = time(bin.range.0);
        if let Some(a) = start {
            let span = brushed(&report.bins, a, hit.bin);
            label = format!("{} – {}", time(span.0), time(span.1));
        } else if hover.is_some() {
            let value = hit
                .layer
                .and_then(|i| report.flows.get(i))
                .map_or(bin.totals.bytes, |f| f.samples[hit.bin]);
            label.push_str(&format!("  ·  {}", rate(value as f64 / bin.totals.seconds)));
        }
        marker(w, cx, b, p, label);
    }
}

fn connection(flow: &Series) -> Scope {
    Scope::Connection(flow.key.clone(), flow.session)
}

fn active_span(report: &Report, flow: &Series) -> Span {
    let first = flow.samples.iter().position(|&v| v > 0);
    let last = flow.samples.iter().rposition(|&v| v > 0);
    first
        .zip(last)
        .map_or(report.range, |(a, b)| brushed(&report.bins, a, b))
}

impl AppView {
    fn release_pulse(&mut self, p: Point<Pixels>, outside: bool, cx: &mut Context<Self>) {
        let Some(drag) = self.pulse.drag.take() else {
            return;
        };
        self.pulse.pointer = None;
        cx.notify();
        let report = &drag.frame.plot.report;
        let hit = drag.hit;
        let (span, scope) = if (p.x - drag.start.x).abs() >= px(4.) {
            let end = column_at(fraction(self.pulse.bounds.get(), p), report.bins.len());
            (brushed(&report.bins, hit.bin, end), None)
        } else if outside {
            return;
        } else if let Some(flow) = hit.layer.and_then(|i| report.flows.get(i)) {
            (report.bins[hit.bin].range, Some(connection(flow)))
        } else if report.bins[hit.bin].totals.packets == 0 {
            return;
        } else {
            (report.bins[hit.bin].range, None)
        };
        if self.report(self.layout.pulse_seconds).availability(span) == Availability::Expired {
            self.status = "Raw packets for this interval have expired".into();
            return;
        }
        self.investigate(vec![span], scope, cx);
    }

    fn pulse_chart(&self, frame: Frame, narrow: bool, cx: &Context<Self>) -> Div {
        let report = &frame.plot.report;
        let chart = column()
            .flex_1()
            .min_h(ui_px(if narrow { 234. } else { 250. }));
        if frame.plot.peak.is_none() {
            let message = if self.meta.indexing {
                "Reading capture…"
            } else if report.bins.is_empty() && report.untimed > 0 {
                "No timestamped packets to chart"
            } else if self.paused {
                "No traffic in this frozen window"
            } else if !self.query.is_empty() {
                "No traffic matches the current filter in this window"
            } else {
                "No traffic in this window"
            };
            return chart
                .items_center()
                .justify_center()
                .child(muted(message).text_center());
        }
        let ticks = report.bins.len().min(if narrow { 2 } else { 5 });
        let axis = row()
            .flex_none()
            .justify_between()
            .children((0..=ticks).map(|i| {
                let (start, end) = report.range;
                let duration = end.saturating_sub(start).saturating_add(1);
                let ns =
                    start.saturating_add(((duration as u128 * i as u128) / ticks as u128) as u64);
                mono(time(ns), 12.).text_color(rgb(DIM))
            }));
        let bounds = self.pulse.bounds.clone();
        let pointer = self.pulse.pointer;
        let start = self.pulse.drag.as_ref().map(|drag| drag.hit.bin);
        let press = frame.clone();
        let canvas = canvas(
            move |b, w, _| bounds.set(chart_bounds(b, w)),
            move |b, _, w, cx| frame.paint(chart_bounds(b, w), pointer, start, ticks, w, cx),
        )
        .size_full();
        chart
            .child(
                div()
                    .id("pulse-plot")
                    .flex_1()
                    .min_h_0()
                    .font_family(MONO)
                    .cursor_crosshair()
                    .child(canvas)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, e: &MouseDownEvent, _, cx| {
                            if press.plot.availability == Availability::Expired {
                                return;
                            }
                            let hit = press.hit(this.pulse.bounds.get(), e.position);
                            this.pulse.drag = Some(Drag {
                                frame: press.clone(),
                                start: e.position,
                                hit,
                            });
                            this.pulse.pointer = Some(e.position);
                            cx.notify();
                        }),
                    )
                    .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| {
                        if !e.dragging() {
                            this.pulse.drag = None;
                        }
                        if this.pulse.pointer != Some(e.position) {
                            this.pulse.pointer = Some(e.position);
                            cx.notify();
                        }
                    }))
                    .on_hover(cx.listener(|this, hover: &bool, _, cx| {
                        if !hover
                            && this.pulse.drag.is_none()
                            && this.pulse.pointer.take().is_some()
                        {
                            cx.notify();
                        }
                    }))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, e: &MouseUpEvent, _, cx| {
                            this.release_pulse(e.position, false, cx)
                        }),
                    )
                    .on_mouse_up_out(
                        MouseButton::Left,
                        cx.listener(|this, e: &MouseUpEvent, _, cx| {
                            this.release_pulse(e.position, true, cx)
                        }),
                    ),
            )
            .child(axis)
    }

    fn pulse_controls(&self, report: &Report, compact: bool, cx: &Context<Self>) -> Div {
        let label = match report.flows.len() {
            _ if self.layout.pulse_flat => "ALL TRAFFIC".to_owned(),
            0 => "ALL TRAFFIC".to_owned(),
            1 => "1 FLOW".to_owned(),
            n => format!("TOP {n} FLOWS"),
        };
        let mut toggles = row().flex_none().rounded_md().bg(rgb(0x1a1b1d)).p_0p5();
        for (seconds, label) in WINDOWS {
            let selected = seconds == self.layout.pulse_seconds;
            toggles = toggles.child(
                button(("pulse-range", seconds as usize), label, false)
                    .w(ui_px(if compact { 41. } else { 54. }))
                    .px_1()
                    .text_size(ui_px(13.))
                    .text_color(rgb(if selected { TEXT } else { DIM }))
                    .bg(rgb(if selected { 0x37383b } else { 0x1a1b1d }))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.layout.pulse_seconds = seconds;
                        this.pulse.pointer = None;
                        this.pulse.plot = None;
                        cx.notify();
                    })),
            );
        }
        row()
            .flex_none()
            .flex_wrap()
            .gap_2()
            .justify_between()
            .child(mono(format!("TRAFFIC PULSE    /    {label}"), 12.).text_color(rgb(0xc1c0bf)))
            .child(
                row()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        button(
                            "pulse-flat",
                            if self.layout.pulse_flat {
                                "Ridges"
                            } else {
                                "Flat"
                            },
                            false,
                        )
                        .tooltip(hint(if self.layout.pulse_flat {
                            "Show layered ridgelines"
                        } else {
                            "Show total throughput on a linear scale"
                        }))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.layout.pulse_flat = !this.layout.pulse_flat;
                            this.pulse.pointer = None;
                            cx.notify();
                        })),
                    )
                    .child(toggles),
            )
    }

    fn pulse_metrics(&self, report: &Report, compact: bool, narrow: bool) -> Div {
        let totals = report.totals;
        let available = !report.bins.is_empty();
        let actual = self.meta.rate.as_ref().filter(|_| {
            matches!(self.meta.source, Source::Live(_))
                && self.query.is_empty()
                && self.meta.query.is_empty()
        });
        let bps = actual.map_or_else(
            || totals.bytes as f64 / totals.seconds.max(1.),
            |r| r.bytes as f64,
        );
        let throughput = if available {
            rate(bps)
        } else {
            "—".to_string()
        };
        let (amount, unit) = throughput.split_once(' ').unwrap_or((&throughput, ""));
        let number = if narrow {
            48.
        } else if compact || amount.len() > 5 {
            57.
        } else {
            70.
        };
        let mut main = row()
            .items_baseline()
            .flex_wrap()
            .gap_3()
            .flex_none()
            .child(
                heading(amount.to_owned())
                    .font_weight(FontWeight::BOLD)
                    .text_size(ui_px(number))
                    .line_height(ui_px(number + 8.)),
            )
            .child(
                div()
                    .text_size(ui_px(22.))
                    .text_color(rgb(DIM))
                    .child(unit.to_owned()),
            );
        if let Some(previous) = report.previous
            && previous.bytes > 0
        {
            let change = 100. * (bps / (previous.bytes as f64 / previous.seconds) - 1.);
            let badge = if change.abs() >= 1000. {
                format!("{change:+.0}%")
            } else {
                format!("{change:+.1}%")
            };
            main = main.child(
                mono(badge, 13.)
                    .id("pulse-delta")
                    .rounded_md()
                    .px_2()
                    .py_1()
                    .bg(rgb(SELECTED))
                    .text_color(rgb(0xff936d))
                    .tooltip(hint(if actual.is_some() {
                        "Last second vs. previous window average"
                    } else {
                        "Average throughput vs. previous window"
                    })),
            );
        }
        let pps = if available {
            grouped(actual.map_or_else(
                || (totals.packets as f64 / totals.seconds).round() as u64,
                |r| r.packets,
            ))
        } else {
            "—".into()
        };
        let drops = self
            .meta
            .drop_percent()
            .map_or_else(|| "—".into(), |value| format!("{value:.2}%"));
        let details = row().when(!compact, |r| r.flex_1()).children(
            [
                ("Packets / s", pps),
                ("TCP RTT · p95", latency(totals)),
                ("Kernel drops", drops),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (label, value))| {
                let size = if narrow || value.len() > 10 { 17. } else { 25. };
                column()
                    .flex_1()
                    .gap_1()
                    .when(!compact || i != 0, |c| {
                        c.border_l_1()
                            .border_color(rgb(BORDER))
                            .pl(ui_px(if narrow { 8. } else { 19. }))
                    })
                    .child(muted(label).text_size(ui_px(if narrow { 12. } else { 14. })))
                    .child(
                        heading(value)
                            .text_size(ui_px(size))
                            .line_height(ui_px(size + 5.)),
                    )
            }),
        );
        div()
            .flex()
            .flex_none()
            .gap_3()
            .when(compact, |r| r.flex_col())
            .when(!compact, |r| r.items_center())
            .child(main.when(!compact, |r| r.w(relative(0.44))))
            .child(details)
    }

    pub fn pulse_view(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let viewport = window.viewport_size().width;
        let rail = if self.layout.sidebar {
            ui_px(164.).to_pixels(window.rem_size())
        } else if viewport < px(1100.) {
            px(56.)
        } else {
            px(73.)
        };
        let width = (viewport - rail) / window.rem_size() * 16.;
        let wide = width >= 1160.;
        let side = (width * 0.278).clamp(346., 488.);
        let main_width = if wide { width - side } else { width };
        let compact = main_width < 930.;
        let narrow = main_width < 670.;
        let padding = if narrow {
            16.
        } else if compact {
            24.
        } else {
            36.
        };
        let report = self.report(self.layout.pulse_seconds);
        let motion = self.motion
            && !cx.reduce_motion()
            && window.is_visible()
            && !self.paused
            && (self.meta.running || self.playing());
        let frame = self.pulse.frame(report, self.layout.pulse_flat, motion);
        let report = &frame.plot.report;
        let mut hero = column()
            .flex_auto()
            .flex_shrink_0()
            .px(ui_px(padding))
            .pt(ui_px(21.))
            .pb(ui_px(20.))
            .bg(gradient(tint(0x111214, 1.), tint(0x171314, 1.)))
            .child(self.pulse_controls(report, narrow, cx))
            .child(self.pulse_metrics(report, compact, narrow).mt(ui_px(12.)))
            .child(self.pulse_chart(frame.clone(), narrow, cx));
        let mut status = row().flex_wrap().flex_none().gap_3().justify_between();
        if report.partial {
            status = status.child(muted("Partial capture").text_color(rgb(AMBER)));
        }
        if report.untimed > 0 {
            status = status.child(muted(format!(
                "{} without timestamps",
                grouped(report.untimed)
            )));
        }
        if !report.bins.is_empty() {
            if let Some(label) = raw_notice(frame.plot.availability) {
                status = status.child(muted(label).text_color(rgb(AMBER)));
            }
            if let Some(p) = self.pulse.pointer {
                let hit = frame.hit(self.pulse.bounds.get(), p);
                let bin = report.bins[hit.bin];
                let detail = if let Some((i, flow)) =
                    hit.layer.and_then(|i| report.flows.get(i).map(|f| (i, f)))
                {
                    let amount = bytes(flow.samples[hit.bin]);
                    if narrow {
                        format!("#{}  {}   ·   {amount}", i + 1, flow.label)
                    } else {
                        format!(
                            "#{}  {}   {} → {}   ·   {amount}",
                            i + 1,
                            flow.label,
                            flow.src,
                            flow.dst
                        )
                    }
                } else {
                    format!(
                        "{}   ·   {} packets",
                        bytes(bin.totals.bytes),
                        grouped(bin.totals.packets)
                    )
                };
                status = status.child(muted(detail).font_family(MONO).truncate().flex_1());
                if frame.plot.availability == Availability::Partial
                    && report.availability(bin.range) == Availability::Expired
                {
                    status = status.child(muted("Raw packets expired").text_color(rgb(AMBER)));
                }
            } else if frame.plot.peak.is_some() && frame.plot.availability != Availability::Expired
            {
                status = status.child(muted(if frame.plot.flat || report.flows.is_empty() {
                    "Click to inspect  ·  Drag to filter time"
                } else {
                    "Click a flow to inspect  ·  Drag to filter time"
                }));
            }
        }
        hero = hero.child(status.mt_1());
        let split = main_width >= 980.;
        let bottom = div()
            .flex()
            .flex_none()
            .border_t_1()
            .border_color(rgb(BORDER))
            .when(!split, |d| d.flex_col())
            .child(self.pulse_connections(&frame.plot, narrow, split, padding, cx))
            .child(traffic_mix(
                report,
                self.pulse.protocols,
                split,
                padding,
                cx,
            ));
        let main = column()
            .id("pulse-main")
            .when(wide, |d| {
                d.flex_1().overflow_y_scroll().restrict_scroll_to_axis()
            })
            .when(!wide, |d| d.flex_none())
            .child(hero)
            .child(bottom);
        div()
            .id("pulse-screen")
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .bg(rgb(BG))
            .when(!wide, |d| {
                d.flex_col().overflow_y_scroll().restrict_scroll_to_axis()
            })
            .child(main)
            .child(self.pulse_signals(frame.plot, wide, side, cx))
            .into_any_element()
    }
}

fn mono(text: impl Into<SharedString>, size: f32) -> Div {
    div()
        .font_family(MONO)
        .text_size(ui_px(size))
        .child(text.into())
}

fn grouped(n: u64) -> String {
    let mut value = n.to_string();
    for i in (1..value.len()).rev().skip(2).step_by(3) {
        value.insert(i, ',');
    }
    value
}

fn throughput(totals: Totals) -> String {
    rate(totals.bytes as f64 / totals.seconds)
}

fn latency(totals: Totals) -> String {
    totals.p95_ms.map_or_else(
        || "—".into(),
        |ms| {
            if ms >= 1000. {
                format!("{:.2} s", ms / 1000.)
            } else {
                format!("{ms:.1} ms")
            }
        },
    )
}

fn raw_notice(availability: Availability) -> Option<&'static str> {
    match availability {
        Availability::Expired => Some("Raw packets expired"),
        Availability::Partial => Some("Some raw packets expired"),
        Availability::Full => None,
    }
}

fn section(text: &'static str) -> Div {
    heading(text).text_size(ui_px(21.)).line_height(ui_px(29.))
}

fn swatch(color: u32) -> Div {
    div()
        .size(ui_px(9.))
        .flex_none()
        .rounded_sm()
        .bg(rgb(color))
}

fn table_row(
    src: String,
    dst: String,
    protocol: &'static str,
    speed: String,
    color: u32,
    header: bool,
) -> Div {
    let font = if header { 11. } else { 14. };
    row()
        .flex_none()
        .gap_2()
        .h(ui_px(if header { 35. } else { 42. }))
        .when(header, |r| r.text_color(rgb(DIM)))
        .when(!header, |r| r.border_t_1().border_color(rgb(BORDER)))
        .child(
            row()
                .flex_1()
                .gap_2()
                .when(!header, |r| {
                    r.child(swatch(color).rounded_full().size(ui_px(7.)))
                })
                .child(mono(src, font).truncate()),
        )
        .child(
            mono(if header { "" } else { "→" }, font)
                .w(ui_px(18.))
                .text_color(rgb(DIM)),
        )
        .child(mono(dst, font).flex_1().min_w_0().truncate())
        .child(
            mono(protocol, font)
                .text_color(rgb(color))
                .w(ui_px(81.))
                .truncate(),
        )
        .child(mono(speed, font).w(ui_px(111.)).text_right().truncate())
}

impl AppView {
    fn pulse_connections(
        &self,
        plot: &Plot,
        narrow: bool,
        split: bool,
        padding: f32,
        cx: &Context<Self>,
    ) -> Div {
        let report = &plot.report;
        let all = self.pulse.all;
        let mut title = row()
            .flex_wrap()
            .flex_none()
            .gap_2()
            .justify_between()
            .child(section("Busiest connections"));
        if !report.flows.is_empty() {
            title = title.child(
                button(
                    "pulse-all",
                    if all { "Show less" } else { "View all  ↗" },
                    false,
                )
                .bg(rgb(BG))
                .text_color(rgb(DIM))
                .text_size(ui_px(14.))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.pulse.all = !this.pulse.all;
                    cx.notify();
                })),
            );
        }
        let mut table = column()
            .flex_none()
            .when(split, |d| d.w(relative(0.624)))
            .px(ui_px(padding))
            .py(ui_px(22.))
            .child(title.mb_2());
        if report.flows.is_empty() {
            return table.child(muted("No connections in this window"));
        }
        let flows = &report.flows[..if all {
            report.flows.len()
        } else {
            report.flows.len().min(4)
        }];
        let stacked = narrow || all || flows.iter().any(|f| f.src.is_ipv6() || f.dst.is_ipv6());
        if !stacked {
            table = table.child(table_row(
                "SOURCE".into(),
                "DESTINATION".into(),
                "PROTOCOL",
                "THROUGHPUT".into(),
                DIM,
                true,
            ));
        }
        table.children(flows.iter().enumerate().map(|(i, f)| {
            let (span, availability) = plot.connections[i];
            let color = COLORS[i % COLORS.len()];
            let speed = rate(f.bytes as f64 / report.totals.seconds);
            let entry = if stacked {
                column()
                    .flex_none()
                    .py_2()
                    .gap_1()
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .child(
                        row()
                            .flex_wrap()
                            .gap_2()
                            .child(swatch(color))
                            .child(mono(f.label, 14.).text_color(rgb(color)))
                            .child(muted(format!("{} packets", grouped(f.packets))))
                            .child(div().flex_1())
                            .child(mono(speed, 14.)),
                    )
                    .child(mono(format!("From   {}", f.src), 13.))
                    .child(mono(format!("To     {}", f.dst), 13.))
            } else {
                table_row(
                    f.src.ip().to_string(),
                    f.dst.ip().to_string(),
                    f.label,
                    speed,
                    color,
                    false,
                )
            };
            let mut entry = column().id(("pulse-flow", i)).flex_none().child(entry);
            if let Some(message) = raw_notice(availability) {
                entry = entry.child(muted(message).text_color(rgb(AMBER)));
            }
            if availability != Availability::Expired {
                let scope = connection(f);
                let label = format!(
                    "Inspect {} → {} · {} packets",
                    f.src,
                    f.dst,
                    grouped(f.packets)
                );
                entry = entry
                    .tab_index(0)
                    .role(Role::Button)
                    .aria_label(label.clone())
                    .tooltip(hint(label))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(HOVER)))
                    .focus_visible(|s| s.bg(rgb(SELECTED)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.investigate(vec![span], Some(scope.clone()), cx);
                    }));
            }
            entry
        }))
    }
}

fn traffic_mix(
    report: &Report,
    protocols: bool,
    split: bool,
    padding: f32,
    cx: &Context<AppView>,
) -> Div {
    let entries = if protocols {
        &report.protocols
    } else {
        &report.mix
    };
    let mix = column()
        .when(split, |d| d.flex_1().border_l_1())
        .when(!split, |d| d.flex_none().border_t_1())
        .border_color(rgb(BORDER))
        .px(ui_px(padding))
        .py(ui_px(22.))
        .child(
            row()
                .flex_wrap()
                .justify_between()
                .gap_2()
                .child(section("Traffic mix"))
                .child(
                    button(
                        "mix-by",
                        if protocols { "Services" } else { "Protocols" },
                        protocols,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pulse.protocols = !this.pulse.protocols;
                        cx.notify();
                    })),
                ),
        );
    let total = report.totals.bytes;
    if total == 0 || entries.is_empty() {
        return mix.child(muted("No traffic in this window").mt_3());
    }
    let mut bar = row()
        .flex_none()
        .mt(ui_px(23.))
        .mb(ui_px(12.))
        .gap(px(3.))
        .h(ui_px(18.));
    let mut legend = column().flex_none();
    let colors = [ACCENT, 0xffb775, 0x989eac, 0x656971];
    let range = report.range;
    let available = report.availability(range) != Availability::Expired;
    for (i, &(name, amount)) in entries
        .iter()
        .take(if protocols { entries.len() } else { 4 })
        .enumerate()
    {
        let rest = !protocols && i == 3 && entries.len() > 4;
        let (name, amount) = if rest {
            ("Other", entries[3..].iter().map(|(_, n)| n).sum())
        } else {
            (name, amount)
        };
        let fraction = amount as f32 / total as f32;
        let color = colors[i % colors.len()];
        let label = if fraction > 0. && fraction < 0.01 {
            "<1%".into()
        } else {
            format!("{:.0}%", fraction * 100.)
        };
        bar = bar.child(
            div()
                .h_full()
                .flex_basis(px(0.))
                .flex_grow(amount as f32)
                .rounded_sm()
                .bg(rgb(color)),
        );
        let entry = row()
            .id(("traffic-mix", i))
            .flex_none()
            .h(ui_px(38.))
            .gap_3()
            .child(swatch(color))
            .child(div().text_size(ui_px(15.)).child(name))
            .child(div().flex_1())
            .child(mono(label, 14.));
        legend = legend.child(entry.when(available, |entry| {
            let excluded = rest.then(|| [entries[0].0, entries[1].0, entries[2].0]);
            entry
                .tab_index(0)
                .role(Role::Button)
                .aria_label(format!("Inspect {name} traffic"))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(HOVER)))
                .focus_visible(|s| s.bg(rgb(SELECTED)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let scope = if protocols {
                        Scope::Protocol(name)
                    } else {
                        Scope::Heat(Arc::new(crate::analytics::HeatFilter::services(
                            (!rest).then_some(name),
                            excluded.as_slice().as_flattened(),
                        )))
                    };
                    this.investigate(vec![range], Some(scope), cx);
                }))
        }));
    }
    mix.child(bar).child(legend)
}

fn trend(plot: Rc<Plot>, span: Span) -> impl IntoElement {
    let selected = plot
        .report
        .bins
        .iter()
        .position(|b| b.range.1 >= span.0 && b.range.0 <= span.1);
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let Some(layer) = plot.trend.as_ref() else {
                return;
            };
            if layer.y.is_empty() || !w.content_mask().bounds.intersects(&b) {
                return;
            }
            let mean = layer.y.iter().sum::<f32>() / layer.y.len() as f32;
            let mut line = PathBuilder::stroke(px(1.)).dash_array(&[px(3.), px(4.)]);
            line.move_to(point(b.left(), b.top() + b.size.height * mean));
            line.line_to(point(b.right(), b.top() + b.size.height * mean));
            if let Ok(path) = line.build() {
                w.paint_path(path, tint(DIM, 0.4));
            }
            if let Some(i) = selected {
                let x = b.left() + b.size.width * ((i as f32 + 0.5) / layer.y.len() as f32);
                w.paint_quad(fill(
                    Bounds::new(point(x, b.top()), size(px(1.), b.size.height)),
                    tint(AMBER, 0.5),
                ));
            }
            paint_wave(
                w,
                b,
                Wave {
                    layer,
                    old: None,
                    t: 1.,
                },
                ACCENT,
                1.,
                1.6,
                true,
            );
        },
    )
    .w_full()
    .h(ui_px(74.))
    .flex_none()
}

fn comparison(report: &Report, prior: Totals) -> Div {
    let values = |t: Totals| {
        [
            throughput(t),
            packets(t.packets as f64 / t.seconds),
            bytes(t.bytes),
            grouped(t.packets),
            latency(t),
            grouped(t.retries),
        ]
    };
    let current = values(report.totals);
    let previous = values(prior);
    let mut panel = column()
        .flex_none()
        .gap_2()
        .py_3()
        .border_t_1()
        .border_color(rgb(BORDER))
        .child(
            row()
                .child(muted("METRIC").flex_1())
                .child(muted("NOW").flex_1().text_right())
                .child(muted("PREVIOUS").flex_1().text_right()),
        );
    for ((name, now), before) in [
        "Traffic",
        "Packets / s",
        "Bytes",
        "Packets",
        "RTT p95",
        "Retries",
    ]
    .into_iter()
    .zip(current)
    .zip(previous)
    {
        panel = panel.child(
            row()
                .gap_1()
                .child(muted(name).flex_1())
                .child(mono(now, 12.).flex_1().text_right())
                .child(mono(before, 12.).flex_1().text_right().text_color(rgb(DIM))),
        );
    }
    panel
}

fn signal_icon(title: &'static str, color: u32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |b, _, w, _| {
            let scale = f32::from(b.size.width) / 20.;
            let p = |x, y| b.origin + point(px(x * scale), px(y * scale));
            let mut line = PathBuilder::stroke(px(1.5 * scale));
            if title == "Traffic spike" {
                line.move_to(p(12., 1.));
                for (x, y) in [(3., 12.), (9., 12.), (8., 19.), (17., 8.), (11., 8.)] {
                    line.line_to(p(x, y));
                }
                line.close();
            } else {
                let radius = px(7.5 * scale);
                w.paint_quad(
                    outline(
                        Bounds::new(p(2.5, 3.5), size(radius * 2., radius * 2.)),
                        rgb(color),
                        BorderStyle::Solid,
                    )
                    .corner_radii(radius),
                );
                match title {
                    "RTT increase" => {
                        line.move_to(p(7., 1.));
                        line.line_to(p(13., 1.));
                        line.move_to(p(10., 6.));
                        line.line_to(p(10., 11.));
                        line.line_to(p(13., 12.));
                    }
                    "New endpoint" => {
                        line.move_to(p(6., 11.));
                        line.line_to(p(14., 11.));
                        line.move_to(p(10., 7.));
                        line.line_to(p(10., 15.));
                    }
                    _ => {
                        line.move_to(p(10., 6.));
                        line.line_to(p(10., 12.));
                        line.move_to(p(10., 14.));
                        line.line_to(p(10., 16.));
                    }
                }
            }
            if let Ok(path) = line.build() {
                w.paint_path(path, rgb(color));
            }
        },
    )
    .size(ui_px(20.))
    .flex_none()
}

impl AppView {
    fn pulse_signals(
        &self,
        plot: Rc<Plot>,
        wide: bool,
        side: f32,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let report = &plot.report;
        let count = report.signals.len();
        let mut panel = column()
            .id("pulse-signals")
            .flex_none()
            .bg(rgb(RAIL))
            .border_color(rgb(BORDER))
            .when(wide, |p| {
                p.w(ui_px(side))
                    .border_l_1()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
            })
            .when(!wide, |p| p.border_t_1())
            .px(ui_px(if wide && side > 390. { 30. } else { 20. }))
            .py(ui_px(28.))
            .child(
                row()
                    .flex_none()
                    .gap_4()
                    .mb(ui_px(24.))
                    .child(section("Signals").text_size(ui_px(23.)))
                    .child(
                        mono(format!("{count:02}"), 12.)
                            .rounded_md()
                            .bg(rgb(CONTROL))
                            .px_2()
                            .py_1()
                            .text_color(rgb(DIM)),
                    ),
            );
        if count == 0 {
            panel = panel.child(muted("No signals in this window").pb_4());
        }
        for (i, signal) in report.signals.iter().enumerate() {
            let span = signal.range;
            let availability = report.availability(span);
            let featured = i == 0;
            let color = match signal.title {
                "RTT increase" => AMBER,
                "New endpoint" => GREEN,
                "Retry burst" => BLUE,
                _ => ACCENT,
            };
            let title = if featured {
                signal.title.to_uppercase()
            } else {
                signal.title.to_owned()
            };
            let mut card = column()
                .flex_none()
                .gap_3()
                .when(featured, |c| {
                    c.rounded_xl()
                        .border_1()
                        .border_color(rgb(0x59382b))
                        .p(ui_px(21.))
                        .bg(linear_gradient(
                            130.,
                            linear_color_stop(rgb(0x2c1e19), 0.),
                            linear_color_stop(rgb(0x1c1b1d), 1.),
                        ))
                })
                .when(!featured, |c| {
                    c.py(ui_px(14.))
                        .gap_1()
                        .border_b_1()
                        .border_color(rgb(BORDER))
                })
                .child(
                    row()
                        .flex_wrap()
                        .gap_2()
                        .child(signal_icon(signal.title, color))
                        .child(if featured {
                            mono(title, 13.).text_color(rgb(0xff9665))
                        } else {
                            heading(title).text_size(ui_px(17.))
                        })
                        .child(div().flex_1())
                        .child(mono(time(span.0), 13.).text_color(rgb(DIM))),
                );
            let (headline, detail) = signal
                .detail
                .split_once('\n')
                .unwrap_or((&signal.detail, ""));
            card = card.child(
                div()
                    .text_size(ui_px(if featured { 21. } else { 14. }))
                    .line_height(ui_px(if featured { 27. } else { 20. }))
                    .when(featured, |d| d.font_weight(FontWeight::SEMIBOLD))
                    .text_color(rgb(if featured { TEXT } else { DIM }))
                    .child(headline.to_owned()),
            );
            if !detail.is_empty() {
                card = card.child(
                    div()
                        .text_size(ui_px(if featured { 15. } else { 14. }))
                        .line_height(ui_px(21.))
                        .text_color(rgb(if featured { 0xddd7d3 } else { DIM }))
                        .child(detail.to_owned()),
                );
            }
            if featured && !report.bins.is_empty() {
                card = card.child(trend(plot.clone(), span));
            }
            if let Some(label) = raw_notice(availability) {
                card = card.child(muted(label).text_color(rgb(AMBER)));
            }
            if availability != Availability::Expired {
                let scope = signal.scope.clone();
                let label = format!(
                    "Inspect {} packet{}",
                    grouped(signal.packets),
                    if signal.packets == 1 { "" } else { "s" }
                );
                let inspect = if featured {
                    primary(("signal-inspect", i), label)
                        .h(ui_px(40.))
                        .text_size(ui_px(14.))
                        .mt_2()
                } else {
                    button(("signal-inspect", i), label, false)
                        .h(ui_px(23.))
                        .bg(rgb(RAIL))
                        .text_color(rgb(color))
                };
                card = card.child(inspect.on_click(cx.listener(move |this, _, _, cx| {
                    this.investigate(vec![span], scope.clone(), cx);
                })));
            }
            panel = panel.child(card);
        }
        let period = match self.layout.pulse_seconds {
            3600 => "1 hour".into(),
            n => format!("{} min", n / 60),
        };
        if let Some(previous) = report.previous {
            let label = if self.pulse.compare {
                "Hide comparison".to_string()
            } else {
                format!("Compare with previous {period}")
            };
            panel = panel.child(
                button("pulse-compare", label, self.pulse.compare)
                    .mt(ui_px(24.))
                    .h(ui_px(42.))
                    .text_size(ui_px(14.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pulse.compare = !this.pulse.compare;
                        cx.notify();
                    })),
            );
            if self.pulse.compare {
                panel = panel.child(comparison(report, previous));
                if let Some(span) = report.previous_range() {
                    let availability = report.availability(span);
                    panel = panel.child(muted(format!(
                        "Previous  {} – {} UTC",
                        time(span.0),
                        time(span.1)
                    )));
                    if let Some(label) = raw_notice(availability) {
                        panel = panel.child(muted(label).text_color(rgb(AMBER)));
                    }
                    if availability != Availability::Expired {
                        panel = panel.child(
                            button("pulse-previous", "Inspect previous packets", false)
                                .mt_3()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.investigate(vec![span], None, cx);
                                })),
                        );
                    }
                }
            } else {
                panel = panel.child(
                    muted(format!(
                        "Previous {period}    ·    {}",
                        throughput(previous)
                    ))
                    .mt(ui_px(22.)),
                );
            }
        } else {
            panel = panel.child(muted(format!("No previous {period} available")).mt(ui_px(22.)));
        }
        panel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn brush_includes_both_boundary_bins_even_backwards() {
        let bins = [
            Bin {
                range: (4, 12),
                ..Default::default()
            },
            Bin {
                range: (13, 21),
                ..Default::default()
            },
            Bin {
                range: (22, 24),
                ..Default::default()
            },
        ];
        assert_eq!(
            brushed(&bins, column_at(1., 3), column_at(0.4, 3)),
            (13, 24)
        );
        assert_eq!(
            brushed(&bins, column_at(-0.5, 3), column_at(0., 3)),
            (4, 12)
        );
    }

    #[test]
    fn picks_the_nearest_visible_flow_or_frontmost_fill() {
        let tracks = [(0, 20., 95.), (1, 45., 90.), (2, 47., 100.)];
        assert_eq!(pick(46., tracks.into_iter()), Some(2));
        assert_eq!(pick(44., tracks.into_iter()), Some(1));
        assert_eq!(pick(82., tracks.into_iter()), Some(2));
        assert_eq!(pick(5., tracks.into_iter()), None);
    }

    #[test]
    fn flat_chart_uses_all_traffic_and_rechecks_raw_expiry_while_frozen() {
        let mut ledger = crate::telemetry::Ledger::default();
        let mut p = pktbite::model::Packet::default();
        p.frame.original_len = 100;
        p.parsed.protocol = pktbite::model::Protocol::Tcp;
        p.parsed.src = Some([192, 0, 2, 1].into());
        p.parsed.dst = Some([192, 0, 2, 2].into());
        p.parsed.dst_port = Some(443);
        for (id, second, port) in [(1, 100, 4000), (2, 101, 4000), (3, 101, 4001)] {
            p.frame.id = id;
            p.frame.ts_ns = second * 1_000_000_000;
            p.parsed.src_port = Some(port);
            ledger.add(&p);
        }
        let ledger = Arc::new(ledger);
        let report = Arc::new(Report::build(&ledger, 300));
        let mut pulse = Pulse::default();
        assert_eq!(
            pulse.frame(report.clone(), false, false).plot.layers.len(),
            2
        );
        let flat = pulse.frame(report.clone(), true, false);
        assert_eq!(flat.plot.layers.len(), 1);
        assert!((flat.wave(0).y(0) - 0.505).abs() < 0.001);
        assert_eq!(
            flat.hit(
                Bounds::new(point(px(0.), px(0.)), size(px(100.), px(100.))),
                point(px(25.), px(51.))
            )
            .layer,
            None
        );
        ledger.retain_from(2);
        assert_eq!(
            pulse.frame(report.clone(), true, false).plot.availability,
            Availability::Partial
        );
        ledger.retain_from(4);
        assert_eq!(
            pulse.frame(report, true, false).plot.availability,
            Availability::Expired
        );
    }

    #[test]
    fn sparse_wave_pick_tracks_peak_and_interpolated_position_without_overshoot() {
        let layer = Layer {
            base: 1.,
            y: vec![1., 0.2, 1.],
            previous: None,
        };
        let old = Layer {
            base: 1.,
            y: vec![1., 0.8, 1.],
            previous: None,
        };
        let wave = Wave {
            layer: &layer,
            old: Some(&old),
            t: 0.5,
        };
        assert_eq!(wave.at(0.), 1.);
        assert_eq!(wave.at(0.5), 0.5);
        assert_eq!(wave.at(1.), 1.);
        assert!((wave.at(1. / 3.) - 0.75).abs() < 1e-5);
    }
}

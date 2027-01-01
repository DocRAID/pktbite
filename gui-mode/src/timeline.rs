use crate::{
    AppView, Command, Scope, Source, button,
    chrome::hint,
    state::clock,
    theme::{ACCENT, AMBER, BORDER, DIM, GREEN, MONO, RAIL, row},
    ui_px,
};
use gpui::{prelude::*, *};
use pktbite::model::Packet;
use std::{cell::Cell, rc::Rc, time::Instant};

// Adjacent power-of-two time buckets can be merged without retaining frame timestamps.
const BINS: usize = 256;
#[derive(Clone, Default)]
pub struct Histogram {
    first: u64,
    shift: u32,
    bins: Vec<u64>,
    range: Option<(u64, u64)>,
}

impl Histogram {
    pub fn add(&mut self, p: &Packet) {
        let Some(t) = p.frame.timestamp() else { return };
        let (a, b) = self.range.map_or((t, t), |(a, b)| (a.min(t), b.max(t)));
        self.range = Some((a, b));
        if self.bins.is_empty() {
            self.first = t;
        }
        let mut shift = self.shift;
        while (b >> shift) - (a >> shift) >= BINS as u64 {
            shift += 1;
        }
        let first = a >> shift;
        if shift != self.shift || first != self.first {
            let mut bins = vec![0; ((b >> shift) - first + 1) as usize];
            for (i, n) in self.bins.iter().enumerate() {
                bins[(((self.first + i as u64) >> (shift - self.shift)) - first) as usize] += n;
            }
            self.shift = shift;
            self.first = first;
            self.bins = bins;
        }
        let i = ((t >> shift) - first) as usize;
        if i >= self.bins.len() {
            self.bins.resize(i + 1, 0);
        }
        self.bins[i] += 1;
    }

    fn intervals(&self) -> Vec<(f32, f32, f32)> {
        let Some((start, end)) = self.range else {
            return vec![];
        };
        let max = *self.bins.iter().max().unwrap_or(&1) as f32;
        let span = (u128::from(end) - u128::from(start) + 1) as f32;
        let boundary = |i: u128| {
            (((u128::from(self.first) + i) << self.shift).saturating_sub(u128::from(start)) as f32
                / span)
                .min(1.)
        };
        self.bins
            .iter()
            .enumerate()
            .filter(|(_, n)| **n != 0)
            .map(|(i, &n)| (boundary(i as u128), boundary(i as u128 + 1), n as f32 / max))
            .collect()
    }
}

#[derive(Clone, Copy, Default)]
enum Playback {
    #[default]
    Stopped,
    Running(Instant, u64),
    Paused {
        at: u64,
        frame: Option<u64>,
    },
}

#[derive(Default)]
pub struct Timeline {
    bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    brush: Option<(f32, f32)>,
    play: Playback,
    waiting: Option<u64>,
    speed: usize,
}
const SPEEDS: [f64; 4] = [1., 2., 4., 0.5];

impl Timeline {
    pub fn stop(&mut self) {
        self.play = Playback::Stopped;
        self.waiting = None;
    }
    pub fn replaying(&self) -> bool {
        !matches!(self.play, Playback::Stopped)
    }
    pub fn cursor_ns(&self) -> Option<u64> {
        match self.play {
            Playback::Paused { at, .. } => Some(at),
            Playback::Running(..) => self.playhead(Instant::now()),
            Playback::Stopped => None,
        }
    }
    fn playhead(&self, now: Instant) -> Option<u64> {
        let Playback::Running(start, ts) = self.play else {
            return None;
        };
        let elapsed = now.duration_since(start).as_nanos() as f64 * SPEEDS[self.speed];
        Some(ts.saturating_add(elapsed as u64))
    }
    fn change_speed(&mut self, now: Instant) {
        if let Some(at) = self.playhead(now) {
            self.play = Playback::Running(now, at);
        }
        self.speed = (self.speed + 1) % SPEEDS.len();
    }
    fn toggle_pause(&mut self, now: Instant, selected: Option<u64>) -> bool {
        if let Some(at) = self.playhead(now) {
            self.play = Playback::Paused {
                at,
                frame: selected,
            };
        } else if let Playback::Paused { at, frame } = self.play
            && frame == selected
        {
            self.play = Playback::Running(now, at);
        } else {
            return false;
        }
        true
    }
    pub fn page_arrived(&mut self, offset: u64) -> bool {
        if self.waiting != Some(offset) {
            return false;
        }
        self.waiting = None;
        if let Playback::Paused { frame, .. } = &mut self.play {
            *frame = None;
        }
        true
    }
    fn fraction(&self, x: Pixels) -> f32 {
        let Some(b) = self.bounds.get() else {
            return 0.;
        };
        (f32::from(x - b.origin.x) / f32::from(b.size.width).max(1.)).clamp(0., 1.)
    }
}

fn due_count(packets: &[std::sync::Arc<Packet>], now: u64) -> usize {
    packets
        .iter()
        .take_while(|p| p.frame.timestamp().is_none_or(|ts| ts <= now))
        .count()
}

impl AppView {
    fn show_prefix(&mut self, count: usize) {
        if count != self.visible.len() {
            self.visible.truncate(count);
            self.visible.extend(self.visible.len()..count);
            self.revision += 1;
        }
    }
    pub fn stop_replay(&mut self) {
        self.timeline.stop();
        self.telemetry.stop_replay();
        self.show_prefix(self.packets.len());
    }
    pub fn pause_or_play(&mut self, cx: &mut Context<Self>) {
        if self.meta.running {
            self.paused = !self.paused;
            if !self.paused
                && let Some(s) = self.held.take()
            {
                self.accept(s);
            }
        } else if matches!(self.meta.source, Source::Offline(_)) && !self.packets.is_empty() {
            let now = Instant::now();
            if !self.playing() {
                self.leave_stream();
            }
            if !self.timeline.toggle_pause(now, self.selected) {
                let start = self
                    .current()
                    .and_then(|p| p.frame.timestamp())
                    .or_else(|| self.packets.iter().find_map(|p| p.frame.timestamp()))
                    .unwrap_or(0);
                let shown = self
                    .selected
                    .and_then(|id| self.position(id))
                    .map_or(0, |i| i + 1);
                self.show_prefix(shown);
                self.timeline.play = Playback::Running(now, start);
                self.telemetry.stop_replay();
                self.sync_replay();
            }
        }
        cx.notify();
    }
    pub fn advance_playback(&mut self, cx: &mut Context<Self>) {
        if self.timeline.waiting.is_some() || !self.playing() {
            return;
        }
        let Some(now) = self.timeline.playhead(Instant::now()) else {
            return;
        };
        let shown = self.visible.len();
        let next = shown + due_count(&self.packets[shown..], now);
        if next > shown {
            self.show_prefix(next);
            self.pick(self.packets[next - 1].frame.id, cx);
        }
        if next == self.packets.len() {
            let offset = self.meta.offset + self.packets.len() as u64;
            if offset < self.meta.matched {
                self.timeline.waiting = Some(offset);
                self.send(Command::Page(offset));
            } else if !self.meta.indexing {
                self.timeline.stop();
                cx.notify();
            }
        }
    }
    pub fn page(&mut self, command: Command, cx: &mut Context<Self>) {
        self.remember();
        self.stop_replay();
        self.leave_stream();
        self.restore_frame = None;
        self.meta.landed = None;
        if matches!(command, Command::Page(0)) && self.meta.offset == 0 {
            if let Some(packet) = self.packets.first() {
                self.pick(packet.frame.id, cx);
            }
        } else {
            self.send(command);
        }
        cx.notify();
    }
    fn scrub(&mut self, x: Pixels, cx: &mut Context<Self>) {
        let Some((start, _)) = self.timeline.brush.take() else {
            return;
        };
        let Some((a, b)) = self.meta.timeline.range else {
            return;
        };
        let end = self.timeline.fraction(x);
        let ts = |f: f32| a.saturating_add(((b - a) as f64 * f as f64) as u64).min(b);
        if (start - end).abs() > 0.004 {
            self.focus(Scope::Time(ts(start), ts(end)), cx);
        } else if matches!(self.meta.source, Source::Offline(_)) {
            self.page(Command::SeekTime(ts(end)), cx);
        } else if let Some((_, id)) = self
            .packets
            .iter()
            .filter_map(|p| Some((p.frame.timestamp()?.abs_diff(ts(end)), p.frame.id)))
            .min()
        {
            self.pick(id, cx);
        }
        cx.notify();
    }
    pub fn timebar(&self, width: f32, cx: &Context<Self>) -> Div {
        let offline = matches!(self.meta.source, Source::Offline(_));
        let compact = width < 760.;
        let controls = row()
            .gap_1()
            .w_full()
            .flex_none()
            .whitespace_nowrap()
            .text_size(ui_px(11.))
            .text_color(rgb(DIM))
            .when(offline, |s| {
                s.px_2()
                    .h(ui_px(if compact { 36. } else { 45. }))
                    .bg(rgb(RAIL))
                    .border_t_1()
                    .border_color(rgb(BORDER))
                    .when(!compact, |s| s.px_6().gap_2())
            });
        let next = self.meta.offset + self.packets.len() as u64;
        let controls = controls.when(offline, |row| {
            row.child(
                button("rewind", "Start", false)
                    .on_click(cx.listener(|this, _, _, cx| this.page(Command::Page(0), cx))),
            )
            .when(self.meta.offset > 0, |row| {
                row.child(
                    button("prev", "Prev", false)
                        .on_click(cx.listener(|this, _, _, cx| this.page(Command::Previous, cx))),
                )
            })
            .when(next < self.meta.matched, |row| {
                row.child(button("next", "Next", false).on_click(
                    cx.listener(move |this, _, _, cx| this.page(Command::Page(next), cx)),
                ))
            })
            .child(
                button("speed", format!("{}x", SPEEDS[self.timeline.speed]), false).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.timeline.change_speed(Instant::now());
                        cx.notify();
                    }),
                ),
            )
        });
        let Some((a, b)) = self.meta.timeline.range else {
            return controls.child("No timestamps");
        };
        let bars = self.meta.timeline.intervals();
        let bounds = self.timeline.bounds.clone();
        let brush = self.timeline.brush;
        let cursor = self
            .timeline
            .cursor_ns()
            .or_else(|| self.current().and_then(|p| p.frame.timestamp()))
            .map(|ts| ts.min(b).saturating_sub(a) as f32 / (b - a).max(1) as f32);
        let graph = div()
            .id("scrubber")
            .flex_1()
            .min_w_0()
            .h(ui_px(if offline { 26. } else { 18. }))
            .mx_1()
            .overflow_hidden()
            .cursor_pointer()
            .aria_label("Click to seek; drag to narrow the time range")
            .tooltip(hint(format!(
                "{} – {} UTC\nClick to seek · Drag to narrow the time range",
                clock(a),
                clock(b)
            )))
            .child(
                canvas(
                    move |b, _, _| bounds.set(Some(b)),
                    move |b, (), window, _| {
                        let w = f32::from(b.size.width);
                        let h = f32::from(b.size.height);
                        let mut paint = |x: f32, y: f32, width: f32, height: f32, color: Hsla| {
                            window.paint_quad(fill(
                                Bounds::new(
                                    b.origin + point(px(x), px(y)),
                                    size(px(width), px(height)),
                                ),
                                color,
                            ));
                        };
                        for (left, right, value) in bars {
                            let height = (value * h).max(1.);
                            paint(
                                left * w,
                                h - height,
                                ((right - left) * w - 1.).max(1.),
                                height,
                                rgb(GREEN).alpha(0.78).into(),
                            );
                        }
                        if let Some((left, right)) = brush {
                            paint(
                                left.min(right) * w,
                                0.,
                                (right - left).abs() * w,
                                h,
                                rgb(ACCENT).alpha(0.4).into(),
                            );
                        }
                        if let Some(at) = cursor {
                            paint((at * w).min((w - 2.).max(0.)), 0., 2., h, rgb(AMBER).into());
                        }
                    },
                )
                .size_full(),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, e: &MouseDownEvent, _, cx| {
                    let x = this.timeline.fraction(e.position.x);
                    this.timeline.brush = Some((x, x));
                    cx.notify();
                }),
            )
            .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| {
                if let Some((start, _)) = this.timeline.brush {
                    this.timeline.brush = Some((start, this.timeline.fraction(e.position.x)));
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, e: &MouseUpEvent, _, cx| this.scrub(e.position.x, cx)),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.timeline.brush.take().is_some() {
                        cx.notify();
                    }
                }),
            );
        controls
            .when(offline && !compact, |s| {
                s.child(div().ml_2().flex_none().child("File"))
            })
            .when(!compact, |s| {
                s.child(div().flex_none().font_family(MONO).child(clock(a)))
            })
            .child(graph)
            .child(
                div()
                    .flex_none()
                    .font_family(MONO)
                    .child(format!("{} UTC", clock(b))),
            )
    }
    pub fn playing(&self) -> bool {
        matches!(self.timeline.play, Playback::Running(..))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;
    #[test]
    fn replay_keeps_fractional_progress_through_speed_pause_and_page_changes() {
        let start = Instant::now();
        let at = |ms| start + std::time::Duration::from_millis(ms);
        let mut timeline = Timeline {
            play: Playback::Running(start, 1_000_000_000),
            waiting: Some(4096),
            ..Default::default()
        };
        timeline.change_speed(at(500));
        assert_eq!(timeline.playhead(at(750)), Some(2_000_000_000));
        assert!(timeline.toggle_pause(at(750), Some(4096)));
        assert!(timeline.page_arrived(4096));
        assert_eq!(timeline.playhead(at(5000)), None);
        assert_eq!(timeline.cursor_ns(), Some(2_000_000_000));
        assert!(timeline.toggle_pause(at(5000), None));
        assert_eq!(timeline.playhead(at(5250)), Some(2_500_000_000));
        assert!(timeline.toggle_pause(at(5250), Some(4097)));
        assert!(!timeline.toggle_pause(at(5500), Some(4098)));
        timeline.stop();
        assert_eq!(timeline.cursor_ns(), None);
    }
    #[test]
    fn replay_waits_across_pages_and_keeps_capture_order() {
        let packets = [Some(12), None, Some(30), Some(25)].map(|ts| {
            let mut p = Packet::default();
            p.frame.ts_ns = ts.unwrap_or_default();
            p.frame.timestamp_missing = ts.is_none();
            std::sync::Arc::new(p)
        });
        assert_eq!(due_count(&packets, 11), 0);
        assert_eq!(due_count(&packets, 12), 2);
        assert_eq!(due_count(&packets[2..], 29), 0);
        assert_eq!(due_count(&packets[2..], 30), 2);
    }
    #[test]
    fn histogram_is_bounded_across_out_of_order_epochs() {
        let mut h = Histogram::default();
        let mut p = Packet::default();
        for t in [23_456, 23_455, 1, 0, u64::MAX, 0] {
            p.frame.ts_ns = t;
            h.add(&p);
        }
        p.frame.timestamp_missing = true;
        h.add(&p);
        assert_eq!(h.bins.iter().sum::<u64>(), 6);
        assert!(h.bins.len() <= BINS);
        assert_eq!(h.range, Some((0, u64::MAX)));
        let bars = h.intervals();
        assert_eq!(bars[0].0, 0.);
        assert_eq!(bars.last().unwrap().1, 1.);
    }
}

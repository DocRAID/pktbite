use super::*;

#[derive(Default)]
pub(super) struct Grid {
    key: Option<(Geometry, usize)>,
    paths: Vec<(Path, Hsla)>,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Geometry {
    center: Point<Pixels>,
    radius: f32,
    label: f32,
}

fn tint(color: u32, alpha: f32) -> Hsla {
    let color: Hsla = rgb(color).into();
    color.opacity(alpha)
}

pub(super) fn paint(window: &mut Window, path: PathBuilder, color: u32, alpha: f32) {
    if let Ok(path) = path.build() {
        window.paint_path(path, tint(color, alpha));
    }
}

fn circle(window: &mut Window, center: Point<Pixels>, radius: f32, fill: Hsla, stroke: Hsla) {
    let r = px(radius);
    window.paint_quad(quad(
        Bounds::new(center - point(r, r), size(r * 2., r * 2.)),
        r,
        fill,
        px(1.),
        stroke,
        BorderStyle::Solid,
    ));
}

fn dot(window: &mut Window, p: Point<Pixels>, radius: f32, color: u32) {
    circle(window, p, radius, rgb(color).into(), transparent_black());
}

fn text(
    window: &mut Window,
    cx: &mut App,
    p: Point<Pixels>,
    value: impl Into<SharedString>,
    size: f32,
    color: u32,
    max_width: f32,
) {
    let value = value.into();
    let mut face = if max_width > 0. {
        window.text_style().font()
    } else {
        font(MONO)
    };
    face.weight = if max_width > 0. {
        FontWeight::SEMIBOLD
    } else {
        FontWeight::MEDIUM
    };
    let run = TextRun {
        len: value.len(),
        font: face,
        color: rgb(color).into(),
        ..Default::default()
    };
    let mut line =
        window
            .text_system()
            .shape_line(value.clone(), px(size), std::slice::from_ref(&run), None);
    if max_width > 0. && line.width() > px(max_width) {
        let smaller = size * max_width / f32::from(line.width());
        line = window
            .text_system()
            .shape_line(value, px(smaller), &[run], None);
    }
    let height = px(size * 1.3);
    let origin = p - point(line.width() * 0.5, height * 0.5);
    let _ = line.paint(origin, height, TextAlign::Left, None, window, cx);
}

fn angle(x: f32, y: f32) -> f32 {
    (x.atan2(-y) / TAU).rem_euclid(1.) % 1.
}

impl Geometry {
    pub(super) fn new(b: Bounds<Pixels>, rem: f32) -> Self {
        let half = f32::from(b.size.width.min(b.size.height)) * 0.5;
        let label = (rem * 0.85).min(half * 0.073).max(10.);
        Self {
            center: b.center(),
            radius: half - label * 2.35,
            label,
        }
    }

    pub(super) fn turn(self, p: Point<Pixels>, dragging: bool) -> Option<f32> {
        let delta = p - self.center;
        let x = f32::from(delta.x);
        let y = f32::from(delta.y);
        let d = x.hypot(y);
        (d >= self.radius * 0.38 && (dragging || d <= self.radius + 2. * self.label))
            .then(|| angle(x, y))
    }

    fn at(self, t: f32, r: f32) -> Point<Pixels> {
        let (sin, cos) = (TAU * t).sin_cos();
        self.center + point(px(sin * r * self.radius), px(-cos * r * self.radius))
    }

    fn ring(self, window: &mut Window, r: f32, color: u32, alpha: f32) {
        circle(
            window,
            self.center,
            self.radius * r,
            transparent_black(),
            tint(color, alpha),
        );
    }

    fn grid(self, ring: &Ring, cache: &mut Grid, window: &mut Window, cx: &mut App) {
        let n = ring.order.len();
        for (r, color, alpha) in [
            (1., 0x192a21, 0.16),
            (0.81, 0x243d2e, 0.14),
            (0.606, 0x21382d, 0.11),
        ] {
            circle(
                window,
                self.center,
                r * self.radius,
                tint(color, alpha),
                transparent_black(),
            );
        }
        for (r, opacity) in [
            (1., 0.24),
            (0.801, 0.19),
            (0.717, 0.28),
            (0.611, 0.19),
            (0.508, 0.26),
        ] {
            self.ring(window, r, 0xb6cdbd, opacity);
        }
        let every = n.div_ceil(12);
        let labels = if self.radius < self.label * 12. {
            n.div_ceil(4)
        } else {
            every
        };
        for i in (0..n).step_by(labels) {
            if i != 0 && n - i < labels {
                break;
            }
            let value = ring.bin(i).range.0 / SECOND % 60;
            let color = if (4 * i) % n == 0 { TEXT } else { 0xafc0b7 };
            let p = self.at(i as f32 / n as f32, 1. + self.label * 1.35 / self.radius);
            text(window, cx, p, format!("{value:02}"), self.label, color, 0.);
        }
        if cache.key != Some((self, n)) {
            cache.key = Some((self, n));
            cache.paths.clear();
            self.marks(n, every, cache);
        }
        for (path, color) in &cache.paths {
            window.paint_path(path.clone(), *color);
        }
    }

    fn marks(self, n: usize, every: usize, cache: &mut Grid) {
        let mut fine = PathBuilder::stroke(px(0.85));
        let mut ticks = PathBuilder::stroke(px(1.2));
        let mut rays = PathBuilder::stroke(px(0.85)).dash_array(&[px(2.), px(5.)]);
        for i in 0..n {
            let t = i as f32 / n as f32;
            if i % every == 0 {
                ticks.move_to(self.at(t, 0.962));
                ticks.line_to(self.at(t, 1.));
                rays.move_to(self.at(t, 0.409));
                rays.line_to(self.at(t, 0.953));
            } else {
                fine.move_to(self.at(t, 0.968));
                fine.line_to(self.at(t, 0.986));
            }
        }
        let mut marks = PathBuilder::stroke(px(0.8));
        let count = if self.radius >= 210. { 300 } else { 120 };
        for i in 0..count {
            let t = i as f32 / count as f32;
            marks.move_to(self.at(t, 0.497));
            marks.line_to(self.at(t, if i % 5 == 0 { 0.537 } else { 0.519 }));
            marks.move_to(self.at(t, 0.885));
            marks.line_to(self.at(t, 0.889));
        }
        for (builder, color, alpha) in [
            (fine, 0xc8d7d0, 0.56),
            (ticks, 0xdfeecd, 0.85),
            (rays, 0xb2c5b8, 0.25),
            (marks, 0xacc6bc, 0.32),
        ] {
            if let Ok(path) = builder.build() {
                cache.paths.push((path, tint(color, alpha)));
            }
        }
    }

    fn sector(self, window: &mut Window, start: f32, end: f32, color: u32, alpha: f32) {
        let mut fill = PathBuilder::fill();
        let mut edge = PathBuilder::stroke(px(2.));
        let steps = ((end - start) * self.radius).ceil().max(2.) as usize;
        fill.move_to(self.at(start, 1.));
        edge.move_to(self.at(start, 1.));
        for i in 1..=steps {
            let p = self.at(start + (end - start) * i as f32 / steps as f32, 1.);
            fill.line_to(p);
            edge.line_to(p);
        }
        for i in (0..=steps).rev() {
            fill.line_to(self.at(start + (end - start) * i as f32 / steps as f32, 0.4));
        }
        fill.close();
        paint(window, fill, color, alpha);
        paint(window, edge, color, 0.98);
        if end - start < 1. {
            let mut border = PathBuilder::stroke(px(1.1));
            for t in [start, end] {
                border.move_to(self.at(t, 0.4));
                border.line_to(self.at(t, 1.));
                dot(
                    window,
                    self.at(t, 1.),
                    (self.radius * 0.013).clamp(2., 4.),
                    color,
                );
                dot(window, self.at(t, 0.4), 1.8, color);
            }
            paint(window, border, color, 0.9);
        }
    }

    fn highlight(self, window: &mut Window, ring: &Ring, selected: &Ring) {
        let n = ring.order.len();
        let picked = |i: usize| selected.contains(ring.bin(i % n));
        // Begin at a gap, not necessarily at twelve, to draw a wrapped arc once.
        let Some(gap) = (0..n).find(|&i| !picked(i)) else {
            self.sector(window, 0., 1., ORANGE, 0.07);
            return;
        };
        let mut i = gap + 1;
        while i < gap + n {
            if !picked(i) {
                i += 1;
                continue;
            }
            let start = i;
            while picked(i) {
                i += 1;
            }
            self.sector(
                window,
                start as f32 / n as f32,
                i as f32 / n as f32,
                ORANGE,
                0.13,
            );
        }
    }

    fn traffic(self, window: &mut Window, ring: &Ring, selected: &Ring, totals: Totals) {
        let n = ring.order.len();
        let tracks = Track::tracks(totals).count() - 1;
        let mut focus = PathBuilder::stroke(px(1.5));
        for (idx, track) in Track::tracks(totals).enumerate() {
            let (base, depth) = match (track, tracks, idx) {
                (Track::Retry, _, _) => (0.494, -0.078),
                (_, 1, _) => (0.715, 0.221),
                (_, 2, 0) => (0.734, 0.206),
                (_, 2, _) => (0.701, -0.144),
                _ => {
                    let width = 0.39 / tracks as f32;
                    (0.94 - width * (idx + 1) as f32, width * 0.89)
                }
            };
            let max = ring
                .order
                .iter()
                .map(|&i| track.value(ring.report.bins[i].totals))
                .max()
                .unwrap_or(0);
            if max == 0 {
                continue;
            }
            // A second is a band of equal-height strokes, never invented sub-second samples.
            let pitch = (self.radius * 0.011).clamp(2.1, 4.);
            let repeat = (self.radius * TAU * base / (pitch * n as f32))
                .round()
                .max(1.) as usize;
            let mut path = PathBuilder::stroke(px((pitch * 0.46).max(1.)));
            for i in 0..n {
                let bin = ring.bin(i);
                let sample = track.value(bin.totals);
                if sample == 0 {
                    continue;
                }
                let height = (sample as f32 / max as f32).sqrt().max(0.045);
                let highlight = idx == 0 && selected.order.len() < n && selected.contains(bin);
                for j in 0..repeat {
                    let t = (i as f32 + (j as f32 + 0.5) / repeat as f32) / n as f32;
                    let tip = self.at(t, base + height * depth);
                    path.move_to(self.at(t, base));
                    path.line_to(tip);
                    if highlight {
                        focus.move_to(self.at(t, base + height * depth * 0.33));
                        focus.line_to(tip);
                    }
                }
            }
            paint(window, path, track.color(), 0.92);
        }
        paint(window, focus, ORANGE, 1.);
    }

    fn readout(self, window: &mut Window, cx: &mut App, bin: Bin, hovering: bool) {
        let r = self.radius;
        circle(
            window,
            self.center,
            r * 0.398,
            tint(BG, 0.95),
            tint(LIME, 0.32),
        );
        self.ring(window, 0.38, 0x769080, 0.25);
        let at = |offset: f32| self.center + point(px(0.), px(r * offset));
        let value = rate(bin.totals.bytes as f64 / bin.totals.seconds);
        let (main, unit) = value.split_once(' ').unwrap_or((&value, ""));
        let full = r >= 155.;
        if full {
            text(
                window,
                cx,
                at(-0.21),
                if hovering { "AT CURSOR" } else { "THROUGHPUT" },
                (r * 0.045).min(self.label * 0.86),
                DIM,
                0.,
            );
        }
        text(
            window,
            cx,
            at(-0.05),
            main.to_owned(),
            r * 0.178,
            TEXT,
            r * 0.66,
        );
        text(
            window,
            cx,
            at(0.103),
            unit.to_owned(),
            (r * 0.061).min(self.label * 1.28),
            LIME,
            0.,
        );
        if full {
            window.paint_quad(fill(
                Bounds::new(
                    at(0.192) - point(px(r * 0.09), px(0.)),
                    size(px(r * 0.18), px(1.)),
                ),
                tint(DIM, 0.36),
            ));
        }
        let mut stamp = time(bin.range.0);
        if full {
            stamp.push_str(" UTC");
        }
        text(
            window,
            cx,
            at(if full { 0.262 } else { 0.215 }),
            stamp,
            self.label.min(r * if full { 0.063 } else { 0.096 }),
            DIM,
            0.,
        );
    }

    pub(super) fn draw(
        self,
        ring: &Ring,
        selected: &Ring,
        hover: Option<usize>,
        zoomed: bool,
        cache: &mut Grid,
        window: &mut Window,
        cx: &mut App,
    ) {
        let n = ring.order.len();
        if n == 0 || self.radius <= 0. {
            return;
        }
        self.grid(ring, cache, window, cx);
        self.highlight(window, ring, selected);
        let totals = if zoomed {
            ring.detail().totals
        } else {
            ring.report.totals
        };
        self.traffic(window, ring, selected, totals);
        let head = if zoomed {
            n - 1
        } else {
            ring.order.iter().position(|&i| i == n - 1).unwrap_or(n - 1)
        };
        if let Some(slot) = hover {
            self.sector(
                window,
                slot as f32 / n as f32,
                (slot + 1) as f32 / n as f32,
                TEXT,
                0.1,
            );
        }
        let p = self.at((head as f32 + 0.5) / n as f32, 1.);
        let radius = (self.radius * 0.013).clamp(2.6, 4.5);
        circle(
            window,
            p,
            radius * 3.7,
            tint(LIME, 0.06),
            transparent_black(),
        );
        circle(window, p, radius * 2.05, tint(LIME, 0.18), tint(LIME, 0.45));
        dot(window, p, radius, LIME);
        self.readout(window, cx, ring.bin(hover.unwrap_or(head)), hover.is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn clock_hit_testing_uses_the_same_top_and_direction_as_painting() {
        let geometry = Geometry::new(
            Bounds::new(point(px(81.), px(16.)), size(px(650.), px(510.))),
            16.,
        );
        for slot in 0..60 {
            let t = (slot as f32 + 0.5) / 60.;
            assert!((geometry.turn(geometry.at(t, 0.65), false).unwrap() - t).abs() < 0.00001);
        }
        assert_eq!(angle(0., -1.), 0.);
        assert_eq!(angle(1., 0.), 0.25);
        assert_eq!(angle(0., 1.), 0.5);
        assert_eq!(angle(-1., 0.), 0.75);
        assert!(geometry.turn(geometry.center, false).is_none());
        assert!(geometry.turn(geometry.at(0.3, 1.2), false).is_none());
    }
}

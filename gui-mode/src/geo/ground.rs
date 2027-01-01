use super::*;

// Retain both the projected paths (during morphs) and GPUI's binned scene (during flights).
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Projection {
    pub camera: [Camera; 3],
    pub weights: [f32; 3],
    pub shelf: bool,
    pub style: GlobeStyle,
}

pub(super) struct Ground {
    pub projection: Projection,
    pub terrain: Rc<RefCell<Terrain>>,
}

impl Render for Ground {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let Projection {
            camera,
            weights,
            shelf,
            style,
        } = self.projection;
        let terrain = self.terrain.clone();
        canvas(
            |_, _, _| (),
            move |bounds, (), window, _| {
                if bounds.size.width <= px(0.) || bounds.size.height <= px(0.) {
                    return;
                }
                let stage = Stage::new(bounds, camera, weights, shelf);
                let mut terrain = terrain.borrow_mut();
                if weights[0] > 0. {
                    let paths =
                        cached_paths(&mut terrain.map, stage, Mode::Map, GlobeStyle::Minimal);
                    for (path, color) in paths {
                        window.paint_path(path.clone(), tint(*color, weights[0]));
                    }
                }
                if weights[1] > 0. {
                    terrain.sphere(stage, style, window);
                }
                if weights[2] > 0. {
                    terrain.wire(stage, window);
                }
            },
        )
        .size_full()
    }
}

#[derive(IntoElement)]
struct Preview(GlobeStyle);

impl RenderOnce for Preview {
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        window
            .use_keyed_state(self.0.label(), cx, |_, _| Ground {
                projection: Projection {
                    camera: [Camera::default(); 3],
                    weights: Mode::Globe.weight(),
                    shelf: false,
                    style: self.0,
                },
                terrain: Default::default(),
            })
            .cached(StyleRefinement::default().size_full())
    }
}

pub(crate) fn globe_preview(style: GlobeStyle) -> impl IntoElement {
    div().size_full().overflow_hidden().child(Preview(style))
}

type Paths = (Bounds<Pixels>, Camera, GlobeStyle, Vec<(Path, u32)>);

fn cached_paths(
    cache: &mut Option<Paths>,
    stage: Stage,
    mode: Mode,
    style: GlobeStyle,
) -> &[(Path, u32)] {
    let camera = stage.camera[mode as usize];
    if cache.as_ref().is_none_or(|(area, prior, look, _)| {
        *area != stage.area || *prior != camera || *look != style
    }) {
        *cache = Some((stage.area, camera, style, terrain_paths(stage, mode, style)));
    }
    &cache.as_ref().unwrap().3
}

#[derive(Default)]
pub(super) struct Terrain {
    map: Option<Paths>,
    globe: Option<Paths>,
    dots: Option<(Bounds<Pixels>, Camera, Path)>,
    stars: Option<(Bounds<Pixels>, Path)>,
    ticks: Option<(V3, f32, Path)>,
    wire: Option<(Bounds<Pixels>, Camera, Path)>,
}

fn speck(path: &mut PathBuilder, x: f32, y: f32, r: f32) {
    path.move_to(point(px(x - r), px(y - r)));
    path.line_to(point(px(x + r), px(y - r)));
    path.line_to(point(px(x + r), px(y + r)));
    path.line_to(point(px(x - r), px(y + r)));
    path.close();
}

// Scan-convert the Natural Earth contours once in geographic space, not on each rotation.
// Longitude spacing contracts toward the equator to keep dot density uniform on the sphere.
fn samples(rows: usize) -> Vec<V3> {
    let step = 180. / rows as f32;
    let mut scans = vec![Vec::new(); rows];
    let latitude = |i: usize| (i as f32 + 0.5) * step - 90.;
    let start = |lat: f32| (((lat + 90.) / step - 0.5).ceil() as usize).min(rows);
    for ring in &world().rings {
        for (&a, &b) in ring.flat.iter().zip(ring.flat.iter().cycle().skip(1)) {
            let (a, b) = if a.lat < b.lat { (a, b) } else { (b, a) };
            for i in start(a.lat)..start(b.lat) {
                scans[i].push(a.lerp(b, (latitude(i) - a.lat) / (b.lat - a.lat)).lon);
            }
        }
    }
    let mut points = Vec::new();
    for (i, mut scan) in scans.into_iter().enumerate() {
        let lat = latitude(i);
        let dx = step / lat.to_radians().cos();
        let offset = if i.is_multiple_of(2) { 0.25 } else { 0.75 };
        scan.sort_unstable_by(f32::total_cmp);
        for pair in scan.chunks_exact(2) {
            let mut lon = ((pair[0] / dx - offset).ceil() + offset) * dx;
            while lon < pair[1] {
                points.push(Coord { lat, lon }.sphere());
                lon += dx;
            }
        }
    }
    points
}

fn land(stage: Stage) -> PathBuilder {
    static FULL: LazyLock<Vec<V3>> = LazyLock::new(|| samples(240));
    static SMALL: LazyLock<Vec<V3>> = LazyLock::new(|| samples(82));
    let mut path = PathBuilder::fill();
    let rot = stage.rotation();
    let radius = stage.globe_radius();
    let points = if radius < 125. { &*SMALL } else { &*FULL };
    let dot = (radius * 0.0027).clamp(0.48, 1.65);
    for &p in points {
        let view = rot.apply(p);
        if view.2 < 0.055 {
            continue;
        }
        let at = stage.globe(view);
        if !stage.area.contains(&at.point()) {
            continue;
        }
        let r = px(dot * (0.42 + 0.58 * view.2));
        let p = at.point();
        path.move_to(point(p.x, p.y - r));
        path.curve_to(point(p.x + r, p.y), point(p.x + r, p.y - r));
        path.curve_to(point(p.x, p.y + r), point(p.x + r, p.y + r));
        path.curve_to(point(p.x - r, p.y), point(p.x - r, p.y + r));
        path.curve_to(point(p.x, p.y - r), point(p.x - r, p.y - r));
        path.close();
    }
    path
}

fn stars(bounds: Bounds<Pixels>) -> PathBuilder {
    let mut path = PathBuilder::fill();
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    let mut seed = 0x4a90_28d7u32;
    let mut random = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed as f32 / u32::MAX as f32
    };
    for _ in 0..((w * h / 1060.) as usize).min(2400) {
        speck(
            &mut path,
            f32::from(bounds.left()) + w * random(),
            f32::from(bounds.top()) + h * random(),
            0.23 + random() * 0.43,
        );
    }
    path
}

fn ticks(center: V3, radius: f32) -> PathBuilder {
    let mut path = PathBuilder::stroke(px(0.8));
    for i in 0..180 {
        let (y, x) = (TAU * i as f32 / 180.).sin_cos();
        let dir = V3(x, y, 0.);
        let start = center.add(dir.scale(radius * 1.055));
        path.move_to(start.point());
        path.line_to(
            start
                .add(dir.scale(if i % 5 == 0 { 7. } else { 2.5 }))
                .point(),
        );
    }
    path
}

impl Terrain {
    fn wire(&mut self, stage: Stage, window: &mut Window) {
        let b = stage.bounds;
        let camera = stage.camera[2];
        if self
            .wire
            .as_ref()
            .is_none_or(|(area, prior, _)| *area != b || *prior != camera)
        {
            let mut grid = PathBuilder::fill();
            let origin = stage.center(Mode::Wire);
            let step = 17. * camera.zoom.sqrt();
            let top = f32::from(b.top());
            let left = f32::from(b.left());
            let mut y = top + (origin.1 - top).rem_euclid(step);
            while y < f32::from(b.bottom()) {
                let mut x = left + (origin.0 - left).rem_euclid(step);
                while x < f32::from(b.right()) {
                    speck(&mut grid, x, y, 0.7);
                    x += step;
                }
                y += step;
            }
            self.wire = grid.build().ok().map(|path| (b, camera, path));
        }
        if let Some((_, _, path)) = &self.wire {
            window.paint_path(path.clone(), tint(DIM, stage.weights[2] * 0.32));
        }
    }

    fn sphere(&mut self, stage: Stage, style: GlobeStyle, window: &mut Window) {
        let center = stage.center(Mode::Globe);
        let radius = stage.globe_radius();
        let bounds = rect(
            center.0 - radius,
            center.1 - radius,
            center.0 + radius,
            center.1 + radius,
        );
        let alpha = stage.weights[1];
        let atlas = style == GlobeStyle::Atlas;
        let (sun, shadow, rim, width) = match style {
            GlobeStyle::Classic => (0x20445e, 0x060f1b, 0x70baff, 1.5),
            GlobeStyle::Wireframe => (0x0b1c21, 0x071015, 0x74cad6, 1.),
            GlobeStyle::Minimal => (0x1b1d22, 0x1b1d22, 0x494c52, 1.),
            GlobeStyle::Atlas => (0x173967, 0x020c20, 0x92d9ff, 1.6),
        };
        if atlas {
            window.paint_quad(fill(
                stage.bounds,
                linear_gradient(
                    130.,
                    linear_color_stop(tint(0x091b33, alpha), 0.),
                    linear_color_stop(tint(0x040a15, alpha), 1.),
                ),
            ));
            if self.stars.as_ref().is_none_or(|(b, _)| *b != stage.bounds) {
                self.stars = stars(stage.bounds)
                    .build()
                    .ok()
                    .map(|path| (stage.bounds, path));
            }
            if let Some((_, path)) = &self.stars {
                window.paint_path(path.clone(), tint(0x95caff, 0.43 * alpha));
            }
            let blur = (radius * 0.115).min(50.);
            window.paint_drop_shadows(
                bounds,
                Corners::all(px(radius)),
                &[
                    BoxShadow::new(px(0.), px(-4.), tint(0x1653b6, alpha * 0.49))
                        .blur_radius(px(blur)),
                    BoxShadow::new(px(0.), px(-1.), tint(0x408fff, alpha * 0.65))
                        .blur_radius(px(blur * 0.23)),
                ],
            );
            if radius > 110. {
                if self
                    .ticks
                    .as_ref()
                    .is_none_or(|(p, r, _)| *p != center || *r != radius)
                {
                    self.ticks = ticks(center, radius)
                        .build()
                        .ok()
                        .map(|path| (center, radius, path));
                }
                if let Some((_, _, path)) = &self.ticks {
                    window.paint_path(path.clone(), tint(0x8ab6e1, alpha * 0.51));
                }
            }
        } else if style == GlobeStyle::Classic {
            for (pad, intensity) in [(9., 0.05), (5., 0.09), (2., 0.28)] {
                disc(
                    window,
                    center,
                    radius + pad,
                    tint(0x548ac0, alpha * intensity),
                );
            }
        }
        window.paint_quad(quad(
            bounds,
            px(radius),
            linear_gradient(
                150.,
                linear_color_stop(tint(sun, alpha), 0.),
                linear_color_stop(tint(shadow, alpha), 1.),
            ),
            px(width),
            tint(rim, alpha * 0.8),
            BorderStyle::Solid,
        ));
        for (path, color) in cached_paths(&mut self.globe, stage, Mode::Globe, style) {
            window.paint_path(
                path.clone(),
                tint(*color, alpha * if atlas { 0.45 } else { 1. }),
            );
        }
        if atlas {
            let camera = stage.camera[1];
            if self
                .dots
                .as_ref()
                .is_none_or(|(b, c, _)| *b != stage.area || *c != camera)
            {
                self.dots = land(stage)
                    .build()
                    .ok()
                    .map(|path| (stage.area, camera, path));
            }
            if let Some((_, _, path)) = &self.dots {
                window.paint_path(
                    path.clone(),
                    linear_gradient(
                        153.,
                        linear_color_stop(tint(0xa0d7ff, alpha * 0.95), 0.),
                        linear_color_stop(tint(0x396493, alpha * 0.65), 1.),
                    ),
                );
            }
            let blur = (radius * 0.063).min(28.);
            window.paint_inset_shadows(
                bounds,
                Corners::all(px(radius)),
                &[
                    BoxShadow::new(px(2.), px(3.), tint(0x2466ed, alpha * 0.82))
                        .blur_radius(px(blur))
                        .inset(),
                    BoxShadow::new(px(0.), px(1.), tint(0x91e1ff, alpha * 0.8))
                        .blur_radius(px(blur * 0.16))
                        .inset(),
                ],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn dotted_land_uses_geography_and_excludes_open_ocean() {
        let points = samples(120);
        let covered = |lon, lat| {
            let v = Coord { lon, lat }.sphere();
            points.iter().any(|&p| v.dot(p) > 0.9995)
        };
        assert!(covered(100., 40.) && covered(-98., 40.) && covered(134., -24.));
        assert!(!covered(-148., 0.) && !covered(-26., -25.));
    }

    #[test]
    fn style_changes_only_the_projected_ground() {
        let stage = Stage::new(
            rect(10., 20., 600., 400.),
            [Camera::default(); 3],
            Mode::Globe.weight(),
            false,
        );
        let mut cache = None;
        let layers = |style, cache: &mut Option<Paths>| {
            cached_paths(cache, stage, Mode::Globe, style)
                .iter()
                .map(|(_, ink)| *ink)
                .collect::<Vec<_>>()
        };
        let classic = layers(GlobeStyle::Classic, &mut cache);
        let atlas = layers(GlobeStyle::Atlas, &mut cache);
        let wire = layers(GlobeStyle::Wireframe, &mut cache);
        let minimal = layers(GlobeStyle::Minimal, &mut cache);
        assert_ne!(classic, atlas);
        assert_eq!(wire.len(), 2);
        assert_eq!(minimal.len(), 1);
        assert_eq!(layers(GlobeStyle::Classic, &mut cache), classic);
    }
}

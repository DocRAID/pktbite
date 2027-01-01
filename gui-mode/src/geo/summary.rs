use super::*;
use crate::{
    analytics::service,
    state::clock,
    telemetry::{Availability, Report, bytes},
    theme::{BLUE, MONO, PURPLE, column, heading, muted, primary, row},
};
use pktbite::model::{FlowKey, Protocol};
use std::cmp::Reverse;

const BINS: usize = 64;
const PAGE: usize = 5;

struct Session {
    key: FlowKey,
    id: u64,
    traffic: Traffic,
}

pub(super) struct Details {
    hit: Hit,
    traffic: Traffic,
    range: Option<(u64, u64)>,
    untimed: usize,
    samples: [u64; BINS],
    p95: Option<f64>,
    services: Vec<(&'static str, u64)>,
    sessions: Vec<Session>,
    history: Option<(std::sync::Weak<Report>, u64, u64, SharedString)>,
}

impl Mesh {
    fn includes(&self, hit: Hit, packet: &Packet) -> bool {
        let Some((a, b)) = hosts(packet) else {
            return false;
        };
        let (Some(&a), Some(&b)) = (self.members.get(&a), self.members.get(&b)) else {
            return false;
        };
        match hit {
            Hit::Node(i) => a == i || b == i,
            Hit::Edge(i) => self.edges[i].a == a && self.edges[i].b == b,
        }
    }
}

impl Details {
    fn collect(mesh: &Mesh, hit: Hit, packets: &[Arc<Packet>], visible: &[usize]) -> Self {
        let mut traffic = Traffic::default();
        let mut services = BTreeMap::new();
        let mut sessions = BTreeMap::<_, Traffic>::new();
        let mut timed = Vec::new();
        let mut rtts = Vec::new();
        let mut range: Option<(u64, u64)> = None;
        for p in visible
            .iter()
            .filter_map(|&i| packets.get(i))
            .filter(|p| mesh.includes(hit, p))
        {
            traffic.push(p);
            let len = u64::from(p.frame.original_len);
            *services.entry(service(p)).or_insert(0) += len;
            if let Some(key) = p.flow_key() {
                sessions
                    .entry((key, p.analysis.session))
                    .or_default()
                    .push(p);
            }
            if let Some(ts) = p.frame.timestamp() {
                range = Some(range.map_or((ts, ts), |(a, b)| (a.min(ts), b.max(ts))));
                timed.push((ts, len));
            }
            if p.parsed.protocol == Protocol::Tcp
                && let Some(ns) = p.analysis.rtt_ns
            {
                rtts.push(ns);
            }
        }
        let untimed = traffic.packets as usize - timed.len();
        let mut samples = [0; BINS];
        if let Some((a, b)) = range {
            let span = u128::from(b - a) + 1;
            for (ts, len) in timed {
                samples[(u128::from(ts - a) * BINS as u128 / span) as usize] += len;
            }
        }
        let p95 = (!rtts.is_empty()).then(|| {
            let index = (rtts.len() * 95).div_ceil(100) - 1;
            *rtts.select_nth_unstable(index).1 as f64 / 1e6
        });
        let mut services: Vec<_> = services.into_iter().collect();
        services.sort_by_key(|&(_, len)| Reverse(len));
        let mut sessions: Vec<_> = sessions
            .into_iter()
            .map(|((key, id), traffic)| Session { key, id, traffic })
            .collect();
        sessions.sort_by_key(|s| Reverse(s.traffic.bytes));
        Self {
            hit,
            traffic,
            range,
            untimed,
            samples,
            p95,
            services,
            sessions,
            history: None,
        }
    }

    // The graph is directional and page-scoped. The ledger follows both directions of one session.
    fn history(&mut self, report: &Arc<Report>, packet: &Packet) -> SharedString {
        let oldest = report.raw_first();
        if let Some((prior, id, first, text)) = &self.history
            && prior.as_ptr() == Arc::as_ptr(report)
            && *id == packet.frame.id
            && *first == oldest
        {
            return text.clone();
        }
        let text: SharedString = if report.bins.is_empty() {
            "No timed history in this window".into()
        } else {
            let session = packet.analysis.session;
            let name = if session == 0 {
                "Flow".to_owned()
            } else {
                format!("Session #{session}")
            };
            let range = format!("{} – {} UTC", clock(report.range.0), clock(report.range.1));
            let data = packet
                .flow_key()
                .and_then(|key| report.connection(&key, session));
            let total = match data {
                Some(d) => format!(
                    "{} · {} packets · {} retries",
                    bytes(d.totals.bytes),
                    d.totals.packets,
                    d.totals.retries
                ),
                None => "No session data in this window".into(),
            };
            let availability = match report.availability(report.range) {
                Availability::Full => "",
                Availability::Partial => " · some packets expired",
                Availability::Expired => " · packets expired",
            };
            let partial = if report.partial {
                " · partial history"
            } else {
                ""
            };
            format!("{name} · both directions\n{range}\n{total}{partial}{availability}").into()
        };
        self.history = Some((
            Arc::downgrade(report),
            packet.frame.id,
            oldest,
            text.clone(),
        ));
        text
    }

    fn chart(&self) -> Div {
        let mut chart = column().flex_none().gap_1();
        if let Some((start, end)) = self.range {
            let samples = self.samples;
            chart = chart
                .child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, (), window, _| {
                            let step = f32::from(bounds.size.width) / BINS as f32;
                            let peak = samples.into_iter().max().unwrap_or(0).max(1);
                            let bottom = f32::from(bounds.bottom());
                            for (i, len) in samples.into_iter().enumerate() {
                                if len == 0 {
                                    continue;
                                }
                                let x = f32::from(bounds.left()) + i as f32 * step;
                                let h = (f32::from(bounds.size.height) * len as f32 / peak as f32)
                                    .max(1.);
                                let color = if len == peak { ACCENT } else { BLUE };
                                window.paint_quad(fill(
                                    rect(x, bottom - h, x + step * 0.73, bottom),
                                    rgb(color),
                                ));
                            }
                        },
                    )
                    .w_full()
                    .h(ui_px(52.))
                    .flex_none(),
                )
                .child(
                    row()
                        .flex_wrap()
                        .gap_x_2()
                        .justify_between()
                        .font_family(MONO)
                        .child(muted(clock(start)))
                        .child(muted(format!("{} UTC", clock(end)))),
                );
        }
        if self.untimed != 0 {
            chart = chart.child(muted(format!(
                "{} packets without timestamps",
                self.untimed
            )));
        }
        chart
    }

    fn services(&self) -> Div {
        column()
            .flex_none()
            .gap_2()
            .child(heading("Top services"))
            .children(self.services.iter().zip([BLUE, PURPLE, AMBER]).map(
                |(&(label, size), color)| {
                    let share = size as f32 / self.traffic.bytes.max(1) as f32;
                    row()
                        .flex_none()
                        .gap_2()
                        .text_xs()
                        .font_family(MONO)
                        .child(div().w(ui_px(70.)).min_w_0().child(label))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .h(px(6.))
                                .rounded_full()
                                .bg(rgb(CONTROL))
                                .child(
                                    div()
                                        .h_full()
                                        .w(relative(share))
                                        .rounded_full()
                                        .bg(rgb(color)),
                                ),
                        )
                        .child(div().flex_none().child(format!("{:.0}%", share * 100.)))
                },
            ))
    }

    fn sessions(&self, page: Option<usize>, cx: &Context<AppView>) -> Div {
        let count = self.sessions.len();
        let pages = count.div_ceil(PAGE);
        let mut list = column().flex_none().gap_2();
        if count == 0 {
            return list.child(muted("No sessions"));
        }
        let label = if page.is_some() {
            "Hide sessions".to_string()
        } else {
            format!("Open {count} session{}", if count == 1 { "" } else { "s" })
        };
        list = list.child(
            primary("geo-list", label).on_click(cx.listener(|this, _, _, cx| {
                this.geo.session_page = this.geo.session_page.is_none().then_some(0);
                cx.notify();
            })),
        );
        let Some(page) = page.map(|p| p.min(pages - 1)) else {
            return list;
        };
        if pages > 1 {
            list = list.child(
                row()
                    .flex_wrap()
                    .justify_between()
                    .gap_1()
                    .child(
                        button("geo-prev", "←", false)
                            .aria_label("Previous sessions")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.geo.session_page = Some((page + pages - 1) % pages);
                                cx.notify();
                            })),
                    )
                    .child(muted(format!("{} / {pages}", page + 1)))
                    .child(
                        button("geo-next", "→", false)
                            .aria_label("Next sessions")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.geo.session_page = Some((page + 1) % pages);
                                cx.notify();
                            })),
                    ),
            );
        }
        list.children(
            self.sessions
                .iter()
                .enumerate()
                .skip(page * PAGE)
                .take(PAGE)
                .map(|(i, s)| {
                    let frame = s.traffic.frame;
                    let session = s.id;
                    let key = s.key.clone();
                    let name = if session == 0 {
                        format!("{} flow", key.protocol)
                    } else {
                        format!("{} · #{session}", key.protocol)
                    };
                    column()
                        .id(("geo-open", i))
                        .flex_none()
                        .gap_1()
                        .p_2()
                        .rounded_md()
                        .bg(rgb(CONTROL))
                        .role(Role::Button)
                        .tab_index(0)
                        .aria_label(format!("Open {name} {key}"))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(crate::theme::HOVER)))
                        .focus_visible(|s| s.bg(rgb(crate::theme::SELECTED)))
                        .child(
                            row()
                                .flex_wrap()
                                .gap_x_2()
                                .justify_between()
                                .child(name)
                                .child(muted(bytes(s.traffic.bytes))),
                        )
                        .child(div().text_xs().font_family(MONO).child(key.to_string()))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.focus_scopes(
                                [Scope::Connection(key.clone(), session)],
                                View::Packets,
                                Some(frame),
                                cx,
                            );
                        }))
                }),
        )
    }
}

impl AppView {
    pub(crate) fn globe_summary(&mut self, cx: &Context<Self>) -> Stateful<Div> {
        let panel = column()
            .id("globe-selection")
            .bg(rgb(PANEL))
            .text_sm()
            .text_color(rgb(TEXT))
            .p_4()
            .gap_4()
            .h_full()
            .overflow_y_scroll();
        let (node, edge) = self.geo.highlighted(&self.geo.mesh);
        let Some(hit) = edge.map(Hit::Edge).or_else(|| node.map(Hit::Node)) else {
            return panel
                .child(heading("Traffic atlas"))
                .child(
                    muted("Select a node, connection or packet in the current window.").flex_none(),
                )
                .when_some(self.geo_visible_packet(), |panel, p| {
                    panel.child(packet_card(p, None, cx))
                });
        };
        let report = self.report(self.layout.pulse_seconds);
        let mesh = &self.geo.mesh;
        if self.geo.details.as_ref().is_none_or(|d| d.hit != hit) {
            self.geo.details = Some(Details::collect(mesh, hit, &self.packets, &self.visible));
        }
        let frame = self
            .geo_visible_packet()
            .filter(|p| mesh.includes(hit, p))
            .map_or_else(
                || self.geo.details.as_ref().unwrap().traffic.frame,
                |p| p.frame.id,
            );
        let packet = self.position(frame).map(|i| &*self.packets[i]);
        let data = self.geo.details.as_mut().unwrap();
        let wire = self.geo.mode == Some(Mode::Wire);
        let endpoint = |index: usize, prefix: &str| {
            let node = &mesh.nodes[index];
            let place = if wire {
                &mesh.wire[node.wire]
            } else {
                &mesh.geo[node.geo]
            };
            let name = place
                .label
                .split_once(" · ")
                .map_or(place.label.as_ref(), |(name, _)| name);
            let coord = match place.location {
                Some(Place::Located(c, _)) => format!(
                    "{:.2}°{}  {:.2}°{}",
                    c.lat.abs(),
                    if c.lat < 0. { "S" } else { "N" },
                    c.lon.abs(),
                    if c.lon < 0. { "W" } else { "E" }
                ),
                _ => "Off map".to_owned(),
            };
            column()
                .flex_none()
                .gap_1()
                .child(
                    div()
                        .text_size(ui_px(20.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("{prefix}{name}")),
                )
                .child(muted(format!(
                    "{coord}  ·  {} host{}",
                    node.count,
                    if node.count == 1 { "" } else { "s" }
                )))
        };
        let mut title = column()
            .flex_none()
            .gap_2()
            .pb_3()
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .text_xs()
                    .font_family(MONO)
                    .text_color(rgb(ACCENT))
                    .child(if edge.is_some() {
                        "SELECTED CONNECTION"
                    } else {
                        "SELECTED NODE"
                    }),
            );
        title = match hit {
            Hit::Node(i) => title.child(endpoint(i, "")),
            Hit::Edge(i) => title
                .child(endpoint(mesh.edges[i].a, ""))
                .child(endpoint(mesh.edges[i].b, "→ ")),
        };
        title = title.child(muted(if wire {
            "Logical links by interface"
        } else {
            "Estimated locations, not routes"
        }));
        let metric = |label: &'static str, value: String| {
            column().flex_none().gap_1().child(muted(label)).child(
                div()
                    .text_size(ui_px(18.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(value),
            )
        };
        let panel = panel
            .child(title)
            .child(
                column()
                    .flex_none()
                    .gap_2()
                    .child(
                        row()
                            .flex_wrap()
                            .gap_3()
                            .justify_between()
                            .child(metric("Transferred", bytes(data.traffic.bytes)))
                            .child(metric(
                                "TCP RTT · p95",
                                data.p95
                                    .map_or_else(|| "—".into(), |ms| format!("{ms:.2} ms")),
                            )),
                    )
                    .child(muted(format!(
                        "{} packets · visible window",
                        data.traffic.packets
                    )))
                    .child(data.chart()),
            )
            .child(data.services())
            .child(data.sessions(self.geo.session_page, cx));
        panel.when_some(packet, |panel, p| {
            panel.child(packet_card(p, Some(data.history(&report, p)), cx))
        })
    }
}

fn packet_card(p: &Packet, history: Option<SharedString>, cx: &Context<AppView>) -> Div {
    let id = p.frame.id;
    let source = p.parsed.src_display();
    let destination = p.parsed.dst_display();
    column()
        .flex_none()
        .gap_2()
        .border_t_1()
        .border_color(rgb(BORDER))
        .pt_3()
        .child(heading(format!("{} · frame #{id}", p.parsed.label())))
        .child(muted(format!(
            "{} bytes · {}",
            p.frame.original_len, p.frame.iface
        )))
        .child(muted("Source"))
        .child(div().text_xs().font_family(MONO).child(source))
        .child(muted("Destination"))
        .child(div().text_xs().font_family(MONO).child(destination))
        .when_some(history, |card, text| card.child(muted(text)))
        .child(
            row()
                .flex_wrap()
                .gap_2()
                .child(
                    button("selection-detail", "Inspect packet", true).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.navigate(View::Packets, cx);
                            this.pick(id, cx);
                        },
                    )),
                )
                .when(p.flow_key().is_some(), |row| {
                    row.child(button("selection-flow", "Narrow to flow", false).on_click(
                        cx.listener(move |this, _, _, cx| this.focus(Scope::Session(id), cx)),
                    ))
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;

    #[test]
    fn summaries_follow_directed_clusters_and_separate_reused_sessions() {
        let packets = [
            (1, 1, 1, 0),
            (2, 2, 2, 3),
            (3, 3, 1, 6),
            (4, 1, 1, 8),
            (5, 1, 1, 9),
        ]
        .map(|(id, session, host, ts)| {
            let mut p = Packet::default();
            p.frame.id = id;
            p.frame.ts_ns = ts;
            p.frame.original_len = id as u32 * 10;
            p.frame.timestamp_missing = id == 2;
            p.parsed.src = Some(IpAddr::from([10, 0, 0, host]));
            p.parsed.dst = Some(IpAddr::from([8, 8, 8, 8]));
            if id == 4 {
                std::mem::swap(&mut p.parsed.src, &mut p.parsed.dst);
            }
            p.parsed.protocol = Protocol::Tcp;
            p.analysis.session = session;
            p.analysis.rtt_ns = Some(id * 1_000_000);
            Arc::new(p)
        });
        let visible = [0, 1, 2, 3];
        let mut geo = Geo::default();
        geo.rebuild(1, &packets, &visible, Instant::now());
        for grouped in [true, false] {
            let mesh = geo.mesh(Mode::Globe.weight(), Mode::Globe, grouped);
            let (a, b) = hosts(&packets[0]).unwrap();
            let hit = Hit::Edge(mesh.edge_index(&a, &b).unwrap());
            let data = Details::collect(&mesh, hit, &packets, &visible);
            assert_eq!(data.traffic.bytes, if grouped { 60 } else { 40 });
            assert_eq!(data.range, Some((0, 6)));
            assert_eq!(data.samples.iter().sum::<u64>(), 40);
            assert_eq!(data.untimed, usize::from(grouped));
            assert_eq!(data.sessions.len(), if grouped { 3 } else { 2 });
            assert_eq!(data.p95, Some(3.));
            let node = Details::collect(&mesh, Hit::Node(mesh.members[&a]), &packets, &visible);
            assert_eq!(node.traffic.bytes, data.traffic.bytes + 40);
            assert_eq!(node.sessions[0].traffic.bytes, 50);
        }
    }
}

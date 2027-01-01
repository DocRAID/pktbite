use crate::{
    AppView, Scope, View, button,
    chrome::hint,
    state::clock,
    theme::{
        ACCENT, AMBER, BG, BLUE, BORDER, DIM, GREEN, HOVER, MONO, PANEL, PURPLE, RAIL, SELECTED,
        TEXT,
    },
    ui_px,
};
use crossterm::event::KeyCode;
use gpui::*;
use pktbite::{
    model::{Layer, Packet, Protocol},
    parse,
    stream::StreamView,
};
use ratatui::{Terminal, backend::TestBackend, style::Color};
use std::ops::Range;
use std::sync::Arc;

const BYTE_COUNT: usize = 16;
const DIGITS: &[u8; 16] = b"0123456789abcdef";

#[derive(Default)]
pub struct Inspector {
    pub(super) opening_detached: bool,
    packet_scroll: UniformListScrollHandle,
    field_scroll: UniformListScrollHandle,
    byte_scroll: UniformListScrollHandle,
    packet_focus: Option<FocusHandle>,
    field_focus: Option<FocusHandle>,
    byte_focus: Option<FocusHandle>,
    stream_focus: Option<FocusHandle>,
    detail: Option<Detail>,
    expanded: Option<Pane>,
    request: u64,
    follow: Option<Follow>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pane {
    Fields,
    Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row(usize, Option<usize>);

struct Detail {
    frame: u64,
    len: usize,
    layers: Vec<Layer>,
    open: Vec<bool>,
    rows: Vec<Row>,
    selected: Option<Row>,
    byte: Option<usize>,
}

impl Detail {
    fn new(packet: &Packet) -> Self {
        let layers = parse::layers(packet);
        let open = layers
            .iter()
            .map(|l| l.name != "Frame" && !l.name.starts_with("Ethernet"))
            .collect();
        let mut detail = Self {
            frame: packet.frame.id,
            len: packet.frame.data.len(),
            layers,
            open,
            rows: Vec::new(),
            selected: None,
            byte: None,
        };
        detail.rebuild();
        detail
    }

    fn rebuild(&mut self) {
        self.rows.clear();
        for (i, layer) in self.layers.iter().enumerate() {
            self.rows.push(Row(i, None));
            if self.open[i] {
                self.rows
                    .extend((0..layer.fields.len()).map(|j| Row(i, Some(j))));
            }
        }
    }

    fn span(&self) -> Range<usize> {
        let range = if let Some(Row(i, field)) = self.selected {
            let layer = &self.layers[i];
            field
                .map_or(&layer.range, |j| &layer.fields[j].range)
                .clone()
        } else if let Some(offset) = self.byte {
            offset..offset + 1
        } else {
            0..0
        };
        range.start.min(self.len)..range.end.min(self.len)
    }
}

// Decoders may describe the same bits twice. The narrowest field wins, then
// the deepest layer; synthetic diagnostics are not values encoded on wire.
fn row_at(layers: &[Layer], offset: usize) -> Option<Row> {
    let mut layer = None;
    let mut field = None;
    let (mut layer_len, mut field_len) = (usize::MAX, usize::MAX);
    for (i, l) in layers.iter().enumerate().rev() {
        if l.range.contains(&offset) && l.range.len() < layer_len {
            layer = Some(Row(i, None));
            layer_len = l.range.len();
        }
        for (j, f) in l.fields.iter().enumerate() {
            if f.range.contains(&offset)
                && f.range.len() < field_len
                && !matches!(f.name, "Problem" | "Record display limit")
            {
                field = Some(Row(i, Some(j)));
                field_len = f.range.len();
            }
        }
    }
    field.or(layer)
}

enum Follow {
    Loading(u64),
    Ready(Box<Following>),
    Error(String),
}

struct Following {
    view: StreamView,
    terminal: Terminal<TestBackend>,
    rows: Vec<(SharedString, u32)>,
    direction: usize,
    hex: bool,
}

impl Following {
    fn new(view: StreamView) -> Self {
        let mut follow = Self {
            view,
            terminal: Terminal::new(TestBackend::new(96, 21)).expect("in-memory stream viewport"),
            rows: Vec::new(),
            direction: 0,
            hex: false,
        };
        follow.refresh();
        follow
    }

    fn key(&mut self, key: KeyCode) {
        match key {
            KeyCode::Char('x') => self.hex = !self.hex,
            KeyCode::Char('0') => self.direction = 0,
            KeyCode::Char('1') => self.direction = 1,
            KeyCode::Char('2') => self.direction = 2,
            _ => {}
        }
        self.view.key(key);
        self.refresh();
    }

    fn refresh(&mut self) {
        // StreamView exposes its indexed viewport through a terminal frame.
        // Read only the current page; omit the TUI key hints.
        let mut frame = self.terminal.get_frame();
        let area = frame.area();
        self.view.render(&mut frame, area);
        self.rows.clear();
        self.rows.extend(
            frame
                .buffer_mut()
                .content
                .chunks_exact(usize::from(area.width))
                .take(usize::from(area.height - 1))
                .filter_map(|row| {
                    let last = row.iter().rposition(|cell| cell.symbol() != " ")?;
                    let mut text = String::with_capacity(last + 1);
                    for cell in &row[..=last] {
                        text.push_str(cell.symbol());
                    }
                    let color = match row[0].fg {
                        Color::LightCyan => BLUE,
                        Color::LightMagenta => PURPLE,
                        Color::Yellow => AMBER,
                        Color::DarkGray => DIM,
                        _ => TEXT,
                    };
                    Some((text.into(), color))
                }),
        );
    }

    fn render(&self) -> Div {
        div()
            .flex()
            .flex_col()
            .font_family(MONO)
            .text_xs()
            .children(self.rows.iter().map(|(text, color)| {
                div()
                    .h(ui_px(19.))
                    .flex_shrink_0()
                    .whitespace_nowrap()
                    .text_color(rgb(*color))
                    .child(text.clone())
            }))
    }
}

impl Inspector {
    pub(super) fn focus_stream(&self, window: &mut Window, cx: &mut App) {
        if self.follow.is_some()
            && let Some(focus) = &self.stream_focus
        {
            focus.focus(window, cx);
        }
    }

    /// Index within the filtered rows, not the backing packet page.
    pub fn scroll_to(&self, index: usize) {
        self.packet_scroll
            .scroll_to_item(index, ScrollStrategy::Nearest);
    }

    pub fn receive_stream(&mut self, request: u64, result: Result<StreamView, String>) {
        if matches!(&self.follow, Some(Follow::Loading(id)) if *id == request) {
            self.follow = Some(match result {
                Ok(view) => Follow::Ready(Box::new(Following::new(view))),
                Err(error) => Follow::Error(error),
            });
        }
    }

    fn set_detail(&mut self, detail: Option<Detail>) {
        self.detail = detail;
        self.field_scroll = UniformListScrollHandle::default();
        self.byte_scroll = UniformListScrollHandle::default();
    }

    fn select_field(&mut self, row: Row) {
        let Some(detail) = &mut self.detail else {
            return;
        };
        detail.selected = Some(row);
        detail.byte = None;
        let range = detail.span();
        if !range.is_empty() {
            self.byte_scroll
                .scroll_to_item(range.start / BYTE_COUNT, ScrollStrategy::Nearest);
        }
        if let Some(index) = detail.rows.iter().position(|&r| r == row) {
            self.field_scroll
                .scroll_to_item(index, ScrollStrategy::Nearest);
        }
    }

    fn toggle_layer(&mut self, index: usize) {
        let Some(detail) = &mut self.detail else {
            return;
        };
        detail.open[index] = !detail.open[index];
        detail.rebuild();
        if !detail.open[index]
            && matches!(detail.selected, Some(Row(layer, Some(_))) if layer == index)
        {
            self.select_field(Row(index, None));
        }
    }

    fn select_byte(&mut self, offset: usize) {
        let Some(detail) = &mut self.detail else {
            return;
        };
        detail.byte = Some(offset);
        detail.selected = row_at(&detail.layers, offset);
        if let Some(row @ Row(i, field)) = detail.selected {
            if field.is_some() && !detail.open[i] {
                detail.open[i] = true;
                detail.rebuild();
            }
            if let Some(index) = detail.rows.iter().position(|&entry| entry == row) {
                self.field_scroll
                    .scroll_to_item(index, ScrollStrategy::Nearest);
            }
        }
        self.byte_scroll
            .scroll_to_item(offset / BYTE_COUNT, ScrollStrategy::Nearest);
    }
}

impl AppView {
    pub fn packet_list(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let preview = self.view != View::Packets && self.detached != Some(window.window_handle());
        let focus = self
            .inspector
            .packet_focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone();
        let count = self.visible.len();
        let mut list = uniform_list(
            "packet-rows",
            count,
            cx.processor(move |this, range: Range<usize>, _, cx| {
                range
                    .map(|index| {
                        let packet = &this.packets[this.visible[index]];
                        let id = packet.frame.id;
                        let selected = this.selected == Some(id);
                        table_row(Some(packet), index, selected)
                            .id(("packet-row", id))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(if selected { SELECTED } else { HOVER })))
                            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                                if let Some(focus) = &this.inspector.packet_focus {
                                    window.focus(focus, cx);
                                }
                                this.pick(id, cx);
                                if preview && event.click_count() == 2 {
                                    this.navigate(View::Packets, cx);
                                }
                            }))
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.inspector.packet_scroll)
        .flex_1()
        .min_h_0();
        list.style().restrict_scroll_to_axis = Some(true);

        div()
            .id("packet-list")
            .track_focus(&focus)
            .tab_index(0)
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_x_scroll()
            .restrict_scroll_to_axis()
            .font_family(MONO)
            .text_xs()
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, _, cx| {
                if event.keystroke.modifiers.modified() {
                    return;
                }
                let key = event.keystroke.key.as_str();
                if matches!(key, "up" | "down" | "home" | "end" | "pageup" | "pagedown") {
                    this.packet_step(key, cx);
                    cx.stop_propagation();
                } else if preview && key == "enter" && this.selected.is_some() {
                    this.navigate(View::Packets, cx);
                    cx.stop_propagation();
                }
            }))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .min_w(ui_px(768.))
                    .child(table_row(None, 0, false))
                    .child(if count == 0 {
                        empty("No packets match the current view").into_any_element()
                    } else {
                        list.into_any_element()
                    }),
            )
            .into_any_element()
    }

    fn packet_step(&mut self, key: &str, cx: &mut Context<Self>) {
        let Some(last) = self.visible.len().checked_sub(1) else {
            return;
        };
        let index = match key {
            "home" => 0,
            "end" => last,
            _ => match self.selected.and_then(|id| {
                self.visible
                    .binary_search_by_key(&id, |&i| self.packets[i].frame.id)
                    .ok()
            }) {
                Some(index) => match key {
                    "up" => index.saturating_sub(1),
                    "down" => (index + 1).min(last),
                    "pageup" => index.saturating_sub(10),
                    "pagedown" => (index + 10).min(last),
                    _ => return,
                },
                None if matches!(key, "up" | "pageup") => last,
                None => 0,
            },
        };
        self.pick(self.packets[self.visible[index]].frame.id, cx);
    }

    pub fn inspector(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        if self.inspector.follow.is_some() {
            return self.follow_panel(cx);
        }
        let id = self.current().map(|p| p.frame.id);
        if self.inspector.detail.as_ref().map(|d| d.frame) != id {
            let detail = self.current().map(Detail::new);
            self.inspector.set_detail(detail);
        }
        let nav = [
            ("home", "« First"),
            ("up", "‹ Previous"),
            ("down", "Next ›"),
            ("end", "Last »"),
        ];
        let mut controls = bar("Packet inspector").children(nav.map(|(key, label)| {
            button(key, label, false)
                .on_click(cx.listener(move |this, _, _, cx| this.packet_step(key, cx)))
        }));
        if let Some(packet) = self.current().filter(|p| supports_follow(p)) {
            let id = packet.frame.id;
            controls = controls
                .child(
                    button("packet-session", "This session", false).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.focus(Scope::Session(id), cx);
                        },
                    )),
                )
                .child(
                    button(
                        "follow-stream",
                        format!("Follow {} stream", packet.parsed.protocol),
                        true,
                    )
                    .on_click(
                        cx.listener(move |this, _, window, cx| this.start_follow(id, window, cx)),
                    ),
                );
        }
        let list = self.packet_list(window, cx);
        let expanded = self.inspector.expanded;
        let mut panes = div()
            .flex()
            .flex_1()
            .min_h(ui_px(158.))
            .min_w_0()
            .overflow_hidden();
        if expanded != Some(Pane::Bytes) {
            panes = panes.child(self.field_panel(cx));
        }
        if expanded != Some(Pane::Fields) {
            panes = panes.child(self.byte_panel(cx));
        }
        div()
            .id("packet-inspector")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(controls)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .h(relative(0.38))
                    .min_h(ui_px(105.))
                    .border_b_1()
                    .border_color(rgb(BORDER))
                    .child(list),
            )
            .child(panes)
            .into_any_element()
    }

    fn field_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let focus = self
            .inspector
            .field_focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone();
        let expanded = self.inspector.expanded == Some(Pane::Fields);
        let mut out = div()
            .id("packet-fields")
            .track_focus(&focus)
            .tab_index(0)
            .flex()
            .flex_col()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, window, cx| {
                if !event.keystroke.modifiers.modified()
                    && focus.is_focused(window)
                    && this.field_key(event.keystroke.key.as_str())
                {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .child(bar("Packet details").child(expand_button(Pane::Fields, expanded, cx)));
        out = if expanded {
            out.flex_1()
        } else {
            out.w(relative(0.43))
                .flex_shrink_0()
                .border_r_1()
                .border_color(rgb(BORDER))
        };
        if let Some(detail) = &self.inspector.detail {
            out = out.child(
                uniform_list(
                    "field-rows",
                    detail.rows.len(),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        let Some(detail) = &this.inspector.detail else {
                            return Vec::new();
                        };
                        range
                            .map(|index| field_row(detail, detail.rows[index], index, cx))
                            .collect()
                    }),
                )
                .track_scroll(&self.inspector.field_scroll)
                .flex_1()
                .min_h_0(),
            );
        } else {
            out = out.child(empty("Select a packet to inspect its fields"));
        }
        out.into_any_element()
    }

    fn field_key(&mut self, key: &str) -> bool {
        let Some(detail) = &self.inspector.detail else {
            return false;
        };
        let current = detail
            .selected
            .and_then(|row| detail.rows.iter().position(|&r| r == row));
        match key {
            "up" | "down" | "home" | "end" => {
                let last = detail.rows.len().saturating_sub(1);
                let i = match key {
                    "up" => current.map_or(0, |i| i.saturating_sub(1)),
                    "down" => current.map_or(0, |i| (i + 1).min(last)),
                    "end" => last,
                    _ => 0,
                };
                if let Some(&row) = detail.rows.get(i) {
                    self.inspector.select_field(row);
                }
            }
            "left" | "right" | "enter" => {
                if let Some(Row(i, field)) = detail.selected {
                    if key == "left" && field.is_some() {
                        self.inspector.select_field(Row(i, None));
                    } else if !detail.layers[i].fields.is_empty() {
                        let open = detail.open[i];
                        if key == "enter" || (key == "left" && open) || (key == "right" && !open) {
                            self.inspector.toggle_layer(i);
                        } else if key == "right" && field.is_none() {
                            self.inspector.select_field(Row(i, Some(0)));
                        }
                    }
                }
            }
            _ => return false,
        }
        true
    }

    fn byte_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let focus = self
            .inspector
            .byte_focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone();
        let detail = self.inspector.detail.as_ref();
        let len = detail.map_or(0, |d| d.len);
        let span = detail.map(Detail::span).unwrap_or(0..0);
        let expanded = self.inspector.expanded == Some(Pane::Bytes);
        let mut header = bar("Packet bytes");
        if !span.is_empty() {
            header = header.child(
                div()
                    .text_color(rgb(DIM))
                    .text_size(ui_px(11.))
                    .whitespace_nowrap()
                    .child(format!(
                        "{:04x}–{:04x} · {} B",
                        span.start,
                        span.end - 1,
                        span.len()
                    )),
            );
            if span.len() <= pktbite::detail::MAX_COPY_BYTES {
                let range = span.clone();
                header = header.child(button("copy-packet-bytes", "Copy hex", false).on_click(
                    cx.listener(move |this, _, _, cx| {
                        if let Some(data) = this
                            .current()
                            .and_then(|packet| packet.frame.data.get(range.clone()))
                        {
                            cx.write_to_clipboard(ClipboardItem::new_string(hex_text(data)));
                        }
                    }),
                ));
            }
        } else {
            header = header.child(
                div()
                    .text_color(rgb(DIM))
                    .text_size(ui_px(11.))
                    .child("Hex · ASCII"),
            );
        }
        let mut pane = div()
            .id("packet-bytes")
            .track_focus(&focus)
            .tab_index(0)
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, window, cx| {
                if event.keystroke.modifiers.modified() || !focus.is_focused(window) {
                    return;
                }
                let Some(d) = &this.inspector.detail else {
                    return;
                };
                if d.len == 0 {
                    return;
                }
                let offset = d.byte.unwrap_or_else(|| d.span().start);
                let offset = match event.keystroke.key.as_str() {
                    "left" => offset.saturating_sub(1),
                    "right" => offset + 1,
                    "up" => offset.saturating_sub(BYTE_COUNT),
                    "down" => offset + BYTE_COUNT,
                    "home" => 0,
                    "end" => d.len - 1,
                    _ => return,
                }
                .min(d.len - 1);
                this.inspector.select_byte(offset);
                cx.stop_propagation();
                cx.notify();
            }))
            .child(header.child(expand_button(Pane::Bytes, expanded, cx)));
        if len != 0 {
            pane = pane.child(
                uniform_list(
                    "byte-rows",
                    len.div_ceil(BYTE_COUNT),
                    cx.processor(|this, range: Range<usize>, _, cx| {
                        let (Some(packet), Some(detail)) = (this.current(), &this.inspector.detail)
                        else {
                            return Vec::new();
                        };
                        let span = detail.span();
                        range
                            .map(|row| byte_row(&packet.frame.data, row, &span, detail.byte, cx))
                            .collect()
                    }),
                )
                .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
                .track_scroll(&self.inspector.byte_scroll)
                .flex_1()
                .min_h_0(),
            );
        } else {
            pane = pane.child(empty(if detail.is_some() {
                "No bytes were captured for this frame"
            } else {
                "Select a packet to inspect its bytes"
            }));
        }
        pane.into_any_element()
    }

    fn start_follow(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let Ok(index) = self.packets.binary_search_by_key(&id, |p| p.frame.id) else {
            return;
        };
        let packet = Arc::clone(&self.packets[index]);
        self.inspector.request += 1;
        let request = self.inspector.request;
        self.inspector.follow = Some(match self.request_stream(packet, request) {
            Ok(()) => Follow::Loading(request),
            Err(error) => Follow::Error(error),
        });
        let focus = self
            .inspector
            .stream_focus
            .get_or_insert_with(|| cx.focus_handle());
        window.focus(focus, cx);
        cx.notify();
    }

    fn follow_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let focus = self
            .inspector
            .stream_focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone();
        let mut header = bar("Follow transport stream").child(
            button("stream-close", "‹ Back to packet", false)
                .on_click(cx.listener(|this, _, window, cx| this.close_follow(window, cx))),
        );
        let body = match self.inspector.follow.as_mut() {
            Some(Follow::Loading(_)) => empty("Reconstructing the session…"),
            Some(Follow::Error(error)) => empty(error.clone()).text_color(rgb(AMBER)),
            Some(Follow::Ready(follow)) => {
                for (i, (label, key)) in [("Both", '0'), ("A → B", '1'), ("B → A", '2')]
                    .into_iter()
                    .enumerate()
                {
                    header = header.child(stream_button(
                        ("stream-direction", i),
                        label,
                        follow.direction == i,
                        KeyCode::Char(key),
                        cx,
                    ));
                }
                header = header
                    .child(stream_button(
                        "stream-format",
                        if follow.hex { "Hex" } else { "ASCII" },
                        follow.hex,
                        KeyCode::Char('x'),
                        cx,
                    ))
                    .child(stream_button(
                        "stream-prev",
                        "‹ Page",
                        false,
                        KeyCode::PageUp,
                        cx,
                    ))
                    .child(stream_button(
                        "stream-next",
                        "Page ›",
                        false,
                        KeyCode::PageDown,
                        cx,
                    ));
                follow.render()
            }
            None => empty("No stream selected"),
        };
        div()
            .id("packet-stream")
            .track_focus(&focus)
            .tab_index(0)
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                if event.keystroke.modifiers.modified() {
                    return;
                }
                let key = match event.keystroke.key.as_str() {
                    "escape" => {
                        this.close_follow(window, cx);
                        cx.stop_propagation();
                        return;
                    }
                    "up" => KeyCode::Up,
                    "down" => KeyCode::Down,
                    "pageup" => KeyCode::PageUp,
                    "pagedown" => KeyCode::PageDown,
                    "home" => KeyCode::Home,
                    "end" => KeyCode::End,
                    "x" => KeyCode::Char('x'),
                    _ => return,
                };
                if let Some(Follow::Ready(follow)) = &mut this.inspector.follow {
                    follow.key(key);
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .child(header)
            .child(
                div()
                    .id("stream-content")
                    .flex_1()
                    .min_h(ui_px(96.))
                    .min_w_0()
                    .overflow_scroll()
                    .p_3()
                    .child(body),
            )
            .into_any_element()
    }

    pub fn leave_stream(&mut self) {
        if matches!(self.inspector.follow.take(), Some(Follow::Loading(_))) {
            self.send(crate::Command::CancelFollow);
        }
    }

    fn close_follow(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.leave_stream();
        if let Some(focus) = &self.inspector.packet_focus {
            window.focus(focus, cx);
        }
        cx.notify();
    }
}

fn supports_follow(packet: &Packet) -> bool {
    matches!(packet.parsed.protocol, Protocol::Tcp | Protocol::Udp)
        && packet.analysis.session != 0
        && packet.parsed.src_port.is_some()
        && packet.parsed.dst_port.is_some()
}

fn bar(title: &'static str) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_2()
        .px_3()
        .py_2()
        .flex_none()
        .border_b_1()
        .border_color(rgb(BORDER))
        .bg(rgb(PANEL))
        .child(
            div()
                .flex_auto()
                .whitespace_nowrap()
                .text_size(ui_px(14.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
}

fn empty(message: impl Into<SharedString>) -> Div {
    div()
        .p_3()
        .text_xs()
        .text_color(rgb(DIM))
        .child(message.into())
}

fn expand_button(pane: Pane, expanded: bool, cx: &Context<AppView>) -> Stateful<Div> {
    let id = match pane {
        Pane::Fields => "expand-fields",
        Pane::Bytes => "expand-bytes",
    };
    button(id, if expanded { "Split" } else { "Expand" }, expanded).on_click(cx.listener(
        move |this, _, _, cx| {
            this.inspector.expanded = (!expanded).then_some(pane);
            cx.notify();
        },
    ))
}

fn stream_button(
    id: impl Into<ElementId>,
    label: &'static str,
    active: bool,
    key: KeyCode,
    cx: &Context<AppView>,
) -> Stateful<Div> {
    button(id, label, active).on_click(cx.listener(move |this, _, _, cx| {
        if let Some(Follow::Ready(follow)) = &mut this.inspector.follow {
            follow.key(key);
            cx.notify();
        }
    }))
}

fn table_row(packet: Option<&Packet>, index: usize, selected: bool) -> Div {
    let row = div()
        .flex()
        .w_full()
        .items_center()
        .h(ui_px(if packet.is_some() { 25. } else { 31. }))
        .flex_shrink_0()
        .px_2()
        .border_l_2()
        .overflow_hidden()
        .border_color(rgb(if selected { ACCENT } else { BG }))
        .text_color(rgb(if packet.is_none() { DIM } else { TEXT }))
        .bg(rgb(if selected {
            SELECTED
        } else if packet.is_none() {
            PANEL
        } else if index % 2 == 0 {
            BG
        } else {
            RAIL
        }));
    let column = |value: SharedString, width| {
        div()
            .w(ui_px(width))
            .flex_shrink_0()
            .pr_2()
            .truncate()
            .child(value)
    };
    let address = |id: &'static str, value: SharedString| {
        div()
            .id(id)
            .tooltip(hint(value.clone()))
            .flex_basis(ui_px(196.))
            .flex_grow(1.)
            .flex_shrink(1.)
            .min_w(ui_px(130.))
            .pr_2()
            .truncate()
            .child(value)
    };
    let info = |value: SharedString| {
        div()
            .id("packet-info")
            .tooltip(hint(value.clone()))
            .flex_basis(ui_px(360.))
            .flex_grow(3.)
            .flex_shrink(1.)
            .min_w_0()
            .truncate()
            .child(value)
    };
    match packet {
        Some(p) => row
            .child(column(p.frame.id.to_string().into(), 70.))
            .child(column(
                p.frame
                    .timestamp()
                    .map_or("—".into(), |ns| clock(ns).into()),
                110.,
            ))
            .child(address(
                "source",
                p.parsed.src.map_or("—".into(), |ip| ip.to_string().into()),
            ))
            .child(address(
                "destination",
                p.parsed.dst.map_or("—".into(), |ip| ip.to_string().into()),
            ))
            .child(
                column(p.parsed.label().into(), 95.).text_color(rgb(if selected {
                    AMBER
                } else {
                    GREEN
                })),
            )
            .child(column(p.frame.original_len.to_string().into(), 68.))
            .child(info(p.parsed.info.clone().into())),
        None => row
            .font_weight(FontWeight::SEMIBOLD)
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(column("No.".into(), 70.))
            .child(column("Time (UTC)".into(), 110.))
            .child(address("source", "Source".into()))
            .child(address("destination", "Destination".into()))
            .child(column("Protocol".into(), 95.))
            .child(column("Length".into(), 68.))
            .child(info("Info".into())),
    }
}

fn field_row(
    detail: &Detail,
    row @ Row(i, field): Row,
    index: usize,
    cx: &Context<AppView>,
) -> Stateful<Div> {
    let layer = &detail.layers[i];
    let selected = detail.selected == Some(row);
    let mut out = div()
        .id(("field-row", index))
        .flex()
        .items_center()
        .w_full()
        .h(ui_px(23.))
        .px_2()
        .font_family(MONO)
        .text_xs()
        .cursor_pointer()
        .overflow_hidden()
        .text_color(rgb(if selected { AMBER } else { TEXT }))
        .bg(rgb(if selected { SELECTED } else { BG }))
        .hover(|s| s.bg(rgb(if selected { SELECTED } else { HOVER })))
        .on_click(cx.listener(move |this, _, window, cx| {
            if let Some(focus) = &this.inspector.field_focus {
                window.focus(focus, cx);
            }
            this.inspector.select_field(row);
            cx.notify();
        }));
    if let Some(j) = field {
        let field = &layer.fields[j];
        let value = SharedString::from(field.value.clone());
        let name = field.name;
        let full = value.clone();
        out = out
            .tooltip(move |window, cx| hint(format!("{name}: {full}"))(window, cx))
            .child(
                div()
                    .w(px(12.))
                    .h_full()
                    .flex_shrink_0()
                    .ml_2()
                    .mr_2()
                    .border_l_1()
                    .border_color(rgb(BORDER)),
            )
            .child(
                div()
                    .max_w(relative(0.42))
                    .flex_shrink_0()
                    .truncate()
                    .child(name),
            )
            .child(div().flex_shrink_0().mr_2().child(":"))
            .child(
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(rgb(if selected { AMBER } else { BLUE }))
                    .child(value),
            );
    } else {
        let fold = div().w(px(19.)).flex_shrink_0().text_color(rgb(DIM)).child(
            if layer.fields.is_empty() {
                "·"
            } else if detail.open[i] {
                "▾"
            } else {
                "▸"
            },
        );
        out = if layer.fields.is_empty() {
            out.child(fold)
        } else {
            out.child(fold.id(("fold-layer", i)).on_click(cx.listener(
                move |this, _, window, cx| {
                    cx.stop_propagation();
                    if let Some(focus) = &this.inspector.field_focus {
                        window.focus(focus, cx);
                    }
                    this.inspector.toggle_layer(i);
                    cx.notify();
                },
            )))
        };
        let name = if layer.name == "Frame" {
            format!("Frame {} · {} bytes captured", detail.frame, detail.len)
        } else {
            layer.name.clone()
        };
        let name = SharedString::from(name);
        out = out
            .tooltip(hint(name.clone()))
            .child(div().min_w_0().truncate().child(name));
    }
    out
}

fn ascii(byte: u8) -> char {
    if byte.is_ascii_graphic() || byte == b' ' {
        char::from(byte)
    } else {
        '.'
    }
}

fn hex_text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (i, &byte) in bytes.iter().enumerate() {
        if i != 0 {
            text.push(' ');
        }
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

fn byte_row(
    data: &[u8],
    row: usize,
    span: &Range<usize>,
    byte: Option<usize>,
    cx: &Context<AppView>,
) -> Div {
    let start = row * BYTE_COUNT;
    let part = &data[start..(start + BYTE_COUNT).min(data.len())];
    let cells = |is_ascii| {
        (0..BYTE_COUNT).map(move |column| {
            let w = if is_ascii { 9. } else { 22. };
            let cell = div().w(ui_px(w)).h_full().flex_shrink_0().text_center();
            let Some(&value) = part.get(column) else {
                return cell.into_any_element();
            };
            let i = start + column;
            let exact = byte == Some(i) || (span.len() == 1 && span.start == i);
            let on = span.contains(&i);
            cell.id((if is_ascii { "ascii-byte" } else { "hex-byte" }, i))
                .cursor_pointer()
                .bg(rgb(if exact {
                    ACCENT
                } else if on {
                    SELECTED
                } else {
                    BG
                }))
                .text_color(rgb(if exact {
                    BG
                } else if on {
                    AMBER
                } else {
                    TEXT
                }))
                .hover(|s| {
                    s.bg(rgb(if exact {
                        ACCENT
                    } else if on {
                        SELECTED
                    } else {
                        HOVER
                    }))
                })
                .child(if is_ascii {
                    ascii(value).to_string()
                } else {
                    format!("{value:02x}")
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    if let Some(focus) = &this.inspector.byte_focus {
                        window.focus(focus, cx);
                    }
                    this.inspector.select_byte(i);
                    cx.notify();
                }))
                .into_any_element()
        })
    };
    div()
        .flex()
        .items_center()
        .h(ui_px(20.))
        .px_2()
        .font_family(MONO)
        .text_xs()
        .child(
            div()
                .w(ui_px(56.))
                .flex_shrink_0()
                .text_color(rgb(DIM))
                .child(format!("{start:04x}")),
        )
        .child(div().flex().h_full().flex_shrink_0().children(cells(false)))
        .child(
            div()
                .flex()
                .h_full()
                .flex_shrink_0()
                .ml_2()
                .pl_2()
                .border_l_1()
                .border_color(rgb(BORDER))
                .children(cells(true)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::prelude::v1::test;
    use pktbite::model::Field;

    #[test]
    fn byte_hit_prefers_the_narrowest_wire_field_over_diagnostics_and_parents() {
        let layer = |range, fields| Layer {
            name: String::new(),
            range,
            fields,
        };
        let field = |name, range| Field {
            name,
            range,
            value: String::new(),
        };
        let layers = [
            layer(0..14, vec![field("Outer bytes", 3..8)]),
            layer(
                3..8,
                vec![
                    field("Header", 3..8),
                    field("Problem", 4..5),
                    field("Flags", 3..5),
                    field("Derived", 0..0),
                ],
            ),
        ];
        assert_eq!(row_at(&layers, 4), Some(Row(1, Some(2))));
        assert_eq!(row_at(&layers, 5), Some(Row(1, Some(0))));
        assert_eq!(row_at(&layers, 8), Some(Row(0, None)));
        assert_eq!(row_at(&layers, 14), None);
    }

    #[test]
    fn selecting_a_byte_reveals_its_folded_field_and_keeps_its_absolute_span() {
        let mut inspector = Inspector::default();
        inspector.set_detail(Some(Detail {
            frame: 1,
            len: 48,
            layers: vec![Layer {
                name: "Header".into(),
                range: 0..48,
                fields: vec![Field {
                    name: "Address",
                    value: "host".into(),
                    range: 15..19,
                }],
            }],
            open: vec![false],
            rows: vec![Row(0, None)],
            selected: None,
            byte: None,
        }));
        inspector.select_byte(16);
        let detail = inspector.detail.unwrap();
        assert_eq!(detail.selected, Some(Row(0, Some(0))));
        assert!(detail.rows.contains(&Row(0, Some(0))));
        assert_eq!(detail.span(), 15..19);
        assert_eq!(detail.byte, Some(16));
    }
}

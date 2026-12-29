//! On-demand packet dissection. Byte positions are absolute, never relative to the viewport.
use crate::{flow, model::*, parse};
use crossterm::event::KeyCode;
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    Frame,
};
use std::{fmt::Write, ops::Range, sync::Arc};

mod selection;

pub const MAX_COPY_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
pub const MAX_OSC52_BYTES: usize = 74_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Back,
    Next,
    Previous,
    Stream,
    Copy(String),
    Filter(String),
    Error(String),
}

// A structural address survives folding and unfolding earlier parts of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    layer: usize,
    field: Option<usize>,
}

impl Row {
    fn header(layer: usize) -> Self {
        Self { layer, field: None }
    }

    fn field(self, layers: &[Layer]) -> Option<&Field> {
        self.field.map(|i| &layers[self.layer].fields[i])
    }

    fn range(self, layers: &[Layer]) -> &Range<usize> {
        self.field(layers)
            .map_or(&layers[self.layer].range, |f| &f.range)
    }
}

#[derive(Default)]
pub struct Detail {
    source: Option<(crate::model::Frame, Analysis)>,
    layers: Vec<Layer>,
    open: Vec<bool>,
    selected: Option<Row>,
    bytes_focused: bool,
    cursor: usize,
    tree_top: usize,
    hex_top: usize,
    tree_height: usize,
    hex_height: usize,
    columns: usize,
}

impl Detail {
    fn same_packet(&self, p: &Packet) -> bool {
        self.source.as_ref().is_some_and(|(old, analysis)| {
            let frame = &p.frame;
            old.id == frame.id
                && Arc::ptr_eq(&old.data, &frame.data)
                && old.linktype == frame.linktype
                && old.original_len == frame.original_len
                && old.timestamp() == frame.timestamp()
                && old.direction == frame.direction
                && old.iface == frame.iface
                && *analysis == p.analysis
        })
    }

    fn load(&mut self, p: &Packet) {
        if self.same_packet(p) {
            return;
        }
        // Keep the backing Arc alive so its address cannot be recycled for
        // another capture's frame with the same number. Do not copy wire data.
        self.source = Some((p.frame.clone(), p.analysis));
        self.layers = parse::layers(p);
        self.open.clear();
        self.open.resize(self.layers.len(), true);
        self.tree_top = 0;
        self.hex_top = 0;
        self.select(
            self.layers.first().map(|_| Row::header(0)),
            p.frame.data.len(),
        );
        if self.bytes_focused {
            self.seek(0, p.frame.data.len());
        }
    }

    fn rows(&self) -> impl Iterator<Item = Row> + '_ {
        self.layers
            .iter()
            .zip(&self.open)
            .enumerate()
            .flat_map(|(layer, (l, open))| {
                let count = if *open { l.fields.len() } else { 0 };
                std::iter::once(Row::header(layer)).chain((0..count).map(move |i| Row {
                    layer,
                    field: Some(i),
                }))
            })
    }

    fn row_count(&self) -> usize {
        self.layers.len()
            + self
                .layers
                .iter()
                .zip(&self.open)
                .filter(|(_, open)| **open)
                .map(|(l, _)| l.fields.len())
                .sum::<usize>()
    }

    fn row_index(&self) -> usize {
        self.rows()
            .position(|row| Some(row) == self.selected)
            .unwrap_or(0)
    }

    fn highlight(&self, len: usize) -> Range<usize> {
        // In the hex pane a matching header gives tree context, not a byte span.
        if let Some(row) = self
            .selected
            .filter(|row| !self.bytes_focused || row.field.is_some())
        {
            let range = row.range(&self.layers);
            let start = range.start.min(len);
            start..range.end.clamp(start, len)
        } else if self.bytes_focused && self.cursor < len {
            self.cursor..self.cursor + 1
        } else {
            0..0
        }
    }

    /// Explicit export of the highlighted span only. A derived field has no
    /// on-wire span, and an expired selection cannot select a different frame.
    pub fn selected_bytes(&self, p: &Packet) -> Option<crate::extension::SelectedBytes> {
        if !self.same_packet(p) {
            return None;
        }
        crate::extension::SelectedBytes::new(p, self.highlight(p.frame.data.len()))
    }

    fn select(&mut self, row: Option<Row>, len: usize) {
        self.selected = row;
        self.cursor = self.highlight(len).start.min(len.saturating_sub(1));
    }

    fn seek(&mut self, offset: usize, len: usize) {
        self.cursor = offset.min(len.saturating_sub(1));
        self.selected = if len == 0 {
            None
        } else {
            matching_row(&self.layers, self.cursor)
        };
        if let Some(Row {
            layer,
            field: Some(_),
        }) = self.selected
        {
            self.open[layer] = true;
        }
    }

    fn toggle_focus(&mut self, len: usize) {
        self.bytes_focused = !self.bytes_focused;
        if self.bytes_focused {
            // Preserve an explicitly chosen bit field when several share one byte.
            if !matches!(self.selected, Some(Row { field: Some(_), .. }))
                || self.highlight(len).is_empty()
            {
                self.seek(self.cursor, len);
            }
        } else if self.selected.is_none() && !self.layers.is_empty() {
            self.select(Some(Row::header(0)), len);
        }
    }

    pub fn key(&mut self, code: KeyCode, p: &Packet) -> Action {
        use KeyCode::*;
        match code {
            Esc | Char('q') => return Action::Back,
            Char('n') => return Action::Next,
            Char('N') => return Action::Previous,
            Char('s') => return Action::Stream,
            _ => {}
        }
        self.load(p);
        let data = &p.frame.data;
        match code {
            Char('y') => return self.copy(data),
            Char('a') => return self.apply_filter(p),
            Tab | BackTab => self.toggle_focus(data.len()),
            Enter if self.bytes_focused || self.selected.is_some_and(|row| row.field.is_some()) => {
                self.toggle_focus(data.len())
            }
            _ if self.bytes_focused => self.byte_key(code, data.len()),
            _ => self.tree_key(code, data.len()),
        }
        Action::None
    }

    fn copy(&self, data: &[u8]) -> Action {
        if self.bytes_focused {
            let bytes = &data[self.highlight(data.len())];
            if let Some((first, rest)) = bytes.split_first() {
                if bytes.len() > MAX_COPY_BYTES {
                    return Action::Error(
                        "Selection exceeds 1 MiB clipboard limit; use export".into(),
                    );
                }
                let size = bytes.len() * 3 - 1;
                #[cfg(unix)]
                if size > MAX_OSC52_BYTES {
                    return Action::Error("Text too large for OSC 52; use export".into());
                }
                let mut text = String::with_capacity(size);
                write!(text, "{first:02x}").unwrap();
                for byte in rest {
                    write!(text, " {byte:02x}").unwrap();
                }
                return Action::Copy(text);
            }
        } else if let Some(row) = self.selected {
            let value = row
                .field(&self.layers)
                .map_or(&self.layers[row.layer].name, |f| &f.value);
            if value.len() > MAX_COPY_BYTES {
                return Action::Error("Value exceeds 1 MiB clipboard limit; use export".into());
            }
            #[cfg(unix)]
            if value.len() > MAX_OSC52_BYTES {
                return Action::Error("Text too large for OSC 52; use export".into());
            }
            return Action::Copy(value.clone());
        }
        Action::None
    }

    fn tree_key(&mut self, code: KeyCode, len: usize) {
        use KeyCode::*;
        let Some(row) = self.selected else { return };
        let layer = row.layer;
        let open = self.open[layer];
        let index = self.row_index();
        let target = match code {
            Left | Char('h') if row.field.is_some() => {
                self.select(Some(Row::header(layer)), len);
                return;
            }
            Left | Char('h') => {
                self.open[layer] = false;
                return;
            }
            Right | Char('l') if row.field.is_some() || self.layers[layer].fields.is_empty() => {
                return
            }
            Right | Char('l') if !open => {
                self.open[layer] = true;
                return;
            }
            Enter | Char(' ') => {
                self.open[layer] = !open;
                self.select(Some(Row::header(layer)), len);
                return;
            }
            Right | Char('l') | Down | Char('j') => index + 1,
            Up | Char('k') => index.saturating_sub(1),
            PageDown => index + self.tree_height.max(1),
            PageUp => index.saturating_sub(self.tree_height.max(1)),
            Home | Char('g') => 0,
            End | Char('G') => usize::MAX,
            _ => return,
        };
        let row = self.rows().nth(target.min(self.row_count() - 1));
        self.select(row, len);
    }

    fn byte_key(&mut self, code: KeyCode, len: usize) {
        use KeyCode::*;
        let stride = self.columns.max(1);
        let page = stride * self.hex_height.max(1);
        let target = match code {
            Left | Char('h') => self.cursor.saturating_sub(1),
            Right | Char('l') => self.cursor + 1,
            Up | Char('k') => self.cursor.saturating_sub(stride),
            Down | Char('j') => self.cursor + stride,
            PageUp => self.cursor.saturating_sub(page),
            PageDown => self.cursor + page,
            Home | Char('g') => 0,
            End | Char('G') => usize::MAX,
            _ => return,
        };
        self.seek(target, len);
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect, p: &Packet) {
        if area.is_empty() {
            return;
        }
        self.load(p);
        let mut body = area;
        let help = u16::from(area.height >= 3);
        body.height -= help;
        let summary = match area.height {
            20.. => 5,
            12.. => 3,
            7.. => 1,
            _ => 0,
        };
        preview(f, take_top(&mut body, summary), p);
        let (tree, hex) = panes(body, self.bytes_focused);
        let data = &p.frame.data;
        let span = self.highlight(data.len());
        let buf = f.buffer_mut();
        if !tree.is_empty() {
            self.draw_tree(buf, tree, &span);
        }
        if !hex.is_empty() {
            self.draw_hex(buf, hex, data, &span);
        }
        if help != 0 {
            let hint = match (area.width, self.bytes_focused) {
                (0..=44, _) => "Tab switch  a filter  q back  y copy",
                (45..=104, true) => "Tab fields  a filter  y bytes  hjkl move  q back  n/N next/prev  s stream",
                (45..=104, false) => "Tab bytes  a filter  y value  jk move  hl fold  q back  n/N next/prev  s stream",
                (_, true) => "Tab fields  hjkl/arrows move  PgUp/Dn  Home/End  a filter  y copy bytes  n/N next/prev  s stream  Esc/q back",
                (_, false) => "Tab bytes  jk/↑↓ move  hl/←→ fold  PgUp/Dn  Home/End  a filter  y copy value  n/N next/prev  s stream  Esc/q back",
            };
            line(
                buf,
                Rect::new(area.x, body.bottom(), area.width, 1),
                hint,
                Style::default().fg(Color::Cyan),
            );
        }
    }

    fn draw_tree(&mut self, buf: &mut Buffer, mut area: Rect, span: &Range<usize>) {
        let count = self.row_count();
        let index = self.row_index();
        let number = if self.selected.is_some() {
            index + 1
        } else {
            0
        };
        let title = format!(
            "Fields {number}/{count}  0x{:04x} +{} B",
            span.start,
            span.len()
        );
        heading(buf, &mut area, &title, !self.bytes_focused);
        self.tree_height = area.height as usize;
        self.tree_top = follow(self.tree_top, index, index, self.tree_height, count);
        if count == 0 {
            line(buf, area, "No decoded layers", muted());
            return;
        }
        for row in self.rows().skip(self.tree_top).take(self.tree_height) {
            let rect = take_top(&mut area, 1);
            let layer = &self.layers[row.layer];
            let selected = self.selected == Some(row);
            let style = if selected {
                highlight_style(!self.bytes_focused)
            } else {
                Style::default()
            };
            if selected {
                buf.set_style(rect, style);
            }
            if let Some(field) = row.field(&self.layers) {
                let label = if selected { style } else { muted() };
                let rest = line(buf, rect, "  ", label);
                let rest = line(buf, rest, field.name, label);
                let rest = line(buf, rest, ": ", label);
                line(buf, rest, &field.value, style);
            } else {
                let marker = if layer.fields.is_empty() {
                    "· "
                } else if self.open[row.layer] {
                    "▾ "
                } else {
                    "▸ "
                };
                let bold = style.add_modifier(Modifier::BOLD);
                let rest = line(buf, rect, marker, bold);
                line(buf, rest, &layer.name, bold);
            }
        }
    }

    fn draw_hex(&mut self, buf: &mut Buffer, mut area: Rect, data: &[u8], span: &Range<usize>) {
        let mut text = format!(
            "Bytes 0x{:04x}  {} selected / {} B",
            self.cursor,
            span.len(),
            data.len()
        );
        heading(buf, &mut area, &text, self.bytes_focused);
        self.hex_height = area.height as usize;
        let digits = ((usize::BITS - data.len().saturating_sub(1).leading_zeros()).div_ceil(4)
            as usize)
            .max(4);
        let width = area.width as usize;
        let stride = [16, 8, 4, 2]
            .into_iter()
            .find(|n| width >= digits + 3 + 4 * n)
            .unwrap_or(1);
        let prefix = if width >= digits + 4 { digits + 2 } else { 0 };
        let ascii = prefix + 3 * stride + 1;
        self.columns = stride;
        if data.is_empty() {
            line(buf, area, "No captured bytes", muted());
            return;
        }
        let first = span.start / stride;
        let last = span.end.saturating_sub(1) / stride;
        let (start, end) = if !span.is_empty() && last - first < self.hex_height {
            (first, last)
        } else {
            let row = self.cursor / stride;
            (row, row)
        };
        self.hex_top = follow(
            self.hex_top,
            start,
            end,
            self.hex_height,
            data.len().div_ceil(stride),
        );
        for (i, chunk) in data
            .chunks(stride)
            .skip(self.hex_top)
            .take(self.hex_height)
            .enumerate()
        {
            let base = (self.hex_top + i) * stride;
            let y = area.y + i as u16;
            if prefix != 0 {
                text.clear();
                write!(text, "{base:0digits$x}").unwrap();
                buf.set_string(area.x, y, &text, muted());
            }
            for (column, &byte) in chunk.iter().enumerate() {
                let pos = base + column;
                let style = if self.bytes_focused && pos == self.cursor {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else if span.contains(&pos) {
                    highlight_style(false)
                } else {
                    Style::default()
                };
                let x = area.x + (prefix + 3 * column) as u16;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                buf[(x, y)]
                    .set_char(HEX[(byte >> 4) as usize] as char)
                    .set_style(style);
                if x + 1 < area.right() {
                    buf[(x + 1, y)]
                        .set_char(HEX[(byte & 15) as usize] as char)
                        .set_style(style);
                }
                if ascii + column < width {
                    let ch = if (32..=126).contains(&byte) {
                        byte as char
                    } else {
                        '.'
                    };
                    buf[(area.x + (ascii + column) as u16, y)]
                        .set_char(ch)
                        .set_style(style);
                }
            }
        }
    }
}

// Field spans can overlap (flags, nested headers). Prefer the most specific field,
// then the deepest layer, and only fall back to a layer span for unlabelled bytes.
fn matching_row(layers: &[Layer], offset: usize) -> Option<Row> {
    let mut field = None;
    let mut header = None;
    let (mut field_len, mut layer_len) = (usize::MAX, usize::MAX);
    for (layer, l) in layers.iter().enumerate().rev() {
        if l.range.contains(&offset) && l.range.len() < layer_len {
            layer_len = l.range.len();
            header = Some(Row::header(layer));
        }
        for (i, f) in l.fields.iter().enumerate() {
            // Diagnostics describe a span but are not fields encoded there.
            if f.range.contains(&offset)
                && f.range.len() < field_len
                && !matches!(f.name, "Problem" | "Record display limit")
            {
                field_len = f.range.len();
                field = Some(Row {
                    layer,
                    field: Some(i),
                });
                if field_len == 1 {
                    return field;
                }
            }
        }
    }
    field.or(header)
}

fn follow(top: usize, first: usize, last: usize, height: usize, count: usize) -> usize {
    top.min(first)
        .max((last + 1).saturating_sub(height))
        .min(count.saturating_sub(height))
}

fn panes(mut area: Rect, bytes_focused: bool) -> (Rect, Rect) {
    if area.width >= 120 || (area.width >= 86 && area.height < 15) {
        let hex_width = if area.width >= 120 { 76 } else { 42 };
        let hex = Rect::new(area.right() - hex_width, area.y, hex_width, area.height);
        area.width -= hex_width + 1;
        (area, hex)
    } else if area.height >= 9 {
        let height = area.height.div_ceil(2);
        (take_top(&mut area, height), area)
    } else if bytes_focused {
        (Rect::default(), area)
    } else {
        (area, Rect::default())
    }
}

fn take_top(area: &mut Rect, height: u16) -> Rect {
    let top = Rect::new(area.x, area.y, area.width, height);
    area.y += height;
    area.height -= height;
    top
}

fn highlight_style(active: bool) -> Style {
    if active {
        Style::default().fg(Color::Black).bg(Color::Cyan)
    } else {
        Style::default().fg(Color::White).bg(Color::Blue)
    }
}

fn muted() -> Style {
    Style::default().fg(Color::Gray)
}

fn heading(buf: &mut Buffer, area: &mut Rect, text: &str, active: bool) {
    let rect = take_top(area, 1);
    let style = highlight_style(active).add_modifier(Modifier::BOLD);
    buf.set_style(rect, style);
    line(buf, rect, text, style);
}

// Return the remaining cells, rather than counting UTF-8 bytes as terminal columns.
fn line(buf: &mut Buffer, mut area: Rect, text: &str, style: Style) -> Rect {
    if !area.is_empty() {
        let (x, _) = buf.set_stringn(area.x, area.y, text, area.width as usize, style);
        area.width = area.right() - x;
        area.x = x;
    }
    area
}

/// Compact live-list preview: no detail dissection or payload formatting.
pub fn preview(f: &mut Frame, mut area: Rect, p: &Packet) {
    if area.is_empty() {
        return;
    }
    let buf = f.buffer_mut();
    let frame = &p.frame;
    let parsed = &p.parsed;
    let expert = flow::expert(p);
    let mut text = format!("#{} {}", frame.id, parsed.label());
    let title = take_top(&mut area, 1);
    let tail = line(
        buf,
        title,
        &text,
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    text.clear();
    if let Some(ns) = p.analysis.rtt_ns {
        write!(text, "RTT {}  ", crate::dashboard::duration(Some(ns))).unwrap();
    }
    if let Some(ns) = p.analysis.dns_ns {
        write!(text, "DNS {}  ", crate::dashboard::duration(Some(ns))).unwrap();
    }
    let alert = expert.as_deref().or(parsed.problem.as_deref());
    let diagnostic = !text.is_empty() || alert.is_some();
    let inline = diagnostic && area.height == 0;
    if diagnostic {
        let row = if inline {
            line(buf, tail, "  ", muted())
        } else {
            take_top(&mut area, 1)
        };
        let rest = line(buf, row, &text, Style::default().fg(Color::Green));
        if let Some(message) = alert {
            line(buf, rest, message, Style::default().fg(Color::Yellow));
        }
    }
    if !inline && !tail.is_empty() {
        let rest = line(buf, tail, "  ", muted());
        let rest = line(buf, rest, &parsed.src_display(), Style::default());
        let rest = line(buf, rest, " → ", muted());
        line(buf, rest, &parsed.dst_display(), Style::default());
    }
    if area.height > 0 {
        line(buf, take_top(&mut area, 1), &parsed.info, Style::default());
    }
    if area.height > 0 {
        text.clear();
        write!(
            text,
            "{} B captured / {} B wire  {}  {}  link {}",
            frame.data.len(),
            frame.original_len,
            frame.iface,
            frame.direction,
            frame.linktype
        )
        .unwrap();
        line(buf, take_top(&mut area, 1), &text, muted());
    }
    if area.height > 0 {
        text.clear();
        if let Some(ns) = frame.timestamp() {
            write!(
                text,
                "Time {}.{:09} s",
                ns / 1_000_000_000,
                ns % 1_000_000_000
            )
            .unwrap();
        } else {
            text.push_str("Time unavailable");
        }
        if p.analysis.session != 0 {
            write!(text, "  Session #{}", p.analysis.session).unwrap();
        }
        line(buf, area, &text, muted());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Detail, Packet) {
        let mut packet = Packet::default();
        packet.frame.id = 1;
        packet.frame.data = (&b"ABCDEF"[..]).into();
        let layer = Layer {
            name: "Header".into(),
            range: 0..5,
            fields: vec![
                Field {
                    name: "Pair",
                    value: "AB".into(),
                    range: 0..2,
                },
                Field {
                    name: "Group",
                    value: "CDE".into(),
                    range: 2..5,
                },
                Field {
                    name: "Flag",
                    value: "set".into(),
                    range: 3..4,
                },
            ],
        };
        let detail = Detail {
            source: Some((packet.frame.clone(), packet.analysis)),
            layers: vec![layer],
            open: vec![true],
            selected: Some(Row::header(0)),
            ..Default::default()
        };
        (detail, packet)
    }

    #[test]
    fn raw_ethernet_payload_copies_one_byte_and_metadata_has_no_wire_span() {
        use KeyCode::*;
        let bytes = b"abcdefghijkl\x88\xb5\xde\xad\xbe\xef";
        let p = parse::decode(
            crate::model::Frame {
                id: 42,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.as_slice().into(),
                ..Default::default()
            },
            crate::model::AnalysisLevel::Standard,
        );
        let mut d = Detail::default();
        d.key(Down, &p);
        assert!(d.highlight(bytes.len()).is_empty());
        assert_eq!(d.key(Char('y'), &p), Action::Copy("42".into()));
        assert!(d.selected_bytes(&p).is_none());
        d.key(Enter, &p);
        assert_eq!(d.highlight(bytes.len()), 0..6);
        d.key(End, &p);
        assert_eq!(d.highlight(bytes.len()), 17..18);
        assert_eq!(d.key(Char('y'), &p), Action::Copy("ef".into()));
        assert_eq!(&*d.selected_bytes(&p).unwrap().bytes, &[0xef]);
        let mut next = p.clone();
        next.frame.id += 1;
        assert!(d.selected_bytes(&next).is_none());
        d.key(Left, &p);
        assert_eq!(d.key(Char('y'), &p), Action::Copy("be".into()));
        d.key(Left, &p);
        d.key(Left, &p);
        assert_eq!(d.key(Char('y'), &p), Action::Copy("de".into()));
        d.key(Left, &p);
        assert_eq!(d.key(Char('y'), &p), Action::Copy("88 b5".into()));
    }

    #[test]
    fn a_second_capture_reusing_an_id_never_inherits_a_wire_selection() {
        let (mut detail, first) = fixture();
        let mut next = first.clone();
        next.frame.data = (&b"other record"[..]).into();
        next.frame.original_len = 12;
        assert!(detail.selected_bytes(&next).is_none());
        assert_eq!(
            detail.key(KeyCode::Char('y'), &next),
            Action::Copy("Frame".into())
        );
        assert!(detail.selected_bytes(&first).is_none());
        assert_eq!(
            &*detail.selected_bytes(&next).unwrap().bytes,
            b"other record"
        );
        next.frame.linktype = 1;
        assert!(detail.selected_bytes(&next).is_none());
    }

    #[test]
    fn unsupported_link_does_not_select_the_frame_in_byte_focus() {
        let p = parse::decode(
            crate::model::Frame {
                linktype: 147,
                data: b"xyz".as_slice().into(),
                ..Default::default()
            },
            crate::model::AnalysisLevel::Standard,
        );
        let mut d = Detail::default();
        d.key(KeyCode::Tab, &p);
        d.key(KeyCode::Right, &p);
        assert_eq!(d.highlight(3), 1..2);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::Copy("79".into()));
    }

    #[test]
    fn copy_limits_apply_to_the_selected_bytes_not_the_packet() {
        let (mut d, _) = fixture();
        let bytes = vec![0xab; MAX_COPY_BYTES + 1];
        d.layers[0].range = 0..bytes.len();
        d.layers[0].fields[0].range = 0..bytes.len();
        d.toggle_focus(bytes.len());
        assert!(matches!(d.copy(&bytes), Action::Error(_)));
        d.seek(3, bytes.len());
        assert_eq!(d.copy(&bytes), Action::Copy("ab".into()));
    }

    #[cfg(unix)]
    #[test]
    fn osc52_limit_includes_hex_spaces_but_no_trailing_space() {
        let (mut d, _) = fixture();
        let n = (MAX_OSC52_BYTES + 1) / 3;
        let bytes = vec![0xab; n + 1];
        d.layers[0].range = 0..bytes.len();
        d.layers[0].fields[0].range = 0..n;
        d.toggle_focus(bytes.len());
        assert!(matches!(d.copy(&bytes), Action::Copy(s) if s.len() == MAX_OSC52_BYTES));
        d.layers[0].fields[0].range.end += 1;
        assert!(matches!(d.copy(&bytes), Action::Error(_)));
    }

    #[test]
    fn preview_distinguishes_missing_time_from_epoch_zero() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut term = Terminal::new(TestBackend::new(64, 5)).unwrap();
        let mut p = Packet::default();
        for (missing, expected) in [(true, "Time unavailable"), (false, "Time 0.000000000 s")] {
            p.frame.timestamp_missing = missing;
            term.draw(|f| {
                let area = f.area();
                preview(f, area, &p);
            })
            .unwrap();
            let text: String = term
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains(expected));
        }
    }

    #[test]
    fn crossing_half_open_boundaries_reveals_fields_and_unmapped_padding() {
        let (mut d, p) = fixture();
        d.key(KeyCode::Left, &p);
        d.key(KeyCode::Tab, &p);
        assert_eq!(d.row_count(), 4);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::Copy("41 42".into()));
        d.key(KeyCode::Right, &p);
        d.key(KeyCode::Right, &p);
        assert_eq!(d.highlight(6), 2..5);
        d.key(KeyCode::Right, &p);
        assert_eq!(d.highlight(6), 3..4);
        d.key(KeyCode::BackTab, &p);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::Copy("set".into()));
        d.key(KeyCode::Tab, &p);
        d.key(KeyCode::End, &p);
        assert_eq!(d.selected, None);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::Copy("46".into()));
    }

    #[test]
    fn tree_selection_scrolls_both_byte_columns_to_the_same_range() {
        let (mut d, p) = fixture();
        d.key(KeyCode::Down, &p);
        d.key(KeyCode::Down, &p);
        // Two bytes per line, two lines visible. The selected group crosses a row.
        let area = Rect::new(5, 3, 15, 3);
        let mut buf = Buffer::empty(area);
        d.draw_hex(&mut buf, area, &p.frame.data, &d.highlight(6));
        assert_eq!(buf[(5, 4)].symbol(), "0");
        assert_eq!(buf[(8, 4)].symbol(), "2");
        assert_eq!(buf[(18, 4)].symbol(), "C");
        assert_eq!(buf[(18, 5)].symbol(), "E");
        for x in [11, 12, 18] {
            assert_eq!(buf[(x, 5)].bg, Color::Blue);
        }
        for x in [14, 15, 19] {
            assert_ne!(buf[(x, 5)].bg, Color::Blue);
        }
        d.key(KeyCode::Left, &p);
        d.key(KeyCode::Left, &p);
        d.key(KeyCode::End, &p);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::Copy("Header".into()));
    }

    #[test]
    fn empty_capture_and_tiny_resized_viewport_never_select_phantom_bytes() {
        let (mut d, mut p) = fixture();
        d.key(KeyCode::Tab, &p);
        d.key(KeyCode::End, &p);
        let area = Rect::new(2, 3, 1, 2);
        let mut buf = Buffer::empty(area);
        d.draw_hex(&mut buf, area, &p.frame.data, &d.highlight(6));
        assert_eq!(buf[(2, 4)].symbol(), "4");
        p.frame.id = 2;
        p.frame.data = Default::default();
        d.key(KeyCode::PageDown, &p);
        assert_eq!(d.key(KeyCode::Char('y'), &p), Action::None);
        assert!(d.highlight(0).is_empty());
    }
}

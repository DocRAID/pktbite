use super::{Action, Data, FlowKey, Position, Protocol, Run, StreamView};
use crossterm::event::KeyCode;
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    widgets::Clear,
    Frame,
};
use std::fmt::Write as _;

const SIDES: [&str; 2] = ["A>B", "B>A"];
const COLORS: [Color; 2] = [Color::LightCyan, Color::LightMagenta];
const HEX: &[u8; 16] = b"0123456789abcdef";

impl Run {
    fn rows(&self, columns: usize) -> usize {
        // A hole takes exactly one row, even for a multi-gigabyte sequence
        // jump. Empty UDP datagrams also have their own row.
        (self.len.div_ceil(columns) + usize::from(self.gap != 0)).max(1)
    }
}

impl StreamView {
    pub(super) fn new(key: FlowKey, session: u64, data: Data) -> Self {
        let mut view = Self {
            key,
            session,
            data,
            side: None,
            hex: false,
            columns: 1,
            page: 1,
            top: 0,
            rows: 0,
            search: None,
            hit: None,
        };
        view.reindex();
        view
    }

    pub fn save_description(&self) -> String {
        let udp = self.key.protocol == Protocol::Udp;
        let order = match self.side {
            Some(side) => SIDES[side],
            None if udp => "capture order",
            None => "A>B then B>A",
        };
        let missing = self.selected(self.data.missing);
        let skipped = self.selected(self.data.skipped);
        let suffix = if udp { "; no separators" } else { "" };
        let mut description = String::new();
        if skipped > 0 {
            let _ = write!(description, "{skipped} incomplete headers skipped; ");
        }
        let _ = write!(
            description,
            "Raw: {order}; skip {missing} missing B{suffix}"
        );
        description
    }

    // The index has one entry per contiguous range/datagram, not per line.
    // Recompute it only on direction or column-count changes.
    fn reindex(&mut self) {
        self.rows = 0;
        for run in &mut self.data.runs {
            if self.side.is_none_or(|side| side == run.side) {
                self.rows += run.rows(self.columns);
            }
            run.row_end = self.rows;
        }
    }

    fn at_row(&self, row: usize) -> Position {
        let index = self.data.runs.partition_point(|r| r.row_end <= row);
        let run = &self.data.runs[index];
        let first = run.row_end - run.rows(self.columns);
        Position {
            run: index,
            byte: ((row - first) * self.columns).min(run.len),
        }
    }

    fn row_of(&self, pos: Position) -> usize {
        let run = &self.data.runs[pos.run];
        if pos.byte == run.len {
            run.row_end - 1 // gap or empty datagram
        } else {
            run.row_end - run.rows(self.columns) + pos.byte / self.columns
        }
    }

    fn viewport(&mut self, columns: usize, height: usize) {
        // A match found before painting can lose a row to its own notice.
        // Preserve a visible hit through reflow, not one scrolled away by hand.
        let visible = self
            .hit
            .filter(|&p| (self.top..self.top + self.page).contains(&self.row_of(p)));
        if columns != self.columns {
            let anchor = (self.top < self.rows).then(|| self.at_row(self.top));
            self.columns = columns;
            self.reindex();
            if let Some(pos) = anchor {
                self.top = self.row_of(pos);
            }
        }
        self.page = height;
        self.top = self.top.min(self.rows.saturating_sub(self.page));
        if let Some(hit) = visible {
            let row = self.row_of(hit);
            self.top = self.top.clamp((row + 1).saturating_sub(height), row);
        }
    }

    pub(super) fn highlight(&mut self, position: Position) {
        self.hit = Some(position);
        self.top = self
            .row_of(position)
            .min(self.rows.saturating_sub(self.page));
    }

    fn select(&mut self, side: Option<usize>) {
        if self.side != side {
            self.side = side;
            self.hit = None;
            self.search = None;
            self.top = 0;
            self.reindex();
        }
    }

    pub fn key(&mut self, code: KeyCode) -> Action {
        use KeyCode::*;
        match code {
            Esc | Backspace | Char('q') => return Action::Back,
            Char('/') => return Action::Find,
            Char('w' | 's') => return Action::Save,
            Char('n') => return self.repeat(false),
            Char('N') => return self.repeat(true),
            Char('x') => self.hex = !self.hex,
            Tab | Right | Char('d') => self.select(match self.side {
                None => Some(0),
                Some(0) => Some(1),
                _ => None,
            }),
            BackTab | Left => self.select(match self.side {
                None => Some(1),
                Some(1) => Some(0),
                _ => None,
            }),
            Char('0') => self.select(None),
            Char('1') => self.select(Some(0)),
            Char('2') => self.select(Some(1)),
            Up | Char('k') => self.top = self.top.saturating_sub(1),
            Down | Char('j') => self.top += 1,
            PageUp => self.top = self.top.saturating_sub(self.page),
            PageDown | Char(' ') => self.top += self.page,
            Home | Char('g') => self.top = 0,
            End | Char('G') => self.top = self.rows,
            _ => {}
        }
        self.top = self.top.min(self.rows.saturating_sub(self.page));
        Action::None
    }

    pub fn render(&mut self, f: &mut Frame, area: Rect) {
        if area.is_empty() {
            return;
        }
        f.render_widget(Clear, area);
        let width = usize::from(area.width);
        let height = usize::from(area.height);
        if width < 52 || height < 6 {
            line(
                f,
                area,
                0,
                "Stream: enlarge to 52x6 | Esc back",
                Color::Yellow,
            );
            return;
        }
        let digits = self.data.max_label.max(1).ilog10() as usize + 1;
        let stride = if self.hex { 3 } else { 1 };
        self.viewport((width - digits - 6) / stride, height - 5);
        let end = (self.top + self.page).min(self.rows);
        let start = self.top + usize::from(end > 0);
        let scope = self.side.map_or("Both", |s| SIDES[s]);
        let mode = if self.hex { "Hex" } else { "ASCII" };
        let label = if self.key.protocol == Protocol::Udp {
            "#frame"
        } else {
            "+offset"
        };
        let mut text = String::with_capacity(width);
        let _ = write!(
            text,
            "{} #{} | {scope} | {mode} | {start}-{end}/{} | {label}",
            self.key.protocol, self.session, self.rows
        );
        line(f, area, 0, &text, Color::White);
        for (side, endpoint) in [self.key.a, self.key.b].into_iter().enumerate() {
            text.clear();
            let partial = if self.data.partial[side] {
                " partial start"
            } else {
                ""
            };
            let _ = write!(text, "{} ", SIDES[side]);
            if self.data.skipped[side] > 0 {
                let _ = write!(text, "{} skipped, ", self.data.skipped[side]);
            }
            let _ = write!(
                text,
                "{} B, {} missing{partial} | {} {endpoint}",
                self.data.captured[side],
                self.data.missing[side],
                if side == 0 { 'A' } else { 'B' }
            );
            line(f, area, side + 1, &text, COLORS[side]);
        }
        if self.rows == 0 {
            line(
                f,
                area,
                3,
                "No payload in selected direction(s)",
                Color::DarkGray,
            );
        }
        for row in self.top..end {
            let pos = self.at_row(row);
            let run = &self.data.runs[pos.run];
            let y = 3 + row - self.top;
            text.clear();
            let (marker, number) = if self.key.protocol == Protocol::Udp {
                ('#', run.label)
            } else {
                ('+', run.label + pos.byte as u64)
            };
            let _ = write!(text, "{} {marker}{number:>digits$} ", SIDES[run.side]);
            if pos.byte == run.len {
                if run.gap > 0 {
                    let _ = write!(text, "[gap: {} missing bytes]", run.gap);
                } else {
                    text.push_str("[empty datagram]");
                }
                line(f, area, y, &text, Color::Yellow);
                continue;
            }
            let prefix = text.len();
            let limit = (pos.byte + self.columns).min(run.len);
            for b in self.data.bytes(run, pos.byte..limit) {
                if self.hex {
                    text.push(HEX[(b >> 4) as usize] as char);
                    text.push(HEX[(b & 15) as usize] as char);
                    text.push(' ');
                } else {
                    text.push(if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    });
                }
            }
            line(f, area, y, &text, COLORS[run.side]);
            if let (Some(hit), Some(pattern)) = (self.hit, &self.search) {
                let first = pos.byte.max(hit.byte);
                let last = limit.min(hit.byte + pattern.len());
                if pos.run == hit.run && first < last {
                    let x = prefix + (first - pos.byte) * stride;
                    let length = (last - first) * stride - usize::from(self.hex);
                    f.buffer_mut().set_style(
                        Rect::new(area.x + x as u16, area.y + y as u16, length as u16, 1),
                        Style::default()
                            .fg(Color::Black)
                            .bg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    );
                }
            }
        }
        line(f, area, height - 2, &self.save_description(), Color::Yellow);
        let keys = if width >= 76 {
            "Esc back  Tab dir  x ASCII/hex  / text|hex:  n/N next/prev  w save  Pg scroll"
        } else {
            "Esc back Tab dir x hex / text|hex: n/N w save Pg"
        };
        line(f, area, height - 1, keys, Color::White);
    }
}

fn line(f: &mut Frame, area: Rect, row: usize, text: &str, color: Color) {
    f.buffer_mut().set_stringn(
        area.x,
        area.y + row as u16,
        text,
        usize::from(area.width),
        Style::default().fg(color),
    );
}

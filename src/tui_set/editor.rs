use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Position, Rect},
    style::{Color, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Filter,
    Find,
    Goto,
    Export,
    Columns,
    Color,
    Profile,
    StreamFind,
    StreamSave,
    Clear,
}
impl Input {
    fn label(self) -> &'static str {
        match self {
            Self::Filter => "Display",
            Self::Find => "Find",
            Self::Goto => "Packet #",
            Self::Export => "Export",
            Self::Columns => "Columns",
            Self::Color => "Color",
            Self::Profile => "Save profile",
            Self::StreamFind => "Stream find",
            Self::StreamSave => "Save bytes",
            Self::Clear => "Clear",
        }
    }
    fn hint(self) -> &'static str {
        match self {
        Self::Filter=>"Up/Down history | tcp.port == 443 or dns | Ctrl+U clear | Enter apply | Esc cancel",
        Self::Find=>"Text, hex:de ad be ef, or filter:tcp and port 80 | Enter find | Esc cancel",
        Self::Goto=>"Enter a visible frame number | Esc cancel",
        Self::Export=>"New file: .pcapng / .pcap / .json / .csv | visible packets only | Esc cancel",
        Self::Columns=>"no,time,iface,proto,len,src,dst,info,caplen,direction,sport,dport,stream,rtt,dns_time,vlan,flags,seq,ack,linktype,expert",
        Self::Color=>"First match wins: red:tcp.analysis.retransmission | - clears rules | Esc cancel",
        Self::Profile=>"Save columns, colors, preview, display filter and history to a new JSON file",
        Self::StreamFind=>"Find text or hex:00 ff within contiguous bytes | Enter find | Esc cancel",
        Self::StreamSave=>"New path for reconstructed payload | gaps are not filled | Esc cancel",
        Self::Clear=>"Type yes to clear the live window, marks and statistics. Recordings remain intact.",
    }
    }
}

pub struct Editor {
    pub kind: Input,
    pub text: String,
    pub error: Option<String>,
    pub hint: Option<String>,
    cursor: usize,
    history: Option<usize>,
    draft: String,
}
impl Editor {
    pub fn new(kind: Input, text: String) -> Self {
        Self {
            kind,
            cursor: text.len(),
            text,
            error: None,
            hint: None,
            history: None,
            draft: String::new(),
        }
    }
    pub fn paste(&mut self, txt: &str) {
        let s: String = txt.chars().filter(|c| !c.is_control()).take(4096).collect();
        if self.text.len() + s.len() > 4096 {
            self.error = Some("Input is limited to 4096 bytes".into());
            return;
        }
        self.error = None;
        self.text.insert_str(self.cursor, &s);
        self.cursor += s.len();
    }
    pub fn key(&mut self, key: KeyEvent, history: &[String]) {
        self.error = None;
        let prev = || {
            self.text[..self.cursor]
                .char_indices()
                .next_back()
                .map_or(0, |p| p.0)
        };
        let next = || {
            self.cursor
                + self.text[self.cursor..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8)
        };
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if ctrl => {
                self.text.clear();
                self.cursor = 0;
                self.history = None;
            }
            KeyCode::Char(c) if !ctrl && !c.is_control() => {
                if self.text.len() + c.len_utf8() <= 4096 {
                    self.text.insert(self.cursor, c);
                    self.cursor += c.len_utf8();
                } else {
                    self.error = Some("Input is limited to 4096 bytes".into());
                }
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor = prev();
                self.text.remove(self.cursor);
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            KeyCode::Left => self.cursor = prev(),
            KeyCode::Right => self.cursor = next(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Up | KeyCode::Down if self.kind == Input::Filter && !history.is_empty() => {
                if key.code == KeyCode::Up {
                    if self.history.is_none() {
                        self.draft.clone_from(&self.text);
                    }
                    self.history = Some(self.history.map_or(0, |n| (n + 1).min(history.len() - 1)));
                } else if let Some(n) = self.history {
                    self.history = n.checked_sub(1);
                } else {
                    return;
                }
                self.text
                    .clone_from(self.history.map_or(&self.draft, |n| &history[n]));
                self.cursor = self.text.len();
            }
            _ => {}
        }
    }
    pub fn render(&self, f: &mut Frame, area: Rect) {
        if area.is_empty() {
            return;
        }
        let label = self.kind.label();
        let prefix = if area.width as usize > label.len() + 6 {
            format!("{label} > ")
        } else {
            ">".to_string()
        };
        let available = (area.width as usize).saturating_sub(prefix.len() + 1);
        let mut start = self.cursor;
        let mut width = 0;
        for (i, ch) in self.text[..self.cursor].char_indices().rev() {
            let w = ch.width().unwrap_or(0);
            if width + w > available {
                break;
            }
            start = i;
            width += w;
        }
        let cursor_x = (prefix.width() + width).min(area.width as usize - 1) as u16;
        let line = Line::from(vec![
            Span::styled(prefix, Style::default().fg(Color::Cyan).bold()),
            Span::raw(&self.text[start..]),
        ]);
        f.render_widget(
            Paragraph::new(line),
            Rect::new(area.x, area.y, area.width, 1),
        );
        f.set_cursor_position(Position::new(area.x + cursor_x, area.y));
        if area.height > 1 {
            let (help, fg) = match &self.error {
                Some(e) => (e.as_str(), Color::LightRed),
                None => (
                    self.hint.as_deref().unwrap_or(self.kind.hint()),
                    Color::Gray,
                ),
            };
            f.render_widget(
                Paragraph::new(help).style(Style::default().fg(fg)),
                Rect::new(area.x, area.y + 1, area.width, 1),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_edits_and_history_roundtrip_the_unsubmitted_draft() {
        let history = ["tcp or dns".into(), "arp".into()];
        let mut edit = Editor::new(Input::Filter, "한글a".into());
        for code in [
            KeyCode::Left,
            KeyCode::Backspace,
            KeyCode::Char('국'),
            KeyCode::Up,
            KeyCode::Up,
            KeyCode::Down,
        ] {
            edit.key(code.into(), &history);
        }
        assert_eq!(edit.text, "tcp or dns");
        edit.key(KeyCode::Down.into(), &history);
        assert_eq!(edit.text, "한국a");
    }
}

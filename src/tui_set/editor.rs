use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::{Position, Rect},
    style::{Color, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[cfg(test)]
use pktbite::profile::MAX_INPUT_BYTES;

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
            Self::Filter => {
                "Up/Down history | tcp.port == 443 or dns | Ctrl+U clear | Enter apply | Esc cancel"
            }
            Self::Find => {
                "Text, hex:de ad be ef, or filter:tcp and port 80 | Enter find | Esc cancel"
            }
            Self::Goto => "Enter a visible frame number | Esc cancel",
            Self::Export => {
                "New file: .pcapng / .pcap / .json / .csv | visible packets only | Esc cancel"
            }
            Self::Columns => {
                "name[:width] (3-256), e.g. no:10,time,proto,src:48,dst:48,info | Ctrl+U clear"
            }
            Self::Color => {
                "First match wins: red:tcp.analysis.retransmission | - clears rules | Esc cancel"
            }
            Self::Profile => {
                "Save columns, colors, preview, display filter and history to a new JSON file"
            }
            Self::StreamFind => {
                "Find text or hex:00 ff within contiguous bytes | Enter find | Esc cancel"
            }
            Self::StreamSave => {
                "New path for reconstructed payload | gaps are not filled | Esc cancel"
            }
            Self::Clear => {
                "Type yes to clear the live window, marks and statistics. Recordings remain intact."
            }
        }
    }
}

pub struct Editor {
    pub kind: Input,
    pub text: String,
    pub error: Option<String>,
    pub hint: Option<String>,
    rejected: bool,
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
            rejected: false,
            history: None,
            draft: String::new(),
        }
    }
    // A rejected insertion leaves the old draft intact. Enter must not submit
    // that draft by accident, even after cursor movement or another Enter.
    pub fn can_submit(&self) -> bool {
        !self.rejected
    }
    fn edited(&mut self) {
        self.rejected = false;
        self.error = None;
    }
    pub fn paste(&mut self, txt: &str) {
        if txt.is_empty() {
            return;
        }
        if let Err(e) = pktbite::profile::validate_input(txt, self.text.len()) {
            self.rejected = true;
            self.error = Some(e);
            return;
        }
        self.text.insert_str(self.cursor, txt);
        self.cursor += txt.len();
        self.edited();
    }
    pub fn key(&mut self, key: KeyEvent, history: &[String]) {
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
                if !self.text.is_empty() {
                    self.text.clear();
                    self.edited();
                }
                self.cursor = 0;
                self.history = None;
            }
            KeyCode::Char(c) if !ctrl && !c.is_control() => self.paste(c.encode_utf8(&mut [0; 4])),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor = prev();
                self.text.remove(self.cursor);
                self.edited();
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
                self.edited();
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
                    // A background filter pass can finish and deduplicate the
                    // history while this prompt is still open.
                    self.history = n.min(history.len() - 1).checked_sub(1);
                } else {
                    return;
                }
                let text = self.history.map_or(&self.draft, |n| &history[n]);
                if &self.text != text {
                    self.text.clone_from(text);
                    self.edited();
                }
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
    fn rejected_paste_preserves_draft_and_blocks_submission_until_edited() {
        let mut edit = Editor::new(Input::Clear, "yes".into());
        edit.key(KeyCode::Left.into(), &[]);
        for paste in [
            "a\nb",
            "a\rb",
            "a\tb",
            "a\0b",
            "a\u{1b}b",
            "a\u{2028}b",
            "a\u{2029}b",
        ] {
            edit.paste(paste);
            assert_eq!(edit.text, "yes");
            assert_eq!(edit.cursor, 2);
            assert!(!edit.can_submit());
        }
        edit.paste("");
        for code in [
            KeyCode::End,
            KeyCode::Delete,
            KeyCode::Enter,
            KeyCode::Enter,
        ] {
            edit.key(code.into(), &[]);
            assert!(!edit.can_submit());
            assert!(edit.error.as_deref().unwrap().contains("control"));
        }
        edit.key(KeyCode::Backspace.into(), &[]);
        assert!(edit.can_submit());
        assert_eq!(edit.text, "ye");
        assert!(edit.error.is_none());
    }

    #[test]
    fn paste_limit_counts_utf8_bytes_and_rejects_without_truncation() {
        let mut edit = Editor::new(Input::Find, String::new());
        edit.paste(&"x".repeat(MAX_INPUT_BYTES + 1));
        assert!(edit.text.is_empty());
        assert!(!edit.can_submit());
        assert!(edit.error.as_deref().unwrap().contains("4096"));
        edit.paste(&"x".repeat(MAX_INPUT_BYTES - 2));
        edit.paste("中");
        assert_eq!(edit.text.len(), MAX_INPUT_BYTES - 2);
        assert!(!edit.can_submit());
        edit.paste("é");
        assert_eq!(edit.text.len(), MAX_INPUT_BYTES);
        assert!(edit.text.ends_with('é'));
        assert!(edit.can_submit());
        assert!(edit.error.is_none());
    }
    #[test]
    fn down_restores_draft_when_filter_completion_collapses_history() {
        let history = ["tcp".into(), "tcp".into(), "tcp".into()];
        let mut edit = Editor::new(Input::Filter, "udp".into());
        for _ in 0..3 {
            edit.key(KeyCode::Up.into(), &history);
        }
        assert_eq!(edit.text, "tcp");
        edit.key(KeyCode::Down.into(), &history[..1]);
        assert_eq!(edit.text, "udp");
        edit.key(KeyCode::Up.into(), &history[..1]);
        assert_eq!(edit.text, "tcp");
    }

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

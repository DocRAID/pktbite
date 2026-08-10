//! htop-inspired TUI: meters, colored columns, adaptive panels, page navigation.

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::backend::Backend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::buffer::{CapturedPacket, PacketBuffer};
use crate::filter::DisplayFilter;
use crate::flow::FlowTable;
use crate::function::{self, CaptureEvent, PcapAutoWriter};
use crate::parse::{payload_ascii, Protocol};
use crate::pcap_io;

// ─── Theme (htop-like) ───────────────────────────────────────────────────────

const C_HEADER_BG: Color = Color::Rgb(32, 32, 32);
const C_METER_BG: Color = Color::Rgb(40, 40, 40);
const C_TITLE: Color = Color::Rgb(0, 200, 200);
const C_OK: Color = Color::Green;
const C_WARN: Color = Color::Yellow;
const C_BAD: Color = Color::Red;
const C_DIM: Color = Color::DarkGray;
const C_COL_HDR: Color = Color::Black;
const C_COL_HDR_BG: Color = Color::Rgb(0, 160, 160);
const C_SELECT_BG: Color = Color::Rgb(0, 80, 100);
const C_FOOTER_BG: Color = Color::Rgb(0, 120, 120);
const C_FOOTER_FG: Color = Color::Black;
const C_TCP: Color = Color::Cyan;
const C_UDP: Color = Color::Magenta;
const C_ICMP: Color = Color::Yellow;
const C_ARP: Color = Color::Green;
const C_OTHER: Color = Color::Gray;

// ─── State ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    List,
    Detail,
    FilterInput,
    Conversation,
    Stream,
    Help,
    Goto,
    Export,
}

pub struct AppState {
    pub device_name: String,
    pub capture_filter: String,
    pub buffer: PacketBuffer,
    pub flows: FlowTable,
    pub mode: Mode,
    pub list_state: ListState,
    pub flow_state: ListState,
    pub display_filter: DisplayFilter,
    pub filter_input: String,
    pub goto_input: String,
    pub export_input: String,
    pub status_msg: Option<String>,
    pub follow: bool,
    pub paused: bool,
    pub last_error: Option<String>,
    pub capture_stopped: bool,
    pub should_quit: bool,
    pub detail_scroll: u16,
    pub stream_scroll: u16,
    pub help_scroll: u16,
    pub flow_focus: Option<String>,
    pub offline: bool,
    pub packets_written: u64,
    /// Visible list rows (for PageUp/PageDown); updated every frame.
    pub visible_rows: usize,
    pub term_width: u16,
    /// Start index into filtered view for windowed list rendering.
    pub list_window_start: usize,
    /// Cached filtered buffer indices (invalidated when buffer/filter changes).
    filter_cache: Vec<usize>,
    filter_cache_gen: u64,
    filter_cache_key: u64,
}

impl AppState {
    pub fn new(
        device_name: String,
        buffer_capacity: usize,
        capture_filter: String,
        offline: bool,
    ) -> Self {
        Self {
            device_name,
            capture_filter,
            buffer: PacketBuffer::new(buffer_capacity),
            flows: FlowTable::default(),
            mode: Mode::List,
            list_state: ListState::default(),
            flow_state: ListState::default(),
            display_filter: DisplayFilter::parse(""),
            filter_input: String::new(),
            goto_input: String::new(),
            export_input: String::from("capture-export.pcap"),
            status_msg: None,
            follow: !offline,
            paused: false,
            last_error: None,
            capture_stopped: offline,
            should_quit: false,
            detail_scroll: 0,
            stream_scroll: 0,
            help_scroll: 0,
            flow_focus: None,
            offline,
            packets_written: 0,
            visible_rows: 10,
            term_width: 120,
            list_window_start: 0,
            filter_cache: Vec::new(),
            filter_cache_gen: u64::MAX,
            filter_cache_key: 0,
        }
    }

    fn filter_key(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        self.display_filter.raw().hash(&mut h);
        self.flow_focus.hash(&mut h);
        h.finish()
    }

    /// Refresh filter cache if buffer generation or filter changed.
    pub fn ensure_filter_cache(&mut self) {
        let gen = self.buffer.generation;
        let key = self.filter_key();
        if gen == self.filter_cache_gen && key == self.filter_cache_key {
            return;
        }
        self.filter_cache.clear();
        let no_filter = self.display_filter.is_empty() && self.flow_focus.is_none();
        if no_filter {
            self.filter_cache.extend(0..self.buffer.len());
        } else {
            for (i, p) in self.buffer.iter().enumerate() {
                if !self.display_filter.matches(p) {
                    continue;
                }
                if let Some(ref fk) = self.flow_focus {
                    if p.parsed.flow_key().as_ref() != Some(fk) {
                        continue;
                    }
                }
                self.filter_cache.push(i);
            }
        }
        self.filter_cache_gen = gen;
        self.filter_cache_key = key;
    }

    pub fn filtered_indices(&mut self) -> &[usize] {
        self.ensure_filter_cache();
        &self.filter_cache
    }

    pub fn filtered_len(&mut self) -> usize {
        self.ensure_filter_cache();
        self.filter_cache.len()
    }

    pub fn selected_packet(&mut self) -> Option<&CapturedPacket> {
        self.ensure_filter_cache();
        let sel = self.list_state.selected()?;
        let buf_idx = *self.filter_cache.get(sel)?;
        self.buffer.get(buf_idx)
    }

    pub fn invalidate_filter_cache(&mut self) {
        self.filter_cache_gen = u64::MAX;
    }
}

// ─── Adaptive layout ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct LayoutPlan {
    pub header_h: u16,
    pub footer_h: u16,
    pub list_ratio: u16,
    pub show_bottom_detail: bool,
    pub show_side_detail: bool,
    pub meter_h: u16,
}

/// Compute panel plan from terminal size (also used by `--testall`).
pub fn compute_layout(width: u16, height: u16) -> LayoutPlan {
    let h = height;
    let w = width;

    let footer_h = 1u16;
    let (header_h, meter_h) = if h < 14 {
        (2, 0)
    } else if h < 22 {
        (3, 1)
    } else {
        (4, 2)
    };

    // Wide + tall: side-by-side list | detail
    let show_side_detail = w >= 140 && h >= 24;
    // Tall but not ultra-wide: list on top, detail peek below
    let show_bottom_detail = !show_side_detail && h >= 28 && w >= 60;

    let list_ratio = if show_bottom_detail {
        55
    } else if show_side_detail {
        60
    } else {
        100
    };

    LayoutPlan {
        header_h,
        footer_h,
        list_ratio,
        show_bottom_detail,
        show_side_detail,
        meter_h,
    }
}

// ─── Navigation helpers (public for --testall) ───────────────────────────────

pub fn page_list(state: &mut AppState, dir: isize) {
    state.follow = false;
    let step = state.visible_rows.max(1) as isize;
    move_list(state, dir * step);
}

pub fn page_flow(state: &mut AppState, dir: isize) {
    let n = state.flows.len();
    let step = state.visible_rows.max(1) as isize;
    move_flow(state, dir * step, n);
}

fn move_list(state: &mut AppState, delta: isize) {
    let n = state.filtered_len();
    if n == 0 {
        state.list_state.select(None);
        return;
    }
    let cur = state.list_state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, (n as isize) - 1) as usize;
    state.list_state.select(Some(next));
}

fn move_flow(state: &mut AppState, delta: isize, n: usize) {
    if n == 0 {
        state.flow_state.select(None);
        return;
    }
    let cur = state.flow_state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, (n as isize) - 1) as usize;
    state.flow_state.select(Some(next));
}

// ─── Main loop ───────────────────────────────────────────────────────────────

pub fn run_app<B: Backend>(
    terminal: &mut Terminal<B>,
    state: &mut AppState,
    capture_rx: Option<&Receiver<CaptureEvent>>,
    channel_drops: Option<&AtomicU64>,
    auto_writer: &mut Option<PcapAutoWriter>,
    spill: &mut Option<crate::spill::SpillStore>,
) -> Result<(), B::Error>
where
    B::Error: From<std::io::Error>,
{
    let tick = Duration::from_millis(50);
    let dummy_drops = AtomicU64::new(0);

    loop {
        if let (Some(rx), drops) = (capture_rx, channel_drops.unwrap_or(&dummy_drops)) {
            if function::drain_capture_events(
                rx,
                drops,
                &mut state.buffer,
                &mut state.flows,
                &mut state.last_error,
                auto_writer,
                spill,
            ) {
                state.capture_stopped = true;
            }
            if let Some(w) = auto_writer.as_ref() {
                state.packets_written = w.count();
            }
            if let Some(store) = spill.as_ref() {
                if let Some(ref e) = store.last_error {
                    state.status_msg = Some(e.clone());
                }
            }
        }

        if state.mode == Mode::List && state.follow && !state.paused {
            let n = state.filtered_len();
            if n > 0 {
                state.list_state.select(Some(n - 1));
            }
        }

        terminal.draw(|f| ui(f, state, spill))?;

        if event::poll(tick)? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                handle_key(state, key.code, key.modifiers);
            }
        }

        if state.should_quit {
            break;
        }
    }

    Ok(())
}

fn handle_key(state: &mut AppState, code: KeyCode, mods: KeyModifiers) {
    if code == KeyCode::Char('c') && mods.contains(KeyModifiers::CONTROL) {
        state.should_quit = true;
        return;
    }

    match state.mode {
        Mode::FilterInput => handle_filter_input(state, code),
        Mode::Goto => handle_goto_input(state, code),
        Mode::Export => handle_export_input(state, code),
        Mode::Help => match code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') => state.mode = Mode::List,
            KeyCode::Down | KeyCode::Char('j') => {
                state.help_scroll = state.help_scroll.saturating_add(1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                state.help_scroll = state.help_scroll.saturating_sub(1);
            }
            KeyCode::PageDown => {
                state.help_scroll = state.help_scroll.saturating_add(state.visible_rows as u16);
            }
            KeyCode::PageUp => {
                state.help_scroll = state.help_scroll.saturating_sub(state.visible_rows as u16);
            }
            _ => {}
        },
        Mode::Detail => handle_detail(state, code),
        Mode::Stream => handle_stream(state, code),
        Mode::Conversation => handle_conversation(state, code),
        Mode::List => handle_list(state, code),
    }
}

fn handle_list(state: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Char('q') => state.should_quit = true,
        KeyCode::Esc => {
            if state.flow_focus.is_some() {
                state.flow_focus = None;
                state.invalidate_filter_cache();
                state.status_msg = Some("cleared flow focus".into());
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            state.follow = false;
            move_list(state, 1);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.follow = false;
            move_list(state, -1);
        }
        KeyCode::PageDown => page_list(state, 1),
        KeyCode::PageUp => page_list(state, -1),
        KeyCode::Home => {
            state.follow = false;
            if state.filtered_len() > 0 {
                state.list_state.select(Some(0));
            }
        }
        KeyCode::End => {
            state.follow = true;
            state.paused = false;
        }
        KeyCode::Enter => {
            if state.selected_packet().is_some() {
                state.detail_scroll = 0;
                state.mode = Mode::Detail;
            }
        }
        KeyCode::Char('f') => {
            state.follow = true;
            state.paused = false;
        }
        KeyCode::Char('p') => {
            state.paused = !state.paused;
            if state.paused {
                state.follow = false;
            }
            state.status_msg = Some(if state.paused {
                "paused (capture continues)".into()
            } else {
                "resumed".into()
            });
        }
        KeyCode::Char('/') => {
            state.filter_input = state.display_filter.raw().to_string();
            state.mode = Mode::FilterInput;
        }
        KeyCode::Char('t') => {
            state.mode = Mode::Conversation;
            if state.flow_state.selected().is_none() && state.flows.len() > 0 {
                state.flow_state.select(Some(0));
            }
        }
        KeyCode::Char('s') => {
            if state
                .selected_packet()
                .and_then(|p| p.parsed.flow_key())
                .is_some()
            {
                state.stream_scroll = 0;
                state.mode = Mode::Stream;
            } else {
                state.status_msg = Some("no flow for selected packet".into());
            }
        }
        KeyCode::Char('g') => {
            state.goto_input.clear();
            state.mode = Mode::Goto;
        }
        KeyCode::Char('e') => state.mode = Mode::Export,
        KeyCode::Char('c') => {
            state.buffer.clear();
            state.flows.clear();
            state.list_state.select(None);
            state.invalidate_filter_cache();
            state.status_msg = Some("memory buffer cleared (spill files kept)".into());
        }
        KeyCode::Char('?') => {
            state.help_scroll = 0;
            state.mode = Mode::Help;
        }
        KeyCode::Char('x') => {
            state.display_filter = DisplayFilter::parse("");
            state.filter_input.clear();
            state.invalidate_filter_cache();
            state.status_msg = Some("display filter cleared".into());
        }
        _ => {}
    }
}

fn handle_detail(state: &mut AppState, code: KeyCode) {
    let step = state.visible_rows.max(1) as u16;
    match code {
        KeyCode::Esc | KeyCode::Char('q') => state.mode = Mode::List,
        KeyCode::Down | KeyCode::Char('j') => {
            state.detail_scroll = state.detail_scroll.saturating_add(1);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.detail_scroll = state.detail_scroll.saturating_sub(1);
        }
        KeyCode::PageDown => {
            state.detail_scroll = state.detail_scroll.saturating_add(step);
        }
        KeyCode::PageUp => {
            state.detail_scroll = state.detail_scroll.saturating_sub(step);
        }
        KeyCode::Char('s') => {
            state.stream_scroll = 0;
            state.mode = Mode::Stream;
        }
        _ => {}
    }
}

fn handle_stream(state: &mut AppState, code: KeyCode) {
    let step = state.visible_rows.max(1) as u16;
    match code {
        KeyCode::Esc | KeyCode::Char('q') => state.mode = Mode::List,
        KeyCode::Down | KeyCode::Char('j') => {
            state.stream_scroll = state.stream_scroll.saturating_add(1);
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.stream_scroll = state.stream_scroll.saturating_sub(1);
        }
        KeyCode::PageDown => {
            state.stream_scroll = state.stream_scroll.saturating_add(step);
        }
        KeyCode::PageUp => {
            state.stream_scroll = state.stream_scroll.saturating_sub(step);
        }
        _ => {}
    }
}

fn handle_conversation(state: &mut AppState, code: KeyCode) {
    let n = state.flows.len();
    match code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('t') => state.mode = Mode::List,
        KeyCode::Down | KeyCode::Char('j') => move_flow(state, 1, n),
        KeyCode::Up | KeyCode::Char('k') => move_flow(state, -1, n),
        KeyCode::PageDown => page_flow(state, 1),
        KeyCode::PageUp => page_flow(state, -1),
        KeyCode::Enter => {
            let key = {
                let ranked = state.flows.ranked();
                state
                    .flow_state
                    .selected()
                    .and_then(|sel| ranked.get(sel).map(|f| f.key.clone()))
            };
            if let Some(key) = key {
                state.status_msg = Some(format!("focused flow: {key}"));
                state.flow_focus = Some(key);
                state.invalidate_filter_cache();
                state.mode = Mode::List;
                state.follow = false;
                state.list_state.select(Some(0));
            }
        }
        _ => {}
    }
}

fn handle_filter_input(state: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Esc => state.mode = Mode::List,
        KeyCode::Enter => {
            let f = DisplayFilter::parse(&state.filter_input);
            if let Some(ref e) = f.error {
                state.status_msg = Some(format!("filter error: {e}"));
            } else {
                state.status_msg = Some(if f.is_empty() {
                    "display filter: (none)".into()
                } else {
                    format!("display filter: {}", f.raw())
                });
            }
            state.display_filter = f;
            state.invalidate_filter_cache();
            state.mode = Mode::List;
            state.follow = false;
            state.list_state.select(None);
        }
        KeyCode::Backspace => {
            state.filter_input.pop();
        }
        KeyCode::Char(c) => state.filter_input.push(c),
        _ => {}
    }
}

fn handle_goto_input(state: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Esc => state.mode = Mode::List,
        KeyCode::Enter => {
            if let Ok(target) = state.goto_input.parse::<u64>() {
                state.ensure_filter_cache();
                if let Some(pos) = state
                    .filter_cache
                    .iter()
                    .position(|&i| state.buffer.get(i).map(|p| p.seq) == Some(target))
                {
                    state.list_state.select(Some(pos));
                    state.follow = false;
                    state.status_msg = Some(format!("jumped to #{target}"));
                } else {
                    state.status_msg = Some(format!("packet #{target} not in filtered view"));
                }
            } else {
                state.status_msg = Some("invalid packet number".into());
            }
            state.mode = Mode::List;
        }
        KeyCode::Backspace => {
            state.goto_input.pop();
        }
        KeyCode::Char(c) if c.is_ascii_digit() => state.goto_input.push(c),
        _ => {}
    }
}

fn handle_export_input(state: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Esc => state.mode = Mode::List,
        KeyCode::Enter => {
            let path = PathBuf::from(state.export_input.trim());
            state.ensure_filter_cache();
            let packets: Vec<&CapturedPacket> = state
                .filter_cache
                .iter()
                .filter_map(|&i| state.buffer.get(i))
                .collect();
            match pcap_io::write_pcap(&path, &packets) {
                Ok(n) => {
                    state.status_msg = Some(format!("exported {n} packets → {}", path.display()));
                }
                Err(e) => state.status_msg = Some(format!("export failed: {e}")),
            }
            state.mode = Mode::List;
        }
        KeyCode::Backspace => {
            state.export_input.pop();
        }
        KeyCode::Char(c) => state.export_input.push(c),
        _ => {}
    }
}

// ─── Drawing ─────────────────────────────────────────────────────────────────

fn ui(f: &mut Frame, state: &mut AppState, spill: &Option<crate::spill::SpillStore>) {
    let area = f.area();
    state.term_width = area.width;
    let plan = compute_layout(area.width, area.height);

    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(plan.header_h),
            Constraint::Min(3),
            Constraint::Length(plan.footer_h),
        ])
        .split(area);

    draw_header(f, vert[0], state, &plan, spill);

    let main = vert[1];
    match state.mode {
        Mode::List | Mode::FilterInput | Mode::Goto | Mode::Export => {
            draw_list_workspace(f, main, state, &plan);
        }
        Mode::Detail => {
            state.visible_rows = main.height.saturating_sub(2).max(1) as usize;
            draw_detail(f, main, state);
        }
        Mode::Stream => {
            state.visible_rows = main.height.saturating_sub(2).max(1) as usize;
            draw_stream(f, main, state);
        }
        Mode::Conversation => {
            state.visible_rows = main.height.saturating_sub(2).max(1) as usize;
            draw_conversations(f, main, state);
        }
        Mode::Help => {
            state.visible_rows = main.height.saturating_sub(2).max(1) as usize;
            draw_help_full(f, main, state);
        }
    }

    draw_footer(f, vert[2], state);

    match state.mode {
        Mode::FilterInput => {
            draw_input_modal(f, "Display filter", &state.filter_input, "tcp | host 1.2.3.4 | port 443")
        }
        Mode::Goto => draw_input_modal(f, "Go to packet #", &state.goto_input, "e.g. 42"),
        Mode::Export => draw_input_modal(
            f,
            "Export filtered → pcap",
            &state.export_input,
            "path/to/file.pcap",
        ),
        _ => {}
    }
}

fn draw_header(
    f: &mut Frame,
    area: Rect,
    state: &mut AppState,
    plan: &LayoutPlan,
    spill: &Option<crate::spill::SpillStore>,
) {
    if area.height == 0 {
        return;
    }

    let fill = state.buffer.fill_ratio();
    let fill_pct = (fill * 100.0) as u16;
    let live = if state.offline {
        "OFFLINE"
    } else if state.capture_stopped {
        "STOPPED"
    } else if state.paused {
        "PAUSED"
    } else {
        "LIVE"
    };
    let live_color = match live {
        "LIVE" => C_OK,
        "PAUSED" => C_WARN,
        "OFFLINE" => Color::Blue,
        _ => C_BAD,
    };
    let mode = match state.mode {
        Mode::List => "List",
        Mode::Detail => "Detail",
        Mode::FilterInput => "Filter",
        Mode::Conversation => "Flows",
        Mode::Stream => "Stream",
        Mode::Help => "Help",
        Mode::Goto => "Goto",
        Mode::Export => "Export",
    };

    // Row 0: title + status badges (htop-like top line)
    let title = Line::from(vec![
        Span::styled(
            " packet-tool ",
            Style::default()
                .fg(C_FOOTER_FG)
                .bg(C_TITLE)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {} ", state.device_name),
            Style::default().fg(Color::White).bg(C_HEADER_BG),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {live} "),
            Style::default()
                .fg(Color::Black)
                .bg(live_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {mode} "),
            Style::default().fg(Color::White).bg(Color::Rgb(60, 60, 90)),
        ),
        Span::raw(" "),
        Span::styled(
            if state.follow { " FOLLOW " } else { " MANUAL " },
            Style::default().fg(Color::Black).bg(if state.follow {
                C_OK
            } else {
                C_DIM
            }),
        ),
    ]);

    let view_n = state.filtered_len();
    let spill_txt = spill
        .as_ref()
        .map(|s| s.status_line())
        .unwrap_or_else(|| "spill:off".into());
    let stats = Line::from(vec![
        Span::styled(" pkts ", Style::default().fg(C_DIM)),
        Span::styled(
            format!("{}", state.buffer.total_received),
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  view ", Style::default().fg(C_DIM)),
        Span::styled(format!("{view_n}"), Style::default().fg(Color::White)),
        Span::styled("  mem ", Style::default().fg(C_DIM)),
        Span::styled(
            format!("{}/{}", state.buffer.len(), state.buffer.capacity()),
            Style::default().fg(Color::White),
        ),
        Span::styled("  spill ", Style::default().fg(C_DIM)),
        Span::styled(
            format!("{}", state.buffer.spilled),
            Style::default().fg(if state.buffer.spilled > 0 {
                C_WARN
            } else {
                C_OK
            }),
        ),
        Span::styled("  drop ", Style::default().fg(C_DIM)),
        Span::styled(
            format!(
                "ch:{}",
                state.buffer.dropped_channel
            ),
            Style::default().fg(if state.buffer.dropped_channel > 0 {
                C_WARN
            } else {
                C_OK
            }),
        ),
        Span::styled(
            format!("  {spill_txt}"),
            Style::default().fg(C_DIM),
        ),
        Span::styled(
            format!(
                "  cap:{}",
                if state.capture_filter.is_empty() {
                    "—"
                } else {
                    &state.capture_filter
                }
            ),
            Style::default().fg(C_DIM),
        ),
    ]);

    let chunks = if plan.meter_h > 0 && area.height >= 3 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(area)
    } else if area.height >= 2 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(1)])
            .split(area)
    };

    f.render_widget(
        Paragraph::new(title).style(Style::default().bg(C_HEADER_BG)),
        chunks[0],
    );

    if chunks.len() >= 2 {
        let msg = if let Some(ref e) = state.last_error {
            Line::from(Span::styled(
                format!(" ERR: {e}"),
                Style::default().fg(C_BAD).bg(C_HEADER_BG),
            ))
        } else if let Some(ref m) = state.status_msg {
            Line::from(Span::styled(
                format!(" {m}"),
                Style::default().fg(C_WARN).bg(C_HEADER_BG),
            ))
        } else if let Some(ref focus) = state.flow_focus {
            Line::from(Span::styled(
                format!(" focus: {focus}"),
                Style::default().fg(Color::Magenta).bg(C_HEADER_BG),
            ))
        } else {
            stats
        };
        f.render_widget(
            Paragraph::new(msg).style(Style::default().bg(C_HEADER_BG)),
            chunks[1],
        );
    }

    if chunks.len() >= 3 && plan.meter_h > 0 {
        let meter_area = chunks[2];
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(40),
                Constraint::Percentage(30),
                Constraint::Percentage(30),
            ])
            .split(meter_area);

        let buf_color = if fill_pct > 90 {
            C_BAD
        } else if fill_pct > 70 {
            C_WARN
        } else {
            C_OK
        };
        let gauge = Gauge::default()
            .block(Block::default().style(Style::default().bg(C_METER_BG)))
            .gauge_style(Style::default().fg(buf_color).bg(C_METER_BG))
            .percent(fill_pct.min(100))
            .label(format!(
                "Buf {}/{} ({}%)",
                state.buffer.len(),
                state.buffer.capacity(),
                fill_pct
            ));
        f.render_widget(gauge, cols[0]);

        let drop_ratio = {
            let t = state.buffer.total_received.max(1);
            let d = state.buffer.dropped_oldest + state.buffer.dropped_channel;
            ((d as f64 / t as f64) * 100.0).min(100.0) as u16
        };
        let drop_g = Gauge::default()
            .block(Block::default().style(Style::default().bg(C_METER_BG)))
            .gauge_style(Style::default().fg(C_WARN).bg(C_METER_BG))
            .percent(drop_ratio)
            .label(format!(
                "Drops old={} chan={}",
                state.buffer.dropped_oldest, state.buffer.dropped_channel
            ));
        f.render_widget(drop_g, cols[1]);

        let flow_pct = ((state.flows.len() as f64 / 500.0) * 100.0).min(100.0) as u16;
        let flow_g = Gauge::default()
            .block(Block::default().style(Style::default().bg(C_METER_BG)))
            .gauge_style(Style::default().fg(Color::Cyan).bg(C_METER_BG))
            .percent(flow_pct)
            .label(format!("Flows {}", state.flows.len()));
        f.render_widget(flow_g, cols[2]);
    }
}

fn draw_list_workspace(f: &mut Frame, area: Rect, state: &mut AppState, plan: &LayoutPlan) {
    if plan.show_side_detail {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(plan.list_ratio),
                Constraint::Percentage(100 - plan.list_ratio),
            ])
            .split(area);
        draw_packet_list(f, cols[0], state);
        draw_detail_preview(f, cols[1], state);
    } else if plan.show_bottom_detail {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(plan.list_ratio),
                Constraint::Percentage(100 - plan.list_ratio),
            ])
            .split(area);
        draw_packet_list(f, rows[0], state);
        draw_detail_preview(f, rows[1], state);
    } else {
        draw_packet_list(f, area, state);
    }
}

fn proto_color(p: Protocol) -> Color {
    match p {
        Protocol::Tcp => C_TCP,
        Protocol::Udp => C_UDP,
        Protocol::Icmp | Protocol::Icmpv6 => C_ICMP,
        Protocol::Arp => C_ARP,
        _ => C_OTHER,
    }
}

fn draw_packet_list(f: &mut Frame, area: Rect, state: &mut AppState) {
    // header row + list
    let body = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);

    let hdr = CapturedPacket::column_header(area.width);
    f.render_widget(
        Paragraph::new(hdr).style(
            Style::default()
                .fg(C_COL_HDR)
                .bg(C_COL_HDR_BG)
                .add_modifier(Modifier::BOLD),
        ),
        body[0],
    );

    let height = body[1].height.max(1) as usize;
    state.visible_rows = height;

    // Windowed rendering: only build ListItems for the visible viewport.
    // This keeps the UI responsive when the ring buffer is large.
    state.ensure_filter_cache();
    let total = state.filter_cache.len();
    let abs_sel = state
        .list_state
        .selected()
        .unwrap_or(0)
        .min(total.saturating_sub(1));

    if total == 0 {
        state.list_state.select(None);
        state.list_window_start = 0;
    } else {
        if state.list_state.selected().is_none() {
            state.list_state.select(Some(0));
        }
        if abs_sel < state.list_window_start {
            state.list_window_start = abs_sel;
        }
        if abs_sel >= state.list_window_start + height {
            state.list_window_start = abs_sel + 1 - height;
        }
        // Clamp window start
        let max_start = total.saturating_sub(height);
        if state.list_window_start > max_start {
            state.list_window_start = max_start;
        }
    }

    let start = state.list_window_start.min(total);
    let end = (start + height).min(total);
    let w = area.width;

    let items: Vec<ListItem> = state.filter_cache[start..end]
        .iter()
        .filter_map(|&i| state.buffer.get(i))
        .map(|p| {
            let line = p.summary_line_for_width(w);
            let color = proto_color(p.parsed.protocol);
            ListItem::new(Line::from(Span::styled(line, Style::default().fg(color))))
        })
        .collect();

    let rel_sel = if total == 0 {
        None
    } else {
        Some(abs_sel.saturating_sub(start))
    };
    let mut window_state = ListState::default();
    window_state.select(rel_sel);

    let title = if state.flow_focus.is_some() {
        format!(" Packets (flow)  {start}–{end}/{total} ")
    } else {
        format!(" Packets  {start}–{end}/{total} ")
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::LEFT | Borders::RIGHT | Borders::BOTTOM)
                .border_style(Style::default().fg(C_DIM))
                .title(Span::styled(title, Style::default().fg(C_TITLE))),
        )
        .highlight_style(
            Style::default()
                .bg(C_SELECT_BG)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▌");

    f.render_stateful_widget(list, body[1], &mut window_state);
}

fn draw_detail_preview(f: &mut Frame, area: Rect, state: &mut AppState) {
    let text = state
        .selected_packet()
        .map(|p| {
            let mut s = String::new();
            s.push_str(&format!("#{}  {}  {}\n", p.seq, p.parsed.protocol, p.iface));
            s.push_str(&format!(
                "{}  →  {}\n",
                p.parsed.src_display(),
                p.parsed.dst_display()
            ));
            s.push_str(&format!("{}\n", p.parsed.info));
            if !p.parsed.tcp_hints.is_empty() {
                s.push_str(&format!("hints: {}\n", p.parsed.tcp_hints.join(", ")));
            }
            if let Some(key) = p.parsed.flow_key() {
                s.push_str(&format!("flow: {key}\n"));
            }
            s.push_str("\n[Enter] full detail   [s] stream\n");
            s
        })
        .unwrap_or_else(|| " No packet selected ".into());

    f.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(C_DIM))
                    .title(Span::styled(" Preview ", Style::default().fg(C_TITLE))),
            )
            .wrap(Wrap { trim: false })
            .style(Style::default().fg(Color::Gray)),
        area,
    );
}

fn draw_detail(f: &mut Frame, area: Rect, state: &mut AppState) {
    let text = state
        .selected_packet()
        .map(|p| p.detail_text())
        .unwrap_or_else(|| "no packet selected".into());
    f.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(C_DIM))
                    .title(Span::styled(" Detail ", Style::default().fg(C_TITLE))),
            )
            .scroll((state.detail_scroll, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_stream(f: &mut Frame, area: Rect, state: &mut AppState) {
    let key = {
        let Some(sel) = state.selected_packet() else {
            f.render_widget(
                Paragraph::new("no packet").block(Block::default().borders(Borders::ALL)),
                area,
            );
            return;
        };
        let Some(key) = sel.parsed.flow_key() else {
            f.render_widget(
                Paragraph::new("no IP flow").block(Block::default().borders(Borders::ALL)),
                area,
            );
            return;
        };
        key
    };

    let mut body = format!("Stream  {key}\n{}\n", "─".repeat(40));
    for pkt in state.buffer.iter() {
        if pkt.parsed.flow_key().as_ref() != Some(&key) {
            continue;
        }
        body.push_str(&format!(
            "#{:<6} {} → {}\n",
            pkt.seq,
            pkt.parsed.src_display(),
            pkt.parsed.dst_display()
        ));
        if let Some(off) = pkt.parsed.payload_offset {
            let ascii = payload_ascii(&pkt.data, off, 2048);
            if !ascii.is_empty() {
                body.push_str(&ascii);
                if !ascii.ends_with('\n') {
                    body.push('\n');
                }
            }
        }
        body.push('\n');
    }

    f.render_widget(
        Paragraph::new(body)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(Span::styled(" Stream follow ", Style::default().fg(C_TITLE))),
            )
            .scroll((state.stream_scroll, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_conversations(f: &mut Frame, area: Rect, state: &mut AppState) {
    let ranked = state.flows.ranked();
    let items: Vec<ListItem> = ranked
        .iter()
        .map(|flow| {
            let line = format!(
                "{:>10} B  {:>7} pkts  {:<6}  {:<4}S {:<4}F {:<4}R  {}",
                flow.bytes,
                flow.packets,
                flow.protocol,
                flow.tcp_syn,
                flow.tcp_fin,
                flow.tcp_rst,
                flow.key
            );
            ListItem::new(Line::from(Span::styled(
                line,
                Style::default().fg(proto_color(flow.protocol)),
            )))
        })
        .collect();

    let hdr = Paragraph::new(format!(
        "{:>10}  {:>7}  {:<6}  {}  {}",
        "BYTES", "PKTS", "PROTO", "S/F/R", "CONVERSATION"
    ))
    .style(
        Style::default()
            .fg(C_COL_HDR)
            .bg(C_COL_HDR_BG)
            .add_modifier(Modifier::BOLD),
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);
    f.render_widget(hdr, chunks[0]);

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::LEFT | Borders::RIGHT | Borders::BOTTOM)
                .title(Span::styled(
                    " Conversations  (Enter = focus) ",
                    Style::default().fg(C_TITLE),
                )),
        )
        .highlight_style(
            Style::default()
                .bg(C_SELECT_BG)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▌");

    f.render_stateful_widget(list, chunks[1], &mut state.flow_state);
}

fn draw_help_full(f: &mut Frame, area: Rect, state: &AppState) {
    let text = "\
packet-tool — htop-style live packet console

NAVIGATION
  j/k  ↑↓          move one line
  PgDn / PgUp      page through list / flows / scroll views
  Home             jump to first packet
  End / f          follow live (auto-scroll)
  Enter            packet detail
  Esc              back / clear flow focus

VIEWS
  t                conversations (flows)
  s                follow TCP/UDP stream
  ?                this help

FILTERS
  /                display filter (UI)
  x                clear display filter
  Capture filter is BPF (startup / --filter)

OTHER
  p                pause UI (capture continues)
  g                go to packet #
  e                export filtered packets → pcap
  c                clear buffer
  q / Ctrl+C       quit

DISPLAY FILTER (AND)
  tcp udp icmp arp host 1.2.3.4 port 443 src … dst …

LAYOUT
  Wide terminals: list | preview side-by-side
  Tall terminals: list above preview
  Small terminals: list only, compact columns
";
    f.render_widget(
        Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(Span::styled(" Help ", Style::default().fg(C_TITLE))),
            )
            .scroll((state.help_scroll, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_footer(f: &mut Frame, area: Rect, state: &AppState) {
    // htop-style single-line function bar
    let keys = match state.mode {
        Mode::List => {
            " PgUp/PgDn page  j/k move  Enter detail  f follow  p pause  / filter  t flows  s stream  g goto  e export  ? help  q quit "
        }
        Mode::Detail => " PgUp/PgDn scroll  j/k line  s stream  Esc back ",
        Mode::Stream => " PgUp/PgDn scroll  j/k line  Esc back ",
        Mode::Conversation => " PgUp/PgDn page  j/k move  Enter focus  t/Esc back ",
        Mode::FilterInput | Mode::Goto | Mode::Export => " Enter ok  Esc cancel ",
        Mode::Help => " PgUp/PgDn  Esc close ",
    };
    f.render_widget(
        Paragraph::new(keys).style(
            Style::default()
                .fg(C_FOOTER_FG)
                .bg(C_FOOTER_BG)
                .add_modifier(Modifier::BOLD),
        ),
        area,
    );
}

fn draw_input_modal(f: &mut Frame, title: &str, value: &str, hint: &str) {
    let area = centered_rect(70, 5, f.area());
    f.render_widget(Clear, area);
    let text = format!(" {value}▌\n ({hint})");
    f.render_widget(
        Paragraph::new(text).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(C_WARN))
                .title(Span::styled(
                    format!(" {title} "),
                    Style::default().fg(C_WARN).add_modifier(Modifier::BOLD),
                ))
                .style(Style::default().bg(Color::Rgb(20, 20, 30))),
        ),
        area,
    );
}

fn centered_rect(percent_x: u16, height: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(35),
            Constraint::Length(height),
            Constraint::Percentage(35),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}



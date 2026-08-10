use std::sync::atomic::AtomicU64;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::backend::Backend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};
use ratatui::{Frame, Terminal};

use crate::buffer::PacketBuffer;
use crate::function::{self, CaptureEvent};

#[allow(dead_code)] // Stage 2+ modes
pub enum Mode {
    List,
    Detail,
    Filter,
}

#[allow(dead_code)] // Stage 3+ filters
pub enum FilterOption {
    All,
    Source,
    Destination,
    Protocol,
}

pub struct AppState {
    pub device_name: String,
    pub buffer: PacketBuffer,
    #[allow(dead_code)]
    pub mode: Mode,
    pub list_state: ListState,
    #[allow(dead_code)]
    pub filter_option: FilterOption,
    #[allow(dead_code)]
    pub filter_query: String,
    #[allow(dead_code)]
    pub filter_list: Vec<String>,
    pub follow: bool,
    pub last_error: Option<String>,
    pub capture_stopped: bool,
    pub should_quit: bool,
}

impl AppState {
    pub fn new(device_name: String, buffer_capacity: usize) -> Self {
        Self {
            device_name,
            buffer: PacketBuffer::new(buffer_capacity),
            mode: Mode::List,
            list_state: ListState::default(),
            filter_option: FilterOption::All,
            filter_query: String::new(),
            filter_list: Vec::new(),
            follow: true,
            last_error: None,
            capture_stopped: false,
            should_quit: false,
        }
    }
}

/// Run the TUI until the user quits. Drains capture events every frame.
pub fn run_app<B: Backend>(
    terminal: &mut Terminal<B>,
    state: &mut AppState,
    capture_rx: &Receiver<CaptureEvent>,
    channel_drops: &AtomicU64,
) -> Result<(), B::Error>
where
    B::Error: From<std::io::Error>,
{
    let tick = Duration::from_millis(50);

    loop {
        // Never block the UI on capture: non-blocking drain every tick.
        if function::drain_capture_events(
            capture_rx,
            channel_drops,
            &mut state.buffer,
            &mut state.last_error,
        ) {
            state.capture_stopped = true;
        }

        if state.follow && !state.buffer.is_empty() {
            let last = state.buffer.len().saturating_sub(1);
            state.list_state.select(Some(last));
        }

        terminal.draw(|f| ui(f, state))?;

        if event::poll(tick)? {
            if let Event::Key(key) = event::read()? {
                // Crossterm 0.27+ may emit Press and Release; handle Press only.
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        state.should_quit = true;
                    }
                    KeyCode::Char('c')
                        if key
                            .modifiers
                            .contains(crossterm::event::KeyModifiers::CONTROL) =>
                    {
                        state.should_quit = true;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        state.follow = false;
                        move_selection(state, 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        state.follow = false;
                        move_selection(state, -1);
                    }
                    KeyCode::Char('f') | KeyCode::End => {
                        state.follow = true;
                    }
                    KeyCode::Char('c') => {
                        state.buffer.clear();
                        state.list_state.select(None);
                    }
                    _ => {}
                }
            }
        }

        if state.should_quit {
            break;
        }
    }

    Ok(())
}

fn move_selection(state: &mut AppState, delta: isize) {
    let len = state.buffer.len();
    if len == 0 {
        state.list_state.select(None);
        return;
    }
    let current = state.list_state.selected().unwrap_or(0) as isize;
    let next = (current + delta).clamp(0, (len as isize) - 1) as usize;
    state.list_state.select(Some(next));
}

fn ui(f: &mut Frame, state: &mut AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(f.area());

    draw_status(f, chunks[0], state);
    draw_packet_list(f, chunks[1], state);
    draw_help(f, chunks[2], state);
}

fn draw_status(f: &mut Frame, area: Rect, state: &AppState) {
    let fill_pct = (state.buffer.fill_ratio() * 100.0).round() as u64;
    let follow = if state.follow { "ON" } else { "OFF" };
    let cap = if state.capture_stopped {
        "STOPPED"
    } else {
        "LIVE"
    };

    let line = Line::from(vec![
        Span::styled(
            format!(" {}", state.device_name),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  [{cap}]")),
        Span::raw(format!(
            "  pkts:{}  buf:{}/{} ({}%)  drop_old:{}  drop_chan:{}  follow:{}",
            state.buffer.total_received,
            state.buffer.len(),
            state.buffer.capacity(),
            fill_pct,
            state.buffer.dropped_oldest,
            state.buffer.dropped_channel,
            follow
        )),
    ]);

    let mut block = Block::default()
        .borders(Borders::ALL)
        .title(" packet-tool ");

    if state.last_error.is_some() {
        block = block.border_style(Style::default().fg(Color::Red));
    }

    let mut text = vec![line];
    if let Some(err) = &state.last_error {
        text.push(Line::from(Span::styled(
            format!(" error: {err}"),
            Style::default().fg(Color::Red),
        )));
    }

    f.render_widget(Paragraph::new(text).block(block), area);
}

fn draw_packet_list(f: &mut Frame, area: Rect, state: &mut AppState) {
    let items: Vec<ListItem> = state
        .buffer
        .iter()
        .map(|p| ListItem::new(p.summary_line()))
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" packets (live ring buffer) "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    f.render_stateful_widget(list, area, &mut state.list_state);
}

fn draw_help(f: &mut Frame, area: Rect, _state: &AppState) {
    let help = Paragraph::new(" q/Ctrl+C quit   j/k or ↑↓ move   f/End follow live   c clear buffer ")
        .block(Block::default().borders(Borders::ALL).title(" keys "));
    f.render_widget(help, area);
}

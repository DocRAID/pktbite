use std::{env, error::Error, io, process};

use crossterm::{
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

mod buffer;
mod function;
mod tui_set;

use buffer::DEFAULT_BUFFER_CAPACITY;
use tui_set::AppState;

fn print_usage(program: &str) {
    eprintln!(
        "Usage: {program} [OPTIONS]\n\n\
         Options:\n\
         \x20 --buffer-size <N>   Ring buffer capacity in packets (default: {DEFAULT_BUFFER_CAPACITY})\n\
         \x20 -h, --help          Show this help\n"
    );
}

fn parse_args() -> Result<usize, String> {
    let mut buffer_size = DEFAULT_BUFFER_CAPACITY;
    let mut args = env::args().skip(1);
    let program = env::args()
        .next()
        .unwrap_or_else(|| "packet-tool".into());

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage(&program);
                process::exit(0);
            }
            "--buffer-size" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --buffer-size".to_string())?;
                buffer_size = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --buffer-size: {value}"))?;
                if buffer_size == 0 {
                    return Err("--buffer-size must be >= 1".into());
                }
            }
            other if other.starts_with("--buffer-size=") => {
                let value = &other["--buffer-size=".len()..];
                buffer_size = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --buffer-size: {value}"))?;
                if buffer_size == 0 {
                    return Err("--buffer-size must be >= 1".into());
                }
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(buffer_size)
}

fn main() -> Result<(), Box<dyn Error>> {
    let buffer_size = match parse_args() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("error: {e}");
            print_usage(&env::args().next().unwrap_or_else(|| "packet-tool".into()));
            process::exit(2);
        }
    };

    function::check_root()?;

    // Device selection happens before the alternate screen so dialoguer works normally.
    let device = function::device_select();
    let device_name = device.name.clone();

    let capture = function::start_capture(device).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("failed to start capture: {e}"))
    })?;

    // TUI starts immediately; capture runs on a background thread.
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = AppState::new(device_name, buffer_size);
    let result = tui_set::run_app(
        &mut terminal,
        &mut state,
        &capture.rx,
        &capture.channel_drops,
    );

    // Always restore the terminal before shutdown messages.
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    // Stop capture thread cleanly.
    capture.shutdown();

    if let Err(e) = result {
        eprintln!("tui error: {e}");
        process::exit(1);
    }

    eprintln!(
        "session end: received={} buffered_at_exit={} drop_old={} drop_chan={}",
        state.buffer.total_received,
        state.buffer.len(),
        state.buffer.dropped_oldest,
        state.buffer.dropped_channel
    );

    Ok(())
}

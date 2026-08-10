use std::{env, error::Error, io, path::PathBuf, process};

use crossterm::{
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

mod buffer;
mod filter;
mod flow;
mod function;
mod parse;
mod pcap_io;
mod spill;
mod testall;
mod tui_set;

use buffer::DEFAULT_BUFFER_CAPACITY;
use function::PcapAutoWriter;
use tui_set::AppState;

#[derive(Debug, Default)]
struct Args {
    buffer_size: usize,
    ifaces: Vec<String>,
    filter: Option<String>,
    read: Option<PathBuf>,
    write: Option<PathBuf>,
    list_devices: bool,
    skip_filter_prompt: bool,
    multi: bool,
    testall: bool,
}

fn print_usage(program: &str) {
    eprintln!(
        "\
packet-tool — fast terminal packet console

Usage:
  {program} [OPTIONS]

Live capture (requires root):
  {program}
  {program} --iface eth0
  {program} --iface eth0 --iface eth1 --filter \"port 53\"
  {program} --write out.pcap --buffer-size 5000

Offline:
  {program} --read capture.pcap

Options:
  --iface <name>         Capture on interface (repeatable for multi-iface)
  --multi                Interactive multi-select interfaces
  --filter <BPF>         Capture filter (BPF). Skips preset menu
  --no-filter-prompt     Start with no capture filter (all traffic)
  --buffer-size <N>      Ring buffer capacity (default: {DEFAULT_BUFFER_CAPACITY})
  --read <file.pcap>     Open pcap offline (no root)
  --write <file.pcap>    Continuously write live capture to pcap
  --list-devices         List interfaces and exit
  -h, --help             Show help
"
    );
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        buffer_size: DEFAULT_BUFFER_CAPACITY,
        ..Args::default()
    };
    let mut argv = env::args().skip(1);
    let program = env::args().next().unwrap_or_else(|| "packet-tool".into());

    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage(&program);
                process::exit(0);
            }
            "--list-devices" => args.list_devices = true,
            "--testall" => args.testall = true,
            "--multi" => args.multi = true,
            "--no-filter-prompt" => args.skip_filter_prompt = true,
            "--buffer-size" => {
                let v = argv
                    .next()
                    .ok_or_else(|| "missing value for --buffer-size".to_string())?;
                args.buffer_size = parse_usize(&v, "--buffer-size")?;
            }
            a if a.starts_with("--buffer-size=") => {
                args.buffer_size = parse_usize(&a["--buffer-size=".len()..], "--buffer-size")?;
            }
            "--iface" | "-i" => {
                let v = argv
                    .next()
                    .ok_or_else(|| "missing value for --iface".to_string())?;
                args.ifaces.push(v);
            }
            a if a.starts_with("--iface=") => {
                args.ifaces.push(a["--iface=".len()..].to_string());
            }
            "--filter" => {
                let v = argv
                    .next()
                    .ok_or_else(|| "missing value for --filter".to_string())?;
                args.filter = Some(v);
            }
            a if a.starts_with("--filter=") => {
                args.filter = Some(a["--filter=".len()..].to_string());
            }
            "--read" | "-r" => {
                let v = argv
                    .next()
                    .ok_or_else(|| "missing value for --read".to_string())?;
                args.read = Some(PathBuf::from(v));
            }
            a if a.starts_with("--read=") => {
                args.read = Some(PathBuf::from(&a["--read=".len()..]));
            }
            "--write" | "-w" => {
                let v = argv
                    .next()
                    .ok_or_else(|| "missing value for --write".to_string())?;
                args.write = Some(PathBuf::from(v));
            }
            a if a.starts_with("--write=") => {
                args.write = Some(PathBuf::from(&a["--write=".len()..]));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(args)
}

fn parse_usize(v: &str, flag: &str) -> Result<usize, String> {
    let n: usize = v
        .parse()
        .map_err(|_| format!("invalid {flag}: {v}"))?;
    if n == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(n)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            print_usage(&env::args().next().unwrap_or_else(|| "packet-tool".into()));
            process::exit(2);
        }
    };

    if args.testall {
        process::exit(testall::run_testall());
    }

    if args.list_devices {
        // Listing may require privileges on some platforms; try anyway.
        match function::list_devices() {
            Ok(devs) => {
                for d in devs {
                    match d.desc {
                        Some(desc) if !desc.is_empty() => println!("{} — {}", d.name, desc),
                        _ => println!("{}", d.name),
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
        return Ok(());
    }

    // ----- Offline pcap mode -----
    if let Some(path) = args.read.clone() {
        let packets = pcap_io::read_pcap(&path).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to read {}: {e}", path.display()),
            )
        })?;
        let device_name = format!("file:{}", path.display());
        let mut state = AppState::new(device_name, args.buffer_size.max(packets.len().max(1)), String::new(), true);
        for p in packets {
            state.flows.observe(&p);
            let _ = state.buffer.push(p);
        }
        if !state.buffer.is_empty() {
            state.list_state.select(Some(0));
        }
        return run_tui(state, None, &mut None, &mut None);
    }

    // ----- Live capture -----
    function::check_root()?;

    let devices = if !args.ifaces.is_empty() {
        function::resolve_devices(&args.ifaces)?
    } else if args.multi {
        function::device_select_multi()
    } else {
        vec![function::device_select()]
    };

    let capture_filter = if let Some(f) = args.filter.clone() {
        f
    } else if args.skip_filter_prompt {
        String::new()
    } else {
        function::select_capture_filter()
    };

    let device_name = devices
        .iter()
        .map(|d| d.name.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let bpf = if capture_filter.trim().is_empty() {
        None
    } else {
        Some(capture_filter.as_str())
    };

    let capture = function::start_capture(devices, bpf).map_err(|e| {
        io::Error::new(io::ErrorKind::Other, format!("failed to start capture: {e}"))
    })?;

    let mut auto_writer = match &args.write {
        Some(path) => Some(PcapAutoWriter::create(path).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to open {}: {e}", path.display()),
            )
        })?),
        None => None,
    };

    // Spill overflow to temp pcaps under cwd (10% disk budget, 90% pressure prune).
    let mut spill = match spill::SpillStore::create(std::path::Path::new(".")) {
        Ok(s) => {
            eprintln!(
                "spill: dir={}  budget={} (10% of disk)",
                s.dir().display(),
                spill::format_bytes(s.max_bytes)
            );
            Some(s)
        }
        Err(e) => {
            eprintln!("warning: spill store unavailable ({e}); overflow will not be saved");
            None
        }
    };

    let state = AppState::new(device_name, args.buffer_size, capture_filter, false);
    let result = run_tui(
        state,
        Some((&capture.rx, &capture.channel_drops)),
        &mut auto_writer,
        &mut spill,
    );

    capture.shutdown();

    // After TUI is gone, ask what to do with temp spill files.
    if let Some(store) = spill.take() {
        if let Err(e) = spill::prompt_spill_disposition(store) {
            eprintln!("spill cleanup: {e}");
        }
    }

    result
}

fn run_tui(
    mut state: AppState,
    live: Option<(&std::sync::mpsc::Receiver<function::CaptureEvent>, &std::sync::atomic::AtomicU64)>,
    auto_writer: &mut Option<PcapAutoWriter>,
    spill: &mut Option<spill::SpillStore>,
) -> Result<(), Box<dyn Error>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = match live {
        Some((rx, drops)) => {
            tui_set::run_app(&mut terminal, &mut state, Some(rx), Some(drops), auto_writer, spill)
        }
        None => tui_set::run_app(&mut terminal, &mut state, None, None, auto_writer, spill),
    };

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    if let Err(e) = result {
        eprintln!("tui error: {e}");
        process::exit(1);
    }

    eprintln!(
        "session end: received={} mem={} spilled={} drop_chan={} flows={}",
        state.buffer.total_received,
        state.buffer.len(),
        state.buffer.spilled,
        state.buffer.dropped_channel,
        state.flows.len()
    );

    Ok(())
}

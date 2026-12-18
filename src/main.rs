mod cli;
mod tui_set;

use clap::Parser;
use cli::Cli;
use dialoguer::{Input, Select};
use pktbite::{
    buffer::Window, export, function, live::Session, offline::Offline, spill::SpillStore, testall,
    view::Store,
};
use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    process::ExitCode,
};
use tui_set::App;

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pktbite: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> io::Result<()> {
    if cli.testall {
        testall::run()?;
        println!("OK: pcap, pcapng, timestamps, DNS, direction, flow, filter and JSON");
        return Ok(());
    }
    if cli.list_devices {
        for device in function::list_devices()? {
            println!("{}", device.label());
        }
        return Ok(());
    }
    let (profile, filter) = cli.display()?;
    if let (Some(input), Some(output)) = (&cli.read, &cli.export) {
        let count = export::convert(input, output, &filter, &cli.local_ip)?;
        println!("Exported {count} packets to {}", output.display());
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "interactive analysis needs a terminal; use --read FILE --export FILE for batch mode",
        ));
    }
    let mut app = if let Some(path) = cli.read {
        let file = Offline::open(&path, cli.local_ip)?;
        App::file(file, path.display().to_string(), profile, filter)
    } else {
        let Some(options) = cli.capture(function::list_devices()?)? else {
            return Ok(());
        };
        let source = options
            .capture
            .devices
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let bpf = options.capture.filter.clone();
        let recording = options.path.clone();
        App::live(
            Session::start(options)?,
            source,
            bpf,
            recording,
            profile,
            filter,
        )
    };
    // Even initialization, draw and input errors must drain the ingest queue.
    let result = tui_set::run(&mut app);
    if let (Some(session), Store::Live(window)) = (&mut app.session, &mut app.store) {
        let spill = session.finish()?;
        let final_status = session.refresh(Some(window));
        eprintln!("Received {} | recorded {} in {} file(s) | in memory {} | spilled {} | pruned {} | discarded {} | cleared {}",
            final_status.received,final_status.written,final_status.files,window.len(),final_status.spill.retained,final_status.spill.pruned,
            final_status.discarded,final_status.cleared);
        for (name, stats) in session.kernel() {
            if stats.available {
                eprintln!(
                    "{name}: driver received {} | kernel drops {} | interface drops {}",
                    stats.received, stats.dropped, stats.interface_dropped
                );
            }
            if let Some(err) = stats.error {
                eprintln!("{name}: capture statistics unavailable: {err}");
            }
        }
        if let Some(message) = final_status.warning {
            eprintln!("Warning: {message}");
        }
        if let Some(store) = spill {
            handle_spill(
                store,
                window,
                result.is_ok() && final_status.fatal.is_none(),
            )?;
        }
        if let Some(error) = final_status.fatal {
            return Err(io::Error::other(error.to_string()));
        }
    }
    result
}

fn handle_spill(mut store: SpillStore, tail: &Window, interactive: bool) -> io::Result<()> {
    let Some(path) = store.directory() else {
        return Ok(());
    };
    eprintln!(
        "Overflow segments: {} (not the in-memory tail)",
        path.display()
    );
    if !interactive || !io::stderr().is_terminal() {
        return Ok(());
    }
    let choice = Select::new()
        .with_prompt("Overflow data")
        .items([
            "Keep segments in place",
            "Back up segments and live tail to a NEW directory",
            "Delete overflow segments",
        ])
        .default(0)
        .interact_opt()
        .map_err(io::Error::other)?;
    match choice {
        Some(1) => {
            let input = Input::<String>::new()
                .with_prompt("New backup directory (blank to keep original)")
                .allow_empty(true)
                .interact_text()
                .map_err(io::Error::other)?;
            if input.trim().is_empty() {
                return Ok(());
            }
            let target = PathBuf::from(input.trim());
            let count = store.backup(&target, tail)?;
            eprintln!(
                "Saved {count} packets to {}",
                target.join("merged.pcapng").display()
            );
            store.delete()
        }
        Some(2) => store.delete(),
        _ => Ok(()),
    }
}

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
        let count = export::convert(input, output, &filter, &cli.local_ip, cli.analysis)?;
        println!("Exported {count} packets to {}", output.display());
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "interactive analysis needs a terminal; use --read FILE --export FILE for batch mode",
        ));
    }
    let mut app = if let Some(path) = cli.read {
        let file = Offline::open(&path, cli.local_ip, cli.analysis)?;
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
        eprintln!("Received {} | recorder accepted {} / flushed {} / synced {} in {} file(s) | in memory {} | spill flushed {} / synced {} / unconfirmed {} | pruned {} | discarded {} | cleared {}",
            final_status.received, final_status.accepted, final_status.written, final_status.synced, final_status.files,
            window.len(), final_status.spill.retained, final_status.spill.synced, final_status.spill.pending,
            final_status.spill.pruned, final_status.discarded, final_status.cleared);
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
        if let Some(error) = &final_status.fatal {
            eprintln!("Capture stopped: {error}");
        }
        let unsaved = !window.is_empty() && final_status.synced < final_status.received;
        handle_spill(
            spill,
            window,
            unsaved,
            result.is_ok() && io::stderr().is_terminal(),
        )?;
        if let Some(error) = final_status.fatal {
            return Err(io::Error::other(error.to_string()));
        }
    }
    result
}

fn handle_spill(
    store: Option<SpillStore>,
    tail: &Window,
    unsaved: bool,
    interactive: bool,
) -> io::Result<()> {
    let auto_save = store.is_some();
    let mut store = store.unwrap_or_else(|| SpillStore::new(std::env::temp_dir()));
    if let Some(path) = store.directory() {
        eprintln!("Overflow segments: {}", path.display());
    } else if !unsaved {
        return Ok(());
    }
    if unsaved {
        eprintln!(
            "{} packets in the live window; recording of this window is not confirmed.",
            tail.len()
        );
    }
    if interactive {
        match choose_recovery(&mut store, tail, auto_save, unsaved) {
            Ok(true) => return store.delete(),
            Ok(false) => return Ok(()),
            Err(err) => eprintln!("Recovery prompt unavailable: {err}"),
        }
    }
    if unsaved {
        if !auto_save {
            return Err(io::Error::other("live tail not saved: --no-spill forbids automatic recovery and interactive output is unavailable"));
        }
        let path = store.preserve_tail(tail)?;
        eprintln!("Recovered live tail: {}", path.display());
    }
    Ok(())
}

/// Only a successful full backup or explicit deletion authorizes removing
/// retained segments. A failed merge never consumes the window or store.
fn choose_recovery(
    store: &mut SpillStore,
    tail: &Window,
    auto_save: bool,
    unsaved: bool,
) -> io::Result<bool> {
    loop {
        let mut choices = vec!["Back up all retained packets to a NEW directory"];
        if !tail.is_empty() {
            choices.push("Save only live window to a NEW .pcapng file; keep segments");
        }
        if auto_save && unsaved {
            choices.insert(0, "Save live window beside retained segments");
        }
        let keep = choices.len();
        choices.push(if unsaved {
            "Discard live window; keep existing segments"
        } else {
            "Keep segments in place"
        });
        if store.directory().is_some() {
            choices.push(if unsaved {
                "Discard live window and DELETE overflow segments"
            } else {
                "Delete overflow segments"
            });
        }
        let choice = Select::new()
            .with_prompt("Capture recovery")
            .items(&choices)
            .default(if unsaved { 0 } else { keep })
            .interact()
            .map_err(io::Error::other)?;
        if choice >= keep {
            return Ok(choice != keep);
        }
        if auto_save && unsaved && choice == 0 {
            match store.preserve_tail(tail) {
                Ok(path) => {
                    eprintln!("Saved live window: {}", path.display());
                    return Ok(false);
                }
                Err(err) => {
                    eprintln!("Cannot save live window: {err}; choose a different location")
                }
            }
            continue;
        }
        let full = choice == usize::from(auto_save && unsaved);
        let input = Input::<String>::new()
            .with_prompt(if full {
                "New backup directory (blank to go back)"
            } else {
                "New .pcapng file (blank to go back)"
            })
            .allow_empty(true)
            .interact_text()
            .map_err(io::Error::other)?;
        if input.trim().is_empty() {
            continue;
        }
        let target = PathBuf::from(input.trim());
        let result = if full {
            store.backup(&target, tail)
        } else if target
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcapng"))
        {
            SpillStore::save_tail(&target, tail)
        } else {
            eprintln!("Choose a .pcapng filename");
            continue;
        };
        match result {
            Ok(count) => {
                let path = if full { target.join("merged.pcapng") } else { target };
                eprintln!("Saved {count} packets to {}", path.display());
                return Ok(full);
            }
            Err(err) => eprintln!("Save failed: {err}. Original packets retained; retry or save the live window separately."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pktbite::{
        buffer::PacketBuffer,
        model::{Frame, Packet},
        pcap_io::CaptureReader,
    };
    use std::{fs, sync::Arc};

    #[test]
    fn terminal_loss_recovers_only_unsynced_tail_and_respects_no_spill() {
        let parent = tempfile::tempdir().unwrap();
        let mut ring = PacketBuffer::new(1);
        ring.push(
            Arc::new(Packet {
                frame: Frame {
                    id: 1,
                    original_len: 1,
                    data: Arc::from([42]),
                    ..Frame::default()
                },
                ..Packet::default()
            }),
            &mut vec![],
        );
        let store = || Some(SpillStore::new(parent.path().into()));
        handle_spill(store(), &ring.window, false, false).unwrap();
        assert!(handle_spill(None, &ring.window, true, false).is_err());
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
        handle_spill(store(), &ring.window, true, false).unwrap();
        let dir = fs::read_dir(parent.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let file = fs::File::open(dir.join("tail.pcapng")).unwrap();
        let mut input = CaptureReader::new(file).unwrap();
        assert_eq!(input.next_frame().unwrap().unwrap().0.data.as_ref(), &[42]);
    }
}

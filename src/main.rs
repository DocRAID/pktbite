mod cli;
mod shutdown;
mod tui_set;

use clap::Parser;
use cli::Cli;
use dialoguer::{Input, Select};
use pktbite::{
    export, function,
    live::Session,
    offline::Offline,
    spill::{
        recovery::{discover, Recovery},
        SpillStore, Tail,
    },
    testall,
    view::Store,
};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
};
use tui_set::App;

// Closing a terminal or log pipe must not panic on the recovery path.
macro_rules! notice {
    ($($arg:tt)*) => {{ let _ = writeln!(io::stderr().lock(), $($arg)*); }};
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            notice!("pktbite: {err}");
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
    if let Some(parent) = cli.list_recovery {
        let parent = parent.unwrap_or_else(std::env::temp_dir);
        let entries = discover(&parent)?;
        let mut out = io::stdout().lock();
        if entries.is_empty() {
            writeln!(out, "No spill directories under {}", parent.display())?;
        }
        for path in entries {
            let label = path.to_string_lossy().replace(char::is_control, "?");
            match Recovery::open(&path) {
                Ok(set) => writeln!(
                    out,
                    "{} | {} part(s), {} bytes | {label}",
                    set.kind(),
                    set.parts(),
                    set.bytes()
                )?,
                Err(e) => writeln!(out, "Unavailable: {e} | {label}")?,
            }
        }
        return Ok(());
    }
    if let (Some(directory), Some(output)) = (&cli.recover, &cli.export) {
        let set = Recovery::open(directory)?;
        notice!(
            "{}: {} retained part(s); recordings and pruned packets are not included.",
            set.kind(),
            set.parts()
        );
        let report = set.merge(output, cli.recover_prefix)?;
        if let Some(warning) = report.warning {
            notice!("PARTIAL: {warning}; stopped before the damaged record");
        }
        println!(
            "Recovered {} packets to {}. Original files retained.",
            report.packets,
            output.display()
        );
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
    let _shutdown;
    let mut recovery_dir = None;
    let mut app = if let Some(path) = cli.read {
        _shutdown = shutdown::install()?;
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
        recovery_dir = options.spill_dir.clone();
        _shutdown = shutdown::install()?;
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
        if shutdown::requested() || result.is_err() {
            session.request_shutdown();
        }
        let (spill, final_status, tail) = match session.finish() {
            Ok(done) => {
                for ids in done.missing {
                    notice!(
                        "No confirmed recording or recovery copy: frames #{}–#{} ({} packets)",
                        ids.start(),
                        ids.end(),
                        ids.end() - ids.start() + 1
                    );
                }
                (Ok(done.spill), done.status, done.tail)
            }
            Err(err) => {
                let status = session.refresh(Some(window));
                (Err(err), status, Tail::from(std::mem::take(window)))
            }
        };
        if final_status.recording_only != 0 {
            notice!(
                "{} evictions retained only in the synced recording (not duplicated in spill or recovery backups)",
                final_status.recording_only
            );
        }
        let recovery = recover(
            spill,
            recovery_dir,
            &tail,
            final_status.synced,
            result.is_ok() && !shutdown::requested() && io::stderr().is_terminal(),
        );
        notice!("Received {} | recorder accepted {} / flushed {} / synced {} in {} file(s) | in memory {} | spill flushed {} / synced {} / unconfirmed {} | pruned {} | discarded {} | cleared {}",
            final_status.received, final_status.accepted, final_status.written, final_status.synced, final_status.files,
            tail.len(), final_status.spill.retained, final_status.spill.synced, final_status.spill.pending,
            final_status.spill.pruned, final_status.discarded, final_status.cleared);
        if final_status.analyzed < final_status.received {
            notice!("Analysis incomplete: {} of {} frames analyzed. Check the recording and recovery counts above.",
                final_status.analyzed, final_status.received);
        }
        for (name, stats) in session.kernel() {
            if stats.has_totals() {
                let label = if stats.available { "" } else { "last known " };
                notice!(
                    "{name}: {label}driver received {} | kernel drops {} | interface drops {}",
                    stats.received,
                    stats.dropped,
                    stats.interface_dropped
                );
            }
            if let Some(err) = stats.error {
                notice!("{name}: capture statistics unavailable: {err}");
            }
        }
        if let Some(message) = final_status.warning {
            notice!("Warning: {message}");
        }
        for error in [final_status.recording_error, final_status.analysis_error]
            .into_iter()
            .flatten()
        {
            if Some(&error) != final_status.fatal.as_ref() {
                notice!("Additional failure: {error}");
            }
        }
        if let Some(error) = &final_status.fatal {
            notice!("Capture stopped: {error}");
        }
        recovery?;
        if let Some(error) = final_status.fatal {
            return Err(io::Error::other(error.to_string()));
        }
    }
    result
}

fn recover(
    finished: io::Result<Option<SpillStore>>,
    recovery_dir: Option<PathBuf>,
    tail: &Tail,
    synced: u64,
    interactive: bool,
) -> io::Result<()> {
    // A failed join can leave the counters behind the last published page.
    let unsaved = tail.last_id().is_some_and(|last| last > synced);
    match finished {
        Ok(store) => handle_spill(store, tail, unsaved, interactive),
        Err(stop) => {
            // The worker no longer owns a reachable store. Leave all old
            // segments intact and use a fresh private directory for the tail.
            handle_spill(recovery_dir.map(SpillStore::new), tail, unsaved, false)
                .map_err(|error| io::Error::other(format!("{stop}; recovery failed: {error}")))?;
            Err(stop)
        }
    }
}

fn handle_spill(
    store: Option<SpillStore>,
    tail: &Tail,
    unsaved: bool,
    interactive: bool,
) -> io::Result<()> {
    let auto_save = store.is_some();
    let mut store = store.unwrap_or_else(|| SpillStore::new(std::env::temp_dir()));
    if !interactive && unsaved {
        return save_automatically(&mut store, tail, auto_save);
    }
    if let Some(path) = store.directory() {
        notice!("Overflow segments: {}", path.display());
        notice!(
            "After exit: pktbite --recover \"{}\" --export recovered.pcapng",
            path.display()
        );
    } else if !unsaved {
        return Ok(());
    }
    if unsaved {
        notice!(
            "{} packets available for recovery; not all are confirmed in the recording.",
            tail.len()
        );
    }
    if interactive {
        match choose_recovery(&mut store, tail, auto_save, unsaved) {
            Ok(true) => return store.delete(),
            Ok(false) => return Ok(()),
            Err(err) => notice!("Recovery prompt unavailable: {err}"),
        }
    }
    if unsaved {
        save_automatically(&mut store, tail, auto_save)?;
    }
    Ok(())
}

fn save_automatically(store: &mut SpillStore, tail: &Tail, enabled: bool) -> io::Result<()> {
    if !enabled {
        return Err(io::Error::other("live tail not saved: --no-spill forbids automatic recovery and interactive output is unavailable"));
    }
    let path = store.preserve_tail(tail)?;
    notice!("Recovered live tail: {}", path.display());
    notice!("Find retained captures with pktbite --list-recovery [PARENT]");
    Ok(())
}

/// Only a successful full backup or explicit deletion authorizes removing
/// retained segments. A failed merge never consumes the window or store.
fn choose_recovery(
    store: &mut SpillStore,
    tail: &Tail,
    auto_save: bool,
    unsaved: bool,
) -> io::Result<bool> {
    loop {
        let mut choices = vec!["Back up all retained packets to a NEW directory"];
        if !tail.is_empty() {
            choices.push("Save recovery tail to a NEW .pcapng file; keep segments");
        }
        if auto_save && unsaved {
            choices.insert(0, "Save recovery tail beside retained segments");
        }
        let keep = choices.len();
        choices.push(if unsaved {
            "Discard recovery tail; keep existing segments"
        } else {
            "Keep segments in place"
        });
        if store.directory().is_some() {
            choices.push(if unsaved {
                "Discard recovery tail and DELETE overflow segments"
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
                    notice!("Saved live window: {}", path.display());
                    return Ok(false);
                }
                Err(err) => {
                    notice!("Cannot save live window: {err}; choose a different location")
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
            notice!("Choose a .pcapng filename");
            continue;
        };
        match result {
            Ok(count) => {
                let path = if full { target.join("merged.pcapng") } else { target };
                notice!("Saved {count} packets to {}", path.display());
                return Ok(full);
            }
            Err(err) => notice!("Save failed: {err}. Original packets retained; retry or save the live window separately."),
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
        let tail = Tail::from(ring.window);
        handle_spill(store(), &tail, false, false).unwrap();
        assert!(handle_spill(None, &tail, true, false).is_err());
        let failed = || Err(io::Error::other("capture worker panicked"));
        let err = recover(failed(), None, &tail, 0, false).unwrap_err();
        assert!(err.to_string().contains("--no-spill"));
        let path = || Some(parent.path().to_owned());
        let err = recover(failed(), path(), &tail, 1, false).unwrap_err();
        assert_eq!(err.to_string(), "capture worker panicked");
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
        let err = recover(failed(), path(), &tail, 0, true).unwrap_err();
        assert_eq!(err.to_string(), "capture worker panicked");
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

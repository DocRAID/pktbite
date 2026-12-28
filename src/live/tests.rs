use super::*;
use crate::pcap_io::CaptureReader;
use std::{
    fs::{self, File},
    path::Path,
};

fn options(output: PathBuf) -> Options {
    Options {
        analysis: AnalysisLevel::Standard,
        capture: CaptureConfig {
            devices: Vec::new(),
            filter: String::new(),
            snaplen: 16 * 1024 * 1024,
            kernel_buffer: 0,
            promisc: false,
        },
        capacity: 3,
        path: Some(output),
        rotate_bytes: 0,
        rotate_seconds: 0,
        spill_dir: None,
        spill_unsynced_only: false,
        local: Vec::new(),
    }
}

// Drive the same bounded handoff with a finite recording. All frames have
// already been acquired, including the ones a queue smaller than the file cannot hold.
fn file_source(dir: &Path, count: u64) -> OpenDevice {
    let path = dir.join("source.pcapng");
    let iface: Arc<str> = Arc::from("loop");
    let mut w =
        Recording::with_snaplen(&path, &[(iface.clone(), 0)], 0, 0, 16 * 1024 * 1024).unwrap();
    for i in 1..=count {
        w.write(&Frame {
            ts_ns: i * 1000 + 31,
            linktype: 0,
            original_len: 8,
            data: Arc::from(i.to_be_bytes()),
            iface: iface.clone(),
            ..Frame::default()
        })
        .unwrap();
    }
    w.finish().unwrap();
    let mut reader = CaptureReader::new(File::open(path).unwrap()).unwrap();
    OpenDevice {
        iface,
        linktype: 0,
        pump: Box::new(move |_, tx, _| {
            while let Some((frame, _)) = reader.next_frame()? {
                tx.send(frame)
                    .map_err(|_| io::Error::other("consumer exited before drain"))?;
            }
            Ok(())
        }),
    }
}

#[test]
fn capture_head_and_replay_clock_are_independent_of_recorder_progress() {
    let (source, input) = queue::channel(queue::BUDGET);
    let monitor = input.monitor(Some(10));
    let mut processed = meter::Meter::new(10);
    let mut status = Status {
        running: true,
        analyzed: 10,
        ..Default::default()
    };
    let frame = |ts_ns| Frame {
        ts_ns,
        original_len: 70,
        ..Default::default()
    };
    source.send(frame(0)).unwrap();
    source.send(frame(1_900_000_000)).unwrap();
    monitor.sample(&mut status, &processed);
    assert_eq!(
        (status.received, status.accepted, status.analyzed),
        (12, 0, 10)
    );
    assert_eq!(status.capture_queue.packets, 2);
    assert_eq!(status.lag_ns, None);
    processed.record([frame(0)].iter());
    status.analyzed = 11;
    drop(source);
    monitor.sample(&mut status, &processed);
    assert_eq!(status.lag_ns, Some(1_900_000_000));
    assert!(status.draining);
    processed.record([frame(1_900_000_000)].iter());
    status.analyzed = 12;
    monitor.sample(&mut status, &processed);
    assert_eq!(status.lag_ns, Some(0));
    let mut frames = vec![];
    input.receive(&mut frames).unwrap();
    frames.clear();
    assert!(input.receive(&mut frames).is_none());
}

#[test]
fn shutdown_drains_full_channel_without_ui_and_retains_newest_ids() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("saved.pcapng");
    let source = file_source(dir.path(), 127);
    let mut session = Session::from_inputs(options(output.clone()), vec![source], None).unwrap();
    session.stop().unwrap();
    let mut screen = Window::default();
    let status = session.refresh(Some(&mut screen));
    assert!(!status.running && status.fatal.is_none());
    assert_eq!((status.analyzed, status.synced), (127, 127));
    assert_eq!(
        (status.capture_queue.bytes, status.analysis_queue.bytes),
        (0, 0)
    );
    assert!(status.capture_queue.high_water > 0 && status.analysis_queue.high_water > 0);
    assert_eq!(
        (status.received, status.written, status.discarded),
        (127, 127, 124)
    );
    assert_eq!(
        (screen.first_id(), screen.last_id()),
        (Some(125), Some(127))
    );
    assert!(session.finish().unwrap().missing.is_empty());
    let mut r = CaptureReader::new(File::open(output).unwrap()).unwrap();
    for i in 1u64..=127 {
        let (frame, _) = r.next_frame().unwrap().unwrap();
        assert_eq!(frame.ts_ns, i * 1000 + 31);
        assert_eq!(frame.data.as_ref(), &i.to_be_bytes());
    }
    assert!(r.next_frame().unwrap().is_none());
}

#[test]
fn stalled_consumer_drops_events_not_packets_and_offline_reads_do_not_republish() {
    use crate::{
        extension::{channel, Interests},
        offline::Offline,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.pcapng");
    let (tx, rx) = channel(
        Interests {
            metadata: true,
            statistics: true,
            ..Default::default()
        },
        1,
    );
    let mut session = Session::from_inputs(
        options(path.clone()),
        vec![file_source(dir.path(), 257)],
        Some(tx),
    )
    .unwrap();
    assert_eq!(session.finish().unwrap().status.synced, 257);
    assert_eq!(rx.end_reason(), Some(crate::extension::EndReason::Complete));
    assert_eq!(rx.dropped(), 256);
    let first = rx.try_recv().unwrap();
    assert_eq!(first.metadata.unwrap().id, 1);
    assert!(first.protocol.is_none() && first.finding.is_none());
    assert_eq!(rx.statistics().unwrap().total.packets, 257);
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    ));
    let (tx, rx) = channel(
        Interests {
            metadata: true,
            ..Default::default()
        },
        300,
    );
    let mut f = Offline::open_with_events(&path, vec![], AnalysisLevel::Capture, tx).unwrap();
    while f.loading() {
        f.step(|_| {}).unwrap();
    }
    assert_eq!(f.packet(2).unwrap().frame.data.as_ref(), 2u64.to_be_bytes());
    for i in 1..=257 {
        assert_eq!(rx.try_recv().unwrap().frame_id, i);
    }
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    ));
    assert!(rx.statistics().is_none());
}

#[test]
fn recorder_can_sync_across_rotations_before_analysis_starts_and_replay_in_order() {
    use crate::model::Direction;
    for ng in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let output = dir
            .path()
            .join(if ng { "active.pcapng" } else { "active.pcap" });
        let mut opts = options(output.clone());
        let count = queue::BATCH * 3 + 17;
        opts.analysis = AnalysisLevel::Deep;
        opts.capacity = count;
        opts.rotate_bytes = 3100;
        let mut inputs = vec![file_source(dir.path(), 0)];
        if ng {
            let mut other = file_source(second.path(), 0);
            other.iface = "other".into();
            inputs.push(other);
        }
        let mut session = Session::from_inputs(opts, inputs, None).unwrap();
        session.stop().unwrap();
        let frame = |n: usize| Frame {
            iface: if ng && n % 2 == 1 {
                "other".into()
            } else {
                "loop".into()
            },
            linktype: 0,
            snaplen: 16 * 1024 * 1024,
            ts_ns: 1_000_000_000 + n as u64,
            original_len: 100 + n as u32,
            direction: if ng {
                Direction::Inbound
            } else {
                Direction::Unknown
            },
            data: Arc::from((n as u64).to_be_bytes()),
            ..Default::default()
        };
        let (source, input) = queue::channel(queue::BUDGET);
        for n in 1..=count {
            source.send(frame(n)).unwrap();
        }
        drop(source);
        let (send, receive) = queue::channel(queue::BATCH * queue::cost(&frame(1)));
        let owner = session.idle.as_mut().unwrap();
        let mut w = owner.recorder.take().unwrap();
        let playback = w.playback();
        // Hold the consumer completely idle. Only the first batch fits in RAM.
        recorder::run(&session.shared, &mut w, input, send, &[], 0);
        assert_eq!((w.synced(), owner.sequence), (count as u64, 0));
        assert!(w.files() > 2);
        owner.drain(receive, Some(playback));
        owner.recorder = Some(w);
        assert!(session.finish().unwrap().missing.is_empty());
        let mut window = Window::default();
        let status = session.refresh(Some(&mut window));
        assert!(status.fatal.is_none(), "{:?}", status.fatal);
        assert_eq!(status.analysis_queue.waits, 0);
        assert_eq!(
            status.analysis_queue.deferred as usize,
            count - queue::BATCH
        );
        assert_eq!(status.analyzed, status.synced);
        for n in 1..=count {
            let observed = &window.get(n as u64).unwrap().frame;
            let original = frame(n);
            assert_eq!(observed.ts_ns, original.ts_ns);
            assert_eq!(observed.original_len, original.original_len);
            assert_eq!(observed.data, original.data);
            assert_eq!(observed.iface, original.iface);
            assert_eq!(observed.direction, original.direction);
        }
    }
}

#[test]
fn analysis_disconnection_still_drains_already_acquired_frames_to_the_recording() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("drain.pcapng");
    let mut session = Session::from_inputs(
        options(path.clone()),
        vec![file_source(dir.path(), 0)],
        None,
    )
    .unwrap();
    session.stop().unwrap();
    let (tx, input) = queue::channel(queue::BUDGET);
    let count = 2 * queue::BATCH + 1;
    for id in 1..=count {
        tx.send(Frame {
            iface: "loop".into(),
            ts_ns: id as u64,
            original_len: 1,
            data: Arc::from([id as u8]),
            ..Default::default()
        })
        .unwrap();
    }
    drop(tx);
    let (output, analysis) = queue::channel(queue::BUDGET);
    drop(analysis);
    let w = session.idle.as_mut().unwrap().recorder.as_mut().unwrap();
    recorder::run(&session.shared, w, input, output, &[], 0);
    let done = session.finish().unwrap();
    assert!(done.missing.is_empty());
    let status = done.status;
    assert!(status.fatal.unwrap().contains("analysis queue closed"));
    assert_eq!((status.synced, status.analyzed), (count as u64, 0));
    let mut saved = CaptureReader::new(File::open(path).unwrap()).unwrap();
    for id in 1..=count {
        assert_eq!(saved.next_frame().unwrap().unwrap().0.ts_ns, id as u64);
    }
    assert!(saved.next_frame().unwrap().is_none());
}

#[test]
fn failed_rotation_with_disconnected_analysis_recovers_across_batch_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path().join("both.pcapng"));
    opts.rotate_bytes = 1;
    fs::write(dir.path().join("both.0002.pcapng"), b"occupied").unwrap();
    let (events, sub) = crate::extension::channel(Default::default(), 1);
    let mut session =
        Session::from_inputs(opts, vec![file_source(dir.path(), 0)], Some(events)).unwrap();
    session.stop().unwrap();
    let (tx, input) = queue::channel(queue::BUDGET);
    let count = 2 * queue::BATCH as u64 + 5;
    for n in 1..=count {
        tx.send(Frame {
            iface: "loop".into(),
            original_len: 8,
            data: n.to_be_bytes().into(),
            ..Default::default()
        })
        .unwrap();
    }
    drop(tx);
    let (tx, output) = queue::channel(queue::BUDGET);
    drop(output);
    let writer = session.idle.as_mut().unwrap().recorder.as_mut().unwrap();
    recorder::run(&session.shared, writer, input, tx, &[], 0);
    let done = session.finish().unwrap();
    assert!(done.status.recording_error.is_some() && done.status.analysis_error.is_some());
    assert_eq!(sub.end_reason(), Some(crate::extension::EndReason::Failed));
    assert_eq!(
        (
            done.status.synced,
            done.status.received,
            done.status.analyzed
        ),
        (1, count, 0)
    );
    assert!(done.missing.is_empty());
    let path = dir.path().join("rescue.pcapng");
    assert_eq!(SpillStore::save_tail(&path, &done.tail).unwrap(), count - 1);
    let mut reader = CaptureReader::new(File::open(path).unwrap()).unwrap();
    for n in 2..=count {
        assert_eq!(
            &*reader.next_frame().unwrap().unwrap().0.data,
            &n.to_be_bytes()
        );
    }
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn request_stop_returns_while_pump_is_blocked_and_external_exit_still_syncs_originals() {
    use crate::extension::{channel, EndReason};
    for (external, record) in [(false, true), (true, true), (true, false)] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("originals.pcapng");
        let mut opts = options(output.clone());
        if !record {
            opts.path = None;
        }
        let (release, gate) = mpsc::sync_channel(1);
        let source = OpenDevice {
            iface: "lan".into(),
            linktype: 1,
            pump: Box::new(move |stop, tx, _| {
                gate.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(stop.load(Ordering::Acquire));
                for n in 1..=5 {
                    tx.send(Frame {
                        iface: "lan".into(),
                        linktype: 1,
                        ts_ns: n,
                        original_len: 1,
                        data: [n as u8].into(),
                        ..Frame::default()
                    })?;
                }
                Ok(())
            }),
        };
        let (events, sub) = channel(Default::default(), 1);
        let mut session = Session::from_inputs(opts, vec![source], Some(events)).unwrap();
        if external {
            session.request_shutdown();
        } else {
            session.request_stop();
        }
        session.reap().unwrap();
        let status = session.refresh(None);
        assert!(status.running && status.stopping && !status.draining);
        release.send(()).unwrap();
        let done = session.finish().unwrap();
        assert!(!done.status.running && !done.status.stopping && !done.status.draining);
        assert_eq!(done.status.received, 5);
        assert_eq!(done.status.analyzed, if external && record { 0 } else { 5 });
        assert_eq!(
            sub.end_reason(),
            Some(if external && record {
                EndReason::Partial
            } else {
                EndReason::Complete
            })
        );
        assert!(done.missing.is_empty());
        if record {
            assert_eq!(done.status.synced, 5);
            let mut file = CaptureReader::new(File::open(output).unwrap()).unwrap();
            for n in 1..=5 {
                assert_eq!(file.next_frame().unwrap().unwrap().0.ts_ns, n);
            }
        } else {
            assert_eq!(done.tail.len(), 3);
        }
    }
}

#[test]
fn reenumeration_replaces_device_addresses_but_preserves_explicit_local_ips() {
    let mut opts = options(PathBuf::new());
    let nic = |name: &str, ip: u8| function::Device {
        name: name.into(),
        addresses: vec![[192, 0, 2, ip].into()],
        description: None,
    };
    opts.capture.devices = vec![nic("a", 1), nic("b", 2)];
    opts.local.push([192, 0, 2, 3].into());
    assert!(refreshed_capture(&opts.capture, &[nic("a", 4)]).is_err());
    opts.capture = refreshed_capture(&opts.capture, &[nic("b", 3), nic("a", 4)]).unwrap();
    assert_eq!(opts.capture.devices[0].name, "a");
    assert_eq!(
        local_addresses(&opts),
        [IpAddr::from([192, 0, 2, 3]), IpAddr::from([192, 0, 2, 4])]
    );
}

#[test]
fn capture_without_recording_skips_second_queue_and_drains_every_batch() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path().join("unused"));
    opts.path = None;
    let mut session = Session::from_inputs(opts, vec![file_source(dir.path(), 513)], None).unwrap();
    assert_eq!(session.finish().unwrap().tail.len(), 3);
    let mut screen = Window::default();
    let status = session.refresh(Some(&mut screen));
    assert_eq!(status.analysis_queue.high_water, 0);
    assert_eq!(status.received, 513);
    assert_eq!(status.stats.total.packets, 513);
    assert_eq!(status.discarded, 510);
    assert_eq!(screen.first_id(), Some(511));
    assert_eq!(screen.last_id(), Some(513));
}

#[test]
fn failed_rotation_is_reported_and_does_not_overwrite_or_lie_about_count() {
    let dir = tempfile::tempdir().unwrap();
    let occupied = dir.path().join("rec.0002.pcapng");
    fs::write(&occupied, b"other recording").unwrap();
    let mut opts = options(dir.path().join("rec.pcapng"));
    opts.rotate_bytes = 1;
    let mut session = Session::from_inputs(opts, vec![file_source(dir.path(), 8)], None).unwrap();
    let done = session.finish().unwrap();
    assert!(done.missing.is_empty());
    assert_eq!(
        done.tail.iter().map(|f| f.id).collect::<Vec<_>>(),
        (2..=8).collect::<Vec<_>>()
    );
    let status = done.status;
    assert_eq!(status.received, 8);
    assert_eq!(status.written, 1);
    assert!(status.fatal.unwrap().contains("recording failed"));
    assert_eq!(fs::read(occupied).unwrap(), b"other recording");
}

#[test]
fn clear_at_disconnect_never_republishes_old_frames_or_clears_the_restart() {
    use crate::extension::{channel, Interests};
    let dir = tempfile::tempdir().unwrap();
    let idle = tempfile::tempdir().unwrap();
    let resumed = tempfile::tempdir().unwrap();
    let path = dir.path().join("persistent.pcapng");
    let (tx, rx) = channel(
        Interests {
            metadata: true,
            statistics: true,
            ..Default::default()
        },
        8,
    );
    let mut session = Session::from_inputs(
        options(path.clone()),
        vec![file_source(dir.path(), 3)],
        Some(tx),
    )
    .unwrap();
    session.stop().unwrap();
    let mut view = Window::default();
    assert_eq!(session.refresh(Some(&mut view)).stats.total.packets, 3);
    let frozen = view.clone();
    session.launch(vec![file_source(idle.path(), 0)]).unwrap();
    session.clear();
    assert_eq!(session.refresh(Some(&mut view)).stats.total.packets, 0);
    assert!(view.is_empty());
    session.stop().unwrap();
    assert_eq!(session.refresh(Some(&mut view)).cleared, 3);
    assert!(view.is_empty());
    assert_eq!(frozen.last_id(), Some(3));
    assert_eq!(rx.statistics().unwrap().total.packets, 0);
    session
        .launch(vec![file_source(resumed.path(), 2)])
        .unwrap();
    assert!(session.finish().unwrap().missing.is_empty());
    let status = session.refresh(Some(&mut view));
    assert_eq!((view.first_id(), view.last_id()), (Some(4), Some(5)));
    assert_eq!(
        (status.cleared, status.stats.total.packets, status.synced),
        (3, 2, 5)
    );
    assert_eq!(rx.statistics().unwrap().total.packets, 2);
    let mut saved = CaptureReader::new(File::open(path).unwrap()).unwrap();
    for id in 1..=5 {
        assert_eq!(rx.try_recv().unwrap().frame_id, id);
        assert_eq!(saved.next_frame().unwrap().unwrap().0.id, id);
    }
    assert!(saved.next_frame().unwrap().is_none());
}
#[test]
fn spill_policy_skips_only_durable_evictions_and_never_the_failed_rotation_tail() {
    for skip in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options(dir.path().join("store.pcapng"));
        opts.spill_dir = Some(dir.path().into());
        opts.spill_unsynced_only = skip;
        opts.rotate_bytes = 1;
        fs::write(dir.path().join("store.0002.pcapng"), b"occupied").unwrap();
        let mut session =
            Session::from_inputs(opts, vec![file_source(dir.path(), 8)], None).unwrap();
        let mut done = session.finish().unwrap();
        assert_eq!(done.status.synced, 1);
        assert_eq!(done.status.recording_only, u64::from(skip));
        assert_eq!(done.status.spill.synced, 5 - u64::from(skip));
        assert_eq!(done.status.discarded, 0);
        assert!(done.missing.is_empty());
        let dest = dir.path().join("backup");
        let spill = done.spill.as_mut().unwrap();
        assert_eq!(
            spill.backup(&dest, &done.tail).unwrap(),
            8 - u64::from(skip)
        );
        let mut reader =
            CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
        for id in 1 + u64::from(skip)..=8 {
            assert_eq!(
                reader.next_frame().unwrap().unwrap().0.ts_ns,
                id * 1000 + 31
            );
        }
    }
}

#[cfg(all(target_pointer_width = "64", any(windows, target_os = "linux")))]
#[test]
fn failed_restart_allocation_keeps_recording_spill_and_next_id() {
    let base = tempfile::tempdir().unwrap();
    let resumed = tempfile::tempdir().unwrap();
    let path = base.path().join("kept.pcapng");
    let mut opts = options(path.clone());
    opts.spill_dir = Some(base.path().into());
    let mut session = Session::from_inputs(opts, vec![file_source(base.path(), 6)], None).unwrap();
    session.stop().unwrap();
    // A single stack larger than the user address space forces an OS spawn
    // error without consuming a process-wide resource or racing other tests.
    let impossible = thread::Builder::new().stack_size(1usize << 60);
    assert!(session.launch_on(impossible, vec![]).is_err());
    let stopped = session.refresh(None);
    assert!(!stopped.running && stopped.fatal.is_none());
    assert_eq!((stopped.synced, stopped.spill.retained), (6, 3));
    session
        .launch(vec![file_source(resumed.path(), 1)])
        .unwrap();
    let spill = session.finish().unwrap().spill.unwrap();
    let mut window = Window::default();
    let status = session.refresh(Some(&mut window));
    assert_eq!(
        (window.last_id(), status.synced, spill.stats().synced),
        (Some(7), 7, 4)
    );
    let mut reader = CaptureReader::new(File::open(path).unwrap()).unwrap();
    for id in 1..=7 {
        assert_eq!(reader.next_frame().unwrap().unwrap().0.id, id);
    }
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn reopening_capture_keeps_ids_and_recording_without_touching_frozen_view() {
    let dir = tempfile::tempdir().unwrap();
    let more = tempfile::tempdir().unwrap();
    let mut session = Session::from_inputs(
        options(dir.path().join("kept.pcap")),
        vec![file_source(dir.path(), 3)],
        None,
    )
    .unwrap();
    session.stop().unwrap();
    let mut frozen = Window::default();
    session.refresh(Some(&mut frozen));
    session.launch(vec![file_source(more.path(), 5)]).unwrap();
    session.stop().unwrap();
    assert_eq!(session.refresh(None).written, 8);
    assert_eq!(frozen.first_id(), Some(1));
    session.refresh(Some(&mut frozen));
    assert_eq!(frozen.first_id(), Some(6));
    session.clear();
    assert_eq!(session.refresh(Some(&mut frozen)).cleared, 3);
    assert!(frozen.is_empty());
}

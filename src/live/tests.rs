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
        local: Vec::new(),
    }
}

// Drive the same bounded handoff with a finite recording. All frames have
// already been acquired, including the ones a queue smaller than the file cannot hold.
fn file_source(dir: &Path, count: u64) -> OpenDevice {
    let path = dir.join("source.pcapng");
    let iface: Arc<str> = Arc::from("loop");
    let mut w = Recording::create(&path, &[(iface.clone(), 0)], 0, 0).unwrap();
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
    session.finish().unwrap();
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
    session.finish().unwrap();
    assert_eq!(session.refresh(None).synced, 257);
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
    assert!(rx.try_recv().is_err() && rx.statistics().is_none());
}

#[test]
fn capture_without_recording_skips_second_queue_and_drains_every_batch() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = options(dir.path().join("unused"));
    opts.path = None;
    let mut session = Session::from_inputs(opts, vec![file_source(dir.path(), 513)], None).unwrap();
    session.finish().unwrap();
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
    session.finish().unwrap();
    let status = session.refresh(None);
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
    session.finish().unwrap();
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
    let spill = session.finish().unwrap().unwrap();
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

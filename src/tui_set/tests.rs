use super::*;
use crossterm::event::KeyCode::*;
use pktbite::{model::Frame, pcap_io::Recording};
use ratatui::backend::TestBackend;

fn submit_path(app: &mut App, key: char, path: &Path) {
    send(app, Char(key));
    app.editor.as_mut().unwrap().paste(path.to_str().unwrap());
    app.key(Enter.into()).unwrap();
}

fn capture(dir: &Path, count: u64, session_start: u64) -> PathBuf {
    let path = dir.join("ui.pcapng");
    let mut w = Recording::create(&path, &[], 0, 0).unwrap();
    let mut data = vec![0; 14];
    data[12] = 8;
    data.extend([
        0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 8, 1, 8, 2, 0, 10, 0, 0,
    ]);
    for id in 1..=count {
        // Put preceding packets on a different UDP destination port.
        data[37] = if id < session_start { 3 } else { 2 };
        data.truncate(42);
        data.extend((id as u16).to_be_bytes());
        w.write(&Frame {
            id,
            ts_ns: id * 1000,
            linktype: 1,
            iface: "en0".into(),
            original_len: data.len() as u32,
            data: data.clone().into(),
            ..Frame::default()
        })
        .unwrap();
    }
    w.finish().unwrap();
    path
}

fn trace(dir: &Path, count: u64) -> App {
    open_trace(&capture(dir, count, 1))
}

fn open_trace(path: &Path) -> App {
    let file = Offline::open(path, vec![], AnalysisLevel::Standard).unwrap();
    App::file(
        file,
        "fixture".into(),
        Profile::default(),
        DisplayFilter::default(),
    )
}
fn send(app: &mut App, code: KeyCode) {
    if app.mode == Mode::List && app.editor.is_none() {
        paint(app, 100, 20);
    }
    app.key(code.into()).unwrap();
    app.advance().unwrap();
}
fn idle(app: &mut App) {
    while app.busy() {
        app.advance().unwrap();
    }
    app.snapshot().unwrap();
}
fn paint(app: &mut App, width: u16, height: u16) -> Terminal<TestBackend> {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.render(f).unwrap()).unwrap();
    term
}
fn text(app: &mut App, width: u16, height: u16) -> String {
    paint(app, width, height)
        .backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect::<String>()
}

#[test]
fn freeze_and_modal_hold_indexing_without_resetting_selection() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 4100);
    app.advance().unwrap();
    send(&mut app, Char('p'));
    let before = app.view.len();
    assert!(before > 0 && before < 4100);
    app.advance().unwrap();
    assert_eq!(app.view.len(), before);
    assert!(text(&mut app, 110, 30).contains("FROZEN"));
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste("udp");
    send(&mut app, Enter);
    idle(&mut app);
    assert_eq!(app.store.ids().end, before as u64 + 1);
    assert_eq!(app.view.len(), before);
    send(&mut app, Enter);
    assert!(text(&mut app, 110, 30).contains("Ethernet"));
    send(&mut app, Esc);
    send(&mut app, Char('p'));
    idle(&mut app);
    assert_eq!((app.view.len(), app.view.selected()), (4100, Some(1)));
    assert!(text(&mut app, 12, 3).contains("Resize"));
}

#[test]
fn invalid_filter_keeps_view_history_and_error_editor_then_marks_export_exact_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 4);
    idle(&mut app);
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste("udp");
    send(&mut app, Enter);
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste(" and port 99999");
    send(&mut app, Enter);
    assert!(app.editor.as_ref().unwrap().error.is_some());
    assert_eq!(app.view.filter().raw(), "udp");
    assert_eq!(app.profile.history()[0], "udp");
    send(&mut app, Esc);
    send(&mut app, Down);
    send(&mut app, Char('m'));
    send(&mut app, Char('M'));
    assert_eq!(app.view.selected(), Some(2));
    let path = dir.path().join("marked.json");
    submit_path(&mut app, 'e', &path);
    send(&mut app, Esc);
    assert!(!path.exists());
    submit_path(&mut app, 'e', &path);
    idle(&mut app);
    let rows: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(path).unwrap()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["number"], 2);
    assert_eq!(rows[0]["protocol"], "UDP");
}

#[test]
fn escape_restores_previous_filter_without_recording_cancelled_input() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 6);
    idle(&mut app);
    send(&mut app, Down);
    send(&mut app, Char('m'));
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste("udp");
    send(&mut app, Enter);
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste(" and frame.number > 4");
    app.key(Enter.into()).unwrap();
    assert!(text(&mut app, 110, 22).contains("Esc restore previous view"));
    send(&mut app, Esc);
    assert_eq!(app.profile.history(), &["udp"]);
    assert!(app.view.marked(2));
    assert_eq!((app.view.len(), app.view.selected()), (6, Some(2)));
    assert!(text(&mut app, 110, 22).contains("previous view restored"));
}

#[test]
fn horizontal_navigation_and_time_modes_do_not_change_the_selected_frame() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 3);
    idle(&mut app);
    app.profile
        .set_columns("no:10,time:21,src:48,dst:48,info")
        .unwrap();
    send(&mut app, Down);
    send(&mut app, Char('T'));
    assert!(text(&mut app, 94, 15).contains("0.000002000"));
    send(&mut app, Char('T'));
    assert!(text(&mut app, 94, 15).contains("0.000001000"));
    send(&mut app, Right);
    send(&mut app, Right);
    send(&mut app, Right);
    assert!(text(&mut app, 44, 15).contains("10.0.0.2:2050"));
    assert_eq!(app.view.selected(), Some(2));
}

#[test]
fn dark_gray_rule_keeps_selected_packet_legible_without_recoloring_other_rows() {
    use ratatui::style::Color;
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 2);
    idle(&mut app);
    app.profile
        .add_rule("darkgray:udp", AnalysisLevel::Standard)
        .unwrap();
    let term = paint(&mut app, 100, 20);
    let buf = term.backend().buffer();
    let selected = &buf[(3, 4)];
    assert_eq!(selected.symbol(), "1");
    assert_ne!(selected.fg, selected.bg);
    assert_eq!(buf[(3, 5)].fg, Color::DarkGray);
}

#[test]
fn narrow_columns_never_display_a_partial_port_or_address_as_a_complete_value() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 1);
    idle(&mut app);
    app.profile.set_columns("no:3,dport:3,src:9").unwrap();
    let narrow = text(&mut app, 46, 17);
    assert!(narrow.contains("20… 10.0.0.1…"));
    app.profile.set_columns("no:3,dport,src:16").unwrap();
    let wide = text(&mut app, 46, 17);
    assert!(wide.contains("2050") && wide.contains("10.0.0.1:2049"));
}
#[test]
fn cancelling_a_sync_removes_staging_even_if_the_app_immediately_exits() {
    for stream in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut app = trace(dir.path(), 3);
        idle(&mut app);
        if stream {
            send(&mut app, Char('s'));
            idle(&mut app);
        }
        let target = dir
            .path()
            .join(if stream { "output.bin" } else { "output.json" });
        submit_path(&mut app, if stream { 'w' } else { 'e' }, &target);
        app.advance().unwrap();
        let screen = text(&mut app, 110, 20);
        assert!(screen.contains("Syncing") && screen.contains("Esc cancel"));
        app.key(Esc.into()).unwrap();
        drop(app);
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn ui_export_revalidates_source_after_the_last_write_before_publish() {
    let dir = tempfile::tempdir().unwrap();
    let source = capture(dir.path(), 3, 1);
    let mut app = open_trace(&source);
    idle(&mut app);
    let target = dir.path().join("output.json");
    submit_path(&mut app, 'e', &target);
    app.advance().unwrap();
    assert!(matches!(app.job, Some(Job::SyncExport(_))));
    std::fs::OpenOptions::new()
        .write(true)
        .open(source)
        .unwrap()
        .set_len(0)
        .unwrap();
    while app.job.is_some() {
        app.advance().unwrap();
        std::thread::yield_now();
    }
    assert!(app.message.as_ref().unwrap().1);
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn damaged_tail_keeps_warning_visible_through_prefix_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = capture(dir.path(), 3, 1);
    let len = std::fs::metadata(&path).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(len - 2)
        .unwrap();
    let mut app = open_trace(&path);
    idle(&mut app);
    assert_eq!(app.view.len(), 2);
    let Store::Offline(file) = &app.store else {
        unreachable!()
    };
    let warning = file.warning().unwrap().chars().take(40).collect::<String>();
    assert!(!warning.is_empty());
    send(&mut app, Char('?'));
    let help = text(&mut app, 110, 45);
    assert!(help.contains("intact prefix") && help.contains(&warning));
    send(&mut app, Esc);
    let out = dir.path().join("prefix.json");
    submit_path(&mut app, 'e', &out);
    let progress = text(&mut app, 110, 20);
    assert!(progress.contains("Exporting") && progress.contains(&warning));
    idle(&mut app);
    let done = text(&mut app, 110, 20);
    assert!(done.contains("PARTIAL") && done.contains(&warning));
    assert!(done.contains("Exported 2 packets"));
    let rows: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(out).unwrap()).unwrap();
    assert_eq!(rows[1]["number"], 2);
}

#[test]
fn header_distinguishes_interface_loss_from_kernel_loss_and_unknowns() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 1);
    idle(&mut app);
    app.live_status = Some(Status::default());
    assert!(text(&mut app, 100, 20).contains("drop kernel ?  iface ?"));
    app.kernel.push((
        "en0".into(),
        KernelStats {
            available: true,
            interface_dropped: 7,
            ..KernelStats::default()
        },
    ));
    assert!(text(&mut app, 100, 20).contains("drop kernel 0  iface 7"));
    app.kernel.push(("en1".into(), KernelStats::default()));
    assert!(text(&mut app, 100, 20).contains("drop kernel ?  iface 7+?"));
    app.kernel[1].1.available = true;
    app.kernel[1].1.dropped = 3;
    app.kernel[1].1.interface_dropped = 5;
    assert!(text(&mut app, 100, 20).contains("drop kernel 3  iface 12"));
    app.kernel[0].1.error = Some("counter unavailable".into());
    assert!(text(&mut app, 100, 20).contains("drop kernel 3+?  iface 12+?"));
    app.kernel[0].1.available = false;
    assert!(text(&mut app, 100, 20).contains("drop kernel 3+?  iface 12+?"));
    app.mode = Mode::Kernel;
    assert!(text(&mut app, 120, 34)
        .contains("last known driver received 0    kernel dropped 0    interface dropped 7"));
}

#[test]
fn live_header_distinguishes_analysis_lag_from_loss_and_from_sync() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 1);
    idle(&mut app);
    app.recording = Some("saved.pcapng".into());
    app.live_status = Some(Status {
        running: true,
        received: 101,
        analyzed: 51,
        accepted: 100,
        written: 90,
        synced: 80,
        lag_ns: Some(1_900_000_000),
        capture_rate: pktbite::flow::Traffic {
            packets: 31,
            bytes: 80,
        },
        analysis_rate: pktbite::flow::Traffic {
            packets: 20,
            bytes: 50,
        },
        ..Default::default()
    });
    let screen = text(&mut app, 96, 24);
    for expected in [
        "Capture 101",
        "31 pps",
        "640 bps",
        "Analysis 51",
        "20 pps",
        "lag 50 / 1.900s",
        "REC 90 flushed",
        "80 synced",
        "drop kernel ?",
    ] {
        assert!(screen.contains(expected), "{expected}: {screen}");
    }
    for (draining, syncing, phase) in [
        (false, false, "STOPPING"),
        (true, false, "DRAINING"),
        (true, true, "SYNCING"),
    ] {
        let status = app.live_status.as_mut().unwrap();
        status.stopping = true;
        status.draining = draining;
        status.syncing = syncing;
        assert!(text(&mut app, 80, 15).contains(phase));
    }
    for height in 5..=15 {
        assert!(text(&mut app, 34, height).contains("SYNCING"));
    }
}

#[test]
fn system_warning_never_masks_user_results_or_rejected_input() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 2);
    idle(&mut app);
    app.live_status = Some(Status {
        warning: Some("spill disabled".into()),
        ..Status::default()
    });
    app.error("Save failed");
    let screen = text(&mut app, 100, 20);
    assert!(screen.contains("Save failed") && screen.contains("spill disabled"));
    send(&mut app, Char('/'));
    app.editor.as_mut().unwrap().paste("port 4\n43");
    send(&mut app, Enter);
    assert!(!app.editor.as_ref().unwrap().can_submit());
    assert!(app.view.filter().is_empty());
    assert!(text(&mut app, 100, 20).contains("spill disabled"));
}

#[test]
fn packet_actions_follow_the_painted_row_between_filter_quanta() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = open_trace(&capture(dir.path(), 5, 4));
    idle(&mut app);
    app.view.set_filter("udp", AnalysisLevel::Standard).unwrap();
    idle(&mut app);
    for key in [Char('m'), Up, Char('f'), Char('s'), Enter] {
        assert!(app.view.select_id(3).unwrap());
        app.view.follow = true;
        paint(&mut app, 100, 20);
        app.advance().unwrap();
        assert_eq!(app.view.selected(), Some(5));
        app.key(key.into()).unwrap();
        match key {
            Char('m') => {
                assert!(app.view.marked(3) && !app.view.marked(5));
                assert!(app.view.follow);
            }
            Up => assert_eq!(app.view.selected(), Some(2)),
            Char('f') => {
                assert!(!app.view.follow);
                assert_eq!(app.view.selected(), Some(3));
            }
            Char('s') => {
                assert!(matches!(app.job, Some(Job::Stream { session: 1, .. })));
                app.key(Esc.into()).unwrap();
            }
            Enter => {
                assert!(app.mode == Mode::Detail && !app.view.follow);
                assert_eq!(app.current().unwrap().frame.id, 3);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn hidden_or_evicted_rows_never_redirect_packet_actions_to_the_new_tail() {
    use pktbite::buffer::PacketBuffer;
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 2);
    idle(&mut app);
    paint(&mut app, 12, 3);
    assert!(app.key(Char('m').into()).is_err());
    assert_eq!(app.view.mark_count(), 0);
    paint(&mut app, 100, 20);
    let mut ring = PacketBuffer::new(1);
    ring.push(app.store.packet(2).unwrap(), &mut Vec::new());
    app.store = Store::Live(ring.window);
    app.view.follow = true;
    app.advance().unwrap();
    assert_eq!(app.view.selected(), Some(2));
    for key in [Char('m'), Enter, Char('y')] {
        let err = app.key(key.into()).unwrap_err();
        assert!(err.to_string().contains("#1 expired"));
    }
    assert_eq!(app.view.mark_count(), 0);
    assert!(app.mode == Mode::List);
}

#[test]
fn detail_filter_targets_the_painted_packet_and_round_trips_through_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 4);
    idle(&mut app);
    send(&mut app, Down);
    send(&mut app, Enter);
    send(&mut app, Down);
    send(&mut app, Char('a'));
    idle(&mut app);
    assert!(app.mode == Mode::List);
    assert_eq!(app.view.len(), 1);
    assert_eq!(app.view.selected(), Some(2));
    assert_eq!(app.view.filter().raw(), "frame.number == 2");
    assert_eq!(app.profile.history()[0], "frame.number == 2");
}

#[test]
fn opening_detail_anchors_selection_and_stops_tail_following() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 4);
    idle(&mut app);
    app.view.follow = true;
    send(&mut app, Enter);
    app.view.sync(&mut app.store, false).unwrap();
    assert_eq!(app.current().unwrap().frame.id, 1);
    send(&mut app, Char('n'));
    assert_eq!(app.current().unwrap().frame.id, 2);
}

#[test]
fn navigating_in_detail_keeps_the_current_oversized_frame_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jumbo.pcapng");
    let bytes = 8 * 1024 * 1024 + 1;
    let mut w = Recording::create(&path, &[], 0, 0).unwrap();
    for n in [1, 2] {
        w.write(&Frame {
            id: n,
            original_len: bytes,
            linktype: 101,
            iface: "big".into(),
            data: vec![n as u8; bytes as usize].into(),
            ..Frame::default()
        })
        .unwrap();
    }
    w.finish().unwrap();
    drop(w);
    let mut app = open_trace(&path);
    idle(&mut app);
    send(&mut app, Enter);
    for (key, expected) in [('n', 2), ('N', 1)] {
        send(&mut app, Char(key));
        let first = app.current().unwrap();
        assert_eq!(first.frame.data[0], expected);
        paint(&mut app, 90, 16);
        assert!(Arc::ptr_eq(&first, &app.current().unwrap()));
    }
}

#[test]
fn copy_uses_captured_bytes_and_never_includes_adjacent_field_data() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 2);
    idle(&mut app);
    let p = app.current().unwrap();
    let summary = export::packet_text(&p).unwrap();
    assert!(summary.contains("\"number\": 1"));
    assert!(summary.ends_with("00 0a 00 00 00 01"));
    let mut detail = Detail::default();
    detail.key(Tab, &p);
    for _ in 0..12 {
        detail.key(Right, &p);
    }
    assert!(matches!(detail.key(Char('y'),&p),detail::Action::Copy(s) if s=="08 00"));
    detail.key(Tab, &p);
    assert!(matches!(detail.key(Char('y'),&p),detail::Action::Copy(s) if s=="0x0800"));
}

#[test]
fn follow_stream_counts_from_session_start_not_capture_or_selection() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = open_trace(&capture(dir.path(), 5, 4));
    idle(&mut app);
    send(&mut app, End);
    paint(&mut app, 100, 20);
    app.key(Char('s').into()).unwrap();
    assert!(matches!(app.job, Some(Job::Stream { next: 4, .. })));
    assert!(text(&mut app, 100, 20).contains("Reassembling 0 / 2"));
    idle(&mut app);
    let path = dir.path().join("later.bin");
    submit_path(&mut app, 'w', &path);
    idle(&mut app);
    assert_eq!(std::fs::read(path).unwrap(), [0, 4, 0, 5]);
}

#[test]
fn busy_panes_cancel_on_escape_and_go_back_on_q() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 2);
    idle(&mut app);
    send(&mut app, Enter);
    app.key(Char('s').into()).unwrap();
    send(&mut app, Esc);
    assert!(app.mode == Mode::Detail && app.job.is_none() && !app.exit);
    send(&mut app, Char('s'));
    idle(&mut app);
    let path = dir.path().join("cancelled.bin");
    submit_path(&mut app, 'w', &path);
    send(&mut app, Esc);
    assert!(app.mode == Mode::Stream && app.job.is_none() && !app.exit);
    submit_path(&mut app, 'w', &path);
    assert!(app.job.is_some());
    send(&mut app, Char('q'));
    assert!(app.mode == Mode::Detail && app.job.is_none() && !app.exit);
    assert!(!path.exists());
    app.key(Char('s').into()).unwrap();
    send(&mut app, Char('q'));
    assert!(app.mode == Mode::List && app.job.is_none() && !app.exit);

    send(&mut app, Enter);
    app.key(Char('s').into()).unwrap();
    app.key(crossterm::event::KeyEvent::new(
        Char('c'),
        KeyModifiers::CONTROL,
    ))
    .unwrap();
    assert!(app.exit);
}

#[test]
fn follow_stream_reads_whole_session_not_just_marked_rows() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = trace(dir.path(), 4);
    idle(&mut app);
    send(&mut app, Char('m'));
    send(&mut app, Char('M'));
    send(&mut app, Enter);
    send(&mut app, Char('s'));
    idle(&mut app);
    let path = dir.path().join("whole.bin");
    submit_path(&mut app, 'w', &path);
    idle(&mut app);
    assert_eq!(std::fs::read(path).unwrap(), [0, 1, 0, 2, 0, 3, 0, 4]);
    send(&mut app, Esc);
    assert!(app.mode == Mode::Detail);
    send(&mut app, Esc);
    assert!(app.mode == Mode::List);
}

use super::*;
use crate::{
    model::Frame,
    pcap_io::CaptureReader,
    spill::{SpillStore, Tail},
};

fn frame(id: u64) -> Frame {
    Frame {
        id,
        ts_ns: 100 - id,
        original_len: 1,
        linktype: 1,
        iface: if id % 2 == 1 { "lan" } else { "wifi" }.into(),
        data: [id as u8].into(),
        ..Frame::default()
    }
}

fn read_back(path: &Path, ids: &[u64]) {
    let mut input = CaptureReader::new(File::open(path).unwrap()).unwrap();
    for &id in ids {
        let (got, _) = input.next_frame().unwrap().unwrap();
        let expected = frame(id);
        assert_eq!(
            (got.iface, got.ts_ns, got.data),
            (expected.iface, expected.ts_ns, expected.data)
        );
    }
    assert!(input.next_frame().unwrap().is_none());
}

fn tail(ids: std::ops::RangeInclusive<u64>) -> Tail {
    Tail::recover(Default::default(), ids.map(frame).collect(), 0)
}

#[test]
fn excludes_active_sessions_and_recovers_retained_parts_in_record_not_clock_order() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("other")).unwrap();
    fs::write(root.path().join(".pktbite-spill-not-a-dir"), []).unwrap();
    let mut store = SpillStore::new(root.path().into());
    store.next = 999999;
    for id in 1..=2 {
        store.push(&frame(id)).unwrap();
        store.finish_segment().unwrap();
    }
    let dir = store.directory().unwrap().to_owned();
    assert_eq!(discover(root.path()).unwrap(), std::slice::from_ref(&dir));
    assert!(matches!(Recovery::open(&dir), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    store.preserve_tail(&tail(3..=4)).unwrap();
    drop(store);
    let set = Recovery::open(&dir).unwrap();
    assert_eq!(set.parts(), 3);
    assert!(set.bytes() > 0);
    let target = root.path().join("restored.pcapng");
    let report = set.merge(&target, false).unwrap();
    assert!(report.warning.is_none());
    assert_eq!(report.packets, 4);
    assert!(Recovery::open(&dir).unwrap().merge(&target, false).is_err());
    read_back(&target, &[1, 2, 3, 4]);
    read_back(&dir.join(TAIL), &[3, 4]);
}

#[test]
fn rescue_supersedes_spill_and_an_ambiguous_overlap_cannot_be_merged() {
    let root = tempfile::tempdir().unwrap();
    let mut store = SpillStore::new(root.path().into());
    store.push(&frame(2)).unwrap();
    store.finish_segment().unwrap();
    let overlap = tail(2..=4);
    assert!(store.backup(&root.path().join("bad"), &overlap).is_err());
    let path = store.preserve_tail(&overlap).unwrap();
    let dir = store.directory().unwrap().to_owned();
    drop(store);
    assert!(Recovery::open(&dir).is_err());
    read_back(&path, &[2, 3, 4]);

    let mut store = SpillStore::new(root.path().into());
    store.push(&frame(2)).unwrap();
    store.finish_segment().unwrap();
    let mut all = tail(1..=4);
    all.replaces_spill = true;
    store.preserve_tail(&all).unwrap();
    let dir = store.directory().unwrap().to_owned();
    drop(store);
    fs::write(dir.join("spill-000001.pcapng"), b"broken").unwrap();
    let target = root.path().join("rescue.pcapng");
    let set = Recovery::open(&dir).unwrap();
    assert_eq!(set.parts(), 1);
    set.merge(&target, false).unwrap();
    read_back(&target, &[1, 2, 3, 4]);
}

#[test]
fn damaged_record_requires_explicit_prefix_and_never_resumes_at_the_next_part() {
    let root = tempfile::tempdir().unwrap();
    let mut store = SpillStore::new(root.path().into());
    store.push(&frame(1)).unwrap();
    store.push(&frame(2)).unwrap();
    store.finish_segment().unwrap();
    store.preserve_tail(&tail(3..=4)).unwrap();
    let dir = store.directory().unwrap().to_owned();
    drop(store);
    let first = dir.join("spill-000001.pcapng");
    let file = File::options().write(true).open(&first).unwrap();
    file.set_len(file.metadata().unwrap().len() - 1).unwrap();
    drop(file);
    let target = root.path().join("prefix.pcapng");
    assert!(Recovery::open(&dir).unwrap().merge(&target, false).is_err());
    assert!(!target.exists());
    let report = Recovery::open(&dir).unwrap().merge(&target, true).unwrap();
    assert!(report.warning.unwrap().contains("truncated"));
    read_back(&target, &[1]);
    read_back(&dir.join(TAIL), &[3, 4]);
}

#[test]
fn legacy_sets_refuse_gaps_changed_inputs_and_output_inside_source() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(".pktbite-spill-old");
    fs::create_dir(&dir).unwrap();
    assert!(Recovery::open(&dir).is_err());
    let first = dir.join("spill-000002.pcapng");
    SpillStore::save_tail(&first, &tail(2..=2)).unwrap();
    let set = Recovery::open(&dir).unwrap();
    assert!(set.kind().contains("Legacy"));
    assert!(set.merge(&dir.join("rescue.pcapng"), false).is_err());
    let target = root.path().join("incomplete.pcapng");
    let before = Recovery::open(&dir).unwrap();
    fs::write(&first, []).unwrap();
    assert!(before.merge(&target, true).is_err());
    assert!(!target.exists());
    SpillStore::save_tail(&dir.join("spill-000004.pcapng"), &tail(4..=4)).unwrap();
    assert!(Recovery::open(&dir).is_err());
}

#[test]
fn legacy_rotation_aborts_and_interrupted_next_header_allows_only_the_requested_prefix() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(".pktbite-spill-interrupted");
    fs::create_dir(&dir).unwrap();
    let target = root.path().join("intact.pcapng");
    SpillStore::save_tail(&dir.join("spill-000001.pcapng"), &tail(1..=2)).unwrap();
    let first = Recovery::open(&dir).unwrap();
    fs::write(dir.join("spill-000002.pcapng"), [0x0a, 0x0d]).unwrap();
    assert!(first.merge(&target, true).is_err());
    assert!(!target.exists());
    let recovered = Recovery::open(&dir).unwrap().merge(&target, true).unwrap();
    assert!(recovered.warning.unwrap().contains("spill-000002.pcapng"));
    read_back(&target, &[1, 2]);
}

#[test]
fn a_tail_only_session_needs_no_live_driver_or_recording() {
    let root = tempfile::tempdir().unwrap();
    let mut store = SpillStore::new(root.path().into());
    let tail_path = store.preserve_tail(&tail(7..=8)).unwrap();
    drop(store);
    let output = root.path().join("last.pcapng");
    let dir = tail_path.parent().unwrap();
    assert!(Recovery::open(dir)
        .unwrap()
        .merge(&output.with_extension("json"), false)
        .is_err());
    Recovery::open(dir).unwrap().merge(&output, false).unwrap();
    read_back(&output, &[7, 8]);
}

#[cfg(unix)]
#[test]
fn discovery_and_merge_do_not_follow_symlinks() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join(".pktbite-spill-normal");
    fs::create_dir(&dir).unwrap();
    symlink(&dir, root.path().join(".pktbite-spill-linked")).unwrap();
    assert_eq!(discover(root.path()).unwrap(), std::slice::from_ref(&dir));
    let file = root.path().join("external.pcapng");
    SpillStore::save_tail(&file, &tail(1..=2)).unwrap();
    symlink(&file, dir.join(TAIL)).unwrap();
    assert!(Recovery::open(&dir).is_err());
}

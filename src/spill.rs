//! Rolling storage for packets evicted from the live window. Never remove a
//! capture on implicit drop: even an interrupted backup must be recoverable.
use crate::{
    buffer::Window,
    model::Frame,
    pcap_io::{CaptureReader, Recording},
    source::Source,
    staged::StagedFile,
};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufReader},
    path::{Path, PathBuf},
};

pub mod recovery;

const PREFIX: &str = ".pktbite-spill-";
const LOCK: &str = ".active";
const RESCUE: &str = "rescue.pcapng";
const TAIL: &str = "tail.pcapng";
const OVERLAP: &str = "overlapping-tail.pcapng";
const SEGMENT_BYTES: u64 = 8 * 1024 * 1024;

/// Original wire frames available for rescue. The recorder can be ahead
/// of the analyzed window, or cover unsynced frames evicted from its front.
/// Never splice a gap into Window: its ID lookup requires dense pages.
#[derive(Default)]
pub struct Tail {
    window: Window,
    emergency: VecDeque<Frame>,
    // A dense rescue suffix can start before the oldest retained spill file.
    // In that case it already contains every retained segment.
    replaces_spill: bool,
}

impl From<Window> for Tail {
    fn from(window: Window) -> Self {
        Self {
            window,
            emergency: VecDeque::new(),
            replaces_spill: false,
        }
    }
}

impl Tail {
    pub(crate) fn recover(window: Window, mut emergency: VecDeque<Frame>, retired: u64) -> Self {
        while emergency.front().is_some_and(|f| f.id <= retired) {
            emergency.pop_front();
        }
        if let Some(first) = emergency.front() {
            if window.first_id().is_some_and(|id| id <= first.id) {
                let end = window.last_id().unwrap();
                while emergency.front().is_some_and(|f| f.id <= end) {
                    emergency.pop_front();
                }
            }
        }
        let window = if let (Some(first), Some(id)) = (emergency.front(), window.first_id()) {
            // Emergency is a dense suffix ending at the last received ID.
            if first.id < id {
                Window::default()
            } else {
                window
            }
        } else {
            window
        };
        Self {
            window,
            emergency,
            replaces_spill: false,
        }
    }

    pub(crate) fn with_spill(
        window: Window,
        emergency: VecDeque<Frame>,
        confirmed: u64,
        last_spilled: u64,
        spill: SpillStats,
        received: u64,
    ) -> (Self, Vec<std::ops::RangeInclusive<u64>>) {
        // Above the recording/clear boundary all spill IDs are consecutive.
        // Pruning can remove a prefix, and a failed sync leaves a suffix.
        let unconfirmed = spill.pending + spill.retained - spill.synced;
        let through = last_spilled.saturating_sub(unconfirmed);
        let before = through.saturating_sub(spill.synced);
        if before > confirmed && emergency.front().is_some_and(|f| f.id <= before) {
            // Rescue is dense up to received, so there is no need to splice
            // spill records in the middle or duplicate them during recovery.
            let mut tail = Self::recover(window, emergency, confirmed);
            tail.replaces_spill = true;
            let gaps = tail.gaps(confirmed, received);
            return (tail, gaps);
        }
        let retired = confirmed.max(through);
        let tail = Self::recover(window, emergency, retired);
        let mut missing = Vec::new();
        if before > confirmed {
            missing.push(confirmed + 1..=before);
        }
        missing.extend(tail.gaps(retired, received));
        (tail, missing)
    }

    pub fn len(&self) -> usize {
        self.window.len() + self.emergency.len()
    }

    pub fn is_empty(&self) -> bool {
        self.window.is_empty() && self.emergency.is_empty()
    }

    pub fn last_id(&self) -> Option<u64> {
        self.emergency
            .back()
            .map(|f| f.id)
            .or_else(|| self.window.last_id())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Frame> {
        self.window
            .iter()
            .map(|p| &p.frame)
            .chain(self.emergency.iter())
    }

    pub(crate) fn gaps(&self, retired: u64, received: u64) -> Vec<std::ops::RangeInclusive<u64>> {
        let mut covered = retired;
        let mut gaps = Vec::new();
        for (first, last) in [
            (self.window.first_id(), self.window.last_id()),
            (
                self.emergency.front().map(|f| f.id),
                self.emergency.back().map(|f| f.id),
            ),
        ] {
            if let (Some(start), Some(end)) = (first, last) {
                if start > covered + 1 {
                    gaps.push(covered + 1..=start - 1);
                }
                covered = covered.max(end);
            }
        }
        if received > covered {
            gaps.push(covered + 1..=received);
        }
        gaps
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SpillStats {
    /// Complete packets reported by successful flushes (includes synced).
    pub retained: u64,
    pub synced: u64,
    pub pending: u64,
    pub pruned: u64,
    pub bytes: u64,
}

struct Segment {
    path: PathBuf,
    bytes: u64,
    count: u64,
    last_id: u64,
}

pub struct SpillStore {
    base: PathBuf,
    directory: Option<PathBuf>,
    segments: VecDeque<Segment>,
    writer: Option<Recording>,
    // Field order matters: close the buffered writer before releasing the lock.
    guard: Option<File>,
    next: u64,
    stats: SpillStats,
    segment_bytes: u64,
}

impl SpillStore {
    pub fn new(base: PathBuf) -> Self {
        Self {
            base,
            directory: None,
            guard: None,
            segments: VecDeque::new(),
            writer: None,
            next: 1,
            stats: SpillStats::default(),
            segment_bytes: SEGMENT_BYTES,
        }
    }

    pub fn stats(&self) -> SpillStats {
        self.stats
    }
    pub fn directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }

    fn prune(&mut self, reserve: u64, total: u64, mut available: u64) -> io::Result<()> {
        let budget = total / 10;
        if reserve > budget {
            return Err(io::Error::other("spill segment exceeds disk budget"));
        }
        // Do not destroy the only available history when even removing every
        // closed segment could not make room for this reservation.
        if available.saturating_add(self.stats.bytes) < budget + reserve {
            return Err(io::Error::other(
                "insufficient space even after reclaiming all spill segments",
            ));
        }
        while self.stats.bytes + reserve > budget || available < budget + reserve {
            let Some(oldest) = self.segments.front() else {
                return Err(io::Error::other(
                    "insufficient free space to spill without exceeding 90% disk use",
                ));
            };
            fs::remove_file(&oldest.path)?;
            self.stats.bytes -= oldest.bytes;
            self.stats.retained -= oldest.count;
            self.stats.synced -= oldest.count;
            self.stats.pruned += oldest.count;
            available = available.saturating_add(oldest.bytes);
            self.segments.pop_front();
        }
        Ok(())
    }

    fn ensure_directory(&mut self) -> io::Result<&Path> {
        if self.directory.is_none() {
            let mut builder = tempfile::Builder::new();
            builder.prefix(PREFIX);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(fs::Permissions::from_mode(0o700));
            }
            let dir = builder.tempdir_in(&self.base)?;
            let guard = crate::pcap_io::create_new(&dir.path().join(LOCK))?;
            guard.try_lock()?;
            self.guard = Some(guard);
            self.directory = Some(dir.keep());
        }
        Ok(self.directory.as_deref().unwrap())
    }

    fn rotate(&mut self, reserve: u64) -> io::Result<()> {
        self.finish_segment()?;
        let total = fs2::total_space(&self.base)?;
        let available = fs2::available_space(&self.base)?;
        self.prune(reserve, total, available)?;
        let name = format!("spill-{:06}.pcapng", self.next);
        let path = self.ensure_directory()?.join(name);
        self.next += 1;
        let writer = Recording::create(&path, &[], 0, 0)?;
        self.stats.bytes += writer.bytes();
        self.segments.push_back(Segment {
            path,
            bytes: writer.bytes(),
            count: 0,
            last_id: 0,
        });
        self.writer = Some(writer);
        Ok(())
    }

    pub fn push(&mut self, frame: &Frame) -> io::Result<()> {
        // Reserve a whole segment at the rotation boundary, not one statvfs call
        // per packet. Include room for section/interface and EPB options/padding.
        let needed = frame.data.len() as u64 + frame.iface.len() as u64 + 256;
        if self
            .writer
            .as_ref()
            .is_none_or(|w| w.bytes() + needed > self.segment_bytes)
        {
            self.rotate(self.segment_bytes.max(needed))?;
        }
        let writer = self.writer.as_mut().unwrap();
        writer.write(frame)?;
        let segment = self.segments.back_mut().unwrap();
        self.stats.bytes += writer.bytes() - segment.bytes;
        self.stats.pending += 1;
        segment.bytes = writer.bytes();
        segment.count += 1;
        segment.last_id = frame.id;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
            self.stats.retained += self.stats.pending;
            self.stats.pending = 0;
        }
        Ok(())
    }

    pub fn finish_segment(&mut self) -> io::Result<()> {
        if let Some(mut writer) = self.writer.take() {
            let result = writer.finish();
            let unconfirmed = writer.count() - writer.written();
            self.stats.retained += self.stats.pending - unconfirmed;
            self.stats.pending = unconfirmed;
            self.stats.synced += writer.synced();
            result?;
        }
        Ok(())
    }

    /// Recovery must not depend on opening, validating or even flushing older
    /// segments. A damaged segment is a reason to offer this path, not skip it.
    pub fn save_tail(path: &Path, tail: &Tail) -> io::Result<u64> {
        if tail.is_empty() {
            return Err(io::Error::other("no live packets to save"));
        }
        let output = StagedFile::new(path)?;
        let mut writer = Recording::create(output.path(), &[], 0, 0)?;
        for frame in tail.iter() {
            writer.write(frame)?;
        }
        writer.finish()?;
        let count = writer.synced();
        drop(writer);
        output.publish()?;
        Ok(count)
    }

    // If a segment's sync failed, the emergency window may cover the same
    // frames. On-disk packet numbers restart at one; never guess by timestamp.
    fn overlaps(&self, tail: &Tail) -> bool {
        !tail.replaces_spill
            && self.segments.back().is_some_and(|segment| {
                tail.iter()
                    .next()
                    .is_some_and(|first| first.id <= segment.last_id)
            })
    }

    pub fn preserve_tail(&mut self, tail: &Tail) -> io::Result<PathBuf> {
        let name = if tail.replaces_spill {
            RESCUE
        } else if self.overlaps(tail) {
            OVERLAP
        } else {
            TAIL
        };
        let path = self.ensure_directory()?.join(name);
        Self::save_tail(&path, tail)?;
        Ok(path)
    }

    /// Merge retained segments first, then the newest live window. Output is a
    /// fresh directory; a failed or interrupted copy never deletes its inputs.
    pub fn backup(&mut self, target: &Path, tail: &Tail) -> io::Result<u64> {
        self.finish_segment()?;
        if self.overlaps(tail) {
            return Err(io::Error::other(
                "unconfirmed spill overlaps the recovery tail; save the tail separately",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(target)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(target)?;
        let output = StagedFile::new(&target.join("merged.pcapng"))?;
        let mut merged = Recording::create(output.path(), &[], 0, 0)?;
        for segment in self.segments.iter().filter(|_| !tail.replaces_spill) {
            let dest = StagedFile::new(&target.join(segment.path.file_name().unwrap()))?;
            let mut copy = dest.create()?;
            io::copy(&mut File::open(&segment.path)?, &mut copy)?;
            copy.sync_all()?;
            drop(copy);
            let before = merged.count();
            append_capture(&File::open(dest.path())?, &mut merged, false)?;
            if merged.count() - before != segment.count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "spill segment count mismatch",
                ));
            }
            dest.publish()?;
        }
        for frame in tail.iter() {
            merged.write(frame)?;
        }
        merged.finish()?;
        let count = merged.synced();
        drop(merged);
        output.publish()?;
        Ok(count)
    }

    pub fn delete(mut self) -> io::Result<()> {
        self.finish_segment()?;
        for segment in self.segments {
            fs::remove_file(segment.path)?;
        }
        if let Some(path) = self.directory {
            drop(self.guard);
            fs::remove_file(path.join(LOCK))?;
            fs::remove_dir(path)?;
        }
        Ok(())
    }
}

/// Only a capture parser error can yield a recoverable prefix. Never publish
/// after a source change, an I/O failure, or a failed output write.
fn append_capture(
    input: &File,
    merged: &mut Recording,
    prefix: bool,
) -> io::Result<Option<io::Error>> {
    let source = Source::new(&input.metadata()?);
    let recoverable = |e: &io::Error, count: u64| {
        prefix
            && count > 0
            && matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            )
    };
    let mut reader = match CaptureReader::new(BufReader::new(input)) {
        Ok(reader) => reader,
        Err(e) if recoverable(&e, merged.count()) => {
            source.check(input)?;
            return Ok(Some(e));
        }
        Err(e) => return Err(e),
    };
    let warning = loop {
        match reader.next_frame() {
            Ok(Some((mut frame, _))) => {
                // IDB 0 belongs to this temporary segment, not to the live
                // source. A new section here would split a physical device.
                frame.first_iface = None;
                merged.write(&frame)?;
            }
            Ok(None) => break None,
            Err(e) if recoverable(&e, merged.count()) => break Some(e),
            Err(e) => return Err(e),
        }
    };
    source.check(input)?;
    Ok(warning)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{buffer::PacketBuffer, model::Packet};
    use std::sync::Arc;

    fn frame(i: u64) -> Frame {
        Frame {
            id: i,
            ts_ns: i * 123,
            iface: Arc::from("wifi"),
            linktype: 113,
            original_len: 4,
            data: Arc::from([i as u8; 4]),
            ..Frame::default()
        }
    }

    #[test]
    fn backup_preserves_names_when_the_first_device_changes_between_segments() {
        let base = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(base.path().into());
        let devices = ["lan", "wifi", "wifi", "lan"];
        for (i, name) in devices.iter().enumerate() {
            if i == 2 {
                store.finish_segment().unwrap();
            }
            store
                .push(&Frame {
                    iface: (*name).into(),
                    ..frame(i as u64 + 1)
                })
                .unwrap();
        }
        let dest = base.path().join("backup");
        store.backup(&dest, &Tail::default()).unwrap();
        let mut input =
            CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
        for (i, name) in devices.iter().enumerate() {
            let (f, _) = input.next_frame().unwrap().unwrap();
            assert_eq!(f.iface.as_ref(), *name);
            assert_eq!(f.data.as_ref(), &[i as u8 + 1; 4]);
        }
        assert!(input.next_frame().unwrap().is_none());
    }

    #[test]
    fn pruned_unsynced_prefix_is_rescued_without_repeating_the_retained_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(dir.path().into());
        for n in 4..=5 {
            store.push(&frame(n)).unwrap();
        }
        store.finish_segment().unwrap();
        for (first, expected) in [(2, None), (3, Some(2..=2)), (6, Some(2..=3))] {
            let (tail, missing) = Tail::with_spill(
                Window::default(),
                (first..=7).map(frame).collect(),
                1,
                5,
                store.stats(),
                7,
            );
            assert_eq!(missing, expected.as_slice());
            let dest = dir.path().join(format!("out-{first}"));
            store.backup(&dest, &tail).unwrap();
            let mut reader =
                CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
            for n in first.min(4)..=7 {
                assert_eq!(reader.next_frame().unwrap().unwrap().0.data[0], n as u8);
            }
            assert!(reader.next_frame().unwrap().is_none());
        }
    }

    #[test]
    fn rolling_prune_and_backup_include_latest_packets_without_overwriting() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(temp.path().to_owned());
        store.segment_bytes = 300;
        for i in 1..=3 {
            store.push(&frame(i)).unwrap();
        }
        store.finish_segment().unwrap();
        let first = store.segments.front().unwrap().bytes;
        let total = 1_000_000;
        store.prune(first, total, total / 10).unwrap();
        assert_eq!(store.stats.pruned, 1);
        let mut ring = PacketBuffer::new(2);
        ring.push(
            Arc::new(Packet {
                frame: frame(4),
                ..Packet::default()
            }),
            &mut Vec::new(),
        );
        let dest = temp.path().join("result");
        let tail = Tail::from(ring.window);
        assert_eq!(store.backup(&dest, &tail).unwrap(), 3);
        assert!(store.backup(&dest, &tail).is_err());
        assert!(store.directory().unwrap().exists());
        store.delete().unwrap();
        let mut r = CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
        for i in 2..=4 {
            let (saved, _) = r.next_frame().unwrap().unwrap();
            assert_eq!(
                (saved.linktype, saved.ts_ns, saved.data[0]),
                (113, i * 123, i as u8)
            );
        }
        assert!(r.next_frame().unwrap().is_none());
    }

    #[test]
    fn impossible_reclamation_keeps_files_and_broken_merge_allows_tail_rescue() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(temp.path().into());
        store.push(&frame(1)).unwrap();
        assert_eq!((store.stats().retained, store.stats().pending), (0, 1));
        store.flush().unwrap();
        assert_eq!((store.stats().retained, store.stats().synced), (1, 0));
        store.finish_segment().unwrap();
        assert!(store.prune(20, 1_000_000, 1).is_err());
        assert_eq!((store.stats().synced, store.stats().pruned), (1, 0));
        let path = store.segments[0].path.clone();
        let mut ring = PacketBuffer::new(1);
        ring.push(
            Arc::new(Packet {
                frame: frame(2),
                ..Packet::default()
            }),
            &mut Vec::new(),
        );
        let dest = temp.path().join("incomplete");
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(30)
            .unwrap();
        let tail = Tail::from(ring.window);
        assert!(store.backup(&dest, &tail).is_err());
        assert!(path.exists() && !dest.join("merged.pcapng").exists());
        let recovered = store.preserve_tail(&tail).unwrap();
        let mut reader = CaptureReader::new(File::open(recovered).unwrap()).unwrap();
        assert_eq!(
            reader.next_frame().unwrap().unwrap().0.data.as_ref(),
            &[2; 4]
        );
        assert!(reader.next_frame().unwrap().is_none());
    }

    #[test]
    fn occupied_destination_does_not_consume_unspilled_tail() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(tmp.path().into());
        let mut ring = PacketBuffer::new(1);
        ring.push(
            Arc::new(Packet {
                frame: frame(9),
                ..Packet::default()
            }),
            &mut Vec::new(),
        );
        let tail = Tail::from(ring.window);
        assert!(store.backup(tmp.path(), &tail).is_err());
        let dest = tmp.path().join("retry");
        assert_eq!(store.backup(&dest, &tail).unwrap(), 1);
        let mut reader =
            CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
        assert_eq!(
            reader.next_frame().unwrap().unwrap().0.timestamp(),
            Some(9 * 123)
        );
    }

    #[test]
    fn rescue_deduplicates_overlap_and_counts_only_unprotected_ranges() {
        let mut ring = PacketBuffer::new(2);
        for id in 4..=5 {
            ring.push(
                Arc::new(Packet {
                    frame: frame(id),
                    ..Default::default()
                }),
                &mut vec![],
            );
        }
        for (start, retired, expected, gaps) in [
            (2, 2, vec![3, 4, 5, 6, 7], vec![]),
            (5, 3, vec![4, 5, 6, 7], vec![]),
            (7, 1, vec![4, 5, 7], vec![2..=3, 6..=6]),
        ] {
            let tail = Tail::recover(
                ring.window.clone(),
                (start..=7).map(frame).collect(),
                retired,
            );
            assert_eq!(tail.iter().map(|f| f.id).collect::<Vec<_>>(), expected);
            assert_eq!(tail.gaps(retired, 7), gaps);
        }
    }

    #[test]
    fn storage_failure_is_not_counted_as_success() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = SpillStore::new(temp.path().join("missing"));
        assert!(store.push(&frame(1)).is_err());
        assert_eq!(store.stats().retained, 0);
        assert!(store.prune(50, 1000, 80).is_err());
    }
}

//! Rolling storage for packets evicted from the live window. Never remove a
//! capture on implicit drop: even an interrupted backup must be recoverable.
use crate::{
    buffer::Window,
    model::Frame,
    pcap_io::{CaptureReader, Recording},
    staged::StagedFile,
};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufReader},
    path::{Path, PathBuf},
};

const SEGMENT_BYTES: u64 = 8 * 1024 * 1024;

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
}

pub struct SpillStore {
    base: PathBuf,
    directory: Option<PathBuf>,
    segments: VecDeque<Segment>,
    writer: Option<Recording>,
    next: u64,
    stats: SpillStats,
    segment_bytes: u64,
}

impl SpillStore {
    pub fn new(base: PathBuf) -> Self {
        Self {
            base,
            directory: None,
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
            builder.prefix(".pktbite-spill-");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(fs::Permissions::from_mode(0o700));
            }
            self.directory = Some(builder.tempdir_in(&self.base)?.keep());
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
    pub fn save_tail(path: &Path, tail: &Window) -> io::Result<u64> {
        if tail.is_empty() {
            return Err(io::Error::other("no live packets to save"));
        }
        let output = StagedFile::new(path)?;
        let mut writer = Recording::create(output.path(), &[], 0, 0)?;
        for packet in tail.iter() {
            writer.write(&packet.frame)?;
        }
        writer.finish()?;
        let count = writer.synced();
        drop(writer);
        output.publish()?;
        Ok(count)
    }

    pub fn preserve_tail(&mut self, tail: &Window) -> io::Result<PathBuf> {
        let path = self.ensure_directory()?.join("tail.pcapng");
        Self::save_tail(&path, tail)?;
        Ok(path)
    }

    /// Merge retained segments first, then the newest live window. Output is a
    /// fresh directory; a failed or interrupted copy never deletes its inputs.
    pub fn backup(&mut self, target: &Path, tail: &Window) -> io::Result<u64> {
        self.finish_segment()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(target)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(target)?;
        let output = StagedFile::new(&target.join("merged.pcapng"))?;
        let mut merged = Recording::create(output.path(), &[], 0, 0)?;
        for segment in &self.segments {
            let dest = StagedFile::new(&target.join(segment.path.file_name().unwrap()))?;
            let mut copy = dest.create()?;
            io::copy(&mut File::open(&segment.path)?, &mut copy)?;
            copy.sync_all()?;
            drop(copy);
            let mut reader = CaptureReader::new(BufReader::new(File::open(dest.path())?))?;
            let before = merged.count();
            while let Some((mut frame, _)) = reader.next_frame()? {
                // IDB 0 belongs to this temporary segment, not to the live
                // source. A new section here would split a physical device.
                frame.first_iface = None;
                merged.write(&frame)?;
            }
            if merged.count() - before != segment.count {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "spill segment count mismatch",
                ));
            }
            drop(reader);
            dest.publish()?;
        }
        for packet in tail.iter() {
            merged.write(&packet.frame)?;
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
            fs::remove_dir(path)?;
        }
        Ok(())
    }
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
        assert_eq!(store.backup(&dest, &ring.window).unwrap(), 3);
        assert!(store.backup(&dest, &ring.window).is_err());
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
        assert!(store.backup(&dest, &ring.window).is_err());
        assert!(path.exists() && !dest.join("merged.pcapng").exists());
        let recovered = store.preserve_tail(&ring.window).unwrap();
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
        assert!(store.backup(tmp.path(), &ring.window).is_err());
        let dest = tmp.path().join("retry");
        assert_eq!(store.backup(&dest, &ring.window).unwrap(), 1);
        let mut reader =
            CaptureReader::new(File::open(dest.join("merged.pcapng")).unwrap()).unwrap();
        assert_eq!(
            reader.next_frame().unwrap().unwrap().0.timestamp(),
            Some(9 * 123)
        );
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

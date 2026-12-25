//! Reuse a flushed live recording as the analysis backlog. No scratch copy,
//! per-packet offset table or unbounded list of rotated file descriptors.
use super::{invalid, CaptureReader};
use crate::model::Frame;
use std::{
    fs::File,
    io::{self, BufReader},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) fn part_path(base: &Path, part: u64) -> PathBuf {
    let mut name = base.file_stem().unwrap_or_default().to_owned();
    name.push(format!(".{part:04}"));
    if let Some(extension) = base.extension() {
        name.push(".");
        name.push(extension);
    }
    base.with_file_name(name)
}

/// End of a complete record, before any subsequent rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Position {
    pub(super) part: u64,
    pub(super) offset: u64,
    pub(crate) count: u64,
}

pub(crate) struct Playback {
    base: PathBuf,
    interfaces: Vec<(Arc<str>, u32, u32)>,
    reader: Option<CaptureReader<BufReader<File>>>,
}

impl Playback {
    pub(super) fn new(path: &Path, interfaces: &[(Arc<str>, u32, u32)]) -> Self {
        Self {
            base: path.to_owned(),
            interfaces: interfaces.to_vec(),
            reader: None,
        }
    }

    /// Consume exactly this published range, never buffered data from a later
    /// write. Drop the read handle at the boundary; RAM may be next in order.
    pub(crate) fn next(&mut self, span: &mut Range<Position>) -> io::Result<Frame> {
        debug_assert!(span.start.count < span.end.count);
        loop {
            if self.reader.is_none() {
                let start = span.start;
                let file = if start.part == 1 {
                    File::open(&self.base)?
                } else {
                    File::open(part_path(&self.base, start.part))?
                };
                let mut reader = CaptureReader::new(BufReader::with_capacity(128 * 1024, file))?;
                reader.seek_live(&self.interfaces, start.offset)?;
                self.reader = Some(reader);
            }
            let reader = self.reader.as_mut().unwrap();
            if let Some((mut frame, _)) = reader.next_frame()? {
                span.start.count += 1;
                span.start.offset = reader.position();
                if span.start.count == span.end.count {
                    if span.start != span.end {
                        return Err(invalid(
                            "recording changed before analysis reached its checkpoint",
                        ));
                    }
                    self.reader = None;
                }
                // These are live devices, not new offline capture sections.
                frame.first_iface = None;
                return Ok(frame);
            }
            if span.start.part == span.end.part {
                return Err(invalid("recording ended before the analysis checkpoint"));
            }
            span.start.part += 1;
            span.start.offset = 0;
            self.reader = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap_io::Recording;

    #[test]
    fn partial_recording_does_not_fabricate_a_successful_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial.pcap");
        let mut w = Recording::with_snaplen(&path, &[("test".into(), 1)], 0, 0, 256).unwrap();
        let mut reader = w.playback();
        let start = w.position();
        let p = Frame {
            iface: "test".into(),
            linktype: 1,
            snaplen: 256,
            original_len: 1,
            data: Arc::from([1]),
            ..Default::default()
        };
        w.write(&p).unwrap();
        w.finish().unwrap();
        let end = w.position();
        drop(w);
        let mut range = start..end;
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(start.offset)
            .unwrap();
        assert!(reader
            .next(&mut range)
            .unwrap_err()
            .to_string()
            .contains("checkpoint"));
        assert_eq!(range.start, start);
    }
}

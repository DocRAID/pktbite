use super::*;
use crate::model::{Direction, Frame, SourceInterface};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Atomically reserve a new private file; never truncate an existing export.
pub fn create_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn bad_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn words<const N: usize>(out: &mut impl Write, values: [u32; N]) -> io::Result<()> {
    out.write_all(values.map(u32::to_le_bytes).as_flattened())
}

fn padded(out: &mut impl Write, data: &[u8]) -> io::Result<()> {
    out.write_all(data)?;
    let padding = aligned(data.len() as u32) as usize - data.len();
    if padding != 0 {
        out.write_all(&[0; 3][..padding])?;
    }
    Ok(())
}

fn interface_size(ng: bool, name: &str) -> u32 {
    if ng {
        36 + aligned(name.len() as u32)
    } else {
        24
    }
}

fn write_interface(
    out: &mut impl Write,
    ng: bool,
    name: &str,
    linktype: u32,
    snap: u32,
) -> io::Result<u32> {
    let len = interface_size(ng, name);
    if ng {
        words(
            out,
            [
                INTERFACE,
                len,
                linktype,
                snap,
                2 | (name.len() as u32) << 16,
            ],
        )?;
        padded(out, name.as_bytes())?;
        // if_tsresol: 10^-9 seconds, then opt_endofopt and the length trailer.
        words(out, [0x0001_0009, 9, 0, len])?;
    } else {
        words(out, [PCAP_NANO, 0x0004_0002, 0, 0, snap, linktype])?;
    }
    Ok(len)
}

fn packet_size(ng: bool, frame: &Frame, captured: u32) -> u32 {
    if !ng {
        return 16 + captured;
    }
    if frame.timestamp_missing {
        return 16 + aligned(captured);
    }
    let options = match frame.direction {
        Direction::Unknown => 0,
        Direction::Inbound | Direction::Outbound => 12,
        Direction::Local => 8 + aligned(LOCAL_COMMENT.len() as u32),
    };
    32 + aligned(captured) + options
}

fn write_packet(
    out: &mut impl Write,
    ng: bool,
    interface: u32,
    frame: &Frame,
    captured: u32,
    len: u32,
) -> io::Result<()> {
    let Some(ts) = frame.timestamp() else {
        words(out, [SIMPLE, len, frame.original_len])?;
        padded(out, &frame.data)?;
        return words(out, [len]);
    };
    if !ng {
        words(
            out,
            [
                (ts / SECOND) as u32,
                (ts % SECOND) as u32,
                captured,
                frame.original_len,
            ],
        )?;
        return out.write_all(&frame.data);
    }
    words(
        out,
        [
            ENHANCED,
            len,
            interface,
            (ts >> 32) as u32,
            ts as u32,
            captured,
            frame.original_len,
        ],
    )?;
    padded(out, &frame.data)?;
    match frame.direction {
        Direction::Unknown => (),
        Direction::Inbound | Direction::Outbound => {
            let flags = if frame.direction == Direction::Inbound {
                1
            } else {
                2
            };
            words(out, [0x0004_0002, flags, 0])?;
        }
        Direction::Local => {
            words(out, [1 | (LOCAL_COMMENT.len() as u32) << 16])?;
            padded(out, LOCAL_COMMENT)?;
            words(out, [0])?;
        }
    }
    words(out, [len])
}

type Identity = (Arc<str>, u32);

// Keep the insertion order for re-emitting IDBs with identical indices on
// rotation. A single interface needs neither a hash lookup nor an Arc clone
// in the packet path.
#[derive(Default)]
struct Interfaces {
    list: Vec<(Arc<str>, u32, u32)>, // name, LINKTYPE, snapshot length
    indices: HashMap<Identity, u32>,
}

impl Interfaces {
    fn index(&self, name: &Arc<str>, linktype: u32) -> Option<u32> {
        match self.list.as_slice() {
            [] => None,
            [(first, link, _)] => (*link == linktype && first == name).then_some(0),
            _ => self.indices.get(&(name.clone(), linktype)).copied(),
        }
    }

    fn validate_new(
        &self,
        ng: bool,
        name: &str,
        linktype: u32,
        prepend: Option<&SourceInterface>,
    ) -> io::Result<()> {
        if !ng && !self.list.is_empty() {
            return Err(bad_input("classic pcap supports one interface and LINKTYPE; use .pcapng for mixed interfaces"));
        }
        if linktype > u16::MAX as u32 || prepend.is_some_and(|idb| idb.linktype > u16::MAX as u32) {
            return Err(bad_input("LINKTYPE does not fit the 16-bit capture field"));
        }
        if ng
            && (name.len() > u16::MAX as usize
                || prepend.is_some_and(|idb| idb.name.len() > u16::MAX as usize))
        {
            return Err(bad_input("pcapng interface name exceeds the option length"));
        }
        Ok(())
    }

    fn clear(&mut self) {
        self.list.clear();
        self.indices.clear();
    }

    fn add(&mut self, name: &Arc<str>, linktype: u32, snap: u32) -> u32 {
        let index = self.list.len() as u32;
        self.list.push((name.clone(), linktype, snap));
        self.indices.insert((name.clone(), linktype), index);
        index
    }
}

// Unlike IDB indices, the reader's unique names span every section in a file.
// Keep the last suffix per base so repeated names don't rescan earlier IDs.
#[derive(Default)]
struct FileNames {
    suffixes: HashMap<Arc<str>, u32>,
    bytes: usize,
}

struct ResolvedName {
    name: Arc<str>,
    advance: Option<(Arc<str>, u32)>,
}

impl FileNames {
    fn resolve(&self, raw: &Arc<str>, index: usize, pending: Option<&Arc<str>>) -> ResolvedName {
        let trimmed = raw.trim_end_matches('\0');
        let base: Arc<str> = if trimmed.is_empty() {
            format!("if{index}").into()
        } else if trimmed.len() == raw.len() {
            raw.clone()
        } else {
            trimmed.into()
        };
        let mut suffix = match self.suffixes.get(&base) {
            Some(&n) => n,
            None if pending == Some(&base) => 1,
            None => {
                return ResolvedName {
                    name: base,
                    advance: None,
                }
            }
        };
        loop {
            suffix += 1;
            let name: Arc<str> = format!("{base}#{suffix}").into();
            if pending != Some(&name) && !self.suffixes.contains_key(&name) {
                return ResolvedName {
                    name,
                    advance: Some((base, suffix)),
                };
            }
        }
    }

    fn reserve(
        &mut self,
        index: usize,
        name: &Arc<str>,
        prepend: Option<&SourceInterface>,
    ) -> io::Result<()> {
        let extra = usize::from(prepend.is_some());
        if self.suffixes.len() + extra >= MAX_INTERFACES {
            return Err(bad_input("pcapng interface count exceeds the safety limit"));
        }
        // Resolve both IDBs before committing either. An invalid packet must
        // leave the recording usable, including its next available suffix.
        let first = prepend.map(|idb| self.resolve(&idb.name, 0, None));
        let packet = self.resolve(name, index + extra, first.as_ref().map(|idb| &idb.name));
        let bytes = self.bytes + first.as_ref().map_or(0, |idb| idb.name.len()) + packet.name.len();
        if bytes > MAX_NAME_BYTES {
            return Err(bad_input("pcapng interface names exceed the safety limit"));
        }
        self.bytes = bytes;
        for idb in first.into_iter().chain([packet]) {
            if let Some((base, suffix)) = idb.advance {
                *self.suffixes.get_mut(&base).unwrap() = suffix;
            }
            self.suffixes.insert(idb.name, 1);
        }
        Ok(())
    }
}

const SECTION_SIZE: u32 = 28;

struct Segment {
    out: BufWriter<File>,
    bytes: u64,
    has_packets: bool,
    first_ts: Option<u64>,
}

impl Segment {
    fn open(path: &Path, ng: bool, interfaces: &Interfaces) -> io::Result<Self> {
        let mut segment = Self {
            out: BufWriter::with_capacity(128 * 1024, create_new(path)?),
            bytes: 0,
            has_packets: false,
            first_ts: None,
        };
        if ng {
            segment.start_section()?;
        }
        for (name, link, snap) in &interfaces.list {
            segment.bytes += u64::from(write_interface(&mut segment.out, ng, name, *link, *snap)?);
        }
        Ok(segment)
    }

    fn start_section(&mut self) -> io::Result<()> {
        // Section version 1.0, unknown length (no backpatching required).
        words(
            &mut self.out,
            [
                SECTION,
                SECTION_SIZE,
                ORDER_MAGIC,
                1,
                u32::MAX,
                u32::MAX,
                SECTION_SIZE,
            ],
        )?;
        self.bytes += u64::from(SECTION_SIZE);
        Ok(())
    }
}

/// Nanosecond recording. The first file uses the requested name; subsequent
/// files insert `.0002`, `.0003`, ... before its extension. Rotation uses the
/// packet clock so offline exports split reproducibly too.
pub struct Recording {
    path: PathBuf,
    ng: bool,
    interfaces: Interfaces,
    names: FileNames,
    rotate_bytes: u64,
    rotate_seconds: u64,
    segment: Segment,
    closed_bytes: u64,
    count: u64,
    written: u64,
    written_bytes: u64,
    synced: u64,
    files: u64,
    failed: bool,
    finished: bool,
}

impl Recording {
    pub fn create(
        path: &Path,
        interfaces: &[(Arc<str>, u32)],
        rotate_bytes: u64,
        rotate_seconds: u64,
    ) -> io::Result<Self> {
        Self::with_snaplen(path, interfaces, rotate_bytes, rotate_seconds, 0)
    }

    pub(crate) fn with_snaplen(
        path: &Path,
        interfaces: &[(Arc<str>, u32)],
        rotate_bytes: u64,
        rotate_seconds: u64,
        snaplen: u32,
    ) -> io::Result<Self> {
        let ng = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcapng"));
        let mut table = Interfaces::default();
        let mut names = FileNames::default();
        for (name, link) in interfaces {
            if table.index(name, *link).is_none() {
                table.validate_new(ng, name, *link, None)?;
                if ng {
                    names.reserve(table.list.len(), name, None)?;
                }
                table.add(
                    name,
                    *link,
                    if !ng && snaplen == 0 {
                        MAX_PACKET
                    } else {
                        snaplen
                    },
                );
            }
        }
        let segment = Segment::open(path, ng, &table)?;
        Ok(Self {
            path: path.to_owned(),
            ng,
            interfaces: table,
            names,
            rotate_bytes,
            rotate_seconds,
            segment,
            closed_bytes: 0,
            count: 0,
            written: 0,
            written_bytes: 0,
            synced: 0,
            files: 1,
            failed: false,
            finished: false,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.checkpoint()?;
        let path = replay::part_path(&self.path, self.files + 1);
        let next = Segment::open(&path, self.ng, &self.interfaces)?;
        self.closed_bytes += self.segment.bytes;
        self.segment = next;
        self.files += 1;
        Ok(())
    }

    fn add_interface(&mut self, name: &Arc<str>, linktype: u32, snap: u32) -> io::Result<u32> {
        let bytes = write_interface(&mut self.segment.out, self.ng, name, linktype, snap)?;
        self.segment.bytes += u64::from(bytes);
        Ok(self.interfaces.add(name, linktype, snap))
    }

    pub fn write(&mut self, frame: &Frame) -> io::Result<()> {
        if self.finished || self.failed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "recording already finished or failed",
            ));
        }
        // Validate before rotation or emitting even part of a record.
        let captured =
            u32::try_from(frame.data.len()).map_err(|_| bad_input("packet too large"))?;
        check_lengths(captured, frame.original_len, frame.snaplen)?;
        if !self.ng {
            let ts = frame.timestamp().ok_or_else(|| {
                bad_input("classic pcap requires a timestamp for every packet; use .pcapng")
            })?;
            if ts / SECOND > u32::MAX as u64 {
                return Err(bad_input(
                    "timestamp exceeds classic pcap range; use .pcapng",
                ));
            }
        }
        // Only infer a limit for synthetic SPBs without source metadata.
        // In pcapng a zero snap length means unlimited, unlike classic pcap.
        let mut snap = frame.snaplen;
        if !self.ng && snap == 0 {
            snap = MAX_PACKET;
        }
        if frame.timestamp_missing && captured < frame.original_len {
            if captured == 0 || (snap != 0 && snap != captured) {
                return Err(bad_input(
                    "simple packet length cannot be encoded with this snapshot length",
                ));
            }
            snap = captured;
        }

        // SPBs always refer to IDB 0. Preserve that slot even when filtering
        // or packet order makes a different IDB appear first in the export.
        let first = frame.first_iface.as_deref().filter(|_| self.ng);
        let primary =
            first.is_some_and(|idb| idb.name == frame.iface && idb.linktype == frame.linktype);
        if let Some(idb) = first {
            if (primary && snap != idb.snaplen) || (!primary && frame.timestamp_missing) {
                return Err(bad_input("packet contradicts the source pcapng interface"));
            }
        }
        let mut index = self.interfaces.index(&frame.iface, frame.linktype);
        let incompatible = index.is_some_and(|i| {
            let limit = self.interfaces.list[i as usize].2;
            (limit != 0 && captured > limit)
                || (frame.timestamp_missing && captured < frame.original_len && limit != captured)
                || (self.ng && frame.snaplen != 0 && frame.snaplen != limit)
        });
        if !self.ng && incompatible {
            return Err(bad_input("packet exceeds the classic pcap snapshot length"));
        }
        let new_section = self
            .interfaces
            .list
            .first()
            .is_some_and(|(name, link, limit)| {
                incompatible
                    || (frame.timestamp_missing && index != Some(0))
                    || first.is_some_and(|idb| {
                        idb.name != *name || idb.linktype != *link || idb.snaplen != *limit
                    })
            });
        if new_section {
            index = None;
        }
        let prepend =
            first.filter(|_| !primary && (new_section || self.interfaces.list.is_empty()));
        let header = if index.is_none() {
            self.interfaces
                .validate_new(self.ng, &frame.iface, frame.linktype, prepend)?;
            interface_size(self.ng, &frame.iface)
                + prepend.map_or(0, |idb| interface_size(true, &idb.name))
                + if new_section { SECTION_SIZE } else { 0 }
        } else {
            0
        };
        let len = packet_size(self.ng, frame, captured);
        let size_limit = self.rotate_bytes != 0
            && self.segment.has_packets
            && self.segment.bytes + u64::from(header + len) > self.rotate_bytes;
        let time_limit = self.rotate_seconds != 0
            && self
                .segment
                .first_ts
                .zip(frame.timestamp())
                .is_some_and(|(start, now)| {
                    now.saturating_sub(start) / SECOND >= self.rotate_seconds
                });
        let rotate = size_limit || time_limit;
        if self.ng && (rotate || index.is_none()) {
            let current = if new_section {
                &[][..]
            } else {
                self.interfaces.list.as_slice()
            };
            // Rotation repeats only the active section. If that was the
            // entire file, its resolved names can be reused unchanged.
            let mut rotated = None;
            if rotate && current.len() != self.names.suffixes.len() {
                let names = rotated.insert(FileNames::default());
                for (i, (name, _, _)) in current.iter().enumerate() {
                    names.reserve(i, name, None)?;
                }
            }
            if index.is_none() {
                rotated.as_mut().unwrap_or(&mut self.names).reserve(
                    current.len(),
                    &frame.iface,
                    prepend,
                )?;
            }
            if let Some(names) = rotated {
                self.names = names;
            }
        }
        if new_section {
            self.interfaces.clear();
        }
        // Rotation already emits a section header. Reuse it rather than
        // repeating the previous section's incompatible interface table.
        if rotate {
            self.rotate().inspect_err(|_| self.failed = true)?;
        }
        // An I/O failure may leave a partial block. Never append another packet
        // after it or silently report a successful finish.
        self.failed = true;
        if new_section && !rotate {
            self.segment.start_section()?;
        }
        if let Some(idb) = prepend {
            self.add_interface(&idb.name, idb.linktype, idb.snaplen)?;
        }
        let index = match index {
            Some(index) => index,
            None => self.add_interface(&frame.iface, frame.linktype, snap)?,
        };
        write_packet(&mut self.segment.out, self.ng, index, frame, captured, len)?;
        self.segment.bytes += u64::from(len);
        self.segment.has_packets = true;
        if self.segment.first_ts.is_none() {
            self.segment.first_ts = frame.timestamp();
        }
        self.count += 1;
        self.failed = false;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.check_io()?;
        self.segment
            .out
            .flush()
            .inspect_err(|_| self.failed = true)?;
        self.written = self.count;
        self.written_bytes = self.bytes();
        Ok(())
    }

    /// Flush and sync the current file without closing the recording.
    pub fn checkpoint(&mut self) -> io::Result<()> {
        self.flush()?;
        self.segment
            .out
            .get_ref()
            .sync_all()
            .inspect_err(|_| self.failed = true)?;
        self.synced = self.written;
        Ok(())
    }

    fn check_io(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "previous recording I/O failed; capture may be incomplete",
            ));
        }
        Ok(())
    }

    pub fn finish(&mut self) -> io::Result<()> {
        if !self.finished {
            // The recording worker may already have completed its terminal
            // checkpoint. Header-only files still need their first sync.
            if self.count == 0 || self.synced != self.count {
                self.checkpoint()?;
            }
            self.finished = true;
        }
        self.check_io()?;
        if !self.ng && self.interfaces.list.is_empty() {
            return Err(bad_input("empty recording: cannot infer a classic pcap LINKTYPE without an interface or a packet; use .pcapng"));
        }
        Ok(())
    }

    pub(crate) fn position(&self) -> Position {
        Position {
            part: self.files,
            offset: self.segment.bytes,
            count: self.count,
        }
    }

    /// Live devices are all known at startup. Every rotated file starts
    /// with the same ordered interface table, regardless of packet order.
    pub(crate) fn playback(&self) -> Playback {
        Playback::new(&self.path, &self.interfaces.list)
    }

    pub fn bytes(&self) -> u64 {
        self.closed_bytes + self.segment.bytes
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    /// Packets confirmed by a successful flush, including rotated files.
    pub fn written(&self) -> u64 {
        self.written
    }
    /// Logical bytes (including headers) through the last successful flush.
    pub fn written_bytes(&self) -> u64 {
        self.written_bytes
    }
    /// Packets confirmed by a successful sync_all, including rotated files.
    pub fn synced(&self) -> u64 {
        self.synced
    }
    pub fn files(&self) -> u64 {
        self.files
    }
}

#[test]
fn failed_append_or_flush_cannot_confirm_more_data() {
    for buffered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("failure.pcapng");
        let mut out = Recording::create(&path, &[], 0, 0).unwrap();
        let packet = Frame {
            iface: "eth".into(),
            linktype: 1,
            original_len: 1,
            data: Arc::from([1]),
            ..Frame::default()
        };
        out.write(&packet).unwrap();
        out.checkpoint().unwrap();
        out.write(&packet).unwrap();
        out.flush().unwrap();
        let bytes = out.written_bytes();

        // A read-only file fails deterministically on the first OS write.
        // Buffering postpones that error until after write() accepts the packet.
        out.segment.out =
            BufWriter::with_capacity(if buffered { 4096 } else { 1 }, File::open(&path).unwrap());
        if buffered {
            out.write(&packet).unwrap();
            assert!(out.flush().is_err());
        } else {
            assert!(out.write(&packet).is_err());
        }
        assert!(out.write(&packet).is_err());
        assert!(out.checkpoint().is_err());
        assert!(out.finish().is_err());
        assert_eq!(out.count(), if buffered { 3 } else { 2 });
        assert_eq!(
            (out.written(), out.synced(), out.written_bytes()),
            (2, 1, bytes)
        );
    }
}

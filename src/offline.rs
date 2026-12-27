//! Sequential dissection plus an on-demand byte store. A file is never mapped
//! into the process: concurrent truncation returns an I/O error, not a fault.
use crate::{
    extension::EndReason,
    flow::{Analyzer, Snapshot},
    live::MAX_FLOWS,
    model::{Analysis, AnalysisLevel, Direction, Frame, Packet, SourceInterface},
    parse,
    pcap_io::{CaptureReader, ReadStep},
    source::Source,
};
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

mod notes;

const PAGE: usize = 65_536;
const CACHE_PACKETS: usize = 512;
const CACHE_BYTES: usize = 8 * 1024 * 1024;
const INDEX_SIZE: usize = 64;
type Row = [u8; INDEX_SIZE];

struct Location {
    offset: u64,
    interface: u32,
    captured: u32,
    original: u32,
    ts_ns: u64,
    timestamp_missing: bool,
    direction: Direction,
    analysis: Analysis,
    note: Option<u64>,
}

// Fixed-size private scratch records allow direct lookup in O(1). Presence bits
// keep a real zero RTT distinguishable from a missing measurement.
impl Location {
    fn encode(&self) -> Row {
        let a = self.analysis;
        let flags = u8::from(a.retransmission)
            | (u8::from(a.duplicate_ack) << 1)
            | (u8::from(a.out_of_order) << 2)
            | (u8::from(a.zero_window) << 3)
            | (u8::from(a.rtt_ns.is_some()) << 4)
            | (u8::from(a.dns_ns.is_some()) << 5)
            | (u8::from(self.timestamp_missing) << 6)
            | (u8::from(self.note.is_some()) << 7);
        let mut row = [0; INDEX_SIZE];
        for (chunk, value) in row.as_chunks_mut::<8>().0.iter_mut().zip([
            self.offset,
            self.ts_ns,
            a.session,
            a.rtt_ns.unwrap_or(0),
            self.note.or(a.dns_ns).unwrap_or(0),
        ]) {
            *chunk = value.to_ne_bytes();
        }
        row[40..44].copy_from_slice(&self.interface.to_ne_bytes());
        row[44..48].copy_from_slice(&self.captured.to_ne_bytes());
        row[48..52].copy_from_slice(&self.original.to_ne_bytes());
        row[52] = flags;
        row[53] = match self.direction {
            Direction::Inbound => 1,
            Direction::Outbound => 2,
            Direction::Local => 3,
            Direction::Unknown => 0,
        };
        row[54] = a.window_scale.unwrap_or(u8::MAX);
        row[55] = u8::from(a.relative_seq.is_some())
            | (u8::from(a.relative_ack.is_some()) << 1)
            | (u8::from(a.fully_retransmitted) << 2)
            | (u8::from(a.fast_retransmission) << 3)
            | (u8::from(a.sack_gap) << 4);
        row[56..60].copy_from_slice(&a.relative_seq.unwrap_or(0).to_ne_bytes());
        row[60..64].copy_from_slice(&a.relative_ack.unwrap_or(0).to_ne_bytes());
        row
    }

    fn decode(row: &Row) -> Self {
        let long = |i: usize| u64::from_ne_bytes(row[i..i + 8].try_into().unwrap());
        let word = |i: usize| u32::from_ne_bytes(row[i..i + 4].try_into().unwrap());
        let flags = row[52];
        Self {
            offset: long(0),
            ts_ns: long(8),
            timestamp_missing: flags & 64 != 0,
            note: (flags & 128 != 0).then(|| long(32)),
            interface: word(40),
            captured: word(44),
            original: word(48),
            direction: match row[53] {
                1 => Direction::Inbound,
                2 => Direction::Outbound,
                3 => Direction::Local,
                _ => Direction::Unknown,
            },
            analysis: Analysis {
                session: long(16),
                retransmission: flags & 1 != 0,
                window_scale: (row[54] != u8::MAX).then_some(row[54]),
                relative_seq: (row[55] & 1 != 0).then(|| word(56)),
                relative_ack: (row[55] & 2 != 0).then(|| word(60)),
                fully_retransmitted: row[55] & 4 != 0,
                fast_retransmission: row[55] & 8 != 0,
                sack_gap: row[55] & 16 != 0,
                duplicate_ack: flags & 2 != 0,
                out_of_order: flags & 4 != 0,
                zero_window: flags & 8 != 0,
                rtt_ns: (flags & 16 != 0).then(|| long(24)),
                dns_ns: (flags & (32 | 128) == 32).then(|| long(32)),
            },
        }
    }
}

/// Keep the entire current page addressable, including the bytes before a
/// lookup. A backward scan must not refill 128 KiB for every index row.
struct ReaderAt {
    input: BufReader<File>,
    page: Option<u64>,
}

impl ReaderAt {
    fn new(file: File) -> Self {
        Self {
            input: BufReader::with_capacity(128 * 1024, file),
            page: None,
        }
    }

    fn append(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.page = None;
        self.input.seek(SeekFrom::Start(offset))?;
        self.input.get_mut().write_all(bytes)
    }

    fn read(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = buf.len() as u64;
        let capacity = self.input.capacity() as u64;
        if len >= capacity {
            self.page = None;
            self.input.seek(SeekFrom::Start(offset))?;
            return self.input.read_exact(buf);
        }
        let end = offset + len;
        let start = match self.page {
            Some(start) if offset >= start && end <= start + self.input.buffer().len() as u64 => {
                start
            }
            _ => {
                let aligned = offset - offset % capacity;
                // A straddling record needs just one refill as well.
                let start = if end <= aligned + capacity {
                    aligned
                } else {
                    offset
                };
                let available = self.input.buffer().len();
                if self
                    .page
                    .take()
                    .is_some_and(|old| old + available as u64 == start)
                {
                    self.input.consume(available);
                } else {
                    self.input.seek(SeekFrom::Start(start))?;
                }
                if (self.input.fill_buf()?.len() as u64) < end - start {
                    // A short file read need not mean EOF. Do not cache it
                    // under a stale page address, even when the retry fails.
                    self.input.seek(SeekFrom::Start(offset))?;
                    return self.input.read_exact(buf);
                }
                self.page = Some(start);
                start
            }
        };
        buf.copy_from_slice(
            &self.input.buffer()[(offset - start) as usize..(end - start) as usize],
        );
        Ok(())
    }
}

#[derive(Default)]
struct Index {
    disk: Option<ReaderAt>,
    saved: u64,
    tail: Vec<Row>,
}

impl Index {
    fn push(&mut self, row: Row) -> io::Result<()> {
        if self.tail.len() == PAGE {
            if self.disk.is_none() {
                self.disk = Some(ReaderAt::new(tempfile::tempfile()?));
            }
            self.disk
                .as_mut()
                .unwrap()
                .append(self.saved * INDEX_SIZE as u64, self.tail.as_flattened())?;
            self.saved += self.tail.len() as u64;
            self.tail.clear();
        }
        self.tail.push(row);
        Ok(())
    }
    fn len(&self) -> u64 {
        self.saved + self.tail.len() as u64
    }
    fn location(&mut self, id: u64) -> io::Result<Location> {
        if id == 0 || id > self.len() {
            return Err(io::Error::other(format!("packet #{id} is not indexed")));
        }
        if id > self.saved {
            return Ok(Location::decode(&self.tail[(id - 1 - self.saved) as usize]));
        }
        let mut row = [0; INDEX_SIZE];
        self.disk
            .as_mut()
            .unwrap()
            .read((id - 1) * INDEX_SIZE as u64, &mut row)?;
        Ok(Location::decode(&row))
    }
}

/// Bounded FIFO of rendered packets. Bulk filtering and export bypass this cache.
#[derive(Default)]
struct Cache {
    entries: HashMap<u64, Arc<Packet>>,
    order: VecDeque<u64>,
    bytes: usize,
    selected: Option<Arc<Packet>>,
}

impl Cache {
    fn get(&self, id: u64) -> Option<&Arc<Packet>> {
        self.selected
            .as_ref()
            .filter(|p| p.frame.id == id)
            .or_else(|| self.entries.get(&id))
    }
    fn insert(&mut self, p: Arc<Packet>) {
        let bytes = p.retained_bytes();
        if bytes > CACHE_BYTES {
            return;
        }
        while self.entries.len() >= CACHE_PACKETS || self.bytes + bytes > CACHE_BYTES {
            let Some(first) = self.order.pop_front() else {
                break;
            };
            self.bytes -= self.entries.remove(&first).unwrap().retained_bytes();
        }
        self.bytes += bytes;
        self.order.push_back(p.frame.id);
        self.entries.insert(p.frame.id, p);
    }
}

struct IndexedInterface {
    source: SourceInterface,
    first: Option<Arc<SourceInterface>>,
}

pub struct Offline {
    input: Option<CaptureReader<BufReader<File>>>,
    data: ReaderAt,
    source: Source,
    failure: Option<(io::ErrorKind, String)>,
    index: Index,
    notes: notes::Notes,
    names: HashMap<(Arc<str>, u32), u32>,
    interfaces: Vec<IndexedInterface>,
    local: Vec<IpAddr>,
    cache: Cache,
    analyzer: Analyzer,
    progress: u64,
    warning: Option<String>,
}

impl Drop for Offline {
    fn drop(&mut self) {
        if self.loading() {
            self.analyzer.finish_events(
                None,
                if std::thread::panicking() {
                    EndReason::Failed
                } else {
                    EndReason::Cancelled
                },
            );
        }
    }
}

impl Offline {
    pub fn open(path: &Path, local: Vec<IpAddr>, level: AnalysisLevel) -> io::Result<Self> {
        Self::configured(path, local, level, None)
    }

    pub fn open_with_events(
        path: &Path,
        local: Vec<IpAddr>,
        level: AnalysisLevel,
        events: crate::extension::Publisher,
    ) -> io::Result<Self> {
        Self::configured(path, local, level, Some(events))
    }

    fn configured(
        path: &Path,
        local: Vec<IpAddr>,
        level: AnalysisLevel,
        events: Option<crate::extension::Publisher>,
    ) -> io::Result<Self> {
        let opened = (|| {
            let file = File::open(path)?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::other(
                    "offline navigation requires a regular file",
                ));
            }
            let source = Source::new(&meta);
            let data = File::open(path)?;
            source.check(&data)?;
            let reader = CaptureReader::new(BufReader::with_capacity(256 * 1024, file))?;
            Ok((reader, ReaderAt::new(data), source))
        })();
        let (reader, data, source) = opened.inspect_err(|_| {
            if let Some(events) = &events {
                events.end(EndReason::Failed);
            }
        })?;
        Ok(Self {
            input: Some(reader),
            data,
            source,
            failure: None,
            index: Index::default(),
            notes: notes::Notes::default(),
            names: HashMap::new(),
            interfaces: Vec::new(),
            local,
            cache: Cache::default(),
            analyzer: Analyzer::configured(MAX_FLOWS, level, events),
            progress: 0,
            warning: None,
        })
    }
    pub fn len(&self) -> u64 {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn loading(&self) -> bool {
        self.input.is_some()
    }
    /// Only a validated prefix is indexed when this is set. A bad first
    /// record, changed source or temporary index failure is still fatal.
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }
    pub fn percent(&self) -> u64 {
        if self.loading() || self.warning.is_some() || self.failure.is_some() {
            (self.progress.saturating_mul(100) / self.source.len.max(1)).min(99)
        } else {
            100
        }
    }
    pub fn level(&self) -> AnalysisLevel {
        self.analyzer.level()
    }
    pub fn snapshot(&self, limit: usize) -> Snapshot {
        self.analyzer.snapshot(0, limit)
    }
    pub fn check_source(&self) -> io::Result<()> {
        self.source.check(self.data.input.get_ref())
    }

    /// Limit interactive indexing to short quanta, including on large snaplen files.
    pub fn step(&mut self, observe: impl FnMut(&Packet)) -> io::Result<()> {
        if let Some((kind, message)) = &self.failure {
            return Err(io::Error::new(*kind, message.clone()));
        }
        let result = self.index_batch(observe);
        if let Err(e) = &result {
            self.input = None;
            self.failure = Some((e.kind(), e.to_string()));
            self.analyzer.finish_events(None, EndReason::Failed);
        } else if self.loading() {
            self.analyzer.publish_progress();
        } else {
            let reason = if self.warning.is_some() {
                EndReason::Partial
            } else {
                EndReason::Complete
            };
            self.analyzer.finish_events(None, reason);
        }
        result
    }

    fn index_batch(&mut self, mut observe: impl FnMut(&Packet)) -> io::Result<()> {
        let start = Instant::now();
        let Some(reader) = &mut self.input else {
            return Ok(());
        };
        let initial = self.progress;
        let budget = Duration::from_millis(8);
        for _ in 0..4096 {
            let (frame, offset) = match reader.step() {
                Ok(ReadStep::Frame(frame, offset)) => (frame, offset),
                Ok(ReadStep::Pending(consumed)) => {
                    self.progress = consumed;
                    if consumed.saturating_sub(initial) >= 4 * 1024 * 1024
                        || start.elapsed() >= budget
                    {
                        break;
                    }
                    continue;
                }
                Ok(ReadStep::Eof) => {
                    self.input = None;
                    self.check_source()?;
                    break;
                }
                Err(e)
                    if self.index.len() > 0
                        && matches!(
                            e.kind(),
                            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                        ) =>
                {
                    self.input = None;
                    self.check_source()?;
                    self.warning = Some(e.to_string());
                    break;
                }
                Err(e) => return Err(e),
            };
            let identity = (frame.iface.clone(), frame.linktype);
            let interface = *self.names.entry(identity).or_insert_with(|| {
                let ix = self.interfaces.len() as u32;
                self.interfaces.push(IndexedInterface {
                    source: SourceInterface {
                        name: frame.iface.clone(),
                        linktype: frame.linktype,
                        snaplen: frame.snaplen,
                    },
                    first: frame.first_iface.clone(),
                });
                ix
            });
            let p = self.analyzer.process(frame, &self.local);
            let row = Location {
                offset,
                interface,
                ts_ns: p.frame.ts_ns,
                timestamp_missing: p.frame.timestamp_missing,
                original: p.frame.original_len,
                captured: p.frame.data.len() as u32,
                direction: p.frame.direction,
                analysis: p.analysis,
                note: self.notes.store(&p)?,
            };
            self.index.push(row.encode())?;
            self.progress = self.progress.max(offset + p.frame.data.len() as u64);
            observe(&p);
            if start.elapsed() >= budget {
                break;
            }
        }
        Ok(())
    }

    fn read(&mut self, id: u64, loc: Location) -> io::Result<Packet> {
        let interface = &self.interfaces[loc.interface as usize];
        let mut data: Arc<[u8]> = std::iter::repeat_n(0, loc.captured as usize).collect();
        self.data
            .read(loc.offset, Arc::get_mut(&mut data).unwrap())?;
        let mut p = parse::decode(
            Frame {
                id,
                ts_ns: loc.ts_ns,
                timestamp_missing: loc.timestamp_missing,
                iface: interface.source.name.clone(),
                linktype: interface.source.linktype,
                snaplen: interface.source.snaplen,
                first_iface: interface.first.clone(),
                original_len: loc.original,
                direction: loc.direction,
                data,
            },
            self.level(),
        );
        p.analysis = loc.analysis;
        self.notes.restore(loc.note, &mut p)?;
        Ok(p)
    }

    /// Pin only the selected frame outside the ordinary FIFO. Rendering the
    /// rest of the viewport must not evict it before Preview or Detail reads it.
    pub fn pin_selection(&mut self, id: Option<u64>) -> io::Result<()> {
        if self.cache.selected.as_ref().map(|p| p.frame.id) != id {
            self.cache.selected = None;
            if let Some(id) = id {
                self.cache.selected = Some(self.packet(id)?);
            }
        }
        Ok(())
    }

    pub fn packet(&mut self, id: u64) -> io::Result<Arc<Packet>> {
        if let Some(p) = self.cache.get(id) {
            return Ok(p.clone());
        }
        let loc = self.index.location(id)?;
        let packet = Arc::new(self.read(id, loc)?);
        self.cache.insert(packet.clone());
        Ok(packet)
    }

    /// Raw hex searches don't need dissection, a full-frame allocation, or any
    /// replay notes. A scratch buffer belongs to the cancellable search job.
    pub(crate) fn raw_piece<'a>(
        &'a mut self,
        id: u64,
        offset: usize,
        limit: usize,
        scratch: &'a mut Vec<u8>,
    ) -> io::Result<(&'a [u8], usize)> {
        if let Some(p) = self.cache.get(id) {
            let data = &p.frame.data;
            return Ok((&data[offset..data.len().min(offset + limit)], data.len()));
        }
        let loc = self.index.location(id)?;
        let len = loc.captured as usize;
        let count = (len - offset).min(limit);
        if scratch.len() < count {
            scratch.resize(count, 0);
        }
        let piece = &mut scratch[..count];
        self.data.read(loc.offset + offset as u64, piece)?;
        Ok((piece, len))
    }

    /// For stream reconstruction, reject other sessions using only index metadata.
    pub fn visit(
        &mut self,
        id: u64,
        session: Option<u64>,
        mut f: impl FnMut(&Packet) -> io::Result<()>,
    ) -> io::Result<()> {
        let loc = self.index.location(id)?;
        if session.is_none_or(|s| s == loc.analysis.session) {
            if let Some(p) = self.cache.get(id) {
                f(p)?;
            } else {
                f(&self.read(id, loc)?)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap_io::Recording;

    #[test]
    fn disk_index_seeks_both_ways_and_preserves_zero_timing_and_flags() {
        let mut index = Index::default();
        for i in 1..=(2 * PAGE + 5) as u64 {
            index
                .push(
                    Location {
                        offset: i * 100,
                        note: None,
                        interface: 1,
                        captured: 99,
                        original: 120,
                        ts_ns: i * 3,
                        timestamp_missing: i % 3 == 0,
                        direction: Direction::Outbound,
                        analysis: Analysis {
                            session: i / 11,
                            duplicate_ack: true,
                            relative_seq: Some(0),
                            relative_ack: Some(u32::MAX),
                            window_scale: Some(0),
                            fast_retransmission: i % 2 == 0,
                            sack_gap: true,
                            fully_retransmitted: true,
                            dns_ns: Some(0),
                            ..Analysis::default()
                        },
                    }
                    .encode(),
                )
                .unwrap();
        }
        assert_eq!(index.tail.len(), 5);
        for i in [PAGE as u64 + 2, 1, index.len(), PAGE as u64, 3] {
            let loc = index.location(i).unwrap();
            assert_eq!(
                (loc.offset, loc.ts_ns, loc.direction),
                (i * 100, i * 3, Direction::Outbound)
            );
            assert_eq!(
                (
                    loc.analysis.session,
                    loc.analysis.dns_ns,
                    loc.analysis.rtt_ns
                ),
                (i / 11, Some(0), None)
            );
            assert!(loc.analysis.duplicate_ack);
            assert_eq!(loc.analysis.relative_seq, Some(0));
            assert_eq!(loc.analysis.relative_ack, Some(u32::MAX));
            assert_eq!(loc.analysis.window_scale, Some(0));
            assert_eq!(loc.analysis.fast_retransmission, i % 2 == 0);
            assert!(loc.analysis.sack_gap && loc.analysis.fully_retransmitted);
            assert_eq!(loc.timestamp_missing, i % 3 == 0);
        }
    }

    #[test]
    fn reverse_scan_reuses_pages_including_unaligned_rows() {
        let mut input = tempfile::tempfile().unwrap();
        let rows = 12_000u64;
        let mut row = [0; INDEX_SIZE];
        for id in 1..=rows {
            row[..8].copy_from_slice(&id.to_ne_bytes());
            input.write_all(&row).unwrap();
        }
        let mut reader = ReaderAt::new(input);
        let mut positions = std::collections::HashSet::new();
        for id in (1..=rows).rev() {
            reader.read((id - 1) * INDEX_SIZE as u64, &mut row).unwrap();
            assert_eq!(u64::from_ne_bytes(row[..8].try_into().unwrap()), id);
            // File position includes read-ahead. An unaligned backward
            // lookup per row would leave thousands of distinct positions.
            if id % 97 == 0 {
                positions.insert(reader.input.get_mut().stream_position().unwrap());
            }
        }
        assert!(positions.len() < 16, "read-ahead endpoints: {positions:?}");
    }

    #[test]
    fn short_read_does_not_offset_the_next_packet() {
        let mut input = tempfile::tempfile().unwrap();
        input.write_all(b"abcdefgh").unwrap();
        input.rewind().unwrap();
        let mut reader = ReaderAt::new(input);
        let mut buf = [0; 4];
        reader.read(0, &mut buf).unwrap();
        assert!(reader.read(6, &mut buf).is_err());
        reader.read(4, &mut buf).unwrap();
        assert_eq!(&buf, b"efgh");
    }

    #[test]
    fn a_long_metadata_tail_yields_before_eof_without_publishing_a_packet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.pcapng");
        Recording::create(&path, &[], 0, 0)
            .unwrap()
            .finish()
            .unwrap();
        let mut w = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let start = w.seek(SeekFrom::End(0)).unwrap();
        let len = 5 * 1024 * 1024u32;
        w.write_all(&0x12345678u32.to_le_bytes()).unwrap();
        w.write_all(&len.to_le_bytes()).unwrap();
        w.seek(SeekFrom::Start(start + u64::from(len) - 4)).unwrap();
        w.write_all(&len.to_le_bytes()).unwrap();
        drop(w);
        let mut file = Offline::open(&path, vec![], AnalysisLevel::Capture).unwrap();
        file.step(|_| panic!("unexpected packet")).unwrap();
        assert!(file.loading() && file.progress > start && file.percent() < 100);
        while file.loading() {
            file.step(|_| panic!("unexpected packet")).unwrap();
        }
        assert_eq!((file.percent(), file.warning(), file.len()), (100, None, 0));
    }

    #[test]
    fn malformed_first_record_cannot_be_skipped_and_disconnects_the_feed() {
        use crate::extension::{channel, Interests};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.pcap");
        let mut out = Recording::create(&path, &[("lan".into(), 1)], 0, 0).unwrap();
        for ns in [10, 20] {
            out.write(&Frame {
                ts_ns: ns,
                iface: "lan".into(),
                linktype: 1,
                ..Default::default()
            })
            .unwrap();
        }
        out.finish().unwrap();
        drop(out);
        let mut edit = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        edit.seek(SeekFrom::Start(28)).unwrap();
        edit.write_all(&1_000_000_000u32.to_le_bytes()).unwrap();
        drop(edit);
        let (tx, rx) = channel(
            Interests {
                statistics: true,
                ..Default::default()
            },
            1,
        );
        let mut file =
            Offline::open_with_events(&path, vec![], AnalysisLevel::Standard, tx).unwrap();
        for _ in 0..2 {
            assert!(file.step(|_| panic!("invalid prefix")).is_err());
            assert!(!file.loading() && file.is_empty() && file.percent() < 100);
            assert_eq!(rx.end_reason(), Some(EndReason::Failed));
            assert!(matches!(
                rx.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Disconnected)
            ));
        }
    }

    #[test]
    fn damaged_tail_keeps_the_validated_prefix_but_batch_still_fails_closed() {
        use crate::{export, filter::DisplayFilter};
        use std::fs;
        for (name, corrupt) in [("broken.pcap", false), ("broken.pcapng", true)] {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join(name);
            let output = tmp.path().join("recovered.pcapng");
            let mut w = Recording::create(&source, &[], 0, 0).unwrap();
            for id in 1..=3 {
                w.write(&Frame {
                    ts_ns: id,
                    linktype: 1,
                    original_len: 1,
                    iface: "eth0".into(),
                    data: Arc::from([id as u8]),
                    ..Frame::default()
                })
                .unwrap();
            }
            w.finish().unwrap();
            drop(w);
            let mut bytes = fs::read(&source).unwrap();
            if corrupt {
                *bytes.last_mut().unwrap() ^= 1;
            } else {
                bytes.pop();
            }
            fs::write(&source, &bytes).unwrap();
            let mode = AnalysisLevel::Standard;
            let filter = DisplayFilter::parse("").unwrap();
            assert!(export::convert(&source, &output, &filter, &[], mode).is_err());
            assert!(!output.exists());
            let (tx, rx) = crate::extension::channel(Default::default(), 1);
            let mut file = Offline::open_with_events(&source, vec![], mode, tx).unwrap();
            while file.loading() {
                file.step(|_| {}).unwrap();
            }
            assert_eq!(rx.end_reason(), Some(EndReason::Partial));
            assert!(file.warning().is_some() && file.percent() < 100);
            assert_eq!(file.len(), 2);
            assert!(file.packet(3).is_err());
            let mut exporter = export::Exporter::create(&output).unwrap();
            for id in 1..=file.len() {
                file.visit(id, None, |p| exporter.write(p)).unwrap();
            }
            assert_eq!(exporter.finish().unwrap(), 2);
            let mut saved = CaptureReader::new(File::open(output).unwrap()).unwrap();
            for expected in [1, 2] {
                assert_eq!(&*saved.next_frame().unwrap().unwrap().0.data, &[expected]);
            }
            assert!(saved.next_frame().unwrap().is_none());
            assert_eq!(fs::read(source).unwrap(), bytes);
        }
    }

    #[test]
    fn selected_oversize_packet_is_shared_across_rows_preview_and_visitors() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("oversize.pcapng");
        let mut w = Recording::create(&path, &[], 0, 0).unwrap();
        let frame = Frame {
            original_len: CACHE_BYTES as u32 + 1,
            data: vec![7; CACHE_BYTES + 1].into(),
            linktype: 1,
            iface: "wide".into(),
            ..Frame::default()
        };
        w.write(&frame).unwrap();
        w.write(&frame).unwrap();
        w.finish().unwrap();
        drop((frame, w));
        let mut file = Offline::open(&path, vec![], AnalysisLevel::Capture).unwrap();
        while file.loading() {
            file.step(|_| {}).unwrap();
        }
        file.pin_selection(Some(1)).unwrap();
        let selected = file.packet(1).unwrap();
        assert_eq!(file.packet(2).unwrap().frame.id, 2);
        assert!(Arc::ptr_eq(&selected, &file.packet(1).unwrap()));
        file.visit(1, None, |p| {
            assert!(Arc::ptr_eq(&p.frame.data, &selected.frame.data));
            Ok(())
        })
        .unwrap();
        let mut scratch = Vec::new();
        let (data, _) = file.raw_piece(1, CACHE_BYTES, 1, &mut scratch).unwrap();
        assert_eq!(data.as_ptr(), selected.frame.data[CACHE_BYTES..].as_ptr());
        let old = Arc::downgrade(&selected);
        drop(selected);
        file.pin_selection(Some(2)).unwrap();
        assert!(old.upgrade().is_none());
    }

    #[test]
    fn lazy_reads_survive_eviction_and_never_substitute_a_changed_capture() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("trace.pcapng");
        let mut writer = Recording::create(&path, &[], 0, 0).unwrap();
        for i in 1u64..=600 {
            writer
                .write(&Frame {
                    ts_ns: i * 7,
                    original_len: 10,
                    linktype: 1,
                    iface: Arc::from("ethernet"),
                    data: Arc::from(i.to_be_bytes()),
                    ..Frame::default()
                })
                .unwrap();
        }
        writer.finish().unwrap();
        drop(writer);
        let mut file = Offline::open(&path, Vec::new(), AnalysisLevel::Standard).unwrap();
        while file.loading() {
            file.step(|_| {}).unwrap();
        }
        assert_eq!(file.snapshot(0).total.packets, 600);
        assert_eq!(file.snapshot(1).interfaces[0].1.total.packets, 600);
        for i in (1u64..=600).chain([2, 1, 599]) {
            let p = file.packet(i).unwrap();
            assert_eq!(p.frame.data.as_ref(), &i.to_be_bytes());
            assert_eq!(p.frame.ts_ns, i * 7);
        }
        assert_eq!(file.cache.entries.len(), CACHE_PACKETS);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(32)
            .unwrap();
        assert!(file.check_source().is_err());
    }
}

use super::*;
use crate::model::{Direction, Frame};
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

fn write_interface(out: &mut impl Write, ng: bool, name: &str, linktype: u32) -> io::Result<u32> {
    let len = interface_size(ng, name);
    if ng {
        words(
            out,
            [
                INTERFACE,
                len,
                linktype,
                MAX_PACKET,
                2 | (name.len() as u32) << 16,
            ],
        )?;
        padded(out, name.as_bytes())?;
        // if_tsresol: 10^-9 seconds, then opt_endofopt and the length trailer.
        words(out, [0x0001_0009, 9, 0, len])?;
    } else {
        words(out, [PCAP_NANO, 0x0004_0002, 0, 0, MAX_PACKET, linktype])?;
    }
    Ok(len)
}

fn packet_size(ng: bool, frame: &Frame, captured: u32) -> u32 {
    if !ng {
        return 16 + captured;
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
    let ts = frame.ts_ns;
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
    list: Vec<Identity>,
    indices: HashMap<Identity, u32>,
    name_bytes: usize,
}

impl Interfaces {
    fn index(&self, name: &Arc<str>, linktype: u32) -> Option<u32> {
        match self.list.as_slice() {
            [] => None,
            [(first, link)] => (*link == linktype && first == name).then_some(0),
            _ => self.indices.get(&(name.clone(), linktype)).copied(),
        }
    }

    fn validate_new(&self, ng: bool, name: &str, linktype: u32) -> io::Result<()> {
        if !ng && !self.list.is_empty() {
            return Err(bad_input("classic pcap supports one interface and LINKTYPE; use .pcapng for mixed interfaces"));
        }
        if linktype > u16::MAX as u32 {
            return Err(bad_input("LINKTYPE does not fit the 16-bit capture field"));
        }
        if ng
            && (name.len() > u16::MAX as usize
                || self.list.len() >= MAX_INTERFACES
                || self.name_bytes + name.len() > MAX_NAME_BYTES)
        {
            return Err(bad_input(
                "pcapng interface metadata exceeds the format or safety limits",
            ));
        }
        Ok(())
    }

    fn add(&mut self, name: &Arc<str>, linktype: u32) -> u32 {
        let index = self.list.len() as u32;
        self.name_bytes += name.len();
        self.list.push((name.clone(), linktype));
        self.indices.insert((name.clone(), linktype), index);
        index
    }
}

struct Segment {
    out: BufWriter<File>,
    bytes: u64,
    first_ts: Option<u64>,
}

impl Segment {
    fn open(path: &Path, ng: bool, interfaces: &Interfaces) -> io::Result<Self> {
        let mut out = BufWriter::with_capacity(128 * 1024, create_new(path)?);
        let mut bytes = 0;
        if ng {
            // Section version 1.0, unknown length (no backpatching required).
            words(
                &mut out,
                [SECTION, 28, ORDER_MAGIC, 1, u32::MAX, u32::MAX, 28],
            )?;
            bytes = 28;
        }
        for (name, link) in &interfaces.list {
            bytes += u64::from(write_interface(&mut out, ng, name, *link)?);
        }
        Ok(Self {
            out,
            bytes,
            first_ts: None,
        })
    }

    fn sync(&mut self) -> io::Result<()> {
        self.out.flush()?;
        self.out.get_ref().sync_all()
    }
}

/// Nanosecond recording. The first file uses the requested name; subsequent
/// files insert `.0002`, `.0003`, ... before its extension. Rotation uses the
/// packet clock so offline exports split reproducibly too.
pub struct Recording {
    path: PathBuf,
    ng: bool,
    interfaces: Interfaces,
    rotate_bytes: u64,
    rotate_seconds: u64,
    segment: Segment,
    closed_bytes: u64,
    count: u64,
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
        let ng = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcapng"));
        let mut table = Interfaces::default();
        for (name, link) in interfaces {
            if table.index(name, *link).is_none() {
                table.validate_new(ng, name, *link)?;
                table.add(name, *link);
            }
        }
        let segment = Segment::open(path, ng, &table)?;
        Ok(Self {
            path: path.to_owned(),
            ng,
            interfaces: table,
            rotate_bytes,
            rotate_seconds,
            segment,
            closed_bytes: 0,
            count: 0,
            files: 1,
            failed: false,
            finished: false,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.segment.sync()?;
        let mut filename = self.path.file_stem().unwrap_or_default().to_owned();
        filename.push(format!(".{:04}", self.files + 1));
        if let Some(ext) = self.path.extension() {
            filename.push(".");
            filename.push(ext);
        }
        let path = self.path.with_file_name(filename);
        let next = Segment::open(&path, self.ng, &self.interfaces)?;
        self.closed_bytes += self.segment.bytes;
        self.segment = next;
        self.files += 1;
        Ok(())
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
        check_lengths(captured, frame.original_len, MAX_PACKET)?;
        if !self.ng && frame.ts_ns / SECOND > u32::MAX as u64 {
            return Err(bad_input(
                "timestamp exceeds classic pcap range; use .pcapng",
            ));
        }
        let index = self.interfaces.index(&frame.iface, frame.linktype);
        let header = if index.is_none() {
            self.interfaces
                .validate_new(self.ng, &frame.iface, frame.linktype)?;
            interface_size(self.ng, &frame.iface)
        } else {
            0
        };
        let len = packet_size(self.ng, frame, captured);
        // An I/O failure may leave a partial block. Never append another packet
        // after it or silently report a successful finish.
        self.failed = true;
        if let Some(start) = self.segment.first_ts {
            let size_limit = self.rotate_bytes != 0
                && self.segment.bytes + u64::from(header + len) > self.rotate_bytes;
            let time_limit = self.rotate_seconds != 0
                && frame.ts_ns.saturating_sub(start) / SECOND >= self.rotate_seconds;
            if size_limit || time_limit {
                self.rotate()?;
            }
        }
        let index = match index {
            Some(index) => index,
            None => {
                let bytes =
                    write_interface(&mut self.segment.out, self.ng, &frame.iface, frame.linktype)?;
                self.segment.bytes += u64::from(bytes);
                self.interfaces.add(&frame.iface, frame.linktype)
            }
        };
        write_packet(&mut self.segment.out, self.ng, index, frame, captured, len)?;
        self.segment.bytes += u64::from(len);
        self.segment.first_ts.get_or_insert(frame.ts_ns);
        self.count += 1;
        self.failed = false;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.segment
            .out
            .flush()
            .inspect_err(|_| self.failed = true)?;
        self.check_io()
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
            self.segment.sync().inspect_err(|_| self.failed = true)?;
            self.finished = true;
        }
        self.check_io()?;
        if !self.ng && self.interfaces.list.is_empty() {
            return Err(bad_input("empty recording: cannot infer a classic pcap LINKTYPE without an interface or a packet; use .pcapng"));
        }
        Ok(())
    }

    pub fn bytes(&self) -> u64 {
        self.closed_bytes + self.segment.bytes
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn files(&self) -> u64 {
        self.files
    }
}

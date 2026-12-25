mod block;

use super::*;
use crate::model::{Direction, Frame, SourceInterface};
use block::{Block, Content};
use std::{collections::HashMap, io::Read, sync::Arc};

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}

impl Order {
    fn short(self, bytes: &[u8]) -> u16 {
        let pair = [bytes[0], bytes[1]];
        match self {
            Self::Little => u16::from_le_bytes(pair),
            Self::Big => u16::from_be_bytes(pair),
        }
    }

    fn word(self, bytes: &[u8]) -> u32 {
        let word = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(word),
            Self::Big => u32::from_be_bytes(word),
        }
    }

    fn signed(self, bytes: [u8; 8]) -> i64 {
        match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        }
    }
}

// Count bytes delivered to the parser, not the underlying file's position:
// callers may buffer well beyond the packet being returned.
struct Input<R> {
    reader: R,
    offset: u64,
}

impl<R: Read> Input<R> {
    fn exact(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        if let Err(error) = self.reader.read_exact(bytes) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "truncated capture: expected {} bytes at offset {}",
                        bytes.len(),
                        self.offset
                    ),
                ));
            }
            return Err(error);
        }
        self.offset += bytes.len() as u64;
        Ok(())
    }

    fn bytes<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        self.exact(&mut bytes)?;
        Ok(bytes)
    }

    // EOF is clean only between complete records/blocks.
    fn prefix(&mut self) -> io::Result<Option<[u8; 4]>> {
        let mut bytes = [0; 4];
        loop {
            match self.reader.read(&mut bytes) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    self.offset += n as u64;
                    if n < 4 {
                        self.exact(&mut bytes[n..])?;
                    }
                    return Ok(Some(bytes));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn skip(&mut self, mut len: u32) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        if len <= 3 {
            return self.exact(&mut [0; 3][..len as usize]);
        }
        let mut buf = [0; 4096];
        while len != 0 {
            let chunk = len.min(buf.len() as u32);
            self.exact(&mut buf[..chunk as usize])?;
            len -= chunk;
        }
        Ok(())
    }

    fn trailer(&mut self, order: Order, len: u32) -> io::Result<()> {
        if order.word(&self.bytes::<4>()?) != len {
            return Err(invalid("pcapng block length trailer mismatch"));
        }
        Ok(())
    }
}

fn packet_data(len: u32) -> Arc<[u8]> {
    if len == 0 {
        return Arc::default();
    }
    // Collect directly into the shared slice; Vec -> Arc would recopy it.
    std::iter::repeat_n(0, len as usize).collect()
}

struct Interface {
    name: Arc<str>,
    linktype: u32,
    snap: u32,
    ticks_per_second: u128,
    offset_seconds: i64,
}

impl Interface {
    fn timestamp(&self, ticks: u64) -> io::Result<u64> {
        let ns = match self.ticks_per_second {
            1_000_000_000 => ticks as u128,
            1_000_000 => ticks as u128 * 1000,
            scale => ticks as u128 * SECOND as u128 / scale,
        };
        u64::try_from(ns as i128 + self.offset_seconds as i128 * SECOND as i128)
            .map_err(|_| invalid("pcapng timestamp outside unsigned nanosecond range"))
    }
}

struct Classic {
    order: Order,
    nanos: bool,
    snap: u32,
    linktype: u32,
    name: Arc<str>,
}

impl Classic {
    fn header(input: &mut Input<impl Read>, magic: [u8; 4]) -> io::Result<Self> {
        let (order, nanos) = match (u32::from_le_bytes(magic), u32::from_be_bytes(magic)) {
            (PCAP_NANO, _) => (Order::Little, true),
            (PCAP_MICRO, _) => (Order::Little, false),
            (_, PCAP_NANO) => (Order::Big, true),
            (_, PCAP_MICRO) => (Order::Big, false),
            _ => return Err(invalid("not a pcap or pcapng capture")),
        };
        let header = input.bytes::<20>()?;
        if order.short(&header) != 2 || order.short(&header[2..]) != 4 {
            return Err(invalid("unsupported pcap version (expected 2.4)"));
        }
        let snap = order.word(&header[12..]);
        if snap == 0 {
            return Err(invalid("pcap snapshot length must be nonzero"));
        }
        Ok(Self {
            order,
            nanos,
            snap,
            // Upper bits may contain FCS metadata, not part of LINKTYPE.
            linktype: order.word(&header[16..]) & 0xffff,
            name: Arc::from("pcap"),
        })
    }

    fn step(&self, input: &mut Input<impl Read>) -> io::Result<ReadStep> {
        let Some(prefix) = input.prefix()? else {
            return Ok(ReadStep::Eof);
        };
        let header = input.bytes::<12>()?;
        let seconds = self.order.word(&prefix);
        let fraction = self.order.word(&header);
        let ns = fraction as u64 * if self.nanos { 1 } else { 1000 };
        if ns >= SECOND {
            return Err(invalid("invalid pcap fractional timestamp"));
        }
        let captured = self.order.word(&header[4..]);
        let original_len = self.order.word(&header[8..]);
        check_lengths(captured, original_len, self.snap)?;
        let offset = input.offset;
        let mut data = packet_data(captured);
        if captured != 0 {
            input.exact(Arc::get_mut(&mut data).unwrap())?;
        }
        let frame = Frame {
            id: 0,
            ts_ns: seconds as u64 * SECOND + ns,
            timestamp_missing: false,
            iface: self.name.clone(),
            linktype: self.linktype,
            snaplen: self.snap,
            first_iface: None,
            original_len,
            direction: Direction::Unknown,
            data,
        };
        Ok(ReadStep::Frame(frame, offset))
    }
}

struct Section {
    order: Order,
    end: Option<u64>,
    interfaces: Vec<Interface>,
    first_iface: Option<Arc<SourceInterface>>,
    pending: Option<Block>,
}

impl Section {
    // Section headers can switch byte order, including for their own length.
    fn header(input: &mut Input<impl Read>) -> io::Result<Self> {
        let length = input.bytes::<4>()?;
        let order = match u32::from_le_bytes(input.bytes()?) {
            ORDER_MAGIC => Order::Little,
            value if value == ORDER_MAGIC.swap_bytes() => Order::Big,
            _ => return Err(invalid("invalid pcapng byte-order magic")),
        };
        let len = order.word(&length);
        if len < 28 || len % 4 != 0 {
            return Err(invalid("invalid pcapng section header length"));
        }
        let version = input.bytes::<4>()?;
        if order.short(&version) != 1 || order.short(&version[2..]) != 0 {
            return Err(invalid("unsupported pcapng section version (expected 1.0)"));
        }
        let declared = order.signed(input.bytes()?);
        // The declared size starts after the entire SHB, even if parsing
        // its options and trailer takes several steps.
        let mut header = Block::section(len);
        let end = match declared {
            -1 => None,
            n if n >= 0 && n % 4 == 0 => Some(
                input
                    .offset
                    .checked_add(u64::from(len - 24))
                    .and_then(|start| start.checked_add(n as u64))
                    .ok_or_else(|| invalid("pcapng section length overflow"))?,
            ),
            _ => return Err(invalid("invalid pcapng section length")),
        };
        Ok(Self {
            order,
            end,
            interfaces: Vec::new(),
            first_iface: None,
            pending: if header.advance(input, order)? {
                None
            } else {
                Some(header)
            },
        })
    }

    fn add_interface(&mut self, mut interface: Interface, names: &mut Names) -> io::Result<()> {
        if interface.name.is_empty() {
            interface.name = format!("if{}", self.interfaces.len()).into();
        }
        interface.name = names.unique(interface.name)?;
        // A later SPB must use IDB 0 even if the first exported packet
        // references a different IDB. Share that descriptor across packets.
        if self.interfaces.is_empty() {
            self.first_iface = Some(Arc::new(SourceInterface {
                name: interface.name.clone(),
                linktype: interface.linktype,
                snaplen: interface.snap,
            }));
        }
        self.interfaces.push(interface);
        Ok(())
    }

    fn step(&mut self, input: &mut Input<impl Read>, names: &mut Names) -> io::Result<ReadStep> {
        let mut block = if let Some(block) = self.pending.take() {
            block
        } else {
            let start = input.offset;
            let prefix = input.prefix()?;
            let section = prefix == Some(SECTION.to_le_bytes());
            if (section || prefix.is_none()) && self.end.is_some_and(|end| start != end) {
                return Err(invalid("pcapng section length mismatch"));
            }
            let Some(prefix) = prefix else {
                return Ok(ReadStep::Eof);
            };
            if section {
                *self = Self::header(input)?;
                return Ok(ReadStep::Pending(input.offset));
            }
            let kind = self.order.word(&prefix);
            let len = self.order.word(&input.bytes::<4>()?);
            if len < 12
                || len % 4 != 0
                || self
                    .end
                    .is_some_and(|end| u64::from(len) > end.saturating_sub(start))
            {
                return Err(invalid("invalid pcapng block length"));
            }
            Block::begin(input, self, kind, len)?
        };
        if !block.advance(input, self.order)? {
            self.pending = Some(block);
        } else {
            match block.content {
                Content::Packet(frame, offset) => return Ok(ReadStep::Frame(frame, offset)),
                Content::Interface(interface) => self.add_interface(interface, names)?,
                Content::Metadata => (),
            }
        }
        Ok(ReadStep::Pending(input.offset))
    }
}

// Interface numbers restart at each SHB. Never silently merge two IDBs just
// because a producer reused a name, or omitted it in both sections.
#[derive(Default)]
struct Names {
    next: HashMap<Arc<str>, u32>,
    bytes: usize,
}

impl Names {
    fn unique(&mut self, base: Arc<str>) -> io::Result<Arc<str>> {
        let mut name = base.clone();
        while self.next.contains_key(&name) {
            let suffix = self.next.get_mut(&base).unwrap();
            *suffix += 1;
            name = format!("{base}#{suffix}").into();
        }
        self.bytes += name.len();
        if self.next.len() >= MAX_INTERFACES || self.bytes > MAX_NAME_BYTES {
            return Err(invalid(
                "pcapng interface metadata exceeds the safety limit",
            ));
        }
        self.next.insert(name.clone(), 1);
        Ok(name)
    }
}

enum Format {
    Pcap(Classic),
    Pcapng(Section, Names),
}

#[derive(Debug)]
pub(crate) enum ReadStep {
    /// Packet plus the absolute file offset of its first captured byte.
    Frame(Frame, u64),
    /// Absolute bytes consumed, excluding any reader lookahead.
    Pending(u64),
    Eof,
}

impl<R: Read + io::Seek> CaptureReader<R> {
    /// Only for our own live recordings, whose fixed header describes all
    /// interfaces. Parse and validate it before jumping directly to a record.
    pub(super) fn seek_live(
        &mut self,
        interfaces: &[(Arc<str>, u32, u32)],
        offset: u64,
    ) -> io::Result<()> {
        let mismatch = || invalid("live recording interface table changed");
        match &mut self.format {
            Format::Pcap(classic) => {
                let [(name, link, snap)] = interfaces else {
                    return Err(mismatch());
                };
                if (classic.linktype, classic.snap) != (*link, *snap) {
                    return Err(mismatch());
                }
                classic.name = name.clone();
            }
            Format::Pcapng(section, names) => {
                while section.interfaces.len() < interfaces.len() {
                    if !matches!(section.step(&mut self.input, names)?, ReadStep::Pending(_)) {
                        return Err(mismatch());
                    }
                }
                for (idb, (name, link, snap)) in section.interfaces.iter().zip(interfaces) {
                    if idb.name != *name || idb.linktype != *link || idb.snap != *snap {
                        return Err(mismatch());
                    }
                }
            }
        }
        if offset != 0 {
            if offset < self.input.offset {
                return Err(invalid("live recording header exceeds the replay position"));
            }
            self.input.reader.seek(io::SeekFrom::Start(offset))?;
            self.input.offset = offset;
        }
        Ok(())
    }

    pub(super) fn position(&self) -> u64 {
        self.input.offset
    }
}

/// Reads one complete packet at a time. Supply a buffered reader for files.
pub struct CaptureReader<R: Read> {
    input: Input<R>,
    format: Format,
    id: u64,
}

impl<R: Read> CaptureReader<R> {
    pub fn new(reader: R) -> io::Result<Self> {
        let mut input = Input { reader, offset: 0 };
        let magic = input
            .prefix()?
            .ok_or_else(|| invalid("empty capture: missing pcap or pcapng header"))?;
        let format = if magic == SECTION.to_le_bytes() {
            Format::Pcapng(Section::header(&mut input)?, Names::default())
        } else {
            Format::Pcap(Classic::header(&mut input, magic)?)
        };
        Ok(Self {
            input,
            format,
            id: 0,
        })
    }

    /// The offset is the absolute byte position of the first captured byte,
    /// excluding block headers, padding, flags and other options.
    pub fn next_frame(&mut self) -> io::Result<Option<(Frame, u64)>> {
        loop {
            match self.step()? {
                ReadStep::Frame(frame, offset) => return Ok(Some((frame, offset))),
                ReadStep::Pending(_) => continue,
                ReadStep::Eof => return Ok(None),
            }
        }
    }

    /// Consume one classic record or at most one bounded slice of a pcapng block.
    pub(crate) fn step(&mut self) -> io::Result<ReadStep> {
        let mut next = match &mut self.format {
            Format::Pcap(pcap) => pcap.step(&mut self.input),
            Format::Pcapng(section, names) => section.step(&mut self.input, names),
        }
        .map_err(|err| {
            io::Error::new(err.kind(), format!("reading frame #{}: {err}", self.id + 1))
        })?;
        if let ReadStep::Frame(frame, _) = &mut next {
            self.id += 1;
            frame.id = self.id;
        }
        Ok(next)
    }
}

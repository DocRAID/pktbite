use super::*;
use crate::model::{Direction, Frame, SourceInterface};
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

    fn packet(&mut self, len: u32) -> io::Result<Arc<[u8]>> {
        if len == 0 {
            return Ok(Arc::default());
        }
        // Collect directly into the shared slice; Vec -> Arc would recopy it.
        let mut data: Arc<[u8]> = std::iter::repeat_n(0, len as usize).collect();
        self.exact(Arc::get_mut(&mut data).unwrap())?;
        Ok(data)
    }

    fn options(
        &mut self,
        order: Order,
        mut left: u32,
        mut visit: impl FnMut(&mut Self, u16, u32) -> io::Result<()>,
    ) -> io::Result<()> {
        // The enclosing block and every option are 32-bit aligned.
        while left != 0 {
            let header = self.bytes::<4>()?;
            let code = order.short(&header);
            let len = u32::from(order.short(&header[2..]));
            left -= 4;
            if aligned(len) > left {
                return Err(invalid("pcapng option extends beyond its block"));
            }
            if code == 0 {
                if len != 0 {
                    return Err(invalid("invalid pcapng end-of-options length"));
                }
                return self.skip(left);
            }
            visit(self, code, len)?;
            self.skip(aligned(len) - len)?;
            left -= aligned(len);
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

    fn next(&self, input: &mut Input<impl Read>) -> io::Result<Option<(Frame, u64)>> {
        let Some(prefix) = input.prefix()? else {
            return Ok(None);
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
            data: input.packet(captured)?,
        };
        Ok(Some((frame, offset)))
    }
}

struct Section {
    order: Order,
    end: Option<u64>,
    interfaces: Vec<Interface>,
    first_iface: Option<Arc<SourceInterface>>,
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
        input.options(order, len - 28, |src, _, n| src.skip(n))?;
        input.trailer(order, len)?;
        let end = match declared {
            -1 => None,
            n if n >= 0 && n % 4 == 0 => Some(
                input
                    .offset
                    .checked_add(n as u64)
                    .ok_or_else(|| invalid("pcapng section length overflow"))?,
            ),
            _ => return Err(invalid("invalid pcapng section length")),
        };
        Ok(Self {
            order,
            end,
            interfaces: Vec::new(),
            first_iface: None,
        })
    }

    fn interface(
        &mut self,
        input: &mut Input<impl Read>,
        body: u32,
        names: &mut Names,
    ) -> io::Result<()> {
        if body < 8 {
            return Err(invalid("short pcapng interface description"));
        }
        let order = self.order;
        let header = input.bytes::<8>()?;
        let mut name = None;
        let mut ticks_per_second = 1_000_000;
        let mut offset_seconds = 0;
        input.options(order, body - 8, |src, code, len| {
            match (code, len) {
                (2, n) if n != 0 => {
                    let mut bytes = vec![0; n as usize];
                    src.exact(&mut bytes)?;
                    name = Some(Arc::<str>::from(
                        String::from_utf8_lossy(&bytes).trim_end_matches('\0'),
                    ));
                }
                (9, 1) => {
                    let [resolution] = src.bytes()?;
                    // Saturation is exact here: at such a resolution even
                    // u64::MAX ticks represent less than one nanosecond.
                    ticks_per_second = if resolution & 0x80 == 0 {
                        10u128.saturating_pow(resolution as u32)
                    } else {
                        1u128 << (resolution & 0x7f)
                    };
                }
                (14, 8) => offset_seconds = order.signed(src.bytes()?),
                (9 | 14, _) => {
                    return Err(invalid("invalid pcapng interface timestamp option length"))
                }
                _ => src.skip(len)?,
            }
            Ok(())
        })?;
        let name = name
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("if{}", self.interfaces.len()).into());
        let interface = Interface {
            name: names.unique(name)?,
            linktype: u32::from(order.short(&header)),
            snap: order.word(&header[4..]),
            ticks_per_second,
            offset_seconds,
        };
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

    fn packet(
        &self,
        input: &mut Input<impl Read>,
        kind: u32,
        body: u32,
    ) -> io::Result<(Frame, u64)> {
        let order = self.order;
        let simple = kind == SIMPLE;
        let header_len = if simple { 4 } else { 20 };
        if body < header_len {
            return Err(invalid("short pcapng packet block"));
        }
        let mut header = [0; 20];
        input.exact(&mut header[..header_len as usize])?;
        let index = match kind {
            SIMPLE => 0,
            OBSOLETE => u32::from(order.short(&header)),
            _ => order.word(&header),
        };
        let iface = self
            .interfaces
            .get(index as usize)
            .ok_or_else(|| invalid("pcapng packet references an undefined interface"))?;
        let (ts_ns, captured, original_len) = if simple {
            let wire = order.word(&header);
            let cap = if iface.snap == 0 {
                wire
            } else {
                wire.min(iface.snap)
            };
            (0, cap, wire)
        } else {
            let ticks =
                (u64::from(order.word(&header[4..])) << 32) | u64::from(order.word(&header[8..]));
            (
                iface.timestamp(ticks)?,
                order.word(&header[12..]),
                order.word(&header[16..]),
            )
        };
        check_lengths(captured, original_len, iface.snap)?;
        let opts = (body - header_len)
            .checked_sub(aligned(captured))
            .ok_or_else(|| invalid("pcapng packet data extends beyond its block"))?;
        if simple && opts != 0 {
            return Err(invalid("invalid pcapng simple packet length"));
        }
        let offset = input.offset;
        let data = input.packet(captured)?;
        input.skip(aligned(captured) - captured)?;
        let mut direction = Direction::Unknown;
        input.options(order, opts, |src, code, len| {
            match (code, len) {
                (2, 4) => {
                    direction = match order.word(&src.bytes::<4>()?) & 3 {
                        1 => Direction::Inbound,
                        2 => Direction::Outbound,
                        _ => direction,
                    }
                }
                (2, _) => return Err(invalid("invalid pcapng packet flags length")),
                (1, n) if n as usize == LOCAL_COMMENT.len() => {
                    let comment = src.bytes::<{ LOCAL_COMMENT.len() }>()?;
                    if comment.as_slice() == LOCAL_COMMENT && direction == Direction::Unknown {
                        direction = Direction::Local;
                    }
                }
                _ => src.skip(len)?,
            }
            Ok(())
        })?;
        Ok((
            Frame {
                id: 0,
                ts_ns,
                timestamp_missing: simple,
                iface: iface.name.clone(),
                linktype: iface.linktype,
                snaplen: iface.snap,
                first_iface: self.first_iface.clone(),
                original_len,
                direction,
                data,
            },
            offset,
        ))
    }

    fn next(
        &mut self,
        input: &mut Input<impl Read>,
        names: &mut Names,
    ) -> io::Result<Option<(Frame, u64)>> {
        loop {
            let start = input.offset;
            let prefix = input.prefix()?;
            let section = prefix == Some(SECTION.to_le_bytes());
            if (section || prefix.is_none()) && self.end.is_some_and(|end| start != end) {
                return Err(invalid("pcapng section length mismatch"));
            }
            let Some(prefix) = prefix else {
                return Ok(None);
            };
            if section {
                *self = Self::header(input)?;
                continue;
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
            let body = len - 12;
            let mut packet = None;
            match kind {
                INTERFACE => self.interface(input, body, names)?,
                ENHANCED | SIMPLE | OBSOLETE => packet = Some(self.packet(input, kind, body)?),
                _ => input.skip(body)?,
            }
            input.trailer(self.order, len)?;
            if packet.is_some() {
                return Ok(packet);
            }
        }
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
        let next = match &mut self.format {
            Format::Pcap(pcap) => pcap.next(&mut self.input),
            Format::Pcapng(section, names) => section.next(&mut self.input, names),
        }
        .map_err(|err| {
            io::Error::new(err.kind(), format!("reading frame #{}: {err}", self.id + 1))
        })?;
        let Some((mut frame, offset)) = next else {
            return Ok(None);
        };
        self.id += 1;
        frame.id = self.id;
        Ok(Some((frame, offset)))
    }
}

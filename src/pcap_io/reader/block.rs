use super::*;

// Reserve space for the largest fixed header and trailer. Each option is
// atomic, so allow enough room for a full u16 payload and its header/padding.
const STEP_BYTES: u32 = 128 * 1024 - 32;
const MAX_OPTION_BYTES: u32 = 4 + 65_536;
const STEP_OPTIONS: usize = 1024;

pub(super) enum Content {
    Metadata,
    Interface(Interface),
    Packet(Frame, u64),
}

/// State retained only when a block cannot be completed in a single step.
/// No interface or packet is published until its trailer has been checked.
pub(super) struct Block {
    len: u32,
    left: u32, // metadata bytes after the fixed fields and any packet payload
    options: bool,
    pub(super) content: Content,
}

impl Block {
    pub(super) fn section(len: u32) -> Self {
        Self {
            len,
            left: len - 28,
            options: true,
            content: Content::Metadata,
        }
    }

    pub(super) fn begin(
        input: &mut Input<impl Read>,
        section: &Section,
        kind: u32,
        len: u32,
    ) -> io::Result<Self> {
        let body = len - 12;
        let order = section.order;
        let (content, left) = match kind {
            INTERFACE => {
                if body < 8 {
                    return Err(invalid("short pcapng interface description"));
                }
                let header = input.bytes::<8>()?;
                let interface = Interface {
                    name: Arc::default(),
                    linktype: u32::from(order.short(&header)),
                    snap: order.word(&header[4..]),
                    ticks_per_second: 1_000_000,
                    offset_seconds: 0,
                };
                (Content::Interface(interface), body - 8)
            }
            ENHANCED | SIMPLE | OBSOLETE => Self::packet(input, section, kind, body)?,
            _ => (Content::Metadata, body),
        };
        Ok(Self {
            len,
            left,
            options: !matches!(content, Content::Metadata),
            content,
        })
    }

    fn packet(
        input: &mut Input<impl Read>,
        section: &Section,
        kind: u32,
        body: u32,
    ) -> io::Result<(Content, u32)> {
        let order = section.order;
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
        let iface = section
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
        let frame = Frame {
            id: 0,
            ts_ns,
            timestamp_missing: simple,
            iface: iface.name.clone(),
            linktype: iface.linktype,
            snaplen: iface.snap,
            first_iface: section.first_iface.clone(),
            original_len,
            direction: Direction::Unknown,
            data: packet_data(captured),
        };
        Ok((Content::Packet(frame, input.offset), opts))
    }

    pub(super) fn advance(
        &mut self,
        input: &mut Input<impl Read>,
        order: Order,
    ) -> io::Result<bool> {
        let start = input.offset;
        if let Content::Packet(frame, offset) = &mut self.content {
            let read = (start - *offset) as usize;
            let len = frame.data.len();
            if read < len {
                let end = len.min(read + STEP_BYTES as usize);
                input.exact(&mut Arc::get_mut(&mut frame.data).unwrap()[read..end])?;
                if end < len {
                    return Ok(false);
                }
                input.skip(aligned(len as u32) - len as u32)?;
            }
        }
        let mut count = 0;
        while self.left != 0 {
            let available = STEP_BYTES - (input.offset - start) as u32;
            if !self.options {
                let chunk = self.left.min(available);
                input.skip(chunk)?;
                self.left -= chunk;
                if self.left != 0 {
                    return Ok(false);
                }
                break;
            }
            if count == STEP_OPTIONS || available < self.left.min(MAX_OPTION_BYTES) {
                return Ok(false);
            }
            count += 1;
            // The enclosing block and every option are 32-bit aligned.
            let header = input.bytes::<4>()?;
            let code = order.short(&header);
            let len = u32::from(order.short(&header[2..]));
            self.left -= 4;
            if aligned(len) > self.left {
                return Err(invalid("pcapng option extends beyond its block"));
            }
            if code == 0 {
                if len != 0 {
                    return Err(invalid("invalid pcapng end-of-options length"));
                }
                self.options = false;
                continue;
            }
            self.content.option(input, order, code, len)?;
            input.skip(aligned(len) - len)?;
            self.left -= aligned(len);
        }
        input.trailer(order, self.len)?;
        Ok(true)
    }
}

impl Content {
    fn option(
        &mut self,
        input: &mut Input<impl Read>,
        order: Order,
        code: u16,
        len: u32,
    ) -> io::Result<()> {
        match (self, code, len) {
            (Self::Interface(iface), 2, n) if n != 0 => {
                let mut bytes = vec![0; n as usize];
                input.exact(&mut bytes)?;
                iface.name = String::from_utf8_lossy(&bytes)
                    .trim_end_matches('\0')
                    .into();
            }
            (Self::Interface(iface), 9, 1) => {
                let [resolution] = input.bytes()?;
                // Saturation is exact here: at such a resolution even
                // u64::MAX ticks represent less than one nanosecond.
                iface.ticks_per_second = if resolution & 0x80 == 0 {
                    10u128.saturating_pow(resolution as u32)
                } else {
                    1u128 << (resolution & 0x7f)
                };
            }
            (Self::Interface(iface), 14, 8) => iface.offset_seconds = order.signed(input.bytes()?),
            (Self::Interface(_), 9 | 14, _) => {
                return Err(invalid("invalid pcapng interface timestamp option length"))
            }
            (Self::Packet(frame, _), 2, 4) => {
                frame.direction = match order.word(&input.bytes::<4>()?) & 3 {
                    1 => Direction::Inbound,
                    2 => Direction::Outbound,
                    _ => frame.direction,
                };
            }
            (Self::Packet(_, _), 2, _) => {
                return Err(invalid("invalid pcapng packet flags length"))
            }
            (Self::Packet(frame, _), 1, n) if n as usize == LOCAL_COMMENT.len() => {
                let comment = input.bytes::<{ LOCAL_COMMENT.len() }>()?;
                if comment.as_slice() == LOCAL_COMMENT && frame.direction == Direction::Unknown {
                    frame.direction = Direction::Local;
                }
            }
            _ => input.skip(len)?,
        }
        Ok(())
    }
}

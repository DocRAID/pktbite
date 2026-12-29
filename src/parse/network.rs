use super::*;

/// Keep wire lengths separate from captured lengths throughout extension walking.
#[derive(Clone, Copy)]
pub(super) struct Segment {
    pub start: usize,
    pub end: usize,
    pub declared: usize,
    pub more: bool,
    pub pseudo_known: bool,
}

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    pub(super) fn ipv4(&mut self, start: usize) {
        self.p.protocol = Protocol::Ipv4;
        let size = self.data.get(start).map_or(20, |v| usize::from(v & 15) * 4);
        let b = self.header("IPv4", start, size.max(20), self.data.len());
        fields!(self, b;
            "Version", 0..1, b[0] >> 4;
            "Header length", 0..1, size;
            "DSCP", 1..2, b[1] >> 2;
            "ECN", 1..2, b[1] & 3;
            "Total length", 2..4, u16be(b, 2);
            "Identification", 4..6, format_args!("0x{:04x}", u16be(b, 4));
            "Don't fragment", 6..7, b[6] & 0x40 != 0;
            "More fragments", 6..7, b[6] & 0x20 != 0;
            "Fragment offset (bytes)", 6..8, (u16be(b, 6) & 0x1fff) * 8;
            "TTL", 8..9, b[8];
            "Protocol", 9..10, b[9];
            "Header checksum", 10..12, format_args!("0x{:04x}", u16be(b, 10));
            "Source", 12..16, ip4(b, 12);
            "Destination", 16..20, ip4(b, 16);
        );
        if b.len() < 20 {
            return;
        }
        if b[0] >> 4 != 4 || size < 20 {
            self.bad("Invalid IPv4 version or IHL", 0..1);
            return;
        }
        self.p.src = Some(ip4(b, 12));
        self.p.dst = Some(ip4(b, 16));
        if self.level == AnalysisLevel::Capture {
            return;
        }
        let total = usize::from(u16be(b, 2));
        if total < size {
            self.bad("IPv4 length smaller than header", 2..4);
            return;
        }
        if b.len() < size {
            return;
        }
        if DETAIL || self.level == AnalysisLevel::Deep {
            let status = checksum_status(sum_words(b));
            self.p.network_checksum = Some(status);
            self.field("Checksum status", 10..12, status);
        }
        let mut pseudo_known = true;
        let mut i = 20;
        while i < size {
            let kind = b[i];
            if kind == 0 {
                self.field("End of options", i..i + 1, kind);
                break;
            }
            if kind == 1 {
                self.field("NOP", i..i + 1, kind);
                i += 1;
                continue;
            }
            let n = usize::from(*b.get(i + 1).unwrap_or(&0));
            if n < 2 || i + n > size {
                self.bad("Invalid IPv4 option length", i..size);
                break;
            }
            pseudo_known &= !matches!(kind, 131 | 137);
            self.field(
                "IP option",
                i..i + n,
                format_args!("kind {kind}, {n} bytes"),
            );
            i += n;
        }
        let frag = u16be(b, 6);
        let more = frag & 0x2000 != 0;
        let offset = usize::from(frag & 0x1fff) * 8;
        let end = (start + total).min(self.data.len());
        if end < start + total {
            self.short("Truncated IPv4 datagram", 2..4);
        }
        if more && (total - size) % 8 != 0 {
            self.bad("Unaligned IPv4 fragment", 6..8);
        }
        let seg = Segment {
            start: start + size,
            end,
            declared: total - size,
            more,
            pseudo_known,
        };
        if self.level == AnalysisLevel::Deep && !DETAIL && (offset != 0 || more) {
            self.record_fragment(seg, offset, b[9], u16be(b, 4).into(), size);
        }
        if offset != 0 {
            self.fragment(seg, offset, b[9]);
        } else {
            self.extensions(seg, b[9], false, false);
        }
        self.trailer(end);
    }

    pub(super) fn ipv6(&mut self, start: usize) {
        self.p.protocol = Protocol::Ipv6;
        let b = self.header("IPv6", start, 40, self.data.len());
        fields!(self, b;
            "Version", 0..1, b[0] >> 4;
            "Traffic class", 0..2, (u16be(b, 0) >> 4) & 255;
            "Flow label", 1..4, format_args!("0x{:05x}", u32be(b, 0) & 0xfffff);
            "Payload length", 4..6, u16be(b, 4);
            "Next header", 6..7, b[6];
            "Hop limit", 7..8, b[7];
            "Source", 8..24, ip6(b, 8);
            "Destination", 24..40, ip6(b, 24);
        );
        if b.len() < 40 {
            return;
        }
        if b[0] >> 4 != 6 {
            self.bad("Invalid IPv6 version", 0..1);
            return;
        }
        self.p.src = Some(ip6(b, 8));
        self.p.dst = Some(ip6(b, 24));
        if self.level == AnalysisLevel::Capture {
            return;
        }
        let off = start + 40;
        let mut declared = usize::from(u16be(b, 4));
        if declared == 0 && b[6] == 0 {
            // Only a Jumbo Payload option can authorize reading past length 0.
            let Some(jumbo) = jumbo_length(&self.data[off..]) else {
                self.bad("Missing or invalid IPv6 jumbo payload option", 4..6);
                return;
            };
            declared = jumbo;
        }
        let available = self.data.len() - off;
        if declared > available {
            self.short("Truncated IPv6 datagram", 4..6);
        }
        let end = off + declared.min(available);
        self.extensions(
            Segment {
                start: off,
                end,
                declared,
                more: false,
                pseudo_known: true,
            },
            b[6],
            true,
            false,
        );
        self.trailer(end);
    }

    pub(super) fn extensions(
        &mut self,
        mut seg: Segment,
        mut next: u8,
        v6: bool,
        mut saw_fragment: bool,
    ) {
        let unfragmentable_start = seg.start;
        let jumbo = seg.declared > 65535;
        for _ in 0..32 {
            let name = match next {
                0 if v6 => "IPv6 Hop-by-Hop Options",
                43 if v6 => "IPv6 Routing",
                44 if v6 => "IPv6 Fragment",
                60 if v6 => "IPv6 Destination Options",
                135 if v6 => "IPv6 Mobility",
                51 => "Authentication Header (AH)",
                _ => {
                    self.p.payload = seg.start..seg.end;
                    match next {
                        6 => self.tcp(seg),
                        17 => self.udp(seg),
                        1 if !v6 => self.icmp(seg, false),
                        58 if v6 => self.icmp(seg, true),
                        59 if v6 => {
                            self.p.payload = seg.start..seg.start;
                            self.p.info = "No next header".into();
                        }
                        50 => {
                            let b = self.header("ESP", seg.start, 8, seg.end);
                            fields!(self, b;
                                "SPI", 0..4, format_args!("0x{:08x}", u32be(b, 0));
                                "Sequence", 4..8, u32be(b, 4);
                            );
                            self.p.payload = seg.start + b.len()..seg.end;
                            self.p.info = format!("ESP, {} bytes", seg.declared);
                        }
                        _ => {
                            self.p.info = format!("IP protocol {next}, {} bytes", seg.declared);
                            self.layer("Data", seg.start..seg.end);
                        }
                    }
                    return;
                }
            };
            let length = self.data[seg.start..seg.end].get(1).copied().unwrap_or(0) as usize;
            let size = match next {
                44 => 8,
                51 => (length + 2) * 4,
                _ => (length + 1) * 8,
            };
            let b = self.header(name, seg.start, size, seg.end);
            fields!(self, b; "Next header", 0..1, b[0];);
            if next != 44 && b.len() >= 2 {
                self.field("Length (bytes)", 1..2, size);
            }
            if b.len() < size {
                return;
            }
            seg.start += size;
            seg.declared -= size;
            match next {
                44 => {
                    let offset = usize::from(u16be(b, 2) & 0xfff8);
                    seg.more = b[3] & 1 != 0;
                    fields!(self, b;
                        "Fragment offset (bytes)", 2..4, offset;
                        "More fragments", 3..4, seg.more;
                        "Identification", 4..8, format_args!("0x{:08x}", u32be(b, 4));
                    );
                    if saw_fragment || jumbo {
                        self.bad("Invalid IPv6 fragment header", 0..8);
                        return;
                    }
                    saw_fragment = true;
                    if self.level == AnalysisLevel::Deep && !DETAIL && (offset != 0 || seg.more) {
                        self.record_fragment(
                            seg,
                            offset,
                            b[0],
                            u32be(b, 4),
                            seg.start - 8 - unfragmentable_start,
                        );
                    }
                    if seg.more && seg.declared % 8 != 0 {
                        self.bad("Unaligned IPv6 fragment", 2..4);
                    }
                    if offset != 0 {
                        self.fragment(seg, offset, b[0]);
                        return;
                    }
                }
                51 => {
                    if size < 12 {
                        self.bad("Invalid AH length", 1..2);
                        return;
                    }
                    fields!(self, b;
                        "SPI", 4..8, format_args!("0x{:08x}", u32be(b, 4));
                        "Sequence", 8..12, u32be(b, 8);
                    );
                }
                43 => {
                    seg.pseudo_known &= b[3] == 0;
                    self.field("Routing type", 2..3, b[2]);
                    self.field("Segments left", 3..4, b[3]);
                }
                0 | 60 => {
                    let mut i = 2;
                    while i < size {
                        let kind = b[i];
                        if kind == 0 {
                            i += 1;
                            continue;
                        }
                        if i + 1 == size {
                            self.bad("Short IPv6 option", i..size);
                            return;
                        }
                        let j = i + 2 + usize::from(b[i + 1]);
                        if j > size {
                            self.bad("Invalid IPv6 option length", i..size);
                            return;
                        }
                        match kind {
                            1 => (),
                            194 if j == i + 6 && jumbo && next == 0 => {
                                self.field("Jumbo payload length", i + 2..j, u32be(b, i + 2))
                            }
                            194 => {
                                self.bad("Unexpected IPv6 jumbo option", i..j);
                                return;
                            }
                            201 if j == i + 18 => {
                                seg.pseudo_known = false;
                                self.field("Home address", i + 2..j, ip6(b, i + 2));
                            }
                            _ => self.field("IPv6 option", i..j, kind),
                        }
                        i = j;
                    }
                }
                _ => (),
            }
            next = b[0];
        }
        self.limit("Excessive IP extension nesting", 0..1);
    }

    fn record_fragment(
        &mut self,
        seg: Segment,
        offset: usize,
        next: u8,
        id: u32,
        prefix_len: usize,
    ) {
        self.p.fragment = Some(Box::new(IpFragment {
            id,
            next,
            offset,
            more: seg.more,
            declared: seg.declared,
            bytes: seg.start..seg.end,
            pseudo_known: seg.pseudo_known,
            prefix_len,
            complete: None,
        }));
    }

    fn fragment(&mut self, seg: Segment, offset: usize, next: u8) {
        self.p.info = format!(
            "IP fragment, offset {offset}, protocol {next}, {} bytes",
            seg.declared
        );
        self.p.payload = seg.start..seg.end;
        self.layer("Fragment data", seg.start..seg.end);
    }

    pub(super) fn transport_checksum(&mut self, seg: Segment, proto: u8, pos: usize) {
        if !DETAIL && self.level != AnalysisLevel::Deep {
            return;
        }
        let data = &self.data[seg.start..seg.end];
        let status =
            if proto == 17 && u16be(data, pos) == 0 && matches!(self.p.src, Some(IpAddr::V4(_))) {
                Checksum::NotSupplied
            } else if seg.more {
                Checksum::Fragment
            } else if data.len() < seg.declared {
                Checksum::Truncated
            } else if !seg.pseudo_known && proto != 1 {
                Checksum::AddressOptions
            } else if proto == 17 && u16be(data, pos) == 0 {
                Checksum::ZeroIpv6
            } else {
                let mut sum = sum_words(data);
                if proto != 1 {
                    for addr in [self.p.src, self.p.dst].into_iter().flatten() {
                        sum += match addr {
                            IpAddr::V4(ip) => sum_words(&ip.octets()),
                            IpAddr::V6(ip) => sum_words(&ip.octets()),
                        };
                    }
                    sum +=
                        proto as u64 + (seg.declared >> 16) as u64 + (seg.declared & 0xffff) as u64;
                }
                checksum_status(sum)
            };
        self.p.transport_checksum = Some(status);
        self.field("Checksum status", pos..pos + 2, status);
    }
}

fn jumbo_length(b: &[u8]) -> Option<usize> {
    let b = b.get(..(usize::from(*b.get(1)?) + 1) * 8)?;
    let mut i = 2;
    while i < b.len() {
        if b[i] == 0 {
            i += 1;
            continue;
        }
        let n = usize::from(*b.get(i + 1)?);
        if b[i] == 194 && n == 4 && i + 6 <= b.len() {
            let len = u32be(b, i + 2) as usize;
            return (len > 65535).then_some(len);
        }
        i += 2 + n;
    }
    None
}

fn sum_words(b: &[u8]) -> u64 {
    let (pairs, rest) = b.as_chunks::<2>();
    let odd = u64::from(rest.first().copied().unwrap_or(0)) << 8;
    odd + pairs
        .iter()
        .map(|&w| u64::from(u16::from_be_bytes(w)))
        .sum::<u64>()
}

fn checksum_status(mut sum: u64) -> Checksum {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum == 0xffff {
        Checksum::Correct
    } else {
        Checksum::Suspect
    }
}

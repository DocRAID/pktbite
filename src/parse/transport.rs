use super::network::Segment;
use super::*;

struct Flags(u16);
impl Display for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sep = "";
        for (mask, name) in [
            (2, "SYN"),
            (16, "ACK"),
            (8, "PSH"),
            (1, "FIN"),
            (4, "RST"),
            (32, "URG"),
            (64, "ECE"),
            (128, "CWR"),
            (256, "AE"),
        ] {
            if self.0 & mask != 0 {
                f.write_str(sep)?;
                f.write_str(name)?;
                sep = ",";
            }
        }
        if self.0 == 0 {
            f.write_str("None")?;
        }
        Ok(())
    }
}

impl<'a, const DETAIL: bool> Parser<'a, DETAIL> {
    fn ports(&mut self, b: &[u8]) {
        self.p.payload = 0..0;
        if b.len() >= 2 {
            self.p.src_port = Some(u16be(b, 0));
            self.field("Source port", 0..2, u16be(b, 0));
        }
        if b.len() >= 4 {
            self.p.dst_port = Some(u16be(b, 2));
            self.field("Destination port", 2..4, u16be(b, 2));
        }
    }

    pub(super) fn tcp(&mut self, seg: Segment) {
        self.p.protocol = Protocol::Tcp;
        let size = self.data[seg.start..seg.end]
            .get(12)
            .map_or(20, |v| usize::from(v >> 4) * 4);
        let wanted = if seg.more {
            size.max(20).min(seg.declared)
        } else {
            size.max(20)
        };
        let b = self.header("TCP", seg.start, wanted, seg.end);
        self.ports(b);
        fields!(self, b;
            "Sequence number", 4..8, u32be(b, 4);
            "Acknowledgment number", 8..12, u32be(b, 8);
            "Header length", 12..13, size;
            "Flags", 12..14, format_args!("0x{:03x} [{}]", u16be(b,12) & 511, Flags(u16be(b,12) & 511));
            "Window", 14..16, u16be(b, 14);
            "Checksum", 16..18, format_args!("0x{:04x}", u16be(b, 16));
            "Urgent pointer", 18..20, u16be(b, 18);
        );
        if b.len() < 16 || size < 20 || size > seg.declared {
            if b.len() >= 8 {
                self.p.tcp_prefix = Some(Box::new(TcpPrefix {
                    seq: Some(u32be(b, 4)),
                    ack: (b.len() >= 12).then(|| u32be(b, 8)),
                    flags: (b.len() >= 14).then(|| u16be(b, 12) & 511),
                }));
            }
            if b.len() >= 13 && size < 20 {
                self.bad("Invalid TCP data offset", 12..13);
            }
            return;
        }
        if b.len() >= 18 {
            self.transport_checksum(seg, 6, 16);
        } else if self.level == AnalysisLevel::Deep {
            self.p.transport_checksum = Some(Checksum::Truncated);
        }
        let meta = TcpMeta {
            seq: u32be(b, 4),
            ack: u32be(b, 8),
            flags: u16be(b, 12) & 511,
            window: u16be(b, 14),
            payload_len: (seg.declared - size) as u32,
        };
        self.p.tcp = Some(meta);
        if b.len() < size {
            if meta.syn() && self.level >= AnalysisLevel::Standard {
                self.p.tcp_options = Some(Box::default());
            }
            return;
        }
        if b.len() > 20 {
            self.tcp_options(b);
        }
        self.p.payload = seg.start + size..seg.end;
        if !seg.more && !meta.rst() && meta.payload_len != 0 {
            self.application(true, meta.payload_len as usize);
        }
        if self.p.info.is_empty() {
            self.p.info = format!(
                "[{}] Seq={} Ack={} Win={} Len={}",
                Flags(meta.flags),
                meta.seq,
                meta.ack,
                meta.window,
                meta.payload_len
            );
            if seg.more {
                self.p.info.push_str(" (first fragment)");
            }
        }
    }

    fn tcp_options(&mut self, b: &[u8]) {
        let mut options = TcpOptions {
            complete: true,
            ..Default::default()
        };
        let track = self.level >= AnalysisLevel::Standard && !DETAIL;
        let mut i = 20;
        while i < b.len() {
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
            let n = usize::from(b.get(i + 1).copied().unwrap_or(0));
            if n < 2 || i + n > b.len() {
                options.complete = false;
                self.bad("Invalid TCP option length", i..b.len());
                break;
            }
            let end = i + n;
            match (kind, n) {
                (2, 4) => self.field("MSS", i + 2..end, u16be(b, i + 2)),
                (3, 3) => {
                    let shift = b[i + 2];
                    self.field(
                        "Window scale",
                        i + 2..end,
                        format_args!("{shift} (×{})", 1u32 << shift.min(14)),
                    );
                    if shift > 14 {
                        options.complete = false;
                        self.bad("TCP window scale exceeds 14", i + 2..end);
                    } else if options.window_scale.replace(shift).is_some() {
                        options.complete = false;
                        self.bad("Duplicate TCP window scale option", i..end);
                    }
                }
                (4, 2) => {
                    self.field("SACK permitted", i..end, true);
                    options.sack_permitted = true;
                }
                (5, n) if n >= 10 && n % 8 == 2 => {
                    for j in (i + 2..end).step_by(8) {
                        let (left, right) = (u32be(b, j), u32be(b, j + 4));
                        self.field("SACK block", j..j + 8, format_args!("{left}..{right}"));
                        if right.wrapping_sub(left) as i32 <= 0 {
                            options.complete = false;
                            self.bad("Invalid SACK block extent", j..j + 8);
                        } else if track {
                            options.sacks.push((left, right));
                        }
                    }
                }
                (8, 10) => {
                    self.field("Timestamp value", i + 2..i + 6, u32be(b, i + 2));
                    self.field("Timestamp echo", i + 6..end, u32be(b, i + 6));
                }
                (2..=5 | 8, _) => {
                    options.complete = false;
                    self.bad("Unexpected TCP option size", i..end);
                }
                _ => self.field("TCP option", i..end, format_args!("kind {kind}, {n} bytes")),
            }
            i = end;
        }
        if track
            && (!options.complete
                || options.window_scale.is_some()
                || options.sack_permitted
                || !options.sacks.is_empty())
        {
            self.p.tcp_options = Some(Box::new(options));
        }
    }

    pub(super) fn udp(&mut self, seg: Segment) {
        self.p.protocol = Protocol::Udp;
        let b = self.header("UDP", seg.start, 8, seg.end);
        self.ports(b);
        fields!(self, b;
            "Length", 4..6, u16be(b, 4);
            "Checksum", 6..8, format_args!("0x{:04x}", u16be(b, 6));
        );
        if b.len() < 8 {
            return;
        }
        let mut declared = usize::from(u16be(b, 4));
        if declared == 0 && seg.declared > 65535 {
            declared = seg.declared;
        }
        if declared < 8 {
            self.bad("UDP length smaller than header", 4..6);
            return;
        }
        let end = seg.start + declared.min(seg.end - seg.start);
        if declared > seg.declared && !seg.more {
            self.bad("UDP length exceeds IP payload", 4..6);
        }
        self.transport_checksum(
            Segment {
                end,
                declared,
                ..seg
            },
            17,
            6,
        );
        self.p.udp_payload_len = Some((declared - 8) as u32);
        self.p.payload = seg.start + 8..end;
        if !seg.more && declared > 8 {
            self.application(false, declared - 8);
        }
        if self.p.info.is_empty() {
            self.p.info = format!("UDP Len={}", declared - 8);
            if seg.more {
                self.p.info.push_str(" (first fragment)");
            }
        }
        if DETAIL && end < seg.end {
            self.layer("Trailing IP data", end..seg.end);
        }
    }

    pub(super) fn icmp(&mut self, seg: Segment, v6: bool) {
        self.p.protocol = if v6 { Protocol::Icmpv6 } else { Protocol::Icmp };
        let bytes = &self.data[seg.start..seg.end];
        let ty = bytes.first().copied().unwrap_or(255);
        let (label, size) = match (v6, ty) {
            (false, 8) | (true, 128) => ("Echo request", 8),
            (false, 0) | (true, 129) => ("Echo reply", 8),
            (false, 3) | (true, 1) => ("Destination unreachable", 8),
            (false, 11) | (true, 3) => ("Time exceeded", 8),
            (false, 12) | (true, 4) => ("Parameter problem", 8),
            (false, 5) => ("Redirect", 8),
            (false, 13 | 14) => ("Timestamp", 20),
            (true, 2) => ("Packet too big", 8),
            (true, 133) => ("Router solicitation", 8),
            (true, 134) => ("Router advertisement", 16),
            (true, 135) => ("Neighbor solicitation", 24),
            (true, 136) => ("Neighbor advertisement", 24),
            (true, 137) => ("Redirect", 40),
            _ => ("Control message", 4),
        };
        let b = self.header(self.p.protocol.name(), seg.start, size, seg.end);
        self.p.payload = seg.start + b.len()..seg.end;
        fields!(self, b;
            "Type", 0..1, format_args!("{ty} ({label})");
            "Code", 1..2, b[1];
            "Checksum", 2..4, format_args!("0x{:04x}", u16be(b, 2));
        );
        if b.len() < 4 {
            return;
        }
        self.transport_checksum(seg, if v6 { 58 } else { 1 }, 2);
        let code = b[1];
        if b.len() < size {
            return;
        }
        match (v6, ty) {
            (false, 0 | 8 | 13 | 14) | (true, 128 | 129) => {
                let id = u16be(b, 4);
                let seq = u16be(b, 6);
                self.field("Identifier", 4..6, id);
                self.field("Sequence number", 6..8, seq);
                if size == 20 {
                    self.field("Originate (ms)", 8..12, u32be(b, 8));
                    self.field("Receive (ms)", 12..16, u32be(b, 12));
                    self.field("Transmit (ms)", 16..20, u32be(b, 16));
                }
                self.p.info = format!("{label} id={id} seq={seq}");
            }
            (false, 3) if code == 4 => self.field("Next-hop MTU", 6..8, u16be(b, 6)),
            (false, 5) => self.field("Gateway", 4..8, ip4(b, 4)),
            (true, 2) => self.field("MTU", 4..8, u32be(b, 4)),
            (true, 134) => {
                fields!(self, b;
                    "Current hop limit", 4..5, b[4];
                    "Flags", 5..6, format_args!("0x{:02x}",b[5]);
                    "Router lifetime (s)", 6..8, u16be(b,6);
                    "Reachable time (ms)", 8..12, u32be(b,8);
                    "Retransmission timer (ms)", 12..16, u32be(b,12);
                );
            }
            (true, 135..=137) => {
                let target = ip6(b, 8);
                if ty == 136 {
                    self.field("Flags", 4..5, format_args!("0x{:02x}", b[4]));
                }
                self.field("Target address", 8..24, target);
                if ty == 137 {
                    self.field("Destination address", 24..40, ip6(b, 24));
                }
                self.p.info = format!("{label} {target}");
            }
            _ => (),
        }
        if self.p.info.is_empty() {
            self.p.info = format!("{label} type={ty} code={code}");
        }
        if v6 && (133..=137).contains(&ty) && !seg.more {
            self.nd_options(seg.start + size, seg.end);
        }
    }

    fn nd_options(&mut self, mut i: usize, end: usize) {
        for _ in 0..128 {
            if i == end {
                return;
            }
            let n = self.data[i..end].get(1).copied().unwrap_or(0) as usize * 8;
            if n == 0 || n > end - i {
                self.layer("Neighbor discovery option", i..end);
                self.bad("Invalid ND option length", 0..end - i);
                return;
            }
            if DETAIL {
                let b = &self.data[i..i + n];
                self.layer("Neighbor discovery option", i..i + n);
                self.field("Type", 0..1, b[0]);
                self.field("Length (bytes)", 1..2, n);
                match (b[0], n) {
                    (1 | 2, 8) => self.field("Link address", 2..8, Octets(&b[2..])),
                    (3, 32) => {
                        self.field("Prefix length", 2..3, b[2]);
                        self.field("Valid lifetime (s)", 4..8, u32be(b, 4));
                        self.field("Preferred lifetime (s)", 8..12, u32be(b, 8));
                        self.field("Prefix", 16..32, ip6(b, 16));
                    }
                    (5, 8) => self.field("MTU", 4..8, u32be(b, 4)),
                    _ => (),
                }
            }
            i += n;
        }
    }
}

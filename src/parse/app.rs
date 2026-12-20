use super::*;

pub(super) mod tls;

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    pub(super) fn application(&mut self, tcp: bool, declared: usize) {
        if self.level < AnalysisLevel::Standard {
            return;
        }
        let Range { start, end } = self.p.payload.clone();
        let b = &self.data[start..end];
        if b.is_empty() {
            return;
        }
        let ports = [self.p.src_port, self.p.dst_port];
        let on = |port| ports.contains(&Some(port));
        if on(53) {
            self.dns("DNS", tcp);
        } else if on(5355) {
            self.dns("LLMNR", tcp);
        } else if !tcp && on(5353) {
            self.dns("mDNS", false);
        } else if !tcp && (on(67) || on(68)) && (b.len() < 240 || b[236..240] == [99, 130, 83, 99])
        {
            self.app_layer("DHCP");
            self.dhcp(b);
        } else if !tcp && (on(546) || on(547)) {
            self.app_layer("DHCPv6");
            self.dhcp6(b);
        } else if !tcp && on(123) && (1..=4).contains(&((b[0] >> 3) & 7)) {
            self.app_layer("NTP");
            self.ntp(b);
        } else if !tcp
            && b.len() >= 7
            && b[0] & 0x80 != 0
            && (on(443) || on(4433))
            && (b[0] & 0x40 != 0 || u32be(b, 1) == 0)
        {
            self.app_layer("QUIC");
            self.quic(b);
        } else if tcp && b.len() >= 5 && (20..=24).contains(&b[0]) && b[1] == 3 && b[2] <= 4 {
            self.p.application = Some("TLS");
            self.tls(start, end);
        } else if tcp && b.starts_with(b"SSH-") {
            let line = b
                .iter()
                .take(255)
                .position(|&v| v == b'\n')
                .map_or(b.len().min(255), |i| i + 1);
            self.p.application = Some("SSH");
            self.layer("SSH identification", start..start + line);
            let last = b[..line]
                .iter()
                .position(|c| c.is_ascii_whitespace())
                .unwrap_or(line);
            self.field("Identification", 0..last, Text(&b[..last]));
            self.p.info = Text(&b[..last]).to_string();
        } else if tcp && b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
            self.p.application = Some("HTTP/2");
            self.layer("HTTP/2 connection preface", start..start + 24);
            self.field("Preface", 0..24, "PRI * HTTP/2.0");
            self.p.info = "Client connection preface".into();
        } else if tcp && on(1883) && (1..=15).contains(&(b[0] >> 4)) && b.len() >= 2 {
            self.mqtt(start, b);
        } else if tcp
            && on(3389)
            && b.len() >= 7
            && b.starts_with(&[3, 0])
            && matches!(b[5], 0xe0 | 0xd0 | 0xf0 | 0x80)
        {
            self.app_layer("RDP");
            let len = u16be(b, 2);
            let tpdu = match b[5] {
                0xe0 => "Connection request",
                0xd0 => "Connection confirm",
                0xf0 => "Data",
                _ => "Disconnect",
            };
            fields!(self,b;
                "TPKT version", 0..1, b[0];
                "TPKT length", 2..4, len;
                "X.224 length indicator", 4..5, b[4];
                "TPDU type", 5..6, tpdu;
            );
            if len < 7 || usize::from(b[4]) + 5 > usize::from(len) {
                self.bad("Invalid TPKT length", 2..4);
            }
            self.p.info = format!("X.224 {tpdu}, {len} bytes");
        } else if (!tcp || !self.http(start, b)) && DETAIL {
            self.layer("Data", start..end);
            self.field("Captured payload (bytes)", 0..0, b.len());
            self.field("Declared payload (bytes)", 0..0, declared);
        }
    }

    fn app_layer(&mut self, label: &'static str) {
        self.p.application = Some(label);
        self.layer(label, self.p.payload.clone());
    }

    pub(super) fn http(&mut self, start: usize, b: &[u8]) -> bool {
        let Some(token) = b.iter().take(10).position(|&v| v == b' ') else {
            return false;
        };
        let verb = &b[..token];
        let response = matches!(verb, b"HTTP/1.0" | b"HTTP/1.1");
        if !response
            && !matches!(
                verb,
                b"GET"
                    | b"POST"
                    | b"HEAD"
                    | b"PUT"
                    | b"DELETE"
                    | b"PATCH"
                    | b"OPTIONS"
                    | b"CONNECT"
                    | b"TRACE"
            )
        {
            return false;
        }
        let Some(last) = b.iter().take(8192).position(|&v| v == b'\n') else {
            return false;
        };
        let line = b[..last].strip_suffix(b"\r").unwrap_or(&b[..last]);
        // Report only method/version or status, never URL, query, cookie or body.
        if response {
            if line.len() < 12 || !line[9..12].iter().all(u8::is_ascii_digit) {
                return false;
            }
            self.layer("HTTP response", start..start + last + 1);
            self.field("Version", 0..8, Text(verb));
            self.field("Status", 9..12, Text(&line[9..12]));
            self.p.info = Text(&line[..12]).to_string();
        } else {
            if line.len() < token + 11
                || !(line.ends_with(b" HTTP/1.1") || line.ends_with(b" HTTP/1.0"))
            {
                return false;
            }
            let pos = line.len() - 8;
            self.layer("HTTP request", start..start + last + 1);
            self.field("Method", 0..token, Text(verb));
            self.field("Version", pos..line.len(), Text(&line[pos..]));
            self.p.info = format!("{} {}", Text(verb), Text(&line[pos..]));
        }
        self.p.application = Some("HTTP");
        true
    }

    fn mqtt(&mut self, start: usize, b: &[u8]) {
        let kind = [
            "Reserved",
            "CONNECT",
            "CONNACK",
            "PUBLISH",
            "PUBACK",
            "PUBREC",
            "PUBREL",
            "PUBCOMP",
            "SUBSCRIBE",
            "SUBACK",
            "UNSUBSCRIBE",
            "UNSUBACK",
            "PINGREQ",
            "PINGRESP",
            "DISCONNECT",
            "AUTH",
        ][usize::from(b[0] >> 4)];
        let mut n = 0;
        for i in 1..=4 {
            let Some(&v) = b.get(i) else {
                return;
            };
            n |= usize::from(v & 127) << (7 * (i - 1));
            if v & 128 == 0 {
                self.p.application = Some("MQTT");
                self.layer("MQTT", start..start + (i + 1 + n).min(b.len()));
                self.field("Control packet", 0..1, kind);
                self.field("Flags", 0..1, b[0] & 15);
                self.field("Remaining length", 1..i + 1, n);
                self.p.info = format!("{kind}, {n} bytes");
                return;
            }
        }
        self.app_layer("MQTT");
        self.bad("Invalid MQTT length", 1..5);
    }

    fn quic(&mut self, b: &[u8]) {
        let version = u32be(b, 1);
        let ty = usize::from((b[0] >> 4) & 3);
        let kind = match version {
            0 => "Version negotiation",
            1 => ["Initial", "0-RTT", "Handshake", "Retry"][ty],
            0x6b3343cf => ["Retry", "Initial", "0-RTT", "Handshake"][ty],
            _ => "Long header",
        };
        self.field("Header", 0..1, kind);
        self.field("Version", 1..5, format_args!("0x{version:08x}"));
        self.p.info = format!("{kind} v0x{version:08x}");
        let mut i = 5;
        for name in [
            "Destination connection ID length",
            "Source connection ID length",
        ] {
            if i >= b.len() {
                self.bad("Truncated QUIC connection ID length", i..i);
                return;
            }
            let len = usize::from(b[i]);
            self.field(name, i..i + 1, len);
            if i + 1 + len > b.len() || (len > 20 && matches!(version, 1 | 0x6b3343cf)) {
                self.bad("Invalid QUIC connection ID length", i..i + 1);
                return;
            }
            i += 1 + len;
        }
    }

    fn dhcp(&mut self, b: &[u8]) {
        fields!(self, b;
            "BOOTP operation", 0..1, b[0];
            "Hardware type", 1..2, b[1];
            "Hardware length", 2..3, b[2];
            "Hops", 3..4, b[3];
            "Transaction ID", 4..8, format_args!("0x{:08x}", u32be(b,4));
            "Elapsed seconds", 8..10, u16be(b,8);
            "Broadcast", 10..11, b[10] & 128 != 0;
            "Client address", 12..16, ip4(b,12);
            "Your address", 16..20, ip4(b,16);
            "Server address", 20..24, ip4(b,20);
            "Relay address", 24..28, ip4(b,24);
            "Magic cookie", 236..240, format_args!("0x{:08x}", u32be(b,236));
        );
        if b.len() < 240 {
            self.bad("Truncated DHCP header", 0..b.len());
            return;
        }
        if b[2] > 16 {
            self.bad("Invalid DHCP hardware length", 2..3);
        } else {
            let end = 28 + usize::from(b[2]);
            self.field("Client hardware address", 28..end, Octets(&b[28..end]));
        }
        let mut i = 240;
        let mut message = "BOOTP";
        for _ in 0..512 {
            if i == b.len() || b[i] == 255 {
                break;
            }
            if b[i] == 0 {
                i += 1;
                continue;
            }
            if i + 2 > b.len() {
                self.bad("Truncated DHCP option", i..b.len());
                break;
            }
            let j = i + 2;
            let n = usize::from(b[i + 1]);
            let end = j + n;
            if end > b.len() {
                self.bad("Invalid DHCP option length", i..b.len());
                break;
            }
            match (b[i], n) {
                (53, 1) => {
                    message = match b[j] {
                        1 => "Discover",
                        2 => "Offer",
                        3 => "Request",
                        4 => "Decline",
                        5 => "ACK",
                        6 => "NAK",
                        7 => "Release",
                        8 => "Inform",
                        _ => "Unknown",
                    };
                    self.field("Message type", j..end, message);
                }
                (1, 4) => self.field("Subnet mask", j..end, ip4(b, j)),
                (50, 4) => self.field("Requested address", j..end, ip4(b, j)),
                (51, 4) => self.field("Lease (s)", j..end, u32be(b, j)),
                (54, 4) => self.field("Server identifier", j..end, ip4(b, j)),
                (3 | 6, n) if n != 0 && n % 4 == 0 => {
                    if DETAIL {
                        for idx in (j..end).step_by(4) {
                            self.field(
                                if b[i] == 3 { "Router" } else { "DNS server" },
                                idx..idx + 4,
                                ip4(b, idx),
                            );
                        }
                    }
                }
                (1 | 3 | 6 | 50 | 51 | 53 | 54, _) => self.bad("Invalid DHCP option size", i..end),
                _ => self.field("Option", i..end, format_args!("code {}, {n} bytes", b[i])),
            }
            i = end;
        }
        self.p.info = format!("{message} xid=0x{:08x}", u32be(b, 4));
    }

    fn dhcp6(&mut self, b: &[u8]) {
        let ty = b[0];
        let name = match ty {
            1 => "Solicit",
            2 => "Advertise",
            3 => "Request",
            4 => "Confirm",
            5 => "Renew",
            6 => "Rebind",
            7 => "Reply",
            8 => "Release",
            9 => "Decline",
            10 => "Reconfigure",
            11 => "Information Request",
            12 => "Relay Forward",
            13 => "Relay Reply",
            _ => "Unknown",
        };
        self.field("Message type", 0..1, format_args!("{name} ({ty})"));
        let mut i = if matches!(ty, 12 | 13) { 34 } else { 4 };
        if b.len() < i {
            self.bad("Truncated DHCPv6 header", 0..b.len());
            return;
        }
        if i == 34 {
            self.field("Hop count", 1..2, b[1]);
            self.field("Link address", 2..18, ip6(b, 2));
            self.field("Peer address", 18..34, ip6(b, 18));
            self.p.info = name.into();
        } else {
            let xid = u32be(b, 0) & 0xffffff;
            self.field("Transaction ID", 1..4, format_args!("0x{xid:06x}"));
            self.p.info = format!("{name} xid=0x{xid:06x}");
        }
        for _ in 0..512 {
            if i == b.len() {
                break;
            }
            if b.len() - i < 4 {
                self.bad("Truncated DHCPv6 option", i..b.len());
                break;
            }
            let n = usize::from(u16be(b, i + 2));
            if n > b.len() - i - 4 {
                self.bad("Invalid DHCPv6 option length", i..i + 4);
                break;
            }
            self.field("Option code", i..i + 2, u16be(b, i));
            self.field("Option length", i + 2..i + 4, n);
            i += 4 + n;
        }
    }

    fn ntp(&mut self, b: &[u8]) {
        let v = (b[0] >> 3) & 7;
        let mode = b[0] & 7;
        let name = [
            "Reserved",
            "Symmetric active",
            "Symmetric passive",
            "Client",
            "Server",
            "Broadcast",
            "Control",
            "Private",
        ][usize::from(mode)];
        self.p.info = format!("NTPv{v} {name}");
        self.field("Leap indicator", 0..1, b[0] >> 6);
        self.field("Version", 0..1, v);
        self.field("Mode", 0..1, name);
        if mode >= 6 {
            return;
        }
        fields!(self,b;
            "Stratum",1..2,b[1];
            "Poll (log2 s)",2..3,b[2] as i8;
            "Precision (log2 s)",3..4,b[3] as i8;
            "Root delay (s)",4..8, f64::from(u32be(b,4) as i32)/65536.0;
            "Root dispersion (s)",8..12,f64::from(u32be(b,8))/65536.0;
            "Reference ID",12..16,format_args!("0x{:08x}",u32be(b,12));
        );
        if b.len() < 48 {
            self.bad("Truncated NTP header", 0..b.len());
            return;
        }
        if DETAIL {
            for (i, label) in [
                (16, "Reference timestamp"),
                (24, "Origin timestamp"),
                (32, "Receive timestamp"),
                (40, "Transmit timestamp"),
            ] {
                let nanos = (u64::from(u32be(b, i + 4)) * 1_000_000_000) >> 32;
                self.field(
                    label,
                    i..i + 8,
                    format_args!("{}.{nanos:09} NTP s", u32be(b, i)),
                );
            }
        }
    }
}

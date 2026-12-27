use super::*;

type Invalid = (&'static str, Range<usize>);

// Keep the full selectable span, but never hex-format a whole certificate or ECH list.
pub(super) struct Binary<'a>(pub(super) &'a [u8]);
impl Display for Binary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0.len().min(64);
        Octets(&self.0[..n]).fmt(f)?;
        if n < self.0.len() {
            f.write_str("…")?;
        }
        Ok(())
    }
}

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    // b starts at the DNS header (pointer base) and ends exactly at RDLENGTH.
    // The next record must never supply a missing terminator, pointer byte or value.
    pub(super) fn dns_rdata(
        &mut self,
        b: &[u8],
        i: usize,
        ty: u16,
        class: u16,
        mdns: bool,
    ) -> Result<(), Invalid> {
        let end = b.len();
        let n = end - i;
        match ty {
            // Address formats depend on CLASS. In particular, CHAOS A is not IPv4.
            1 | 28 if matches!(class, 0 | 1 | 254 | 255) => {
                let expected = if ty == 1 { 4 } else { 16 };
                if n != expected {
                    return Err(("Invalid DNS address length", i..end));
                }
                if class != 1 {
                    return Err(("Invalid DNS address class", i..end));
                }
                if DETAIL {
                    if ty == 1 {
                        self.dns_field("IPv4 address", i..end, ip4(b, i));
                    } else {
                        self.dns_field("IPv6 address", i..end, ip6(b, i));
                    }
                }
            }
            2 | 5 | 12 | 15 | 33 => {
                let (offset, label) = match ty {
                    2 => (0, "Name server"),
                    5 => (0, "Canonical name"),
                    12 => (0, "Pointer domain name"),
                    15 => (2, "Mail exchange"),
                    _ => (6, "SRV target"),
                };
                if n < offset {
                    return Err(("Short DNS target record", i..end));
                }
                if ty == 15 {
                    self.dns_field("MX preference", i..i + 2, u16be(b, i));
                } else if ty == 33 {
                    self.dns_field("SRV priority", i..i + 2, u16be(b, i));
                    self.dns_field("SRV weight", i + 2..i + 4, u16be(b, i + 2));
                    self.dns_field("SRV port", i + 4..i + 6, u16be(b, i + 4));
                }
                // RFC 6762 §18.14 permits compressed SRV targets only in mDNS.
                let start = i + offset;
                let target = Name { msg: b, start };
                if target.visit(ty != 33 || mdns, |_| {}) != Some(end) {
                    return Err(("Invalid DNS target name", start..end));
                }
                self.dns_field(label, start..end, target);
            }
            6 => {
                let mut pos = i;
                for field in ["SOA primary name server", "SOA responsible mailbox"] {
                    let name = Name { msg: b, start: pos };
                    let next = name
                        .visit(true, |_| {})
                        .ok_or(("Invalid DNS SOA name", pos..end))?;
                    self.dns_field(field, pos..next, name);
                    pos = next;
                }
                if end - pos != 20 {
                    return Err(("Invalid DNS SOA timing block length", pos..end));
                }
                if DETAIL {
                    for field in [
                        "SOA serial",
                        "SOA refresh (s)",
                        "SOA retry (s)",
                        "SOA expire (s)",
                        "SOA minimum (s)",
                    ] {
                        self.dns_field(field, pos..pos + 4, u32be(b, pos));
                        pos += 4;
                    }
                }
            }
            // DNS-SD clients also accept zero strings (RFC 6763 §6.1).
            16 if mdns && n == 0 => self.dns_field("TXT strings", i..end, 0),
            16 => self.dns_strings(b, i, false)?,
            52 => {
                if n <= 3 || (b[i + 2] == 1 && n != 35) || (b[i + 2] == 2 && n != 67) {
                    return Err(("Invalid DNS TLSA association length", i..end));
                }
                self.dns_field("TLSA certificate usage", i..i + 1, b[i]);
                self.dns_field("TLSA selector", i + 1..i + 2, b[i + 1]);
                self.dns_field("TLSA matching type", i + 2..i + 3, b[i + 2]);
                self.dns_field("TLSA association data", i + 3..end, Binary(&b[i + 3..]));
            }
            64 | 65 if class == 1 => self.svcb(b, i)?,
            257 => {
                if n < 2 {
                    return Err(("Short DNS CAA record", i..end));
                }
                let value = i + 2 + usize::from(b[i + 1]);
                if b[i + 1] == 0
                    || value > end
                    || !b[i + 2..value].iter().all(u8::is_ascii_alphanumeric)
                {
                    return Err(("Invalid DNS CAA tag", i + 1..end));
                }
                self.dns_field("CAA flags", i..i + 1, b[i]);
                self.dns_field("CAA issuer critical", i..i + 1, b[i] & 128 != 0);
                self.dns_field("CAA tag", i + 2..value, Text(&b[i + 2..value]));
                self.dns_field("CAA value", value..end, Text(&b[value..]));
            }
            _ => self.dns_field("Record data (bytes)", i..end, n),
        }
        Ok(())
    }

    fn dns_strings(&mut self, b: &[u8], mut pos: usize, alpn: bool) -> Result<(), Invalid> {
        let (field, problem) = if alpn {
            ("SVCB ALPN", "Invalid DNS SVCB ALPN list")
        } else {
            ("TXT string", "Invalid DNS TXT string length")
        };
        if pos == b.len() {
            return Err((problem, pos..pos));
        }
        while pos < b.len() {
            let next = pos + 1 + usize::from(b[pos]);
            if next > b.len() || (alpn && b[pos] == 0) {
                return Err((problem, pos..b.len()));
            }
            self.dns_field(field, pos..next, Text(&b[pos + 1..next]));
            pos = next;
        }
        Ok(())
    }

    fn svcb(&mut self, b: &[u8], i: usize) -> Result<(), Invalid> {
        let end = b.len();
        if end - i < 3 {
            return Err(("Short DNS SVCB record", i..end));
        }
        let priority = u16be(b, i);
        self.dns_field("SVCB priority", i..i + 2, priority);
        let target = Name {
            msg: b,
            start: i + 2,
        };
        let mut pos = target
            .visit(false, |_| {})
            .ok_or(("Invalid DNS SVCB target", i + 2..end))?;
        self.dns_field("SVCB target", i + 2..pos, target);
        // RFC 9460: parameters on AliasMode records are ignored by recipients.
        if priority == 0 {
            if pos < end {
                self.dns_field("Ignored AliasMode parameters (bytes)", pos..end, end - pos);
            }
            return Ok(());
        }
        let mut previous = None;
        // Both the keys and mandatory list are sorted. Consume them in tandem
        // without a set or a second scan of potentially large parameter values.
        let mut mandatory = 0..0;
        while pos < end {
            if end - pos < 4 {
                return Err(("Short DNS SVCB parameter header", pos..end));
            }
            let key = u16be(b, pos);
            let n = usize::from(u16be(b, pos + 2));
            let start = pos + 4;
            let stop = start + n;
            if key == u16::MAX || previous.is_some_and(|last| last >= key) {
                return Err(("Invalid or unordered DNS SVCB key", pos..pos + 2));
            }
            if stop > end {
                return Err(("Invalid DNS SVCB parameter length", pos + 2..start));
            }
            if !mandatory.is_empty() && key == u16be(b, mandatory.start) {
                mandatory.start += 2;
            }
            self.dns_field("SVCB key", pos..pos + 2, key);
            self.dns_field("SVCB parameter length", pos + 2..start, n);
            match key {
                0 if n > 0 && n.is_multiple_of(2) => {
                    mandatory = start..stop;
                    let mut last = 0;
                    for p in (start..stop).step_by(2) {
                        let required = u16be(b, p);
                        if required <= last {
                            return Err(("Invalid DNS SVCB mandatory key", p..p + 2));
                        }
                        self.dns_field("SVCB mandatory key", p..p + 2, required);
                        last = required;
                    }
                }
                1 => self.dns_strings(&b[..stop], start, true)?,
                2 if n == 0 && previous == Some(1) => {
                    self.dns_field("SVCB no-default-alpn", pos..start, true)
                }
                3 if n == 2 => self.dns_field("SVCB port", start..stop, u16be(b, start)),
                4 | 6 => {
                    let width = if key == 4 { 4 } else { 16 };
                    if n == 0 || !n.is_multiple_of(width) {
                        return Err(("Invalid DNS SVCB address hints", start..stop));
                    }
                    if DETAIL {
                        for p in (start..stop).step_by(width) {
                            if key == 4 {
                                self.dns_field("SVCB IPv4 hint", p..p + width, ip4(b, p));
                            } else {
                                self.dns_field("SVCB IPv6 hint", p..p + width, ip6(b, p));
                            }
                        }
                    }
                }
                0 | 2 | 3 => return Err(("Invalid DNS SVCB parameter", pos..stop)),
                _ => self.dns_field("SVCB parameter data", start..stop, Binary(&b[start..stop])),
            }
            previous = Some(key);
            pos = stop;
        }
        if !mandatory.is_empty() {
            return Err((
                "Missing mandatory DNS SVCB parameter",
                mandatory.start..mandatory.start + 2,
            ));
        }
        Ok(())
    }
}

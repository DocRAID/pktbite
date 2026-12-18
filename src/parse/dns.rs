use super::*;

/// The end of the encoded name (before following compression) determines the
/// byte span. Each pointer must refer to a prior, non-overlapping suffix.
#[derive(Clone, Copy)]
struct Name<'a> {
    msg: &'a [u8],
    start: usize,
}

impl Name<'_> {
    fn visit(self, mut emit: impl FnMut(&[u8])) -> Option<usize> {
        let mut i = self.start;
        let mut bound = self.msg.len();
        let mut consumed = None;
        let mut expanded = 1;
        let mut jumps = 0;
        loop {
            if i >= bound {
                return None;
            }
            let n = usize::from(self.msg[i]);
            match n {
                0 => return Some(consumed.unwrap_or(i + 1)),
                1..=63 => {
                    expanded += n + 1;
                    if expanded > 255 || i + 1 + n > bound {
                        return None;
                    }
                    emit(&self.msg[i + 1..i + 1 + n]);
                    i += n + 1;
                }
                192..=255 => {
                    if i + 2 > bound || jumps == 64 {
                        return None;
                    }
                    let target = usize::from(u16be(self.msg, i) & 0x3fff);
                    if target < 12 || target >= i {
                        return None;
                    }
                    consumed.get_or_insert(i + 2);
                    bound = i;
                    i = target;
                    jumps += 1;
                }
                _ => return None,
            }
        }
    }
}

impl Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sep = "";
        let mut status = Ok(());
        self.visit(|label| {
            status = status.and_then(|_| write!(f, "{sep}{}", Text(label)));
            sep = ".";
        });
        if sep.is_empty() {
            f.write_str(".")
        } else {
            status
        }
    }
}

fn dns_type(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        252 => "AXFR",
        255 => "ANY",
        257 => "CAA",
        _ => "TYPE",
    }
}

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    pub(super) fn dns(&mut self, label: &'static str, tcp: bool) {
        let Range { mut start, end } = self.p.payload.clone();
        self.p.application = Some(label);
        for _ in 0..32 {
            let mut size = end - start;
            if tcp {
                if size < 2 {
                    self.layer("DNS length (partial)", start..end);
                    return;
                }
                size = usize::from(u16be(self.data, start));
                self.layer("DNS over TCP", start..start + 2);
                self.field("Message length", 0..2, size);
                start += 2;
                if size > end - start {
                    // A valid TCP segment may contain only part of a DNS message.
                    self.layer("DNS (segmented)", start..end);
                    if self.p.info.is_empty() {
                        self.p.info = format!("DNS segment, {} of {size} bytes", end - start);
                    }
                    return;
                }
            }
            self.layer(label, start..start + size);
            self.dns_message(&self.data[start..start + size]);
            start += size;
            if !tcp || start == end || self.p.problem.is_some() {
                return;
            }
        }
    }

    fn dns_message(&mut self, b: &[u8]) {
        fields!(self, b;
            "Transaction ID", 0..2, format_args!("0x{:04x}", u16be(b,0));
            "Flags", 2..4, format_args!("0x{:04x}", u16be(b,2));
            "Response", 2..3, b[2] & 128 != 0;
            "Opcode", 2..3, (b[2] >> 3) & 15;
            "Authoritative", 2..3, b[2] & 4 != 0;
            "Truncated", 2..3, b[2] & 2 != 0;
            "Recursion desired", 2..3, b[2] & 1 != 0;
            "Recursion available", 3..4, b[3] & 128 != 0;
            "Response code", 3..4, b[3] & 15;
            "Questions", 4..6, u16be(b,4);
            "Answers", 6..8, u16be(b,6);
            "Authority records", 8..10, u16be(b,8);
            "Additional records", 10..12, u16be(b,10);
        );
        if b.len() < 12 {
            self.bad("Truncated DNS header", 0..b.len());
            return;
        }
        let id = u16be(b, 0);
        let response = b[2] & 128 != 0;
        let rcode = b[3] & 15;
        let first = self.p.dns.is_none();
        if first {
            self.p.dns = Some(DnsMeta {
                id,
                response,
                rcode,
            });
            self.p.info = String::with_capacity(64);
            let action = if response { "Response" } else { "Query" };
            let _ = write!(self.p.info, "{action} 0x{id:04x}");
            if response {
                let code = match rcode {
                    0 => "NOERROR",
                    1 => "FORMERR",
                    2 => "SERVFAIL",
                    3 => "NXDOMAIN",
                    4 => "NOTIMP",
                    5 => "REFUSED",
                    _ => "Error",
                };
                let _ = write!(self.p.info, " {code} ({})", u16be(b, 6));
            }
        }
        let mut i = 12;
        let mut remaining = 512;
        for (idx, section) in ["Question", "Answer", "Authority", "Additional"]
            .into_iter()
            .enumerate()
        {
            for _ in 0..u16be(b, 4 + idx * 2) {
                if remaining == 0 {
                    self.field("Record display limit", i..b.len(), "First 512 records");
                    return;
                }
                let name = Name { msg: b, start: i };
                let Some(j) = name.visit(|_| {}) else {
                    self.bad("Invalid DNS name or pointer", i..b.len());
                    return;
                };
                self.field(section, i..j, name);
                let fixed = if idx == 0 { 4 } else { 10 };
                if j + fixed > b.len() {
                    self.bad("Truncated DNS record", j..b.len());
                    return;
                }
                let ty = u16be(b, j);
                let kind = dns_type(ty);
                if first && remaining == 512 {
                    let _ = write!(self.p.info, " {kind} {name}");
                }
                remaining -= 1;
                self.field("Type", j..j + 2, format_args!("{kind} ({ty})"));
                self.field(
                    if ty == 41 { "EDNS UDP size" } else { "Class" },
                    j + 2..j + 4,
                    u16be(b, j + 2),
                );
                i = j + fixed;
                if idx == 0 {
                    continue;
                }
                self.field(
                    if ty == 41 {
                        "EDNS flags / version / extended code"
                    } else {
                        "TTL (s)"
                    },
                    j + 4..j + 8,
                    u32be(b, j + 4),
                );
                let n = usize::from(u16be(b, j + 8));
                self.field("Data length", j + 8..i, n);
                if n > b.len() - i {
                    self.bad("Truncated DNS record data", i..b.len());
                    return;
                }
                let end = i + n;
                match ty {
                    1 if n == 4 => self.field("IPv4 address", i..end, ip4(b, i)),
                    28 if n == 16 => self.field("IPv6 address", i..end, ip6(b, i)),
                    1 | 28 => self.bad("Invalid DNS address length", i..end),
                    2 | 5 | 12 | 15 | 33 => {
                        let offset = match ty {
                            15 => 2,
                            33 => 6,
                            _ => 0,
                        };
                        let target = Name {
                            msg: b,
                            start: i + offset,
                        };
                        if offset >= n || target.visit(|_| {}) != Some(end) {
                            self.bad("Invalid DNS target name", i..end);
                            return;
                        }
                        if offset >= 2 {
                            self.field("Priority", i..i + 2, u16be(b, i));
                        }
                        if offset == 6 {
                            self.field("Weight", i + 2..i + 4, u16be(b, i + 2));
                            self.field("Port", i + 4..i + 6, u16be(b, i + 4));
                        }
                        self.field("Target", i + offset..end, target);
                    }
                    _ => self.field("Record data (bytes)", i..end, n),
                }
                i = end;
            }
        }
    }
}

use super::*;
use std::{
    hash::{BuildHasher, Hasher, RandomState},
    num::NonZeroU64,
    sync::LazyLock,
};

static QUESTION_KEYS: LazyLock<RandomState> = LazyLock::new(RandomState::new);
mod rdata;
#[cfg(test)]
mod tests;

pub(super) const MAX_MESSAGES: usize = 256;
const MAX_DISPLAY_FIELDS: usize = 512;

fn rcode_name(code: u16) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        23 => "BADCOOKIE",
        _ => "Error",
    }
}

/// RFC 2136: a prerequisite can refer to an RRset without supplying a value.
/// The update section uses ANY for a set deletion and NONE for an individual RR.
fn update_rule(
    section: usize,
    zone: u16,
    class: u16,
    ty: u16,
    ttl: u32,
    n: usize,
) -> Result<bool, &'static str> {
    let specific = !matches!(ty, 0 | 41 | 249..=255);
    match (section, class) {
        (1, 254 | 255) | (2, 255) if ttl == 0 && n == 0 && (specific || ty == 255) => Ok(true),
        (1, c) if c == zone && ttl == 0 && specific => Ok(false),
        (2, c) if c == zone && specific => Ok(false),
        (2, 254) if ttl == 0 && specific => Ok(false),
        (1, _) => Err("Invalid DNS UPDATE prerequisite"),
        _ => Err("Invalid DNS UPDATE operation"),
    }
}

/// The end of the encoded name (before following compression) determines the
/// byte span. Each pointer must refer to a prior, non-overlapping suffix.
#[derive(Clone, Copy)]
struct Name<'a> {
    msg: &'a [u8],
    start: usize,
}

impl Name<'_> {
    fn visit(self, compression: bool, mut emit: impl FnMut(&[u8])) -> Option<usize> {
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
                192..=255 if compression => {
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
        self.visit(true, |label| {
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
        52 => "TLSA",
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
        for _ in 0..MAX_MESSAGES {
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
            if !tcp || start == end {
                return;
            }
        }
        self.layer("DNS message limit", start..end);
        self.limit("DNS message analysis limit reached", 0..0);
    }

    // Limit detail allocations, not validation: one TXT RR alone can contain
    // thousands of empty strings. Keep diagnostics and the final RCODE visible.
    fn dns_field(&mut self, name: &'static str, span: Range<usize>, value: impl Display) {
        if DETAIL {
            match self.layers.last().unwrap().fields.len() {
                n if n < MAX_DISPLAY_FIELDS => self.field(name, span, value),
                MAX_DISPLAY_FIELDS => {
                    self.field("DNS display limit", 0..0, "Further record fields omitted")
                }
                _ => (),
            }
        }
    }

    fn edns(&mut self, b: &[u8], header: usize, mut pos: usize, end: usize) -> bool {
        self.dns_field("Extended RCODE", header + 4..header + 5, b[header + 4]);
        self.dns_field("EDNS version", header + 5..header + 6, b[header + 5]);
        self.dns_field(
            "DNSSEC OK",
            header + 6..header + 7,
            b[header + 6] & 128 != 0,
        );
        while pos < end {
            if end - pos < 4 {
                self.bad("Short EDNS option header", pos..end);
                return false;
            }
            let stop = pos + 4 + usize::from(u16be(b, pos + 2));
            if stop > end {
                self.bad("Invalid EDNS option length", pos + 2..pos + 4);
                return false;
            }
            self.dns_field("EDNS option", pos..pos + 2, u16be(b, pos));
            self.dns_field("EDNS option length", pos + 2..pos + 4, stop - pos - 4);
            if stop > pos + 4 {
                self.dns_field(
                    "EDNS option data",
                    pos + 4..stop,
                    rdata::Binary(&b[pos + 4..stop]),
                );
            }
            pos = stop;
        }
        true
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
            "Header response code", 3..4, b[3] & 15;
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
        let opcode = (b[2] >> 3) & 15;
        let mdns = self.p.application == Some("mDNS");
        // UPDATE replies can omit all sections or echo the request (RFC 2136 §3.8).
        let update = opcode == 5 && (!response || u16be(b, 4) != 0);
        let mut zone = 0;
        if update && u16be(b, 4) != 1 {
            self.bad("DNS UPDATE must specify one zone", 4..6);
            return;
        }
        let mut rcode = u16::from(b[3] & 15);
        let mut opt = false;
        let mut summary = None;
        let mut i = 12;
        let mut questions = (u16be(b, 4) != 0).then(|| QUESTION_KEYS.build_hasher());
        let sections = if update {
            ["Zone", "Prerequisite", "Update", "Additional"]
        } else {
            ["Question", "Answer", "Authority", "Additional"]
        };
        for (idx, section) in sections.into_iter().enumerate() {
            for _ in 0..u16be(b, 4 + idx * 2) {
                let name = Name { msg: b, start: i };
                let end = if idx == 0 {
                    // Fold ASCII on expanded labels. Keep the label lengths so
                    // embedded dots cannot be confused with label boundaries.
                    let key = questions.as_mut().unwrap();
                    name.visit(true, |label| {
                        key.write_u8(label.len() as u8);
                        for byte in label {
                            key.write_u8(byte.to_ascii_lowercase());
                        }
                    })
                } else {
                    name.visit(true, |_| {})
                };
                let Some(j) = end else {
                    self.bad("Invalid DNS name or pointer", i..b.len());
                    return;
                };
                self.dns_field(section, i..j, name);
                let fixed = if idx == 0 { 4 } else { 10 };
                if j + fixed > b.len() {
                    self.bad("Truncated DNS record", j..b.len());
                    return;
                }
                let ty = u16be(b, j);
                let kind = dns_type(ty);
                if summary.is_none() {
                    summary = Some((kind, name));
                }
                let class = u16be(b, j + 2);
                if ty == 41 && (idx != 3 || opt || b[i] != 0) {
                    self.bad("Invalid or duplicate EDNS OPT record", i..j + 2);
                    return;
                }
                self.dns_field("Type", j..j + 2, format_args!("{kind} ({ty})"));
                let class = if mdns && ty != 41 {
                    self.dns_field(
                        if idx == 0 {
                            "Unicast response requested"
                        } else {
                            "Cache flush"
                        },
                        j + 2..j + 3,
                        class & 0x8000 != 0,
                    );
                    class & 0x7fff
                } else {
                    class
                };
                self.dns_field(
                    if ty == 41 { "EDNS UDP size" } else { "Class" },
                    j + 2..j + 4,
                    class,
                );
                i = j + fixed;
                if idx == 0 {
                    let key = questions.as_mut().unwrap();
                    key.write_u8(0);
                    key.write(&b[j..i]); // QTYPE and QCLASS, in question order
                    if update {
                        if ty != 6 || matches!(class, 0 | 254 | 255) {
                            self.bad("Invalid DNS UPDATE zone type or class", j..i);
                            return;
                        }
                        zone = class;
                    }
                    continue;
                }
                self.dns_field(
                    if ty == 41 {
                        "EDNS flags / version / extended code"
                    } else {
                        "TTL (s)"
                    },
                    j + 4..j + 8,
                    u32be(b, j + 4),
                );
                let n = usize::from(u16be(b, j + 8));
                self.dns_field("Data length", j + 8..i, n);
                if n > b.len() - i {
                    self.bad("Truncated DNS record data", i..b.len());
                    return;
                }
                let end = i + n;
                let class = if update && matches!(idx, 1 | 2) {
                    match update_rule(idx, zone, class, ty, u32be(b, j + 4), n) {
                        Ok(true) => {
                            self.dns_field("RRset without RDATA", j + 8..i, true);
                            i = end;
                            continue;
                        }
                        Ok(false) => zone,
                        Err(message) => {
                            self.bad(message, j..end);
                            return;
                        }
                    }
                } else {
                    class
                };
                if ty == 41 {
                    if !self.edns(b, j, i, end) {
                        return;
                    }
                    opt = true;
                    rcode |= u16::from(b[j + 4]) << 4;
                } else if let Err((message, span)) = self.dns_rdata(&b[..end], i, ty, class, mdns) {
                    self.bad(message, span);
                    return;
                }
                i = end;
            }
        }
        self.field(
            "Response code",
            if opt { 0..0 } else { 3..4 },
            format_args!("{rcode} ({})", rcode_name(rcode)),
        );
        self.p.dns.push(DnsMeta {
            id,
            response,
            opcode,
            rcode,
            response_ns: None,
            question_key: questions
                .map(|key| NonZeroU64::new(key.finish()).unwrap_or(NonZeroU64::MIN)),
        });
        if self.p.info.len() < 512 {
            if !self.p.info.is_empty() {
                self.p.info.push_str("; ");
            }
            let action = match (response, opcode) {
                (true, _) => "Response",
                (_, 5) => "Update",
                _ => "Query",
            };
            let _ = write!(self.p.info, "{action} 0x{id:04x}");
            if response {
                let count = if opcode == 5 {
                    "prerequisites"
                } else {
                    "answers"
                };
                let _ = write!(
                    self.p.info,
                    " {} (RCODE {rcode}) {count}={}",
                    rcode_name(rcode),
                    u16be(b, 6)
                );
            }
            if let Some((kind, name)) = summary {
                let _ = write!(self.p.info, " {kind} {name}");
            }
        }
    }
}

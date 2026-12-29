use super::*;

const MAX_HELLO: usize = 128 * 1024;

/// Record framing and handshake framing are independent. Buffer only split
/// Hello messages. Large opaque bodies (e.g. certificate chains) are skipped
/// by their declared length rather than retained or mistaken for new headers.
#[derive(Default)]
pub(in crate::parse) struct Handshakes {
    header: [u8; 4],
    filled: usize,
    remaining: usize,
    fragment_start: usize,
    hello: Vec<u8>,
    opaque: bool,
}

impl Handshakes {
    fn partial(&self) -> bool {
        self.filled != 0 || self.remaining != 0
    }

    pub(in crate::parse) fn opaque(&self) -> bool {
        self.opaque
    }

    pub(in crate::parse) fn trailing_fragment(&self) -> Option<usize> {
        self.partial().then_some(self.fragment_start)
    }
}

fn handshake_name(kind: u8) -> &'static str {
    match kind {
        1 => "ClientHello",
        2 => "ServerHello",
        4 => "NewSessionTicket",
        8 => "EncryptedExtensions",
        11 => "Certificate",
        12 => "ServerKeyExchange",
        13 => "CertificateRequest",
        14 => "ServerHelloDone",
        15 => "CertificateVerify",
        16 => "ClientKeyExchange",
        20 => "Finished",
        24 => "KeyUpdate",
        _ => "Unknown",
    }
}

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    pub(super) fn tls(&mut self, start: usize, end: usize) {
        let mut state = Handshakes {
            opaque: self.p.stream.is_some_and(|s| s.opaque_tls),
            ..Default::default()
        };
        self.tls_records(start, end, &mut state, dns::MAX_MESSAGES);
    }

    pub(in crate::parse) fn tls_records(
        &mut self,
        mut start: usize,
        end: usize,
        state: &mut Handshakes,
        limit: usize,
    ) -> usize {
        let mut completed = 0;
        for _ in 0..32 {
            let bytes = &self.data[start..end];
            if bytes.len() < 5 || bytes[1] != 3 || bytes[2] > 4 {
                break;
            }
            let kind = match bytes[0] {
                20 => "Change cipher spec",
                21 => "Alert",
                22 => "Handshake",
                23 => "Application data",
                24 => "Heartbeat",
                _ => break,
            };
            let n = usize::from(u16be(bytes, 3));
            let stop = start + bytes.len().min(n + 5);
            self.layer("TLS record", start..stop);
            self.field("Content type", 0..1, format_args!("{kind} ({})", bytes[0]));
            self.field(
                "Record version",
                1..3,
                format_args!("0x{:04x}", u16be(bytes, 1)),
            );
            self.field("Record length", 3..5, n);
            if n > 18432 {
                self.bad("Invalid TLS record length", 3..5);
                break;
            }
            if self.p.info.is_empty() {
                self.p.info = format!("{kind}, {n} bytes");
                if n + 5 > bytes.len() {
                    self.p.info.push_str(" (segmented)");
                }
            }
            if bytes[0] == 22 && !state.opaque {
                completed += self.handshakes(start + 5, stop, state, limit - completed);
            } else {
                completed += 1;
                if bytes[0] == 20 {
                    // A TLS 1.2 Handshake after ChangeCipherSpec can be encrypted.
                    *state = Handshakes {
                        opaque: true,
                        ..Default::default()
                    };
                } else if state.partial() {
                    *state = Handshakes::default();
                }
            }
            start = stop;
            if completed == limit && start < end {
                self.layer("TLS message limit", start..end);
                self.limit("Application message analysis limit reached", 0..0);
                break;
            }
        }
        completed
    }

    fn handshakes(
        &mut self,
        mut start: usize,
        end: usize,
        state: &mut Handshakes,
        limit: usize,
    ) -> usize {
        let mut completed = 0;
        for _ in 0..limit.min(64) {
            if start == end {
                return completed;
            }
            let origin = start;
            state.fragment_start = origin;
            let split = state.partial();
            if state.remaining == 0 {
                let n = (4 - state.filled).min(end - start);
                state.header[state.filled..state.filled + n]
                    .copy_from_slice(&self.data[start..start + n]);
                state.filled += n;
                start += n;
                if state.filled != 4 {
                    self.layer("TLS handshake header fragment", origin..end);
                    return completed;
                }
                state.filled = 0;
                state.remaining = (u32be(&state.header, 0) & 0xff_ffff) as usize;
                if !split && state.remaining <= end - start {
                    start += state.remaining;
                    state.remaining = 0;
                    self.handshake(&self.data[origin..start], Some(origin));
                    completed += 1;
                    continue;
                }
                if matches!(state.header[0], 1 | 2) {
                    let name = handshake_name(state.header[0]);
                    if state.remaining <= MAX_HELLO - 4 {
                        state.hello.extend_from_slice(&state.header);
                        self.p.info = format!("{name} (segmented)");
                    } else {
                        self.p.info = format!("{name} (exceeds reassembly limit)");
                        self.limit("TLS Hello exceeds reassembly limit", 0..0);
                    }
                }
            }
            let n = state.remaining.min(end - start);
            if !state.hello.is_empty() {
                state.hello.extend_from_slice(&self.data[start..start + n]);
            }
            start += n;
            state.remaining -= n;
            self.layer("TLS handshake fragment", origin..start);
            self.field("Remaining handshake bytes", 0..0, state.remaining);
            if state.remaining == 0 {
                completed += 1;
                if !state.hello.is_empty() {
                    self.handshake(&state.hello, None);
                    state.hello.clear();
                }
            }
        }
        if start != end {
            state.opaque = true;
            self.layer("TLS handshake limit", start..end);
            self.limit("TLS handshake analysis limit reached", 0..0);
        }
        completed
    }

    fn handshake(&mut self, b: &[u8], wire: Option<usize>) {
        let name = handshake_name(b[0]);
        let start = wire.unwrap_or(0);
        self.layer(
            if wire.is_some() {
                "TLS handshake"
            } else {
                "TLS handshake (reassembled)"
            },
            start..start + b.len(),
        );
        self.field("Handshake type", 0..1, name);
        self.field("Handshake length", 1..4, b.len() - 4);
        if matches!(b[0], 1 | 2) {
            self.p.info.clear();
            self.p.info.push_str(name);
            self.hello(b, b[0] == 1);
        }
        // The handshake spans disjoint wire ranges. Expose the decoded values
        // without letting byte selection copy an intervening record header.
        if DETAIL && wire.is_none() {
            let layer = self.layers.last_mut().unwrap();
            layer.range = 0..0;
            for field in &mut layer.fields {
                field.range = 0..0;
            }
        }
    }

    fn hello(&mut self, b: &[u8], client: bool) {
        if b.len() < 39 {
            self.bad("Short TLS Hello", 0..b.len());
            return;
        }
        self.field(
            "Legacy version",
            4..6,
            format_args!("0x{:04x}", u16be(b, 4)),
        );
        let sid = usize::from(b[38]);
        self.field("Session ID length", 38..39, sid);
        if sid > 32 || b.len() < 39 + sid + 2 {
            self.bad("Invalid TLS session ID length", 38..39);
            return;
        }
        let mut i = 39 + sid;
        if client {
            let n = usize::from(u16be(b, i));
            if n < 2 || n % 2 != 0 || i + 2 + n >= b.len() {
                self.bad("Invalid TLS cipher list", i..i + 2);
                return;
            }
            self.field("Cipher suite count", i..i + 2, n / 2);
            if DETAIL {
                for j in (i + 2..i + 2 + n).step_by(2).take(128) {
                    self.field(
                        "Cipher suite",
                        j..j + 2,
                        format_args!("0x{:04x}", u16be(b, j)),
                    );
                }
            }
            i += 2 + n;
            let count = usize::from(b[i]);
            if count == 0 || i + 1 + count > b.len() {
                self.bad("Invalid TLS compression list", i..i + 1);
                return;
            }
            self.field("Compression method count", i..i + 1, count);
            i += 1 + count;
        } else {
            self.field(
                "Selected cipher suite",
                i..i + 2,
                format_args!("0x{:04x}", u16be(b, i)),
            );
            i += 2;
            if i >= b.len() {
                self.bad("Missing TLS compression method", i..i);
                return;
            }
            self.field("Compression method", i..i + 1, b[i]);
            i += 1;
        }
        if i == b.len() {
            return;
        }
        if i + 2 > b.len() || i + 2 + usize::from(u16be(b, i)) != b.len() {
            self.bad("Invalid TLS extensions length", i..b.len());
            return;
        }
        self.field("Extensions length", i..i + 2, u16be(b, i));
        i += 2;
        for _ in 0..256 {
            if i == b.len() {
                break;
            }
            if i + 4 > b.len() {
                self.bad("Truncated TLS extension", i..b.len());
                return;
            }
            let ty = u16be(b, i);
            let n = usize::from(u16be(b, i + 2));
            let j = i + 4;
            let end = j + n;
            if end > b.len() {
                self.bad("Invalid TLS extension length", i + 2..j);
                return;
            }
            self.field("Extension type", i..i + 2, ty);
            self.field("Extension length", i + 2..j, n);
            match ty {
                0 if client => self.names(b, j, end, true),
                16 => self.names(b, j, end, false),
                43 if !client && n == 2 => self.field(
                    "Selected version",
                    j..end,
                    format_args!("0x{:04x}", u16be(b, j)),
                ),
                43 if client && n >= 3 && n % 2 == 1 && n == usize::from(b[j]) + 1 => {
                    if DETAIL {
                        for k in (j + 1..end).step_by(2) {
                            self.field(
                                "Supported version",
                                k..k + 2,
                                format_args!("0x{:04x}", u16be(b, k)),
                            );
                        }
                    }
                }
                43 => self.bad("Invalid TLS supported versions", j..end),
                _ => (),
            }
            i = end;
        }
    }

    fn names(&mut self, b: &[u8], start: usize, end: usize, sni: bool) {
        if start + 2 >= end || usize::from(u16be(b, start)) + 2 + start != end {
            self.bad("Invalid TLS name list", start..end);
            return;
        }
        let mut i = start + 2;
        for _ in 0..64 {
            if i == end {
                return;
            }
            let header = if sni { 3 } else { 1 };
            if i + header > end {
                self.bad("Truncated TLS name", i..end);
                return;
            }
            let len = if sni {
                usize::from(u16be(b, i + 1))
            } else {
                usize::from(b[i])
            };
            let j = i + header;
            if len == 0 || j + len > end {
                self.bad("Invalid TLS name length", i..j);
                return;
            }
            if sni && b[i] == 0 {
                let host = &b[j..j + len];
                if len > 253
                    || !host
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
                {
                    self.bad("Invalid TLS server name", j..j + len);
                    return;
                }
                self.field("Server name (SNI)", j..j + len, Text(host));
                let _ = write!(self.p.info, " SNI={}", Text(host));
                return;
            } else if !sni {
                self.field("ALPN", j..j + len, Text(&b[j..j + len]));
            }
            i = j + len;
        }
    }
}

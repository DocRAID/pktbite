//! Incremental framing on one direction of an already ordered TCP session.
//! Borrow whole records; retain only an incomplete prefix. Never join over a
//! sequence hole or retain a body after the application line has ended.
use super::{app::tls::Handshakes, dns::MAX_MESSAGES, *};

const MAX_LINE: usize = 8192;
const MAX_RECORD: usize = 18432;

#[derive(Default)]
pub(crate) struct Decoder {
    kind: Option<MessageKind>,
    pending: Vec<u8>,
    start: u64,
    handshakes: Handshakes,
    handshake_start: Option<u64>,
    // Only for fragmented handshake records. One offset per captured
    // piece at most, bounded by the TLS record size.
    pieces: Vec<(usize, u64)>,
}

/// All messages completed while accepting one frame, including any pieces
/// that were queued before the gap closed.
#[derive(Default)]
pub(crate) struct Messages {
    parsed: Parsed,
    completed: Option<(MessageKind, u64)>,
    pending: Option<(MessageKind, u64)>,
    count: usize,
}

impl Messages {
    fn complete(&mut self, kind: MessageKind, first: u64, count: usize) {
        let origin = self.completed.map_or(first, |(_, id)| first.min(id));
        self.completed = Some((kind, origin));
        self.count += count;
    }

    pub(crate) fn apply(mut self, p: &mut Packet, opaque_tls: bool) {
        // An older queued piece may start the *next* message. It only
        // contributes to this frame's provenance if that message completes.
        let Some((kind, first)) = self.completed.or(self.pending) else {
            return;
        };
        let d = &mut p.parsed;
        let complete = self.completed.is_some();
        // Equal summaries do not imply equal details: ciphertext can look
        // exactly like a handshake fragment to a stateless walker.
        let opaque_tls = opaque_tls && kind == MessageKind::Tls && first == p.frame.id && complete;
        if !opaque_tls
            && first == p.frame.id
            && complete
            && self.parsed.dns == d.dns
            && self.parsed.info == d.info
            && self.parsed.problem == d.problem
            && self.parsed.problem_kind == d.problem_kind
        {
            return;
        }
        if self.parsed.info.is_empty() {
            let label = kind.label().unwrap_or("TCP");
            self.parsed.info = if complete {
                format!("{label} message (malformed)")
            } else {
                format!("{label} segment (incomplete)")
            };
        }
        d.replace_application(
            StreamInfo {
                first,
                kind,
                complete,
                opaque_tls,
            },
            self.parsed.info,
            self.parsed.problem,
            self.parsed.problem_kind,
            self.parsed.dns,
        );
    }

    pub(crate) fn failed(
        mut self,
        p: &mut Packet,
        reason: &'static str,
        kind: ProblemKind,
        opaque_tls: bool,
    ) {
        if self.completed.is_none() {
            Self::unavailable(p, reason, Some(kind));
            return;
        }
        // A bad header invalidates the suffix, not earlier complete messages.
        self.parsed.report(kind, reason);
        self.apply(p, opaque_tls);
    }

    pub(crate) fn opaque_retry(p: &mut Packet) {
        p.parsed.replace_application(
            StreamInfo {
                first: p.frame.id,
                kind: MessageKind::Tls,
                complete: false,
                opaque_tls: true,
            },
            "Retransmitted TLS bytes".into(),
            None,
            ProblemKind::default(),
            Vec::new(),
        );
    }

    pub(crate) fn unavailable(p: &mut Packet, reason: &'static str, error: Option<ProblemKind>) {
        let kind = match p.parsed.application {
            Some("DNS") => MessageKind::Dns,
            Some("LLMNR") => MessageKind::Llmnr,
            Some("HTTP" | "TLS") | None => MessageKind::Unknown,
            // The ordered decoder cannot recreate packet-only dissections
            // such as SSH or MQTT when the gap eventually closes.
            Some(_) => return,
        };
        p.parsed.replace_application(
            StreamInfo {
                first: p.frame.id,
                kind,
                complete: false,
                opaque_tls: false,
            },
            reason.into(),
            error.map(|_| reason.into()),
            error.unwrap_or_default(),
            Vec::new(),
        );
    }
}

pub(super) fn layers(packet: &Packet, stream: StreamInfo, layers: &mut Vec<Layer>) {
    let d = &packet.parsed;
    if d.datagram().is_none() && !d.payload.is_empty() {
        layers.push(Layer {
            name: "TCP segment data".into(),
            range: d.payload.clone(),
            fields: Vec::new(),
        });
    }
    let synthetic = |name, value| Field {
        name,
        value,
        range: 0..0,
    };
    let mut fields = vec![
        synthetic("First contributing frame", stream.first.to_string()),
        synthetic("Summary", d.info.clone()),
    ];
    if let Some(problem) = &d.problem {
        fields.push(synthetic("Problem", problem.clone()));
    }
    if stream.kind == MessageKind::Tls {
        if let Some((_, sni)) = d.info.split_once(" SNI=") {
            fields.push(synthetic("Server name (SNI)", sni.to_string()));
        }
    }
    layers.push(Layer {
        name: if packet.tcp_reassembled_from().is_some() {
            "Reassembled TCP messages"
        } else {
            "TCP message state"
        }
        .into(),
        range: 0..0,
        fields,
    });
    for dns in &d.dns {
        layers.push(Layer {
            name: d.application.unwrap_or("DNS").into(),
            range: 0..0,
            fields: vec![
                synthetic("Transaction ID", format!("0x{:04x}", dns.id)),
                synthetic("Opcode", dns.opcode.to_string()),
                synthetic("Response", dns.response.to_string()),
                synthetic("Response code", dns.rcode.to_string()),
            ],
        });
    }
}

fn http_prefix(data: &[u8]) -> bool {
    [
        b"GET ".as_slice(),
        b"HEAD ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"PATCH ",
        b"TRACE ",
        b"HTTP/1.",
    ]
    .iter()
    .any(|prefix| data.starts_with(prefix) || prefix.starts_with(data))
}

fn tls_prefix(bytes: &[u8]) -> bool {
    (20..=24).contains(&bytes[0])
        && bytes.get(1).is_none_or(|v| *v == 3)
        && bytes.get(2).is_none_or(|v| *v <= 4)
}

fn packet_size(kind: MessageKind, header: &[u8]) -> Result<usize, &'static str> {
    match kind {
        MessageKind::Tls => {
            if !tls_prefix(header) {
                return Err("Invalid TLS record header");
            }
            let n = usize::from(u16be(header, 3));
            if n > MAX_RECORD {
                return Err("Invalid TLS record length");
            }
            Ok(n + 5)
        }
        MessageKind::Dns | MessageKind::Llmnr => Ok(2 + usize::from(u16be(header, 0))),
        _ => unreachable!(),
    }
}

impl Decoder {
    pub(crate) fn opaque_tls(&self) -> bool {
        self.handshakes.opaque()
    }

    pub(crate) fn reset_framing(&mut self) {
        if self.opaque_tls() {
            // Ciphertext remains opaque until a session reset. Only the
            // record prefix can be pending once handshakes are disabled.
            self.pending.clear();
        } else {
            *self = Self::default();
        }
    }

    /// The wire walker already decoded these common complete messages. There
    /// is no need to construct a second parse tree or copy their summaries.
    pub(crate) fn standalone(&self, packet: &Packet) -> bool {
        if !self.pending.is_empty() || self.handshake_start.is_some() {
            return false;
        }
        let data = packet.payload();
        match packet.parsed.application {
            Some("DNS" | "LLMNR") => {
                data.len() >= 2 && usize::from(u16be(data, 0)) + 2 == data.len()
            }
            Some("HTTP") => self.kind.is_none(),
            Some("TLS") => {
                data.len() >= 5 && data[0] == 23 && usize::from(u16be(data, 3)) + 5 == data.len()
            }
            _ => false,
        }
    }

    pub(crate) fn accept(
        &mut self,
        source: u64,
        mut data: &[u8],
        ports: [u16; 2],
        out: &mut Messages,
    ) -> Result<(), &'static str> {
        while !data.is_empty() {
            let limited = out.count >= MAX_MESSAGES;
            if limited {
                let dns = matches!(self.kind, Some(MessageKind::Dns | MessageKind::Llmnr));
                let reason = if dns {
                    "DNS message analysis limit reached"
                } else {
                    "Application message analysis limit reached"
                };
                out.parsed.report(ProblemKind::Analysis, reason);
                if !dns {
                    return Ok(());
                }
                // Only walk length prefixes beyond the DNS budget. The last
                // partial message can still complete in a later frame.
            }
            let kind = match self.kind {
                Some(kind) => kind,
                None if ports.contains(&53) => MessageKind::Dns,
                None if ports.contains(&5355) => MessageKind::Llmnr,
                // A short TLS candidate is the only pending prefix without
                // a confirmed kind. Validate it before consuming this piece.
                None if !self.pending.is_empty() || tls_prefix(data) => MessageKind::Tls,
                None if http_prefix(data) => MessageKind::Http,
                None => return Ok(()),
            };
            if self.pending.is_empty() {
                self.start = source;
            } else {
                if kind == MessageKind::Tls && self.pending[0] == 22 && !self.opaque_tls() {
                    if self.pieces.is_empty() {
                        self.pieces.push((0, self.start));
                    }
                    self.pieces.push((self.pending.len(), source));
                }
                self.start = self.start.min(source);
            }
            if kind == MessageKind::Http {
                let had_prefix = !self.pending.is_empty();
                if self.http_line(data, out) || !had_prefix {
                    return Ok(());
                }
                // The old probe was body data. Retry this piece once with
                // an empty prefix and its own frame as the origin.
                continue;
            }
            let header = if kind == MessageKind::Tls { 5 } else { 2 };
            if kind == MessageKind::Tls
                && self.kind.is_none()
                && (!self.pending.is_empty() || data.len() < header)
            {
                let n = data.len().min(header - self.pending.len());
                self.pending.extend_from_slice(&data[..n]);
                if !tls_prefix(&self.pending)
                    || (self.pending.len() == header
                        && packet_size(kind, &self.pending).is_err()
                        && (http_prefix(data) || tls_prefix(data)))
                {
                    // Discard only the old probe. The next packet may itself
                    // start a new message (including another split header).
                    self.pending.clear();
                    self.pieces.clear();
                    continue;
                }
                if self.pending.len() < header {
                    return Ok(());
                }
                data = &data[n..];
            }
            self.kind = Some(kind);
            if self.pending.is_empty() && data.len() >= header {
                let n = packet_size(kind, data)?;
                if let Some(whole) = data.get(..n) {
                    if !limited {
                        self.decode(kind, whole, out);
                    }
                    data = &data[n..];
                    continue;
                }
            }
            if self.pending.len() < header {
                let n = data.len().min(header - self.pending.len());
                self.pending.extend_from_slice(&data[..n]);
                data = &data[n..];
            }
            if self.pending.len() >= header {
                let size = packet_size(kind, &self.pending)?;
                let missing = size - self.pending.len();
                if limited && missing <= data.len() {
                    // A queued piece can finish a skipped message in this frame.
                    self.pending.clear();
                    data = &data[missing..];
                    continue;
                }
                let n = data.len().min(missing);
                self.pending.extend_from_slice(&data[..n]);
                data = &data[n..];
                if self.pending.len() == size {
                    let mut record = std::mem::take(&mut self.pending);
                    self.decode(kind, &record, out);
                    record.clear();
                    self.pending = record;
                    continue;
                }
            }
            out.pending = Some((
                kind,
                self.handshake_start
                    .map_or(self.start, |id| id.min(self.start)),
            ));
            break;
        }
        Ok(())
    }

    // A record can finish one handshake and start another in a different
    // TCP piece. A piece straddling the boundary contributes to both.
    fn origins(&self, split: usize) -> (u64, u64) {
        let Some(&(_, id)) = self.pieces.first() else {
            return (self.start, self.start);
        };
        let (mut first, mut next) = (id, id);
        for &(offset, source) in &self.pieces[1..] {
            if offset < split {
                first = first.min(source);
            }
            next = if offset <= split {
                source
            } else {
                next.min(source)
            };
        }
        (first, next)
    }

    fn decode(&mut self, kind: MessageKind, bytes: &[u8], out: &mut Messages) {
        let mut parser = Parser::<false> {
            data: bytes,
            p: std::mem::take(&mut out.parsed),
            layers: Vec::new(),
            level: AnalysisLevel::Deep,
        };
        parser.p.payload = 0..bytes.len();
        if kind == MessageKind::Tls {
            let completed = parser.tls_records(
                0,
                bytes.len(),
                &mut self.handshakes,
                MAX_MESSAGES - out.count,
            );
            let trailing = self.handshakes.trailing_fragment();
            let (mut first, next) = match trailing {
                Some(offset) if completed != 0 => self.origins(offset),
                _ => (self.start, self.start),
            };
            self.pieces.clear();
            if bytes[0] == 22 {
                if let Some(id) = self.handshake_start {
                    first = first.min(id);
                }
            }
            if completed != 0 {
                out.complete(kind, first, completed);
            }
            self.handshake_start = trailing.map(|_| if completed == 0 { first } else { next });
            if let Some(id) = self.handshake_start {
                out.pending = Some((kind, id));
            }
        } else {
            parser.dns(kind.label().unwrap(), true);
            out.complete(kind, self.start, 1);
        }
        out.parsed = parser.p;
    }

    fn http_line(&mut self, data: &[u8], out: &mut Messages) -> bool {
        let mut accepted = false;
        let available = MAX_LINE - self.pending.len();
        let line = &data[..available.min(data.len())];
        if let Some(n) = line.iter().position(|&v| v == b'\n') {
            let bytes = if self.pending.is_empty() {
                &line[..=n]
            } else {
                self.pending.extend_from_slice(&line[..=n]);
                &self.pending[..]
            };
            let mut parser = Parser::<false> {
                data: bytes,
                p: Parsed::default(),
                layers: Vec::new(),
                level: AnalysisLevel::Deep,
            };
            if parser.http(0, bytes) {
                out.complete(MessageKind::Http, self.start, 1);
                out.parsed = parser.p;
                accepted = true;
            }
        } else if line.len() < available {
            self.pending.extend_from_slice(line);
            if http_prefix(&self.pending) {
                self.kind = Some(MessageKind::Http);
                return true;
            }
        }
        self.pending.clear();
        self.kind = None;
        accepted
    }
}

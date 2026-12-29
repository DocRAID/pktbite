use super::*;
use std::borrow::Cow;

// Only grouping recurses. Flat AND/OR lists and repeated negation do not
// increase the recursion depth of parsing, matching, cloning or dropping.
const MAX_DEPTH: usize = 32;

pub(super) fn parse(text: &str) -> Result<Expr, String> {
    let mut parser = Parser {
        rest: text,
        next: Token::End,
    };
    parser.bump()?;
    let expr = parser.or(0)?;
    match parser.next {
        Token::End => Ok(expr),
        Token::Close => Err("Unexpected ')'".into()),
        _ => Err("Unexpected operator after filter term".into()),
    }
}

#[derive(Debug)]
enum Token<'a> {
    Word(&'a str),
    Quoted(String),
    Open,
    Close,
    And,
    Or,
    Not,
    Compare(Op),
    End,
}

struct Parser<'a> {
    rest: &'a str,
    next: Token<'a>,
}

impl<'a> Parser<'a> {
    fn bump(&mut self) -> Result<Token<'a>, String> {
        let s = self.rest.trim_start();
        let (token, n) = match s.as_bytes().first() {
            None => (Token::End, 0),
            Some(b'(') => (Token::Open, 1),
            Some(b')') => (Token::Close, 1),
            Some(b'&') if s.starts_with("&&") => (Token::And, 2),
            Some(b'|') if s.starts_with("||") => (Token::Or, 2),
            Some(b'&' | b'|') => return Err("Use && (and) or || (or)".into()),
            Some(b'!') if s.starts_with("!=") => (Token::Compare(Op::Ne), 2),
            Some(b'!') => (Token::Not, 1),
            Some(b'=') => (
                Token::Compare(Op::Eq),
                if s.starts_with("==") { 2 } else { 1 },
            ),
            Some(b'<') if s.starts_with("<=") => (Token::Compare(Op::Le), 2),
            Some(b'>') if s.starts_with(">=") => (Token::Compare(Op::Ge), 2),
            Some(b'<') => (Token::Compare(Op::Lt), 1),
            Some(b'>') => (Token::Compare(Op::Gt), 1),
            Some(b'\'' | b'"') => quoted(s)?,
            _ => {
                let n = s
                    .find(|c: char| c.is_whitespace() || "()&|!=<>\"'".contains(c))
                    .unwrap_or(s.len());
                let word = &s[..n];
                if s[n..].starts_with(['\'', '"']) {
                    return Err("Missing separator before quote".into());
                }
                let token = if word.eq_ignore_ascii_case("and") {
                    Token::And
                } else if word.eq_ignore_ascii_case("or") {
                    Token::Or
                } else if word.eq_ignore_ascii_case("not") {
                    Token::Not
                } else if word.eq_ignore_ascii_case("contains") {
                    Token::Compare(Op::Contains)
                } else {
                    Token::Word(word)
                };
                (token, n)
            }
        };
        self.rest = &s[n..];
        Ok(std::mem::replace(&mut self.next, token))
    }

    fn or(&mut self, depth: usize) -> Result<Expr, String> {
        let first = self.and(depth)?;
        if !matches!(self.next, Token::Or) {
            return Ok(first);
        }
        let mut terms = vec![first];
        while matches!(self.next, Token::Or) {
            self.bump()?;
            terms.push(self.and(depth)?);
        }
        Ok(Expr::Any(terms))
    }

    fn and(&mut self, depth: usize) -> Result<Expr, String> {
        let first = self.unary(depth)?;
        if !self.more_terms() {
            return Ok(first);
        }
        let mut terms = vec![first];
        while self.more_terms() {
            if matches!(self.next, Token::And) {
                self.bump()?;
            }
            terms.push(self.unary(depth)?);
        }
        Ok(Expr::All(terms))
    }

    fn more_terms(&self) -> bool {
        matches!(
            self.next,
            Token::And | Token::Word(_) | Token::Quoted(_) | Token::Open | Token::Not
        )
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, String> {
        let mut negate = false;
        while matches!(self.next, Token::Not) {
            self.bump()?;
            negate = !negate;
        }
        let term = match self.bump()? {
            Token::Open => {
                if depth == MAX_DEPTH {
                    return Err(format!("Filter nesting exceeds {MAX_DEPTH} groups"));
                }
                let inner = self.or(depth + 1)?;
                if !matches!(self.bump()?, Token::Close) {
                    return Err("Expected ')'".into());
                }
                inner
            }
            Token::Word(word) => self.term(word)?,
            Token::Quoted(s) => Expr::Term(
                Scope::Any,
                Test::Text(Text::Free, Op::Contains, Pattern::text(s)),
            ),
            _ => return Err("Expected a filter term or '('".into()),
        };
        Ok(if negate {
            Expr::Not(Box::new(term))
        } else {
            term
        })
    }

    fn operator(&mut self, default: Op) -> Result<Op, String> {
        if let Token::Compare(op) = self.next {
            self.bump()?;
            Ok(op)
        } else {
            Ok(default)
        }
    }

    fn value(&mut self, field: &str) -> Result<Cow<'a, str>, String> {
        match self.bump()? {
            Token::Word(s) => Ok(Cow::Borrowed(s)),
            Token::Quoted(s) => Ok(Cow::Owned(s)),
            _ => Err(format!("Expected a value for {field}")),
        }
    }

    fn term(&mut self, word: &str) -> Result<Expr, String> {
        let folded;
        let name = if word.bytes().any(|b| b.is_ascii_uppercase()) {
            folded = word.to_ascii_lowercase();
            folded.as_str()
        } else {
            word
        };
        if let Some(scope) = protocol(name) {
            let test = if matches!(self.next, Token::Compare(Op::Contains)) {
                self.bump()?;
                Test::Text(
                    Text::Summary,
                    Op::Contains,
                    Pattern::text(self.value(name)?.into_owned()),
                )
            } else {
                Test::Present
            };
            return Ok(Expr::Term(scope, test));
        }

        let scope = match name.split_once('.').map(|(prefix, _)| prefix) {
            Some("tcp") => Scope::Transport(Protocol::Tcp),
            Some("udp") => Scope::Transport(Protocol::Udp),
            Some("ip" | "ipv4") => Scope::Ipv4,
            Some("ipv6") => Scope::Ipv6,
            _ => Scope::Any,
        };
        let test = match name {
            "host" | "ip.addr" | "ipv4.addr" | "ipv6.addr" => {
                self.address(name, scope, Side::Either)?
            }
            "src" | "ip.src" | "ipv4.src" | "ipv6.src" => self.address(name, scope, Side::Src)?,
            "dst" | "ip.dst" | "ipv4.dst" | "ipv6.dst" => self.address(name, scope, Side::Dst)?,
            "port" | "tcp.port" | "udp.port" => self.port(name, Side::Either)?,
            "sport" | "tcp.srcport" | "udp.srcport" => self.port(name, Side::Src)?,
            "dport" | "tcp.dstport" | "udp.dstport" => self.port(name, Side::Dst)?,
            "iface" | "interface" | "frame.interface_name" => self.text(name, Text::Interface)?,
            "info" | "_ws.col.info" => self.text(name, Text::Info)?,
            "app" | "application" => self.text(name, Text::App)?,
            "proto" | "protocol" => self.text(name, Text::Protocol)?,
            "payload" | "tcp.payload" | "udp.payload" => self.text(name, Text::Payload)?,
            "frame" => self.text(name, Text::Frame)?,
            _ => {
                if let Some(field) = number_field(name) {
                    self.number(name, field)?
                } else if let Some(field) = flag_field(name) {
                    let scope = match field {
                        Flag::Problem
                        | Flag::Malformed
                        | Flag::Truncated
                        | Flag::AnalysisWarning
                        | Flag::Reassembled
                        | Flag::Checksum
                        | Flag::DnsResponse
                        | Flag::DnsQuery => Scope::Any,
                        _ => Scope::Transport(Protocol::Tcp),
                    };
                    return Ok(Expr::Term(scope, self.flag(name, field)?));
                } else {
                    if let Some((prefix, _)) = name.split_once('.') {
                        if protocol(prefix).is_some()
                            || matches!(prefix, "frame" | "vlan" | "payload" | "_ws")
                        {
                            return Err(format!("Unknown field {word}; quote literal text"));
                        }
                    }
                    Test::Text(Text::Free, Op::Contains, Pattern::text(word.to_owned()))
                }
            }
        };
        Ok(Expr::Term(scope, test))
    }

    fn address(&mut self, name: &str, scope: Scope, side: Side) -> Result<Test, String> {
        let op = self.operator(Op::Eq)?;
        if !matches!(op, Op::Eq | Op::Ne) {
            return Err(format!("{name} requires == or !="));
        }
        let value = self.value(name)?;
        let ip: IpAddr = value
            .parse()
            .map_err(|_| format!("Invalid IP address for {name}: {value}"))?;
        if matches!(
            (scope, ip),
            (Scope::Ipv4, IpAddr::V6(_)) | (Scope::Ipv6, IpAddr::V4(_))
        ) {
            return Err(format!("Wrong IP version for {name}: {value}"));
        }
        Ok(Test::Address(side, op, ip))
    }

    fn port(&mut self, name: &str, side: Side) -> Result<Test, String> {
        let op = self.operator(Op::Eq)?;
        if op == Op::Contains {
            return Err(format!("{name} requires a numeric comparison"));
        }
        let value = self.value(name)?;
        let port = integer(&value)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| format!("Invalid port for {name}: {value} (expected 0–65535)"))?;
        Ok(Test::Port(side, op, port))
    }

    fn text(&mut self, name: &str, field: Text) -> Result<Test, String> {
        let op = self.operator(Op::Eq)?;
        if !matches!(op, Op::Eq | Op::Ne | Op::Contains) {
            return Err(format!("{name} requires ==, != or contains"));
        }
        Ok(Test::Text(
            field,
            op,
            Pattern::text(self.value(name)?.into_owned()),
        ))
    }

    fn flag(&mut self, name: &str, field: Flag) -> Result<Test, String> {
        if !matches!(self.next, Token::Compare(_)) {
            return Ok(Test::Flag(field, Op::Eq, true));
        }
        let op = self.operator(Op::Eq)?;
        if !matches!(op, Op::Eq | Op::Ne) {
            return Err(format!("{name} requires == or !="));
        }
        let value = self.value(name)?;
        let expected = if value == "1" || value.eq_ignore_ascii_case("true") {
            true
        } else if value == "0" || value.eq_ignore_ascii_case("false") {
            false
        } else {
            return Err(format!("Expected true, false, 1 or 0 for {name}"));
        };
        Ok(Test::Flag(field, op, expected))
    }

    fn number(&mut self, name: &str, field: Number) -> Result<Test, String> {
        if matches!(
            field,
            Number::Rtt | Number::DnsTime | Number::Vlan | Number::InterfaceIndex
        ) && !matches!(self.next, Token::Compare(_))
            && !matches!(self.next, Token::Word(s) if s.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '+' | '-')))
        {
            return Ok(Test::Number(field, None));
        }
        let op = self.operator(Op::Eq)?;
        if op == Op::Contains {
            return Err(format!("{name} requires a numeric comparison"));
        }
        let value = self.value(name)?;
        let n = if matches!(field, Number::Rtt | Number::DnsTime) {
            let seconds = matches!(name, "tcp.analysis.ack_rtt" | "dns.time");
            duration_ns(&value, seconds)
        } else {
            let max = match field {
                Number::Vlan => 4095,
                Number::TcpFlags => 0x1ff,
                Number::Opcode => 15,
                Number::Window | Number::DnsId => u16::MAX.into(),
                Number::Rcode => 4095,
                Number::Id | Number::Stream => u64::MAX,
                _ => u32::MAX.into(),
            };
            integer(&value).filter(|&n| n <= max)
        }
        .ok_or_else(|| format!("Invalid or out-of-range value for {name}: {value}"))?;
        Ok(Test::Number(field, Some((op, n))))
    }
}

fn protocol(name: &str) -> Option<Scope> {
    Some(match name {
        "tcp" => Scope::Transport(Protocol::Tcp),
        "udp" => Scope::Transport(Protocol::Udp),
        "icmp" => Scope::Transport(Protocol::Icmp),
        "icmp6" | "icmpv6" => Scope::Transport(Protocol::Icmpv6),
        "arp" => Scope::Transport(Protocol::Arp),
        "ip" | "ipv4" => Scope::Ipv4,
        "ip6" | "ipv6" => Scope::Ipv6,
        _ => Scope::Application(match name {
            "dns" => "DNS",
            "mdns" => "mDNS",
            "llmnr" => "LLMNR",
            "dhcp" | "bootp" => "DHCP",
            "dhcpv6" | "dhcp6" => "DHCPv6",
            "ntp" => "NTP",
            "tls" | "ssl" => "TLS",
            "http" => "HTTP",
            "http2" | "http/2" | "h2" => "HTTP/2",
            "ssh" => "SSH",
            "quic" => "QUIC",
            "mqtt" => "MQTT",
            "rdp" => "RDP",
            _ => return None,
        }),
    })
}

fn number_field(name: &str) -> Option<Number> {
    Some(match name {
        "frame.number" | "id" => Number::Id,
        "frame.len" | "len" => Number::WireLen,
        "frame.cap_len" | "caplen" => Number::CapLen,
        "payload.len" => Number::PayloadLen,
        "vlan" | "vlan.id" => Number::Vlan,
        "sll.ifindex" | "sll2.ifindex" => Number::InterfaceIndex,
        "stream" | "tcp.stream" | "udp.stream" => Number::Stream,
        "tcp.flags" => Number::TcpFlags,
        "tcp.seq" => Number::Seq,
        "tcp.ack" => Number::Ack,
        "tcp.window_size_value" | "tcp.window_size" | "tcp.window" => Number::Window,
        "tcp.window_bytes" => Number::WindowBytes,
        "tcp.relative_seq" => Number::RelativeSeq,
        "tcp.relative_ack" => Number::RelativeAck,
        "tcp.len" => Number::TcpLen,
        "tcp.analysis.ack_rtt" | "tcp.rtt" | "tcp.rtt_ms" | "rtt" | "rtt_ms" => Number::Rtt,
        "dns.id" => Number::DnsId,
        "dns.flags.opcode" | "dns.opcode" => Number::Opcode,
        "dns.flags.rcode" | "dns.rcode" => Number::Rcode,
        "dns.time" | "dns.ms" => Number::DnsTime,
        _ => return None,
    })
}

fn flag_field(name: &str) -> Option<Flag> {
    Some(match name {
        "tcp.flags.fin" | "tcp.fin" | "fin" => Flag::Tcp(1),
        "tcp.flags.syn" | "tcp.syn" | "syn" => Flag::Tcp(2),
        "tcp.flags.reset" | "tcp.flags.rst" | "tcp.rst" | "rst" => Flag::Tcp(4),
        "tcp.flags.push" | "tcp.flags.psh" | "psh" => Flag::Tcp(8),
        "tcp.flags.ack" | "ack" => Flag::Tcp(16),
        "tcp.flags.urg" | "urg" => Flag::Tcp(32),
        "tcp.flags.ece" => Flag::Tcp(64),
        "tcp.flags.cwr" => Flag::Tcp(128),
        "tcp.flags.ns" => Flag::Tcp(256),
        "tcp.analysis.retransmission" | "tcp.retransmission" | "retransmission" | "retrans" => {
            Flag::Retransmission
        }
        "tcp.analysis.duplicate_ack" | "tcp.duplicate_ack" | "duplicate_ack" | "dupack" | "dup" => {
            Flag::DuplicateAck
        }
        "tcp.analysis.fast_retransmission" => Flag::FastRetransmission,
        "tcp.analysis.fully_retransmitted" => Flag::FullyRetransmitted,
        "tcp.analysis.sack_gap" => Flag::SackGap,
        "tcp.analysis.out_of_order" | "out_of_order" => Flag::OutOfOrder,
        "tcp.analysis.zero_window" | "zero_window" => Flag::ZeroWindow,
        "dns.flags.response" | "dns.response" => Flag::DnsResponse,
        "dns.query" => Flag::DnsQuery,
        "checksum.suspect" => Flag::Checksum,
        "ip.reassembled" => Flag::Reassembled,
        "tcp.reassembled" => Flag::TcpReassembled,
        "problem" => Flag::Problem,
        "malformed" => Flag::Malformed,
        "frame.truncated" | "truncated" => Flag::Truncated,
        "analysis.warning" => Flag::AnalysisWarning,
        _ => return None,
    })
}

fn integer(value: &str) -> Option<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    decimal(value)
}

fn decimal(value: &str) -> Option<u64> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

// Retain exact comparisons at nanosecond resolution, without accepting NaN,
// exponent notation, fractional nanoseconds or overflowing conversions.
fn duration_ns(value: &str, seconds: bool) -> Option<u64> {
    let (value, places) = if let Some(v) = value.strip_suffix("ns") {
        (v, 0)
    } else if let Some(v) = value.strip_suffix("us") {
        (v, 3)
    } else if let Some(v) = value.strip_suffix("ms") {
        (v, 6)
    } else if let Some(v) = value.strip_suffix('s') {
        (v, 9)
    } else {
        (value, if seconds { 9 } else { 6 })
    };
    let (whole, fraction) = match value.split_once('.') {
        None => (value, 0),
        Some((whole, fraction)) if fraction.len() <= places => {
            let scale = 10u64.pow((places - fraction.len()) as u32);
            (whole, decimal(fraction)? * scale)
        }
        _ => return None,
    };
    decimal(whole)?
        .checked_mul(10u64.pow(places as u32))?
        .checked_add(fraction)
}

fn quoted(s: &str) -> Result<(Token<'_>, usize), String> {
    let mut chars = s.char_indices();
    let quote = chars.next().unwrap().1;
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        if c == quote {
            if out.is_empty() {
                return Err("Empty quoted filter value".into());
            }
            let end = i + 1;
            if s[end..].starts_with(|c: char| !c.is_whitespace() && !"()&|!=<>".contains(c)) {
                return Err("Missing separator after quote".into());
            }
            return Ok((Token::Quoted(out), end));
        }
        out.push(if c == '\\' {
            match chars.next().map(|(_, c)| c) {
                Some(c @ ('\\' | '"' | '\'')) => c,
                Some('t') => '\t',
                Some('n') => '\n',
                Some('r') => '\r',
                _ => return Err("Invalid escape in quoted filter value".into()),
            }
        } else {
            c
        });
    }
    Err("Unterminated quoted filter value".into())
}

pub(super) fn hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    for group in value.split(':') {
        if group.trim().is_empty() {
            return Err("Expected hex bytes, e.g. hex:de ad be ef".into());
        }
        for word in group.split_whitespace() {
            if word.len() % 2 != 0 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Expected complete pairs of hex digits: {word}"));
            }
            for i in (0..word.len()).step_by(2) {
                bytes.push(u8::from_str_radix(&word[i..i + 2], 16).unwrap());
            }
        }
    }
    Ok(bytes)
}

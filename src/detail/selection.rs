use super::{Action, Detail, Packet, Row};
use crate::{filter::DisplayFilter, profile::validate_input};

impl Detail {
    pub(super) fn apply_filter(&self, p: &Packet) -> Action {
        let Some(expression) = self.selected.and_then(|row| self.expression(row, p)) else {
            return Action::Error("No display filter for this selection".into());
        };
        if let Err(reason) = validate_input(&expression, 0) {
            return Action::Error(reason);
        }
        // Detail may have decoded more fields than background analysis. Never
        // replace the view with a predicate that cannot match this very row.
        match DisplayFilter::parse(&expression) {
            Ok(filter) if filter.matches(p) => Action::Filter(expression),
            _ => Action::Error("Field unavailable at the current analysis level".into()),
        }
    }

    fn expression(&self, row: Row, p: &Packet) -> Option<String> {
        let layer = &self.layers[row.layer];
        let name = layer.name.as_str();
        let d = &p.parsed;
        let a = &p.analysis;
        let f = &p.frame;
        let Some(field) = row.field(&self.layers) else {
            return Some(match name {
                "Frame" => format!("frame.number == {}", f.id),
                "Reassembled IP datagram" => "ip.reassembled".into(),
                "Reassembled TCP messages" => "tcp.reassembled".into(),
                "TCP analysis" => format!("tcp.stream == {}", a.session),
                "TCP" | "UDP" | "IPv4" | "IPv6" | "ARP" | "ICMP" | "ICMPv6" => {
                    name.to_ascii_lowercase()
                }
                _ if Some(name) == d.application => format!("app == \"{name}\""),
                _ => return None,
            });
        };
        // Use typed values, not arbitrary rendered text. Repeated fields must
        // refer to the selected occurrence, including synthetic DNS messages.
        Some(match (name, field.name) {
            ("Frame", "Number") => format!("frame.number == {}", f.id),
            ("Frame", "Original length") => format!("frame.len == {}", f.original_len),
            ("Frame", "Captured length") => format!("frame.cap_len == {}", f.data.len()),
            ("Frame", "Capture truncated") => "frame.truncated".into(),
            ("Frame", "Interface") => {
                validate_input(&f.iface, 0).ok()?;
                format!("frame.interface_name == {:?}", f.iface)
            }
            ("IPv4" | "IPv6", "Source") => {
                format!("{}.src == {}", name.to_ascii_lowercase(), d.src?)
            }
            ("IPv4" | "IPv6", "Destination") => {
                format!("{}.dst == {}", name.to_ascii_lowercase(), d.dst?)
            }
            ("TCP" | "UDP", "Source port") => {
                format!("{}.srcport == {}", name.to_ascii_lowercase(), d.src_port?)
            }
            ("TCP" | "UDP", "Destination port") => {
                format!("{}.dstport == {}", name.to_ascii_lowercase(), d.dst_port?)
            }
            ("802.1Q VLAN", "VLAN ID") => {
                format!("vlan.id == {}", field.value.parse::<u16>().ok()?)
            }
            ("Linux cooked capture v2 (SLL2)", "Interface index") => {
                format!("sll2.ifindex == {}", d.if_index?)
            }
            ("TCP", "Sequence number") => format!("tcp.seq == {}", d.tcp_seq()?),
            ("TCP", "Acknowledgment number") => format!("tcp.ack == {}", d.tcp_ack()?),
            ("TCP", "Flags") => format!("tcp.flags == {}", d.tcp_flags()?),
            ("TCP", "Window") => format!("tcp.window == {}", d.tcp?.window),
            ("TCP analysis", "Calculated window (bytes)") => {
                format!("tcp.window_bytes == {}", p.tcp_window_bytes()?)
            }
            ("TCP analysis", "Relative sequence") => {
                format!("tcp.relative_seq == {}", a.relative_seq?)
            }
            ("TCP analysis", "Relative acknowledgment") => {
                format!("tcp.relative_ack == {}", a.relative_ack?)
            }
            ("TCP analysis", "SACK gap") => "tcp.analysis.sack_gap".into(),
            ("TCP analysis", "Fully retransmitted") => "tcp.analysis.fully_retransmitted".into(),
            ("TCP analysis", "Suspected fast retransmission") => {
                "tcp.analysis.fast_retransmission".into()
            }
            ("DNS" | "mDNS" | "LLMNR", _) => {
                let valid = |layer: &super::Layer| {
                    matches!(layer.name.as_str(), "DNS" | "mDNS" | "LLMNR")
                        && layer
                            .fields
                            .iter()
                            .any(|field| field.name == "Response code")
                };
                if !valid(layer) {
                    return None;
                }
                let index = self.layers[..row.layer].iter().filter(|l| valid(l)).count();
                let msg = d.dns.get(index)?;
                match field.name {
                    "Transaction ID" => format!("dns.id == {}", msg.id),
                    "Response" => format!("dns.response == {}", msg.response),
                    "Opcode" => format!("dns.opcode == {}", msg.opcode),
                    "Response code" => format!("dns.rcode == {}", msg.rcode),
                    "DNS response time (ns)" => format!("dns.time == {}ns", msg.response_ns?),
                    _ => return None,
                }
            }
            (_, "Checksum status") if d.suspect_checksum() => "checksum.suspect".into(),
            (_, "Problem") if p.malformed() => "malformed".into(),
            (_, "Problem") if p.analysis_warning() => "analysis.warning".into(),
            (_, "Problem") if p.truncated() => "frame.truncated".into(),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{AnalysisLevel, Frame},
        parse,
    };
    use crossterm::event::KeyCode;

    #[test]
    fn selected_ports_and_dns_occurrences_use_their_own_values_and_quote_interfaces() {
        let mut bytes = vec![0; 40];
        bytes[0] = 0x45;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 5]);
        bytes[20..24].copy_from_slice(&[4, 210, 0, 53]);
        bytes[32] = 0x50;
        for id in [8, 9] {
            bytes.extend_from_slice(&[0, 12, 0, id]);
            bytes.extend_from_slice(&[0; 10]);
        }
        let len = bytes.len();
        bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        let mut packet = parse::decode(
            Frame {
                id: 17,
                linktype: 101,
                original_len: len as u32,
                iface: "a\\b\" or tcp or \"c".into(),
                data: bytes.into(),
                ..Default::default()
            },
            AnalysisLevel::Standard,
        );
        let mut detail = Detail::default();
        detail.load(&packet);
        for (name, expected) in [
            ("Destination port", "tcp.dstport == 53"),
            ("Transaction ID", "dns.id == 9"),
        ] {
            let row = detail
                .rows()
                .filter(|r| r.field(&detail.layers).is_some_and(|f| f.name == name))
                .last();
            detail.selected = row;
            assert_eq!(
                detail.key(KeyCode::Char('a'), &packet),
                Action::Filter(expected.into())
            );
        }
        let row = detail.rows().find(|r| {
            r.field(&detail.layers)
                .is_some_and(|f| f.name == "Interface")
        });
        detail.selected = row;
        let Action::Filter(expr) = detail.apply_filter(&packet) else {
            panic!("interface filter")
        };
        packet.frame.iface = "different".into();
        assert!(!DisplayFilter::parse(&expr).unwrap().matches(&packet));
    }
}

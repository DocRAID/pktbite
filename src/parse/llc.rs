use super::*;

impl<const DETAIL: bool> Parser<'_, DETAIL> {
    pub(super) fn ieee8023(&mut self, off: usize, length: usize) {
        let wire = self.data;
        let end = wire.len().min(off + length);
        self.layer("IEEE 802.3", off - 2..end);
        self.field("MAC client data length", 0..2, length);
        if end < off + length {
            self.short("Truncated IEEE 802.3 data", 0..2);
        }
        // The length field excludes padding, even if it resembles valid LLC,
        // SNAP, transport or application bytes. Contain nested parsers too.
        self.data = &wire[..end];
        self.llc(off, end);
        self.data = wire;
        if DETAIL && end < wire.len() {
            let padded = wire.len().min(60).max(end);
            if end < padded {
                self.layer("Ethernet padding", end..padded);
                self.field("Bytes", 0..0, padded - end);
            }
            if padded < wire.len() {
                // A trailer is not necessarily an FCS; don't infer it from size.
                self.layer("Ethernet trailer", padded..wire.len());
                self.field("Bytes", 0..0, wire.len() - padded);
            }
        }
    }

    fn llc(&mut self, off: usize, end: usize) {
        let size = if self.data.get(off + 2).is_some_and(|c| c & 3 != 3) {
            4
        } else {
            3
        };
        let b = self.header("LLC", off, size, end);
        fields!(self, b;
            "DSAP", 0..1, format_args!("0x{:02x}", b[0]);
            "SSAP", 1..2, format_args!("0x{:02x}", b[1]);
            "Control", 2..size, Octets(&b[2..size]);
        );
        if b.len() != size {
            return;
        }
        let mut data = off + size;
        if b == [0xaa, 0xaa, 3] {
            let snap = self.header("SNAP", data, 5, end);
            fields!(self, snap;
                "OUI", 0..3, Octets(&snap[..3]);
                "Protocol ID", 3..5, format_args!("0x{:04x}", u16be(snap, 3));
            );
            if snap.len() < 5 {
                return;
            }
            data += 5;
            let kind = u16be(snap, 3);
            if matches!(&snap[..3], [0, 0, 0] | [0, 0, 0xf8]) {
                self.ethertype(data, kind);
                return;
            }
            self.p.info = format!("SNAP {} PID=0x{kind:04x}", Octets(&snap[..3]));
        } else {
            self.p.info = format!("LLC DSAP=0x{:02x} SSAP=0x{:02x}", b[0], b[1]);
        }
        self.p.payload = data..end;
        self.layer("LLC data", data..end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::DisplayFilter;

    fn ethernet(length: u16, data: &[u8]) -> Packet {
        let mut bytes = vec![0; 12];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(data);
        decode(
            Frame {
                linktype: 1,
                data: bytes.into(),
                ..Default::default()
            },
            AnalysisLevel::Standard,
        )
    }

    #[test]
    fn llc_payload_excludes_header_padding_and_trailer() {
        let mut bytes = vec![0x42, 0x42, 3];
        bytes.resize(38, b'a');
        bytes.extend_from_slice(b"PADDING!tail");
        let p = ethernet(38, &bytes);
        assert_eq!(p.payload(), &[b'a'; 35]);
        assert!(!DisplayFilter::parse("payload contains padding")
            .unwrap()
            .matches(&p));
        let tree = layers(&p);
        assert!(tree
            .iter()
            .any(|l| l.name == "Ethernet padding" && l.range == (52..60)));
        assert!(tree
            .iter()
            .any(|l| l.name == "Ethernet trailer" && l.range == (60..64)));
        let p = ethernet(6, b"\x42\x42\x00\x11abpad");
        assert_eq!(p.payload(), b"ab");
    }

    #[test]
    fn snap_cannot_borrow_ip_bytes_from_padding_or_private_oui() {
        let mut bytes = vec![0xaa, 0xaa, 3, 0, 0, 0, 8, 0];
        bytes.extend_from_slice(&[
            0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0, 7, 0, 9, 0, 9,
            0, 0, b'x',
        ]);
        bytes.extend_from_slice(b"pad");
        let p = ethernet(37, &bytes);
        assert_eq!((p.parsed.dst_port, p.payload()), (Some(9), &b"x"[..]));
        for n in 0..37 {
            let p = ethernet(n, &bytes);
            assert!(p.parsed.problem.is_some(), "{n}");
            assert!(p.payload().is_empty(), "{n}");
            for l in layers(&p) {
                assert!(l.range.end <= p.frame.data.len());
            }
        }
        bytes[4] = 1;
        let p = ethernet(37, &bytes);
        assert!(p.parsed.dst_port.is_none());
        assert_eq!(p.payload(), &bytes[8..37]);
        assert!(ethernet(90, &bytes).parsed.problem.is_some());
    }
}

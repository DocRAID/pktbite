//! The common index row has room for one DNS time. Only frames with additional
//! context use this private seekable stream. Store completed IP payloads in
//! binary form, never encode packet bytes as strings or numbers in JSON.
use super::{Packet, ReaderAt};
use crate::{
    model::{DnsMeta, StreamInfo},
    parse,
};
use std::{
    io::{self, Seek, SeekFrom, Write},
    sync::Arc,
};

#[derive(Default)]
pub(super) struct Notes {
    disk: Option<ReaderAt>,
    next: u64,
    buffer: Vec<u8>,
}

type Note = (
    Vec<DnsMeta>,
    Option<(u64, bool)>,
    Option<StreamInfo>,
    String,
    Option<String>,
);

impl Notes {
    pub(super) fn store(&mut self, packet: &Packet) -> io::Result<Option<u64>> {
        let d = &packet.parsed;
        let ip = d.datagram();
        if ip.is_none()
            && d.stream.is_none()
            && !(d.fragment.is_some() && d.problem.is_some())
            && (d.dns.len() < 2 || packet.analysis.dns_ns.is_none())
        {
            return Ok(None);
        }
        self.buffer.clear();
        let context = ip.map(|ip| (ip.first, d.fragment.as_ref().unwrap().pseudo_known));
        serde_json::to_writer(
            &mut self.buffer,
            &(&d.dns, context, d.stream, &d.info, &d.problem),
        )?;
        if self.disk.is_none() {
            self.disk = Some(ReaderAt::new(tempfile::tempfile()?));
        }
        let disk = self.disk.as_mut().unwrap();
        let offset = self.next;
        if disk.pos.take() != Some(offset) {
            disk.input.seek(SeekFrom::Start(offset))?;
        }
        let dest = disk.input.get_mut();
        let bytes = ip.map_or(&[][..], |ip| &ip.bytes[..]);
        dest.write_all(&(self.buffer.len() as u32).to_le_bytes())?;
        dest.write_all(&(bytes.len() as u16).to_le_bytes())?;
        dest.write_all(&self.buffer)?;
        dest.write_all(bytes)?;
        self.next += 6 + self.buffer.len() as u64 + bytes.len() as u64;
        disk.pos = Some(self.next);
        Ok(Some(offset))
    }

    pub(super) fn restore(&mut self, offset: Option<u64>, packet: &mut Packet) -> io::Result<()> {
        let Some(offset) = offset else {
            if let [message] = &mut packet.parsed.dns[..] {
                message.response_ns = packet.analysis.dns_ns;
            }
            return Ok(());
        };
        let disk = self.disk.as_mut().expect("indexed note");
        let mut header = [0; 6];
        disk.read(offset, &mut header)?;
        let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(header[4..].try_into().unwrap()) as usize;
        if (len + count) as u64 > self.next.saturating_sub(offset + 6) || len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid analysis note size",
            ));
        }
        self.buffer.resize(len, 0);
        disk.read(offset + 6, &mut self.buffer)?;
        let (dns, context, stream, info, problem): Note = serde_json::from_slice(&self.buffer)?;
        if let Some((first, pseudo_known)) = context {
            let mut bytes: Arc<[u8]> = std::iter::repeat_n(0, count).collect();
            disk.read(offset + 6 + len as u64, Arc::get_mut(&mut bytes).unwrap())?;
            parse::attach_datagram(packet, first, bytes, pseudo_known);
        }
        if let Some(s) = stream {
            packet.parsed.stream = Some(s);
            packet.parsed.application = s.kind.label();
        }
        packet.parsed.info = info;
        packet.parsed.problem = problem;
        packet.analysis.dns_ns = dns.iter().find_map(|d| d.response_ns);
        packet.parsed.dns = dns;
        Ok(())
    }
}

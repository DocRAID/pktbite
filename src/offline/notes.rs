//! The common index row has room for a single DNS time. Only frames with
//! additional state use this private, seekable scratch stream. Appending after
//! a random read explicitly restores the write position.
use super::{File, Packet, ReaderAt};
use std::io::{self, Seek, SeekFrom, Write};

#[derive(Default)]
pub(super) struct Notes {
    disk: Option<ReaderAt>,
    next: u64,
    buffer: Vec<u8>,
}

impl Notes {
    pub(super) fn store(&mut self, packet: &Packet) -> io::Result<Option<u64>> {
        if packet.parsed.dns.len() < 2 || packet.analysis.dns_ns.is_none() {
            return Ok(None);
        }
        self.buffer.clear();
        serde_json::to_writer(&mut self.buffer, &packet.parsed.dns)?;
        if self.disk.is_none() {
            self.disk = Some(ReaderAt::new(tempfile::tempfile()?));
        }
        let disk = self.disk.as_mut().unwrap();
        let offset = self.next;
        if disk.pos.take() != Some(offset) {
            disk.input.seek(SeekFrom::Start(offset))?;
        }
        let dest: &mut File = disk.input.get_mut();
        dest.write_all(&(self.buffer.len() as u32).to_le_bytes())?;
        dest.write_all(&self.buffer)?;
        self.next += 4 + self.buffer.len() as u64;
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
        let mut length = [0; 4];
        disk.read(offset, &mut length)?;
        let len = u32::from_le_bytes(length) as usize;
        if len as u64 > self.next.saturating_sub(offset + 4) || len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid analysis note size",
            ));
        }
        self.buffer.resize(len, 0);
        disk.read(offset + 4, &mut self.buffer)?;
        packet.parsed.dns = serde_json::from_slice(&self.buffer)?;
        packet.analysis.dns_ns = packet.parsed.dns.iter().find_map(|d| d.response_ns);
        Ok(())
    }
}

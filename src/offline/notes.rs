//! The common index row has room for one DNS time. Only frames with additional
//! context use this private seekable stream. Store completed IP payloads in
//! binary form, never encode packet bytes as strings or numbers in JSON.
use super::{Packet, ReaderAt};
use crate::{
    model::{DnsMeta, StreamInfo},
    parse,
};
use std::{io, sync::Arc};

const BATCH: usize = 128 * 1024;
const HEADER: usize = 6;
const MAX_CONTEXT: usize = 1024 * 1024;

#[derive(Default)]
pub(super) struct Notes {
    disk: Option<ReaderAt>,
    flushed: u64,
    pending: Vec<u8>,
    buffer: Vec<u8>,
}

type Note = (
    Vec<DnsMeta>,
    Vec<Option<std::num::NonZeroU64>>,
    Option<(u64, bool, Box<[u64]>)>,
    Option<StreamInfo>,
    String,
    Option<String>,
    crate::model::ProblemKind,
    bool,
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
        let start = self.pending.len();
        let offset = self.flushed + start as u64;
        self.pending.resize(start + HEADER, 0);
        let context = ip.map(|ip| {
            (
                ip.first,
                d.fragment.as_ref().unwrap().pseudo_known,
                &ip.frames,
            )
        });
        // Public DNS serialization intentionally hides the per-process key.
        // Keep it in a separate private sequence without copying the DNS list.
        struct Keys<'a>(&'a [DnsMeta]);
        impl serde::Serialize for Keys<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_seq(self.0.iter().map(|m| m.question_key))
            }
        }
        serde_json::to_writer(
            &mut self.pending,
            &(
                &d.dns,
                Keys(&d.dns),
                context,
                d.stream,
                &d.info,
                &d.problem,
                d.problem_kind,
                d.application_problem,
            ),
        )?;
        let len = self.pending.len() - start - HEADER;
        let bytes = ip.map_or(&[][..], |ip| &ip.bytes[..]);
        if len > MAX_CONTEXT || bytes.len() > u16::MAX as usize {
            self.pending.truncate(start);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "analysis note exceeds storage limit",
            ));
        }
        self.pending[start..start + 4].copy_from_slice(&(len as u32).to_le_bytes());
        self.pending[start + 4..start + HEADER]
            .copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        self.pending.extend_from_slice(bytes);
        if self.pending.len() >= BATCH {
            self.flush()?;
        }
        Ok(Some(offset))
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.disk.is_none() {
            self.disk = Some(ReaderAt::new(tempfile::tempfile()?));
        }
        self.disk
            .as_mut()
            .unwrap()
            .append(self.flushed, &self.pending)?;
        self.flushed += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }

    pub(super) fn restore(&mut self, offset: Option<u64>, packet: &mut Packet) -> io::Result<()> {
        let Some(offset) = offset else {
            if let [message] = &mut packet.parsed.dns[..] {
                message.response_ns = packet.analysis.dns_ns;
            }
            return Ok(());
        };
        if offset >= self.flushed {
            self.flush()?;
        }
        let disk = self.disk.as_mut().expect("indexed note");
        let mut header = [0; HEADER];
        disk.read(offset, &mut header)?;
        let len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(header[4..].try_into().unwrap()) as usize;
        let payload = offset + HEADER as u64;
        if (len + count) as u64 > self.flushed.saturating_sub(payload) || len > MAX_CONTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid analysis note size",
            ));
        }
        self.buffer.resize(len, 0);
        disk.read(payload, &mut self.buffer)?;
        let (mut dns, keys, context, stream, info, problem, kind, application_problem): Note =
            serde_json::from_slice(&self.buffer)?;
        for (message, key) in dns.iter_mut().zip(keys) {
            message.question_key = key;
        }
        if let Some((first, pseudo_known, frames)) = context {
            let mut bytes: Arc<[u8]> = std::iter::repeat_n(0, count).collect();
            disk.read(payload + len as u64, Arc::get_mut(&mut bytes).unwrap())?;
            parse::attach_datagram(packet, first, bytes, pseudo_known, frames);
        }
        if let Some(s) = stream {
            packet.parsed.stream = Some(s);
            packet.parsed.application = s.kind.label();
        }
        packet.parsed.info = info;
        packet.parsed.problem = problem;
        packet.parsed.problem_kind = kind;
        packet.parsed.application_problem = application_problem;
        packet.analysis.dns_ns = dns.iter().find_map(|d| d.response_ns);
        packet.parsed.dns = dns;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_reads_and_appends_keep_each_frames_dns_and_summary() {
        let mut notes = Notes::default();
        let mut offsets = Vec::new();
        for id in 1..=3000 {
            let mut p = Packet::default();
            p.parsed.info = format!("query {id}");
            p.parsed.dns = vec![
                DnsMeta {
                    id,
                    ..Default::default()
                },
                DnsMeta {
                    id: id + 1,
                    response_ns: Some(id as u64),
                    question_key: std::num::NonZeroU64::new(id as u64),
                    ..Default::default()
                },
            ];
            p.analysis.dns_ns = Some(id as u64);
            let offset = notes.store(&p).unwrap();
            offsets.push(offset);
            if id <= 12 || id % 500 == 0 {
                let mut read = Packet::default();
                notes.restore(offset, &mut read).unwrap();
                assert_eq!(read.parsed.info, p.parsed.info);
                assert_eq!(read.parsed.dns, p.parsed.dns);
                assert_eq!(read.analysis.dns_ns, p.analysis.dns_ns);
            }
        }
        for (i, offset) in offsets.into_iter().enumerate().rev() {
            let mut p = Packet::default();
            notes.restore(offset, &mut p).unwrap();
            assert_eq!(p.parsed.dns[0].id, i as u16 + 1);
            assert_eq!(p.analysis.dns_ns, Some(i as u64 + 1));
        }
    }
}

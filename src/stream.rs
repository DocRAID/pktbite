//! Follow one transport session. Keep references to captured bytes, not a transcript.
use crate::model::{FlowKey, Packet, Protocol, TcpMeta};
use std::{collections::BTreeMap, ops::Range, sync::Arc};

mod job;
mod search;
#[cfg(test)]
mod tests;
mod view;

pub use job::StreamJob;

pub enum Action {
    None,
    Back,
    Find,
    Save,
    Job(Box<StreamJob>),
}

// Also limit scans over empty, gapped or direction-filtered runs.
const STEP_BYTES: usize = 128 * 1024;
const STEP_RUNS: usize = 4096;

// Bound both kinds of retention: a one-byte payload may pin a large capture,
// while many small segments or empty datagrams can exhaust the index first.
const MAX_FRAME_BYTES: usize = 128 * 1024 * 1024;
const MAX_PIECES: usize = 250_000;

#[derive(Default)]
struct Budget {
    retained: usize,
    pieces: usize,
}

impl Budget {
    fn reserve(&mut self, frame_bytes: usize) -> Result<(), String> {
        if self.pieces == MAX_PIECES || frame_bytes > MAX_FRAME_BYTES - self.retained {
            return Err(format!(
                "Session too large to follow (limit: {} MiB of retained frames or {MAX_PIECES} pieces); use a smaller capture",
                MAX_FRAME_BYTES / (1024 * 1024)
            ));
        }
        self.pieces += 1;
        self.retained += frame_bytes;
        Ok(())
    }
}

struct Chunk {
    frame: Arc<[u8]>,
    payload: Range<usize>,
    // Byte offset within this contiguous run, set when ordering the chunks.
    offset: usize,
}

impl Chunk {
    fn new(p: &Packet, relative: Range<usize>) -> Self {
        let (storage, payload) = p.payload_storage();
        let base = payload.start;
        Self {
            frame: Arc::clone(storage),
            payload: base + relative.start..base + relative.end,
            offset: 0,
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.frame[self.payload.clone()]
    }
}

#[derive(Default)]
struct Half {
    // Sequence numbers are unwrapped independently on each side. The known
    // payload span excludes SYN and FIN; the receive edge consumes both.
    edge: Option<i64>,
    span: Option<Range<i64>>,
    syn: bool,
    // A missing header separates capture epochs. Even adjacent sequence
    // numbers across that uncertainty must not produce a cross-epoch hit.
    chunks: BTreeMap<i64, (u64, Chunk)>,
}

impl Half {
    fn push(
        &mut self,
        p: &Packet,
        tcp: TcpMeta,
        epoch: u64,
        budget: &mut Budget,
    ) -> Result<(), String> {
        // Reset data is diagnostic, not part of the byte stream.
        if tcp.rst() {
            return Ok(());
        }
        let seq = self.edge.map_or(i64::from(tcp.seq), |edge| {
            edge + i64::from(tcp.seq.wrapping_sub(edge as u32) as i32)
        });
        let start = seq + i64::from(tcp.syn());
        let end = start + i64::from(tcp.payload_len);
        let edge = end + i64::from(tcp.fin());
        self.edge = Some(self.edge.map_or(edge, |old| old.max(edge)));
        // Pure ACKs can track sequence wrap through uncaptured traffic,
        // but must not extend the payload (notably the ACK after a FIN).
        if tcp.payload_len == 0 && !tcp.syn() && !tcp.fin() {
            return Ok(());
        }
        self.syn |= tcp.syn();
        let span = self.span.get_or_insert(start..end);
        span.start = span.start.min(start);
        span.end = span.end.max(end);

        // Only cover bytes actually captured. A retransmission can fill a
        // snaplen hole, but cannot change any already observed byte.
        let captured = p.payload().len().min(tcp.payload_len as usize);
        let limit = start + captured as i64;
        let mut cursor = start;
        if let Some((&pos, (_, prev))) = self.chunks.range(..=start).next_back() {
            cursor = cursor.max(pos + prev.payload.len() as i64);
        }
        let mut charge = p.payload_storage().0.len();
        while cursor < limit {
            let (stop, resume) = self
                .chunks
                .range(cursor..limit)
                .next()
                .map_or((limit, limit), |(&pos, (_, next))| {
                    (pos, pos + next.payload.len() as i64)
                });
            if cursor < stop {
                budget.reserve(charge)?;
                charge = 0; // splitting one frame retains its storage only once
                let slice = (cursor - start) as usize..(stop - start) as usize;
                self.chunks.insert(cursor, (epoch, Chunk::new(p, slice)));
            }
            cursor = resume;
        }
        Ok(())
    }

    fn finish(self, side: usize, data: &mut Data) {
        let Some(span) = self.span else { return };
        data.partial[side] = !self.syn;
        let mut cursor = span.start;
        let mut run = Run::new(side, 0, data.chunks.len());
        let mut previous = None;
        for (pos, (epoch, chunk)) in self.chunks {
            if pos > cursor || previous.is_some_and(|old| old != epoch) {
                run.gap = (pos - cursor) as u64;
                data.push(run);
                run = Run::new(side, (pos - span.start) as u64, data.chunks.len());
            }
            previous = Some(epoch);
            cursor = pos + chunk.payload.len() as i64;
            run.append(chunk, &mut data.chunks);
        }
        run.gap = (span.end - cursor) as u64;
        if run.len != 0 || run.gap != 0 {
            data.push(run);
        }
    }
}

// One contiguous TCP byte range (plus any following gap), or one UDP
// datagram. Neither searches nor line wrapping cross these boundaries.
struct Run {
    side: usize,
    label: u64, // TCP relative byte offset or UDP frame ID
    chunks: Range<usize>,
    len: usize,
    gap: u64,
    row_end: usize,
}

impl Run {
    fn new(side: usize, label: u64, first: usize) -> Self {
        Self {
            side,
            label,
            chunks: first..first,
            len: 0,
            gap: 0,
            row_end: 0,
        }
    }

    fn append(&mut self, mut chunk: Chunk, chunks: &mut Vec<Chunk>) {
        chunk.offset = self.len;
        self.len += chunk.payload.len();
        chunks.push(chunk);
        self.chunks.end = chunks.len();
    }
}

#[derive(Default)]
struct Data {
    chunks: Vec<Chunk>,
    runs: Vec<Run>,
    captured: [u64; 2],
    missing: [u64; 2],
    skipped: [u64; 2],
    partial: [bool; 2],
    max_label: u64,
}

impl Data {
    fn push(&mut self, run: Run) {
        self.captured[run.side] += run.len as u64;
        self.missing[run.side] += run.gap;
        self.max_label = self.max_label.max(run.label.saturating_add(run.len as u64));
        self.runs.push(run);
    }

    fn datagram(&mut self, side: usize, p: &Packet) {
        let mut run = Run::new(side, p.frame.id, self.chunks.len());
        let len = p.payload().len();
        if len != 0 {
            run.append(Chunk::new(p, 0..len), &mut self.chunks);
        }
        // The UDP length includes its eight-byte header. A zero length in
        // IPv6 jumbograms supplies no usable bound for the missing tail.
        let (storage, payload) = p.payload_storage();
        let start = payload.start;
        if let Some(&[hi, lo]) = storage.get(start - 4..start - 2) {
            let declared = usize::from(u16::from_be_bytes([hi, lo]));
            run.gap = declared.saturating_sub(8 + len) as u64;
        }
        self.push(run);
    }

    fn slices(
        &self,
        run: &Run,
        range: Range<usize>,
    ) -> impl DoubleEndedIterator<Item = &[u8]> + '_ {
        let chunks = &self.chunks[run.chunks.clone()];
        let start = chunks.partition_point(|c| c.offset + c.payload.len() <= range.start);
        let end = chunks.partition_point(|c| c.offset < range.end);
        chunks[start..end].iter().map(move |c| {
            let first = range.start.saturating_sub(c.offset);
            let last = (range.end - c.offset).min(c.payload.len());
            &c.bytes()[first..last]
        })
    }

    fn bytes(&self, run: &Run, range: Range<usize>) -> impl DoubleEndedIterator<Item = u8> + '_ {
        self.slices(run, range).flatten().copied()
    }
}

pub struct StreamBuilder {
    key: FlowKey,
    session: u64,
    halves: [Half; 2],
    data: Data,
    budget: Budget,
    seen: bool,
}

impl StreamBuilder {
    pub fn new(selected: &Packet) -> Result<Self, String> {
        let p = &selected.parsed;
        if !matches!(p.protocol, Protocol::Tcp | Protocol::Udp)
            || p.src_port.is_none()
            || p.dst_port.is_none()
        {
            return Err("Select a packet with TCP or UDP ports".into());
        }
        let key = selected
            .flow_key()
            .ok_or("No transport endpoints in this packet")?;
        if selected.analysis.session == 0 {
            return Err("No transport session ID for this packet".into());
        }
        Ok(Self {
            key,
            session: selected.analysis.session,
            halves: Default::default(),
            data: Data::default(),
            budget: Budget::default(),
            seen: false,
        })
    }

    pub fn push(&mut self, p: &Packet) -> Result<(), String> {
        if p.analysis.session != self.session || !p.in_flow(&self.key) {
            return Ok(());
        }
        self.seen = true;
        let side = usize::from(p.parsed.source() != Some(self.key.a));
        if self.key.protocol == Protocol::Tcp {
            if let Some(tcp) = p.parsed.tcp {
                self.halves[side].push(p, tcp, self.data.skipped[side], &mut self.budget)?;
            } else {
                self.data.skipped[side] += 1;
            }
        } else if p.payload_storage().1.start < 8 {
            // Ports alone don't establish an empty UDP datagram. A decoded
            // one always has a payload offset past its eight-byte header.
            self.data.skipped[side] += 1;
        } else {
            self.budget.reserve(p.payload_storage().0.len())?;
            self.data.datagram(side, p);
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<StreamView, String> {
        if !self.seen {
            return Err("No packets from the selected session are accessible".into());
        }
        // Keep TCP directions separate: there is no shared sequence space.
        // UDP datagrams were already appended in recording order.
        for (side, half) in self.halves.into_iter().enumerate() {
            half.finish(side, &mut self.data);
        }
        Ok(StreamView::new(self.key, self.session, self.data))
    }
}

#[derive(Clone, Copy)]
struct Position {
    run: usize,
    byte: usize,
}

pub struct StreamView {
    key: FlowKey,
    session: u64,
    data: Data,
    side: Option<usize>,
    hex: bool,
    columns: usize,
    page: usize,
    top: usize,
    rows: usize,
    search: Option<Arc<crate::pattern::Pattern>>,
    hit: Option<Position>,
}

impl StreamView {
    fn includes(&self, run: &Run) -> bool {
        self.side.is_none_or(|side| side == run.side)
    }

    fn selected(&self, counts: [u64; 2]) -> u64 {
        self.side
            .map_or_else(|| counts[0] + counts[1], |side| counts[side])
    }
}

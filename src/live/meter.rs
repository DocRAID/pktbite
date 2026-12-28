//! Processing rates are measured at the two queue boundaries, not against
//! timestamps copied from a recording during catch-up.
use crate::{flow::Traffic, model::Frame};
use std::time::Instant;

const SLICES: usize = 100;

pub(super) struct Meter {
    start: Instant,
    bins: [(u64, Traffic); SLICES],
    pub count: u64,
    pub last: Option<u64>,
}

impl Meter {
    pub fn new(count: u64) -> Self {
        Self {
            start: Instant::now(),
            bins: [(0, Traffic::default()); SLICES],
            count,
            last: None,
        }
    }

    fn tick(&self) -> u64 {
        (self.start.elapsed().as_millis() / 10) as u64
    }

    pub fn record<'a>(&mut self, frames: impl Iterator<Item = &'a Frame>) {
        let tick = self.tick();
        let bin = &mut self.bins[tick as usize % SLICES];
        if bin.0 != tick {
            *bin = (tick, Traffic::default());
        }
        for frame in frames {
            self.last = frame.timestamp();
            self.count += 1;
            bin.1.packets += 1;
            bin.1.bytes += u64::from(frame.original_len).max(frame.data.len() as u64);
        }
    }

    pub fn rate(&self) -> Traffic {
        self.at(self.tick())
    }

    fn at(&self, tick: u64) -> Traffic {
        let mut traffic = Traffic::default();
        for (stamp, slice) in &self.bins {
            if tick - stamp < SLICES as u64 {
                traffic.packets += slice.packets;
                traffic.bytes += slice.bytes;
            }
        }
        traffic
    }
}

#[test]
fn arrival_rate_counts_wire_bytes_even_with_missing_or_reversed_capture_times() {
    let mut m = Meter::new(4);
    let frames = [
        Frame {
            ts_ns: u64::MAX,
            original_len: 1200,
            ..Frame::default()
        },
        Frame {
            timestamp_missing: true,
            original_len: 60,
            ..Frame::default()
        },
    ];
    m.record(frames.iter());
    let latest = m.bins.iter().map(|b| b.0).max().unwrap();
    let sample = m.at(latest + 99);
    assert_eq!((m.count, sample.packets, sample.bytes), (6, 2, 1260));
    assert_eq!(m.last, None);
    assert_eq!(m.at(latest + 100).packets, 0);
}

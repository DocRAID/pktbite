//! Bounded MPSC handoff for already acquired frames. A stopped capture still
//! drains to disconnection; only receiver loss can abandon a blocked sender.
use super::{meter::Meter, Status};
use crate::{model::Frame, pcap_io::Position};
use std::{
    collections::VecDeque,
    mem::size_of,
    ops::Range,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

pub(super) const BUDGET: usize = 32 * 1024 * 1024;
pub(super) const BATCH: usize = 128;
pub(super) const BATCH_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Default, Debug)]
pub struct Pressure {
    pub packets: usize,
    pub bytes: usize,
    pub high_water: usize,
    pub waits: u64,
    /// Frames handed off by flushed recording position instead of RAM.
    pub deferred: u64,
}

#[derive(Default)]
struct State {
    frames: VecDeque<Frame>,
    // A single contiguous suffix after the RAM queue. Until the receiver
    // owns it, further recorded frames must extend it, never overtake it.
    recorded: Option<Range<Position>>,
    pressure: Pressure,
    producers: usize,
    disconnected: bool,
    capture: Option<Box<Meter>>,
}

struct Queue {
    state: Mutex<State>,
    ready: Condvar,
    space: Condvar,
    budget: usize,
}

pub(super) struct Delivery {
    pub pressure: Pressure,
    pub recorded: Option<Range<Position>>,
}

pub struct FrameSender(Arc<Queue>);
pub(super) struct Receiver(Arc<Queue>);

/// Observing a queue must not keep its producers alive. A monitor never
/// acquires the publication lock: refresh can read both in a fixed order.
pub(super) struct Monitor(Arc<Queue>);

impl Receiver {
    pub(super) fn monitor(&self, initial: Option<u64>) -> Monitor {
        if let Some(count) = initial {
            self.0.state.lock().unwrap().capture = Some(Box::new(Meter::new(count)));
        }
        Monitor(self.0.clone())
    }
}

impl Monitor {
    pub(super) fn sample(&self, status: &mut Status, analyzed: &Meter) {
        let state = self.0.state.lock().unwrap();
        if let Some(capture) = &state.capture {
            status.capture_queue = state.pressure;
            status.received = capture.count;
            status.capture_rate = capture.rate();
            status.draining = status.running && state.producers == 0;
            status.lag_ns = if capture.count == status.analyzed {
                Some(0)
            } else {
                capture
                    .last
                    .zip(analyzed.last)
                    .and_then(|(head, tail)| head.checked_sub(tail))
            };
        } else {
            status.analysis_queue = state.pressure;
        }
    }
}

pub(super) fn channel(budget: usize) -> (FrameSender, Receiver) {
    let inner = Arc::new(Queue {
        state: Mutex::new(State {
            producers: 1,
            ..State::default()
        }),
        ready: Condvar::new(),
        space: Condvar::new(),
        budget,
    });
    (FrameSender(inner.clone()), Receiver(inner))
}

pub(super) fn cost(f: &Frame) -> usize {
    size_of::<Frame>() + f.data.len()
}

impl Clone for FrameSender {
    fn clone(&self) -> Self {
        self.0.state.lock().unwrap().producers += 1;
        Self(self.0.clone())
    }
}

impl Drop for FrameSender {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.producers -= 1;
        if state.producers == 0 {
            self.0.ready.notify_one();
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().disconnected = true;
        self.0.space.notify_all();
    }
}

impl FrameSender {
    pub fn send(&self, frame: Frame) -> std::io::Result<()> {
        self.enqueue(cost(&frame), true, || std::iter::once(frame))
            .map(|_| ())
    }

    /// Capture pumps and unrecorded batches must wait for space: no other
    /// copy of these bytes is available to the consumer.
    pub(crate) fn forward(&self, frames: &mut Vec<Frame>) -> std::io::Result<()> {
        self.enqueue(frames.iter().map(cost).sum(), true, || frames.drain(..))
            .map(|_| ())
    }

    /// On pressure retain the whole batch until its replay range is flushed.
    pub(super) fn try_forward(&self, frames: &mut Vec<Frame>) -> std::io::Result<bool> {
        self.enqueue(frames.iter().map(cost).sum(), false, || frames.drain(..))
    }

    pub(super) fn defer(&self, range: Range<Position>) -> std::io::Result<()> {
        let mut state = self.0.state.lock().unwrap();
        if state.disconnected {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        state.pressure.deferred += range.end.count - range.start.count;
        if let Some(previous) = &mut state.recorded {
            debug_assert_eq!(previous.end, range.start);
            previous.end = range.end;
        } else {
            state.recorded = Some(range);
        }
        drop(state);
        self.0.ready.notify_one();
        Ok(())
    }

    fn enqueue<I: Iterator<Item = Frame>>(
        &self,
        bytes: usize,
        wait: bool,
        frames: impl FnOnce() -> I,
    ) -> std::io::Result<bool> {
        let q = &self.0;
        let mut state = q.state.lock().unwrap();
        // All frames are capped at 16 MiB and forwarded batches are no
        // larger than the source budget. Never wait for impossible space.
        if bytes > q.budget {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "capture exceeds queue budget",
            ));
        }
        if state.recorded.is_some() || bytes + state.pressure.bytes > q.budget {
            if !wait && !state.disconnected {
                return Ok(false);
            }
            state.pressure.waits += 1;
            state = q
                .space
                .wait_while(state, |s| {
                    !s.disconnected && (s.recorded.is_some() || s.pressure.bytes + bytes > q.budget)
                })
                .unwrap();
        }
        if state.disconnected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "capture consumer exited",
            ));
        }
        let start = state.frames.len();
        let State {
            capture,
            frames: queued,
            ..
        } = &mut *state;
        queued.extend(frames());
        if let Some(meter) = capture {
            meter.record(queued.range(start..));
        }
        state.pressure.packets = state.frames.len();
        state.pressure.bytes += bytes;
        state.pressure.high_water = state.pressure.high_water.max(state.pressure.bytes);
        drop(state);
        if start == 0 {
            q.ready.notify_one();
        }
        Ok(true)
    }
}

impl Receiver {
    /// Empty deliveries without a disk range are timer ticks. None means all
    /// producers are gone and both RAM and recorded frames have been handed off.
    pub(super) fn receive(&self, batch: &mut Vec<Frame>) -> Option<Delivery> {
        debug_assert!(batch.is_empty());
        let q = &self.0;
        let mut state = q.state.lock().unwrap();
        let idle = |s: &State| s.frames.is_empty() && s.recorded.is_none() && s.producers != 0;
        if idle(&state) {
            state = q
                .ready
                .wait_timeout_while(state, Duration::from_millis(50), |s| idle(s))
                .unwrap()
                .0;
        }
        if state.frames.is_empty() {
            if let Some(recorded) = state.recorded.take() {
                let pressure = state.pressure;
                drop(state);
                q.space.notify_all();
                return Some(Delivery {
                    pressure,
                    recorded: Some(recorded),
                });
            }
            if state.producers == 0 {
                return None;
            }
        }
        let mut bytes = 0;
        while batch.len() < BATCH && bytes < BATCH_BYTES {
            let Some(frame) = state.frames.pop_front() else {
                break;
            };
            bytes += cost(&frame);
            batch.push(frame);
        }
        state.pressure.bytes -= bytes;
        state.pressure.packets = state.frames.len();
        let pressure = state.pressure;
        drop(state);
        if bytes != 0 {
            q.space.notify_all();
        }
        Some(Delivery {
            pressure,
            recorded: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u64, len: usize) -> Frame {
        Frame {
            id,
            data: vec![0; len].into(),
            ..Frame::default()
        }
    }

    #[test]
    fn queue_charges_actual_lengths_and_drains_after_last_sender() {
        let (tx, rx) = channel(2 * size_of::<Frame>() + 12);
        tx.send(frame(1, 2)).unwrap();
        tx.send(frame(2, 10)).unwrap();
        drop(tx);
        let mut batch = Vec::new();
        let pressure = rx.receive(&mut batch).unwrap().pressure;
        assert_eq!(pressure.high_water, 2 * size_of::<Frame>() + 12);
        assert_eq!(pressure.bytes, 0);
        assert_eq!(batch.iter().map(|f| f.id).collect::<Vec<_>>(), [1, 2]);
        batch.clear();
        assert!(rx.receive(&mut batch).is_none());
    }

    #[test]
    fn idle_capture_ticks_without_disconnecting_before_the_first_packet() {
        let (tx, rx) = channel(BUDGET);
        let mut batch = Vec::new();
        let tick = rx.receive(&mut batch).unwrap();
        assert!(batch.is_empty() && tick.recorded.is_none());
        assert_eq!(tick.pressure.packets, 0);

        tx.send(frame(1, 12)).unwrap();
        drop(tx);
        rx.receive(&mut batch).unwrap();
        assert_eq!(batch.pop().unwrap().id, 1);
        assert!(rx.receive(&mut batch).is_none());
    }

    #[test]
    fn closed_receiver_releases_an_already_acquired_frame() {
        let (tx, rx) = channel(size_of::<Frame>() + 1);
        tx.send(frame(1, 1)).unwrap();
        let sender = std::thread::spawn(move || tx.send(frame(2, 1)));
        drop(rx);
        assert_eq!(
            sender.join().unwrap().unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
}

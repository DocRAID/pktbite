//! Bounded MPSC handoff for already acquired frames. A stopped capture still
//! drains to disconnection; only receiver loss can abandon a blocked sender.
use crate::model::Frame;
use std::{
    collections::VecDeque,
    mem::size_of,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

pub(super) const BUDGET: usize = 32 * 1024 * 1024;
pub(super) const BATCH: usize = 128;
const BATCH_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Default, Debug)]
pub struct Pressure {
    pub packets: usize,
    pub bytes: usize,
    pub high_water: usize,
    pub waits: u64,
}

#[derive(Default)]
struct State {
    frames: VecDeque<Frame>,
    pressure: Pressure,
    producers: usize,
    disconnected: bool,
}

struct Queue {
    state: Mutex<State>,
    ready: Condvar,
    space: Condvar,
    budget: usize,
}

pub struct FrameSender(Arc<Queue>);
pub(super) struct Receiver(Arc<Queue>);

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

fn cost(f: &Frame) -> usize {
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
        self.enqueue(cost(&frame), std::iter::once(frame))
    }

    pub(crate) fn forward(&self, frames: &mut Vec<Frame>) -> std::io::Result<()> {
        self.enqueue(frames.iter().map(cost).sum(), frames.drain(..))
    }

    fn enqueue(&self, bytes: usize, frames: impl Iterator<Item = Frame>) -> std::io::Result<()> {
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
        if bytes + state.pressure.bytes > q.budget {
            state.pressure.waits += 1;
            state = q
                .space
                .wait_while(state, |s| {
                    !s.disconnected && s.pressure.bytes + bytes > q.budget
                })
                .unwrap();
        }
        if state.disconnected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "capture consumer exited",
            ));
        }
        let wake = state.frames.is_empty();
        state.frames.extend(frames);
        state.pressure.packets = state.frames.len();
        state.pressure.bytes += bytes;
        state.pressure.high_water = state.pressure.high_water.max(state.pressure.bytes);
        drop(state);
        if wake {
            q.ready.notify_one();
        }
        Ok(())
    }
}

impl Receiver {
    /// Some(empty batch) is a timer tick. None means all producers have gone
    /// away and every previously accepted frame has been delivered.
    pub(super) fn receive(&self, batch: &mut Vec<Frame>) -> Option<Pressure> {
        debug_assert!(batch.is_empty());
        let q = &self.0;
        let mut state = q.state.lock().unwrap();
        if state.frames.is_empty() && state.producers != 0 {
            state = q
                .ready
                .wait_timeout_while(state, Duration::from_millis(50), |s| {
                    s.frames.is_empty() && s.producers != 0
                })
                .unwrap()
                .0;
        }
        if state.frames.is_empty() && state.producers == 0 {
            return None;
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
        Some(pressure)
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
        let pressure = rx.receive(&mut batch).unwrap();
        assert_eq!(pressure.high_water, 2 * size_of::<Frame>() + 12);
        assert_eq!(pressure.bytes, 0);
        assert_eq!(batch.iter().map(|f| f.id).collect::<Vec<_>>(), [1, 2]);
        batch.clear();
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

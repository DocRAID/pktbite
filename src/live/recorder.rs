use super::{
    queue::{self, Receiver, BATCH},
    Fault, FrameSender, Pressure, Shared, Status,
};
use crate::{function, model::Frame, pcap_io::Recording};
use std::{
    collections::VecDeque,
    net::IpAddr,
    time::{Duration, Instant},
};

pub(super) fn counters(status: &mut Status, writer: &Recording) {
    status.accepted = writer.count();
    status.written = writer.written();
    status.synced = writer.synced();
    status.files = writer.files();
    status.bytes = writer.written_bytes();
}

/// Keep only references to unconfirmed wire data, never a second byte copy.
/// A failed replay can abandon an entire RAM queue, including frames handed
/// off successfully *before* the recorder detects a disk failure.
#[derive(Default)]
struct Emergency {
    frames: VecDeque<Frame>,
    bytes: usize,
}

impl Emergency {
    fn retain(&mut self, batch: &[Frame], synced: u64, budget: usize) {
        while self.frames.front().is_some_and(|f| f.id <= synced) {
            self.bytes -= queue::cost(&self.frames.pop_front().unwrap());
        }
        for frame in batch.iter().filter(|f| f.id > synced) {
            self.bytes += queue::cost(frame);
            self.frames.push_back(frame.clone());
            while self.bytes > budget {
                self.bytes -= queue::cost(&self.frames.pop_front().unwrap());
            }
        }
    }
}

/// The recording head writes in queue order *before* handing ownership to
/// analysis. On recording failure still drain acquired frames to the live
/// window so the operator can save the unrecorded tail.
pub(super) fn run(
    shared: &Shared,
    writer: &mut Recording,
    input: Receiver,
    output: FrameSender,
    local: &[IpAddr],
    mut received: u64,
) {
    let publish = |received, pressure: Pressure, writer: &Recording| {
        let mut p = shared.published.lock().expect("capture publication");
        p.status.capture_queue = pressure;
        p.status.received = received;
        counters(&mut p.status, writer);
    };
    let fail = |err| {
        shared.fail(
            Fault::Recording,
            format!("recording failed; capture may be incomplete: {err}"),
        )
    };
    let mut failed = false;
    let mut batch = Vec::with_capacity(BATCH);
    let mut checkpoint = Instant::now();
    let mut flush = checkpoint;
    let sync = |writer: &mut Recording| {
        shared.published.lock().unwrap().status.syncing = true;
        let result = writer.checkpoint();
        shared.published.lock().unwrap().status.syncing = false;
        result
    };
    let mut pressure = Pressure::default();
    let mut connected = true;
    let mut emergency = Emergency::default();
    while let Some(delivery) = input.receive(&mut batch) {
        pressure = delivery.pressure;
        let start = writer.position();
        for frame in &mut batch {
            received += 1;
            frame.id = received;
            function::annotate_record(frame, local);
            if !failed {
                if let Err(e) = writer.write(frame) {
                    failed = true;
                    fail(e);
                }
            }
        }
        if !failed && flush.elapsed() >= Duration::from_secs(1) {
            let result = if checkpoint.elapsed() >= Duration::from_secs(5)
                && writer.count() > writer.synced()
            {
                checkpoint = Instant::now();
                sync(writer)
            } else {
                writer.flush()
            };
            if let Err(e) = result {
                failed = true;
                fail(e);
            }
            flush = Instant::now();
        }
        // Publish before forwarding: analysis must never overtake the reported
        // recording position. Timer deliveries also expose a flush or checkpoint.
        publish(received, pressure, writer);
        emergency.retain(&batch, writer.synced(), queue::BUDGET);
        if batch.is_empty() {
            continue;
        }
        if connected {
            let queued = if failed {
                output.forward(&mut batch)
            } else {
                output.try_forward(&mut batch).and_then(|sent| {
                    if sent {
                        return Ok(());
                    }
                    // A failed flush leaves the original batch available in RAM.
                    match writer.flush() {
                        Ok(()) => output.defer(start..writer.position()),
                        Err(e) => {
                            failed = true;
                            fail(e);
                            output.forward(&mut batch)
                        }
                    }
                })
            };
            if let Err(e) = queued {
                shared.fail(
                    Fault::Analysis,
                    format!("analysis queue closed before capture drained: {e}"),
                );
                connected = false;
            }
        }
        // Even if analysis has failed, continue recording every acquired frame.
        batch.clear();
    }
    if !failed && writer.count() > writer.synced() {
        if let Err(e) = sync(writer) {
            fail(e);
        }
    }
    if writer.synced() < received {
        *shared.emergency.lock().unwrap() = emergency.frames;
    }
    publish(received, pressure, writer);
}

#[test]
fn rescue_retains_the_newest_unconfirmed_ids_under_pressure() {
    let frames: Vec<_> = (1..=5)
        .map(|id| Frame {
            id,
            ..Frame::default()
        })
        .collect();
    let mut rescue = Emergency::default();
    let budget = 2 * queue::cost(&frames[0]);
    rescue.retain(&frames, 1, budget);
    assert_eq!(rescue.frames.front().unwrap().id, 4);
    assert_eq!(rescue.frames.back().unwrap().id, 5);
    rescue.retain(&[], 4, budget);
    assert_eq!(rescue.frames.len(), 1);
    assert_eq!(rescue.frames[0].id, 5);
}

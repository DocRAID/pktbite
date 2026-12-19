use super::{
    queue::{Receiver, BATCH},
    FrameSender, Pressure, Shared, Status,
};
use crate::{function, pcap_io::Recording};
use std::{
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
        shared.fail(format!(
            "recording failed; capture may be incomplete: {err}"
        ))
    };
    let mut failed = false;
    let mut batch = Vec::with_capacity(BATCH);
    let mut checkpoint = Instant::now();
    let mut flush = checkpoint;
    let mut update = checkpoint;
    let mut pressure = Pressure::default();
    while let Some(sample) = input.receive(&mut batch) {
        pressure = sample;
        received += batch.len() as u64;
        if !failed {
            for frame in &mut batch {
                function::annotate_record(frame, local);
                if let Err(e) = writer.write(frame) {
                    failed = true;
                    fail(e);
                    break;
                }
            }
        }
        if !failed && flush.elapsed() >= Duration::from_secs(1) {
            let result = if checkpoint.elapsed() >= Duration::from_secs(5)
                && writer.count() > writer.synced()
            {
                checkpoint = Instant::now();
                writer.checkpoint()
            } else {
                writer.flush()
            };
            if let Err(e) = result {
                failed = true;
                fail(e);
            }
            flush = Instant::now();
        }
        if update.elapsed() >= Duration::from_millis(100) {
            publish(received, pressure, writer);
            update = Instant::now();
        }
        if !batch.is_empty() && output.forward(&mut batch).is_err() {
            shared.fail("analysis queue closed before capture drained".into());
            break;
        }
    }
    if !failed && writer.count() > writer.synced() {
        if let Err(e) = writer.checkpoint() {
            fail(e);
        }
    }
    publish(received, pressure, writer);
}

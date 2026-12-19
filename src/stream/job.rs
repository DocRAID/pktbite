use super::{search::Search, StreamView, STEP_BYTES, STEP_RUNS};
use crate::staged::StagedFile;
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::Path,
    thread::{self, JoinHandle},
};

/// Advance with the originating view and direction. Dropping an unfinished
/// job cancels it; only a completing step changes the selection or publishes.
pub struct StreamJob(Work);

enum Work {
    Search(Search),
    Save(Save),
    Sync {
        worker: JoinHandle<io::Result<StagedFile>>,
        written: u64,
    },
    Done,
}

struct Save {
    // Also close the writer before removing its directory on cancellation.
    out: BufWriter<File>,
    stage: StagedFile,
    run: usize,
    offset: usize,
    written: u64,
    total: u64,
}

impl StreamView {
    pub fn start_save(&self, path: &Path) -> io::Result<StreamJob> {
        let stage = StagedFile::new(path)?;
        Ok(StreamJob(Work::Save(Save {
            out: BufWriter::new(stage.create()?),
            stage,
            run: 0,
            offset: 0,
            written: 0,
            total: self.selected(self.data.captured),
        })))
    }
}

impl Save {
    fn write_step(&mut self, view: &StreamView) -> io::Result<bool> {
        let mut budget = STEP_BYTES;
        for run in view.data.runs[self.run..].iter().take(STEP_RUNS) {
            if view.includes(run) && run.len != 0 {
                let end = (self.offset + budget).min(run.len);
                for bytes in view.data.slices(run, self.offset..end) {
                    self.out.write_all(bytes)?;
                }
                let count = end - self.offset;
                self.written += count as u64;
                budget -= count;
                if end < run.len {
                    self.offset = end;
                    return Ok(false);
                }
            }
            self.run += 1;
            self.offset = 0;
            if budget == 0 {
                break;
            }
        }
        Ok(self.run == view.data.runs.len())
    }

    fn sync(mut self) -> io::Result<StagedFile> {
        self.out.flush()?;
        self.out.get_ref().sync_all()?;
        drop(self.out);
        Ok(self.stage)
    }
}

impl StreamJob {
    pub(super) fn search(search: Search) -> Self {
        Self(Work::Search(search))
    }

    pub fn progress(&self) -> String {
        match &self.0 {
            Work::Search(search) => search.progress(),
            Work::Save(save) => format!(
                "Saving stream: {}/{} B, {} ranges done",
                save.written, save.total, save.run
            ),
            Work::Sync { written, .. } => format!("Syncing {written} stream bytes"),
            Work::Done => "Stream job finished".into(),
        }
    }

    /// `None` means pending. A message or an error ends the job.
    pub fn step(&mut self, view: &mut StreamView) -> io::Result<Option<String>> {
        self.0 = match std::mem::replace(&mut self.0, Work::Done) {
            Work::Search(mut search) => {
                if let Some(message) = search.step(view) {
                    return Ok(Some(message));
                }
                Work::Search(search)
            }
            Work::Save(mut save) => {
                if save.write_step(view)? {
                    // Sync can stall for much longer than a write slice. The
                    // worker never publishes, even if cancelled during sync.
                    let written = save.written;
                    let worker = thread::Builder::new().spawn(move || save.sync())?;
                    Work::Sync { worker, written }
                } else {
                    Work::Save(save)
                }
            }
            Work::Sync { worker, written } => {
                if worker.is_finished() {
                    let stage = worker
                        .join()
                        .map_err(|_| io::Error::other("Stream sync worker failed"))??;
                    stage.publish()?;
                    return Ok(Some(format!("Saved {written} stream bytes")));
                }
                Work::Sync { worker, written }
            }
            Work::Done => return Err(io::Error::other("Stream job already finished")),
        };
        Ok(None)
    }
}

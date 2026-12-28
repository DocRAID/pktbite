//! Unpublished output lives on the destination volume. Close and sync the writer
//! before publishing. Dropping a stage (including cancellation) removes its data.
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
};

/// The worker can return a closed file but cannot decide to publish it.
/// Cancellation owns the worker until the last handle to the stage is closed.
#[must_use]
pub struct SyncJob<T>(Option<JoinHandle<io::Result<T>>>);

impl<T> SyncJob<T> {
    pub(crate) fn start(sync: impl FnOnce() -> io::Result<T> + Send + 'static) -> io::Result<Self>
    where
        T: Send + 'static,
    {
        Ok(Self(Some(
            thread::Builder::new()
                .name("pktbite-sync".into())
                .spawn(sync)?,
        )))
    }

    pub fn is_finished(&self) -> bool {
        self.0.as_ref().unwrap().is_finished()
    }

    pub fn finish(mut self) -> io::Result<T> {
        self.0
            .take()
            .unwrap()
            .join()
            .map_err(|_| io::Error::other("file sync worker panicked"))?
    }
}

impl<T> Drop for SyncJob<T> {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            // Dropping a bare JoinHandle would detach the worker, potentially
            // leaving a private raw capture on disk on immediate process exit.
            let _ = worker.join();
        }
    }
}

pub(crate) struct StagedFile {
    target: PathBuf,
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl StagedFile {
    pub(crate) fn new(target: &Path) -> io::Result<Self> {
        if target.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", target.display()),
            ));
        }
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::other("choose an output filename"))?;
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = tempfile::Builder::new()
            .prefix(".pktbite-save-")
            .tempdir_in(parent)?;
        Ok(Self {
            target: target.into(),
            path: dir.path().join(name),
            _dir: dir,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn create(&self) -> io::Result<File> {
        crate::pcap_io::create_new(self.path())
    }

    pub(crate) fn publish(self) -> io::Result<()> {
        tempfile::TempPath::try_from_path(self.path)?
            .persist_noclobber(&self.target)
            .map_err(|e| e.error)
    }
}

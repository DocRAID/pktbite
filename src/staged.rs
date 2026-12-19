//! Unpublished output lives on the destination volume. Close and sync the writer
//! before publishing. Dropping a stage (including cancellation) removes its data.
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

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

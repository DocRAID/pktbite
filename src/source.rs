use std::{
    fs::{File, Metadata},
    io,
    time::SystemTime,
};

#[derive(Clone, Copy)]
pub(crate) struct Source {
    pub(crate) len: u64,
    modified: Option<SystemTime>,
}

impl Source {
    pub(crate) fn new(meta: &Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    pub(crate) fn check(&self, file: &File) -> io::Result<()> {
        self.check_metadata(&file.metadata()?)
    }

    pub(crate) fn check_metadata(&self, meta: &Metadata) -> io::Result<()> {
        if meta.len() != self.len || meta.modified().ok() != self.modified {
            return Err(io::Error::other(
                "capture changed while open; reopen the file before continuing",
            ));
        }
        Ok(())
    }
}

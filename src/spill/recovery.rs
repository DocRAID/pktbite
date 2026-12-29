//! Read-only discovery of retained live capture sets. The session owns the
//! directory lock until all writers close. A crash releases it automatically.
use super::{append_capture, Recording, Source, StagedFile, LOCK, OVERLAP, PREFIX, RESCUE, TAIL};
use std::{
    fs::{self, File, Metadata, TryLockError},
    io,
    path::{Path, PathBuf},
};

fn indirect(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

fn candidate(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|s| s.as_encoded_bytes().starts_with(PREFIX.as_bytes()))
}

/// Only inspect immediate children. Do not follow links or scan unrelated trees.
pub fn discover(base: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        if candidate(Path::new(&entry.file_name())) {
            let meta = entry.metadata()?;
            if meta.is_dir() && !indirect(&meta) {
                found.push(entry.path());
            }
        }
    }
    found.sort_unstable();
    Ok(found)
}

fn regular(path: &Path) -> io::Result<Metadata> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || indirect(&meta) {
        return Err(io::Error::other(
            "recovery requires regular files, not links or directories",
        ));
    }
    Ok(meta)
}

fn lock(path: &Path) -> io::Result<Option<File>> {
    match regular(path) {
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let file = File::open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "active capture or recovery",
        )),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

struct Part {
    path: PathBuf,
    stamp: Source,
}

impl Part {
    fn new(path: PathBuf) -> io::Result<Self> {
        let stamp = Source::new(&regular(&path)?);
        Ok(Self { path, stamp })
    }
}

pub struct Recovery {
    directory: PathBuf,
    guard: Option<File>,
    files: Vec<Part>,
    rescue: bool,
}

pub struct Report {
    pub packets: u64,
    pub warning: Option<String>,
}

impl Recovery {
    pub fn open(directory: &Path) -> io::Result<Self> {
        let meta = directory.symlink_metadata()?;
        if !candidate(directory) || !meta.is_dir() || indirect(&meta) {
            return Err(io::Error::other(
                "choose a private spill directory from --list-recovery",
            ));
        }
        let guard = lock(&directory.join(LOCK))?;
        let mut segments = Vec::new();
        let mut tail = None;
        let mut rescue = None;
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            match name {
                RESCUE => rescue = Some(entry.path()),
                TAIL => tail = Some(entry.path()),
                OVERLAP => return Err(io::Error::other(
                    "spill and overlapping-tail.pcapng may overlap; inspect separately with --read",
                )),
                _ if name.starts_with("spill-") && name.ends_with(".pcapng") => {
                    let id = name
                        .trim_start_matches("spill-")
                        .trim_end_matches(".pcapng")
                        .parse::<u64>()
                        .ok()
                        .filter(|&id| id > 0 && format!("spill-{id:06}.pcapng") == name)
                        .ok_or_else(|| io::Error::other("unrecognized spill segment number"))?;
                    segments.push((id, entry.path()));
                }
                _ => (),
            }
        }
        let uses_rescue = rescue.is_some();
        let files = if let Some(path) = rescue {
            if tail.is_some() {
                return Err(io::Error::other(
                    "conflicting recovery tails; inspect separately with --read",
                ));
            }
            // A complete emergency suffix supersedes even damaged spill parts.
            vec![Part::new(path)?]
        } else {
            segments.sort_unstable_by_key(|(id, _)| *id);
            // A pruned prefix is normal; a gap in the middle is not.
            if segments
                .windows(2)
                .any(|pair| pair[0].0.checked_add(1) != Some(pair[1].0))
            {
                return Err(io::Error::other(
                    "missing intermediate spill segment; inspect parts separately with --read",
                ));
            }
            segments
                .into_iter()
                .map(|(_, path)| path)
                .chain(tail)
                .map(Part::new)
                .collect::<io::Result<Vec<_>>>()?
        };
        if files.is_empty() {
            return Err(io::Error::other("no retained capture parts"));
        }
        Ok(Self {
            directory: directory.into(),
            guard,
            files,
            rescue: uses_rescue,
        })
    }

    pub fn kind(&self) -> &'static str {
        if self.guard.is_none() {
            "Legacy (no session lock)"
        } else if self.rescue {
            "Emergency rescue instead of segments"
        } else {
            "Retained capture"
        }
    }

    pub fn parts(&self) -> usize {
        self.files.len()
    }

    pub fn bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0, |sum, part| sum.saturating_add(part.stamp.len))
    }

    /// Preserve wire order, even when timestamps are equal or missing. Do not
    /// publish a partial result unless the operator explicitly requests one.
    pub fn merge(self, output: &Path, prefix: bool) -> io::Result<Report> {
        if !output
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pcapng"))
        {
            return Err(io::Error::other("recovery requires a new .pcapng output"));
        }
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if parent
            .canonicalize()?
            .starts_with(self.directory.canonicalize()?)
        {
            return Err(io::Error::other(
                "choose an output outside the recovery directory",
            ));
        }
        let stage = StagedFile::new(output)?;
        let mut merged = Recording::create(stage.path(), &[], 0, 0)?;
        let mut warning = None;
        for part in &self.files {
            part.stamp.check_metadata(&regular(&part.path)?)?;
            let file = File::open(&part.path)?;
            part.stamp.check(&file)?;
            let before = merged.count();
            let describe = |e: io::Error| format!("{}: {e}", part.path.display());
            match append_capture(&file, &mut merged, prefix) {
                Ok(Some(e)) => {
                    warning = Some(describe(e));
                    break;
                }
                Err(e) => return Err(io::Error::new(e.kind(), describe(e))),
                Ok(None) if before == merged.count() => {
                    return Err(io::Error::other(format!(
                        "empty capture part: {}",
                        part.path.display()
                    )))
                }
                Ok(None) => (),
            }
        }
        merged.finish()?;
        let packets = merged.synced();
        drop(merged);
        if self.guard.is_none() {
            // Legacy directories have no lock. Reject a rotation or newly
            // started writer even if every original part is unchanged.
            let now = Self::open(&self.directory)?;
            if now.guard.is_some()
                || self
                    .files
                    .iter()
                    .map(|p| &p.path)
                    .ne(now.files.iter().map(|p| &p.path))
            {
                return Err(io::Error::other("recovery set changed while open"));
            }
        }
        for part in &self.files {
            part.stamp.check_metadata(&regular(&part.path)?)?;
        }
        stage.publish()?;
        Ok(Report { packets, warning })
    }
}

#[cfg(test)]
mod tests;

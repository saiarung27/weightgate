//! Walking the model folder without following links.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::paths::{self, SINGLE_FILE};

/// Deeper than any real model layout; stops pathological trees.
const MAX_DEPTH: usize = 64;

/// A regular file found on disk.
#[derive(Debug, Clone)]
pub(crate) struct Found {
    /// Manifest-style name: `/`-separated relative path, or `.`.
    pub(crate) rel: String,
    pub(crate) abs: PathBuf,
    /// Identity at walk time, re-checked after open (see `filehash`).
    pub(crate) id: FileId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) len: u64,
}

impl FileId {
    pub(crate) fn of(m: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            FileId { dev: m.dev(), ino: m.ino(), len: m.len() }
        }
        #[cfg(not(unix))]
        {
            FileId { dev: 0, ino: 0, len: m.len() }
        }
    }
}

pub(crate) struct WalkOptions<'a> {
    pub(crate) ignore: &'a [Vec<String>],
    /// The signature file, when it sits inside the model folder.
    pub(crate) skip_rel: Option<&'a str>,
    pub(crate) max_files: usize,
}

/// Lists every regular file under `root` (or `root` itself if it is a
/// file), sorted by name, minus ignored paths.
///
/// Like the reference serializer, symlinks and special files are refused
/// anywhere in the tree, including under ignored paths; unlike it,
/// weightgate refuses symlinks even when the signer allowed them.
pub(crate) fn walk(root: &Path, opts: &WalkOptions<'_>) -> Result<Vec<Found>> {
    let meta = fs::symlink_metadata(root).map_err(|e| Error::io(root.display(), e))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(Error::UnsafeLayout(format!("{} is a symlink", root.display())));
    }
    if ft.is_file() {
        return Ok(vec![Found {
            rel: SINGLE_FILE.to_owned(),
            abs: root.to_path_buf(),
            id: FileId::of(&meta),
        }]);
    }
    if !ft.is_dir() {
        return Err(Error::UnsafeLayout(format!("{} is not a file or folder", root.display())));
    }
    let mut out = Vec::new();
    let mut seen = 0usize;
    visit(root, "", 0, opts, &mut out, &mut seen)?;
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn visit(
    dir: &Path,
    prefix: &str,
    depth: usize,
    opts: &WalkOptions<'_>,
    out: &mut Vec<Found>,
    seen: &mut usize,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::UnsafeLayout(format!("folder nesting deeper than {MAX_DEPTH}")));
    }
    let entries = fs::read_dir(dir).map_err(|e| Error::io(dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(dir.display(), e))?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| {
            Error::UnsafeLayout(format!("a file name under {} is not UTF-8", dir.display()))
        })?;
        let rel = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
        // Same rules as manifest names, so every name on disk can match.
        paths::validate_relative(&rel).map_err(|_| Error::UnsafeLayout(format!("unusable file name {rel:?}")))?;
        *seen += 1;
        if *seen > opts.max_files {
            return Err(Error::UnsafeLayout(format!("more than {} entries in the model folder", opts.max_files)));
        }
        let abs = entry.path();
        // DirEntry::metadata does not traverse symlinks.
        let meta = entry.metadata().map_err(|e| Error::io(abs.display(), e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(Error::UnsafeLayout(format!("{rel} is a symlink")));
        }
        if ft.is_dir() {
            visit(&abs, &rel, depth + 1, opts, out, seen)?;
        } else if ft.is_file() {
            if paths::is_ignored(&rel, opts.ignore) || opts.skip_rel == Some(rel.as_str()) {
                continue;
            }
            out.push(Found { rel, abs, id: FileId::of(&meta) });
        } else {
            return Err(Error::UnsafeLayout(format!("{rel} is a special file")));
        }
    }
    Ok(())
}

//! Hashing one file in a single pass, with license detection on the same
//! bytes.

use std::fs::File;
use std::io::{self, Read};

use sha2::{Digest as _, Sha256};

use crate::error::{Error, Mismatch, Result};
use crate::license::{self, LicenseClaim};
use crate::manifest::{shard_ranges, Expected, HashAlg, Method};
use crate::walk::{FileId, Found};

const BUF: usize = 1 << 20;

enum Hasher {
    Sha256(Sha256),
    Blake3(Box<blake3::Hasher>),
}

impl Hasher {
    fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Hasher::Sha256(Sha256::new()),
            HashAlg::Blake3 => Hasher::Blake3(Box::new(blake3::Hasher::new())),
        }
    }
    fn update(&mut self, b: &[u8]) {
        match self {
            Hasher::Sha256(h) => h.update(b),
            Hasher::Blake3(h) => {
                h.update(b);
            }
        }
    }
    fn finish(self) -> [u8; 32] {
        match self {
            Hasher::Sha256(h) => h.finalize().into(),
            Hasher::Blake3(h) => *h.finalize().as_bytes(),
        }
    }
}

/// Feeds bytes into one hasher per segment (a whole file is one segment).
struct Segments {
    alg: HashAlg,
    ranges: Vec<(u64, u64)>,
    idx: usize,
    pos: u64,
    cur: Option<Hasher>,
    done: Vec<[u8; 32]>,
}

impl Segments {
    fn new(alg: HashAlg, ranges: Vec<(u64, u64)>) -> Self {
        let mut s = Segments { alg, ranges, idx: 0, pos: 0, cur: Some(Hasher::new(alg)), done: Vec::new() };
        s.close_empty();
        s
    }

    /// Finalizes segments that end at the current position (an empty file
    /// is a single empty segment).
    fn close_empty(&mut self) {
        while self.idx < self.ranges.len() && self.ranges[self.idx].1 == self.pos {
            let h = self.cur.take().unwrap_or_else(|| Hasher::new(self.alg));
            self.done.push(h.finish());
            self.idx += 1;
            self.cur = Some(Hasher::new(self.alg));
        }
    }

    fn update(&mut self, mut b: &[u8]) {
        while !b.is_empty() && self.idx < self.ranges.len() {
            let end = self.ranges[self.idx].1;
            let take = ((end - self.pos) as usize).min(b.len());
            if let Some(h) = self.cur.as_mut() {
                h.update(&b[..take]);
            }
            self.pos += take as u64;
            b = &b[take..];
            self.close_empty();
        }
        // Bytes past the last range mean the file grew; counted by `pos`.
        self.pos += b.len() as u64;
    }
}

struct Tee<'a> {
    file: &'a mut File,
    seg: &'a mut Segments,
}

impl Read for Tee<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.seg.update(&buf[..n]);
        Ok(n)
    }
}

/// What hashing one file produced.
pub(crate) struct Hashed {
    pub(crate) size: u64,
    pub(crate) licenses: Vec<LicenseClaim>,
}

fn open_nofollow(f: &Found) -> Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    opts.open(&f.abs).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Error::UnsafeLayout(format!("{} became a symlink during the check", f.rel));
        }
        Error::io(&f.rel, e)
    })
}

/// Hashes `found`, compares against `expected`, and returns licenses read
/// from the same bytes.
pub(crate) fn check_file(
    found: &Found,
    expected: &Expected,
    method: Method,
    alg: HashAlg,
    sniff_name: &str,
) -> Result<Hashed> {
    let mut file = open_nofollow(found)?;
    let meta = file.metadata().map_err(|e| Error::io(&found.rel, e))?;
    if !meta.is_file() {
        return Err(Error::UnsafeLayout(format!("{} is no longer a regular file", found.rel)));
    }
    let id = FileId::of(&meta);
    if id != found.id {
        return Err(Error::UnsafeLayout(format!("{} changed while being checked", found.rel)));
    }
    let size = id.len;

    let ranges = match (method, expected) {
        (Method::Files, Expected::Whole(_)) => vec![(0, size)],
        (Method::Shards { shard_size }, Expected::Shards(signed)) => {
            let ranges = shard_ranges(size, shard_size);
            if ranges.len() != signed.len() || ranges.iter().any(|r| !signed.contains_key(r)) {
                return Err(Error::IntegrityMismatch(Mismatch::Shards(found.rel.clone())));
            }
            ranges
        }
        _ => return Err(Error::MalformedSignature("manifest entry does not match its method".into())),
    };

    let mut seg = Segments::new(alg, ranges.clone());
    let licenses = {
        let mut tee = Tee { file: &mut file, seg: &mut seg };
        // A single-file model's manifest name is "."; name it by its file.
        let source = if found.rel == crate::paths::SINGLE_FILE { sniff_name } else { found.rel.as_str() };
        let claims = license::sniffer_for(sniff_name, &found.rel)
            .map(|kind| license::sniff(kind, &mut tee, source))
            .unwrap_or_default();
        let mut buf = vec![0u8; BUF];
        loop {
            match tee.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::io(&found.rel, e)),
            }
        }
        claims
    };
    if seg.pos != size || seg.done.len() != ranges.len() {
        return Err(Error::UnsafeLayout(format!("{} changed size while being checked", found.rel)));
    }

    let ok = match expected {
        Expected::Whole(d) => seg.done[0] == *d,
        Expected::Shards(signed) => ranges.iter().zip(&seg.done).all(|(r, got)| signed.get(r) == Some(got)),
    };
    if !ok {
        return Err(Error::IntegrityMismatch(Mismatch::Digest(found.rel.clone())));
    }
    Ok(Hashed { size, licenses })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(data: &[u8], ranges: Vec<(u64, u64)>, chunk: usize) -> Vec<[u8; 32]> {
        let mut s = Segments::new(HashAlg::Sha256, ranges);
        for c in data.chunks(chunk.max(1)) {
            s.update(c);
        }
        s.done
    }

    #[test]
    fn segments_independent_of_read_size() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        let ranges = shard_ranges(1000, 300);
        let expected: Vec<[u8; 32]> =
            ranges.iter().map(|(a, b)| Sha256::digest(&data[*a as usize..*b as usize]).into()).collect();
        for chunk in [1, 7, 299, 300, 301, 1000, 4096] {
            assert_eq!(run(&data, ranges.clone(), chunk), expected, "chunk {chunk}");
        }
    }

    #[test]
    fn empty_file_is_one_empty_segment() {
        let s = Segments::new(HashAlg::Sha256, vec![(0, 0)]);
        assert_eq!(s.done, vec![<[u8; 32]>::from(Sha256::digest(b""))]);
    }
}

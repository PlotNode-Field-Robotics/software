//! DISC storage behind one [`Store`] trait (D-024, stage 3 slice S2).
//!
//! The store keeps opaque byte records in order. A record's number (`seq`) is
//! its position: the first record ever appended is 0, then 1, with no gaps.
//! The store never looks inside a record, so it stays kind-agnostic like DISC.
//! Records go in as an all-or-nothing batch (DISC's batch plus its seal), so a
//! crash can lose a whole batch but never keep half of one.
//!
//! Two stores implement the trait here: [`MemStore`] (tests, no disk) and
//! [`FileStore`] (one append-only file). The SQLite store comes in stage 4
//! and implements the same trait; nothing in the trait is file-shaped.
//!
//! SEAM: the S1 core (`wip/s18-disc-core`) defines DISC's own `Store` trait
//! (plan section 2: `append_batch` / `read` / `head` / `seal_by_idem` /
//! `blob`). This is the byte-level base it sits on. When S1 lands, either
//! this trait becomes S1's `Store`, or S1's trait is implemented over this one.
//!
//! # File format (version 1, all integers big-endian)
//!
//! ```text
//! file  = magic frame*
//! magic = "DISCSEG1"                           8 bytes
//! frame = count u32 | body_len u32 | crc u32 | body
//! body  = ( len u32 | record bytes )*count
//! ```
//!
//! `crc` is CRC-32 (IEEE) over `count || body_len || body`. A frame is one
//! batch and is written with a single `write` call.
//!
//! # Sync policy
//!
//! [`SyncPolicy::Always`] (the default for DISC) calls `fdatasync` after every
//! batch, so a batch that `append_batch` reported as written survives a power
//! cut. [`SyncPolicy::Manual`] never syncs by itself: the caller decides when
//! with [`Store::sync`]; a power cut may then lose the newest batches (and
//! leave a torn tail, see below). Creating a new file also syncs its parent
//! directory so the file itself survives. Data safety is only as good as the
//! disk honouring `fdatasync`.
//!
//! # Torn writes
//!
//! On open the whole file is scanned frame by frame. A frame at the end of
//! the file that is incomplete, or whose CRC is wrong, is a torn tail (a
//! crash during a write). It is never half-read: [`Recovery::Refuse`] fails
//! with [`StoreError::TornTail`] and leaves the file alone;
//! [`Recovery::TruncateTornTail`] cuts the file back to the last whole frame.
//! A bad frame with more data after it is [`StoreError::Corrupt`]: that is
//! damage, not a torn write, and it is never repaired automatically. Caveat
//! for truncation: damage to the length field of the very last frame looks
//! like a torn tail, and truncating would drop that frame; use `Refuse` and
//! look first when that matters.
//!
//! One writer at a time: there is no file lock here (TRON holds the lock, D-024).

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAGIC: [u8; 8] = *b"DISCSEG1";
const FRAME_HEADER: u64 = 12;

/// Errors from a [`Store`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The operating system refused (text of the I/O error).
    Io(String),
    /// The file does not start with the DISC segment magic.
    BadMagic,
    /// The last frame is incomplete or fails its CRC: `valid_len` bytes at the
    /// front are whole frames, the file is `file_len` bytes long.
    TornTail { valid_len: u64, file_len: u64 },
    /// A frame that is not the last one is damaged, at this byte offset.
    Corrupt { offset: u64 },
    /// A batch of zero records.
    EmptyBatch,
    /// A record or batch is too big for the u32 length fields.
    TooLarge,
    /// An earlier write failed; reopen the store to recover.
    Poisoned,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "i/o error: {e}"),
            StoreError::BadMagic => write!(f, "not a DISC segment file (bad magic)"),
            StoreError::TornTail {
                valid_len,
                file_len,
            } => write!(
                f,
                "torn tail: {valid_len} bytes are whole frames, file is {file_len} bytes"
            ),
            StoreError::Corrupt { offset } => write!(f, "corrupt frame at byte {offset}"),
            StoreError::EmptyBatch => write!(f, "a batch needs at least one record"),
            StoreError::TooLarge => write!(f, "record or batch too large"),
            StoreError::Poisoned => write!(f, "an earlier write failed; reopen the store"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> StoreError {
        StoreError::Io(e.to_string())
    }
}

/// Append-only storage of opaque records, numbered from 0 without gaps.
pub trait Store {
    /// Append `records` as one all-or-nothing batch. Returns the `seq` of the
    /// first record (the rest follow in order). An empty batch is refused.
    fn append_batch(&mut self, records: &[&[u8]]) -> Result<u64, StoreError>;

    /// The record at `seq`, or `None` when there is none yet.
    fn read(&self, seq: u64) -> Result<Option<Vec<u8>>, StoreError>;

    /// How many records are stored (the next `seq` to be assigned).
    fn len(&self) -> u64;

    /// True when no record is stored.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Make everything appended so far durable.
    fn sync(&mut self) -> Result<(), StoreError>;
}

/// An in-memory [`Store`] for tests.
#[derive(Clone, Debug, Default)]
pub struct MemStore {
    records: Vec<Vec<u8>>,
}

impl MemStore {
    /// An empty store.
    pub fn new() -> MemStore {
        MemStore::default()
    }
}

impl Store for MemStore {
    fn append_batch(&mut self, records: &[&[u8]]) -> Result<u64, StoreError> {
        if records.is_empty() {
            return Err(StoreError::EmptyBatch);
        }
        let first = self.records.len() as u64;
        self.records.extend(records.iter().map(|r| r.to_vec()));
        Ok(first)
    }

    fn read(&self, seq: u64) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(usize::try_from(seq)
            .ok()
            .and_then(|i| self.records.get(i))
            .cloned())
    }

    fn len(&self) -> u64 {
        self.records.len() as u64
    }

    fn sync(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// When [`FileStore`] syncs to disk by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPolicy {
    /// `fdatasync` after every batch.
    Always,
    /// Only when the caller calls [`Store::sync`].
    Manual,
}

/// What [`FileStore::open`] does with a torn tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// Fail with [`StoreError::TornTail`] and leave the file untouched.
    Refuse,
    /// Cut the file back to the last whole frame.
    TruncateTornTail,
}

/// An append-only segment file (format in the crate docs).
#[derive(Debug)]
pub struct FileStore {
    file: File,
    policy: SyncPolicy,
    /// `(byte offset, length)` of every record's bytes in the file.
    index: Vec<(u64, u32)>,
    /// Length of the file: the end of the last whole frame.
    end: u64,
    poisoned: bool,
}

impl FileStore {
    /// Open `path`, creating it (with its header) when it does not exist, and
    /// scan it. See the crate docs for torn-tail handling.
    pub fn open(
        path: &Path,
        policy: SyncPolicy,
        recovery: Recovery,
    ) -> Result<FileStore, StoreError> {
        let existed = path.exists();
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let file_len = file.metadata()?.len();
        let mut store = FileStore {
            file,
            policy,
            index: Vec::new(),
            end: 0,
            poisoned: false,
        };
        if file_len == 0 {
            store.write_header()?;
            if !existed {
                sync_parent(path)?;
            }
            return Ok(store);
        }
        match store.scan(file_len) {
            Ok(()) => Ok(store),
            Err(StoreError::TornTail {
                valid_len,
                file_len,
            }) => {
                if recovery == Recovery::Refuse {
                    return Err(StoreError::TornTail {
                        valid_len,
                        file_len,
                    });
                }
                store.file.set_len(valid_len)?;
                store.end = valid_len;
                if valid_len == 0 {
                    store.write_header()?;
                } else {
                    store.file.sync_all()?;
                }
                Ok(store)
            }
            Err(e) => Err(e),
        }
    }

    fn write_header(&mut self) -> Result<(), StoreError> {
        self.file.write_all(&MAGIC)?;
        self.file.sync_all()?;
        self.end = MAGIC.len() as u64;
        Ok(())
    }

    /// Read every frame, filling `index` and `end`.
    fn scan(&mut self, file_len: u64) -> Result<(), StoreError> {
        let mut r = BufReader::new(&self.file);
        r.seek(SeekFrom::Start(0))?;
        let mut magic = [0u8; 8];
        let have = file_len.min(8) as usize;
        r.read_exact(&mut magic[..have])?;
        if magic[..have] != MAGIC[..have] {
            return Err(StoreError::BadMagic);
        }
        if file_len < 8 {
            return Err(StoreError::TornTail {
                valid_len: 0,
                file_len,
            });
        }
        let mut index = Vec::new();
        let mut pos = 8u64;
        while pos < file_len {
            let torn = StoreError::TornTail {
                valid_len: pos,
                file_len,
            };
            if file_len - pos < FRAME_HEADER {
                return Err(torn);
            }
            let mut head = [0u8; 12];
            r.read_exact(&mut head)?;
            let count = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
            let body_len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
            let crc = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
            let frame_end = pos + FRAME_HEADER + u64::from(body_len);
            if frame_end > file_len {
                return Err(torn);
            }
            let mut body = vec![0u8; body_len as usize];
            r.read_exact(&mut body)?;
            if frame_crc(count, body_len, &body) != crc {
                return Err(if frame_end == file_len {
                    torn
                } else {
                    StoreError::Corrupt { offset: pos }
                });
            }
            let corrupt = StoreError::Corrupt { offset: pos };
            if count == 0 {
                return Err(corrupt);
            }
            let mut at = 0usize;
            for _ in 0..count {
                let Some(len_bytes) = body.get(at..at + 4) else {
                    return Err(corrupt);
                };
                let len =
                    u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]);
                let start = at + 4;
                if start + len as usize > body.len() {
                    return Err(corrupt);
                }
                index.push((pos + FRAME_HEADER + start as u64, len));
                at = start + len as usize;
            }
            if at != body.len() {
                return Err(corrupt);
            }
            pos = frame_end;
        }
        self.index = index;
        self.end = pos;
        Ok(())
    }
}

impl Store for FileStore {
    fn append_batch(&mut self, records: &[&[u8]]) -> Result<u64, StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        if records.is_empty() {
            return Err(StoreError::EmptyBatch);
        }
        let count = u32::try_from(records.len()).map_err(|_| StoreError::TooLarge)?;
        let mut body = Vec::new();
        let mut spans = Vec::with_capacity(records.len());
        for r in records {
            let len = u32::try_from(r.len()).map_err(|_| StoreError::TooLarge)?;
            body.extend_from_slice(&len.to_be_bytes());
            spans.push((body.len() as u64, len));
            body.extend_from_slice(r);
        }
        let body_len = u32::try_from(body.len()).map_err(|_| StoreError::TooLarge)?;
        let mut frame = Vec::with_capacity(12 + body.len());
        frame.extend_from_slice(&count.to_be_bytes());
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(&frame_crc(count, body_len, &body).to_be_bytes());
        frame.extend_from_slice(&body);

        let written = self.file.write_all(&frame).and_then(|()| {
            if self.policy == SyncPolicy::Always {
                self.file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(e) = written {
            // The file may now end in a partial frame; refuse further writes
            // until a reopen has checked (and, if asked, cut) the tail.
            self.poisoned = true;
            return Err(e.into());
        }
        let first = self.index.len() as u64;
        let base = self.end + FRAME_HEADER;
        self.index
            .extend(spans.into_iter().map(|(off, len)| (base + off, len)));
        self.end += frame.len() as u64;
        Ok(first)
    }

    fn read(&self, seq: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(&(offset, len)) = usize::try_from(seq).ok().and_then(|i| self.index.get(i)) else {
            return Ok(None);
        };
        let mut f = &self.file;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len as usize];
        f.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    fn len(&self) -> u64 {
        self.index.len() as u64
    }

    fn sync(&mut self) -> Result<(), StoreError> {
        self.file.sync_data()?;
        Ok(())
    }
}

/// Sync the directory that holds `path`, so a new file's entry is durable.
/// Platforms that cannot open a directory skip this.
fn sync_parent(path: &Path) -> Result<(), StoreError> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(d) = File::open(dir) {
        d.sync_all()?;
    }
    Ok(())
}

fn frame_crc(count: u32, body_len: u32, body: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(&count.to_be_bytes());
    c.update(&body_len.to_be_bytes());
    c.update(body);
    c.finish()
}

/// CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320).
struct Crc32(u32);

impl Crc32 {
    fn new() -> Crc32 {
        Crc32(0xFFFF_FFFF)
    }

    fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.0 ^= u32::from(b);
            for _ in 0..8 {
                let mask = (self.0 & 1).wrapping_neg();
                self.0 = (self.0 >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
    }

    fn finish(&self) -> u32 {
        !self.0
    }
}

#[cfg(test)]
mod tests;

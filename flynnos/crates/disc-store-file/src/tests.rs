use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fresh temp directory, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("disc-store-file-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(path: &Path) -> Result<FileStore, StoreError> {
    FileStore::open(path, SyncPolicy::Always, Recovery::Refuse)
}

fn open_truncating(path: &Path) -> Result<FileStore, StoreError> {
    FileStore::open(path, SyncPolicy::Manual, Recovery::TruncateTornTail)
}

/// Build a frame by hand, the way the format section says.
fn frame(records: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for r in records {
        body.extend_from_slice(&(r.len() as u32).to_be_bytes());
        body.extend_from_slice(r);
    }
    let count = records.len() as u32;
    let body_len = body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&frame_crc(count, body_len, &body).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Append `records`; returns the `seq` of the first one.
fn put(s: &mut impl Store<Error = StoreError>, records: &[&[u8]]) -> Result<u64, StoreError> {
    let first = s.len()?;
    let batch: Vec<Vec<u8>> = records.iter().map(|r| r.to_vec()).collect();
    s.append_batch(&batch)?;
    Ok(first)
}

fn read_all(s: &impl Store<Error = StoreError>) -> Vec<Vec<u8>> {
    (0..s.len().unwrap())
        .map(|i| s.read(i).unwrap().unwrap())
        .collect()
}

/// The same checks run against every store, as SQLite's will in stage 4.
fn exercise(s: &mut impl Store<Error = StoreError>) {
    assert!(s.is_empty().unwrap());
    assert_eq!(s.len().unwrap(), 0);
    assert_eq!(s.read(0).unwrap(), None);
    assert_eq!(put(s, &[]), Err(StoreError::EmptyBatch));
    assert_eq!(put(s, &[b"one", b"", b"three"]), Ok(0));
    assert!(!s.is_empty().unwrap());
    assert_eq!(s.len().unwrap(), 3);
    assert_eq!(put(s, &[b"four"]), Ok(3));
    assert_eq!(s.len().unwrap(), 4);
    assert_eq!(s.read(0).unwrap(), Some(b"one".to_vec()));
    assert_eq!(s.read(1).unwrap(), Some(Vec::new()));
    assert_eq!(s.read(2).unwrap(), Some(b"three".to_vec()));
    assert_eq!(s.read(3).unwrap(), Some(b"four".to_vec()));
    assert_eq!(s.read(4).unwrap(), None);
    assert_eq!(s.read(u64::MAX).unwrap(), None);
    s.sync().unwrap();
}

#[test]
fn crc32_known_answers() {
    let mut c = Crc32::new();
    c.update(b"123456789");
    assert_eq!(c.finish(), 0xCBF4_3926);
    assert_eq!(Crc32::new().finish(), 0);
    let mut split = Crc32::new();
    split.update(b"1234");
    split.update(b"56789");
    assert_eq!(split.finish(), 0xCBF4_3926);
}

#[test]
fn frame_crc_covers_count_length_and_body() {
    let base = frame_crc(2, 10, b"0123456789");
    assert_eq!(frame_crc(2, 10, b"0123456789"), base);
    assert_ne!(frame_crc(3, 10, b"0123456789"), base);
    assert_ne!(frame_crc(2, 11, b"0123456789"), base);
    assert_ne!(frame_crc(2, 10, b"0123456780"), base);
}

#[test]
fn mem_store_behaves() {
    let mut s = MemStore::new();
    exercise(&mut s);
}

#[test]
fn file_store_behaves() {
    let dir = TempDir::new();
    let mut s = open(&dir.file("a.seg")).unwrap();
    exercise(&mut s);
}

#[test]
fn file_store_manual_sync_behaves() {
    let dir = TempDir::new();
    let mut s = open_truncating(&dir.file("a.seg")).unwrap();
    exercise(&mut s);
}

#[test]
fn new_file_is_just_the_magic() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let s = open(&p).unwrap();
    assert!(s.is_empty().unwrap());
    assert_eq!(fs::read(&p).unwrap(), b"DISCSEG1");
}

#[test]
fn on_disk_layout_is_exactly_the_documented_one() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"ab", b""]).unwrap();
    let mut want = b"DISCSEG1".to_vec();
    want.extend_from_slice(&[0, 0, 0, 2]); // count
    want.extend_from_slice(&[0, 0, 0, 10]); // body_len
    want.extend_from_slice(&0x9af7_cfa3u32.to_be_bytes()); // crc (independent: zlib)
    want.extend_from_slice(&[0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
    assert_eq!(fs::read(&p).unwrap(), want);
    assert_eq!(frame(&[b"ab", b""]), want[8..]);
}

#[test]
fn reopen_reads_everything_back_and_appends_continue() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    {
        let mut s = open(&p).unwrap();
        put(&mut s, &[b"r0", b"r1"]).unwrap();
        put(&mut s, &[b"r2"]).unwrap();
    }
    let mut s = open(&p).unwrap();
    assert_eq!(s.len().unwrap(), 3);
    assert_eq!(
        read_all(&s),
        [b"r0".to_vec(), b"r1".to_vec(), b"r2".to_vec()]
    );
    assert_eq!(put(&mut s, &[b"r3", b"r4"]), Ok(3));
    drop(s);
    let s = open(&p).unwrap();
    assert_eq!(s.len().unwrap(), 5);
    assert_eq!(s.read(4).unwrap(), Some(b"r4".to_vec()));
}

#[test]
fn large_record_round_trips() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"x", &big]).unwrap();
    drop(s);
    let s = open(&p).unwrap();
    assert_eq!(s.read(1).unwrap(), Some(big));
}

#[test]
fn empty_batch_writes_nothing() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    assert_eq!(put(&mut s, &[]), Err(StoreError::EmptyBatch));
    assert_eq!(fs::read(&p).unwrap(), b"DISCSEG1");
}

#[test]
fn truncation_at_every_byte_of_the_last_frame_is_a_torn_tail() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"first", b"second"]).unwrap();
    put(&mut s, &[b"third"]).unwrap();
    drop(s);
    let full = fs::read(&p).unwrap();
    let good_len = 8 + frame(&[b"first", b"second"]).len();
    assert_eq!(full.len(), good_len + frame(&[b"third"]).len());
    for cut in good_len + 1..full.len() {
        fs::write(&p, &full[..cut]).unwrap();
        assert_eq!(
            open(&p).unwrap_err(),
            StoreError::TornTail {
                valid_len: good_len as u64,
                file_len: cut as u64
            },
            "cut at {cut}"
        );
        assert_eq!(
            fs::read(&p).unwrap().len(),
            cut,
            "refusing leaves the file alone"
        );
    }
}

#[test]
fn truncate_recovery_cuts_to_the_last_whole_frame_and_appends_work() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"first", b"second"]).unwrap();
    put(&mut s, &[b"third"]).unwrap();
    drop(s);
    let full = fs::read(&p).unwrap();
    let good_len = 8 + frame(&[b"first", b"second"]).len();
    for cut in [good_len, good_len + 1, good_len + 11, full.len() - 1] {
        fs::write(&p, &full[..cut]).unwrap();
        let mut s = open_truncating(&p).unwrap();
        assert_eq!(
            read_all(&s),
            [b"first".to_vec(), b"second".to_vec()],
            "cut {cut}"
        );
        assert_eq!(fs::read(&p).unwrap().len(), good_len);
        assert_eq!(put(&mut s, &[b"again"]), Ok(2));
        drop(s);
        let s = open(&p).unwrap();
        assert_eq!(s.len().unwrap(), 3);
        assert_eq!(s.read(2).unwrap(), Some(b"again".to_vec()));
    }
}

#[test]
fn a_whole_file_cut_inside_the_first_frame_keeps_only_the_magic() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"only"]).unwrap();
    drop(s);
    let full = fs::read(&p).unwrap();
    fs::write(&p, &full[..full.len() - 2]).unwrap();
    assert_eq!(
        open(&p).unwrap_err(),
        StoreError::TornTail {
            valid_len: 8,
            file_len: full.len() as u64 - 2
        }
    );
    let s = open_truncating(&p).unwrap();
    assert!(s.is_empty().unwrap());
    assert_eq!(fs::read(&p).unwrap(), b"DISCSEG1");
}

#[test]
fn a_torn_magic_is_a_torn_tail_and_recovers_to_an_empty_store() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    for cut in 1..8usize {
        fs::write(&p, &b"DISCSEG1"[..cut]).unwrap();
        assert_eq!(
            open(&p).unwrap_err(),
            StoreError::TornTail {
                valid_len: 0,
                file_len: cut as u64
            }
        );
        let mut s = open_truncating(&p).unwrap();
        assert!(s.is_empty().unwrap());
        assert_eq!(fs::read(&p).unwrap(), b"DISCSEG1");
        assert_eq!(put(&mut s, &[b"x"]), Ok(0));
    }
}

#[test]
fn an_empty_file_is_made_into_a_store() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    fs::write(&p, b"").unwrap();
    let s = open(&p).unwrap();
    assert!(s.is_empty().unwrap());
    assert_eq!(fs::read(&p).unwrap(), b"DISCSEG1");
}

#[test]
fn wrong_magic_is_refused_even_when_short() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    fs::write(&p, b"NOTADISCFILE").unwrap();
    assert_eq!(open(&p).unwrap_err(), StoreError::BadMagic);
    assert_eq!(open_truncating(&p).unwrap_err(), StoreError::BadMagic);
    fs::write(&p, b"DX").unwrap();
    assert_eq!(open_truncating(&p).unwrap_err(), StoreError::BadMagic);
    assert_eq!(fs::read(&p).unwrap(), b"DX");
}

#[test]
fn a_flipped_byte_in_the_last_frame_is_a_torn_tail_never_read() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"keep"]).unwrap();
    put(&mut s, &[b"damaged"]).unwrap();
    drop(s);
    let mut bytes = fs::read(&p).unwrap();
    let good_len = 8 + frame(&[b"keep"]).len();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&p, &bytes).unwrap();
    assert_eq!(
        open(&p).unwrap_err(),
        StoreError::TornTail {
            valid_len: good_len as u64,
            file_len: bytes.len() as u64
        }
    );
    let s = open_truncating(&p).unwrap();
    assert_eq!(read_all(&s), [b"keep".to_vec()]);
}

#[test]
fn a_flipped_byte_before_the_end_is_corruption_and_never_repaired() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"first"]).unwrap();
    put(&mut s, &[b"second"]).unwrap();
    drop(s);
    let mut bytes = fs::read(&p).unwrap();
    bytes[8 + 12 + 5] ^= 0x80; // inside the first frame's record
    fs::write(&p, &bytes).unwrap();
    let want = StoreError::Corrupt { offset: 8 };
    assert_eq!(open(&p).unwrap_err(), want);
    assert_eq!(open_truncating(&p).unwrap_err(), want);
    assert_eq!(fs::read(&p).unwrap(), bytes);
}

#[test]
fn a_huge_length_in_the_last_frame_header_is_torn_without_allocating() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut bytes = b"DISCSEG1".to_vec();
    bytes.extend_from_slice(&frame(&[b"ok"]));
    let good_len = bytes.len();
    bytes.extend_from_slice(&[0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1, 2, 3]);
    fs::write(&p, &bytes).unwrap();
    assert_eq!(
        open(&p).unwrap_err(),
        StoreError::TornTail {
            valid_len: good_len as u64,
            file_len: bytes.len() as u64
        }
    );
}

#[test]
fn a_short_partial_frame_header_is_torn() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut bytes = b"DISCSEG1".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 4, 9, 9, 9]); // 11 bytes: one short of a header
    fs::write(&p, &bytes).unwrap();
    assert_eq!(
        open(&p).unwrap_err(),
        StoreError::TornTail {
            valid_len: 8,
            file_len: 19
        }
    );
    bytes.push(9); // exactly 12 bytes: a whole header, but its body is missing
    fs::write(&p, &bytes).unwrap();
    assert_eq!(
        open(&p).unwrap_err(),
        StoreError::TornTail {
            valid_len: 8,
            file_len: 20
        }
    );
}

/// A frame with a valid CRC but a body that does not match its count.
fn framed(count: u32, body: &[u8]) -> Vec<u8> {
    let body_len = body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&frame_crc(count, body_len, body).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn open_with_frame(f: &[u8]) -> Result<FileStore, StoreError> {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut bytes = b"DISCSEG1".to_vec();
    bytes.extend_from_slice(f);
    fs::write(&p, &bytes).unwrap();
    open(&p)
}

#[test]
fn well_checksummed_but_malformed_frames_are_corrupt() {
    let want = StoreError::Corrupt { offset: 8 };
    // count 0
    assert_eq!(open_with_frame(&framed(0, &[])).unwrap_err(), want);
    // count says 2, body holds 1
    assert_eq!(
        open_with_frame(&framed(2, &[0, 0, 0, 1, b'a'])).unwrap_err(),
        want
    );
    // count says 1, body holds 2 (trailing bytes)
    assert_eq!(
        open_with_frame(&framed(1, &[0, 0, 0, 1, b'a', 0, 0, 0, 0])).unwrap_err(),
        want
    );
    // record length runs past the body
    assert_eq!(
        open_with_frame(&framed(1, &[0, 0, 0, 9, b'a'])).unwrap_err(),
        want
    );
    // body too short for even a length
    assert_eq!(open_with_frame(&framed(1, &[0, 0])).unwrap_err(), want);
    // a record whose length ends exactly at the body end is fine
    let ok = open_with_frame(&framed(1, &[0, 0, 0, 1, b'a'])).unwrap();
    assert_eq!(read_all(&ok), [b"a".to_vec()]);
}

#[test]
fn poisoned_store_refuses_appends_and_reopen_recovers() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"one"]).unwrap();
    s.poisoned = true;
    assert_eq!(put(&mut s, &[b"two"]), Err(StoreError::Poisoned));
    assert_eq!(s.len().unwrap(), 1);
    drop(s);
    let mut s = open(&p).unwrap();
    assert_eq!(put(&mut s, &[b"two"]), Ok(1));
}

#[test]
fn opening_in_a_missing_directory_is_an_io_error() {
    let dir = TempDir::new();
    let e = open(&dir.file("no-such-dir").join("a.seg")).unwrap_err();
    assert!(matches!(e, StoreError::Io(_)), "{e:?}");
}

#[test]
fn reads_do_not_disturb_appends() {
    let dir = TempDir::new();
    let p = dir.file("a.seg");
    let mut s = open(&p).unwrap();
    put(&mut s, &[b"one"]).unwrap();
    assert_eq!(s.read(0).unwrap(), Some(b"one".to_vec()));
    put(&mut s, &[b"two"]).unwrap();
    assert_eq!(s.read(0).unwrap(), Some(b"one".to_vec()));
    assert_eq!(s.read(1).unwrap(), Some(b"two".to_vec()));
    drop(s);
    assert_eq!(
        read_all(&open(&p).unwrap()),
        [b"one".to_vec(), b"two".to_vec()]
    );
}

#[test]
fn error_messages_name_the_problem() {
    let cases = [
        (StoreError::Io("boom".into()), "boom"),
        (StoreError::BadMagic, "magic"),
        (
            StoreError::TornTail {
                valid_len: 8,
                file_len: 20,
            },
            "torn tail: 8 bytes are whole frames, file is 20 bytes",
        ),
        (StoreError::Corrupt { offset: 77 }, "byte 77"),
        (StoreError::EmptyBatch, "at least one"),
        (StoreError::TooLarge, "too large"),
        (StoreError::Poisoned, "reopen"),
    ];
    for (e, needle) in cases {
        assert!(e.to_string().contains(needle), "{e} lacks {needle}");
    }
    let io: StoreError = io::Error::other("disk gone").into();
    assert_eq!(io, StoreError::Io("disk gone".into()));
}

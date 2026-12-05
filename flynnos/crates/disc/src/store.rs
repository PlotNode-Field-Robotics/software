//! The `Store` trait: where canonical record bytes live (D-024).
//!
//! Byte level on purpose: a store keeps and returns the canonical bytes of a
//! record and knows nothing about hashes or rules. DISC holds the rules
//! (`append`, `replay`); a store holds the bytes. `persist` and `load` join the
//! two. The segment-file and SQLite stores live outside the kernel.
//!
//! TODO(plan S1/S2): the full plan trait also has `head`, `seal_by_idem` (after
//! owner question Q1) and a blob lookup (`Store::blob`, for approval envelopes).

use crate::digest::Digest;
use crate::header::FormatError;
use crate::state::{replay, State, VerifyError};
use alloc::vec::Vec;

/// A byte store for the ledger's records, in `seq` order.
pub trait Store {
    type Error;

    /// Number of records stored; the next `seq`.
    fn len(&self) -> Result<u64, Self::Error>;

    /// The canonical bytes of record `seq`, or `None` past the end.
    fn read(&self, seq: u64) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Write the canonical bytes of one whole batch (records then seal), all
    /// or nothing: on `Err` the store holds exactly what it held before.
    fn append_batch(&mut self, batch: &[Vec<u8>]) -> Result<(), Self::Error>;

    /// Make everything written so far durable.
    fn sync(&mut self) -> Result<(), Self::Error>;

    fn is_empty(&self) -> Result<bool, Self::Error> {
        Ok(self.len()? == 0)
    }
}

/// Why `persist` or `load` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreFault<E> {
    /// The store itself failed.
    Store(E),
    /// Stored bytes (or records to store) are not canonical.
    Format(FormatError),
    /// The stored history does not verify.
    Verify(VerifyError),
    /// The store does not hold exactly the records of `before`.
    OutOfStep,
}

/// Write the batch that turned `before` into `after`, then sync.
pub fn persist<S: Store>(
    store: &mut S,
    before: &State,
    after: &State,
) -> Result<(), StoreFault<S::Error>> {
    let n = before.records().len();
    let have = store.len().map_err(StoreFault::Store)?;
    if have != n as u64 || after.records().len() < n {
        return Err(StoreFault::OutOfStep);
    }
    let mut batch = Vec::new();
    for r in &after.records()[n..] {
        batch.push(r.encode().map_err(StoreFault::Format)?);
    }
    store.append_batch(&batch).map_err(StoreFault::Store)?;
    store.sync().map_err(StoreFault::Store)
}

/// Read every record back and replay it into a state.
pub fn load<S: Store, D: Digest>(store: &S, d: &D) -> Result<State, StoreFault<S::Error>> {
    let n = store.len().map_err(StoreFault::Store)?;
    let mut records = Vec::new();
    for seq in 0..n {
        let bytes = store.read(seq).map_err(StoreFault::Store)?;
        let bytes = bytes.ok_or(StoreFault::OutOfStep)?;
        let (r, used) = crate::header::Record::decode(&bytes).map_err(StoreFault::Format)?;
        if used != bytes.len() {
            return Err(StoreFault::Format(FormatError::Short));
        }
        records.push(r);
    }
    replay(&records, d).map_err(StoreFault::Verify)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::append::append;
    use crate::state::encode_all;
    use crate::testutil::{ctx, draft, Sha};

    /// An in-memory byte store that can be told to fail.
    #[derive(Default)]
    struct Mem {
        recs: Vec<Vec<u8>>,
        fail_append: bool,
        syncs: u32,
    }

    impl Store for Mem {
        type Error = &'static str;
        fn len(&self) -> Result<u64, &'static str> {
            Ok(self.recs.len() as u64)
        }
        fn read(&self, seq: u64) -> Result<Option<Vec<u8>>, &'static str> {
            Ok(usize::try_from(seq)
                .ok()
                .and_then(|i| self.recs.get(i))
                .cloned())
        }
        fn append_batch(&mut self, batch: &[Vec<u8>]) -> Result<(), &'static str> {
            if self.fail_append {
                return Err("disk full");
            }
            self.recs.extend_from_slice(batch);
            Ok(())
        }
        fn sync(&mut self) -> Result<(), &'static str> {
            self.syncs += 1;
            Ok(())
        }
    }

    fn two_batches() -> (State, State, State) {
        let s0 = State::new();
        let s1 = append(&s0, &[draft(1, 7, 1, 1, b"hello")], &ctx(10), &Sha).unwrap();
        let s2 = append(
            &s1,
            &[draft(1, 7, 2, 1, b"again"), draft(2, 8, 1, 1, b"x")],
            &ctx(20),
            &Sha,
        )
        .unwrap();
        (s0, s1, s2)
    }

    #[test]
    fn persist_then_load_gives_the_same_state_and_bytes() {
        let (s0, s1, s2) = two_batches();
        let mut m = Mem::default();
        assert_eq!(m.is_empty(), Ok(true));
        persist(&mut m, &s0, &s1).unwrap();
        assert_eq!(m.len(), Ok(2));
        assert_eq!(m.is_empty(), Ok(false));
        persist(&mut m, &s1, &s2).unwrap();
        assert_eq!(m.len(), Ok(5));
        assert_eq!(m.syncs, 2);
        assert_eq!(m.read(5), Ok(None));
        let flat: Vec<u8> = m.recs.concat();
        assert_eq!(flat, encode_all(s2.records()).unwrap());
        let back = load(&m, &Sha).unwrap();
        assert_eq!(back, s2);
        assert_eq!(back.head(), s2.head());
    }

    #[test]
    fn persist_refuses_a_store_out_of_step() {
        let (s0, s1, s2) = two_batches();
        let mut m = Mem::default();
        // the store is empty but `before` holds two records
        assert_eq!(persist(&mut m, &s1, &s2), Err(StoreFault::OutOfStep));
        persist(&mut m, &s0, &s1).unwrap();
        // writing batch 1 twice
        assert_eq!(persist(&mut m, &s0, &s1), Err(StoreFault::OutOfStep));
        // `after` shorter than `before`
        assert_eq!(persist(&mut m, &s1, &s0), Err(StoreFault::OutOfStep));
        assert_eq!(m.len(), Ok(2));
        assert_eq!(m.syncs, 1);
    }

    #[test]
    fn a_failed_write_leaves_the_store_unchanged_and_is_not_synced() {
        let (s0, s1, _) = two_batches();
        let mut m = Mem {
            fail_append: true,
            ..Mem::default()
        };
        assert_eq!(
            persist(&mut m, &s0, &s1),
            Err(StoreFault::Store("disk full"))
        );
        assert_eq!(m.len(), Ok(0));
        assert_eq!(m.syncs, 0);
    }

    #[test]
    fn load_refuses_a_torn_or_tampered_store() {
        let (s0, _, s2) = two_batches();
        let mut m = Mem::default();
        persist(&mut m, &s0, &s2).unwrap();
        assert!(load(&m, &Sha).is_ok());
        // a half batch (seal missing)
        let mut torn = Mem {
            recs: m.recs[..4].to_vec(),
            ..Mem::default()
        };
        let e = load(&torn, &Sha).unwrap_err();
        assert!(
            matches!(e, StoreFault::Verify(v) if v.kind == crate::state::VerifyKind::Incomplete)
        );
        // a record cut short
        torn = Mem {
            recs: m.recs.clone(),
            ..Mem::default()
        };
        torn.recs[1].pop();
        assert_eq!(
            load(&torn, &Sha),
            Err(StoreFault::Format(FormatError::Short))
        );
        // a record with bytes after it
        torn = Mem {
            recs: m.recs.clone(),
            ..Mem::default()
        };
        torn.recs[1].push(0);
        assert_eq!(
            load(&torn, &Sha),
            Err(StoreFault::Format(FormatError::Short))
        );
        // a flipped payload byte
        torn = Mem {
            recs: m.recs.clone(),
            ..Mem::default()
        };
        let last = torn.recs[0].len() - 1;
        torn.recs[0][last] ^= 1;
        let e = load(&torn, &Sha).unwrap_err();
        assert!(matches!(e, StoreFault::Verify(v) if v.kind == crate::state::VerifyKind::Phash));
        // an empty store loads as the empty ledger
        assert_eq!(load(&Mem::default(), &Sha), Ok(State::new()));
    }
}

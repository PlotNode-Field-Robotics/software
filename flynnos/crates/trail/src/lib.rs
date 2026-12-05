//! TRAIL: the event log kept forever, read through upcasters (D-021 item 36).
//!
//! This crate sits outside the kernel. It never writes the ledger. It takes
//! records as the DISC core hands them over (the small [`Entry`] seam below),
//! upgrades each one to the newest payload version as it is read, and folds
//! the upgraded entries into projections.
//!
//! Three parts:
//! * an upcaster registry: one pure function per `(kind, sv)` step, never
//!   deleted (modular-grid section 6.1);
//! * a projection fold, so a state can be rebuilt from nothing;
//! * a harness that checks "rebuild from empty equals incremental"
//!   (modular-grid section 6.3).
//!
//! Seam note: the DISC core crate is built in parallel. [`Entry`] holds only
//! the header fields TRAIL needs (`seq`, `kind`, `sv`, `stream`) and the
//! payload bytes. When the core lands, a one-line conversion from its record
//! type is all that is needed.

use std::collections::BTreeMap;

/// Kind number of the batch seal record (ledger envelope section 2).
pub const KIND_SEAL: u16 = 0;
/// RAM kind: an idea.
pub const KIND_IDEA: u16 = 1;
/// RAM kind: a requirement.
pub const KIND_REQ: u16 = 2;
/// RAM kind: a card.
pub const KIND_CARD: u16 = 3;
/// RAM kind: a test.
pub const KIND_TEST: u16 = 4;
/// RAM kind: a register entry.
pub const KIND_REG: u16 = 5;
/// Reserved now so the DISC freeze covers it: the closed-segment record
/// (ledger envelope section 5). No upcaster yet; there are no sensors before
/// stage 10.
pub const KIND_SEGMENT: u16 = 6;
/// Reserved now so the DISC freeze covers it: the redaction tombstone
/// (ledger envelope section 6). No upcaster yet.
pub const KIND_REDACT: u16 = 7;

/// The five RAM kinds, each of which has an identity upcaster at sv 1.
pub const RAM_KINDS: [u16; 5] = [KIND_IDEA, KIND_REQ, KIND_CARD, KIND_TEST, KIND_REG];

/// The payload version every RAM kind starts at.
pub const SV_1: u16 = 1;

/// One record as TRAIL sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Gap-free position in the log.
    pub seq: u64,
    /// Item kind number.
    pub kind: u16,
    /// Payload schema version.
    pub sv: u16,
    /// Record or stream id.
    pub stream: u64,
    /// Payload bytes, in the layout named by `(kind, sv)`.
    pub payload: Vec<u8>,
}

/// Why a read or a registration failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrailError {
    /// No upcaster is registered for this `(kind, sv)`.
    NoUpcaster { kind: u16, sv: u16 },
    /// An upcaster refused the payload it was given.
    BadPayload { kind: u16, sv: u16 },
    /// Something is already registered for this `(kind, sv)`.
    Duplicate { kind: u16, sv: u16 },
    /// A kind's current version may not be lowered.
    CurrentLowered { kind: u16, now: u16, sv: u16 },
    /// A step must move to a strictly higher version.
    NotForward { kind: u16, from: u16, to: u16 },
    /// The kind is the seal, which has no payload to upgrade.
    SealHasNoUpcaster,
}

/// A pure payload translation from one version to a newer one.
pub type UpcastFn = fn(&[u8]) -> Result<Vec<u8>, TrailError>;

/// The registry of upcasters. It can grow but nothing can be removed from it:
/// there is deliberately no way to delete or replace a step, and a kind's
/// current version can only rise.
///
/// Two parts: the steps, keyed `(kind, from)` and each going to a higher
/// version, and for each kind the current version. A payload at the current
/// version needs no translation.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    steps: BTreeMap<(u16, u16), (u16, UpcastFn)>,
    current: BTreeMap<u16, u16>,
}

impl Registry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// The registry for stage 3: each RAM kind is current at sv 1.
    pub fn stage3() -> Self {
        let mut reg = Self::new();
        for kind in RAM_KINDS {
            reg.current.insert(kind, SV_1);
        }
        reg
    }

    /// Declare `sv` the current version of `kind`. It may stay the same or
    /// rise, never fall.
    pub fn set_current(&mut self, kind: u16, sv: u16) -> Result<(), TrailError> {
        if kind == KIND_SEAL {
            return Err(TrailError::SealHasNoUpcaster);
        }
        if let Some(&now) = self.current.get(&kind) {
            if sv < now {
                return Err(TrailError::CurrentLowered { kind, now, sv });
            }
        }
        self.current.insert(kind, sv);
        Ok(())
    }

    /// Register a step from version `from` to a strictly higher version `to`.
    /// The kind's current version rises to `to` if it was lower.
    pub fn add_step(
        &mut self,
        kind: u16,
        from: u16,
        to: u16,
        run: UpcastFn,
    ) -> Result<(), TrailError> {
        if kind == KIND_SEAL {
            return Err(TrailError::SealHasNoUpcaster);
        }
        if to <= from {
            return Err(TrailError::NotForward { kind, from, to });
        }
        if self.steps.contains_key(&(kind, from)) {
            return Err(TrailError::Duplicate { kind, sv: from });
        }
        self.steps.insert((kind, from), (to, run));
        let now = self.current.get(&kind).copied().unwrap_or(0);
        if to > now {
            self.current.insert(kind, to);
        }
        Ok(())
    }

    /// Whether a payload at `(kind, sv)` can be read: it is current, or a
    /// step starts there.
    pub fn has(&self, kind: u16, sv: u16) -> bool {
        self.current.get(&kind) == Some(&sv) || self.steps.contains_key(&(kind, sv))
    }

    /// The current version of `kind`, if the kind is known.
    pub fn current(&self, kind: u16) -> Option<u16> {
        self.current.get(&kind).copied()
    }

    /// How many steps plus known kinds are registered.
    pub fn len(&self) -> usize {
        self.steps.len() + self.current.len()
    }

    /// Whether nothing is registered.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty() && self.current.is_empty()
    }

    /// What `earlier` has and this registry lacks: each step key
    /// `(kind, from)`, then each kind whose current version is lower here
    /// (or unknown), as `(kind, earlier current)`. An upcaster may be added
    /// but never removed, so for every later registry this list is empty.
    pub fn missing_from(&self, earlier: &Registry) -> Vec<(u16, u16)> {
        let mut out: Vec<(u16, u16)> = earlier
            .steps
            .keys()
            .filter(|key| !self.steps.contains_key(key))
            .copied()
            .collect();
        for (&kind, &sv) in &earlier.current {
            if self.current.get(&kind).is_none_or(|&mine| mine < sv) {
                out.push((kind, sv));
            }
        }
        out
    }

    /// Upgrade one entry to the newest layout, following steps until the
    /// kind's current version is reached.
    pub fn upgrade(&self, entry: &Entry) -> Result<Entry, TrailError> {
        if entry.kind == KIND_SEAL {
            return Err(TrailError::SealHasNoUpcaster);
        }
        let mut out = entry.clone();
        // Each step moves strictly forward, so this ends within `len` hops.
        for _ in 0..=self.steps.len() {
            let unreadable = TrailError::NoUpcaster {
                kind: out.kind,
                sv: out.sv,
            };
            let current = self.current.get(&out.kind).ok_or(unreadable.clone())?;
            if out.sv == *current {
                return Ok(out);
            }
            let (to, run) = self.steps.get(&(out.kind, out.sv)).ok_or(unreadable)?;
            out.payload = run(&out.payload)?;
            out.sv = *to;
        }
        Err(TrailError::NoUpcaster {
            kind: out.kind,
            sv: out.sv,
        })
    }
}

/// A projection: a state that is a pure fold over upgraded entries.
pub trait Projection {
    /// The projected state.
    type State: Clone + PartialEq + std::fmt::Debug;
    /// The state before any entry.
    fn empty() -> Self::State;
    /// Fold one upgraded entry into the state.
    fn apply(state: &mut Self::State, entry: &Entry);
}

/// Fold `entries` into `state`. Seal records are skipped; every other entry
/// is upgraded first.
pub fn fold_into<P: Projection>(
    registry: &Registry,
    state: &mut P::State,
    entries: &[Entry],
) -> Result<(), TrailError> {
    for entry in entries {
        if entry.kind == KIND_SEAL {
            continue;
        }
        let upgraded = registry.upgrade(entry)?;
        P::apply(state, &upgraded);
    }
    Ok(())
}

/// Rebuild a projection from empty.
pub fn rebuild<P: Projection>(
    registry: &Registry,
    entries: &[Entry],
) -> Result<P::State, TrailError> {
    let mut state = P::empty();
    fold_into::<P>(registry, &mut state, entries)?;
    Ok(state)
}

/// Why the rebuild check failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebuildError {
    /// A read failed.
    Read(TrailError),
    /// After this many entries, the incremental state differed from a
    /// rebuild from empty.
    Mismatch { after: usize },
}

/// Check that applying entries one at a time gives, after every entry, the
/// same state as rebuilding from empty (modular-grid section 6.3).
pub fn check_rebuild_equals_incremental<P: Projection>(
    registry: &Registry,
    entries: &[Entry],
) -> Result<(), RebuildError> {
    let mut incremental = P::empty();
    for (i, entry) in entries.iter().enumerate() {
        fold_into::<P>(registry, &mut incremental, std::slice::from_ref(entry))
            .map_err(RebuildError::Read)?;
        let rebuilt = rebuild::<P>(registry, &entries[..=i]).map_err(RebuildError::Read)?;
        if rebuilt != incremental {
            return Err(RebuildError::Mismatch { after: i + 1 });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64, kind: u16, sv: u16, payload: &[u8]) -> Entry {
        Entry {
            seq,
            kind,
            sv,
            stream: seq + 100,
            payload: payload.to_vec(),
        }
    }

    fn prepend_one(p: &[u8]) -> Result<Vec<u8>, TrailError> {
        let mut v = vec![1];
        v.extend_from_slice(p);
        Ok(v)
    }

    fn prepend_two(p: &[u8]) -> Result<Vec<u8>, TrailError> {
        let mut v = vec![2];
        v.extend_from_slice(p);
        Ok(v)
    }

    fn refuse(_: &[u8]) -> Result<Vec<u8>, TrailError> {
        Err(TrailError::BadPayload { kind: 2, sv: 1 })
    }

    /// Counts entries and sums payload lengths per kind.
    struct Tally;
    impl Projection for Tally {
        type State = BTreeMap<u16, (u32, usize)>;
        fn empty() -> Self::State {
            BTreeMap::new()
        }
        fn apply(state: &mut Self::State, e: &Entry) {
            let slot = state.entry(e.kind).or_insert((0, 0));
            slot.0 += 1;
            slot.1 += e.payload.len();
        }
    }

    /// An order-dependent but pure fold.
    struct Ordered;
    impl Projection for Ordered {
        type State = u64;
        fn empty() -> u64 {
            0
        }
        fn apply(state: &mut u64, e: &Entry) {
            *state = *state * 2 + e.seq;
        }
    }

    /// A projection whose state ignores everything (always equal).
    struct Constant;
    impl Projection for Constant {
        type State = u8;
        fn empty() -> u8 {
            7
        }
        fn apply(_: &mut u8, _: &Entry) {}
    }

    fn corpus() -> Vec<Entry> {
        vec![
            entry(0, KIND_IDEA, 1, b"alpha"),
            entry(1, KIND_SEAL, 1, b"seal"),
            entry(2, KIND_REQ, 1, b"bb"),
            entry(3, KIND_CARD, 1, b"c"),
            entry(4, KIND_TEST, 1, b""),
            entry(5, KIND_REG, 1, b"eeeee"),
            entry(6, KIND_IDEA, 1, b"zz"),
        ]
    }

    #[test]
    fn kind_numbers_are_fixed() {
        assert_eq!(KIND_SEAL, 0);
        assert_eq!(RAM_KINDS, [1, 2, 3, 4, 5]);
        assert_eq!(KIND_SEGMENT, 6);
        assert_eq!(KIND_REDACT, 7);
        assert_eq!(SV_1, 1);
    }

    #[test]
    fn stage3_is_current_at_sv_1_for_kinds_1_to_5_only() {
        let reg = Registry::stage3();
        assert_eq!(reg.len(), 5);
        assert!(!reg.is_empty());
        for kind in 1..=5u16 {
            assert!(reg.has(kind, 1));
            assert!(!reg.has(kind, 2));
        }
        assert!(!reg.has(KIND_SEAL, 1));
        assert!(!reg.has(KIND_SEGMENT, 1));
        assert!(!reg.has(KIND_REDACT, 1));
    }

    #[test]
    fn new_registry_is_empty() {
        let reg = Registry::new();
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn identity_upgrade_returns_the_entry_unchanged() {
        let reg = Registry::stage3();
        for kind in RAM_KINDS {
            let e = entry(9, kind, 1, b"payload");
            assert_eq!(reg.upgrade(&e), Ok(e));
        }
    }

    #[test]
    fn unknown_kind_or_version_is_refused() {
        let reg = Registry::stage3();
        assert_eq!(
            reg.upgrade(&entry(0, KIND_SEGMENT, 1, b"x")),
            Err(TrailError::NoUpcaster { kind: 6, sv: 1 })
        );
        assert_eq!(
            reg.upgrade(&entry(0, KIND_IDEA, 9, b"x")),
            Err(TrailError::NoUpcaster { kind: 1, sv: 9 })
        );
    }

    #[test]
    fn seal_cannot_be_upgraded_or_registered() {
        let mut reg = Registry::stage3();
        assert_eq!(
            reg.upgrade(&entry(0, KIND_SEAL, 1, b"")),
            Err(TrailError::SealHasNoUpcaster)
        );
        assert_eq!(
            reg.set_current(KIND_SEAL, 1),
            Err(TrailError::SealHasNoUpcaster)
        );
        assert_eq!(
            reg.add_step(KIND_SEAL, 1, 2, prepend_one),
            Err(TrailError::SealHasNoUpcaster)
        );
    }

    #[test]
    fn steps_chain_to_the_current_version() {
        let mut reg = Registry::stage3();
        reg.add_step(KIND_REQ, 1, 2, prepend_one).unwrap();
        reg.add_step(KIND_REQ, 2, 3, prepend_two).unwrap();
        assert_eq!(reg.current(KIND_REQ), Some(3));
        // sv 1 -> 2 -> 3
        let up = reg.upgrade(&entry(4, KIND_REQ, 1, b"ab")).unwrap();
        assert_eq!(up.sv, 3);
        assert_eq!(up.payload, vec![2, 1, b'a', b'b']);
        assert_eq!((up.seq, up.kind, up.stream), (4, KIND_REQ, 104));
        // sv 2 -> 3 only
        let up = reg.upgrade(&entry(4, KIND_REQ, 2, b"ab")).unwrap();
        assert_eq!(up.sv, 3);
        assert_eq!(up.payload, vec![2, b'a', b'b']);
        // sv 3 is current
        let up = reg.upgrade(&entry(4, KIND_REQ, 3, b"ab")).unwrap();
        assert_eq!(up.sv, 3);
        assert_eq!(up.payload, b"ab".to_vec());
    }

    #[test]
    fn unreadable_versions_are_refused() {
        // Unknown kind.
        assert_eq!(
            Registry::new().upgrade(&entry(0, KIND_IDEA, 1, b"x")),
            Err(TrailError::NoUpcaster { kind: 1, sv: 1 })
        );
        let mut reg = Registry::new();
        reg.add_step(KIND_IDEA, 2, 3, prepend_one).unwrap();
        // Below current with no step starting there.
        assert_eq!(
            reg.upgrade(&entry(0, KIND_IDEA, 1, b"x")),
            Err(TrailError::NoUpcaster { kind: 1, sv: 1 })
        );
        // Above current.
        assert_eq!(
            reg.upgrade(&entry(0, KIND_IDEA, 4, b"x")),
            Err(TrailError::NoUpcaster { kind: 1, sv: 4 })
        );
        // Readable.
        assert!(reg.upgrade(&entry(0, KIND_IDEA, 2, b"x")).is_ok());
        assert!(reg.upgrade(&entry(0, KIND_IDEA, 3, b"x")).is_ok());
    }

    #[test]
    fn a_ram_kind_can_get_a_step_from_sv_1() {
        let mut reg = Registry::stage3();
        assert_eq!(reg.current(KIND_CARD), Some(1));
        reg.add_step(KIND_CARD, 1, 2, prepend_one).unwrap();
        assert_eq!(reg.current(KIND_CARD), Some(2));
        assert_eq!(reg.current(KIND_TEST), Some(1));
        assert!(reg.has(KIND_CARD, 1));
        assert!(reg.has(KIND_CARD, 2));
        let up = reg.upgrade(&entry(0, KIND_CARD, 1, b"z")).unwrap();
        assert_eq!((up.sv, up.payload), (2, vec![1, b'z']));
    }

    #[test]
    fn current_version_can_rise_but_never_fall() {
        let mut reg = Registry::stage3();
        assert_eq!(reg.set_current(KIND_REG, 1), Ok(()));
        assert_eq!(reg.set_current(KIND_REG, 4), Ok(()));
        assert_eq!(reg.current(KIND_REG), Some(4));
        assert_eq!(
            reg.set_current(KIND_REG, 3),
            Err(TrailError::CurrentLowered {
                kind: 5,
                now: 4,
                sv: 3
            })
        );
        assert_eq!(reg.current(KIND_REG), Some(4));
        assert_eq!(reg.current(KIND_SEGMENT), None);
    }

    #[test]
    fn a_refusing_upcaster_surfaces_its_error() {
        let mut reg = Registry::new();
        reg.add_step(KIND_REQ, 1, 2, refuse).unwrap();
        assert_eq!(
            reg.upgrade(&entry(0, KIND_REQ, 1, b"x")),
            Err(TrailError::BadPayload { kind: 2, sv: 1 })
        );
    }

    #[test]
    fn registration_refuses_duplicates_and_backward_steps() {
        let mut reg = Registry::stage3();
        assert_eq!(reg.add_step(KIND_IDEA, 1, 2, prepend_one), Ok(()));
        assert_eq!(reg.len(), 6);
        assert_eq!(
            reg.add_step(KIND_IDEA, 1, 3, prepend_two),
            Err(TrailError::Duplicate { kind: 1, sv: 1 })
        );
        assert_eq!(
            reg.add_step(KIND_IDEA, 2, 2, prepend_one),
            Err(TrailError::NotForward {
                kind: 1,
                from: 2,
                to: 2
            })
        );
        assert_eq!(
            reg.add_step(KIND_IDEA, 3, 2, prepend_one),
            Err(TrailError::NotForward {
                kind: 1,
                from: 3,
                to: 2
            })
        );
        assert_eq!(reg.len(), 6);
        assert_eq!(reg.add_step(KIND_IDEA, 2, 3, prepend_one), Ok(()));
        assert_eq!(reg.len(), 7);
    }

    #[test]
    fn an_upcaster_can_be_added_but_a_missing_one_is_reported() {
        let old = Registry::stage3();
        let mut grown = Registry::stage3();
        grown.add_step(KIND_CARD, 1, 2, prepend_one).unwrap();
        // Growing loses nothing.
        assert_eq!(grown.missing_from(&old), Vec::<(u16, u16)>::new());
        // A registry that lost one is caught, and the report names it.
        let mut shrunk = Registry::new();
        for kind in [KIND_IDEA, KIND_REQ, KIND_TEST, KIND_REG] {
            shrunk.set_current(kind, 1).unwrap();
        }
        assert_eq!(shrunk.missing_from(&old), vec![(KIND_CARD, 1)]);
        // And the old one is missing what grew.
        // The reverse is a loss: the step and the lower current version.
        assert_eq!(
            old.missing_from(&grown),
            vec![(KIND_CARD, 1), (KIND_CARD, 2)]
        );
        assert_eq!(Registry::new().missing_from(&old).len(), 5);
    }

    #[test]
    fn stage3_registry_keeps_every_pinned_step() {
        // The pinned list: once a step is here it may never leave.
        let mut pinned = Registry::new();
        for kind in RAM_KINDS {
            pinned.set_current(kind, SV_1).unwrap();
        }
        assert_eq!(Registry::stage3().missing_from(&pinned), vec![]);
    }

    #[test]
    fn rebuild_skips_seals_and_folds_the_rest() {
        let reg = Registry::stage3();
        let state = rebuild::<Tally>(&reg, &corpus()).unwrap();
        let mut want = BTreeMap::new();
        want.insert(KIND_IDEA, (2, 7));
        want.insert(KIND_REQ, (1, 2));
        want.insert(KIND_CARD, (1, 1));
        want.insert(KIND_TEST, (1, 0));
        want.insert(KIND_REG, (1, 5));
        assert_eq!(state, want);
        assert_eq!(rebuild::<Tally>(&reg, &[]).unwrap(), BTreeMap::new());
    }

    #[test]
    fn rebuild_reports_an_unreadable_entry() {
        let reg = Registry::stage3();
        let mut bad = corpus();
        bad.push(entry(7, KIND_IDEA, 5, b"x"));
        assert_eq!(
            rebuild::<Tally>(&reg, &bad),
            Err(TrailError::NoUpcaster { kind: 1, sv: 5 })
        );
    }

    #[test]
    fn fold_into_continues_from_a_given_state() {
        let reg = Registry::stage3();
        let all = corpus();
        let mut state = rebuild::<Tally>(&reg, &all[..3]).unwrap();
        fold_into::<Tally>(&reg, &mut state, &all[3..]).unwrap();
        assert_eq!(state, rebuild::<Tally>(&reg, &all).unwrap());
    }

    #[test]
    fn upgrades_apply_before_the_projection_sees_an_entry() {
        let mut reg = Registry::stage3();
        reg.add_step(KIND_IDEA, 1, 2, prepend_one).unwrap();
        let state = rebuild::<Tally>(&reg, &[entry(0, KIND_IDEA, 1, b"abc")]).unwrap();
        // Length 4 means the projection saw the upgraded payload.
        assert_eq!(state.get(&KIND_IDEA), Some(&(1, 4)));
    }

    #[test]
    fn synthetic_corpus_rebuild_equals_incremental() {
        let reg = Registry::stage3();
        assert_eq!(
            check_rebuild_equals_incremental::<Tally>(&reg, &corpus()),
            Ok(())
        );
        assert_eq!(
            check_rebuild_equals_incremental::<Constant>(&reg, &corpus()),
            Ok(())
        );
        assert_eq!(check_rebuild_equals_incremental::<Tally>(&reg, &[]), Ok(()));
    }

    #[test]
    fn corpus_replay_survives_a_later_upgrade() {
        // The same history, read before and after a new step is added:
        // old entries still read, and the harness still passes.
        let mut reg = Registry::stage3();
        let before = rebuild::<Tally>(&reg, &corpus()).unwrap();
        reg.add_step(KIND_TEST, 1, 2, prepend_one).unwrap();
        let after = rebuild::<Tally>(&reg, &corpus()).unwrap();
        assert_eq!(before.get(&KIND_TEST), Some(&(1, 0)));
        assert_eq!(after.get(&KIND_TEST), Some(&(1, 1)));
        assert_eq!(
            check_rebuild_equals_incremental::<Tally>(&reg, &corpus()),
            Ok(())
        );
    }

    #[test]
    fn an_order_dependent_pure_fold_passes() {
        let reg = Registry::stage3();
        let entries = vec![
            entry(1, KIND_IDEA, 1, b"a"),
            entry(2, KIND_IDEA, 1, b"b"),
            entry(3, KIND_IDEA, 1, b"c"),
        ];
        // Order matters to this fold, but it is pure, so the check passes.
        assert_eq!(
            check_rebuild_equals_incremental::<Ordered>(&reg, &entries),
            Ok(())
        );
        assert_eq!(rebuild::<Ordered>(&reg, &entries), Ok(11));
    }

    #[test]
    fn the_harness_reports_read_errors() {
        let reg = Registry::stage3();
        let entries = vec![entry(0, KIND_IDEA, 1, b"a"), entry(1, KIND_IDEA, 4, b"b")];
        assert_eq!(
            check_rebuild_equals_incremental::<Tally>(&reg, &entries),
            Err(RebuildError::Read(TrailError::NoUpcaster {
                kind: 1,
                sv: 4
            }))
        );
    }

    /// A state whose equality never holds, to force the mismatch branch.
    #[derive(Clone, Debug)]
    struct Unequal;
    impl PartialEq for Unequal {
        fn eq(&self, _: &Self) -> bool {
            false
        }
    }
    struct Odd;
    impl Projection for Odd {
        type State = Unequal;
        fn empty() -> Unequal {
            Unequal
        }
        fn apply(_: &mut Unequal, _: &Entry) {}
    }

    #[test]
    fn a_mismatch_is_flagged_with_its_position() {
        let reg = Registry::stage3();
        let entries = vec![entry(1, KIND_IDEA, 1, b"a"), entry(2, KIND_IDEA, 1, b"b")];
        assert_eq!(
            check_rebuild_equals_incremental::<Odd>(&reg, &entries),
            Err(RebuildError::Mismatch { after: 1 })
        );
    }
}

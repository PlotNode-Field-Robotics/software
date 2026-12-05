//! The RAM's card verifier backed by `grid-approval/1` (slice S5, D-067,
//! D-166 #1). `xtask ram-check` uses it when a `grid-approval` key is
//! pinned (main's `locks/allowed_signers` plus `FLYNN_KEY_FP`); with none
//! it keeps [`crate::ram::NoVerifierYet`], which trusts no card.
//!
//! A CARD record names its envelope by digest (`envelope`, 64 hex). The
//! signed envelope is stored as `approvals/<digest>.approval` in the
//! PR-comment form (`grid-approval` and `grid-approval-signature` fences,
//! packed when large). The check: the file exists, its envelope hashes to
//! its name, and the one verifier accepts it as `kind answer` for this
//! repository with `approves` equal to the CARD's list (docs/ram.md §6).
//!
//! Time, single use and the store:
//! - time is checked against `--now` for a record new in this PR. A record
//!   that ram-check says is in the base (`in_base`, only with
//!   `--reverify-all`) was checked when it landed, so it is checked as of its
//!   envelope's `created`. That holds only if the base is main's own export
//!   (`--base-dir`), which the blocking workflow must pass, with main's
//!   `allowed_signers` (MIGRATION.md, step 3 note);
//! - a nonce is single use across the whole store: an envelope is refused
//!   if another stored envelope with a valid pinned signature carries its
//!   nonce;
//! - the store is append-only: [`append_only`] refuses a base file that the
//!   PR removed or changed.

use crate::ram::{CardVerifier, Record, hex};
use flynn::approval::answer::{self, STORE_DIR};
use flynn::approval::card::parse_comment;
use flynn::approval::verify::{PinnedKeys, signature_ok};
use flynn::approval::{Envelope, FORMAT};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Largest stored envelope file (a packed card is far smaller).
pub const MAX_FILE: usize = 1 << 20;
/// Most entries in the store.
pub const MAX_FILES: usize = 100_000;
/// The store's directory in a tree (the base tree's, for [`append_only`]).
pub const STORE: &str = STORE_DIR;
/// Rule id of a removed or changed stored envelope.
pub const APPEND_ONLY: &str = "ram-approvals-append-only";

/// The real verifier: pinned keys, the stored envelopes, the time of use.
pub struct EnvelopeVerifier {
    keys: PinnedKeys,
    stored: BTreeMap<String, Vec<u8>>,
    now: i64,
    /// Nonce -> digests of the stored envelopes with a valid pinned
    /// signature that carry it (an unsigned file cannot block another).
    nonces: BTreeMap<String, BTreeSet<String>>,
}

/// A stored file's (envelope text, signature), once its name is
/// `<sha256 of the envelope>.approval`.
pub fn open(name: &str, bytes: &[u8]) -> Result<(String, String), String> {
    let body = std::str::from_utf8(bytes).map_err(|_| format!("{name} is not UTF-8"))?;
    let (text, sig) = parse_comment(body).map_err(|e| format!("{name}: {e}"))?;
    let digest = answer::envelope_digest(text.as_bytes());
    if answer::store_name(&digest) != name {
        return Err(format!("{name} holds an envelope whose digest is {digest}"));
    }
    Ok((text, sig))
}

impl EnvelopeVerifier {
    pub fn new(keys: PinnedKeys, stored: BTreeMap<String, Vec<u8>>, now: i64) -> EnvelopeVerifier {
        let mut nonces: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, bytes) in &stored {
            if let Ok((text, sig)) = open(name, bytes)
                && let Ok(e) = Envelope::parse(&text)
                && signature_ok(text.as_bytes(), &sig, &keys)
            {
                let digest = answer::envelope_digest(text.as_bytes());
                nonces.entry(e.nonce).or_default().insert(digest);
            }
        }
        EnvelopeVerifier {
            keys,
            stored,
            now,
            nonces,
        }
    }
}

impl CardVerifier for EnvelopeVerifier {
    fn verify(
        &self,
        card: &Record,
        _record: &Record,
        _approval: &str,
        in_base: bool,
    ) -> Result<(), String> {
        // `_approval` is in `card.approves` (ram-check checked that), and
        // the verifier requires the envelope's list to equal `card.approves`.
        let Some(env) = card.envelope else {
            return Err(format!("{} names no envelope", card.id));
        };
        let digest = hex(&env);
        let name = answer::store_name(&digest);
        let bytes = self
            .stored
            .get(&name)
            .ok_or_else(|| format!("{}: no signed envelope {STORE_DIR}/{name}", card.id))?;
        let (text, sig) =
            open(&name, bytes).map_err(|e| format!("{}: {STORE_DIR}/{e}", card.id))?;
        let now = (!in_base).then_some(self.now);
        let seen = |n: &str| {
            self.nonces
                .get(n)
                .is_some_and(|d| d.iter().any(|x| *x != digest))
        };
        answer::verify_ram_card(
            text.as_bytes(),
            &sig,
            &self.keys,
            &card.approves,
            now,
            &seen,
        )
        .map(|_| ())
        .map_err(|r| {
            format!(
                "{} ({STORE_DIR}/{name}) {FORMAT} [{}]: {r}",
                card.id,
                r.id()
            )
        })
    }
}

/// The store is append-only: every base file stays, byte for byte.
pub fn append_only(
    head: &BTreeMap<String, Vec<u8>>,
    base: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    base.iter()
        .filter_map(|(name, bytes)| {
            let what = match head.get(name) {
                None => "removed",
                Some(b) if b != bytes => "changed",
                Some(_) => return None,
            };
            Some(format!(
                "{APPEND_ONLY}: {STORE_DIR}/{name}: a base envelope was {what}"
            ))
        })
        .collect()
}

/// Read the envelope store: every regular file, name -> bytes. A missing
/// directory is an empty store. A file over [`MAX_FILE`] bytes or more than
/// [`MAX_FILES`] entries fail.
pub fn read_store(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in rd {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        if out.len() >= MAX_FILES {
            return Err(format!("{}: more than {MAX_FILES} entries", dir.display()));
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if !e.file_type().map_err(|e| format!("{name}: {e}"))?.is_file() {
            continue;
        }
        let len = e.metadata().map_err(|e| format!("{name}: {e}"))?.len();
        if len > MAX_FILE as u64 {
            return Err(format!("{STORE_DIR}/{name}: over {MAX_FILE} bytes"));
        }
        let b = std::fs::read(e.path()).map_err(|e| format!("{name}: {e}"))?;
        out.insert(name, b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ram::{self, Op, Options, check, head_text, text_hash};
    use flynn::approval::card::render_comment;
    use flynn::approval::{Draft, NAMESPACE, Role, SOFTWARE_SCOPE, Weakening, What, Who};
    use flynn::signers::AllowedSigners;
    use flynn_testkit::{TestKey, tempdir};

    const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
    const N1: &str = "0123456789abcdef0123456789abcdef";
    const N2: &str = "fedcba9876543210fedcba9876543210";

    fn joshua() -> TestKey {
        TestKey::sk(1)
    }

    fn keys() -> PinnedKeys {
        let a = AllowedSigners::parse(&format!(
            "joshua namespaces=\"grid-approval\" {}",
            joshua().pub_line("")
        ))
        .unwrap();
        let fp = a.signers[0].key.fingerprint();
        PinnedKeys::from_allowed_signers(&a, &fp).unwrap()
    }

    fn rec(id: &str, op: Op, rev: u32) -> Record {
        Record {
            v: 1,
            seq: 0,
            kind: ram::id_kind(id).unwrap(),
            sv: 1,
            sver: 1,
            prev: [0; 32],
            phash: [0; 32],
            id: id.into(),
            op,
            rev,
            source: vec![],
            from: vec![],
            split_from: None,
            into: None,
            covers: vec![],
            test: None,
            reason: None,
            review: None,
            decision: None,
            card: None,
            envelope: None,
            approves: vec![],
            text_sha256: None,
            text: None,
        }
    }

    /// IDEA proposed (0), the CARD (1), the IDEA rejected under it (2).
    fn idea_and_reject() -> (Record, Record) {
        let mut idea = rec("IDEA-TS-0001", Op::Propose, 1);
        idea.source = vec!["D-164".into()];
        idea.text = Some("An idea the owner turns down.\n".into());
        idea.text_sha256 = idea.text.as_deref().map(text_hash);
        let mut rej = rec("IDEA-TS-0001", Op::Reject, 1);
        rej.card = Some("CARD-TS-0001".into());
        (idea, rej)
    }

    /// A list for envelopes that only need to exist.
    fn other_list() -> Vec<String> {
        vec![format!("REQ-TS-0009:accept:1:{}", "0".repeat(64))]
    }

    fn approval_of(r: &Record) -> String {
        format!(
            "{}:{}:{}:{}",
            r.id,
            r.op.name(),
            r.rev,
            hex(&r.payload_hash())
        )
    }

    /// A signed answer envelope approving `approves`: (canonical text, file
    /// name, file body).
    fn envelope(approves: Vec<String>, nonce: &str, ns: &str) -> (String, String, String) {
        let d = Draft {
            kind: flynn::approval::Kind::Answer,
            what: What::answer(vec![], approves),
            scope: SOFTWARE_SCOPE.into(),
            who: Who {
                signer: keys().of(Role::Joshua).unwrap().key.fingerprint(),
                role: Role::Joshua,
            },
            policy: BTreeMap::new(),
            weakening: Weakening::default(),
        };
        let t = Envelope::new(d, T0, 3600, nonce.into())
            .unwrap()
            .to_canonical();
        let s = joshua().sign(t.as_bytes(), ns, 0x21, 1);
        let name = answer::store_name(&answer::envelope_digest(t.as_bytes()));
        (t.clone(), name, render_comment(&t, &s))
    }

    fn card(env_text: &str, approves: Vec<String>) -> Record {
        let mut c = rec("CARD-TS-0001", Op::Propose, 1);
        let d = answer::envelope_digest(env_text.as_bytes());
        c.envelope = ram::parse_hex(&d);
        c.approves = approves;
        c.text = Some("Round one of the owner's answers.\n".into());
        c.text_sha256 = c.text.as_deref().map(text_hash);
        c
    }

    /// Seal the chain (seq, sver, phash, prev) and write the files and HEAD.
    fn files(mut rs: Vec<Record>) -> BTreeMap<String, Vec<u8>> {
        let mut prev = [0u8; 32];
        let mut out = BTreeMap::new();
        for i in 0..rs.len() {
            let basis = rs[i]
                .card
                .clone()
                .and_then(|c| rs[..i].iter().find(|x| x.id == c).and_then(|x| x.envelope));
            let sver = rs[..i].iter().filter(|x| x.id == rs[i].id).count() as u32 + 1;
            let r = &mut rs[i];
            r.seq = i as u64;
            r.sver = sver;
            r.phash = r.payload_hash();
            r.prev = prev;
            prev = r.chain_hash(basis.as_ref());
            out.insert(
                format!("{:06}-{}.ram", r.seq, r.id),
                r.render().into_bytes(),
            );
            out.insert(ram::HEAD.into(), head_text(r.seq, &prev).into_bytes());
        }
        out
    }

    fn opts(all: bool) -> Options<'static> {
        Options {
            today: "2026-12-04",
            reverify_all: all,
        }
    }

    fn store(entries: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        entries
            .iter()
            .map(|(n, b)| (n.to_string(), b.as_bytes().to_vec()))
            .collect()
    }

    fn findings(rep: &ram::Report) -> Vec<String> {
        rep.findings.iter().map(|f| f.to_string()).collect()
    }

    /// One carded record, end to end: the real verifier accepts it, the
    /// stage-2 verifier does not.
    #[test]
    fn a_signed_round_lands_a_carded_record() {
        let (idea, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        let (t, name, body) = envelope(list.clone(), N1, NAMESPACE);
        let fs = files(vec![idea, card(&t, list), rej]);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), T0 + 60);
        let rep = check(&fs, &BTreeMap::new(), opts(false), &v);
        assert_eq!(findings(&rep), Vec::<String>::new());
        assert_eq!(rep.items["IDEA-TS-0001"].state, ram::State::Rejected);
        let rep = check(&fs, &BTreeMap::new(), opts(false), &ram::NoVerifierYet);
        assert_eq!(
            rep.findings.iter().map(|f| f.rule).collect::<Vec<_>>(),
            vec![ram::CARD_UNVERIFIED]
        );
    }

    /// Time is checked for a new record; a base record replays as of its
    /// envelope's `created`, even long after it expired.
    #[test]
    fn expiry_applies_to_new_records_only() {
        let (idea, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        let (t, name, body) = envelope(list.clone(), N1, NAMESPACE);
        let fs = files(vec![idea, card(&t, list), rej.clone()]);
        let late = T0 + 30 * 86_400;
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), late);
        let rep = check(&fs, &BTreeMap::new(), opts(false), &v);
        let f = findings(&rep);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("[expired]"), "{f:?}");
        // The same chain as the base, re-verified: all three are base records.
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), late);
        let rep = check(&fs, &fs, opts(true), &v);
        assert_eq!(findings(&rep), Vec::<String>::new());
        // A base of seq 0 and 1 only: the carded record (seq 2) is new, so
        // its expired envelope is refused even under --reverify-all.
        let base: BTreeMap<String, Vec<u8>> = fs
            .iter()
            .filter(|(n, _)| n.starts_with("000000-") || n.starts_with("000001-"))
            .map(|(n, b)| (n.clone(), b.clone()))
            .collect();
        assert_eq!(base.len(), 2);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), late);
        let rep = check(&fs, &base, opts(true), &v);
        let f = findings(&rep);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("[expired]"), "{f:?}");
        // The verifier itself: in_base decides, not the record's seq.
        let c = card(&t, vec![approval_of(&rej)]);
        assert!(v.verify(&c, &rej, "", true).is_ok());
        assert!(
            v.verify(&c, &rej, "", false)
                .unwrap_err()
                .contains("[expired]")
        );
    }

    /// The CARD lists an approval whose phash differs from the record's:
    /// ram-check refuses it before any envelope is read.
    #[test]
    fn an_approval_whose_phash_differs_is_refused() {
        let (idea, rej) = idea_and_reject();
        let wrong = vec![format!("IDEA-TS-0001:reject:1:{}", "0".repeat(64))];
        let (t, name, body) = envelope(wrong.clone(), N1, NAMESPACE);
        let fs = files(vec![idea, card(&t, wrong), rej]);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), T0);
        let rep = check(&fs, &BTreeMap::new(), opts(false), &v);
        let f = findings(&rep);
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].contains("phash differs"), "{f:?}");
    }

    /// The CARD's list is right, but the stored envelope was signed over a
    /// different one: the CARD's digest names it, the lists differ.
    #[test]
    fn the_signed_list_must_equal_the_cards_list() {
        let (idea, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        let signed = vec![format!("IDEA-TS-0001:reject:1:{}", "0".repeat(64))];
        let (t, name, body) = envelope(signed, N1, NAMESPACE);
        let fs = files(vec![idea, card(&t, list.clone()), rej.clone()]);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), T0);
        let c = card(&t, list.clone());
        let e = v.verify(&c, &rej, &list[0], false).unwrap_err();
        assert!(e.contains("[what-mismatch]"), "{e}");
        let rep = check(&fs, &BTreeMap::new(), opts(false), &v);
        assert_eq!(
            rep.findings.iter().map(|f| f.rule).collect::<Vec<_>>(),
            vec![ram::CARD_UNVERIFIED]
        );
    }

    #[test]
    fn wrong_namespace_is_refused() {
        let (_, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        for ns in ["grid-guard", "other-approval"] {
            let (t, name, body) = envelope(list.clone(), N1, ns);
            let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), T0);
            let e = v
                .verify(&card(&t, list.clone()), &rej, &list[0], false)
                .unwrap_err();
            assert!(e.contains("[namespace]"), "{e}");
        }
    }

    #[test]
    fn a_nonce_shared_by_two_stored_envelopes_is_refused() {
        let (_, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        let (t, name, body) = envelope(list.clone(), N1, NAMESPACE);
        let (_, n2, b2) = envelope(other_list(), N1, NAMESPACE);
        assert_ne!(n2, name);
        let c = card(&t, list.clone());
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body), (&n2, &b2)]), T0);
        let e = v.verify(&c, &rej, &list[0], false).unwrap_err();
        assert!(e.contains("[nonce-reused]"), "{e}");
        // The same nonce in a file whose signature is not a pinned one
        // counts for nothing: an unsigned file cannot block a card.
        let (_, n4, b4) = envelope(other_list(), N1, "other-approval");
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body), (&n4, &b4)]), T0);
        assert_eq!(v.verify(&c, &rej, &list[0], false), Ok(()));
        // Another nonce, or a stored file whose name does not match its
        // envelope (it counts for nothing), leaves the nonce single use.
        let (_, n3, b3) = envelope(other_list(), N2, NAMESPACE);
        let v = EnvelopeVerifier::new(
            keys(),
            store(&[(&name, &body), (&n3, &b3), ("x.approval", &b2)]),
            T0,
        );
        assert_eq!(v.verify(&c, &rej, &list[0], false), Ok(()));
    }

    #[test]
    fn missing_or_mismatched_store_files_are_refused() {
        let (_, rej) = idea_and_reject();
        let list = vec![approval_of(&rej)];
        let (t, name, body) = envelope(list.clone(), N1, NAMESPACE);
        let c = card(&t, list.clone());
        let v = EnvelopeVerifier::new(keys(), BTreeMap::new(), T0);
        assert_eq!(
            v.verify(&c, &rej, &list[0], false).unwrap_err(),
            format!("CARD-TS-0001: no signed envelope approvals/{name}")
        );
        let mut none = c.clone();
        none.envelope = None;
        assert_eq!(
            v.verify(&none, &rej, &list[0], false).unwrap_err(),
            "CARD-TS-0001 names no envelope"
        );
        // The file under that name holds another envelope.
        let (_, _, other) = envelope(other_list(), N2, NAMESPACE);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &other)]), T0);
        let e = v.verify(&c, &rej, &list[0], false).unwrap_err();
        assert!(
            e.starts_with(&format!(
                "CARD-TS-0001: approvals/{name} holds an envelope whose digest is "
            )),
            "{e}"
        );
        // open(): UTF-8, the fences, the name.
        assert_eq!(open("a", &[0xff]).unwrap_err(), "a is not UTF-8");
        assert!(open("a", b"no card").unwrap_err().starts_with("a: "));
        assert_eq!(open(&name, body.as_bytes()).unwrap().0, t);
    }

    /// The base's last seq no longer decides what is a base record: a
    /// record at seq 0 that ram-check calls new is still time-checked.
    #[test]
    fn last_seq_of_the_base() {
        let (_, mut rej) = idea_and_reject();
        rej.seq = 0;
        let list = vec![approval_of(&rej)];
        let (t, name, body) = envelope(list.clone(), N1, NAMESPACE);
        let v = EnvelopeVerifier::new(keys(), store(&[(&name, &body)]), T0 + 3600);
        let c = card(&t, list.clone());
        let e = v.verify(&c, &rej, &list[0], false).unwrap_err();
        assert!(e.contains("[expired]"), "{e}");
        assert_eq!(v.verify(&c, &rej, &list[0], true), Ok(()));
    }

    #[test]
    fn the_store_is_append_only() {
        let base = store(&[
            ("a.approval", "A"),
            ("b.approval", "B"),
            ("c.approval", "C"),
        ]);
        let head = store(&[
            ("a.approval", "A"),
            ("b.approval", "b"),
            ("d.approval", "D"),
        ]);
        assert_eq!(
            append_only(&head, &base),
            vec![
                "ram-approvals-append-only: approvals/b.approval: a base envelope was changed",
                "ram-approvals-append-only: approvals/c.approval: a base envelope was removed",
            ]
        );
        assert_eq!(append_only(&base, &base), Vec::<String>::new());
        assert_eq!(append_only(&head, &BTreeMap::new()), Vec::<String>::new());
    }

    #[test]
    fn read_the_store() {
        let d = tempdir("ramcard-store");
        assert_eq!(read_store(&d.join("absent")).unwrap(), BTreeMap::new());
        std::fs::create_dir_all(d.join("s/sub")).unwrap();
        std::fs::write(d.join("s/a.approval"), "A").unwrap();
        std::fs::write(d.join("s/b.approval"), "").unwrap();
        let got = read_store(&d.join("s")).unwrap();
        assert_eq!(got, store(&[("a.approval", "A"), ("b.approval", "")]));
        std::fs::write(d.join("s/big.approval"), vec![b'x'; MAX_FILE + 1]).unwrap();
        assert_eq!(
            read_store(&d.join("s")).unwrap_err(),
            format!("approvals/big.approval: over {MAX_FILE} bytes")
        );
        std::fs::write(d.join("s/big.approval"), vec![b'x'; MAX_FILE]).unwrap();
        assert_eq!(
            read_store(&d.join("s")).unwrap()["big.approval"].len(),
            MAX_FILE
        );
        // A file where the directory should be.
        assert!(read_store(&d.join("s/a.approval")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! History audit on real throwaway git repos with synthetic API metadata and
//! a software test key. No network, no real identities.

use flynn::git::Git;
use flynn::manifest::{self, Manifest, NAMESPACE};
use flynn_lives::activity::{self, Known, Standing};
use flynn_lives::allowlist::Allowlist;
use flynn_lives::history::{self, Inputs, Repo};
use flynn_lives::ledger::{self, Payload, Record};
use flynn_lives::seal;
use flynn_testkit::{TestKey, git, tempdir};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const SAILER: &str = "sailer-test[bot]";
const T_MERGE: &str = "2026-12-01T12:00:00Z";
const T_BEFORE: &str = "2026-12-01T11:00:00Z";
const T_AFTER: &str = "2026-12-01T13:00:00Z";
const T_CARD: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z

fn write(d: &Path, p: &str, s: &str) {
    let f = d.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn commit(d: &Path, msg: &str) -> String {
    git(d, &["add", "-A"]);
    git(d, &["commit", "-q", "-m", msg]);
    git(d, &["rev-parse", "HEAD"])
}

struct Fx {
    dir: PathBuf,
    key: TestKey,
    pin: String,
    root: String,
}

fn fx() -> Fx {
    let key = TestKey::sk(5);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let allowed = flynn::signers::AllowedSigners::parse(&line).unwrap();
    let pin = allowed.signers[0].key.fingerprint();
    let d = tempdir("lives");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", ".github/\nlocks/\n");
    write(&d, "locks/allowed_signers", &format!("{line}\n"));
    write(&d, "src/lib.rs", "pub fn a() {}\n");
    let root = commit(&d, "root");
    Fx {
        dir: d,
        key,
        pin,
        root,
    }
}

impl Fx {
    fn tip(&self) -> String {
        git(&self.dir, &["rev-parse", "HEAD"])
    }

    /// A PR branch with one commit editing `file`; returns its head.
    fn pr_head(&self, file: &str, body: &str) -> String {
        let base = self.tip();
        git(&self.dir, &["checkout", "-q", "-b", "pr", &base]);
        write(&self.dir, file, body);
        let h = commit(&self.dir, "pr work");
        git(&self.dir, &["checkout", "-q", "main"]);
        git(&self.dir, &["branch", "-q", "-D", "pr"]);
        h
    }

    fn merge(&self, pr: u64, head: &str) -> String {
        git(
            &self.dir,
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                &format!("Merge PR #{pr} ({head})"),
                head,
            ],
        );
        self.tip()
    }

    fn card(&self, base: &str, head: &str, ttl: i64) -> Payload {
        let g = Git::work_tree(self.dir.to_str().unwrap());
        let c = manifest::compute(&g, base, head).unwrap();
        let m = Manifest::new(c, T_CARD, ttl, "00112233445566778899aabbccddeeff".into()).unwrap();
        let text = m.to_canonical();
        let sig = self.key.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
        let body = flynn::comment::render(&text, &sig);
        let line = std::fs::read_to_string(self.dir.join("locks/allowed_signers")).unwrap();
        let allowed = flynn::signers::AllowedSigners::parse(&line).unwrap();
        let mut v = seal::cards(5, &[json!({ "id": 77, "body": body })], &allowed, &self.pin);
        assert_eq!(v.len(), 1, "the card must seal");
        v.remove(0)
    }
}

fn verdict(head: &str, id: u64, concl: &str, at: &str) -> Payload {
    Payload::Verdict {
        pr: 5,
        head: head.into(),
        check_run_id: id,
        verdict: concl.into(),
        completed_at: at.into(),
        evidence: "sha256:".to_string() + &"0".repeat(64),
    }
}

fn ledger_of(ps: Vec<Payload>) -> Vec<Record> {
    let mut v = Vec::new();
    ledger::append_new(&mut v, ps);
    v
}

fn api_commit(
    sha: &str,
    subject: &str,
    author: &str,
    committer: &str,
    verified: bool,
    at: &str,
) -> Value {
    json!({
        "sha": sha,
        "commit": { "message": subject, "committer": { "date": at },
                    "verification": { "verified": verified, "reason": if verified { "valid" } else { "unsigned" } } },
        "author": { "login": author }, "committer": { "login": committer }
    })
}

fn good_meta(sha: &str, pr: u64, head: &str) -> Value {
    api_commit(
        sha,
        &format!("Merge PR #{pr} ({head})"),
        SAILER,
        "web-flow",
        true,
        T_MERGE,
    )
}

fn run(
    fx: &Fx,
    items: &[Value],
    ledger: &[Record],
    allow_extra: &[&str],
    overrides: &[(String, String)],
) -> history::Report {
    with_inputs(fx, items, ledger, allow_extra, |inp| {
        history::audit(inp, overrides).unwrap().0
    })
}

/// The walk's inputs for the fixture at its tip, handed to `f`.
fn with_inputs<T>(
    fx: &Fx,
    items: &[Value],
    ledger: &[Record],
    allow_extra: &[&str],
    f: impl FnOnce(&Inputs) -> T,
) -> T {
    let repo = Repo::open(fx.dir.to_str().unwrap());
    let mut commits = vec![fx.root.clone()];
    commits.extend(allow_extra.iter().map(|s| s.to_string()));
    let allow = Allowlist::parse(&format!(
        "format = \"flynn-lives-allowlist/1\"\n[[window]]\nid = \"w\"\ndecision = \"D-1\"\nreason = \"test\"\ncommits = {}\n",
        serde_json::to_string(&commits).unwrap()
    ))
    .unwrap();
    let mut all = vec![api_commit(&fx.root, "root", "dev", "dev", false, T_BEFORE)];
    all.extend(items.iter().cloned());
    let metas: BTreeMap<String, history::Meta> = history::metas(&all);
    let tip = fx.tip();
    let inp = Inputs {
        repo: &repo,
        tip: &tip,
        metas: &metas,
        ledger,
        allow: &allow,
        sailer_login: SAILER,
        flynn_key_fp: &fx.pin,
    };
    f(&inp)
}

fn problems(r: &history::Report) -> String {
    r.findings
        .iter()
        .flat_map(|f| f.problems.clone())
        .collect::<Vec<_>>()
        .join(" | ")
}

#[test]
fn a_sailer_merge_with_a_sealed_success_is_accounted_for() {
    let fx = fx();
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    let m = fx.merge(5, &h);
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let r = run(&fx, &[good_meta(&m, 5, &h)], &l, &[], &[]);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!((r.checked, r.merges_ok, r.allowed.len()), (2, 1, 1));
}

#[test]
fn a_merge_without_a_matching_sealed_verdict_is_flagged() {
    let fx = fx();
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    let m = fx.merge(5, &h);
    let meta = [good_meta(&m, 5, &h)];
    // No verdict at all.
    assert!(problems(&run(&fx, &meta, &[], &[], &[])).contains("no sealed ci-ok verdict"));
    // A verdict for another head.
    let l = ledger_of(vec![verdict(&"e".repeat(40), 1, "success", T_BEFORE)]);
    assert!(problems(&run(&fx, &meta, &l, &[], &[])).contains("no sealed ci-ok verdict"));
    // A success that came after the merge does not count.
    let l = ledger_of(vec![verdict(&h, 1, "success", T_AFTER)]);
    assert!(problems(&run(&fx, &meta, &l, &[], &[])).contains("no sealed ci-ok verdict"));
    // The newest verdict before the merge is a failure.
    let l = ledger_of(vec![
        verdict(&h, 1, "success", "2026-12-01T10:00:00Z"),
        verdict(&h, 2, "failure", T_BEFORE),
    ]);
    assert!(problems(&run(&fx, &meta, &l, &[], &[])).contains("is \"failure\""));
    // A failure first, then a success: the newest decides.
    let l = ledger_of(vec![
        verdict(&h, 1, "failure", "2026-12-01T10:00:00Z"),
        verdict(&h, 2, "success", T_BEFORE),
    ]);
    assert!(run(&fx, &meta, &l, &[], &[]).findings.is_empty());
    // The ledger order does not matter, only time: the newest (a failure) first in the file.
    let l = ledger_of(vec![
        verdict(&h, 2, "failure", T_BEFORE),
        verdict(&h, 1, "success", "2026-12-01T10:00:00Z"),
    ]);
    assert!(problems(&run(&fx, &meta, &l, &[], &[])).contains("is \"failure\""));
    // A verdict that names another PR does not count.
    let mut other = verdict(&h, 3, "success", T_BEFORE);
    if let Payload::Verdict { pr, .. } = &mut other {
        *pr = 9;
    }
    assert!(
        !run(&fx, &meta, &ledger_of(vec![other]), &[], &[])
            .findings
            .is_empty()
    );
}

#[test]
fn forged_or_unsigned_merge_identity_is_flagged() {
    let fx = fx();
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    let m = fx.merge(5, &h);
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let subj = format!("Merge PR #5 ({h})");
    let cases = [
        (
            api_commit(&m, &subj, "someone", "web-flow", true, T_MERGE),
            "author is",
        ),
        (
            api_commit(&m, &subj, SAILER, "someone", true, T_MERGE),
            "not committed and signed by GitHub",
        ),
        (
            api_commit(&m, &subj, SAILER, "web-flow", false, T_MERGE),
            "not committed and signed by GitHub",
        ),
        (
            api_commit(
                &m,
                &format!("Merge PR #5 ({h}) extra"),
                SAILER,
                "web-flow",
                true,
                T_MERGE,
            ),
            "not a SAILER merge",
        ),
        (
            api_commit(
                &m,
                &format!("Merge PR #6 ({})", "f".repeat(40)),
                SAILER,
                "web-flow",
                true,
                T_MERGE,
            ),
            "second parent",
        ),
    ];
    let mut odd_reason = api_commit(&m, &subj, SAILER, "web-flow", true, T_MERGE);
    odd_reason["commit"]["verification"]["reason"] = json!("unknown_key");
    let cases = cases
        .into_iter()
        .chain([(odd_reason, "not committed and signed by GitHub")]);
    for (meta, want) in cases {
        let p = problems(&run(&fx, &[meta], &l, &[], &[]));
        assert!(p.contains(want), "want {want:?} in {p}");
    }
    // A commit GitHub has no record of.
    assert!(problems(&run(&fx, &[], &l, &[], &[])).contains("no record"));
}

#[test]
fn a_merge_whose_tree_is_not_the_judged_tree_is_flagged() {
    let fx = fx();
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    git(&fx.dir, &["merge", "--no-ff", "--no-commit", "-q", &h]);
    write(&fx.dir, "src/extra.rs", "pub fn smuggled() {}\n");
    git(&fx.dir, &["add", "-A"]);
    git(
        &fx.dir,
        &["commit", "-q", "-m", &format!("Merge PR #5 ({h})")],
    );
    let m = fx.tip();
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    assert!(problems(&run(&fx, &[good_meta(&m, 5, &h)], &l, &[], &[])).contains("tree differs"));
}

#[test]
fn a_merge_onto_a_moved_main_is_flagged() {
    let fx = fx();
    // The PR branches from root; main then moves; the merge is not a fast-forward of the head.
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    write(&fx.dir, "src/other.rs", "pub fn o() {}\n");
    let moved = commit(&fx.dir, "direct");
    let m = fx.merge(5, &h);
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let r = run(
        &fx,
        &[
            good_meta(&m, 5, &h),
            api_commit(&moved, "direct", "dev", "dev", false, T_BEFORE),
        ],
        &l,
        &[],
        &[],
    );
    let all = problems(&r);
    assert!(
        all.contains("not an ancestor") && all.contains("tree differs"),
        "{all}"
    );
}

#[test]
fn direct_pushes_are_flagged_unless_allowlisted_or_overridden() {
    let fx = fx();
    write(&fx.dir, "src/lib.rs", "pub fn pushed() {}\n");
    let d = commit(&fx.dir, "pushed with the lock off");
    let meta = [api_commit(
        &d,
        "pushed with the lock off",
        "dev",
        "dev",
        false,
        T_MERGE,
    )];
    let r = run(&fx, &meta, &[], &[], &[]);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].commit, d);
    assert!(problems(&r).contains("pushed directly"));
    let r = run(&fx, &meta, &[], &[&d], &[]);
    assert!(r.findings.is_empty());
    assert_eq!(r.allowed.len(), 2);
    assert!(r.allowed[1].1.contains("D-1"));
    // The same text names the commit.
    let md = history::render(&run(&fx, &meta, &[], &[], &[]), &[], 0);
    assert!(md.contains(&d) && md.contains("Flagged commits"));
}

#[test]
fn a_signed_override_card_covers_the_commits_it_names() {
    let fx = fx();
    write(&fx.dir, "locks/new.lock", "x\n");
    let d = commit(&fx.dir, "break-glass push");
    let card = fx.card(&fx.root, &d, 3600);
    let (text, sig) = match &card {
        Payload::Card {
            manifest,
            signature,
            ..
        } => (manifest.clone(), signature.clone()),
        _ => unreachable!(),
    };
    let body = flynn::comment::render(&text, &sig);
    write(&fx.dir, "locks/overrides/one.card", &body);
    let o = commit(&fx.dir, "record the override card");
    let metas = [
        api_commit(&d, "break-glass push", "dev", "dev", false, T_MERGE),
        api_commit(&o, "record the override card", "dev", "dev", false, T_MERGE),
    ];
    let overrides = history::load_overrides(&Repo::open(fx.dir.to_str().unwrap()), &o).unwrap();
    assert_eq!(overrides.len(), 1);
    // Only `.card` files under locks/overrides/ are override cards.
    write(&fx.dir, "locks/overrides/notes.txt", "not a card\n");
    write(&fx.dir, "locks/elsewhere.card", "not an override\n");
    let o2 = commit(&fx.dir, "other files");
    let repo = Repo::open(fx.dir.to_str().unwrap());
    assert_eq!(history::load_overrides(&repo, &o2).unwrap().len(), 1);
    git(&fx.dir, &["reset", "-q", "--hard", &o]);
    // `o` itself is allowlisted (it is the landing of the card); `d` is covered.
    let r = run(&fx, &metas, &[], &[&o], &overrides);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.overridden, vec![d.clone()]);
    // A card signed by another key, or for another range, covers nothing.
    let bad = body.replace(&d, &fx.root);
    let r = run(
        &fx,
        &metas,
        &[],
        &[&o],
        &[("locks/overrides/one.card".into(), bad)],
    );
    assert_eq!(r.findings.len(), 1);
    let r = run(&fx, &metas, &[], &[&o], &[]);
    assert_eq!(r.findings.len(), 1);
}

#[test]
fn a_packed_override_card_covers_the_same_commits() {
    let fx = fx();
    write(&fx.dir, "locks/new.lock", "x\n");
    let d = commit(&fx.dir, "break-glass push");
    let Payload::Card {
        manifest,
        signature,
        ..
    } = fx.card(&fx.root, &d, 3600)
    else {
        unreachable!()
    };
    use flynn::comment::{MANIFEST_FENCE, SIG_FENCE, render_packed_with};
    let body = render_packed_with(MANIFEST_FENCE, SIG_FENCE, &manifest, &signature);
    assert!(body.starts_with("```flynn-manifest-packed\n"));
    write(&fx.dir, "locks/overrides/one.card", &body);
    let o = commit(&fx.dir, "record the packed override card");
    let metas = [
        api_commit(&d, "break-glass push", "dev", "dev", false, T_MERGE),
        api_commit(
            &o,
            "record the packed override card",
            "dev",
            "dev",
            false,
            T_MERGE,
        ),
    ];
    let overrides = history::load_overrides(&Repo::open(fx.dir.to_str().unwrap()), &o).unwrap();
    let r = run(&fx, &metas, &[], &[&o], &overrides);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.overridden, vec![d.clone()]);
    // A packed card seals the same manifest bytes as the plain one.
    let line = std::fs::read_to_string(fx.dir.join("locks/allowed_signers")).unwrap();
    let allowed = flynn::signers::AllowedSigners::parse(&line).unwrap();
    let v = seal::cards(5, &[json!({ "id": 77, "body": body })], &allowed, &fx.pin);
    assert!(matches!(&v[..], [Payload::Card { manifest: m, .. }] if *m == manifest));
}

/// D-112: the break-glass card for PR #6, committed as an override card.
/// Signed by the FLYNN KEY that the trust root pins, for exactly main's
/// range 68fa22f..a769a07; packing it changes nothing.
#[test]
fn the_pr6_override_card_is_signed_by_the_pinned_flynn_key() {
    let card = include_str!("../../../locks/overrides/pr6-a769a07.card");
    let allowed =
        flynn::signers::AllowedSigners::parse(include_str!("../../../locks/allowed_signers"))
            .unwrap();
    let pin =
        flynn_lives::trust::fp_from_miracle(include_str!("../../../locks/miracle.toml")).unwrap();
    let (text, sig) = flynn::comment::parse(card).unwrap();
    let (m, fp) = seal::verify_card(&text, &sig, &allowed, &pin).unwrap();
    assert_eq!(fp, pin);
    assert_eq!(m.base, "68fa22f66915fa65cd44eb63cba2f50af7ed06ff");
    assert_eq!(m.head, "a769a0738e520e89fe9885daeafcb3889b3c154f");
    let packed = flynn::comment::render_fit_with(
        flynn::comment::MANIFEST_FENCE,
        flynn::comment::SIG_FENCE,
        &text,
        &sig,
    )
    .unwrap();
    assert!(packed.len() < card.len() / 2, "{}", packed.len());
    assert_eq!(
        flynn::comment::parse(&packed).unwrap(),
        (text.clone(), sig.clone())
    );
    // One byte of the signed text changed (still a valid manifest): refused.
    let flipped = format!(
        "{}{}",
        if m.nonce.starts_with('0') { 1 } else { 0 },
        &m.nonce[1..]
    );
    let t2 = text.replacen(&m.nonce, &flipped, 1);
    assert_ne!(t2, text);
    flynn::manifest::Manifest::parse(&t2).unwrap();
    assert!(seal::verify_card(&t2, &sig, &allowed, &pin).is_err());
}

#[test]
fn protected_changes_need_a_valid_sealed_card() {
    let fx = fx();
    let h = fx.pr_head(".github/workflows/x.yml", "name: x\non: push\njobs: {}\n");
    let base = fx.tip();
    let m = fx.merge(5, &h);
    let meta = [good_meta(&m, 5, &h)];
    let ok = verdict(&h, 1, "success", T_BEFORE);
    // No card.
    let r = run(&fx, &meta, &ledger_of(vec![ok.clone()]), &[], &[]);
    assert!(
        problems(&r).contains("no valid FLYNN card"),
        "{}",
        problems(&r)
    );
    // A good card (valid at merge time).
    let card = fx.card(&base, &h, 72 * 3600);
    let l = ledger_of(vec![ok.clone(), card]);
    assert!(run(&fx, &meta, &l, &[], &[]).findings.is_empty());
    // A card that had expired by merge time.
    let l = ledger_of(vec![ok.clone(), fx.card(&base, &h, 60)]);
    let p = problems(&run(&fx, &meta, &l, &[], &[]));
    assert!(p.contains("expired"), "{p}");
}

#[test]
fn only_cards_with_a_valid_pinned_signature_are_sealed() {
    let fx = fx();
    let h = fx.pr_head(".github/workflows/x.yml", "name: x\non: push\njobs: {}\n");
    let g = Git::work_tree(fx.dir.to_str().unwrap());
    let c = manifest::compute(&g, &fx.root, &h).unwrap();
    let m = Manifest::new(c, T_CARD, 3600, "00112233445566778899aabbccddeeff".into()).unwrap();
    let text = m.to_canonical();
    let line = std::fs::read_to_string(fx.dir.join("locks/allowed_signers")).unwrap();
    let allowed = flynn::signers::AllowedSigners::parse(&line).unwrap();
    let comment =
        |text: &str, sig: &str| json!({ "id": 1, "body": flynn::comment::render(text, sig) });
    let good = fx.key.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
    assert_eq!(
        seal::cards(5, &[comment(&text, &good)], &allowed, &fx.pin).len(),
        1
    );
    // Wrong pin, a signature over other text, wrong namespace, user-presence flag clear,
    // a signer that is not listed, chatter and an empty comment list.
    assert!(
        seal::cards(
            5,
            &[comment(&text, &good)],
            &allowed,
            &format!("SHA256:{}", "A".repeat(43))
        )
        .is_empty()
    );
    let other = fx.key.sign(b"something else", NAMESPACE, 0x21, 1);
    assert!(seal::cards(5, &[comment(&text, &other)], &allowed, &fx.pin).is_empty());
    let ns = fx.key.sign(text.as_bytes(), "grid-miracle", 0x21, 1);
    assert!(seal::cards(5, &[comment(&text, &ns)], &allowed, &fx.pin).is_empty());
    let nup = fx.key.sign(text.as_bytes(), NAMESPACE, 0x00, 1);
    assert!(seal::cards(5, &[comment(&text, &nup)], &allowed, &fx.pin).is_empty());
    let stranger = TestKey::sk(6).sign(text.as_bytes(), NAMESPACE, 0x21, 1);
    assert!(seal::cards(5, &[comment(&text, &stranger)], &allowed, &fx.pin).is_empty());
    assert!(
        seal::cards(
            5,
            &[json!({ "id": 2, "body": "merge-request: abc" })],
            &allowed,
            &fx.pin
        )
        .is_empty()
    );
    assert!(seal::cards(5, &[], &allowed, &fx.pin).is_empty());
}

#[test]
fn a_card_for_a_different_change_does_not_cover_the_merge() {
    let fx = fx();
    let h1 = fx.pr_head(".github/workflows/x.yml", "name: x\non: push\njobs: {}\n");
    let base = fx.tip();
    // A card for h1 sits in the ledger, but the merge is of a different head
    // that changes the workflow differently (same base).
    let card = fx.card(&base, &h1, 72 * 3600);
    let h2 = fx.pr_head(
        ".github/workflows/x.yml",
        "name: evil\non: push\njobs: {}\n",
    );
    let m = fx.merge(5, &h2);
    let l = ledger_of(vec![verdict(&h2, 1, "success", T_BEFORE), card]);
    let p = problems(&run(&fx, &[good_meta(&m, 5, &h2)], &l, &[], &[]));
    assert!(
        p.contains("no valid FLYNN card") || p.contains("no sealed card"),
        "{p}"
    );
}

#[test]
fn allowlist_entries_off_the_chain_are_reported_not_trusted() {
    let fx = fx();
    let r = run(&fx, &[], &[], &[&"9".repeat(40)], &[]);
    assert_eq!(r.stale, vec!["9".repeat(40)]);
    assert!(history::render(&r, &[], 0).contains("warning: allowlist entry"));
}

#[test]
fn merge_subject_parsing_is_strict() {
    let h = "a".repeat(40);
    assert_eq!(
        history::parse_merge_subject(&format!("Merge PR #12 ({h})")),
        Some((12, h.clone()))
    );
    for bad in [
        format!("Merge PR # ({h})"),
        format!("Merge PR #1x ({h})"),
        format!("Merge PR #1 ({})", &h[..39]),
        format!("Merge PR #1 ({h}) tail"),
        format!("merge PR #1 ({h})"),
        format!("Merge PR #1 {h}"),
        format!("Merge PR #+1 ({h})"),
        format!("Merge PR #-1 ({h})"),
    ] {
        assert_eq!(history::parse_merge_subject(&bad), None, "{bad}");
    }
}

#[test]
fn metas_reads_the_commit_list_shape() {
    let m = history::metas(&[
        api_commit("abc", "line one\n\nbody", "a", "b", true, T_MERGE),
        json!({ "no_sha": 1 }),
    ]);
    assert_eq!(m.len(), 1);
    let x = &m["abc"];
    assert_eq!(
        (
            x.subject.as_str(),
            x.author_login.as_str(),
            x.committer_login.as_str()
        ),
        ("line one", "a", "b")
    );
    assert!(x.verified && x.reason == "valid" && x.committed_at == T_MERGE);
}

#[test]
fn seal_ledger_collects_signed_cards_from_the_pr_comments() {
    use flynn_lives::api::Recorded;
    let fx = fx();
    let h = fx.pr_head(".github/workflows/x.yml", "name: x\non: push\njobs: {}\n");
    let card = fx.card(&fx.root, &h, 3600);
    let Payload::Card {
        manifest,
        signature,
        ..
    } = &card
    else {
        unreachable!()
    };
    let body = flynn::comment::render(manifest, signature);
    let run = json!({ "id": 5, "name": "ci-ok", "head_sha": h, "status": "completed", "conclusion": "success",
        "completed_at": T_BEFORE, "details_url": "u", "output": { "title": "t", "summary": "s" },
        "app": { "id": 4242 }, "pull_requests": [{ "number": 5 }] });
    let api = Recorded::default()
        .with("repos/o/r/actions/workflows/judge.yml/runs?event=workflow_run&per_page=100&page=1", 200, json!({ "workflow_runs": [] }))
        .with(&format!("repos/o/r/commits/{h}/check-runs?check_name=ci-ok&app_id=4242&filter=all&per_page=100&page=1"), 200, json!({ "check_runs": [run] }))
        .with("repos/o/r/issues/5/comments?per_page=100&page=1", 200, json!([{ "id": 77, "body": body }, { "id": 78, "body": "thanks" }]));
    let signers = std::fs::read_to_string(fx.dir.join("locks/allowed_signers")).unwrap();
    let heads = [h.clone()];
    let cfg = seal::SealConfig {
        repo: "o/r",
        sailer_app_id: 4242,
        allowed_signers: &signers,
        flynn_key_fp: &fx.pin,
        extra_heads: &heads,
        extra_prs: &[],
        baseline: None,
    };
    let (text, st) = seal::seal_ledger(&api, &cfg, "").unwrap();
    assert_eq!((st.verdicts_added, st.cards_added), (1, 1));
    let recs = ledger::parse(&text).unwrap();
    assert!(matches!(
        &recs[1].body.payload,
        Payload::Card {
            comment_id: 77,
            pr: 5,
            ..
        }
    ));
    // With the wrong pin the card is not sealed (the verdict still is).
    let cfg2 = seal::SealConfig {
        flynn_key_fp: &format!("SHA256:{}", "Z".repeat(43)),
        ..cfg
    };
    let (_, st2) = seal::seal_ledger(&api, &cfg2, "").unwrap();
    assert_eq!((st2.verdicts_added, st2.cards_added), (1, 0));
}

/// The shape of PR #5's merge after D-112: a SAILER merge `m` was main's tip;
/// a hand branch forked before it merged main into itself, and main was
/// fast-forwarded onto that branch. `m` is off main's first-parent chain now,
/// but main still reaches it. Returns (PR head, m, hand commit, hand merge).
fn displaced(fx: &Fx) -> (String, String, String, String) {
    let h = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    let m = fx.merge(5, &h);
    git(&fx.dir, &["checkout", "-q", "-b", "hand", &fx.root]);
    write(&fx.dir, "src/hand.rs", "pub fn hand() {}\n");
    let b = commit(&fx.dir, "hand work");
    git(
        &fx.dir,
        &[
            "merge",
            "--no-ff",
            "-q",
            "-m",
            "Merge main into the hand branch",
            &m,
        ],
    );
    let x = fx.tip();
    git(&fx.dir, &["checkout", "-q", "main"]);
    git(&fx.dir, &["merge", "--ff-only", "-q", "hand"]);
    git(&fx.dir, &["branch", "-q", "-D", "hand"]);
    assert_eq!(fx.tip(), x);
    (h, m, b, x)
}

/// The commit metadata GitHub lists for `displaced`'s commits.
fn displaced_metas(h: &str, m: &str, b: &str, x: &str) -> Vec<Value> {
    vec![
        good_meta(m, 5, h),
        api_commit(h, "pr work", "dev", "dev", false, T_BEFORE),
        api_commit(b, "hand work", "dev", "dev", false, T_MERGE),
        api_commit(
            x,
            "Merge main into the hand branch",
            "dev",
            "dev",
            false,
            T_AFTER,
        ),
    ]
}

/// The activity checks as the `history` command runs them: on the walk's
/// report, with `history::off_chain` for commits off the chain.
fn activity_findings(inp: &Inputs, acts: &[Value], runs: &[Value]) -> Vec<String> {
    let (rep, _) = history::audit(inp, &[]).unwrap();
    let reviewed = rep.reviewed();
    let off = |c: &str| history::off_chain(inp, &rep.covered, c);
    let k = Known {
        chain: &rep.chain,
        sailer_merges: &rep.sailer_merges,
        reviewed: &reviewed,
        off_chain: &off,
        allow: inp.allow,
        sailer_login: SAILER,
    };
    let mut out = activity::check_main(acts, &k);
    out.extend(activity::check_attest(runs, &k));
    out
}

fn pr_merge(id: u64, after: &str) -> Value {
    json!({ "id": id, "activity_type": "pr_merge", "ref": "refs/heads/main",
            "actor": { "login": SAILER }, "after": after, "timestamp": T_MERGE })
}

fn attest_run(id: u64, head: &str) -> Value {
    json!({ "id": id, "head_sha": head, "event": "push" })
}

#[test]
fn a_displaced_sailer_merge_main_still_reaches_passes() {
    let fx = fx();
    let (h, m, b, x) = displaced(&fx);
    let chain = git(&fx.dir, &["rev-list", "--first-parent", "HEAD"]);
    assert!(!chain.contains(&m), "the merge must be off the chain");
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let metas = displaced_metas(&h, &m, &b, &x);
    with_inputs(&fx, &metas, &l, &[&b, &x], |inp| {
        assert_eq!(
            history::off_chain(inp, &BTreeSet::new(), &m),
            Ok(Standing::SailerMerge)
        );
        // SAILER's pr_merge of it and its attested build are accounted for.
        assert_eq!(
            activity_findings(inp, &[pr_merge(1, &m)], &[attest_run(2, &m)]),
            Vec::<String>::new()
        );
    });
}

#[test]
fn a_displaced_sailer_looking_merge_without_a_sealed_verdict_still_fails() {
    let fx = fx();
    let (h, m, b, x) = displaced(&fx);
    let metas = displaced_metas(&h, &m, &b, &x);
    with_inputs(&fx, &metas, &[], &[&b, &x], |inp| {
        assert_eq!(
            history::off_chain(inp, &BTreeSet::new(), &m),
            Ok(Standing::Unaccepted)
        );
        assert_eq!(
            activity_findings(inp, &[pr_merge(1, &m)], &[attest_run(2, &m)]),
            vec![
                format!(
                    "activity 1 (pr_merge on refs/heads/main by \"{SAILER}\" at {T_MERGE}, after {m}): not a SAILER merge"
                ),
                format!(
                    "attest.yml run 2 (push) built {m} which is on main but did not arrive as a SAILER merge"
                ),
            ]
        );
    });
    // GitHub's commit list has no record of it: not accepted either.
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    with_inputs(&fx, &metas[1..], &l, &[&b, &x], |inp| {
        assert_eq!(
            history::off_chain(inp, &BTreeSet::new(), &m),
            Ok(Standing::Unaccepted)
        );
    });
}

#[test]
fn a_non_sailer_commit_main_reaches_still_fails_unless_reviewed() {
    let fx = fx();
    let (h, m, b, x) = displaced(&fx);
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let metas = displaced_metas(&h, &m, &b, &x);
    with_inputs(&fx, &metas, &l, &[&b, &x], |inp| {
        assert_eq!(
            history::off_chain(inp, &BTreeSet::new(), &h),
            Ok(Standing::Unaccepted)
        );
        assert_eq!(
            activity_findings(inp, &[pr_merge(1, &h)], &[attest_run(2, &h)]),
            vec![
                format!(
                    "activity 1 (pr_merge on refs/heads/main by \"{SAILER}\" at {T_MERGE}, after {h}): not a SAILER merge"
                ),
                format!(
                    "attest.yml run 2 (push) built {h} which is on main but did not arrive as a SAILER merge"
                ),
            ]
        );
        // Covered by a valid override card: reviewed.
        let covered: BTreeSet<String> = [h.clone()].into();
        assert_eq!(
            history::off_chain(inp, &covered, &h),
            Ok(Standing::Reviewed)
        );
    });
    // Allowlisted by commit: reviewed, and not reported as stale.
    with_inputs(&fx, &metas, &l, &[&b, &x, &h], |inp| {
        assert_eq!(
            history::off_chain(inp, &BTreeSet::new(), &h),
            Ok(Standing::Reviewed)
        );
        assert_eq!(
            activity_findings(inp, &[pr_merge(1, &h)], &[attest_run(2, &h)]),
            Vec::<String>::new()
        );
        assert_eq!(
            history::audit(inp, &[]).unwrap().0.stale,
            Vec::<String>::new()
        );
    });
}

#[test]
fn a_force_pushed_away_commit_fails_whatever_the_allowlist_says() {
    let fx = fx();
    let (h, m, b, x) = displaced(&fx);
    // Pushed, then force-pushed away: the object is still in the clone (a
    // branch keeps it), but main does not reach it.
    git(&fx.dir, &["checkout", "-q", "-b", "gone", &m]);
    write(&fx.dir, "src/gone.rs", "pub fn gone() {}\n");
    let g = commit(&fx.dir, "pushed, then removed");
    git(&fx.dir, &["checkout", "-q", "main"]);
    let mut metas = displaced_metas(&h, &m, &b, &x);
    metas.push(api_commit(
        &g,
        "pushed, then removed",
        "dev",
        "dev",
        false,
        T_MERGE,
    ));
    let l = ledger_of(vec![verdict(&h, 1, "success", T_BEFORE)]);
    let unknown = "e".repeat(40);
    let short = h[..12].to_string();
    with_inputs(&fx, &metas, &l, &[&b, &x, &g, &h], |inp| {
        let covered: BTreeSet<String> = [g.clone()].into();
        // Allowlisted and covered by a card, still gone; so is a commit the
        // clone does not have, and an abbreviated id of a reached commit.
        assert_eq!(history::off_chain(inp, &covered, &g), Ok(Standing::Gone));
        assert_eq!(
            history::off_chain(inp, &covered, &unknown),
            Ok(Standing::Gone)
        );
        assert_eq!(
            history::off_chain(inp, &covered, &short),
            Ok(Standing::Gone)
        );
        assert_eq!(
            activity_findings(inp, &[pr_merge(1, &g)], &[attest_run(2, &g)]),
            vec![
                format!(
                    "activity 1 (pr_merge on refs/heads/main by \"{SAILER}\" at {T_MERGE}, after {g}): main pointed at a commit that is not on its first-parent chain now (pushed, then removed)"
                ),
                format!(
                    "attest.yml run 2 (push) built {g} which is not on main's first-parent chain"
                ),
            ]
        );
        // Its allowlist entry is stale; the reached one (h) is not.
        assert_eq!(history::audit(inp, &[]).unwrap().0.stale, vec![g.clone()]);
    });
}

#[test]
fn the_report_keeps_every_commit_an_override_card_covers() {
    let fx = fx();
    write(&fx.dir, "locks/new.lock", "x\n");
    let d = commit(&fx.dir, "break-glass push");
    let Payload::Card {
        manifest,
        signature,
        ..
    } = fx.card(&fx.root, &d, 3600)
    else {
        unreachable!()
    };
    write(
        &fx.dir,
        "locks/overrides/one.card",
        &flynn::comment::render(&manifest, &signature),
    );
    let o = commit(&fx.dir, "record the override card");
    let metas = [
        api_commit(&d, "break-glass push", "dev", "dev", false, T_MERGE),
        api_commit(&o, "record the override card", "dev", "dev", false, T_MERGE),
    ];
    let overrides = history::load_overrides(&Repo::open(fx.dir.to_str().unwrap()), &o).unwrap();
    let r = run(&fx, &metas, &[], &[&o], &overrides);
    assert_eq!(r.covered, [d.clone()].into());
    assert_eq!(run(&fx, &metas, &[], &[&o], &[]).covered, BTreeSet::new());
}

impl Fx {
    /// A signed override card for `base..head`, in comment format.
    fn override_card(&self, base: &str, head: &str) -> String {
        let Payload::Card {
            manifest,
            signature,
            ..
        } = self.card(base, head, 3600)
        else {
            unreachable!()
        };
        flynn::comment::render(&manifest, &signature)
    }
}

fn audit_with_notes(
    fx: &Fx,
    items: &[Value],
    ledger: &[Record],
    allow_extra: &[&str],
    overrides: &[(String, String)],
) -> (history::Report, Vec<String>) {
    with_inputs(fx, items, ledger, allow_extra, |inp| {
        history::audit(inp, overrides).unwrap()
    })
}

fn not_accepted(path: &str, base: &str) -> String {
    format!(
        "override card {path} ignored: its base {base} is not accepted history (allowlisted, a SAILER merge on main, or the head of a card that counts)"
    )
}

/// The review's attack: a hand merge H of main's tip T and a side commit S
/// that adds X. A card for S..H shows only T's side, so X is never in it;
/// such a card must not cover H. A card from T (accepted) shows X and does.
#[test]
fn an_override_card_from_a_base_main_never_accepted_covers_nothing() {
    let fx = fx();
    write(&fx.dir, "locks/t.lock", "t\n");
    let t = commit(&fx.dir, "main tip, pushed");
    git(&fx.dir, &["checkout", "-q", "-b", "side", &fx.root]);
    write(&fx.dir, "locks/x.lock", "smuggled\n");
    let s = commit(&fx.dir, "side adds X");
    git(&fx.dir, &["checkout", "-q", "main"]);
    git(&fx.dir, &["merge", "--no-ff", "-q", "-m", "hand merge", &s]);
    let h = fx.tip();
    let metas = [
        api_commit(&t, "main tip, pushed", "dev", "dev", false, T_BEFORE),
        api_commit(&s, "side adds X", "dev", "dev", false, T_BEFORE),
        api_commit(&h, "hand merge", "dev", "dev", false, T_MERGE),
    ];
    let bad = fx.override_card(&s, &h);
    let good = fx.override_card(&t, &h);
    assert!(!bad.contains("locks/x.lock") && good.contains("locks/x.lock"));
    let (r, notes) = audit_with_notes(
        &fx,
        &metas,
        &[],
        &[&t],
        &[("locks/overrides/bad.card".into(), bad)],
    );
    assert_eq!(notes, vec![not_accepted("locks/overrides/bad.card", &s)]);
    assert_eq!(r.covered, BTreeSet::new());
    assert_eq!(r.overridden, Vec::<String>::new());
    assert_eq!(
        r.findings
            .iter()
            .map(|f| (f.commit.clone(), f.problems.clone()))
            .collect::<Vec<_>>(),
        vec![(
            h.clone(),
            vec!["not a SAILER merge: the subject is not `Merge PR #N (<head sha>)`".to_string()]
        )]
    );
    let (r, notes) = audit_with_notes(
        &fx,
        &metas,
        &[],
        &[&t],
        &[("locks/overrides/good.card".into(), good)],
    );
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(r.covered, [h.clone()].into());
    assert_eq!(r.overridden, vec![h.clone()]);
    assert!(r.findings.is_empty());
}

/// Three break-glass pushes after a SAILER merge, one card each, chained
/// like PR #6 -> PR #8 -> PR #7 core.
struct Chain {
    /// The merge m, then p1, p2, p3.
    c: Vec<String>,
    /// Cards m..p1, p1..p2, p2..p3.
    cards: Vec<String>,
    metas: Vec<Value>,
    l: Vec<Record>,
}

fn three_cards(fx: &Fx) -> Chain {
    let h0 = fx.pr_head("src/lib.rs", "pub fn b() {}\n");
    let m = fx.merge(5, &h0);
    let mut ps = Vec::new();
    for f in ["a", "b", "c"] {
        write(&fx.dir, &format!("locks/{f}.lock"), "x\n");
        ps.push(commit(&fx.dir, &format!("break-glass {f}")));
    }
    let cards = vec![
        fx.override_card(&m, &ps[0]),
        fx.override_card(&ps[0], &ps[1]),
        fx.override_card(&ps[1], &ps[2]),
    ];
    let mut metas = vec![good_meta(&m, 5, &h0)];
    for (p, f) in ps.iter().zip(["a", "b", "c"]) {
        metas.push(api_commit(
            p,
            &format!("break-glass {f}"),
            "dev",
            "dev",
            false,
            T_AFTER,
        ));
    }
    let l = ledger_of(vec![verdict(&h0, 1, "success", T_BEFORE)]);
    let mut c = vec![m];
    c.extend(ps);
    Chain { c, cards, metas, l }
}

#[test]
fn chained_override_cards_count_in_any_order() {
    let fx = fx();
    let Chain { c, cards, metas, l } = three_cards(&fx);
    // Newest first: each card counts once the one before it does.
    let o: Vec<(String, String)> = cards
        .iter()
        .enumerate()
        .rev()
        .map(|(i, t)| (format!("locks/overrides/{i}.card"), t.clone()))
        .collect();
    let (r, notes) = audit_with_notes(&fx, &metas, &l, &[], &o);
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(r.sailer_merges, [c[0].clone()].into());
    assert_eq!(r.overridden, c[1..].to_vec());
    assert_eq!(r.covered, c[1..].iter().cloned().collect());
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[test]
fn a_card_chain_with_a_missing_or_inner_link_fails_closed() {
    let fx = fx();
    let Chain { c, cards, metas, l } = three_cards(&fx);
    let flagged = |r: &history::Report| -> Vec<String> {
        r.findings.iter().map(|f| f.commit.clone()).collect()
    };
    // The first card is missing: the two after it never count.
    let o = vec![
        ("locks/overrides/1.card".to_string(), cards[1].clone()),
        ("locks/overrides/2.card".to_string(), cards[2].clone()),
    ];
    let (r, notes) = audit_with_notes(&fx, &metas, &l, &[], &o);
    assert_eq!(
        notes,
        vec![
            not_accepted("locks/overrides/1.card", &c[1]),
            not_accepted("locks/overrides/2.card", &c[2]),
        ]
    );
    assert_eq!(r.covered, BTreeSet::new());
    assert_eq!(flagged(&r), c[1..].to_vec());
    // A card from a commit inside another card's range (not its head) does
    // not count: that commit's tree was never shown whole.
    let o = vec![
        (
            "locks/overrides/wide.card".to_string(),
            fx.override_card(&c[0], &c[2]),
        ),
        (
            "locks/overrides/inner.card".to_string(),
            fx.override_card(&c[1], &c[3]),
        ),
    ];
    let (r, notes) = audit_with_notes(&fx, &metas, &l, &[], &o);
    assert_eq!(
        notes,
        vec![not_accepted("locks/overrides/inner.card", &c[1])]
    );
    assert_eq!(r.overridden, c[1..3].to_vec());
    assert_eq!(flagged(&r), vec![c[3].clone()]);
    // An allowlisted base counts like a SAILER merge.
    let o = vec![("locks/overrides/2.card".to_string(), cards[2].clone())];
    let (r, notes) = audit_with_notes(&fx, &metas, &l, &[&c[2]], &o);
    assert_eq!(notes, Vec::<String>::new());
    assert_eq!(r.overridden, vec![c[3].clone()]);
    assert_eq!(flagged(&r), vec![c[1].clone()]);
}

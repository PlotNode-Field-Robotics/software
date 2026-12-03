//! `flynn-guard/2`: fingerprint cards and waiver cards (owner decisions
//! 2026-12-03 card-fingerprint, waiver-cards, waiver-format,
//! waiver-lifetime, d087-automatic). Synthetic repositories and keys only,
//! plus the real `flynn-guard/1` cards already in the repository.

use flynn::approval::{card::check_legacy_card, phrase};
use flynn::checks::{self, State, Table};
use flynn::git::Git;
use flynn::manifest::{self, Approval, Manifest, NAMESPACE, Waive};
use flynn::signers::AllowedSigners;
use flynn::{card, comment, util};
use flynn_testkit::{TestKey, git, tempdir};
use std::path::{Path, PathBuf};

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const NONCE: &str = "00112233445566778899aabbccddeeff";

fn write(dir: &Path, p: &str, s: &str) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn commit(d: &Path, msg: &str) -> String {
    git(d, &["add", "-A"]);
    git(d, &["commit", "-q", "-m", msg]);
    git(d, &["rev-parse", "HEAD"])
}

fn g(d: &Path) -> Git {
    Git::work_tree(d.to_str().unwrap())
}

/// A repository with a protected list, a lock, code and (if `table`) the
/// check table at `base`.
fn repo(table: Option<&Table>) -> (PathBuf, String) {
    let d = tempdir("waiver");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", "locks/\ntools/\n");
    write(&d, "locks/actions.lock", "a/b@1 v1\n");
    write(&d, "tools/x.sh", "echo x\n");
    write(&d, "src/lib.rs", "pub fn f() {}\n");
    if let Some(t) = table {
        write(&d, checks::PATH, &t.render());
    }
    let base = commit(&d, "base");
    (d, base)
}

fn allowed(k: &TestKey) -> AllowedSigners {
    AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
        k.pub_line("")
    ))
    .unwrap()
}

fn fp(k: &TestKey) -> String {
    allowed(k).signers[0].key.fingerprint()
}

fn digest(t: &Table) -> String {
    checks::digest(t.render().as_bytes())
}

fn waive(t: &Table, ids: &[&str]) -> Waive {
    Waive {
        checks: digest(t),
        ids: ids.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn real_v1_cards_keep_their_exact_text_and_signature() {
    let pr6 = include_str!("../../../locks/overrides/pr6-a769a07.card");
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/selftest");
    let comments: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fx.join("comments.json")).unwrap()).unwrap();
    let selftest = comments[0]["body"].as_str().unwrap().to_string();
    let main_signers =
        AllowedSigners::parse(include_str!("../../../locks/allowed_signers")).unwrap();
    let fx_signers =
        AllowedSigners::parse(&std::fs::read_to_string(fx.join("locks/allowed_signers")).unwrap())
            .unwrap();
    for (body, signers) in [(pr6, &main_signers), (selftest.as_str(), &fx_signers)] {
        let (text, sig) = comment::parse(body).unwrap();
        let m = Manifest::parse(&text).unwrap();
        assert_eq!(m.to_canonical(), text, "a /1 text serializes byte for byte");
        assert_eq!(m.format, manifest::FORMAT);
        assert!(m.change.is_none() && m.waive.is_none());
        assert_eq!(m.file_count(), m.files.len());
        assert!(m.file_count() > 0);
        // The signed bytes are still exactly these.
        assert!(signers.verify(text.as_bytes(), &sig, NAMESPACE).is_ok());
        // The same change as one fingerprint: a small, fixed-size card.
        let v2 =
            Manifest::new_v2(m.computed(), None, m.created_unix(), 3600, NONCE.into()).unwrap();
        let t2 = v2.to_canonical();
        assert!(t2.len() < 1000, "{}", t2.len());
        assert_eq!(v2.file_count(), m.files.len());
        assert!(comment::fits(&comment::render(&t2, &sig)));
        assert!(manifest::mismatches(&v2, &m.computed()).is_empty());
    }
    // PR #6's /1 card does not fit a GitHub comment even packed-free.
    assert!(pr6.len() > 65_536);
}

#[test]
fn check_card_accepts_a_v2_card_for_the_exact_change_only() {
    let (d, base) = repo(None);
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\n");
    std::fs::remove_file(d.join("tools/x.sh")).unwrap();
    let head = commit(&d, "change");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new_v2(c.clone(), None, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = m.to_canonical();
    let k = TestKey::sk(5);
    let sig = k.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
    let ok = flynn::check_card(&text, &sig, &allowed(&k), &fp(&k), &c, T0 + 10).unwrap();
    assert_eq!(ok.manifest.format, manifest::FORMAT_V2);
    assert_eq!(ok.manifest.file_count(), 2);
    // The same head with other content (a fresh repo state).
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@3 v3\n");
    let head2 = commit(&d, "other");
    let c2 = manifest::compute(&g(&d), &base, &head2).unwrap();
    let e = flynn::check_card(&text, &sig, &allowed(&k), &fp(&k), &c2, T0 + 10).unwrap_err();
    assert!(e.iter().any(|x| x.starts_with("head:")), "{e:?}");
    assert!(
        e.iter().any(|x| x.starts_with("change fingerprint:")),
        "{e:?}"
    );
    let mut c3 = c.clone();
    c3.files[0].new = util::sha256_tag(b"swapped");
    let e = flynn::check_card(&text, &sig, &allowed(&k), &fp(&k), &c3, T0 + 10).unwrap_err();
    assert_eq!(
        e,
        vec![
            "change fingerprint: a changed protected file, its mode or a weakening reason differs from the card"
        ]
    );
    // Wrong key.
    let other = TestKey::sk(6);
    let e = flynn::check_card(&text, &sig, &allowed(&other), &fp(&other), &c, T0 + 10).unwrap_err();
    assert!(e[0].starts_with("signature:"), "{e:?}");
    // The judge's legacy path refuses /2 until it takes up the waiver rules.
    let body = comment::render(&text, &sig);
    assert_eq!(
        check_legacy_card(&body, &allowed(&k), &fp(&k), &c, T0 + 10).unwrap_err(),
        vec!["flynn-guard/2 cards are not accepted by guard-check yet"]
    );
    let v1 = Manifest::new(c.clone(), T0, 3600, NONCE.into())
        .unwrap()
        .to_canonical();
    let s1 = k.sign(v1.as_bytes(), NAMESPACE, 0x21, 2);
    let a = check_legacy_card(
        &comment::render(&v1, &s1),
        &allowed(&k),
        &fp(&k),
        &c,
        T0 + 10,
    )
    .unwrap();
    assert_eq!((a.format, a.files), (manifest::FORMAT, 2));
}

#[test]
fn check_waiver_card_binds_the_table_and_needs_a_waive_block() {
    let t = Table::initial();
    let (d, base) = repo(Some(&t));
    write(&d, "src/lib.rs", "pub fn g() {}\n");
    let head = commit(&d, "unprotected");
    assert_eq!(
        manifest::compute(&g(&d), &base, &head).unwrap_err(),
        manifest::NOTHING_PROTECTED
    );
    let c0 = manifest::compute_any(&g(&d), &base, &head).unwrap();
    assert!(c0.files.is_empty() && !c0.weakening && c0.approval == Approval::Guard);
    assert_eq!(
        (c0.base.as_str(), c0.head.as_str()),
        (base.as_str(), head.as_str())
    );
    assert_eq!(
        c0.policy,
        util::sha256_tag(b"locks/\ntools/\n"),
        "the policy at base"
    );
    // Every other error of compute stays an error.
    let e = manifest::compute_any(&g(&d), &head, &base).unwrap_err();
    assert!(e.contains("is not an ancestor"), "{e}");
    assert!(manifest::compute_any(&g(&d), "nope", &head).is_err());
    let m = Manifest::new_v2(
        c0.clone(),
        Some(waive(&t, &["zoo-diff"])),
        T0,
        manifest::WAIVER_DEFAULT_TTL,
        NONCE.into(),
    )
    .unwrap();
    let text = m.to_canonical();
    let k = TestKey::sk(9);
    let sig = k.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
    let (a, f) = (allowed(&k), fp(&k));
    let ok = flynn::check_waiver_card(&text, &sig, &a, &f, &c0, &digest(&t), T0 + 10).unwrap();
    assert_eq!(ok.manifest.waive.unwrap().ids, vec!["zoo-diff"]);
    // check_card does not look at the waive block.
    assert!(flynn::check_card(&text, &sig, &a, &f, &c0, T0 + 10).is_ok());
    // Another table in force.
    let mut t2 = t.clone();
    t2.waivers = State::Enforce;
    let e = flynn::check_waiver_card(&text, &sig, &a, &f, &c0, &digest(&t2), T0 + 10).unwrap_err();
    assert_eq!(
        e,
        vec![format!(
            "the card was made for check table {}, but locks/checks.toml in force is {}",
            digest(&t),
            digest(&t2)
        )]
    );
    // Expired after 24 h, and every reason together.
    let e = flynn::check_waiver_card(&text, &sig, &a, &f, &c0, &digest(&t), T0 + 24 * 3600)
        .unwrap_err();
    assert_eq!(e, vec!["card expired at 2026-12-02T10:00:00Z"]);
    let e = flynn::check_waiver_card(&text, "x", &a, &f, &c0, &digest(&t2), T0 + 10).unwrap_err();
    assert_eq!(e.len(), 2, "{e:?}");
    assert!(e[0].starts_with("signature:") && e[1].starts_with("the card was made"));
    // A card that waives nothing is not a waiver card.
    let (d2, base2) = repo(Some(&t));
    write(&d2, "tools/x.sh", "echo y\n");
    let head2 = commit(&d2, "protected");
    let c = manifest::compute(&g(&d2), &base2, &head2).unwrap();
    let plain = Manifest::new_v2(c.clone(), None, T0, 3600, NONCE.into())
        .unwrap()
        .to_canonical();
    let ps = k.sign(plain.as_bytes(), NAMESPACE, 0x21, 2);
    assert_eq!(
        flynn::check_waiver_card(&plain, &ps, &a, &f, &c, &digest(&t), T0 + 10).unwrap_err(),
        vec!["the card waives no checks"]
    );
    // A card for a protected change that also waives: both checks pass.
    let both = Manifest::new_v2(
        c.clone(),
        Some(waive(&t, &["tests"])),
        T0,
        3600,
        NONCE.into(),
    )
    .unwrap()
    .to_canonical();
    let bs = k.sign(both.as_bytes(), NAMESPACE, 0x21, 3);
    assert!(flynn::check_waiver_card(&both, &bs, &a, &f, &c, &digest(&t), T0 + 10).is_ok());
    // A waiver-only card never covers a protected change.
    let e = flynn::check_card(&text, &sig, &a, &f, &c, T0 + 10).unwrap_err();
    assert!(
        e.iter().any(|x| x == "files: card has 0, repo has 1"),
        "{e:?}"
    );
    // Garbage text: only check_card's reason.
    assert_eq!(
        flynn::check_waiver_card("{}", &sig, &a, &f, &c0, &digest(&t), T0).unwrap_err()[0]
            .split(':')
            .next(),
        Some("not a guard manifest")
    );
}

#[test]
fn waiver_phrase_marks_waiver_cards() {
    let t = Table::initial();
    let c0 = manifest::Computed {
        base: "0".repeat(40),
        head: "1".repeat(40),
        approval: Approval::Guard,
        policy: util::sha256_tag(b"p"),
        weakening: false,
        weakening_reasons: vec![],
        files: vec![],
    };
    let w = Manifest::new_v2(c0, Some(waive(&t, &["tests"])), T0, 3600, NONCE.into())
        .unwrap()
        .to_canonical();
    let p = phrase::phrase_for(&w);
    assert_eq!(p, format!("WAIVE {}", phrase::code_phrase(w.as_bytes())));
    assert_eq!(p, phrase::waiver_phrase(w.as_bytes()));
    assert_eq!(p.split(' ').count(), 4);
    assert_eq!(phrase::WAIVE_MARK, "WAIVE");
    for other in ["not a manifest", "{}"] {
        assert_eq!(
            phrase::phrase_for(other),
            phrase::code_phrase(other.as_bytes())
        );
    }
    let (d, base) = repo(None);
    write(&d, "tools/x.sh", "echo y\n");
    let head = commit(&d, "x");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    for text in [
        Manifest::new(c.clone(), T0, 3600, NONCE.into())
            .unwrap()
            .to_canonical(),
        Manifest::new_v2(c, None, T0, 3600, NONCE.into())
            .unwrap()
            .to_canonical(),
    ] {
        assert_eq!(
            phrase::phrase_for(&text),
            phrase::code_phrase(text.as_bytes())
        );
    }
}

#[test]
fn waive_box_is_exact() {
    let w = Waive {
        checks: util::sha256_tag(b"t"),
        ids: vec!["tests".into(), "zoo-diff".into()],
    };
    let head = "0123456789abcdef0123456789abcdef01234567";
    let width = 111;
    let pad = |s: &str| format!("| {s:<width$} |");
    let rule = format!("+{}+", "-".repeat(width + 2));
    let mut want = vec![
        rule.clone(),
        pad("THIS CARD WAIVES CHECKS"),
        pad("The judge passes these checks for head 0123456789ab even when they fail:"),
        pad("  tests          the workspace tests"),
        pad("  zoo-diff       the RINZLER zoo-diff marker for this head"),
        pad(&format!(
            "check table {} (locks/checks.toml at base)",
            w.checks
        )),
        pad("Waivers are in shadow on main: the judge only reports them."),
        rule,
    ];
    assert_eq!(card::waive_box(&w, head, true), want);
    want.remove(6);
    assert_eq!(card::waive_box(&w, head, false), want);
    assert!(want.iter().all(|l| l.chars().count() == width + 4));
    // An id outside the vocabulary (a hand-made manifest) is named as such.
    let odd = Waive {
        checks: "c".into(),
        ids: vec!["x".into()],
    };
    let b = card::waive_box(&odd, "short", false);
    assert_eq!(
        b[3],
        "|   x              (unknown check)                                  |"
    );
    assert_eq!(
        b[2],
        "| The judge passes these checks for head short even when they fail: |"
    );
}

fn waiver_card(table_in_repo: Option<&Table>, card_table: &Table) -> (String, Manifest) {
    let (d, base) = repo(table_in_repo);
    write(&d, "src/lib.rs", "pub fn g() {}\n");
    let head = commit(&d, "unprotected");
    let c0 = manifest::compute_any(&g(&d), &base, &head).unwrap();
    let m = Manifest::new_v2(
        c0,
        Some(waive(card_table, &["tests", "zoo-diff"])),
        T0,
        3600,
        NONCE.into(),
    )
    .unwrap();
    let p = phrase::phrase_for(&m.to_canonical());
    (card::render_with(&m, &g(&d), Some(7), Some(&p)), m)
}

#[test]
fn card_for_a_waiver_shows_the_box_the_table_and_the_summary() {
    let t = Table::initial();
    let (out, m) = waiver_card(Some(&t), &t);
    let lines: Vec<&str> = out.lines().collect();
    let b = card::waive_box(m.waive.as_ref().unwrap(), &m.head, true);
    assert_eq!(lines[0], "FLYNN KEY GUARD CARD");
    assert_eq!(
        &lines[2..2 + b.len()],
        b.iter().map(String::as_str).collect::<Vec<_>>()
    );
    for want in [
        "  check   MATCHES this repository",
        card::D087_LINE,
        "  none (this card only waives checks)",
        "  waives       tests, zoo-diff",
        "WEAKENING: no (only append-only additions to ratchet locks).",
        "  weakening    no",
    ] {
        assert!(lines.contains(&want), "missing {want:?} in:\n{out}");
    }
    assert!(out.contains("  code phrase  WAIVE "), "{out}");
    assert_eq!(lines.last(), Some(&card::VERDICT_OK));
    // waives sits right after the files line in SUMMARY.
    let i = lines
        .iter()
        .position(|l| *l == "  files        0 protected file(s)")
        .unwrap();
    assert_eq!(lines[i + 1], "  waives       tests, zoo-diff");

    // Waivers enforced on main: no shadow line.
    let mut te = t.clone();
    te.waivers = State::Enforce;
    let (out, _) = waiver_card(Some(&te), &te);
    assert!(!out.contains("Waivers are in shadow"), "{out}");
    assert!(out.trim_end().ends_with(card::VERDICT_OK));

    // The card names another table than the one at base.
    let (out, _) = waiver_card(Some(&t), &te);
    assert!(out.contains("DOES NOT MATCH"), "{out}");
    assert!(
        out.contains(&format!(
            "          - waiver: the card's check table is not locks/checks.toml at base ({})",
            digest(&t)
        )),
        "{out}"
    );
    assert!(out.trim_end().ends_with(card::VERDICT_NO));
    assert!(!out.contains("Waivers are in shadow"));

    // No table at base.
    let (out, _) = waiver_card(None, &t);
    assert!(
        out.contains("          - waiver: locks/checks.toml does not exist at "),
        "{out}"
    );
    assert!(out.trim_end().ends_with(card::VERDICT_NO));
}

#[test]
fn card_for_a_plain_v2_card_lists_every_file_and_has_no_box() {
    let (d, base) = repo(None);
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\n");
    write(&d, "tools/x.sh", "echo y\n");
    let head = commit(&d, "change");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new_v2(c, None, T0, 3600, NONCE.into()).unwrap();
    let out = card::render(&m, &g(&d), Some(3));
    assert!(!out.contains("WAIVES") && !out.contains("waives "), "{out}");
    assert!(!out.contains("only waives checks"), "{out}");
    let digest_lock = util::sha256_tag(b"a/b@1 v1\nc/d@2 v2\n");
    for want in [
        "  check   MATCHES this repository".to_string(),
        format!("  locks/actions.lock  (mode 100644  {digest_lock})"),
        "  files        2 protected file(s)".to_string(),
        card::D087_LINE.to_string(),
    ] {
        assert!(
            out.lines().any(|l| l == want),
            "missing {want:?} in:\n{out}"
        );
    }
    // Not computable from git: the fingerprint the manifest claims.
    let mut lost = m.clone();
    lost.base = "f".repeat(40);
    let out = card::render(&lost, &g(&d), None);
    let fpline = format!(
        "  2 file(s), fingerprint {}",
        m.change.as_ref().unwrap().fingerprint
    );
    assert!(out.lines().any(|l| l == fpline), "{out}");
    assert!(out.trim_end().ends_with(card::VERDICT_NO));
}

fn bin(args: &[&str], dir: &Path) -> (bool, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_flynn"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// An origin repository: main at `base` plus one commit, and PR #7 with
/// `files` changed.
fn origin(table: Option<&Table>, files: &[(&str, &str)]) -> (PathBuf, String) {
    let (d, base) = repo(table);
    git(&d, &["checkout", "-q", "-b", "pr"]);
    for (p, t) in files {
        write(&d, p, t);
    }
    let head = commit(&d, "pr");
    git(&d, &["update-ref", "refs/pull/7/head", &head]);
    git(&d, &["checkout", "-q", "-"]);
    write(&d, "README", "main moves\n");
    commit(&d, "main moves");
    (d, base)
}

#[test]
fn cli_approve_waive() {
    let t = Table::initial();
    let (o, base) = origin(Some(&t), &[("src/lib.rs", "pub fn g() {}\n")]);
    let remote = o.to_str().unwrap();
    let cwd = tempdir("approve-waive");
    let (ok, out, err) = bin(
        &["approve", "7", "--remote", remote, "--waive", "zoo-diff"],
        &cwd,
    );
    assert!(ok, "{err}");
    for want in [
        "THIS CARD WAIVES CHECKS",
        "  waives       zoo-diff",
        "  code phrase  WAIVE ",
        "MATCHES this repository",
    ] {
        assert!(out.contains(want), "missing {want:?} in:\n{out}");
    }
    let text = std::fs::read_to_string(cwd.join("flynn-pr-7.json")).unwrap();
    let m = Manifest::parse(&text).unwrap();
    assert_eq!(m.format, manifest::FORMAT_V2);
    assert_eq!(m.base, base);
    let w = m.waive.as_ref().unwrap();
    assert_eq!(
        (w.checks.as_str(), w.ids.clone()),
        (digest(&t).as_str(), vec!["zoo-diff".to_string()])
    );
    assert_eq!(m.expires_unix() - m.created_unix(), 24 * 3600);
    // `flynn phrase` prints the same WAIVE phrase.
    let (ok, p, _) = bin(&["phrase", "flynn-pr-7.json"], &cwd);
    assert!(ok);
    assert_eq!(p.trim_end(), phrase::phrase_for(&text));
    // Lifetime: up to 72 h.
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            remote,
            "--waive",
            "tests",
            "--expires-hours",
            "72",
            "--out",
            "w72.json",
        ],
        &cwd,
    );
    assert!(ok, "{err}");
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            remote,
            "--waive",
            "tests",
            "--expires-hours",
            "73",
        ],
        &cwd,
    );
    assert!(
        !ok && err.contains("--expires-hours must be 1..=72"),
        "{err}"
    );
    // Unknown, never-waivable, or with another format: refused.
    for (args, want) in [
        (&["--waive", "privacy"][..], "privacy is never waivable"),
        (&["--waive", "fast-path"], "unknown check \"fast-path\""),
        (
            &["--waive", "tests", "--format", "flynn-guard/1"],
            "--waive needs --format flynn-guard/2",
        ),
    ] {
        let mut a = vec!["approve", "7", "--remote", remote];
        a.extend_from_slice(args);
        let (ok, _, err) = bin(&a, &cwd);
        assert!(!ok && err.contains(want), "{args:?}: {err}");
    }
    // A plain /2 card needs a protected change.
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            remote,
            "--format",
            "flynn-guard/2",
        ],
        &cwd,
    );
    assert!(!ok && err.contains("no protected path changes"), "{err}");
    // No table on main yet: waivers cannot be made.
    let (o2, _) = origin(None, &[("src/lib.rs", "pub fn g() {}\n")]);
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            o2.to_str().unwrap(),
            "--waive",
            "tests",
        ],
        &cwd,
    );
    assert!(
        !ok && err.contains("cannot waive checks: locks/checks.toml does not exist at"),
        "{err}"
    );
}

#[test]
fn cli_approve_plain_v2_card() {
    let (o, _) = origin(None, &[("tools/x.sh", "echo y\n")]);
    let cwd = tempdir("approve-v2");
    let (ok, out, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            o.to_str().unwrap(),
            "--format",
            "flynn-guard/2",
        ],
        &cwd,
    );
    assert!(ok, "{err}");
    assert!(
        !out.contains("WAIVES") && out.contains("  tools/x.sh  (mode 100644"),
        "{out}"
    );
    let m =
        Manifest::parse(&std::fs::read_to_string(cwd.join("flynn-pr-7.json")).unwrap()).unwrap();
    assert_eq!(
        (m.format.as_str(), m.file_count()),
        (manifest::FORMAT_V2, 1)
    );
    assert!(m.waive.is_none());
    assert_eq!(m.expires_unix() - m.created_unix(), manifest::DEFAULT_TTL);
    // `flynn verify` names the waived checks of a waiver card.
    let t = Table::initial();
    let (o2, _) = origin(Some(&t), &[("src/lib.rs", "pub fn g() {}\n")]);
    let (ok, _, err) = bin(
        &[
            "approve",
            "7",
            "--remote",
            o2.to_str().unwrap(),
            "--waive",
            "tests,lint",
            "--out",
            "w.json",
        ],
        &cwd,
    );
    assert!(ok, "{err}");
    let text = std::fs::read_to_string(cwd.join("w.json")).unwrap();
    let k = TestKey::sk(3);
    std::fs::write(
        cwd.join("w.json.sig"),
        k.sign(text.as_bytes(), NAMESPACE, 0x21, 1),
    )
    .unwrap();
    std::fs::write(
        cwd.join("signers"),
        format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line("")
        ),
    )
    .unwrap();
    let (ok, out, err) = bin(
        &[
            "verify",
            "--allowed-signers",
            "signers",
            "w.json",
            "w.json.sig",
        ],
        &cwd,
    );
    assert!(ok, "{err}");
    assert!(out.contains("\n  waives: lint, tests\n"), "{out}");
    // And `flynn comment` takes a /2 card.
    let (ok, out, err) = bin(&["comment", "w.json", "w.json.sig"], &cwd);
    assert!(ok, "{err}");
    assert_eq!(comment::parse(&out).unwrap().0, text);
}

#[test]
fn a_checks_table_change_is_weakening_unless_it_only_enforces() {
    let t = Table::initial();
    let (d, base) = repo(Some(&t));
    let mut enforce = t.clone();
    enforce.waivers = State::Enforce;
    write(&d, checks::PATH, &enforce.render());
    let h1 = commit(&d, "enforce waivers");
    let c = manifest::compute(&g(&d), &base, &h1).unwrap();
    assert!(!c.weakening, "{:?}", c.weakening_reasons);
    assert_eq!(c.files[0].path, checks::PATH);
    let mut shadow = enforce.clone();
    shadow.states[0].1 = State::Shadow;
    shadow.waivers = State::Shadow;
    write(&d, checks::PATH, &shadow.render());
    let h2 = commit(&d, "shadow tests");
    let c = manifest::compute(&g(&d), &h1, &h2).unwrap();
    assert_eq!(
        c.weakening_reasons,
        vec!["locks/checks.toml: moves waivers to shadow; moves tests to shadow"]
    );
    // A table that no longer parses.
    write(&d, checks::PATH, "format = \"checks/1\"\n");
    let h3 = commit(&d, "broken");
    let c = manifest::compute(&g(&d), &h2, &h3).unwrap();
    assert!(
        c.weakening_reasons[0].starts_with("locks/checks.toml: the new table does not parse"),
        "{:?}",
        c.weakening_reasons
    );
    // Added: weakening like any new file.
    let (d2, base2) = repo(None);
    write(&d2, checks::PATH, &t.render());
    let h = commit(&d2, "add table");
    let c = manifest::compute(&g(&d2), &base2, &h).unwrap();
    assert_eq!(c.weakening_reasons, vec!["locks/checks.toml: added"]);
}

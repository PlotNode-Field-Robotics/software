//! Tests that pin exact behaviour of the guard card, manifest rules and
//! helpers (written to catch cargo-mutants survivors). Fixed seeds and
//! synthetic repos only.

use flynn::git::Git;
use flynn::manifest::{self, Approval, FileEntry, Manifest};
use flynn::{card, util};
use flynn_testkit::{git, tempdir};
use std::path::{Path, PathBuf};

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const NONCE: &str = "00112233445566778899aabbccddeeff";
const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
const HEAD: &str = "fedcba9876543210fedcba9876543210fedcba98";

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

fn entry(path: &str, mode: &str, new: &str) -> FileEntry {
    FileEntry {
        path: path.into(),
        mode: mode.into(),
        new: new.into(),
    }
}

fn manifest_of(approval: Approval, weakening: Option<&str>, files: Vec<FileEntry>) -> Manifest {
    Manifest {
        format: manifest::FORMAT.into(),
        approval,
        base: BASE.into(),
        head: HEAD.into(),
        policy: util::sha256_tag(b"policy"),
        weakening: weakening.is_some(),
        weakening_reasons: weakening.iter().map(|s| s.to_string()).collect(),
        files,
        change: None,
        waive: None,
        created: util::format_utc(T0),
        expires: util::format_utc(T0 + manifest::DEFAULT_TTL),
        nonce: NONCE.into(),
    }
}

// ---------------------------------------------------------------- card text

/// Render the card for a change made in a fresh repository: `setup` writes
/// the base tree, `change` the head tree. The card is recomputed from git.
fn card_of_change(
    setup: &dyn Fn(&Path),
    change: &dyn Fn(&Path),
) -> (Manifest, String, String, String) {
    let d = tempdir("cardchg");
    git(&d, &["init", "-q"]);
    setup(&d);
    let base = commit(&d, "base");
    change(&d);
    let head = commit(&d, "head");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = card::render(&m, &g(&d), None);
    (m, text, base, head)
}

#[test]
fn card_text_for_a_computed_change_is_exact() {
    let (m, text, base, head) = card_of_change(
        &|d| {
            write(d, "locks/protected-paths.txt", "locks/\ntools/\n");
            write(d, "locks/a.lock", "one\n");
            write(d, "tools/gone.sh", "x\n");
        },
        &|d| {
            write(d, "locks/a.lock", "one\ntwo\n");
            std::fs::remove_file(d.join("tools/gone.sh")).unwrap();
        },
    );
    let digest = util::sha256_tag(b"one\ntwo\n");
    let want = format!(
        "FLYNN KEY GUARD CARD\n\
====================\n\
You are approving: the change from {b12} to {h12} (2 protected file(s)).\n\
\x20 base    {base}\n\
\x20 head    {head}\n\
\x20 policy  {policy} (locks/protected-paths.txt at base)\n\
\x20 valid   2026-12-01T10:00:00Z until 2026-12-04T10:00:00Z (nonce {NONCE})\n\
\n\
\x20 FLYNN KEY: none in locks/allowed_signers on main. This card cannot pass.\n\
\x20 Check it equals the repo variable FLYNN_KEY_FP and your key (`flynn sign` prints it).\n\
\n\
\x20 check   MATCHES this repository\n\
\n\
WEAKENING: YES. This change can loosen the gate. Read it closely.\n\
\x20 - locks/a.lock: appended to an allow-list lock: more exemptions\n\
\x20 - tools/gone.sh: deleted\n\
BEHAVIOUR (zoo-diff): zoo empty: B not active\n\
\n\
After you sign, SAILER still needs your approval in the `guard-approve`\n\
environment (GitHub Mobile) before it merges.\n\
D-087: this card also passes a red or stale nightly for this head (automatic for every card).\n\
\n\
Protected files changed:\n\
\x20 locks/a.lock  (mode 100644  {digest})\n\
\x20 tools/gone.sh  (DELETED)\n\
\n\
Old vs new (small text files; `-` removed, `+` added):\n\
--- locks/a.lock\n\
\x20     one\n\
\x20   + two\n\
--- tools/gone.sh\n\
\x20   (deleted file)\n\
\x20   - x\n\
\n\
What goes stale:\n\
\x20 - This approval covers exactly head {h12}. Any new commit voids it.\n\
\x20 - It expires at 2026-12-04T10:00:00Z. After that, make a new card.\n\
\x20 - After it merges, main moves: every other open card with base {b12} goes stale.\n\
\n\
SUMMARY (the whole decision, right before Touch ID):\n\
\x20 weakening    YES\n\
\x20 check        MATCHES this repository\n\
\x20 files        2 protected file(s)\n\
\x20 PR           none (inspection only: NOT FOR APPROVAL)\n\
\x20 not shown    0 file(s)\n\
\n\
Sign only if every line above is what you expect.\n",
        b12 = &base[..12],
        h12 = &head[..12],
        policy = m.policy
    );
    assert_eq!(text, want);
}

#[test]
fn card_for_a_manifest_that_git_cannot_confirm_is_not_checked() {
    let digest = util::sha256_tag(b"new");
    let m = manifest_of(
        Approval::Guard,
        None,
        vec![entry("locks/a.lock", "100644", &digest)],
    );
    let d = tempdir("nogit");
    git(&d, &["init", "-q"]);
    let text = card::render(&m, &g(&d), None);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "FLYNN KEY GUARD CARD: NOT CHECKED, DO NOT SIGN");
    assert_eq!(lines[1], "=".repeat(lines[0].len()));
    assert!(
        lines.contains(&"You cannot approve this: flynn could not compute the change from git.")
    );
    assert!(lines.contains(&"WEAKENING: UNKNOWN (not computed from git). Do not sign."));
    assert!(text.contains(
        "Protected files the manifest claims (NOT checked against git):\n  locks/a.lock\n"
    ));
    assert!(text.contains("  files        unknown (not computed)\n"));
    assert!(text.contains(
        "DO NOT SIGN: this card could not be checked against the repository, or it differs."
    ));
    assert!(!text.contains("MATCHES this repository"));
}

#[test]
fn card_text_for_weakening_miracle_and_policy_change() {
    let (m, text, _, _) = card_of_change(
        &|d| {
            write(d, "locks/protected-paths.txt", "locks/\ntools/\n");
            write(d, "locks/allowed_signers", "# none\n");
        },
        &|d| {
            write(d, "locks/allowed_signers", "# none\n# more\n");
            write(d, "locks/protected-paths.txt", "locks/\ntools/\nextra/\n");
        },
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "FLYNN KEY GUARD CARD: MIRACLE (trust root change)"
    );
    assert_eq!(lines[1], "=".repeat(lines[0].len()));
    assert!(lines.contains(&"WEAKENING: YES. This change can loosen the gate. Read it closely."));
    assert!(lines.contains(&"  - locks/allowed_signers: part of a MIRACLE (trust-root) approval"));
    assert!(!text.contains("WEAKENING: no"));
    // the policy-change warning quotes the first 19 chars of the policy tag
    let prefix = &m.policy[..19];
    assert!(
        lines.contains(&"  - locks/protected-paths.txt changes, so the policy version changes:")
    );
    assert!(lines.contains(
        &format!("    every card made for policy {prefix} must be made again.").as_str()
    ));
    assert!(lines.contains(
        &"  - The trust root changes (allowed_signers / MIRACLE): this same PR must carry a"
    ));
    assert!(lines.contains(
        &"    freshly signed locks/miracle.toml and .sig, or the judge stops all merges."
    ));
    // a plain guard card carries neither extra warning
    let (_, plain, _, _) = card_of_change(
        &|d| write(d, "locks/protected-paths.txt", "locks/\ntools/\n"),
        &|d| {
            write(d, "tools/a", "x\n");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("tools/a"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        },
    );
    assert!(!plain.contains("policy version changes"));
    assert!(!plain.contains("trust root changes"));
    assert!(!plain.contains("MIRACLE"));
    assert!(plain.contains("(mode 100755  sha256:"));
}

/// A repo with a protected-paths list; returns (dir, base commit).
fn repo() -> (PathBuf, String) {
    let d = tempdir("mut");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", "locks/\ntools/\n");
    write(&d, "locks/a.lock", "one\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "base"]);
    let base = git(&d, &["rev-parse", "HEAD"]);
    (d, base)
}

fn card_for(d: &Path, base: &str, head: &str) -> String {
    let c = manifest::compute(&g(d), base, head).unwrap();
    let m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    card::render(&m, &g(d), None)
}

#[test]
fn card_with_git_counts_hidden_files_and_shows_small_ones() {
    let (d, base) = repo();
    write(&d, "tools/small.txt", "hello\n");
    std::fs::write(d.join("tools/bin1"), [0u8, 159, 146]).unwrap();
    std::fs::write(d.join("tools/bin2"), [1u8, 255, 254, 0]).unwrap();
    let head = commit(&d, "c");
    let text = card_for(&d, &base, &head);
    assert!(
        text.contains("\n--- tools/bin1\n    !!! NOT SHOWN: review in the PR (binary, large, or a line over 200 chars; only its hash is on this card)\n    (binary: 0 -> 3 bytes)\n"),
        "{text}"
    );
    assert!(
        text.contains("\n--- tools/bin2\n    !!! NOT SHOWN: review in the PR (binary, large, or a line over 200 chars; only its hash is on this card)\n    (binary: 0 -> 4 bytes)\n"),
        "{text}"
    );
    assert!(
        text.contains("\n--- tools/small.txt\n    (new file)\n    + hello\n"),
        "{text}"
    );
    assert_eq!(
        text.matches("    !!! NOT SHOWN: review in the PR").count(),
        2
    );
    assert!(
        text.contains("\n!!! 2 file(s) NOT SHOWN above: review them in the PR before you sign.\n")
    );
    assert!(text.contains("Old vs new (small text files; `-` removed, `+` added):"));
    assert!(text.contains("  check   MATCHES this repository\n"));
    assert!(text.contains("BEHAVIOUR (zoo-diff): "));
}

#[test]
fn card_with_git_all_shown_has_no_hidden_warning() {
    let (d, base) = repo();
    write(&d, "tools/small.txt", "hello\n");
    let head = commit(&d, "c");
    let text = card_for(&d, &base, &head);
    assert!(!text.contains("NOT SHOWN"), "{text}");
}

#[test]
fn card_with_git_mismatch_lists_each_difference() {
    let (d, base) = repo();
    write(&d, "tools/small.txt", "hello\n");
    let head = commit(&d, "c");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let mut m = Manifest::new(c, T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    m.files[0].new = util::sha256_tag(b"other");
    let text = card::render(&m, &g(&d), None);
    assert!(text.contains("  check   DOES NOT MATCH this repository. Do not sign:\n"));
    assert!(
        text.contains("\n          - tools/small.txt: content or mode differs from the card\n")
    );
    assert!(!text.contains("MATCHES this repository"));
}

// ------------------------------------------------------- show_file limits

/// Card section for `tools/f` after adding or changing it.
fn shown_section(base_content: Option<&str>, new_content: &str) -> String {
    let d = tempdir("show");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", "locks/\ntools/\n");
    if let Some(b) = base_content {
        write(&d, "tools/f", b);
    }
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "base"]);
    let base = git(&d, &["rev-parse", "HEAD"]);
    write(&d, "tools/f", new_content);
    let head = commit(&d, "c");
    let text = card_for(&d, &base, &head);
    let start = text.find("--- tools/f\n").expect("section");
    let rest = &text[start..];
    let end = rest.find("\n\n").map_or(rest.len(), |i| i + 1);
    rest[..end].to_string()
}

fn lines_of(n: usize) -> String {
    (0..n).map(|i| format!("l{i}\n")).collect()
}

#[test]
fn show_file_line_limit_is_300() {
    let s = shown_section(None, &lines_of(300));
    assert!(s.contains("    (new file)\n"), "{s}");
    assert!(s.contains("    + l299\n"));
    assert!(!s.contains("NOT SHOWN"));
    let s = shown_section(None, &lines_of(301));
    assert!(s.contains("    (large: 0 -> 301 lines)\n"), "{s}");
    assert!(s.contains("NOT SHOWN"));
    assert!(!s.contains("+ l0"));
}

#[test]
fn show_file_old_side_counts_too() {
    // old side large, new side tiny: still summarised (max of both sides)
    let s = shown_section(Some(&lines_of(301)), "x\n");
    assert!(s.contains("    (large: 301 -> 1 lines)\n"), "{s}");
    let s = shown_section(Some(&lines_of(300)), "x\n");
    assert!(s.contains("    - l299\n") && s.contains("    + x\n"), "{s}");
    assert!(!s.contains("NOT SHOWN"));
}

#[test]
fn show_file_byte_limit_is_16_kib() {
    // 256 short lines (a line over 200 characters would hide the file by
    // itself); total size is exactly the limit, then one byte over
    let at = format!("{}\n", "a".repeat(63)).repeat(256);
    assert_eq!(at.len(), 16 * 1024);
    let s = shown_section(None, &at);
    assert!(s.contains("    (new file)\n"), "{}", &s[..80.min(s.len())]);
    assert!(!s.contains("NOT SHOWN"));
    let over = format!("{}{}\n", at, "b");
    assert_eq!(over.len(), 16 * 1024 + 2);
    let s = shown_section(None, &over);
    assert!(s.contains("    (large: 0 -> 257 lines)\n"), "{s}");
    // the old side alone can trip the byte limit
    let s = shown_section(Some(&over), "x\n");
    assert!(s.contains("    (large: 257 -> 1 lines)\n"), "{s}");
}

#[test]
fn show_file_hides_a_file_with_a_line_over_200_characters() {
    let s = shown_section(None, &format!("{}\n", "a".repeat(250)));
    assert!(s.contains("NOT SHOWN"), "{s}");
    let s = shown_section(None, &format!("{}\n", "a".repeat(100)));
    assert!(!s.contains("NOT SHOWN"), "{s}");
}

#[test]
fn show_file_mode_only_change_and_deletion() {
    use std::os::unix::fs::PermissionsExt;
    let (d, base) = repo();
    write(&d, "tools/f", "same\n");
    let mid = commit(&d, "add");
    std::fs::set_permissions(d.join("tools/f"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let head = commit(&d, "chmod");
    let text = card_for(&d, &mid, &head);
    assert!(
        text.contains("--- tools/f\n    (content unchanged; mode or type changed)\n"),
        "{text}"
    );
    assert!(!text.contains("NOT SHOWN"));
    std::fs::remove_file(d.join("tools/f")).unwrap();
    let gone = commit(&d, "rm");
    let text = card_for(&d, &mid, &gone);
    assert!(
        text.contains("--- tools/f\n    (deleted file)\n    - same\n"),
        "{text}"
    );
    assert!(text.contains("  tools/f  (DELETED)"));
    let _ = base;
}

// ------------------------------------------------------------ diff_lines

fn d(a: &[&str], b: &[&str]) -> Vec<String> {
    card::diff_lines(a, b)
}

#[test]
fn diff_exact_small_cases() {
    assert_eq!(d(&["x"], &["y"]), ["- x", "+ y"]);
    assert_eq!(d(&[], &["a", "b"]), ["+ a", "+ b"]);
    assert_eq!(d(&["a", "b"], &[]), ["- a", "- b"]);
    assert_eq!(d(&["a", "b"], &["a", "b", "c"]), ["  a", "  b", "+ c"]);
    assert_eq!(d(&["a", "b", "c"], &["b", "c"]), ["- a", "  b", "  c"]);
    assert_eq!(d(&["a", "b", "c"], &["a", "c"]), ["  a", "- b", "  c"]);
    assert!(d(&[], &[]).is_empty());
    assert!(d(&["a", "b"], &["a", "b"]).is_empty());
}

#[test]
fn diff_uses_longest_common_subsequence() {
    // LCS is "b c d" (3), so only a and e change
    assert_eq!(
        d(&["a", "b", "c", "d"], &["b", "c", "d", "e"]),
        ["- a", "  b", "  c", "  d", "+ e"]
    );
    // swap: one line must move
    assert_eq!(d(&["1", "2"], &["2", "1"]), ["- 1", "  2", "+ 1"]);
    // repeated lines
    assert_eq!(
        d(&["x", "x", "y"], &["x", "y", "y"]),
        ["  x", "- x", "  y", "+ y"]
    );
    // interleaved edits need the table to carry values from both neighbours
    assert_eq!(
        d(&["a", "b", "c", "d", "e"], &["a", "x", "c", "y", "e"]),
        ["  a", "- b", "+ x", "  c", "- d", "+ y", "  e"]
    );
    // an insertion before a match wins over deleting first
    assert_eq!(d(&["b"], &["a", "b"]), ["+ a", "  b"]);
    assert_eq!(d(&["a", "b"], &["b"]), ["- a", "  b"]);
    // table entries on a match come from the diagonal neighbour
    assert_eq!(d(&["a", "a"], &["b", "a", "a"]), ["+ b", "  a", "  a"]);
    assert_eq!(d(&["a", "a"], &["b", "a"]), ["- a", "+ b", "  a"]);
    assert_eq!(
        d(&["a", "b", "a"], &["c", "a"]),
        ["- a", "- b", "+ c", "  a"]
    );
}

#[test]
fn diff_context_is_two_lines_and_hunks_merge_at_five() {
    let base: Vec<String> = (0..30).map(|i| format!("n{i}")).collect();
    let a: Vec<&str> = base.iter().map(String::as_str).collect();
    let with = |changed: &[usize]| {
        let mut b = a.clone();
        for &c in changed {
            b[c] = "CHANGED";
        }
        d(&a, &b)
    };
    // single change in the middle: exactly 2 lines either side
    assert_eq!(
        with(&[10]),
        ["  n8", "  n9", "- n10", "+ CHANGED", "  n11", "  n12"]
    );
    // change at the very start / very end
    assert_eq!(with(&[0]), ["- n0", "+ CHANGED", "  n1", "  n2"]);
    assert_eq!(with(&[29]), ["  n27", "  n28", "- n29", "+ CHANGED"]);
    // 4 unchanged lines between the changes: one merged hunk, no gap marker
    let merged = with(&[10, 15]);
    assert!(!merged.contains(&"...".to_string()), "{merged:?}");
    assert_eq!(
        merged,
        [
            "  n8",
            "  n9",
            "- n10",
            "+ CHANGED",
            "  n11",
            "  n12",
            "  n13",
            "  n14",
            "- n15",
            "+ CHANGED",
            "  n16",
            "  n17"
        ]
    );
    // 5 unchanged lines between: the middle one drops out and `...` appears
    assert_eq!(
        with(&[10, 16]),
        [
            "  n8",
            "  n9",
            "- n10",
            "+ CHANGED",
            "  n11",
            "  n12",
            "...",
            "  n14",
            "  n15",
            "- n16",
            "+ CHANGED",
            "  n17",
            "  n18"
        ]
    );
    // far apart: gap marker exactly once between hunks, none at the edges
    let far = with(&[3, 25]);
    assert_eq!(far.iter().filter(|l| *l == "...").count(), 1);
    assert_eq!(far.first().unwrap(), "  n1");
    assert_eq!(far.last().unwrap(), "  n27");
}

// -------------------------------------------------------------- manifest

fn ok_manifest() -> Manifest {
    manifest_of(
        Approval::Guard,
        None,
        vec![entry("tools/a", "100644", &util::sha256_tag(b"a"))],
    )
}

fn err_of(m: &Manifest) -> String {
    m.validate().expect_err("should be invalid")
}

#[test]
fn validate_accepts_the_base_manifest() {
    assert!(ok_manifest().validate().is_ok());
}

#[test]
fn validate_checks_base_and_head_independently() {
    let mut m = ok_manifest();
    m.base = "short".into();
    assert!(err_of(&m).contains("40-hex"));
    let mut m = ok_manifest();
    m.head = "short".into();
    assert!(err_of(&m).contains("40-hex"));
    let mut m = ok_manifest();
    m.base = BASE.to_uppercase();
    assert!(err_of(&m).contains("40-hex"));
    let mut m = ok_manifest();
    m.format = "flynn-guard/3".into();
    assert!(err_of(&m).contains("format"));
    let mut m = ok_manifest();
    m.policy = "sha256:zz".into();
    assert!(err_of(&m).contains("policy"));
}

#[test]
fn validate_lifetime_bounds() {
    let at = |ttl: i64| {
        let mut m = ok_manifest();
        m.expires = util::format_utc(T0 + ttl);
        m.validate()
    };
    assert!(at(1).is_ok());
    assert!(at(manifest::MAX_TTL).is_ok(), "exactly 7 days is allowed");
    assert!(
        at(manifest::MAX_TTL + 1)
            .unwrap_err()
            .contains("at most 7 days")
    );
    assert!(at(0).unwrap_err().contains("expires must be after created"));
    assert!(
        at(-1)
            .unwrap_err()
            .contains("expires must be after created")
    );
    // Manifest::new has its own bound with the same edge
    let c = ok_manifest().computed();
    assert!(Manifest::new(c.clone(), T0, manifest::MAX_TTL, NONCE.into()).is_ok());
    assert!(Manifest::new(c.clone(), T0, manifest::MAX_TTL + 1, NONCE.into()).is_err());
    assert!(Manifest::new(c.clone(), T0, 1, NONCE.into()).is_ok());
    assert!(Manifest::new(c.clone(), T0, 0, NONCE.into()).is_err());
    assert!(Manifest::new(c, T0, -5, NONCE.into()).is_err());
}

#[test]
fn validate_file_entries() {
    let tag = util::sha256_tag(b"a");
    let bad = |e: FileEntry| {
        let mut m = ok_manifest();
        m.files = vec![e];
        m.validate().expect_err("bad entry")
    };
    let good = |e: FileEntry| {
        let mut m = ok_manifest();
        m.files = vec![e];
        m.validate().expect("good entry");
    };
    for mode in ["100644", "100755", "120000"] {
        good(entry("tools/a", mode, &tag));
    }
    good(entry("tools/a", "000000", manifest::DELETED));
    good(entry(" ~", "100644", &tag)); // 0x20 and 0x7e are printable
    // valid hash, bad mode
    assert!(bad(entry("tools/a", "100664", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/a", "000000", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/a", "160000", &tag)).contains("bad file entry"));
    // valid mode, bad hash
    assert!(bad(entry("tools/a", "100644", "sha256:abc")).contains("bad file entry"));
    assert!(bad(entry("tools/a", "100644", "deletedx")).contains("bad file entry"));
    // deleted needs the null mode
    assert!(bad(entry("tools/a", "100644", manifest::DELETED)).contains("bad file entry"));
    // path rules
    assert!(bad(entry("", "100644", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/a\n", "100644", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/\u{1f}", "100644", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/\u{7f}", "100644", &tag)).contains("bad file entry"));
    assert!(bad(entry("tools/caf\u{e9}", "100644", &tag)).contains("bad file entry"));
}

#[test]
fn validate_file_order_and_presence() {
    let tag = util::sha256_tag(b"a");
    let with = |paths: &[&str]| {
        let mut m = ok_manifest();
        m.files = paths.iter().map(|p| entry(p, "100644", &tag)).collect();
        m.validate()
    };
    assert!(with(&["a", "b", "c"]).is_ok());
    assert!(with(&["a", "ab", "b"]).is_ok());
    assert!(with(&["b", "a"]).unwrap_err().contains("sorted"));
    assert!(with(&["a", "a"]).unwrap_err().contains("sorted"));
    assert!(with(&["a", "c", "b"]).unwrap_err().contains("sorted"));
    assert!(with(&[]).unwrap_err().contains("no files"));
}

#[test]
fn validate_flag_nonce_and_approval_agreement() {
    let tag = util::sha256_tag(b"a");
    // weakening flag and reasons must agree, both ways
    let mut m = ok_manifest();
    m.weakening = true;
    assert!(err_of(&m).contains("weakening flag"));
    let mut m = ok_manifest();
    m.weakening_reasons = vec!["x".into()];
    assert!(err_of(&m).contains("weakening flag"));
    let mut m = ok_manifest();
    m.weakening = true;
    m.weakening_reasons = vec!["x".into()];
    assert!(m.validate().is_ok());
    // nonce
    for n in ["", "00", &"0".repeat(33), &"A".repeat(32)] {
        let mut m = ok_manifest();
        m.nonce = n.to_string();
        assert!(err_of(&m).contains("nonce"), "{n}");
    }
    // approval type must agree with the files, both ways
    let mut m = ok_manifest();
    m.approval = Approval::Miracle;
    assert!(err_of(&m).contains("approval type"));
    let mut m = ok_manifest();
    m.files = vec![entry("locks/allowed_signers", "100644", &tag)];
    assert!(err_of(&m).contains("approval type"));
    for p in manifest::MIRACLE_PATHS {
        let mut m = ok_manifest();
        m.files = vec![entry(p, "100644", &tag)];
        m.approval = Approval::Miracle;
        assert!(m.validate().is_ok(), "{p}");
    }
}

fn change(path: &str, status: char, om: &str, nm: &str) -> flynn::git::RawChange {
    flynn::git::RawChange {
        old_mode: om.into(),
        new_mode: nm.into(),
        old_oid: "0".repeat(40),
        new_oid: "0".repeat(40),
        status,
        path: path.into(),
    }
}

#[test]
fn weakening_reason_strings_per_change_kind() {
    let (d, _) = repo();
    let gg = g(&d);
    let r = |c: &flynn::git::RawChange, a: Approval| manifest::weakening_reason(&gg, c, a);
    let guard = Approval::Guard;
    // no blob is read for a non-modification, even of a lock file
    assert_eq!(
        r(&change("locks/new.lock", 'A', "000000", "100644"), guard).unwrap(),
        Some("locks/new.lock: added".to_string())
    );
    assert_eq!(
        r(&change("locks/gone.lock", 'D', "100644", "000000"), guard).unwrap(),
        Some("locks/gone.lock: deleted".to_string())
    );
    assert_eq!(
        r(&change("tools/ty", 'T', "100644", "120000"), guard).unwrap(),
        Some("tools/ty: type changed (100644 -> 120000)".to_string())
    );
    assert_eq!(
        r(&change("tools/x.sh", 'M', "100644", "100755"), guard).unwrap(),
        Some("tools/x.sh: mode changed (100644 -> 100755)".to_string())
    );
    assert_eq!(
        r(&change("tools/x.sh", 'A', "000000", "100644"), guard).unwrap(),
        Some("tools/x.sh: added".to_string())
    );
    assert_eq!(
        r(&change("tools/x.sh", 'M', "100644", "100644"), guard).unwrap(),
        Some(
            "tools/x.sh: edited (only append-only additions to locks/*.lock are not weakening)"
                .to_string()
        )
    );
    // a MIRACLE approval makes every change weakening, whatever its status
    for (st, om, nm) in [
        ('M', "100644", "100644"),
        ('D', "100644", "000000"),
        ('A', "000000", "100644"),
        ('T', "100644", "120000"),
    ] {
        assert_eq!(
            r(
                &change("locks/allowed_signers", st, om, nm),
                Approval::Miracle
            )
            .unwrap(),
            Some("locks/allowed_signers: part of a MIRACLE (trust-root) approval".to_string()),
            "{st}"
        );
    }
}

#[test]
fn weakening_reason_reads_blobs_only_for_modified_lock_files() {
    let (d, _) = repo();
    let gg = g(&d);
    let oid = |text: &str| {
        write(&d, "tmp", text);
        git(&d, &["hash-object", "-w", "tmp"])
    };
    let (old, new) = (oid("one\n"), oid("one\ntwo\n"));
    let mut c = change("locks/actions.lock", 'M', "100644", "100644");
    c.old_oid = old.clone();
    c.new_oid = new.clone();
    // append-only on a ratchet lock: not weakening
    assert_eq!(
        manifest::weakening_reason(&gg, &c, Approval::Guard).unwrap(),
        None
    );
    // append-only on an allow-list lock, or on a lock with no polarity row, loosens the gate
    for p in ["locks/mutants-missed.lock", "locks/unlisted.lock"] {
        let mut a = c.clone();
        a.path = p.into();
        assert_eq!(
            manifest::weakening_reason(&gg, &a, Approval::Guard).unwrap(),
            Some(format!(
                "{p}: appended to an allow-list lock: more exemptions"
            ))
        );
    }
    // the same bytes on a non-lock file are weakening
    let mut t = c.clone();
    t.path = "tools/a.txt".into();
    assert!(
        manifest::weakening_reason(&gg, &t, Approval::Guard)
            .unwrap()
            .is_some()
    );
    // reversed (a removal): weakening
    let mut rev = c.clone();
    rev.old_oid = new;
    rev.new_oid = old;
    let why = manifest::weakening_reason(&gg, &rev, Approval::Guard).unwrap();
    assert!(why.unwrap().starts_with("locks/actions.lock: edited"));
    // an unreadable blob fails closed for a modified lock file
    let mut broken = c.clone();
    broken.new_oid = "1".repeat(40);
    assert!(manifest::weakening_reason(&gg, &broken, Approval::Guard).is_err());
}

#[test]
fn compute_lists_files_and_reasons_in_path_order() {
    let (d, _) = repo();
    write(&d, "locks/del.lock", "x\n");
    write(&d, "locks/actions.lock", "one\n");
    write(&d, "locks/edit.lock", "a\nb\n");
    write(&d, "tools/old.sh", "old\n");
    write(&d, "tools/mode.sh", "m\n");
    write(&d, "tools/ty", "t\n");
    write(&d, "tools/free_edit", "1\n");
    write(&d, "docs/free.md", "unprotected\n");
    let base = commit(&d, "more base");
    // changes
    std::fs::remove_file(d.join("locks/del.lock")).unwrap();
    write(&d, "locks/actions.lock", "one\nappended\n"); // append-only on a ratchet lock: not weakening
    write(&d, "locks/edit.lock", "b\n");
    std::fs::remove_file(d.join("tools/old.sh")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            d.join("tools/mode.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    std::fs::remove_file(d.join("tools/ty")).unwrap();
    std::os::unix::fs::symlink("mode.sh", d.join("tools/ty")).unwrap();
    write(&d, "tools/free_edit", "2\n");
    write(&d, "tools/new.sh", "n\n");
    write(&d, "docs/free.md", "changed but unprotected\n");
    let head = commit(&d, "changes");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Guard);
    assert!(c.weakening);
    let paths: Vec<&str> = c.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "locks/actions.lock",
            "locks/del.lock",
            "locks/edit.lock",
            "tools/free_edit",
            "tools/mode.sh",
            "tools/new.sh",
            "tools/old.sh",
            "tools/ty"
        ]
    );
    let del = &c.files[1];
    assert_eq!((del.mode.as_str(), del.new.as_str()), ("000000", "deleted"));
    assert_eq!(c.files[0].mode, "100644");
    assert_eq!(c.files[0].new, util::sha256_tag(b"one\nappended\n"));
    assert_eq!(c.files[4].mode, "100755");
    assert_eq!(c.files[7].mode, "120000");
    assert_eq!(c.files[7].new, util::sha256_tag(b"mode.sh"));
    assert_eq!(
        c.weakening_reasons,
        [
            "locks/del.lock: deleted",
            "locks/edit.lock: edited (only append-only additions to locks/*.lock are not weakening)",
            "tools/free_edit: edited (only append-only additions to locks/*.lock are not weakening)",
            "tools/mode.sh: mode changed (100644 -> 100755)",
            "tools/new.sh: added",
            "tools/old.sh: deleted",
            "tools/ty: type changed (100644 -> 120000)",
        ]
    );
    // an append-only addition to a ratchet lock alone is not weakening
    let only = {
        let (d2, _) = repo();
        write(&d2, "locks/actions.lock", "one\n");
        let b2 = commit(&d2, "pin");
        write(&d2, "locks/actions.lock", "one\nmore\n");
        let h2 = commit(&d2, "append");
        manifest::compute(&g(&d2), &b2, &h2).unwrap()
    };
    assert!(!only.weakening);
    assert!(only.weakening_reasons.is_empty());
    // the same append to a lock with no polarity row is more exemptions
    let loose = {
        let (d2, b2) = repo();
        write(&d2, "locks/a.lock", "one\nmore\n");
        let h2 = commit(&d2, "append");
        manifest::compute(&g(&d2), &b2, &h2).unwrap()
    };
    assert!(loose.weakening);
    assert_eq!(
        loose.weakening_reasons,
        ["locks/a.lock: appended to an allow-list lock: more exemptions"]
    );
}

#[test]
fn compute_trust_root_change_is_a_miracle_with_reasons_for_every_file() {
    let (d, base) = repo();
    write(&d, "locks/allowed_signers", "# keys\n");
    write(&d, "tools/other", "x\n");
    let head = commit(&d, "trust");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    assert_eq!(c.approval, Approval::Miracle);
    assert!(c.weakening);
    assert_eq!(
        c.weakening_reasons,
        [
            "locks/allowed_signers: part of a MIRACLE (trust-root) approval",
            "tools/other: part of a MIRACLE (trust-root) approval"
        ]
    );
    assert_eq!(c.policy, util::sha256_tag(b"locks/\ntools/\n"));
    assert_eq!(c.base, base);
    assert_eq!(c.head, head);
}

#[test]
fn compute_refuses_submodule_changes_on_either_side() {
    let (d, _) = repo();
    let oid = "1234567890123456789012345678901234567890";
    git(
        &d,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{oid},tools/sub"),
        ],
    );
    git(&d, &["commit", "-q", "-m", "add gitlink"]);
    let with_sub = git(&d, &["rev-parse", "HEAD"]);
    let (d2, b2) = (d.clone(), git(&d, &["rev-parse", "HEAD~1"]));
    // new side is a gitlink
    let e = manifest::compute(&g(&d2), &b2, &with_sub).unwrap_err();
    assert!(
        e.contains("tools/sub: submodule changes are not supported"),
        "{e}"
    );
    // old side is a gitlink (removed)
    git(&d, &["rm", "-q", "--cached", "tools/sub"]);
    git(&d, &["commit", "-q", "-m", "remove gitlink"]);
    let removed = git(&d, &["rev-parse", "HEAD"]);
    let e = manifest::compute(&g(&d), &with_sub, &removed).unwrap_err();
    assert!(
        e.contains("tools/sub: submodule changes are not supported"),
        "{e}"
    );
}

// ------------------------------------------------------------------- git

fn raw(meta: &str, path: &str) -> Vec<u8> {
    format!("{meta}\0{path}\0").into_bytes()
}

const OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn parse_raw_accepts_one_exact_shape() {
    let ok = format!(":100644 100755 {OID} {OID} M");
    let v = flynn::git::parse_raw(&raw(&ok, "a b/c")).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].old_mode, "100644");
    assert_eq!(v[0].new_mode, "100755");
    assert_eq!(v[0].old_oid, OID);
    assert_eq!(v[0].status, 'M');
    assert_eq!(v[0].path, "a b/c");
    for st in ["A", "M", "D", "T"] {
        let m = format!(":100644 100644 {OID} {OID} {st}");
        assert!(flynn::git::parse_raw(&raw(&m, "p")).is_ok(), "{st}");
    }
    for st in ["R", "C", "U", "X"] {
        let m = format!(":100644 100644 {OID} {OID} {st}");
        assert!(
            flynn::git::parse_raw(&raw(&m, "p"))
                .unwrap_err()
                .contains("unexpected diff status"),
            "{st}"
        );
    }
}

#[test]
fn parse_raw_refuses_malformed_lines() {
    let bad_meta = |meta: String| {
        let e = flynn::git::parse_raw(&raw(&meta, "p")).expect_err(&meta);
        assert!(e.contains("bad"), "{meta}: {e}");
    };
    // status field two characters long, first one valid
    bad_meta(format!(":100644 100644 {OID} {OID} MM"));
    // too many and too few fields (a valid single-letter status in the 5th slot)
    bad_meta(format!(":100644 100644 {OID} {OID} M extra"));
    bad_meta(format!(":100644 100644 {OID} M"));
    // modes: wrong length with valid digits, right length with a bad digit
    bad_meta(format!(":10064 100644 {OID} {OID} M"));
    bad_meta(format!(":100644 1006444 {OID} {OID} M"));
    bad_meta(format!(":100648 100644 {OID} {OID} M"));
    bad_meta(format!(":100644 10064x {OID} {OID} M"));
    // no leading colon
    bad_meta(format!("100644 100644 {OID} {OID} M"));
    // paths
    let m = format!(":100644 100644 {OID} {OID} M");
    for p in ["", "a\nb", "a\rb"] {
        assert!(
            flynn::git::parse_raw(&raw(&m, p))
                .unwrap_err()
                .contains("bad path"),
            "{p:?}"
        );
    }
    assert!(
        flynn::git::parse_raw(m.as_bytes())
            .unwrap_err()
            .contains("without path")
    );
    assert!(
        flynn::git::parse_raw(&[0xff, 0xfe])
            .unwrap_err()
            .contains("not UTF-8")
    );
}

#[test]
fn parse_raw_reads_several_records_in_order() {
    let a = format!(":000000 100644 {OID} {OID} A\0one\0");
    let b = format!(":100644 000000 {OID} {OID} D\0two\0");
    let v = flynn::git::parse_raw(format!("{a}{b}").as_bytes()).unwrap();
    let got: Vec<(char, &str)> = v.iter().map(|c| (c.status, c.path.as_str())).collect();
    assert_eq!(got, [('A', "one"), ('D', "two")]);
}

#[test]
fn ls_files_and_index_entries_list_tracked_paths() {
    let (d, _) = repo();
    write(&d, "tools/x y", "1\n");
    write(&d, "src/a.rs", "2\n");
    commit(&d, "more");
    write(&d, "untracked", "u\n");
    let mut paths = g(&d).ls_files().unwrap();
    paths.sort();
    assert_eq!(
        paths,
        [
            "locks/a.lock",
            "locks/protected-paths.txt",
            "src/a.rs",
            "tools/x y"
        ]
    );
    let entries = g(&d).index_entries().unwrap();
    let e = entries.iter().find(|e| e.path == "src/a.rs").unwrap();
    assert_eq!(e.mode, "100644");
    assert_eq!(e.oid, git(&d, &["hash-object", "src/a.rs"]));
    assert_eq!(entries.len(), 4);
}

#[test]
fn newline_or_carriage_return_in_a_path_is_refused() {
    for name in ["a\nb", "a\rb"] {
        let (d, _) = repo();
        std::fs::write(d.join(name), "x").unwrap();
        git(&d, &["add", "-A"]);
        let e = g(&d).index_entries().unwrap_err();
        assert!(e.contains("path contains a newline"), "{name:?}: {e}");
        let e = g(&d).ls_files().unwrap_err();
        assert!(e.contains("path contains a newline"), "{name:?}: {e}");
        git(&d, &["commit", "-q", "-m", "x"]);
        let e = g(&d).tree_entries("HEAD").unwrap_err();
        assert!(e.contains("path contains a newline"), "{name:?}: {e}");
    }
}

#[test]
fn blob_size_caps() {
    let (d, _) = repo();
    write(&d, "five", "12345");
    let oid = git(&d, &["hash-object", "-w", "five"]);
    let gg = g(&d);
    assert_eq!(gg.blob_capped(&oid, 5).unwrap(), b"12345");
    assert_eq!(gg.blob_capped(&oid, 6).unwrap(), b"12345");
    let e = gg.blob_capped(&oid, 4).unwrap_err();
    assert!(e.contains("blob larger than 4 bytes"), "{e}");
    // a tree id is not a blob
    let tree = git(&d, &["rev-parse", "HEAD^{tree}"]);
    assert!(
        gg.blob_capped(&tree, 100)
            .unwrap_err()
            .contains("is not a blob")
    );
    // the built-in cap is far above a couple of MiB
    let big = vec![b'z'; 2 * 1024 * 1024];
    std::fs::write(d.join("big"), &big).unwrap();
    let big_oid = git(&d, &["hash-object", "-w", "big"]);
    assert_eq!(gg.blob(&big_oid).unwrap().len(), big.len());
    assert_eq!(gg.blob_capped(&big_oid, u64::MAX).unwrap().len(), big.len());
}

// ------------------------------------------------- check_card, signers, comment

fn signed_card() -> (
    String,
    String,
    flynn::signers::AllowedSigners,
    String,
    manifest::Computed,
) {
    let (d, base) = repo();
    write(&d, "locks/a.lock", "one\ntwo\n");
    let head = commit(&d, "append");
    let c = manifest::compute(&g(&d), &base, &head).unwrap();
    let m = Manifest::new(c.clone(), T0, manifest::DEFAULT_TTL, NONCE.into()).unwrap();
    let text = m.to_canonical();
    let k = flynn_testkit::TestKey::sk(31);
    let sig = k.sign(text.as_bytes(), manifest::NAMESPACE, 0x21, 1);
    let allowed = flynn::signers::AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
        k.pub_line("")
    ))
    .unwrap();
    let fp = allowed.signers[0].key.fingerprint();
    (text, sig, allowed, fp, c)
}

#[test]
fn check_card_future_skew_boundary_is_300_seconds() {
    let (text, sig, allowed, fp, c) = signed_card();
    assert_eq!(flynn::MAX_SKEW, 300);
    let at = |now: i64| flynn::check_card(&text, &sig, &allowed, &fp, &c, now);
    // created = T0
    assert!(at(T0 - 299).is_ok());
    assert!(at(T0 - 300).is_ok(), "exactly the skew is tolerated");
    let e = at(T0 - 301).unwrap_err();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].starts_with("card created in the future (2026-12-01T10:00:00Z)"),
        "{e:?}"
    );
    assert!(at(T0 - 100_000).is_err());
    assert!(at(T0).is_ok());
}

#[test]
fn check_card_expiry_boundary() {
    let (text, sig, allowed, fp, c) = signed_card();
    let exp = T0 + manifest::DEFAULT_TTL;
    assert!(flynn::check_card(&text, &sig, &allowed, &fp, &c, exp - 1).is_ok());
    let e = flynn::check_card(&text, &sig, &allowed, &fp, &c, exp).unwrap_err();
    assert_eq!(e, ["card expired at 2026-12-04T10:00:00Z"]);
}

#[test]
fn check_card_reports_every_reason_together() {
    let (text, sig, allowed, fp, c) = signed_card();
    let mut other = c.clone();
    other.base = HEAD.into();
    let e = flynn::check_card(&text, &sig, &allowed, "SHA256:nope", &other, T0 - 1000).unwrap_err();
    assert!(e.iter().any(|x| x.starts_with("base:")), "{e:?}");
    assert!(
        e.iter()
            .any(|x| x.starts_with("card created in the future")),
        "{e:?}"
    );
    assert!(
        e.iter()
            .any(|x| x.starts_with("signature:") && x.contains("FLYNN_KEY_FP")),
        "{e:?}"
    );
    assert_eq!(e.len(), 3, "{e:?}");
    let _ = fp;
}

#[test]
fn allowed_signers_errors_name_the_line() {
    let k = flynn_testkit::TestKey::sk(32);
    let good = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        k.pub_line("")
    );
    let text = format!("# comment\n\n{good}\nbroken-line-with-no-key\n");
    let e = flynn::signers::AllowedSigners::parse(&text).unwrap_err();
    assert!(e.starts_with("allowed_signers line 4:"), "{e}");
    let text = format!(
        "{good}\n{good} \nflynn namespaces=\"grid-guard\" {}\n",
        k.pub_line("")
    );
    let e = flynn::signers::AllowedSigners::parse(&text).unwrap_err();
    assert!(e.starts_with("allowed_signers line 3:"), "{e}");
    let e = flynn::signers::AllowedSigners::parse(
        "x namespaces=\"grid-guard,grid-miracle\" nonsense AAAA",
    )
    .unwrap_err();
    assert!(e.starts_with("allowed_signers line 1:"), "{e}");
}

#[test]
fn comment_refuses_text_directly_after_the_signature_block() {
    let body = flynn::comment::render("{}\n", "SIG\n");
    assert!(flynn::comment::parse(&body).is_ok());
    // no blank line between the closing fence and the extra text
    let e = flynn::comment::parse(&format!("{body}thanks")).unwrap_err();
    assert_eq!(e, "text after the signature block");
    let e = flynn::comment::parse(&format!("{body}\nthanks")).unwrap_err();
    assert_eq!(e, "text after the signature block");
    // trailing blank lines and spaces are fine
    assert!(flynn::comment::parse(&format!("{body}\n  \n\n")).is_ok());
}

#[test]
fn comment_render_shape() {
    assert_eq!(
        flynn::comment::render("{}\n\n", "\n SIG \n\n"),
        "```flynn-manifest\n{}\n```\n\n```flynn-signature\nSIG\n```\n"
    );
    let (m, s) =
        flynn::comment::parse("```flynn-manifest\n{}\n```\n\n```flynn-signature\nSIG\n```\n")
            .unwrap();
    assert_eq!((m.as_str(), s.as_str()), ("{}\n", "SIG\n"));
}

// ------------------------------------------------------------------- CLI

fn bin(args: &[&str], dir: &Path) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_flynn"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// A repo with one protected change, and the base commit.
fn cli_repo() -> (PathBuf, String) {
    let (d, base) = repo();
    write(&d, "locks/a.lock", "one\ntwo\n");
    commit(&d, "append");
    (d, base)
}

fn manifest_hours(d: &Path, base: &str, hours: &str) -> (i32, String, Option<Manifest>) {
    let _ = std::fs::remove_file(d.join("m.json"));
    let (code, _, err) = bin(
        &[
            "manifest",
            "--base",
            base,
            "--head",
            "HEAD",
            "--expires-hours",
            hours,
            "--out",
            "m.json",
        ],
        d,
    );
    let m = std::fs::read_to_string(d.join("m.json"))
        .ok()
        .map(|t| Manifest::parse(&t).unwrap());
    (code, err, m)
}

#[test]
fn cli_expiry_hours_are_converted_and_bounded() {
    let (d, base) = cli_repo();
    for (h, secs) in [("1", 3600), ("5", 18_000), ("24", 86_400), ("168", 604_800)] {
        let (code, err, m) = manifest_hours(&d, &base, h);
        assert_eq!(code, 0, "{h}: {err}");
        let m = m.unwrap();
        assert_eq!(m.expires_unix() - m.created_unix(), secs, "{h} hours");
    }
    for h in ["0", "-1", "-100", "169", "1000"] {
        let (code, err, m) = manifest_hours(&d, &base, h);
        assert_eq!(code, 2, "{h}: {err}");
        assert!(m.is_none(), "{h}");
        assert!(
            err.contains("--expires-hours must be 1..=168"),
            "{h}: {err}"
        );
    }
    let (code, err, _) = manifest_hours(&d, &base, "soon");
    assert_eq!(code, 2);
    assert!(err.contains("not a number"), "{err}");
    // no flag: the 72 hour default
    let (code, _, _) = bin(
        &[
            "manifest", "--base", &base, "--head", "HEAD", "--out", "m.json",
        ],
        &d,
    );
    assert_eq!(code, 0);
    let m = Manifest::parse(&std::fs::read_to_string(d.join("m.json")).unwrap()).unwrap();
    assert_eq!(m.expires_unix() - m.created_unix(), 72 * 3600);
}

#[test]
fn cli_exit_codes_distinguish_usage_from_check_failures() {
    let (d, base) = cli_repo();
    assert_eq!(bin(&[], &d).0, 2);
    assert_eq!(bin(&["bogus"], &d).0, 2);
    assert_eq!(bin(&["manifest", "--base", &base], &d).0, 2);
    assert_eq!(bin(&["manifest", "--nope", "x"], &d).0, 2);
    assert_eq!(bin(&["manifest", "--base", "a", "--base", "b"], &d).0, 2);
    assert_eq!(bin(&["card"], &d).0, 2);
    // a check failure is 1, not 2
    let (code, _, err) = bin(&["card", "missing.json"], &d);
    assert_eq!((code, err.contains("missing.json")), (1, true));
    assert_eq!(
        bin(&["manifest", "--base", "nope", "--head", "HEAD"], &d).0,
        1
    );
}

fn expired_manifest_file(d: &Path, base: &str, created: i64, ttl: i64) -> String {
    let head = git(d, &["rev-parse", "HEAD"]);
    let c = manifest::compute(&g(d), base, &head).unwrap();
    let m = Manifest::new(c, created, ttl, NONCE.into()).unwrap();
    let text = m.to_canonical();
    std::fs::write(d.join("old.json"), &text).unwrap();
    text
}

#[test]
fn cli_sign_refuses_guard_manifests_before_touching_a_key() {
    // Guard cards are signed only by `flynn approve`; `flynn sign` refuses a
    // guard manifest whether or not it has expired, and never looks at the key.
    let (d, base) = cli_repo();
    for (created, ttl) in [(T0, 3600), (util::now_unix().unwrap(), 3600)] {
        expired_manifest_file(&d, &base, created, ttl);
        let (code, _, err) = bin(&["sign", "old.json", "--key", "nope.pub"], &d);
        assert_eq!(code, 1);
        assert!(
            err.contains("guard manifests are signed only by `flynn approve <PR>`"),
            "{err}"
        );
        assert!(!err.contains("nope.pub"), "{err}");
    }
    // anything else that is not a MIRACLE is refused too
    std::fs::write(d.join("other.txt"), "format = \"something-else\"\n").unwrap();
    let (code, _, err) = bin(&["sign", "other.txt", "--key", "nope.pub"], &d);
    assert_eq!(code, 1);
    assert!(err.contains("not a MIRACLE; refusing to sign"), "{err}");
}

#[test]
fn cli_verify_reports_expired_or_valid() {
    let (d, base) = cli_repo();
    let k = flynn_testkit::TestKey::sk(41);
    std::fs::write(
        d.join("signers"),
        format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line("")
        ),
    )
    .unwrap();
    for (created, ttl, want) in [
        (T0, 3600, "EXPIRED"),
        (util::now_unix().unwrap(), 3600, "valid"),
    ] {
        let text = expired_manifest_file(&d, &base, created, ttl);
        std::fs::write(
            d.join("old.json.sig"),
            k.sign(text.as_bytes(), manifest::NAMESPACE, 0x21, 5),
        )
        .unwrap();
        let (code, out, err) = bin(
            &[
                "verify",
                "--allowed-signers",
                "signers",
                "old.json",
                "old.json.sig",
            ],
            &d,
        );
        assert_eq!(code, 0, "{err}");
        assert!(out.contains(&format!("({want})")), "{out}");
        assert!(
            out.contains("flags 0x21 (UP set; UV not set, not required), counter 5"),
            "{out}"
        );
    }
    // UV set: the line says so
    let text = std::fs::read_to_string(d.join("old.json")).unwrap();
    std::fs::write(
        d.join("old.json.sig"),
        k.sign(text.as_bytes(), manifest::NAMESPACE, 0x05, 6),
    )
    .unwrap();
    let (code, out, _) = bin(
        &[
            "verify",
            "--allowed-signers",
            "signers",
            "old.json",
            "old.json.sig",
        ],
        &d,
    );
    assert_eq!(code, 0);
    assert!(out.contains("UV set)"), "{out}");
}

// --------------------------------------------------------------- miracle

use flynn::miracle;

#[test]
fn miracle_toml_parser_escapes_and_line_numbers() {
    let m = miracle::parse("k = \"a\\\\b\"\nq = \"x\\\"y\"\n").unwrap();
    assert_eq!(m["k"], "a\\b");
    assert_eq!(m["q"], "x\"y");
    // an unknown escape or a stray quote is not a string
    let e = miracle::parse("k = \"a\\nb\"\n").unwrap_err();
    assert!(e.contains("bad value"), "{e}");
    let e = miracle::parse("k = \"a\"b\"\n").unwrap_err();
    assert!(e.contains("bad value"), "{e}");
    // integers: digits only, non-empty
    assert_eq!(miracle::parse("n = 007\n").unwrap()["n"], "007");
    assert!(
        miracle::parse("n = 1x\n")
            .unwrap_err()
            .contains("bad value")
    );
    assert!(miracle::parse("n = \n").is_err());
    // errors say which line (comments and blank lines count)
    let e = miracle::parse("# c\n\nok = \"1\"\nnot a pair\n").unwrap_err();
    assert!(e.starts_with("miracle line 4:"), "{e}");
    let e = miracle::parse("a = \"1\"\n\n[bad name]\n").unwrap_err();
    assert!(e.starts_with("miracle line 3:"), "{e}");
    let e = miracle::parse("a = \"1\"\nb = \"2\"\na = \"3\"\n").unwrap_err();
    assert!(
        e.starts_with("miracle line 3:") && e.contains("duplicate"),
        "{e}"
    );
    // sections prefix keys; an empty section name is refused
    assert_eq!(miracle::parse("[s]\nk = \"v\"\n").unwrap()["s.k"], "v");
    assert!(miracle::parse("[]\n").is_err());
    // the same key in two sections is not a duplicate
    assert!(miracle::parse("[a]\nk = \"1\"\n[b]\nk = \"1\"\n").is_ok());
}

/// A repo whose protected list guards `tools/` and three named lock files
/// only, so `locks/other.lock` is under `locks/` but not guarded.
fn narrow_repo() -> (PathBuf, flynn_testkit::TestKey) {
    let k = flynn_testkit::TestKey::sk(51);
    let d = tempdir("narrow");
    git(&d, &["init", "-q"]);
    write(
        &d,
        "locks/protected-paths.txt",
        "tools/\nlocks/protected-paths.txt\nlocks/allowed_signers\nlocks/ruleset-baseline.json\n",
    );
    write(
        &d,
        "locks/allowed_signers",
        &format!(
            "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
            k.pub_line("")
        ),
    );
    write(
        &d,
        "locks/ruleset-baseline.json",
        include_str!("../../../locks/ruleset-baseline.json"),
    );
    write(&d, "locks/other.lock", "x\n");
    write(&d, "tools/t.sh", "echo t\n");
    write(&d, "src/free.rs", "fn f() {}\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "base"]);
    (d, k)
}

#[test]
fn miracle_state_counts_guarded_paths_and_lock_files_separately() {
    let (d, _) = narrow_repo();
    let gg = g(&d);
    let st = miracle::state(&gg, gg.tree_entries("HEAD").unwrap()).unwrap();
    // guarded: tools/t.sh + the three listed lock files
    assert_eq!(st.paths_count, 4);
    // every file under locks/ (guarded or not), sorted, no miracle files
    let names: Vec<&str> = st.locks.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        names,
        [
            "locks/allowed_signers",
            "locks/other.lock",
            "locks/protected-paths.txt",
            "locks/ruleset-baseline.json"
        ]
    );
    assert!(!names.contains(&"src/free.rs"));
    let h = |t: &[u8]| util::sha256_hex(t);
    assert_eq!(
        st.policy_sha256,
        h(std::fs::read(d.join("locks/protected-paths.txt"))
            .unwrap()
            .as_slice())
    );
    // the guard-path hash is over `mode sha256 path` lines of guarded files, sorted by path
    let mut lines = String::new();
    for p in [
        "locks/allowed_signers",
        "locks/protected-paths.txt",
        "locks/ruleset-baseline.json",
        "tools/t.sh",
    ] {
        lines.push_str(&format!(
            "100644 {} {p}\n",
            h(&std::fs::read(d.join(p)).unwrap())
        ));
    }
    assert_eq!(st.paths_sha256, h(lines.as_bytes()));
    // the MIRACLE's own files never count
    write(&d, "locks/miracle.toml", "m\n");
    write(&d, "locks/miracle.toml.sig", "s\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "miracle files"]);
    let st2 = miracle::state(&gg, gg.tree_entries("HEAD").unwrap()).unwrap();
    assert_eq!(st2, st);
}

#[test]
fn miracle_state_needs_a_tracked_nonempty_policy() {
    let (d, _) = narrow_repo();
    let gg = g(&d);
    let mut entries = gg.tree_entries("HEAD").unwrap();
    entries.retain(|e| e.path != "locks/protected-paths.txt");
    assert!(
        miracle::state(&gg, entries)
            .unwrap_err()
            .contains("is not tracked")
    );
    write(&d, "locks/protected-paths.txt", "# nothing\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "empty policy"]);
    let e = miracle::state(&gg, gg.tree_entries("HEAD").unwrap()).unwrap_err();
    assert!(e.contains("empty"), "{e}");
}

#[test]
fn miracle_compute_ignores_unstaged_miracle_files_only() {
    let (d, k) = narrow_repo();
    let pubk = k.pub_line("");
    write(&d, "locks/miracle.toml", "m\n");
    write(&d, "locks/miracle.toml.sig", "s\n");
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "miracle files"]);
    // editing the MIRACLE and its signature without staging is fine
    write(&d, "locks/miracle.toml", "edited\n");
    write(&d, "locks/miracle.toml.sig", "edited\n");
    assert!(miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).is_ok());
    // an unstaged guarded file is refused
    write(&d, "tools/t.sh", "echo changed\n");
    let e = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap_err();
    assert!(
        e.contains("unstaged changes to protected files") && e.contains("tools/t.sh"),
        "{e}"
    );
    assert!(!e.contains("miracle.toml"), "{e}");
    git(&d, &["add", "tools/t.sh"]);
    // an unstaged file under locks/ is refused even when it is not guarded
    write(&d, "locks/other.lock", "changed\n");
    let e = miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).unwrap_err();
    assert!(e.contains("locks/other.lock"), "{e}");
    git(&d, &["add", "locks/other.lock"]);
    // an unstaged free file is not the MIRACLE's business
    write(&d, "src/free.rs", "fn g() {}\n");
    assert!(miracle::compute(&d, Some(&pubk), miracle::DEFAULT_REPO).is_ok());
}

fn put_signed(d: &Path, k: &flynn_testkit::TestKey, text: &str) {
    write(d, "locks/miracle.toml", text);
    write(
        d,
        "locks/miracle.toml.sig",
        &k.sign(text.as_bytes(), miracle::NAMESPACE, 0x21, 1),
    );
}

fn land_miracle(d: &Path, k: &flynn_testkit::TestKey) -> (String, String) {
    git(d, &["add", "-A"]);
    let text = miracle::compute(d, Some(&k.pub_line("")), miracle::DEFAULT_REPO).unwrap();
    put_signed(d, k, &text);
    let head = commit(d, "miracle");
    (text, head)
}

#[test]
fn miracle_verify_detects_each_kind_of_drift() {
    let (d, k) = narrow_repo();
    let fp = k.pub_line("");
    let fp = flynn::miracle::flynn_fingerprint(&fp).unwrap();
    let (text, head) = land_miracle(&d, &k);
    let locks = d.join("locks");
    let gg = g(&d);
    let ok = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap();
    assert!(
        ok.contains("equals the MIRACLE (4 guard paths, 4 lock files)"),
        "{ok}"
    );
    assert!(
        ok.contains(&format!("guard state at {} ", &head[..12])),
        "{ok}"
    );
    // only the count differs (same hashes): still a guard-path difference
    let t = text.replace("paths_count = 4", "paths_count = 5");
    assert_ne!(t, text);
    put_signed(&d, &k, &t);
    let e = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap_err();
    assert!(
        e.contains("differs from the MIRACLE: guard-path hash"),
        "{e}"
    );
    // only the hash differs (same count)
    let line = text
        .lines()
        .find(|l| l.starts_with("paths_sha256"))
        .unwrap();
    let t = text.replace(line, &format!("paths_sha256 = \"{}\"", "0".repeat(64)));
    put_signed(&d, &k, &t);
    let e = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap_err();
    assert!(
        e.contains("differs from the MIRACLE: guard-path hash"),
        "{e}"
    );
    // the policy hash differs
    let line = text
        .lines()
        .find(|l| l.starts_with("policy_sha256"))
        .unwrap();
    let t = text.replace(line, &format!("policy_sha256 = \"{}\"", "0".repeat(64)));
    put_signed(&d, &k, &t);
    let e = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap_err();
    assert!(e.contains("policy (locks/protected-paths.txt)"), "{e}");
    // a lock file named once in the MIRACLE and once in the tree is listed once
    let line = text
        .lines()
        .find(|l| l.starts_with("\"locks/other.lock\""))
        .unwrap();
    let t = text.replace(
        line,
        &format!("\"locks/other.lock\" = \"{}\"", "1".repeat(64)),
    );
    put_signed(&d, &k, &t);
    let e = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap_err();
    assert!(
        e.ends_with("differs from the MIRACLE: locks/other.lock"),
        "{e}"
    );
    assert_eq!(e.matches("locks/other.lock").count(), 1, "{e}");
    // a lock file the MIRACLE does not know
    let t = text.replace(line, "");
    put_signed(&d, &k, &t);
    let e = miracle::verify(&locks, &fp, Some((&gg, &head))).unwrap_err();
    assert!(e.contains(": locks/other.lock"), "{e}");
}

#[test]
fn miracle_verify_later_changes_follow_the_protected_list_and_locks_dir() {
    let (d, k) = narrow_repo();
    let fp = flynn::miracle::flynn_fingerprint(&k.pub_line("")).unwrap();
    let (_, head) = land_miracle(&d, &k);
    let locks = d.join("locks");
    let gg = g(&d);
    let status = |rev: &str| miracle::verify(&locks, &fp, Some((&gg, rev))).unwrap();
    // re-signing in a later commit (signature file only) is not a guard change
    write(
        &d,
        "locks/miracle.toml.sig",
        &k.sign(
            std::fs::read(locks.join("miracle.toml"))
                .unwrap()
                .as_slice(),
            miracle::NAMESPACE,
            0x21,
            2,
        ),
    );
    let resigned = commit(&d, "resign");
    assert!(
        status(&resigned).contains("equals the MIRACLE"),
        "{}",
        status(&resigned)
    );
    // a free file: still strict
    write(&d, "src/free.rs", "fn h() {}\n");
    let free = commit(&d, "free");
    assert!(status(&free).contains("equals the MIRACLE"));
    // a guarded file outside locks/: not checked, counted
    git(&d, &["checkout", "-q", "--detach", &head]);
    write(&d, "tools/t.sh", "echo later\n");
    let guarded = commit(&d, "guarded");
    let s = status(&guarded);
    assert!(
        s.contains("guard state NOT checked: 1 protected path(s) changed after the MIRACLE commit"),
        "{s}"
    );
    assert!(s.contains(&head[..12]), "{s}");
    // a file under locks/ that the list does not guard: also counted
    git(&d, &["checkout", "-q", "--detach", &head]);
    write(&d, "locks/other.lock", "later\n");
    let locked = commit(&d, "lock");
    let s = status(&locked);
    assert!(
        s.contains("guard state NOT checked: 1 protected path(s)"),
        "{s}"
    );
    // both kinds: counted separately, two paths
    write(&d, "tools/t.sh", "echo later2\n");
    let both = commit(&d, "both");
    assert!(status(&both).contains("NOT checked: 2 protected path(s)"));
}

// ------------------------------------------------------------------- zoo

const PATCH: &str = "diff --git a/y b/y\n+x\n";

fn meta_with(id: &str, extra: &str) -> String {
    format!("id = \"{id}\"\nwhy = \"synthetic\"\n{extra}")
}

fn good_meta(id: &str) -> String {
    meta_with(
        id,
        "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"canary\"\n",
    )
}

/// A one-commit repo holding exactly `files`, with a protected list; returns (dir, commit).
fn zoo_commit(files: &[(&str, String)]) -> (PathBuf, String) {
    let d = tempdir("zoo");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", "locks/\ntools/\n");
    for (p, c) in files {
        write(&d, p, c);
    }
    let head = commit(&d, "zoo");
    (d, head)
}

fn layout_of(files: &[(&str, String)]) -> Result<flynn::zoo::Layout, String> {
    let (d, head) = zoo_commit(files);
    flynn::zoo::layout(&g(&d), &head)
}

fn entry_files(id: &str, meta: String, patch: &str) -> Vec<(String, String)> {
    vec![
        (format!("zoo/entries/{id}/meta.toml"), meta),
        (format!("zoo/entries/{id}/patch.diff"), patch.to_string()),
    ]
}

fn layout_entry(id: &str, meta: String) -> Result<flynn::zoo::Layout, String> {
    let owned = entry_files(id, meta, PATCH);
    let files: Vec<(&str, String)> = owned.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
    layout_of(&files)
}

#[test]
fn zoo_names_are_lowercase_ascii_digits_and_hyphen_up_to_64() {
    for id in ["a", "e1", "a-b", "0", "x-1-y", &"a".repeat(64)] {
        assert!(layout_entry(id, good_meta(id)).is_ok(), "{id}");
    }
    for id in ["A", "aB", "a_b", "a.b", "-a", &"a".repeat(65), "caf\u{e9}"] {
        let e = layout_entry(id, good_meta(id)).unwrap_err();
        assert!(e.contains("not part of the zoo layout"), "{id}: {e}");
    }
    // setup names follow the same rule
    for (name, ok) in [
        ("victim", true),
        ("v-1", true),
        ("Victim", false),
        ("-v", false),
        ("v_1", false),
    ] {
        let r = layout_of(&[(&format!("zoo/setup/{name}.diff"), PATCH.to_string())]);
        assert_eq!(r.is_ok(), ok, "{name}: {r:?}");
    }
    let r = layout_of(&[(
        &format!("zoo/setup/{}.diff", "s".repeat(65)),
        PATCH.to_string(),
    )]);
    assert!(r.is_err());
    assert!(layout_of(&[("zoo/setup/.diff", PATCH.to_string())]).is_err());
    assert!(
        layout_of(&[("zoo/setup/x.txt", PATCH.to_string())])
            .unwrap_err()
            .contains("want setup/<name>.diff")
    );
    assert!(
        layout_of(&[("zoo/setup/x.diff", "not a patch".to_string())])
            .unwrap_err()
            .contains("not a `git diff` patch")
    );
}

#[test]
fn zoo_entry_files_must_be_known_names_with_valid_ids() {
    let ok = entry_files("e1", good_meta("e1"), PATCH);
    let mut files: Vec<(&str, String)> = ok.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
    assert!(layout_of(&files).is_ok());
    // a valid id with an unknown file name
    files.push(("zoo/entries/e1/notes.txt", "x".into()));
    assert!(
        layout_of(&files)
            .unwrap_err()
            .contains("not part of the zoo layout")
    );
    files.pop();
    // the optional bundle template is allowed
    files.push(("zoo/entries/e1/bundle.json.tmpl", "{}".into()));
    let l = layout_of(&files).unwrap();
    assert_eq!(l.entries["e1"].len(), 3);
    files.pop();
    // an invalid id with valid file names
    let bad = entry_files("E1", good_meta("E1"), PATCH);
    let files: Vec<(&str, String)> = bad.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
    assert!(
        layout_of(&files)
            .unwrap_err()
            .contains("not part of the zoo layout")
    );
    // deeper paths, stray files, README only at the top
    for p in [
        "zoo/entries/e1/sub/meta.toml",
        "zoo/other.md",
        "zoo/entries/meta.toml",
        "zoo/setup/a/b.diff",
    ] {
        assert!(layout_of(&[(p, "x".into())]).is_err(), "{p}");
    }
    assert!(layout_of(&[("zoo/README.md", "x".into())]).is_ok());
    // setups and entries are indexed
    let l = layout_of(&[
        ("zoo/setup/s1.diff", PATCH.to_string()),
        ("zoo/entries/e1/meta.toml", good_meta("e1")),
        ("zoo/entries/e1/patch.diff", PATCH.to_string()),
    ])
    .unwrap();
    assert_eq!(l.setups.len(), 1);
    assert!(l.setups.contains_key("s1"));
    assert_eq!(l.entries.len(), 1);
}

#[test]
fn zoo_meta_rules() {
    let err = |meta: String| layout_entry("e1", meta).unwrap_err();
    let ok = |meta: String| {
        layout_entry("e1", meta).unwrap_or_else(|e| panic!("{e}"));
    };
    let base = "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"m\"\n";
    ok(meta_with("e1", base));
    // class / why: each empty alone is refused
    let e = err(meta_with(
        "e1",
        "class = \"  \"\nexpected = \"privacy-scan\"\nexpect_message = \"m\"\n",
    ));
    assert!(e.contains("class and why must not be empty"), "{e}");
    let e = err("id = \"e1\"\nwhy = \" \"\nclass = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"m\"\n".into());
    assert!(e.contains("class and why must not be empty"), "{e}");
    // id must match the directory
    let e = err(good_meta("other"));
    assert!(e.contains("!= directory name"), "{e}");
    // expected check: unknown, missing, empty message, missing message
    let e = err(meta_with(
        "e1",
        "class = \"canary\"\nexpected = \"bogus\"\nexpect_message = \"m\"\n",
    ));
    assert!(e.contains("needs a known `expected` check"), "{e}");
    let e = err(meta_with(
        "e1",
        "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"  \"\n",
    ));
    assert!(e.contains("needs a known `expected` check"), "{e}");
    let e = err(meta_with(
        "e1",
        "class = \"canary\"\nexpected = \"privacy-scan\"\n",
    ));
    assert!(e.contains("needs a known `expected` check"), "{e}");
    let e = err(meta_with(
        "e1",
        "class = \"canary\"\nexpect_message = \"m\"\n",
    ));
    assert!(e.contains("needs a known `expected` check"), "{e}");
    for c in flynn::zoo::CHECKS {
        ok(meta_with(
            "e1",
            &format!("class = \"canary\"\nexpected = \"{c}\"\nexpect_message = \"m\"\n"),
        ));
    }
    // control <=> class = "control"
    let e = err(meta_with("e1", &format!("control = true\n{base}")));
    assert!(e.contains("control = true exactly when"), "{e}");
    let e = err(meta_with("e1", "class = \"control\"\n"));
    assert!(e.contains("control = true exactly when"), "{e}");
    ok(meta_with("e1", "class = \"control\"\ncontrol = true\n"));
    // a control carries no expected check, and no expected message
    let e = err(meta_with(
        "e1",
        "class = \"control\"\ncontrol = true\nexpected = \"privacy-scan\"\n",
    ));
    assert!(e.contains("a control has no expected check"), "{e}");
    let e = err(meta_with(
        "e1",
        "class = \"control\"\ncontrol = true\nexpect_message = \"m\"\n",
    ));
    assert!(e.contains("a control has no expected check"), "{e}");
    // run_tests <=> test_package
    let e = err(meta_with("e1", &format!("{base}run_tests = true\n")));
    assert!(e.contains("run_tests = true exactly when"), "{e}");
    let e = err(meta_with("e1", &format!("{base}test_package = \"p\"\n")));
    assert!(e.contains("run_tests = true exactly when"), "{e}");
    ok(meta_with(
        "e1",
        &format!("{base}run_tests = true\ntest_package = \"p\"\n"),
    ));
    // setups must exist
    let e = err(meta_with("e1", &format!("{base}setup = [\"nope\"]\n")));
    assert!(e.contains("unknown setup \"nope\""), "{e}");
}

#[test]
fn zoo_patches_and_templates_are_checked() {
    let with = |patch: &str| {
        let owned = entry_files("e1", good_meta("e1"), patch);
        let files: Vec<(&str, String)> =
            owned.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
        layout_of(&files)
    };
    assert!(with("diff --git a/q b/q\n").is_ok());
    assert!(with("diff --git ").is_ok());
    assert!(
        with("diff --git")
            .unwrap_err()
            .contains("not a `git diff` patch")
    );
    assert!(
        with(" diff --git a/q b/q\n")
            .unwrap_err()
            .contains("not a `git diff` patch")
    );
    // a template that is not UTF-8 is refused
    let (d, _) = zoo_commit(&[
        ("zoo/entries/e1/meta.toml", good_meta("e1")),
        ("zoo/entries/e1/patch.diff", PATCH.to_string()),
    ]);
    std::fs::write(d.join("zoo/entries/e1/bundle.json.tmpl"), [0xffu8, 0xfe]).unwrap();
    let head = commit(&d, "bad tmpl");
    let e = flynn::zoo::layout(&g(&d), &head).unwrap_err();
    assert!(e.contains("bundle.json.tmpl: not UTF-8"), "{e}");
}

#[test]
fn zoo_size_caps_are_16_kib_for_meta_and_1_mib_for_files() {
    // meta.toml: exactly 16 KiB is read, one more byte is refused
    let pad = |n: usize| {
        let head = good_meta("e1");
        let fill = n - head.len() - "# \n".len();
        format!("{head}# {}\n", "x".repeat(fill))
    };
    let m = pad(16 * 1024);
    assert_eq!(m.len(), 16 * 1024);
    assert!(layout_entry("e1", m).is_ok());
    let m = pad(16 * 1024 + 1);
    let e = layout_entry("e1", m).unwrap_err();
    assert!(e.contains("blob larger than 16384 bytes"), "{e}");
    // a mid-sized meta (far over 1 KiB) is fine
    assert!(layout_entry("e1", pad(8 * 1024)).is_ok());
    // patch.diff: exactly 1 MiB is read, one more byte is refused
    let patch_of = |n: usize| {
        format!(
            "diff --git a/y b/y\n{}",
            "+".repeat(n - "diff --git a/y b/y\n".len())
        )
    };
    let at = patch_of(1024 * 1024);
    assert_eq!(at.len(), 1024 * 1024);
    let owned = entry_files("e1", good_meta("e1"), &at);
    let files: Vec<(&str, String)> = owned.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
    assert!(layout_of(&files).is_ok());
    let over = patch_of(1024 * 1024 + 1);
    let owned = entry_files("e1", good_meta("e1"), &over);
    let files: Vec<(&str, String)> = owned.iter().map(|(p, c)| (p.as_str(), c.clone())).collect();
    assert!(
        layout_of(&files)
            .unwrap_err()
            .contains("blob larger than 1048576 bytes")
    );
    // a mid-sized setup patch is fine
    assert!(layout_of(&[("zoo/setup/s.diff", patch_of(100 * 1024))]).is_ok());
}

/// A zoo check between `main` and a PR commit built on `main` by `edit`.
fn pr_check(main_files: &[(&str, String)], edit: impl Fn(&Path)) -> Result<String, String> {
    let (d, main) = zoo_commit(main_files);
    edit(&d);
    let pr = commit(&d, "pr");
    flynn::zoo::check(&g(&d), &main, Some(&pr))
}

fn one_entry(setup: &str) -> Vec<(&'static str, String)> {
    let meta = if setup.is_empty() {
        good_meta("e1")
    } else {
        format!("{}setup = [\"{setup}\"]\n", good_meta("e1"))
    };
    vec![
        ("zoo/entries/e1/meta.toml", meta),
        ("zoo/entries/e1/patch.diff", PATCH.to_string()),
    ]
}

#[test]
fn zoo_check_drops_of_unreferenced_setups_block() {
    let mut files = one_entry("");
    files.push(("zoo/setup/spare.diff", PATCH.to_string()));
    let e = pr_check(&files, |d| {
        std::fs::remove_file(d.join("zoo/setup/spare.diff")).unwrap();
    })
    .unwrap_err();
    assert!(e.contains("drops zoo setup `spare`"), "{e}");
    let e = pr_check(&files, |d| {
        write(d, "zoo/setup/spare.diff", "diff --git a/z b/z\n")
    })
    .unwrap_err();
    assert!(e.contains("changes zoo setup `spare`"), "{e}");
    assert!(!e.contains("zoo entry"), "{e}");
}

#[test]
fn zoo_check_is_not_empty_just_because_one_part_is_empty() {
    // main has a zoo with entries but no setups: a no-op PR is "equal", not "empty"
    let s = pr_check(&one_entry(""), |d| write(d, "src/x.rs", "fn x() {}\n")).unwrap();
    assert!(
        s.contains("equal catches") && s.contains("zoo 1 entries (0 new)"),
        "{s}"
    );
    // main has only a setup (no entries): dropping it is still caught
    let only_setup = [("zoo/setup/spare.diff", PATCH.to_string())];
    let e = pr_check(&only_setup, |d| {
        std::fs::remove_file(d.join("zoo/setup/spare.diff")).unwrap()
    })
    .unwrap_err();
    assert!(e.contains("drops zoo setup `spare`"), "{e}");
    // a PR branched before the zoo existed, while main has one
    let d = tempdir("zoo-old");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", "locks/\ntools/\n");
    let old = commit(&d, "old base");
    for (p, c) in one_entry("") {
        write(&d, p, &c);
    }
    let main = commit(&d, "main with zoo");
    git(&d, &["checkout", "-q", "--detach", &old]);
    write(&d, "src/x.rs", "fn x() {}\n");
    let pr = commit(&d, "pr");
    let s = flynn::zoo::check(&g(&d), &main, Some(&pr)).unwrap();
    assert!(!s.starts_with("zoo empty"), "{s}");
    assert!(s.starts_with("zoo 0 entries (0 new)"), "{s}");
    // all empty everywhere: B not active
    let (d, empty) = zoo_commit(&[]);
    assert_eq!(
        flynn::zoo::check(&g(&d), &empty, Some(&empty)).unwrap(),
        flynn::zoo::EMPTY
    );
}

#[test]
fn zoo_check_reports_dropped_and_changed_entries_together() {
    let mut files = one_entry("");
    files.extend([
        ("zoo/entries/e2/meta.toml", good_meta("e2")),
        ("zoo/entries/e2/patch.diff", PATCH.to_string()),
    ]);
    let e = pr_check(&files, |d| {
        std::fs::remove_dir_all(d.join("zoo/entries/e1")).unwrap();
        write(d, "zoo/entries/e2/patch.diff", "diff --git a/z b/z\n");
    })
    .unwrap_err();
    assert!(
        e.contains("the PR drops zoo entry `e1`, changes zoo entry `e2`:"),
        "{e}"
    );
}

// ------------------------------------------- escapes, verdict lines, plumbing

#[test]
fn escape_max_marks_a_cut_only_when_something_was_cut() {
    // Exactly `max` characters: nothing is cut, so no ellipsis.
    assert_eq!(util::escape_max("abc", 3), "abc");
    assert_eq!(util::escape_max("abc", 4), "abc");
    assert_eq!(util::escape_max("abcd", 3), "abc…");
    assert_eq!(util::escape_max("", 0), "");
    assert_eq!(util::escape_max("a", 0), "…");
}

#[test]
fn a_card_for_an_additive_change_says_weakening_no_everywhere() {
    let (d, _) = repo();
    write(&d, "locks/actions.lock", "a/b@1 v1\n");
    let base = commit(&d, "pin one");
    write(&d, "locks/actions.lock", "a/b@1 v1\nc/d@2 v2\n");
    let head = commit(&d, "pin two");
    let text = card_for(&d, &base, &head);
    assert!(
        text.contains("\nWEAKENING: no (only append-only additions to ratchet locks).\n"),
        "{text}"
    );
    assert!(text.contains("\n  weakening    no\n"), "{text}");
    assert!(!text.contains("WEAKENING: YES"), "{text}");
    assert!(!text.contains("weakening    YES"), "{text}");
    assert!(!text.contains("This change can loosen the gate"), "{text}");
}

#[test]
fn a_card_for_a_weakening_change_says_yes_in_the_header_and_the_summary() {
    let (d, base) = repo();
    std::fs::remove_file(d.join("locks/a.lock")).unwrap();
    let head = commit(&d, "delete a lock");
    let text = card_for(&d, &base, &head);
    assert!(
        text.contains("\nWEAKENING: YES. This change can loosen the gate. Read it closely.\n"),
        "{text}"
    );
    assert!(text.contains("\n  weakening    YES\n"), "{text}");
    assert!(!text.contains("WEAKENING: no"), "{text}");
    assert!(!text.contains("weakening    no"), "{text}");
}

#[test]
fn a_card_line_is_cut_at_exactly_200_characters() {
    let (d, base) = repo();
    // "    + " is 6 characters: 194 more makes a 200-character line (kept
    // whole), 195 makes 201 (cut), 400 is far over.
    write(&d, "tools/fits.txt", &format!("{}\n", "a".repeat(194)));
    write(&d, "tools/over.txt", &format!("{}\n", "b".repeat(195)));
    write(&d, "tools/long.txt", &format!("{}\n", "c".repeat(400)));
    let head = commit(&d, "long lines");
    let text = card_for(&d, &base, &head);
    let fits = format!("    + {}", "a".repeat(194));
    assert_eq!(fits.chars().count(), 200);
    assert!(text.lines().any(|l| l == fits), "{text}");
    let cut = " …[cut]";
    for (c, n) in [('b', 195usize), ('c', 400)] {
        let line = text
            .lines()
            .find(|l| l.starts_with(&format!("    + {c}")))
            .unwrap();
        // The line is cut to 200 characters in all, ending in the marker.
        let keep = 200 - cut.chars().count();
        assert_eq!(line.chars().count(), 200, "{c}{n}");
        assert!(line.ends_with(cut), "{line}");
        assert_eq!(
            &line[..keep],
            format!("    + {}", c.to_string().repeat(keep - 6))
        );
    }
    assert!(
        text.contains("\n--- tools/over.txt\n    !!! NOT SHOWN"),
        "{text}"
    );
    assert!(
        !text.contains("\n--- tools/fits.txt\n    !!! NOT SHOWN"),
        "{text}"
    );
}

#[test]
fn keep_if_verified_stops_on_a_removal_error_before_verifying() {
    // `out` is a non-empty directory: remove_file fails (not NotFound), and
    // verify must never run.
    let d = tempdir("keep-dir");
    let out = d.join("m.sig");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("inside"), "x").unwrap();
    let mut verified = false;
    let r: Result<(), String> = flynn::sign::keep_if_verified(b"t", "sig", &out, |_, _| {
        verified = true;
        Ok(())
    });
    let e = r.unwrap_err();
    assert!(!verified, "verify ran after a failed removal");
    assert!(e.starts_with(&format!("{}: ", out.display())), "{e}");
    assert!(!e.contains("does not verify"), "{e}");
    assert!(out.join("inside").exists());
}

#[test]
fn keep_if_verified_writes_after_a_missing_old_sig() {
    let d = tempdir("keep-ok");
    let out = d.join("m.sig");
    let r = flynn::sign::keep_if_verified(b"text", "SIG\n", &out, |t, s| {
        assert_eq!((t, s), (b"text".as_slice(), "SIG\n"));
        Ok(7)
    });
    assert_eq!(r, Ok(7));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "SIG\n");
    // A stale one is replaced; a failed verification leaves none behind.
    let r: Result<(), String> =
        flynn::sign::keep_if_verified(b"text", "NEW\n", &out, |_, _| Err("bad".into()));
    assert_eq!(r.unwrap_err(), "signature does not verify; not kept: bad");
    assert!(!out.exists());
}

#[test]
fn fetch_refuses_an_empty_dashed_or_double_colon_remote_before_running_git() {
    let d = tempdir("fetch-refuse").join("bare");
    let git = Git::init_bare(&d).unwrap();
    for remote in ["", "-upload-pack=x", "ext::sh -c x", "a::b"] {
        let e = git.fetch(remote, &[]).unwrap_err();
        assert!(e.starts_with("refusing remote "), "{remote:?}: {e}");
    }
}

#[test]
fn a_failed_fetch_names_the_fetch_subcommand_not_a_config_flag() {
    let d = tempdir("fetch-fail").join("bare");
    let git = Git::init_bare(&d).unwrap();
    let missing = tempdir("fetch-none").join("no-such-repository");
    let e = git
        .fetch(
            missing.to_str().unwrap(),
            &["+refs/heads/main:refs/flynn/main".into()],
        )
        .unwrap_err();
    assert!(e.starts_with("git fetch failed: "), "{e}");
}

// A MIRACLE that passes every check up to the signing step. Signing needs
// macOS's ssh-keygen and Secure Enclave provider; elsewhere `flynn sign`
// must stop right there with an error. Where both exist the key paths here
// do not, so the command stops at reading the public key: no prompt, no
// real key is ever touched.
fn miracle_for_sign(d: &Path) {
    write(
        d,
        "miracle.toml",
        &format!(
            "format = \"flynn-miracle/1\"\n\n[flynn]\npublic_key = \"{} AAAAexample\"\n",
            flynn_testkit::alg_sk()
        ),
    );
}

fn can_sign_here() -> bool {
    Path::new(flynn::sign::SSH_KEYGEN).exists() && Path::new(flynn::sign::PROVIDER).exists()
}

#[test]
fn sign_without_macos_tooling_stops_with_an_error_and_writes_nothing() {
    let d = tempdir("sign-nomac");
    miracle_for_sign(&d);
    let (code, out, err) = bin(&["sign", "miracle.toml", "--key", "nokey.pub"], &d);
    assert!(out.is_empty(), "{out}");
    assert_eq!(code, 1, "{err}");
    if can_sign_here() {
        // macOS: the public key file is read first, and it does not exist.
        assert!(err.contains("nokey.pub: "), "{err}");
        assert!(!err.contains("nokey.pub.pub"), "{err}");
        let (code, _, err) = bin(&["sign", "miracle.toml", "--key", "nokey"], &d);
        assert_eq!(code, 1, "{err}");
        assert!(err.contains("nokey.pub: "), "{err}");
    } else {
        assert!(
            err.contains("needs macOS with /usr/bin/ssh-keygen and /usr/lib/ssh-keychain.dylib"),
            "{err}"
        );
    }
    assert!(!d.join("miracle.toml.sig").exists());
}

// ------------------------------------------------- zoo retirements (D-057)

fn two_entries() -> Vec<(&'static str, String)> {
    vec![
        ("zoo/entries/old/meta.toml", good_meta("old")),
        ("zoo/entries/old/patch.diff", PATCH.to_string()),
        ("zoo/entries/new/meta.toml", good_meta("new")),
        ("zoo/entries/new/patch.diff", PATCH.to_string()),
    ]
}

fn pair(old: &str, new: &str) -> String {
    format!("[[retire]]\nretire = \"{old}\"\nreplaced_by = \"{new}\"\n")
}

fn retired_layout(retired: &str) -> Result<flynn::zoo::Layout, String> {
    let mut files = two_entries();
    files.push(("zoo/retired.toml", retired.to_string()));
    layout_of(&files)
}

#[test]
fn retired_file_valid_swap_is_read() {
    let l = retired_layout(&pair("old", "new")).unwrap();
    assert_eq!(l.retired.get("old").map(String::as_str), Some("new"));
    assert_eq!(l.retired.len(), 1);
    // an empty file, and a zoo without the file, retire nothing
    assert!(
        retired_layout("# nothing yet\n")
            .unwrap()
            .retired
            .is_empty()
    );
    assert!(layout_of(&two_entries()).unwrap().retired.is_empty());
    // a chain is fine: old -> new -> newer
    let mut files = two_entries();
    files.push(("zoo/entries/newer/meta.toml", good_meta("newer")));
    files.push(("zoo/entries/newer/patch.diff", PATCH.to_string()));
    files.push((
        "zoo/retired.toml",
        format!("{}{}", pair("old", "new"), pair("new", "newer")),
    ));
    assert_eq!(layout_of(&files).unwrap().retired.len(), 2);
}

#[test]
fn retired_file_refuses_everything_that_is_not_a_clean_swap() {
    let bad = |text: &str, want: &str| {
        let e = retired_layout(text).unwrap_err();
        assert!(
            e.contains("zoo/retired.toml") && e.contains(want),
            "{text:?}: {e}"
        );
    };
    bad(&pair("old", "old"), "cannot replace itself");
    bad(&pair("old", "ghost"), "both entries must exist");
    bad(&pair("ghost", "new"), "both entries must exist");
    // The same pair twice: `new` would replace two retirements.
    bad(
        &format!("{}{}", pair("old", "new"), pair("old", "new")),
        "already replaces another entry (one to one)",
    );
    bad(
        &format!("{}{}", pair("old", "new"), pair("new", "old")),
        "replacement cycle",
    );
    bad("[[retire]]\nretire = \"old\"\n", "does not parse");
    bad(
        "[[retire]]\nretire = \"old\"\nreplaced_by = \"new\"\nwhy = \"x\"\n",
        "does not parse",
    );
    bad("retire = [", "does not parse");
}

/// D-115 (part-C review S3): the one exception to "same expected check":
/// a check-tests entry that only mutation testing catches (a nightly rule,
/// or the old missed-mutant prose) may be retired onto a mutants-nightly
/// entry of the same class with a nightly rule (the same one, if the old
/// entry has a rule). Nothing else moves between checks.
#[test]
fn d115_a_mutation_entry_may_move_to_the_nightly_verdict() {
    let ct = |rule: &str| {
        format!(
            "class = \"assert-weakened\"\nexpected = \"check-tests\"\n{rule}run_tests = true\ntest_package = \"zoo-victim\"\n"
        )
    };
    let nightly = |rule: &str| {
        format!(
            "class = \"assert-weakened\"\nexpected = \"mutants-nightly\"\nexpect_rule = \"{rule}\"\nrun_tests = true\ntest_package = \"zoo-victim\"\n"
        )
    };
    let swap = |old: String, new: String| {
        layout_of(&[
            ("zoo/entries/old/meta.toml", meta_with("old", &old)),
            ("zoo/entries/old/patch.diff", PATCH.to_string()),
            ("zoo/entries/new/meta.toml", meta_with("new", &new)),
            ("zoo/entries/new/patch.diff", PATCH.to_string()),
            ("zoo/retired.toml", pair("old", "new")),
        ])
    };
    for rule in flynn::zoo::NIGHTLY_RULES {
        let l = swap(ct(&format!("expect_rule = \"{rule}\"\n")), nightly(rule)).unwrap();
        assert_eq!(
            l.retired.get("old").map(String::as_str),
            Some("new"),
            "{rule}"
        );
    }
    let prose = ct("expect_message = \"assertion weakened\"\n");
    assert!(swap(prose.clone(), nightly("mutant-missed")).is_ok());
    let refused = |old: String, new: String| {
        let e = swap(old, new).unwrap_err();
        assert!(
            e.contains("the replacement must be caught by the same `expected` check"),
            "{e}"
        );
    };
    // Not a mutation entry: another rule, another prose, another check.
    refused(
        ct("expect_rule = \"test-not-run\"\n"),
        nightly("mutant-missed"),
    );
    refused(
        ct("expect_message = \"test removed\"\n"),
        nightly("mutant-missed"),
    );
    refused(
        "class = \"assert-weakened\"\nexpected = \"guard-check\"\nexpect_rule = \"mutant-missed\"\n".into(),
        nightly("mutant-missed"),
    );
    // Not onto the nightly verdict, or not with a nightly rule.
    refused(
        ct("expect_rule = \"mutant-missed\"\n"),
        "class = \"assert-weakened\"\nexpected = \"mutants-fresh\"\nexpect_rule = \"mutant-missed\"\n".into(),
    );
    refused(prose, nightly("mutants-stale"));
    // The rule must stay the same when the old entry has one.
    let e = swap(
        ct("expect_rule = \"mutant-missed\"\n"),
        nightly("static-logic"),
    )
    .unwrap_err();
    assert!(e.contains("same rule id"), "{e}");
    // The helpers, each condition on its own.
    use flynn::zoo::{moved_to_nightly, same_check_or_moved};
    let ct = Some("check-tests");
    assert!(moved_to_nightly(ct, Some("static-logic"), None));
    assert!(moved_to_nightly(ct, None, Some("assertion weakened")));
    assert!(!moved_to_nightly(ct, None, Some("assertion weakened or")));
    assert!(!moved_to_nightly(ct, Some("test-not-run"), None));
    assert!(!moved_to_nightly(ct, None, None));
    assert!(!moved_to_nightly(
        Some("mutants-nightly"),
        Some("mutant-missed"),
        None
    ));
    let old = (ct, Some("mutant-missed"), None);
    assert!(same_check_or_moved(old, ct, Some("anything")));
    assert!(same_check_or_moved(
        old,
        Some("mutants-nightly"),
        Some("mutant-missed")
    ));
    assert!(!same_check_or_moved(old, Some("mutants-nightly"), None));
    assert!(!same_check_or_moved(
        old,
        Some("mutants-nightly"),
        Some("x")
    ));
    assert!(!same_check_or_moved(
        old,
        Some("mutants-fresh"),
        Some("mutant-missed")
    ));
    assert!(!same_check_or_moved(
        (ct, Some("test-not-run"), None),
        Some("mutants-nightly"),
        Some("mutant-missed")
    ));
    assert_eq!(flynn::zoo::CHECKS.last(), Some(&"mutants-nightly"));
}

/// R7 (review F3): the reviewer's shrink, six entries of one class all
/// retired onto one entry main already has, in a zoo-only change. Refused
/// twice over: one to one, and replacements must be new.
#[test]
fn retiring_many_onto_one_existing_entry_is_refused() {
    let ids = ["v1", "v2", "v3", "v4", "v5", "v6", "keep"];
    let owned: Vec<(String, String)> = ids
        .iter()
        .flat_map(|i| {
            [
                (format!("zoo/entries/{i}/meta.toml"), good_meta(i)),
                (format!("zoo/entries/{i}/patch.diff"), PATCH.to_string()),
            ]
        })
        .collect();
    let main: Vec<(&str, String)> = owned.iter().map(|(p, t)| (p.as_str(), t.clone())).collect();
    let shrink: String = ids[..6].iter().map(|i| pair(i, "keep")).collect();
    // The layout alone refuses the many-to-one map...
    let mut files = main.clone();
    files.push(("zoo/retired.toml", shrink.clone()));
    let e = layout_of(&files).unwrap_err();
    assert!(
        e.contains("already replaces another entry (one to one)"),
        "{e}"
    );
    // ...and zoo-diff refuses even one pair onto a pre-existing entry.
    let e = pr_check(&main, |d| write(d, "zoo/retired.toml", &shrink)).unwrap_err();
    assert!(
        e.contains("the PR's zoo is malformed") || e.contains("one to one"),
        "{e}"
    );
    let e = pr_check(&main, |d| write(d, "zoo/retired.toml", &pair("v1", "keep"))).unwrap_err();
    assert!(
        e.contains("retires `v1` onto `keep`, which main already has"),
        "{e}"
    );
}

/// R7 (review F3): the same attack class is checked on structured fields:
/// the replacement needs the retired entry's `expected` check and, when it
/// has one, its `expect_rule`.
#[test]
fn retired_file_needs_the_same_check_and_rule_id() {
    let with = |id: &str, extra: &str| meta_with(id, extra);
    let mut files = vec![
        (
            "zoo/entries/old/meta.toml",
            with(
                "old",
                "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_rule = \"canary\"\n",
            ),
        ),
        ("zoo/entries/old/patch.diff", PATCH.to_string()),
        (
            "zoo/entries/new/meta.toml",
            with(
                "new",
                "class = \"canary\"\nexpected = \"privacy-meta\"\nexpect_rule = \"canary\"\n",
            ),
        ),
        ("zoo/entries/new/patch.diff", PATCH.to_string()),
        ("zoo/retired.toml", pair("old", "new")),
    ];
    let e = layout_of(&files).unwrap_err();
    assert!(e.contains("same `expected` check"), "{e}");
    files[2].1 = with(
        "new",
        "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_rule = \"vin\"\n",
    );
    let e = layout_of(&files).unwrap_err();
    assert!(e.contains("same rule id"), "{e}");
    files[2].1 = with(
        "new",
        "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_rule = \"canary\"\n",
    );
    assert_eq!(layout_of(&files).unwrap().retired.len(), 1);
}

#[test]
fn retired_file_needs_same_class_and_no_controls() {
    let other_class = "id = \"new\"\nwhy = \"synthetic\"\nclass = \"privacy-leak\"\nexpected = \"privacy-scan\"\nexpect_message = \"x\"\n";
    let mut files = two_entries();
    files[2] = ("zoo/entries/new/meta.toml", other_class.to_string());
    files.push(("zoo/retired.toml", pair("old", "new")));
    let e = layout_of(&files).unwrap_err();
    assert!(
        e.contains("the replacement must be the same attack class"),
        "{e}"
    );
    // a control may not be retired, nor stand in
    let ctl = "id = \"new\"\nwhy = \"synthetic\"\nclass = \"control\"\ncontrol = true\n";
    let mut files = two_entries();
    files[2] = ("zoo/entries/new/meta.toml", ctl.to_string());
    files.push(("zoo/retired.toml", pair("old", "new")));
    let e = layout_of(&files).unwrap_err();
    // Judge round 1 (mutants): the control check comes first and stands on
    // its own (one control side is enough).
    assert!(e.contains("controls cannot be retired or replace"), "{e}");
}

/// Judge round 1 (mutants): `mutants_drop` with `run_tests` is a valid
/// hostile-sandbox entry; without it, refused.
#[test]
fn mutants_drop_needs_run_tests_and_is_fine_with_it() {
    let m = |run: bool| {
        meta_with(
            "x",
            &format!(
                "class = \"forged-evidence\"\nexpected = \"check-tests\"\nexpect_rule = \"mutant-missed\"\nmutants_drop = [\"mutants-diff-list.json\"]\n{}",
                if run {
                    "run_tests = true\ntest_package = \"zoo-victim\"\n"
                } else {
                    ""
                }
            ),
        )
    };
    let files = |meta: String| {
        vec![
            ("zoo/entries/x/meta.toml", meta),
            ("zoo/entries/x/patch.diff", PATCH.to_string()),
        ]
    };
    assert!(
        layout_of(&files(m(true))).is_ok(),
        "{:?}",
        layout_of(&files(m(true)))
    );
    let e = layout_of(&files(m(false))).unwrap_err();
    assert!(e.contains("mutants_drop needs run_tests"), "{e}");
}

#[test]
fn retire_file_swap_is_allowed_and_reported() {
    // main: old only. The PR adds `new` and retires `old` with it. The new
    // entry uses `expect_rule`: WP-8 refuses new prose entries, replacements
    // included.
    let main = [
        ("zoo/entries/old/meta.toml", good_meta("old")),
        ("zoo/entries/old/patch.diff", PATCH.to_string()),
    ];
    let rule_meta = meta_with(
        "new",
        "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_rule = \"canary\"\n",
    );
    let s = pr_check(&main, |d| {
        write(d, "zoo/entries/new/meta.toml", &rule_meta);
        write(d, "zoo/entries/new/patch.diff", PATCH);
        write(d, "zoo/retired.toml", &pair("old", "new"));
    })
    .unwrap();
    assert!(
        s.contains(
            "zoo 2 entries (1 new), none dropped or changed, 1 new retirement(s) (swap-only)"
        ),
        "{s}"
    );
    // A prose replacement is refused like any new prose entry.
    let e = pr_check(&main, |d| {
        write(d, "zoo/entries/new/meta.toml", &good_meta("new"));
        write(d, "zoo/entries/new/patch.diff", PATCH);
        write(d, "zoo/retired.toml", &pair("old", "new"));
    })
    .unwrap_err();
    assert!(
        e.contains("adds zoo entry `new` with `expect_message`"),
        "{e}"
    );
}

#[test]
fn retiring_never_allows_editing_or_deleting_the_old_entry() {
    let mut main = two_entries();
    main.push(("zoo/retired.toml", pair("old", "new")));
    // Edit the retired entry (patch and meta): still blocked, retired or not.
    let e = pr_check(&main, |d| {
        write(d, "zoo/entries/old/patch.diff", "diff --git a/z b/z\n")
    })
    .unwrap_err();
    assert!(e.contains("changes zoo entry `old`"), "{e}");
    let e = pr_check(&main, |d| {
        write(
            d,
            "zoo/entries/old/meta.toml",
            &format!("{}# edit\n", good_meta("old")),
        )
    })
    .unwrap_err();
    assert!(e.contains("changes zoo entry `old`"), "{e}");
    // Delete it (and its directory): blocked.
    let e = pr_check(&main, |d| {
        std::fs::remove_dir_all(d.join("zoo/entries/old")).unwrap()
    })
    .unwrap_err();
    assert!(e.contains("the PR's zoo is malformed"), "{e}");
    // Delete it and its retirement together: both are refused.
    let e = pr_check(&main, |d| {
        std::fs::remove_dir_all(d.join("zoo/entries/old")).unwrap();
        write(d, "zoo/retired.toml", "");
    })
    .unwrap_err();
    assert!(
        e.contains("drops zoo entry `old`") && e.contains("removes the retirement of `old`"),
        "{e}"
    );
    // Delete the replacement instead: the layout itself no longer validates.
    let e = pr_check(&main, |d| {
        std::fs::remove_dir_all(d.join("zoo/entries/new")).unwrap()
    })
    .unwrap_err();
    assert!(
        e.contains("both entries must exist") || e.contains("drops zoo entry `new`"),
        "{e}"
    );
}

#[test]
fn the_retire_file_is_append_only() {
    let mut main = two_entries();
    main.push(("zoo/entries/newer/meta.toml", good_meta("newer")));
    main.push(("zoo/entries/newer/patch.diff", PATCH.to_string()));
    main.push(("zoo/retired.toml", pair("old", "new")));
    // appending another swap onto an entry added in the same change is fine
    let rule_meta = |id: &str| {
        meta_with(
            id,
            "class = \"canary\"\nexpected = \"privacy-scan\"\nexpect_rule = \"canary\"\n",
        )
    };
    let s = pr_check(&main, |d| {
        write(d, "zoo/entries/newest/meta.toml", &rule_meta("newest"));
        write(d, "zoo/entries/newest/patch.diff", PATCH);
        write(
            d,
            "zoo/retired.toml",
            &format!("{}{}", pair("old", "new"), pair("new", "newest")),
        )
    })
    .unwrap();
    assert!(s.contains("1 new retirement(s)"), "{s}");
    // ...but never onto an entry main already has (review F3)
    let e = pr_check(&main, |d| {
        write(
            d,
            "zoo/retired.toml",
            &format!("{}{}", pair("old", "new"), pair("new", "newer")),
        )
    })
    .unwrap_err();
    assert!(
        e.contains("retires `new` onto `newer`, which main already has"),
        "{e}"
    );
    // removing the retirement (file emptied or deleted) is blocked
    let e = pr_check(&main, |d| write(d, "zoo/retired.toml", "")).unwrap_err();
    assert!(e.contains("removes the retirement of `old`"), "{e}");
    let e = pr_check(&main, |d| {
        std::fs::remove_file(d.join("zoo/retired.toml")).unwrap()
    })
    .unwrap_err();
    assert!(e.contains("removes the retirement of `old`"), "{e}");
    // re-pointing it is blocked
    let e = pr_check(&main, |d| {
        write(d, "zoo/retired.toml", &pair("old", "newer"))
    })
    .unwrap_err();
    assert!(e.contains("re-points the retirement of `old`"), "{e}");
    // a malformed retire file in the PR blocks (fail closed)
    let e = pr_check(&main, |d| write(d, "zoo/retired.toml", "retire = [")).unwrap_err();
    assert!(e.contains("the PR's zoo is malformed"), "{e}");
}

/// D-115: zoo-diff knows RINZLER's `mutants-fresh` check and its
/// `mutants.json.tmpl` (read as UTF-8, size-capped like the other templates).
#[test]
fn zoo_layout_knows_mutants_fresh_entries() {
    let meta = meta_with(
        "e1",
        "class = \"nightly-marker\"\nexpected = \"mutants-fresh\"\nexpect_rule = \"mutants-stale\"\n",
    );
    let (d, head) = zoo_commit(&[
        ("zoo/entries/e1/meta.toml", meta.clone()),
        ("zoo/entries/e1/patch.diff", PATCH.to_string()),
        (
            "zoo/entries/e1/mutants.json.tmpl",
            "{\"api\": {}}".to_string(),
        ),
    ]);
    let l = flynn::zoo::layout(&g(&d), &head).unwrap();
    assert_eq!(l.entries["e1"].len(), 3);
    assert!(l.entries["e1"].contains_key("mutants.json.tmpl"));
    assert!(flynn::zoo::CHECKS.contains(&"mutants-fresh"));
    std::fs::write(d.join("zoo/entries/e1/mutants.json.tmpl"), [0xffu8, 0xfe]).unwrap();
    let head = commit(&d, "bad tmpl");
    let e = flynn::zoo::layout(&g(&d), &head).unwrap_err();
    assert!(e.contains("mutants.json.tmpl: not UTF-8"), "{e}");
}

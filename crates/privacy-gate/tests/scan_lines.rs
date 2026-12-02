//! Library-level tests of the scanner: exact line numbers, line hashes, decode depth,
//! wrapped base64 blocks, embedded images and commit time zones.
//! Every positive is assembled at runtime so this file never stores a value that would
//! trip the gate.

use privacy_gate::allow::{CommitException, Config, Identity, ImagePin};
use privacy_gate::matchers::Matchers;
use privacy_gate::scan::{Scanner, UTC_REQUIRED_FROM};
use privacy_gate::{Finding, bytes_sha256, ids, line_sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const CANARY: &str = "canary-test-alpha-1234";

fn matchers() -> Matchers {
    Matchers::from_parts(
        vec![
            ("chan-a".into(), CANARY.into()),
            ("chan-b".into(), "canary-test-beta-5678".into()),
        ],
        &[],
    )
}

fn scanner(cfg: Config) -> Scanner {
    Scanner::new(cfg, matchers())
}

fn email() -> String {
    format!("{}@{}", "someone", "corp.io")
}

fn email2() -> String {
    format!("{}@{}", "other.person", "corp.io")
}

fn phone() -> String {
    format!("{}-{}-{}", 303, 222, 4567)
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &x)| a | (u32::from(x) << (16 - 8 * i)));
        for i in 0..4 {
            s.push(if i <= c.len() {
                char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    s
}

fn text_findings(body: &str) -> Vec<Finding> {
    let mut s = scanner(Config::default());
    s.scan_text("t", body, false, true);
    s.finish(false).0
}

fn at(f: &[Finding]) -> Vec<(usize, &'static str)> {
    f.iter().map(|x| (x.line, x.rule)).collect()
}

#[test]
fn per_line_findings_carry_their_one_based_line_and_hash() {
    let body = format!("one\ntwo\ncall {}\nfour\n", phone());
    let f = text_findings(&body);
    assert_eq!(at(&f), vec![(3, ids::PHONE)]);
    assert_eq!(
        f[0].line_hash.as_deref(),
        Some(line_sha256(&format!("call {}", phone())).as_str())
    );
}

#[test]
fn joined_literal_hits_name_the_starting_line_and_hash() {
    // A canary wrapped over lines 3 and 4 starts on line 3.
    let body = "alpha\nbeta\n// see CANARY-TEST-AL\n// PHA-1234 here\ntail\n";
    for structural in [true, false] {
        let mut s = scanner(Config::default());
        s.scan_text("t", body, false, structural);
        let f = s.finish(false).0;
        assert_eq!(at(&f), vec![(3, ids::CANARY)], "structural={structural}");
        assert_eq!(f[0].channel.as_deref(), Some("chan-a"));
        assert_eq!(
            f[0].line_hash.as_deref(),
            Some(line_sha256("// see CANARY-TEST-AL").as_str()),
            "structural={structural}"
        );
    }
}

#[test]
fn joined_structural_hits_come_from_adjacent_pairs_only() {
    // A phone number split over lines 3 and 4 (the pair index is 2).
    let p = phone();
    let (head, tail) = p.split_at(8);
    let body = format!("a\nb\nx {head}\n{tail} y\nz\n");
    let f = text_findings(&body);
    assert_eq!(at(&f), vec![(3, ids::PHONE)]);
    assert_eq!(
        f[0].line_hash.as_deref(),
        Some(line_sha256(&format!("x {head}")).as_str())
    );
    // Not between lines that are not adjacent.
    let apart = format!("x {head}\nfiller\n{tail} y\n");
    assert!(text_findings(&apart).is_empty());
    // Not when either neighbour is blank (a blank line is a real break).
    let blank = format!("x {head}\n\n{tail} y\n");
    assert!(text_findings(&blank).is_empty());
}

#[test]
fn a_hit_either_line_already_has_is_not_reported_again_at_the_pair() {
    // Line 2 has the phone on its own; the pair (1, 2) would also see it, but it is not new.
    let body = format!("foo\ncall {} bar\n", phone());
    assert_eq!(at(&text_findings(&body)), vec![(2, ids::PHONE)]);
    // And the mirror: the phone is on line 1 only.
    let body = format!("call {} foo\nbar\n", phone());
    assert_eq!(at(&text_findings(&body)), vec![(1, ids::PHONE)]);
    // A pair that is new reports the first line of the pair.
    let e = email();
    let (head, tail) = e.split_at(7);
    let body = format!("x\n{head}\n{tail}\n");
    assert_eq!(at(&text_findings(&body)), vec![(2, ids::EMAIL)]);
}

#[test]
fn email_value_hashes_are_pooled_without_repeats() {
    // Two emails, and a zero-width character so the raw and the folded view both hit.
    let line = format!("to {} and {}\u{200B} done", email(), email2());
    let f = text_findings(&line);
    assert_eq!(at(&f), vec![(1, ids::EMAIL)]);
    assert_eq!(
        f[0].value_hashes,
        vec![
            line_sha256(&email().to_ascii_lowercase()),
            line_sha256(&email2().to_ascii_lowercase())
        ]
    );
    // A second address that only shows up decoded joins the pool.
    let enc = b64(email2().as_bytes());
    let line = format!("to {} and {enc}", email());
    let f = text_findings(&line);
    assert_eq!(at(&f), vec![(1, ids::EMAIL)]);
    let want = [email(), email2()].map(|e| line_sha256(&e.to_ascii_lowercase()));
    let mut got = f[0].value_hashes.clone();
    got.sort();
    let mut want = want.to_vec();
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn hits_are_merged_per_rule_and_channel_only() {
    // Two different canaries on one line are two findings; the same rule on different
    // channels is not merged.
    let line = "CANARY-TEST-ALPHA-1234 and CANARY-TEST-BETA-5678";
    let f = text_findings(line);
    assert_eq!(at(&f), vec![(1, ids::CANARY), (1, ids::CANARY)]);
    let mut ch: Vec<_> = f.iter().map(|x| x.channel.clone().unwrap()).collect();
    ch.sort();
    assert_eq!(ch, vec!["chan-a", "chan-b"]);
    // Different rules on one line stay separate findings.
    let line = format!("{} {}", email(), phone());
    let f = text_findings(&line);
    let mut rules: Vec<_> = f.iter().map(|x| x.rule).collect();
    rules.sort();
    assert_eq!(rules, vec![ids::EMAIL, ids::PHONE]);
    // Two canaries with the same channel merge into one finding even when found twice
    // (as written and normalised).
    let s = Matchers::from_parts(
        vec![
            ("same".into(), CANARY.into()),
            ("same".into(), "canary-test-beta-5678".into()),
        ],
        &[],
    );
    let mut sc = Scanner::new(Config::default(), s);
    sc.scan_text(
        "t",
        "CANARY-TEST-ALPHA-1234 CANARY-TEST-BETA-5678\u{200B}",
        false,
        true,
    );
    assert_eq!(at(&sc.finish(false).0), vec![(1, ids::CANARY)]);
}

#[test]
fn decoding_stops_two_layers_deep() {
    let one = b64(email().as_bytes());
    let two = b64(one.as_bytes());
    let three = b64(two.as_bytes());
    let four = b64(three.as_bytes());
    assert_eq!(at(&text_findings(&one)), vec![(1, ids::EMAIL)]);
    assert_eq!(at(&text_findings(&two)), vec![(1, ids::EMAIL)]);
    assert!(
        text_findings(&three).is_empty(),
        "three layers is past MAX_DEPTH"
    );
    assert!(text_findings(&four).is_empty());
    // A path is scanned at the deepest level already (it never decodes further).
    let mut s = scanner(Config::default());
    s.scan_path(&format!("dir/{one}"));
    assert!(s.finish(false).0.is_empty());
}

fn png_bytes(extra: usize) -> Vec<u8> {
    let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
    v.extend(13u32.to_be_bytes());
    v.extend(b"IHDR");
    v.extend([0u8; 13]);
    v.extend([0u8; 4]);
    v.extend(0u32.to_be_bytes());
    v.extend(b"IEND");
    v.extend([0u8; 4]);
    v.extend(vec![0u8; extra]);
    v
}

#[test]
fn an_image_hidden_in_base64_must_be_pinned() {
    let png = png_bytes(0);
    let line = format!("data: {}", b64(&png));
    // Unpinned: denied.
    let f = text_findings(&line);
    assert_eq!(at(&f), vec![(1, ids::IMAGE_NOT_ALLOWED)]);
    // Pinned by its own hash: clean, and the pin counts as used.
    let pin = ImagePin {
        sha256: bytes_sha256(&png),
        label: "pinned".into(),
        line: 7,
    };
    let cfg = Config {
        images: vec![pin],
        ..Config::default()
    };
    let mut s = scanner(cfg);
    s.scan_text("t", &line, false, true);
    assert!(s.finish(true).0.is_empty());
    // Pinned by some other image's hash: still denied, and the stale pin is reported.
    let other = ImagePin {
        sha256: bytes_sha256(&png_bytes(1)),
        label: "other".into(),
        line: 9,
    };
    let cfg = Config {
        images: vec![other],
        ..Config::default()
    };
    let mut s = scanner(cfg);
    s.scan_text("t", &line, false, true);
    let f = s.finish(true).0;
    assert_eq!(
        at(&f).into_iter().map(|(_, r)| r).collect::<Vec<_>>().len(),
        2
    );
    assert!(
        f.iter()
            .any(|x| x.rule == ids::IMAGE_NOT_ALLOWED && x.path == "t")
    );
    assert!(
        f.iter()
            .any(|x| x.rule == ids::IMAGES_UNUSED && x.line == 9)
    );
}

/// Base64 of `bytes`, cut into lines of `width` characters.
fn wrapped(bytes: &[u8], width: usize) -> Vec<String> {
    let s = b64(bytes);
    s.as_bytes()
        .chunks(width)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect()
}

#[test]
fn wrapped_base64_blocks_are_decoded_across_lines() {
    // The email split over a 4-line block that starts on line 3 (first line >= 16 chars).
    let enc = b64(format!("{} is the contact", email()).as_bytes());
    let lines: Vec<String> = enc
        .as_bytes()
        .chunks(16)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect();
    assert!(lines.len() >= 3);
    let body = format!(
        "intro\nmore intro words\n{}\nafter the block\n",
        lines.join("\n")
    );
    let f = text_findings(&body);
    assert_eq!(at(&f), vec![(3, ids::EMAIL)]);
    assert_eq!(
        f[0].line_hash.as_deref(),
        Some(line_sha256(&lines[0]).as_str())
    );
    // The same block starting on the very first line.
    let body = format!("{}\nafter the block\n", lines.join("\n"));
    assert_eq!(at(&text_findings(&body)), vec![(1, ids::EMAIL)]);
    // A second block later in the text is found separately, at its own first line.
    let body = format!("{}\nbreak here\n{}\n", lines.join("\n"), lines.join("\n"));
    let n = lines.len();
    assert_eq!(
        at(&text_findings(&body)),
        vec![(1, ids::EMAIL), (n + 2, ids::EMAIL)]
    );
}

#[test]
fn a_single_base64_line_is_not_a_wrapped_block() {
    // A wrapped block is two or more lines. A lone line is decoded by the per-line pass
    // only, which reads the text as written: a newline inside the decoded text still
    // separates its two halves (in a real block the newline is read as a space).
    let text = format!("call {}-{}\n{} now ok", 303, 222, 4567);
    let enc = b64(text.as_bytes());
    assert!(enc.len() >= 16, "{enc}");
    assert!(text_findings(&enc).is_empty());
    // The same text split over two lines is a block, and its newline reads as a space.
    let (a, b) = enc.split_at(16);
    let f = text_findings(&format!("{a}\n{b}\n"));
    assert_eq!(at(&f), vec![(1, ids::PHONE)]);
}

#[test]
fn padding_ends_a_wrapped_block() {
    // A 24-character encoding ends with '=': the next base64-looking line starts a new
    // block instead of continuing this one, so it is decoded on its own (and is not text).
    let enc = b64(format!("{} o", email()).as_bytes());
    assert!(enc.ends_with('='), "{enc}");
    let cut = 16;
    let (a, b) = enc.split_at(cut);
    let tail = b64(b"zzzzzzzzzzzzzzzz");
    let body = format!("{a}\n{b}\n{tail}\n");
    assert_eq!(at(&text_findings(&body)), vec![(1, ids::EMAIL)]);
    // Without the padding rule the third line would be glued onto the block and corrupt it.
    let body = format!("{a}\n{b}\n{tail}\nlast words\n");
    assert_eq!(at(&text_findings(&body)), vec![(1, ids::EMAIL)]);
}

#[test]
fn wrapped_blocks_need_two_lines_and_a_long_first_line() {
    // One short line is not a block start (needs 16 characters); nothing to decode.
    let enc = b64(format!("{} ok", email()).as_bytes());
    let (a, b) = enc.split_at(12);
    let body = format!("{a}\n{b}\n");
    assert!(text_findings(&body).is_empty());
}

#[test]
fn wrapped_embedded_binary_needs_sixteen_decoded_bytes_and_a_magic() {
    // PNG magic padded to exactly 16 bytes: an embedded image (not pinned).
    let mut sixteen = b"\x89PNG\r\n\x1a\n".to_vec();
    sixteen.extend([0u8; 8]);
    let body = wrapped(&sixteen, 16).join("\n") + "\n";
    assert!(body.lines().count() >= 2);
    let f = text_findings(&format!("x\n{body}"));
    assert_eq!(at(&f), vec![(2, ids::IMAGE_NOT_ALLOWED)]);
    // 15 bytes is too short to count, even with the magic.
    let fifteen = &sixteen[..15];
    let body = wrapped(fifteen, 16).join("\n") + "\n";
    assert!(body.lines().count() >= 2, "{body}");
    assert!(text_findings(&body).is_empty());
    // Long enough but neither an image nor compressed: nothing.
    let noise: Vec<u8> = (0..24u8).map(|i| i.wrapping_mul(37) | 0x80).collect();
    let body = wrapped(&noise, 16).join("\n") + "\n";
    assert!(body.lines().count() >= 2);
    assert!(text_findings(&body).is_empty());
    // A compressed stream (gzip magic) is not an image but is reported all the same.
    let mut gz = vec![0x1F, 0x8B, 8, 0];
    gz.extend((0..20u8).map(|i| i.wrapping_mul(53) | 0x80));
    let body = wrapped(&gz, 16).join("\n") + "\n";
    assert!(body.lines().count() >= 2);
    let f = text_findings(&body);
    assert_eq!(at(&f), vec![(1, ids::BINARY_NOT_ALLOWED)]);
}

// ---- commit metadata ----

fn tmp() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
        "pg-scan-lines-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

const NAME: &str = "Test Person";
const MAIL: &str = "12345+test@users.noreply.github.com";

fn git(
    dir: &Path,
    args: &[&str],
    author: (&str, &str, &str),
    committer: (&str, &str, &str),
) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", author.0)
        .env("GIT_AUTHOR_EMAIL", author.1)
        .env("GIT_AUTHOR_DATE", author.2)
        .env("GIT_COMMITTER_NAME", committer.0)
        .env("GIT_COMMITTER_EMAIL", committer.1)
        .env("GIT_COMMITTER_DATE", committer.2)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn cfg() -> Config {
    Config {
        identities: vec![Identity {
            name: NAME.into(),
            email: MAIL.into(),
        }],
        ..Config::default()
    }
}

/// A repo with a base commit (UTC, long ago) and a head commit with the given dates.
/// Returns (dir, base sha, head sha).
fn two_commits(author_date: &str, committer_date: &str) -> (PathBuf, String, String) {
    let d = tmp();
    let ok = |date: &'static str| (NAME, MAIL, date);
    git(
        &d,
        &["init", "-q", "-b", "main"],
        ok("@1700000000 +0000"),
        ok("@1700000000 +0000"),
    );
    git(
        &d,
        &["commit", "-q", "--allow-empty", "-m", "base"],
        ok("@1700000000 +0000"),
        ok("@1700000000 +0000"),
    );
    let base = git(&d, &["rev-parse", "HEAD"], ok("@0 +0000"), ok("@0 +0000"));
    let (a, c) = (author_date.to_string(), committer_date.to_string());
    git(
        &d,
        &["commit", "-q", "--allow-empty", "-m", "head"],
        (NAME, MAIL, &a),
        (NAME, MAIL, &c),
    );
    let head = git(&d, &["rev-parse", "HEAD"], ok("@0 +0000"), ok("@0 +0000"));
    (d, base, head)
}

fn tz_rules(f: &[Finding]) -> usize {
    f.iter().filter(|x| x.rule == ids::META_TIMEZONE).count()
}

#[test]
fn time_zone_is_an_error_from_the_cutover_instant_and_a_warning_before_it() {
    let at_cutover = format!("@{UTC_REQUIRED_FROM} +0100");
    let before = format!("@{} +0100", UTC_REQUIRED_FROM - 1);
    // In a range, at the cutover instant itself: an error.
    let (d, base, head) = two_commits(&at_cutover, &at_cutover);
    let mut s = scanner(cfg());
    s.scan_commits(&d, &format!("{base}..{head}")).unwrap();
    let (f, w) = s.finish(false);
    assert_eq!((tz_rules(&f), tz_rules(&w)), (1, 0), "{f:?} {w:?}");
    // One second earlier: only a warning.
    let (d, base, head) = two_commits(&before, &before);
    let mut s = scanner(cfg());
    s.scan_commits(&d, &format!("{base}..{head}")).unwrap();
    let (f, w) = s.finish(false);
    assert_eq!((tz_rules(&f), tz_rules(&w)), (0, 1), "{f:?} {w:?}");
    // A full-history run (no `..`) only warns, however recent the commit.
    let (d, _, _) = two_commits(&at_cutover, &at_cutover);
    let mut s = scanner(cfg());
    s.scan_commits(&d, "HEAD").unwrap();
    let (f, w) = s.finish(false);
    assert_eq!((tz_rules(&f), tz_rules(&w)), (0, 1), "{f:?} {w:?}");
}

#[test]
fn either_side_of_a_commit_may_carry_the_offset() {
    let utc = format!("@{UTC_REQUIRED_FROM} +0000");
    let off = format!("@{UTC_REQUIRED_FROM} -0700");
    for (a, c) in [(&off, &utc), (&utc, &off), (&off, &off)] {
        let (d, base, head) = two_commits(a, c);
        let mut s = scanner(cfg());
        s.scan_commits(&d, &format!("{base}..{head}")).unwrap();
        let f = s.finish(false).0;
        assert_eq!(tz_rules(&f), 1, "author {a} committer {c}");
    }
    // `-0000` is git's "unknown, UTC": accepted like +0000.
    let unknown = format!("@{UTC_REQUIRED_FROM} -0000");
    let (d, base, head) = two_commits(&unknown, &utc);
    let mut s = scanner(cfg());
    s.scan_commits(&d, &format!("{base}..{head}")).unwrap();
    assert_eq!(tz_rules(&s.finish(false).0), 0);
}

#[test]
fn identity_and_exception_checks_are_per_side_and_per_sha() {
    let utc = "@1700000000 +0000";
    let stranger = ("Stranger", "stranger@example.com", utc);
    let me = (NAME, MAIL, utc);
    for (author, committer, want) in [
        (me, me, vec![]),
        (stranger, me, vec![ids::META_AUTHOR]),
        (me, stranger, vec![ids::META_COMMITTER]),
        (
            stranger,
            stranger,
            vec![ids::META_AUTHOR, ids::META_COMMITTER],
        ),
    ] {
        let d = tmp();
        git(&d, &["init", "-q", "-b", "main"], me, me);
        git(
            &d,
            &["commit", "-q", "--allow-empty", "-m", "c"],
            author,
            committer,
        );
        let mut s = scanner(cfg());
        s.scan_commits(&d, "HEAD").unwrap();
        let (f, _) = s.finish(false);
        let mut got: Vec<_> = f.iter().map(|x| x.rule).collect();
        got.sort();
        assert_eq!(got, want, "{author:?} {committer:?}");
    }
    // An exact-sha exception skips the identity check for that commit only.
    let d = tmp();
    git(&d, &["init", "-q", "-b", "main"], me, me);
    git(
        &d,
        &["commit", "-q", "--allow-empty", "-m", "old"],
        stranger,
        stranger,
    );
    let old = git(&d, &["rev-parse", "HEAD"], me, me);
    git(
        &d,
        &["commit", "-q", "--allow-empty", "-m", "new"],
        stranger,
        stranger,
    );
    let mut c = cfg();
    c.commit_exceptions.push(CommitException {
        sha: old.clone(),
        reason: "historical".into(),
    });
    let mut s = scanner(c);
    s.scan_commits(&d, "HEAD").unwrap();
    let (f, _) = s.finish(false);
    let mut got: Vec<_> = f.iter().map(|x| (x.path.clone(), x.rule)).collect();
    got.sort();
    let newer = git(&d, &["rev-parse", "HEAD"], me, me);
    assert_eq!(
        got,
        vec![
            (format!("commit:{}", &newer[..12]), ids::META_AUTHOR),
            (format!("commit:{}", &newer[..12]), ids::META_COMMITTER),
        ]
    );
    // An exception that matches no commit in a full-history run is itself a finding.
    let mut c = cfg();
    c.commit_exceptions.push(CommitException {
        sha: "0".repeat(40),
        reason: "stale".into(),
    });
    let mut s = scanner(c);
    s.scan_commits(&d, "HEAD").unwrap();
    let f = s.finish(false).0;
    assert!(
        f.iter().any(|x| x.rule == ids::COMMIT_EXCEPTION_UNUSED),
        "{f:?}"
    );
    // In a range run, unused exceptions are not reported.
    let mut c = cfg();
    c.commit_exceptions.push(CommitException {
        sha: "0".repeat(40),
        reason: "stale".into(),
    });
    let mut s = scanner(c);
    s.scan_commits(&d, &format!("{old}..HEAD")).unwrap();
    let f = s.finish(false).0;
    assert!(
        !f.iter().any(|x| x.rule == ids::COMMIT_EXCEPTION_UNUSED),
        "{f:?}"
    );
}

#[test]
fn a_blob_reached_only_through_a_tag_is_scanned() {
    let d = tmp();
    let utc = "@1700000000 +0000";
    let me = (NAME, MAIL, utc);
    git(&d, &["init", "-q", "-b", "main"], me, me);
    git(&d, &["commit", "-q", "--allow-empty", "-m", "base"], me, me);
    let base = git(&d, &["rev-parse", "HEAD"], me, me);
    fs::write(d.join("leak.txt"), format!("mail {}\n", email())).unwrap();
    let blob = git(&d, &["hash-object", "-w", "leak.txt"], me, me);
    fs::remove_file(d.join("leak.txt")).unwrap();
    git(
        &d,
        &["tag", "-a", "vblob", &blob, "-m", "tag of a blob"],
        me,
        me,
    );
    let mut s = scanner(cfg());
    s.scan_diff(&d, &format!("{base}..vblob")).unwrap();
    let f = s.finish(false).0;
    // Unnamed, so labelled by the first twelve hex digits of its id; scanned exactly once.
    assert_eq!(
        f.iter()
            .map(|x| (x.path.clone(), x.line, x.rule))
            .collect::<Vec<_>>(),
        vec![(format!("blob:{}", &blob[..12]), 1, ids::EMAIL)]
    );
}

#[test]
fn an_old_blob_under_a_new_name_is_scanned_under_that_name() {
    let d = tmp();
    let utc = "@1700000000 +0000";
    let me = (NAME, MAIL, utc);
    git(&d, &["init", "-q", "-b", "main"], me, me);
    fs::write(d.join("old.txt"), format!("mail {}\n", email())).unwrap();
    git(&d, &["add", "-A"], me, me);
    git(&d, &["commit", "-q", "-m", "base"], me, me);
    let base = git(&d, &["rev-parse", "HEAD"], me, me);
    git(&d, &["mv", "old.txt", "renamed.txt"], me, me);
    git(&d, &["commit", "-q", "-m", "rename"], me, me);
    let mut s = scanner(cfg());
    s.scan_diff(&d, &format!("{base}..HEAD")).unwrap();
    let f = s.finish(false).0;
    assert_eq!(
        f.iter()
            .map(|x| (x.path.as_str(), x.rule))
            .collect::<Vec<_>>(),
        vec![("renamed.txt", ids::EMAIL)]
    );
}

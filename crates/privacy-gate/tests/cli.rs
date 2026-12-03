//! End-to-end tests against the real binary in throwaway git repos.
//! Positives are assembled at runtime so this file never stores a value that would trip the gate.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_privacy-gate");
const ID: &str = "Test Person <12345+test@users.noreply.github.com>";

struct Out {
    code: i32,
    text: String, // stdout + stderr
}

/// The scratch dirs' parent. It may be inside a checkout (Cargo's target
/// dir), so every git process here gets it as GIT_CEILING_DIRECTORIES:
/// git never finds a repository above a test's own directory.
fn ceiling() -> PathBuf {
    scratch_root()
}

/// True when `d` can be created and written to (create-and-remove probe).
fn writable(d: &Path) -> bool {
    if std::fs::create_dir_all(d).is_err() {
        return false;
    }
    let probe = d.join(format!(
        ".probe-{}-{:?}-{}",
        std::process::id(),
        std::thread::current().id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&probe, b"").is_ok() && std::fs::remove_file(&probe).is_ok()
}

/// The scratch root: Cargo's target tmp dir when it is writable (plain CI
/// runners, the mutants sandbox), else `temp_dir()` (the sealed test room
/// mounts the target read-only and gives tests an exec `/tmp`). Both allow exec.
fn scratch_root() -> PathBuf {
    let t = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    if writable(&t) {
        t
    } else {
        std::env::temp_dir()
    }
}

/// A fresh directory under the scratch root: the hook tests install and run
/// binaries from here, so it must allow exec.
fn tmp() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = scratch_root().join(format!(
        "pg-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// Every git call in these tests goes through here: no global/system config (so a runner's
/// signing, hooks or identity settings cannot leak in) and fixed dates (no clock dependence).
fn git_cmd(dir: &Path) -> Command {
    let (name, email) = ("Test Person", "12345+test@users.noreply.github.com");
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .env("GIT_AUTHOR_NAME", name)
        .env("GIT_AUTHOR_EMAIL", email)
        .env("GIT_COMMITTER_NAME", name)
        .env("GIT_COMMITTER_EMAIL", email)
        .env("GIT_AUTHOR_DATE", "@1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "@1700000000 +0000")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CEILING_DIRECTORIES", ceiling())
        // Config can also be injected through the environment.
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS");
    c
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = git_cmd(dir).args(args).output().unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// Finding labels look like `commit:<12 hex of the sha>`; the sha is random-looking hex that can
/// contain any digit run (issue #63), so leak checks must look at the text without those labels.
fn without_sha_labels(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find("commit:") {
        out.push_str(&rest[..i]);
        rest = &rest[i + 7..];
        let n = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        rest = &rest[n..];
    }
    out.push_str(rest);
    out
}

/// A repo with a canary file, identities, and one clean commit. Returns (dir, first sha).
fn repo() -> (PathBuf, String) {
    let d = tmp();
    git(&d, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(d.join("privacy")).unwrap();
    fs::write(
        d.join("privacy/canaries.txt"),
        "# test\nchan-a  CANARY-TEST-ALPHA-1234\nchan-b  CANARY-TEST-BETA-5678\n",
    )
    .unwrap();
    fs::write(d.join("privacy/identities.txt"), format!("{ID}\n")).unwrap();
    fs::write(d.join("README.txt"), "hello\n").unwrap();
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", "init"]);
    let sha = git(&d, &["rev-parse", "HEAD"]);
    (d, sha)
}

fn commit(d: &Path, msg: &str) -> String {
    git(d, &["add", "-A"]);
    git(d, &["commit", "-q", "-m", msg]);
    git(d, &["rev-parse", "HEAD"])
}

fn run(d: &Path, args: &[&str], stdin: &str) -> Out {
    let mut c = Command::new(BIN)
        .env("GIT_CEILING_DIRECTORIES", ceiling())
        .arg(args[0])
        .arg("--repo")
        .arg(d)
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    Out {
        code: o.status.code().unwrap(),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    }
}

fn vin() -> String {
    ["1M8GDM9A", "X", "KP042788"].concat()
}
fn card() -> String {
    ["4111", "1111", "1111", "1111"].join(" ")
}
fn coords() -> String {
    format!("{}.{}, -{}.{}", 37, 77491, 122, 41942)
}
fn phone() -> String {
    format!("({}) {}-{}", 303, 222, 4567)
}
fn email() -> String {
    format!("{}@{}", "someone", "corp.io")
}
fn ip() -> String {
    format!("{}.{}.{}.{}", 93, 184, 216, 34)
}

/// (rule id, value) for every structural rule.
fn samples() -> Vec<(&'static str, String)> {
    vec![
        ("vin", vin()),
        ("card", card()),
        ("coords", coords()),
        ("phone", phone()),
        ("email", email()),
        ("ipv4", ip()),
    ]
}

#[test]
fn every_rule_fires_and_no_value_is_ever_printed() {
    for (rule, value) in samples() {
        let (d, _) = repo();
        fs::write(d.join("a.txt"), format!("line one\nvalue {value} here\n")).unwrap();
        for json in [false, true] {
            let args: Vec<&str> = if json {
                vec!["scan", "--tree", "--json"]
            } else {
                vec!["scan", "--tree"]
            };
            let o = run(&d, &args, "");
            assert_eq!(o.code, 1, "{rule}");
            assert!(o.text.contains(rule), "{rule} named in output");
            let loc = if json { "\"line\":2" } else { "a.txt:2" };
            assert!(o.text.contains(loc), "{rule} located at file:line");
            assert!(o.text.contains("[REDACTED]"));
            let compact: String = value.chars().filter(|c| c.is_alphanumeric()).collect();
            let out_compact: String = o.text.chars().filter(|c| c.is_alphanumeric()).collect();
            assert!(!o.text.contains(&value), "{rule}: raw value leaked");
            assert!(
                !out_compact.contains(&compact),
                "{rule}: normalised value leaked"
            );
        }
    }
}

#[test]
fn clean_tree_passes_and_fixtures_are_safe() {
    let (d, _) = repo();
    fs::write(
        d.join("ok.txt"),
        "192.0.2.1 a@example.com 555-0100 (202) 555-0142\n",
    )
    .unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!((o.code, o.text.trim()), (0, "privacy-gate: clean"));
}

/// PG-08: a realistic VIN with a bad check digit is one typo from a real one. Fixtures
/// stay safe by holding an I, O or Q (never valid in a VIN).
#[test]
fn vin_failing_check_digit_is_flagged_and_ioq_fixture_is_safe() {
    let (d, _) = repo();
    fs::write(d.join("v.txt"), ["1M8GDM9A", "1", "KP042788"].concat()).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("v.txt:1: vin"), "{}", o.text);
    fs::write(d.join("v.txt"), ["1M8GDM9A", "1", "KO042788"].concat()).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
}

/// J-04: diff mode scans every blob the range adds, whole, not only the added lines: a
/// changed file is a new public blob carrying every line it holds.
#[test]
fn diff_mode_scans_every_new_blob_whole() {
    let (d, base) = repo();
    fs::write(d.join("old.txt"), format!("{}\n", email())).unwrap();
    let head = commit(&d, "add old");
    let range = format!("{base}..{head}");
    let o = run(&d, &["scan", "--diff", &range], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("old.txt:1") && !o.text.contains(&email()));
    // Touching another line makes a new blob that still holds the old line.
    fs::write(d.join("old.txt"), format!("{}\nsafe line\n", email())).unwrap();
    let head2 = commit(&d, "touch");
    let o = run(&d, &["scan", "--diff", &format!("{head}..{head2}")], "");
    assert!(o.code == 1 && o.text.contains("old.txt:1"), "{}", o.text);
    // A commit that leaves old.txt alone adds no blob for it.
    fs::write(d.join("other.txt"), "fine\n").unwrap();
    let head3 = commit(&d, "other");
    let o = run(&d, &["scan", "--diff", &format!("{head2}..{head3}")], "");
    assert_eq!(o.code, 0, "{}", o.text);
}

#[test]
fn canary_hit_names_channel_not_value() {
    let (d, _) = repo();
    fs::write(d.join("a.txt"), "oops canary-test-beta-5678 leaked\n").unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("canary") && o.text.contains("channel=chan-b"));
    assert!(!o.text.to_lowercase().contains("canary-test-beta"));
}

#[test]
fn canary_file_itself_is_not_a_finding() {
    let (d, _) = repo();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
}

#[test]
fn allow_toml_excepts_exact_path_and_rule_and_unused_fails() {
    let (d, _) = repo();
    let line = email();
    fs::write(d.join("a.txt"), format!("{line}\n")).unwrap();
    let entry = |rule: &str| {
        format!(
            "[[allow]]\npath = \"a.txt\"\nrule = \"{rule}\"\nreason = \"fixture\"\nlines = [\"{}\"]\n",
            privacy_gate::line_sha256(&line)
        )
    };
    fs::write(d.join("privacy/allow.toml"), entry("email")).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    // Wrong rule: finding stays, and the entry is unused.
    fs::write(d.join("privacy/allow.toml"), entry("ipv4")).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("email") && o.text.contains("allow-unused"));
    // Entry with no finding at all.
    fs::write(d.join("a.txt"), "clean\n").unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("allow-unused"));
    // Canary rule cannot be excepted: config error.
    fs::write(d.join("privacy/allow.toml"), entry("canary")).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 2);
    // Whole-file exceptions (no `lines`/`values`) are refused: config error (PG-11).
    fs::write(
        d.join("privacy/allow.toml"),
        "[[allow]]\npath = \"a.txt\"\nrule = \"email\"\nreason = \"fixture\"\n",
    )
    .unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 2 && o.text.contains("whole-file"), "{}", o.text);
}

#[test]
fn meta_text_from_stdin() {
    let (d, _) = repo();
    let o = run(
        &d,
        &["meta", "--text", "-"],
        &format!("PR body mentions {}\n", phone()),
    );
    assert_eq!(o.code, 1);
    assert!(o.text.contains("<stdin>:1") && o.text.contains("phone") && !o.text.contains("222"));
    assert_eq!(run(&d, &["meta", "--text", "-"], "plain words\n").code, 0);
    let o = run(&d, &["meta", "--text", "-"], "x CANARY-TEST-ALPHA-1234\n");
    assert!(o.code == 1 && o.text.contains("channel=chan-a"));
}

#[test]
fn meta_commits_checks_identities_and_messages() {
    let (d, base) = repo();
    fs::write(d.join("b.txt"), "b\n").unwrap();
    git(&d, &["add", "-A"]);
    let o = git_cmd(&d)
        .args(["commit", "-q", "-m", "second"])
        .env("GIT_AUTHOR_NAME", "Some Body")
        .env("GIT_AUTHOR_EMAIL", email())
        .env("GIT_COMMITTER_EMAIL", "12345+test@users.noreply.github.com")
        .output()
        .unwrap();
    assert!(o.status.success());
    let range = format!("{base}..HEAD");
    let o = run(&d, &["meta", "--commits", &range], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("meta-author") && !o.text.contains("meta-committer"));
    assert!(!o.text.contains("Some Body") && !o.text.contains("corp.io"));
    // Message text is scanned too.
    fs::write(d.join("c.txt"), "c\n").unwrap();
    commit(&d, &format!("call {}", phone()));
    let o = run(&d, &["meta", "--commits", "HEAD~1..HEAD"], "");
    assert!(
        o.code == 1 && o.text.contains("phone") && !without_sha_labels(&o.text).contains("4567")
    );
    assert_eq!(
        run(&d, &["meta", "--commits", &format!("{base}..{base}")], "").code,
        0
    );
}

#[test]
fn private_identifiers_file_is_matched_and_never_printed() {
    let (d, _) = repo();
    let ids = tmp().join("ids.txt");
    fs::write(&ids, "# mine\nZorgblatt Johnson\n(480) 555-0199x\n").unwrap();
    fs::write(
        d.join("a.txt"),
        "name: zorgblatt johnson\nphone 480.555.0199X\n",
    )
    .unwrap();
    let o = run(
        &d,
        &["scan", "--tree", "--private-ids", ids.to_str().unwrap()],
        "",
    );
    assert_eq!(o.code, 1);
    assert!(
        o.text.contains("a.txt:1") && o.text.contains("a.txt:2") && o.text.contains("private-id")
    );
    assert!(!o.text.to_lowercase().contains("zorgblatt") && !o.text.contains("0199"));
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
}

#[test]
fn image_gate_blocks_unlisted_and_gps_images() {
    let (d, _) = repo();
    // Minimal PNG with no metadata.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for (t, data) in [(b"IHDR", vec![0u8; 13]), (b"IEND", vec![])] {
        png.extend((data.len() as u32).to_be_bytes());
        png.extend(t);
        png.extend(&data);
        png.extend([0u8; 4]);
    }
    fs::write(d.join("pic.png"), &png).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("image-not-allowed") && o.text.contains("pic.png"));
    // Images are pinned by content: a bare path is a config error (WP-3, PG-02).
    fs::write(d.join("privacy/images.txt"), "pic.png\n").unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 2);
    let pin = |b: &[u8]| format!("{} pic.png\n", privacy_gate::bytes_sha256(b));
    fs::write(d.join("privacy/images.txt"), pin(&png)).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    // eXIf chunk holding a GPS IFD pointer (tag 0x8825), little-endian TIFF.
    let mut tiff = b"II*\0".to_vec();
    tiff.extend(8u32.to_le_bytes());
    tiff.extend(1u16.to_le_bytes());
    for v in [
        0x8825u16.to_le_bytes().to_vec(),
        4u16.to_le_bytes().to_vec(),
        1u32.to_le_bytes().to_vec(),
        26u32.to_le_bytes().to_vec(),
    ] {
        tiff.extend(v);
    }
    tiff.extend(0u32.to_le_bytes());
    tiff.extend(0u16.to_le_bytes());
    tiff.extend(0u32.to_le_bytes());
    let mut bad = png[..png.len() - 12].to_vec();
    bad.extend((tiff.len() as u32).to_be_bytes());
    bad.extend(b"eXIf");
    bad.extend(&tiff);
    bad.extend([0u8; 4]);
    bad.extend(&png[png.len() - 12..]);
    fs::write(d.join("pic.png"), &bad).unwrap();
    // Changed bytes: the old pin no longer covers it.
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.code == 1 && o.text.contains("image-not-allowed"),
        "{}",
        o.text
    );
    fs::write(d.join("privacy/images.txt"), pin(&bad)).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("image-gps"), "{}", o.text);
    // Listing an image that does not exist fails (no rot).
    fs::remove_file(d.join("pic.png")).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("images-unused"));
}

#[test]
fn usage_errors_exit_2() {
    let (d, _) = repo();
    assert_eq!(run(&d, &["scan"], "").code, 2);
    assert_eq!(run(&d, &["scan", "--bogus"], "").code, 2);
    assert_eq!(run(&d, &["meta", "--text", "x"], "").code, 2);
}

/// Copy a work tree (no `.git`, no `target/`) into a fresh repository.
fn fresh_repo_of(src: &Path) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for e in fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let name = e.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            let t = e.file_type().unwrap();
            if t.is_dir() {
                copy(&e.path(), &to.join(&name));
            } else if t.is_file() {
                fs::copy(e.path(), to.join(&name)).unwrap();
            }
        }
    }
    let d = tmp();
    copy(src, &d);
    git(&d, &["init", "-q", "-b", "main"]);
    git(&d, &["add", "-A"]);
    d
}

/// The repo must pass its own gate. Mutation scratch copies hold no `.git`
/// (review-final F3), so there the copy is scanned as a fresh repository.
#[test]
fn self_scan_of_this_repo_is_clean() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = if root.join(".git").exists() {
        root
    } else {
        fresh_repo_of(&root)
    };
    let o = run(&dir, &["scan", "--tree"], "");
    assert_eq!(o.code, 0, "{}", o.text);
}

fn commit_as(d: &Path, msg: &str, committer: (&str, &str)) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(d)
        .args(["commit", "-q", "--allow-empty", "-m", msg])
        .env("GIT_CEILING_DIRECTORIES", ceiling())
        .env("GIT_AUTHOR_DATE", "@1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "@1700000000 +0000")
        .env("GIT_AUTHOR_NAME", "Test Person")
        .env("GIT_AUTHOR_EMAIL", "12345+test@users.noreply.github.com")
        .env("GIT_COMMITTER_NAME", committer.0)
        .env("GIT_COMMITTER_EMAIL", committer.1)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success());
    git(d, &["rev-parse", "HEAD"])
}

#[test]
fn commit_exceptions_skip_identity_only_and_unused_fails_in_full_history() {
    let (d, base) = repo();
    let odd = ("Bootstrap Bot", "bot@example.com");
    let excepted = commit_as(&d, "bootstrap", odd);
    let other = commit_as(&d, "not excepted", odd);
    let write_exc = |shas: &[&str]| {
        let body: String = shas
            .iter()
            .map(|s| format!("[[exception]]\nsha = \"{s}\"\nreason = \"test\"\n"))
            .collect();
        fs::write(d.join("privacy/commit-exceptions.toml"), body).unwrap();
    };
    write_exc(&[&excepted]);
    // Only the non-excepted commit's committer is flagged.
    let o = run(&d, &["meta", "--commits", &format!("{base}..HEAD")], "");
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(o.text.contains(&format!("commit:{}", &other[..12])));
    assert!(!o.text.contains(&format!("commit:{}", &excepted[..12])));
    // Content scans still apply to an excepted commit.
    write_exc(&[&excepted, &other]);
    assert_eq!(run(&d, &["meta", "--commits", "HEAD"], "").code, 0);
    let msg_hit = commit_as(&d, &format!("call {}", phone()), odd);
    write_exc(&[&excepted, &other, &msg_hit]);
    let o = run(&d, &["meta", "--commits", "HEAD~1..HEAD"], "");
    assert!(o.code == 1 && o.text.contains("phone") && !o.text.contains("meta-committer"));
    // An unused entry fails a full-history run, but not a range run.
    git(&d, &["reset", "-q", "--hard", &other]);
    let unused = "0123456789abcdef0123456789abcdef01234567";
    write_exc(&[&excepted, &other, unused]);
    let o = run(&d, &["meta", "--commits", "HEAD"], "");
    assert!(
        o.code == 1 && o.text.contains("commit-exception-unused"),
        "{}",
        o.text
    );
    assert_eq!(
        run(&d, &["meta", "--commits", &format!("{base}..HEAD")], "").code,
        0
    );
    // Malformed file is a config error.
    fs::write(
        d.join("privacy/commit-exceptions.toml"),
        "[[exception]]\nsha = \"abc\"\nreason = \"x\"\n",
    )
    .unwrap();
    assert_eq!(run(&d, &["meta", "--commits", "HEAD"], "").code, 2);
}

/// R7 guard for issue #63: a commit whose sha label contains the digits of a redacted value
/// ("4567" here) must not trip the leak assertions. Date offset 522 was found by search; the
/// sha-prefix assert below fails loudly if the fixture ever stops producing the digit run.
#[test]
fn sha_label_digits_do_not_count_as_leaks() {
    let (d, _) = repo();
    fs::write(d.join("c.txt"), "c\n").unwrap();
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-q", "-m", &format!("call {}", phone())]);
    let o = git_cmd(&d)
        .args([
            "commit",
            "-q",
            "--amend",
            "-m",
            &format!("call {}", phone()),
        ])
        .env("GIT_COMMITTER_DATE", "@1700000522 +0000")
        .output()
        .unwrap();
    assert!(o.status.success());
    let sha = git(&d, &["rev-parse", "HEAD"]);
    assert!(sha[..12].contains("4567"), "fixture drifted: {sha}");
    let o = run(&d, &["meta", "--commits", "HEAD~1..HEAD"], "");
    assert!(o.code == 1 && o.text.contains("phone"), "{}", o.text);
    assert!(o.text.contains("4567"), "label should carry the sha digits");
    assert!(!without_sha_labels(&o.text).contains("4567"));
}

/// R7 guard for issue #63: test repos must not see the host's git config at all.
#[test]
fn test_repos_ignore_global_and_system_git_config() {
    let (d, _) = repo();
    let cfg = git(&d, &["config", "--list", "--show-origin"]);
    assert!(
        cfg.lines().all(|l| l.starts_with("file:.git/config")),
        "foreign git config leaked into a test repo:\n{cfg}"
    );
    let o = git_cmd(&d)
        .args(["var", "GIT_AUTHOR_IDENT"])
        .output()
        .unwrap();
    let ident = String::from_utf8_lossy(&o.stdout);
    assert!(
        ident.contains("Test Person") && ident.contains("1700000000"),
        "{ident}"
    );
}

// ---- WP-3 repros (R7): each hole the 2026-12-01 review reproduced, as a test. ----

/// Standard base64 with padding, so test sources never hold an encoded value.
fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &x)| a | u32::from(x) << (16 - 8 * i));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn scan_from(d: &Path, base: &str) -> Out {
    run(d, &["scan", "--diff", &format!("{base}..HEAD")], "")
}

/// Review-final F7: base64 of binary bytes around text (`\xff\x00` before an
/// email and a key id) decoded to "binary" and was never read as text. The
/// printable runs of decoded binary get every rule; an SSH security key's
/// algorithm name in a real signature does not read as an address.
#[test]
fn binary_wrapped_text_in_base64_is_still_scanned() {
    let (d, _) = repo();
    let akia = ["AK", "IA", "QQQQQQQQQQQQ", "2345"].concat();
    let poc = [
        &b"\xff\x00SSHSIG "[..],
        email().as_bytes(),
        b" ",
        akia.as_bytes(),
        b" \xfe\x01",
    ]
    .concat();
    fs::write(d.join("leak.txt"), format!("x = \"{}\";\n", b64(&poc))).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.code == 1 && o.text.contains("leak.txt:1: email"),
        "{}",
        o.text
    );
    assert!(o.text.contains("leak.txt:1: secret-token"), "{}", o.text);
    // A security-key signature blob names its algorithm at openssh.com.
    let name = ["sk-ecdsa-sha2-nistp256", "@openssh", ".com"].concat();
    let blob = [&b"\x00\x00\x00\x22"[..], name.as_bytes(), b"\x00\x01\xfe"].concat();
    fs::write(d.join("leak.txt"), format!("{}\n", b64(&blob))).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 0, "{}", o.text);
}

/// J-03: one NUL byte made git print "Binary files differ" and the diff scan saw nothing.
#[test]
fn nul_byte_does_not_hide_a_file() {
    let (d, base) = repo();
    fs::write(d.join("notes.txt"), format!("a\0b\ncontact {}\n", email())).unwrap();
    commit(&d, "notes");
    let o = scan_from(&d, &base);
    assert!(
        o.code == 1 && o.text.contains("notes.txt:2: email"),
        "{}",
        o.text
    );
    // NULs spread through the value (UTF-16-like) are stripped before matching.
    let spread: String = email().chars().flat_map(|c| [c, '\0']).collect();
    fs::write(d.join("w.txt"), format!("x {spread}\n")).unwrap();
    // NUL in Rust source is refused outright.
    fs::write(d.join("lib.rs"), "// \0\nfn f() {}\n").unwrap();
    commit(&d, "more");
    let o = scan_from(&d, &base);
    assert!(o.text.contains("w.txt:1: email"), "{}", o.text);
    assert!(o.text.contains("lib.rs: nul-in-source"), "{}", o.text);
    assert!(!o.text.contains(&email()));
}

/// J-04: add in one commit, remove in the next. The final diff is empty, but SAILER's
/// merge keeps both commits, so the blob is public for ever.
#[test]
fn add_then_remove_across_two_commits_is_caught() {
    let (d, base) = repo();
    fs::write(d.join("tmp.txt"), format!("{}\n", phone())).unwrap();
    commit(&d, "add");
    fs::remove_file(d.join("tmp.txt")).unwrap();
    let head = commit(&d, "remove");
    assert_eq!(git(&d, &["diff", "--name-only", &base, &head]), "");
    let o = scan_from(&d, &base);
    assert!(
        o.code == 1 && o.text.contains("tmp.txt:1: phone"),
        "{}",
        o.text
    );
}

/// J-04: a file replaced by a symlink (type change `T`) was dropped by `--diff-filter=ACMR`.
#[test]
fn file_to_symlink_type_change_is_caught() {
    let (d, _) = repo();
    fs::write(d.join("link"), "plain\n").unwrap();
    let base = commit(&d, "file");
    fs::remove_file(d.join("link")).unwrap();
    std::os::unix::fs::symlink(email(), d.join("link")).unwrap();
    commit(&d, "typechange");
    assert!(git(&d, &["diff", "--name-status", &base, "HEAD"]).starts_with('T'));
    let o = scan_from(&d, &base);
    assert!(
        o.code == 1 && o.text.contains("link:1: email"),
        "{}",
        o.text
    );
    // Tree mode reads the link's own text and never follows it.
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.code == 1 && o.text.contains("link:1: email"),
        "{}",
        o.text
    );
}

/// PG-05: a canary with a zero-width character, `_` for `-`, fullwidth letters or a line
/// wrap in it was missed.
#[test]
fn zero_width_underscore_fullwidth_and_wrapped_canaries_are_caught() {
    let (d, base) = repo();
    let cases = [
        ("a.txt", "x CANARY-TE\u{200B}ST-ALPHA-1234\n".to_string()),
        ("b.txt", "x canary_test_alpha_1234\n".to_string()),
        ("c.txt", "x CANARY-TEST-\n# ALPHA-1234\n".to_string()),
        (
            "e.txt",
            format!(
                "x {}-TEST-ALPHA-1234\n",
                "\u{FF23}\u{FF21}\u{FF2E}\u{FF21}\u{FF32}\u{FF39}"
            ),
        ),
        (
            "f.txt",
            "x CANARY\u{2011}TEST\u{00A0}ALPHA\u{2013}1234\n".to_string(),
        ),
    ];
    for (f, body) in &cases {
        fs::write(d.join(f), body).unwrap();
    }
    commit(&d, "canaries");
    let o = scan_from(&d, &base);
    assert_eq!(o.code, 1);
    for (f, _) in &cases {
        let hit = o.text.lines().any(|l| {
            l.starts_with(&format!("{f}:")) && l.contains("canary") && l.contains("chan-a")
        });
        assert!(hit, "{f}: {}", o.text);
    }
}

/// PG-01: a canary or an email in base64, hex, HTML entities, percent or `\u` escapes,
/// or a UTF-16 file, was missed.
#[test]
fn encoded_canary_and_email_are_caught() {
    let (d, base) = repo();
    let canary = "CANARY-TEST-BETA-5678";
    let hex: String = email().bytes().map(|b| format!("{b:02x}")).collect();
    let entities = email().replace('@', "&#64;").replace('.', "&period;");
    let pct = email().replace('@', "%40");
    let uesc = email().replace('@', "\\u0040");
    let utf16: Vec<u8> = format!("contact {}\n", email())
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    fs::write(
        d.join("b64.txt"),
        format!("token = \"{}\"\n", b64(canary.as_bytes())),
    )
    .unwrap();
    // Wrapped base64 block (lines of 16): decoded as one run.
    let long = b64(format!("note: {canary} end").as_bytes());
    let wrapped: String = long
        .as_bytes()
        .chunks(16)
        .map(|c| format!("{}\n", String::from_utf8_lossy(c)))
        .collect();
    fs::write(d.join("wrap.txt"), wrapped).unwrap();
    fs::write(d.join("hex.txt"), format!("{hex}\n")).unwrap();
    fs::write(d.join("ent.html"), format!("<a>{entities}</a>\n")).unwrap();
    fs::write(d.join("pct.txt"), format!("q={pct}\n")).unwrap();
    fs::write(d.join("u.json"), format!("{{\"m\": \"{uesc}\"}}\n")).unwrap();
    fs::write(d.join("wide.txt"), &utf16).unwrap();
    commit(&d, "encoded");
    let o = scan_from(&d, &base);
    for want in [
        "b64.txt:1: canary",
        "wrap.txt:1: canary",
        "hex.txt:1: email",
        "ent.html:1: email",
        "pct.txt:1: email",
        "u.json:1: email",
        "wide.txt:1: email",
    ] {
        assert!(o.text.contains(want), "{want}: {}", o.text);
    }
    assert!(!o.text.contains(&email()) && !o.text.contains(canary));
}

/// PG-02/PG-03: non-text blobs are denied unless they are images pinned by hash; an
/// image hidden as base64 in a text file is found too.
#[test]
fn non_text_blobs_and_embedded_images_are_denied() {
    let (d, base) = repo();
    let mut gz = vec![0x1F, 0x8B, 0x08, 0x00];
    gz.extend((0u8..64).map(|i| i.wrapping_mul(37) | 0x80));
    fs::write(d.join("data.bin"), &gz).unwrap();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend([0u8, 0, 0, 13]);
    png.extend(b"IHDR");
    png.extend([0u8; 17]);
    fs::write(
        d.join("doc.svg"),
        format!("<image href=\"data:image/png;base64,{}\"/>\n", b64(&png)),
    )
    .unwrap();
    commit(&d, "binary");
    let o = scan_from(&d, &base);
    assert!(
        o.text.contains("data.bin: binary-not-allowed"),
        "{}",
        o.text
    );
    assert!(
        o.text.contains("doc.svg:1: image-not-allowed"),
        "{}",
        o.text
    );
}

/// J-04 / PG-04: tree entry names (an old blob under a new name), raw commit objects and
/// annotated tag messages are all public text.
#[test]
fn tree_names_commit_objects_and_tags_are_scanned() {
    let (d, base) = repo();
    fs::copy(d.join("README.txt"), d.join("canary-test-beta-5678.txt")).unwrap();
    commit(&d, &format!("call {}", phone()));
    let o = scan_from(&d, &base);
    assert!(o.text.contains("<path-name>: canary") && o.text.contains("channel=chan-b"));
    let commit_hit = o
        .text
        .lines()
        .any(|l| l.starts_with("commit:") && l.contains(": phone"));
    assert!(commit_hit, "{}", o.text);
    git(&d, &["tag", "-a", "v1", "-m", &format!("mail {}", email())]);
    let o = run(&d, &["scan", "--diff", &format!("{base}..v1")], "");
    let tag_hit = o
        .text
        .lines()
        .any(|l| l.starts_with("tag:") && l.contains(": email"));
    assert!(tag_hit, "{}", o.text);
}

/// PG-10: the judge scans the PR title, body and branch name with `meta --text -`.
#[test]
fn pr_text_with_hidden_canaries_is_caught() {
    let (d, _) = repo();
    let text = "Fix docs CANARY-TEST-AL\u{200B}PHA-1234\nwip/canary_test_beta_5678\nbody\n";
    let o = run(&d, &["meta", "--text", "-"], text);
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(o.text.contains("<stdin>:1: canary") && o.text.contains("channel=chan-a"));
    assert!(o.text.contains("<stdin>:2: canary") && o.text.contains("channel=chan-b"));
}

/// PG-06/PG-07/PG-09: slash and no-break-space phones, keyed JSON coordinates, MAC and
/// private addresses.
#[test]
fn new_shape_rules_fire_in_files() {
    let (d, _) = repo();
    let lines = [
        format!("{}/{}-{}", 480, 234, 5678),
        format!("({})\u{00A0}{}\u{00A0}{}", 303, 222, 4567),
        format!("{{\"lat\": {}.{}, \"lon\": -{}.{}}}", 37, 774, 122, 419),
        ["a4", "83", "e7", "1c", "22", "9f"].join(":"),
        format!("{}.{}.{}.{}", 192, 168, 4, 20),
    ];
    fs::write(d.join("a.txt"), lines.join("\n") + "\n").unwrap();
    // One value per line: the joined-lines pass pairs them.
    let split = format!("\"lat\": {}.{},\n\"lon\": -{}.{}\n", 37, 774, 122, 419);
    fs::write(d.join("b.json"), split).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    for want in [
        "a.txt:1: phone",
        "a.txt:2: phone",
        "a.txt:3: coords",
        "a.txt:4: mac",
        "a.txt:5: ipv4-private",
        "b.json:1: coords",
    ] {
        assert!(o.text.contains(want), "{want}: {}", o.text);
    }
}

/// PG-12: a non-UTC offset blocks a new commit; older history (and full-history runs)
/// only warn.
#[test]
fn non_utc_offsets_block_new_commits_and_warn_on_old_history() {
    let (d, base) = repo();
    let commit_at = |date: &str, msg: &str| {
        fs::write(d.join(format!("{msg}.txt")), "x\n").unwrap();
        git(&d, &["add", "-A"]);
        let o = git_cmd(&d)
            .args(["commit", "-q", "-m", msg])
            .env("GIT_AUTHOR_DATE", date)
            .env("GIT_COMMITTER_DATE", date)
            .output()
            .unwrap();
        assert!(o.status.success());
        git(&d, &["rev-parse", "HEAD"])
    };
    let old = commit_at("@1700000000 -0700", "old");
    let o = run(&d, &["meta", "--commits", &format!("{base}..{old}")], "");
    assert_eq!(o.code, 0, "{}", o.text);
    assert!(o.text.contains("warning: commit:") && o.text.contains("meta-timezone"));
    let new = commit_at("@1800000000 -0700", "new");
    let o = run(
        &d,
        &["meta", "--commits", &format!("{old}..{new}"), "--json"],
        "",
    );
    assert_eq!(o.code, 1, "{}", o.text);
    assert!(o.text.contains("\"rule\":\"meta-timezone\""));
    let o = run(&d, &["meta", "--commits", &new], "");
    assert_eq!(o.code, 0, "{}", o.text);
    assert_eq!(o.text.matches("meta-timezone").count(), 2);
    let utc = commit_at("@1800000000 +0000", "utc");
    assert_eq!(
        run(&d, &["meta", "--commits", &format!("{new}..{utc}")], "").code,
        0
    );
}

/// PG-11: an allow entry bound to line hashes excepts only those lines, and the hash is
/// never printed.
#[test]
fn allow_entries_bound_to_line_hashes() {
    let (d, _) = repo();
    let l1 = format!("fixture one {}", phone());
    let l2 = format!("fixture two {}", phone());
    fs::write(d.join("a.txt"), format!("{l1}\n{l2}\n")).unwrap();
    let h = run(&d, &["hash-line"], &format!("  {l1}  \n"));
    assert_eq!(h.code, 0);
    let h = h.text.trim().to_string();
    assert_eq!(h, privacy_gate::line_sha256(&l1));
    fs::write(
        d.join("privacy/allow.toml"),
        format!("[[allow]]\npath = \"a.txt\"\nrule = \"phone\"\nreason = \"fixture\"\nlines = [\"{h}\"]\n"),
    )
    .unwrap();
    let o = run(&d, &["scan", "--tree", "--json"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("\"line\":2") && !o.text.contains("\"line\":1,"));
    assert!(!o.text.contains(&h), "line hashes are never printed");
    fs::write(d.join("a.txt"), format!("{l1}\n")).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    fs::write(d.join("a.txt"), "clean\n").unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("allow-unused"));
}

/// J-09.f: `--config` reads the privacy config from elsewhere (the hook passes
/// origin/main's), so a local allow.toml cannot loosen it; an empty private list fails.
#[test]
fn config_dir_wins_over_the_working_tree_and_empty_private_list_fails() {
    let (d, _) = repo();
    fs::write(d.join("a.txt"), format!("{}\n", email())).unwrap();
    fs::write(
        d.join("privacy/allow.toml"),
        format!(
            "[[allow]]\npath = \"a.txt\"\nrule = \"email\"\nreason = \"local\"\nlines = [\"{}\"]\n",
            privacy_gate::line_sha256(&email())
        ),
    )
    .unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    let cfg = tmp();
    for f in ["canaries.txt", "identities.txt"] {
        fs::copy(d.join("privacy").join(f), cfg.join(f)).unwrap();
    }
    let cfg_s = cfg.to_str().unwrap();
    let o = run(&d, &["scan", "--tree", "--config", cfg_s], "");
    assert!(
        o.code == 1 && o.text.contains("a.txt:1: email"),
        "{}",
        o.text
    );
    let ids = tmp().join("ids.txt");
    fs::write(&ids, "# nothing yet\n\n").unwrap();
    let o = run(
        &d,
        &["scan", "--tree", "--private-ids", ids.to_str().unwrap()],
        "",
    );
    assert!(
        o.code == 2 && o.text.contains("lists no identifiers"),
        "{}",
        o.text
    );
}

/// J-09.f: the pre-push hook takes no override, runs only the pinned binary installed
/// outside the checkout, reads origin/main's config and refuses an empty private list.
#[test]
fn pre_push_hook_is_hardened() {
    let hook = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/hooks/pre-push");
    let (d, base) = repo();
    git(&d, &["update-ref", "refs/remotes/origin/main", &base]);
    let home = tmp();
    let bin_dir = home.join(".local/share/grid/bin");
    let conf = home.join(".config/grid");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&conf).unwrap();
    let gate = bin_dir.join("privacy-gate");
    fs::copy(BIN, &gate).unwrap();
    let pin = privacy_gate::bytes_sha256(&fs::read(&gate).unwrap());
    fs::write(
        conf.join("privacy-gate.sha256"),
        format!("{pin}  privacy-gate\n"),
    )
    .unwrap();
    fs::write(conf.join("private-identifiers.txt"), "Zorgblatt Johnson\n").unwrap();
    let push = |head: &str, extra: &[(&str, &str)]| -> Out {
        let mut c = Command::new("sh");
        c.arg(&hook)
            .current_dir(&d)
            .env("HOME", &home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("PRIVACY_GATE")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CEILING_DIRECTORIES", ceiling())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra {
            c.env(k, v);
        }
        let mut ch = c.spawn().unwrap();
        let line = format!("refs/heads/x {head} refs/heads/x {}\n", "0".repeat(40));
        // A hook that refuses early never reads stdin: a broken pipe here is fine.
        let _ = ch.stdin.take().unwrap().write_all(line.as_bytes());
        let o = ch.wait_with_output().unwrap();
        Out {
            code: o.status.code().unwrap(),
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        }
    };
    fs::write(d.join("ok.txt"), "fine\n").unwrap();
    let clean = commit(&d, "clean");
    let o = push(&clean, &[]);
    assert_eq!(o.code, 0, "{}", o.text);
    // No override variable, whatever its value.
    let o = push(&clean, &[("PRIVACY_GATE", "/bin/true")]);
    assert!(o.code == 1 && o.text.contains("no override"), "{}", o.text);
    // XDG variables could redirect the binary, pin or list: refused, even if empty.
    for v in ["XDG_DATA_HOME", "XDG_CONFIG_HOME"] {
        let o = push(&clean, &[(v, home.to_str().unwrap())]);
        assert!(
            o.code == 1 && o.text.contains(&format!("{v} is set")),
            "{}",
            o.text
        );
        let o = push(&clean, &[(v, "")]);
        assert!(
            o.code == 1 && o.text.contains(&format!("{v} is set")),
            "{}",
            o.text
        );
    }
    // A leak is blocked, and a local allow.toml (not on origin/main) does not help.
    fs::write(d.join("leak.txt"), format!("{}\n", email())).unwrap();
    fs::write(
        d.join("privacy/allow.toml"),
        format!(
            "[[allow]]\npath = \"leak.txt\"\nrule = \"email\"\nreason = \"local\"\nlines = [\"{}\"]\n",
            privacy_gate::line_sha256(&email())
        ),
    )
    .unwrap();
    let leak = commit(&d, "leak");
    let o = push(&leak, &[]);
    assert!(
        o.code == 1 && o.text.contains("leak.txt:1: email"),
        "{}",
        o.text
    );
    // The private matcher runs on what is pushed.
    fs::write(d.join("p.txt"), "by zorgblatt johnson\n").unwrap();
    let private = commit(&d, "p");
    let o = push(&private, &[]);
    assert!(o.code == 1 && o.text.contains("private-id"), "{}", o.text);
    // Empty private list: refused.
    fs::write(conf.join("private-identifiers.txt"), "# none\n").unwrap();
    let o = push(&clean, &[]);
    assert!(
        o.code == 1 && o.text.contains("lists no identifiers"),
        "{}",
        o.text
    );
    fs::write(conf.join("private-identifiers.txt"), "Zorgblatt Johnson\n").unwrap();
    // A binary that is not the pinned build: refused.
    fs::write(&gate, "#!/bin/sh\nexit 0\n").unwrap();
    let o = push(&leak, &[]);
    assert!(
        o.code == 1 && o.text.contains("pinned sha256"),
        "{}",
        o.text
    );
}

// ---- WP-3 review round 2 (R7). ----

fn allow_lines(path: &str, rule: &str, lines: &[&str]) -> String {
    let hs: Vec<String> = lines
        .iter()
        .map(|l| format!("\"{}\"", privacy_gate::line_sha256(l)))
        .collect();
    format!(
        "[[allow]]\npath = \"{path}\"\nrule = \"{rule}\"\nreason = \"fixture\"\nlines = [{}]\n",
        hs.join(", ")
    )
}

/// An allow for path A must not cover the same line (or the same blob) at path B:
/// tree mode, a new blob at two paths, and an old blob copied to a new path.
#[test]
fn allow_for_one_path_does_not_cover_a_copy() {
    let (d, base) = repo();
    let line = format!("ok {}", email());
    fs::write(
        d.join("privacy/allow.toml"),
        allow_lines("a.txt", "email", &[&line]),
    )
    .unwrap();
    fs::write(d.join("a.txt"), format!("{line}\n")).unwrap();
    fs::write(d.join("z.txt"), format!("{line}\n")).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.code == 1 && o.text.contains("z.txt:1: email") && !o.text.contains("a.txt:1"));
    // Diff mode, one new blob at both paths (git lists it once).
    let head = commit(&d, "two paths");
    let o = run(&d, &["scan", "--diff", &format!("{base}..{head}")], "");
    assert!(
        o.code == 1 && o.text.contains("z.txt:1: email"),
        "{}",
        o.text
    );
    assert!(!o.text.contains("a.txt:1"), "{}", o.text);
    // An old blob copied to a new path is scanned under the new path.
    fs::remove_file(d.join("z.txt")).unwrap();
    let mid = commit(&d, "drop z");
    fs::copy(d.join("a.txt"), d.join("copy.txt")).unwrap();
    let head = commit(&d, "copy a");
    let o = run(&d, &["scan", "--diff", &format!("{mid}..{head}")], "");
    assert!(
        o.code == 1 && o.text.contains("copy.txt:1: email"),
        "{}",
        o.text
    );
    assert!(!o.text.contains("a.txt:1"), "{}", o.text);
}

/// Value-bound allows (generated files such as supply-chain/imports.lock): every
/// disallowed address on the line must be listed; lines may move.
#[test]
fn value_bound_allow_lists_exact_addresses() {
    let (d, _) = repo();
    let (a, b) = (email(), ["other.person", "corp.io"].join("@"));
    let hv = run(&d, &["hash-value"], &format!("{}\n", a.to_uppercase()));
    assert_eq!(hv.text.trim(), privacy_gate::line_sha256(&a));
    fs::write(
        d.join("privacy/allow.toml"),
        format!(
            "[[allow]]\npath = \"l.lock\"\nrule = \"email\"\nreason = \"audits\"\nvalues = [\"{}\"]\n",
            hv.text.trim()
        ),
    )
    .unwrap();
    fs::write(d.join("l.lock"), format!("x\nwho = \"A <{a}>\"\n")).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    fs::write(d.join("l.lock"), format!("moved\n\nwho = \"A <{a}>\"\n")).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    fs::write(d.join("l.lock"), format!("who = \"{a}, {b}\"\n")).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.code == 1 && o.text.contains("l.lock:1: email"),
        "{}",
        o.text
    );
    assert!(!o.text.contains(&b) && !o.text.contains(hv.text.trim()));
}

/// ASCII appended after UTF-16 text is garbled in the wide view; the raw view
/// is always scanned too.
#[test]
fn ascii_after_utf16_text_is_caught() {
    let (d, base) = repo();
    let mut b = vec![0xFF, 0xFE];
    b.extend(
        "caf\u{e9} notes\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    b.extend(format!("mail {}\n", email()).as_bytes());
    fs::write(d.join("mixed.txt"), &b).unwrap();
    commit(&d, "mixed");
    let o = scan_from(&d, &base);
    assert!(
        o.code == 1 && o.text.contains("mixed.txt:") && o.text.contains(": email"),
        "{}",
        o.text
    );
}

/// Compressed data behind a UTF-16 BOM, a PDF that is valid UTF-8, and control-heavy
/// "text" are denied.
#[test]
fn compressed_or_control_heavy_text_is_denied() {
    let (d, base) = repo();
    let mut gz = vec![0xFF, 0xFE, 0x1F, 0x8B, 0x08, 0x00];
    gz.extend([0x61u8, 0x00].repeat(30));
    fs::write(d.join("a.bin"), &gz).unwrap();
    fs::write(d.join("doc.pdf"), "%PDF-1.4\n1 0 obj\n").unwrap();
    let noisy: String = (0..40)
        .map(|i| if i % 5 == 0 { '\u{1}' } else { 'x' })
        .collect();
    fs::write(d.join("n.txt"), format!("{noisy}\nmail {}\n", email())).unwrap();
    fs::write(d.join("ok.txt"), "page one\x0cpage two\ttab\r\n").unwrap();
    commit(&d, "binaries");
    let o = scan_from(&d, &base);
    for f in ["a.bin", "doc.pdf", "n.txt"] {
        assert!(
            o.text.contains(&format!("{f}: binary-not-allowed")),
            "{f}: {}",
            o.text
        );
    }
    assert!(
        o.text.contains("n.txt:2: email"),
        "a denied blob still names its leak"
    );
    assert!(!o.text.contains("ok.txt"), "{}", o.text);
}

/// Cyrillic/Greek look-alike letters in an email or canary.
#[test]
fn confusable_letters_do_not_hide_emails_or_canaries() {
    let (d, _) = repo();
    let mail = format!("{}@{}", "some\u{043E}ne", "c\u{043E}rp.io");
    fs::write(d.join("m.txt"), format!("mail {mail}\n")).unwrap();
    fs::write(d.join("c.txt"), "x \u{0421}ANARY-TEST-\u{0391}LPHA-1234\n").unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.text.contains("m.txt:1: email"), "{}", o.text);
    assert!(
        o.text.contains("c.txt:1: canary") && o.text.contains("chan-a"),
        "{}",
        o.text
    );
}

/// A pinned image's metadata text gets every rule; compressed text chunks fail closed.
#[test]
fn pinned_image_metadata_text_is_scanned() {
    let (d, _) = repo();
    let png = |chunk: &[u8; 4], data: &[u8]| {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        for (t, c) in [
            (b"IHDR", vec![0u8; 13]),
            (chunk, data.to_vec()),
            (b"IEND", vec![]),
        ] {
            v.extend((c.len() as u32).to_be_bytes());
            v.extend(t);
            v.extend(&c);
            v.extend([0u8; 4]);
        }
        v
    };
    let text = png(b"tEXt", format!("Author\0{}", phone()).as_bytes());
    let ztxt = png(b"zTXt", b"Comment\0\0x\x9c");
    fs::write(d.join("a.png"), &text).unwrap();
    fs::write(d.join("b.png"), &ztxt).unwrap();
    let pins = format!(
        "{} a.png\n{} b.png\n",
        privacy_gate::bytes_sha256(&text),
        privacy_gate::bytes_sha256(&ztxt)
    );
    fs::write(d.join("privacy/images.txt"), pins).unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.text.contains("a.png:") && o.text.contains(": phone"),
        "{}",
        o.text
    );
    assert!(o.text.contains("b.png: image-unparseable"), "{}", o.text);
    assert!(!o.text.contains("image-not-allowed"), "{}", o.text);
}

/// A gitlink (submodule pointer) cannot be scanned: it is a `gitlink` finding in diff
/// and tree mode, never a crash or a silent pass.
#[test]
fn gitlinks_are_denied_not_crashes() {
    let (d, base) = repo();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    git(
        &d,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sha},vendor/zoo"),
        ],
    );
    git(&d, &["commit", "-q", "-m", "gitlink"]);
    let o = scan_from(&d, &base);
    assert!(
        o.code == 1 && o.text.contains("vendor/zoo: gitlink"),
        "{}",
        o.text
    );
    let o = run(&d, &["scan", "--tree"], "");
    assert!(
        o.code == 1 && o.text.contains("vendor/zoo: gitlink"),
        "{}",
        o.text
    );
    // Removing it again: nothing new is left to deny.
    git(&d, &["rm", "-q", "--cached", "vendor/zoo"]);
    let head = commit(&d, "drop");
    let o = run(&d, &["scan", "--diff", &format!("{head}~1..{head}")], "");
    assert_eq!(o.code, 0, "{}", o.text);
}

/// Compressed bytes diluted with prose (under 2% of the file) are still denied: junk is
/// measured per 256-character window. A zlib stream hidden in base64 is denied too.
#[test]
fn diluted_compressed_data_and_base64_zlib_are_denied() {
    let (d, base) = repo();
    let mut b = vec![0xFF, 0xFE];
    let prose = "plain words about nothing at all. ".repeat(50);
    b.extend(prose.encode_utf16().flat_map(u16::to_le_bytes));
    b.extend([0x1F, 0x8B, 0x08, 0x00]);
    b.extend([0x03u8, 0x00, 0x11, 0x00].repeat(15));
    fs::write(d.join("diluted.txt"), &b).unwrap();
    let mut z = vec![0x78, 0x9C];
    z.extend((0u8..30).map(|i| i.wrapping_mul(53) | 0x80));
    fs::write(d.join("cfg.toml"), format!("blob = \"{}\"\n", b64(&z))).unwrap();
    commit(&d, "hidden");
    let o = scan_from(&d, &base);
    assert!(
        o.text.contains("diluted.txt: binary-not-allowed"),
        "{}",
        o.text
    );
    assert!(
        o.text.contains("cfg.toml:1: binary-not-allowed"),
        "{}",
        o.text
    );
}

/// Digits of any script (Arabic-Indic here) are folded to ASCII before matching.
#[test]
fn non_ascii_digits_do_not_hide_phones_or_canaries() {
    let (d, _) = repo();
    let ar = |s: &str| -> String {
        s.chars()
            .map(|c| match c.to_digit(10) {
                Some(n) => char::from_u32(0x0660 + n).unwrap(),
                None => c,
            })
            .collect()
    };
    let p = ar(&phone());
    fs::write(d.join("p.txt"), format!("call {p}\n")).unwrap();
    fs::write(
        d.join("c.txt"),
        format!("x CANARY-TEST-ALPHA-{}\n", ar("1234")),
    )
    .unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert!(o.text.contains("p.txt:1: phone"), "{}", o.text);
    assert!(
        o.text.contains("c.txt:1: canary") && o.text.contains("chan-a"),
        "{}",
        o.text
    );
}

/// Text that starts like a zlib header (`x = 1`, `x^2`, `x}`) is text; base64 of a
/// zlib stream is still denied.
#[test]
fn zlib_lookalike_text_passes_and_base64_zlib_is_denied() {
    let (d, base) = repo();
    for (f, t) in [
        ("a.txt", "x = 1\n"),
        ("b.txt", "x^2 + y^2\n"),
        ("c.txt", "x} closing\n"),
    ] {
        fs::write(d.join(f), t).unwrap();
    }
    let mut z = vec![0x78, 0x5E];
    z.extend((0u8..30).map(|i| i.wrapping_mul(53) | 0x80));
    fs::write(d.join("z.txt"), format!("data: {}\n", b64(&z))).unwrap();
    commit(&d, "text");
    let o = scan_from(&d, &base);
    assert!(
        !o.text.contains("a.txt") && !o.text.contains("b.txt") && !o.text.contains("c.txt"),
        "{}",
        o.text
    );
    assert!(o.text.contains("z.txt:1: binary-not-allowed"), "{}", o.text);
}

/// Write `raw` as a commit object and point `main` at it.
fn put_commit(d: &Path, raw: &str) -> String {
    let f = d.join(".git/raw-commit");
    fs::write(&f, raw).unwrap();
    let sha = git(
        d,
        &["hash-object", "-t", "commit", "-w", f.to_str().unwrap()],
    );
    git(d, &["update-ref", "refs/heads/main", &sha]);
    sha
}

/// A commit object like HEAD's with `headers` added after the committer line and
/// message `msg`.
fn with_headers(d: &Path, headers: &str, msg: &str) -> String {
    let raw = git(d, &["cat-file", "commit", "HEAD"]);
    let (head, _) = raw.split_once("\n\n").unwrap();
    format!("{head}\n{headers}\n{msg}\n")
}

/// Standard base64 without padding, length a multiple of 4.
fn unb64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let v: Vec<u32> = s
        .bytes()
        .map(|c| A.iter().position(|&a| a == c).unwrap() as u32)
        .collect();
    v.chunks(4)
        .flat_map(|q| {
            let n = q[0] << 18 | q[1] << 12 | q[2] << 6 | q[3];
            [(n >> 16) as u8, (n >> 8) as u8, n as u8]
        })
        .collect()
}

/// An SSH wire string.
fn ssh_str(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

/// A well-formed SSHSIG blob as git signs commits, namespace `ns`, whose
/// 64-byte signature field is `fill` with `put` written at byte `at`.
fn sshsig(ns: &[u8], put: &[u8], at: usize) -> Vec<u8> {
    let key = [ssh_str(b"ssh-ed25519"), ssh_str(&[7u8; 32])].concat();
    let build = |sig: &[u8]| {
        [
            b"SSHSIG".to_vec(),
            1u32.to_be_bytes().to_vec(),
            ssh_str(&key),
            ssh_str(ns),
            ssh_str(b""),
            ssh_str(b"sha512"),
            ssh_str(&[ssh_str(b"ssh-ed25519"), ssh_str(sig)].concat()),
        ]
        .concat()
    };
    let mut sig = [9u8; 64];
    sig[at..at + put.len()].copy_from_slice(put);
    build(&sig)
}

/// A well-formed SSHSIG whose base64 holds the 24 characters `run` (a 3-byte
/// boundary inside the signature field).
fn sshsig_b64_with(run: &str) -> String {
    let start = sshsig(b"git", &[], 0).len() - 64;
    let at = start.div_ceil(3) * 3 - start;
    let s = b64(&sshsig(b"git", &unb64(run), at));
    assert!(s.contains(run));
    s
}

/// A well-formed OpenPGP v4 signature packet whose base64 holds `run`.
fn pgp_b64_with(run: &str) -> String {
    let mut body = vec![4u8, 0x00, 22, 10, 0, 0, 0, 0, 0xab, 0xcd];
    body.extend([9u8; 40]);
    body[10..28].copy_from_slice(&unb64(run));
    let mut p = vec![0xC2, body.len() as u8];
    p.extend(body);
    let s = b64(&p);
    assert!(s.contains(run));
    s
}

/// A random SSH signature's base64 can hold a VIN-shaped run. The armored body of
/// gpgsig / gpgsig-sha256 / mergetag headers is not given the structural rules
/// when it decodes to a well-formed signature of its kind (review-final F7);
/// every other header, the message, text in a signature's opaque fields, and
/// text hidden as a fake signature still are.
#[test]
fn signature_armor_is_not_misread_but_everything_else_is_scanned() {
    let (d, base) = repo();
    fs::write(d.join("c.txt"), "c\n").unwrap();
    commit(&d, "plain");
    let plain = git(&d, &["rev-parse", "HEAD"]);
    // A well-formed signature whose base64 holds a VIN-shaped run.
    let run_text = format!("+{}/AAAAA", vin());
    let sig_line = sshsig_b64_with(&run_text);
    // Sanity: the same line as plain text is a VIN finding.
    let o = run(&d, &["meta", "--text", "-"], &format!("{sig_line}\n"));
    assert!(o.code == 1 && o.text.contains(": vin"), "{}", o.text);
    let armor = |hdr: &str, body: &str| {
        format!("{hdr} -----BEGIN SSH SIGNATURE-----\n {body}\n -----END SSH SIGNATURE-----\n")
    };
    for hdr in ["gpgsig", "gpgsig-sha256"] {
        put_commit(&d, &with_headers(&d, &armor(hdr, &sig_line), "signed"));
        let o = scan_from(&d, &base);
        assert_eq!(o.code, 0, "{hdr}: {}", o.text);
    }
    let pgp_line = pgp_b64_with(&run_text);
    let mergetag = format!(
        "mergetag object {base}\n type commit\n tag v1\n tagger Test Person <12345+test@users.noreply.github.com> 1700000000 +0000\n \n v1\n -----BEGIN PGP SIGNATURE-----\n \n {pgp_line}\n =AbCd\n -----END PGP SIGNATURE-----\n"
    );
    put_commit(&d, &with_headers(&d, &mergetag, "merge"));
    let o = scan_from(&d, &base);
    assert_eq!(o.code, 0, "mergetag: {}", o.text);
    // Review-final F7: the review's PoC, a fake SSH signature that hides an
    // email and a key id between binary bytes.
    let akia = ["AK", "IA", "QQQQQQQQQQQQ", "2345"].concat();
    let poc = [
        &b"\xff\x00SSHSIG "[..],
        email().as_bytes(),
        b" ",
        akia.as_bytes(),
        b" \xfe\x01",
    ]
    .concat();
    // Text in a real signature's opaque field, a namespace that is not
    // `git`, and an SSH signature under a PGP header.
    let in_field = b64(&sshsig(b"git", email().as_bytes(), 1));
    let bad_ns = b64(&sshsig(email().as_bytes(), &[], 0));
    let pgp_armor = |body: &str| {
        format!("gpgsig -----BEGIN PGP SIGNATURE-----\n {body}\n -----END PGP SIGNATURE-----\n")
    };
    // Still caught: the message, another header, a mergetag's own message, text
    // hidden as a signature body, a broken armor body, and unterminated armor.
    let cases = [
        (
            armor("gpgsig", &sig_line),
            format!("call {}", phone()),
            "phone",
        ),
        (
            format!("x-note {}\n{}", phone(), armor("gpgsig", &sig_line)),
            "m".to_string(),
            "phone",
        ),
        (
            mergetag.replace(
                " v1\n -----BEGIN",
                &format!(" mail {}\n -----BEGIN", email()),
            ),
            "m".to_string(),
            "email",
        ),
        (
            armor("gpgsig", &b64(email().as_bytes())),
            "m".to_string(),
            "email",
        ),
        (
            armor("gpgsig", &format!("{sig_line}=AAAA")),
            "m".to_string(),
            "vin",
        ),
        (
            format!("gpgsig -----BEGIN SSH SIGNATURE-----\n {sig_line}\n"),
            "m".to_string(),
            "vin",
        ),
        (armor("gpgsig", &b64(&poc)), "m".to_string(), "email"),
        (armor("gpgsig", &b64(&poc)), "m".to_string(), "secret-token"),
        (armor("gpgsig", &in_field), "m".to_string(), "email"),
        (armor("gpgsig", &bad_ns), "m".to_string(), "email"),
        (pgp_armor(&sig_line), "m".to_string(), "vin"),
    ];
    for (i, (headers, msg, rule)) in cases.iter().enumerate() {
        // Each case on its own: a sibling of the plain commit.
        git(&d, &["update-ref", "refs/heads/main", &plain]);
        put_commit(&d, &with_headers(&d, headers, msg));
        let o = scan_from(&d, &base);
        let hit = o
            .text
            .lines()
            .any(|l| l.starts_with("commit:") && l.contains(&format!(": {rule}")));
        assert!(o.code == 1 && hit, "case {i}: {}", o.text);
    }
}

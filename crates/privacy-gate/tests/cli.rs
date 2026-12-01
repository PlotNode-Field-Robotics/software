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

fn tmp() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!(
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

#[test]
fn vin_failing_check_digit_is_allowed() {
    let (d, _) = repo();
    fs::write(d.join("v.txt"), ["1M8GDM9A", "1", "KP042788"].concat()).unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
}

#[test]
fn diff_mode_scans_only_added_lines() {
    let (d, base) = repo();
    fs::write(d.join("old.txt"), format!("{}\n", email())).unwrap();
    // Not committed with the base: old.txt is added in the range, so it is scanned.
    let head = commit(&d, "add old");
    let range = format!("{base}..{head}");
    let o = run(&d, &["scan", "--diff", &range], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("old.txt:1") && !o.text.contains(&email()));
    // A later commit that touches only another line must not re-report the old line.
    fs::write(d.join("old.txt"), format!("{}\nsafe line\n", email())).unwrap();
    let head2 = commit(&d, "touch");
    let o = run(&d, &["scan", "--diff", &format!("{head}..{head2}")], "");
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
    fs::write(d.join("a.txt"), format!("{}\n", email())).unwrap();
    fs::write(
        d.join("privacy/allow.toml"),
        "[[allow]]\npath = \"a.txt\"\nrule = \"email\"\nreason = \"fixture\"\n",
    )
    .unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 0);
    // Wrong rule: finding stays, and the entry is unused.
    fs::write(
        d.join("privacy/allow.toml"),
        "[[allow]]\npath = \"a.txt\"\nrule = \"ipv4\"\nreason = \"fixture\"\n",
    )
    .unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("email") && o.text.contains("allow-unused"));
    // Entry with no finding at all.
    fs::write(d.join("a.txt"), "clean\n").unwrap();
    let o = run(&d, &["scan", "--tree"], "");
    assert_eq!(o.code, 1);
    assert!(o.text.contains("allow-unused"));
    // Canary rule cannot be excepted: config error.
    fs::write(
        d.join("privacy/allow.toml"),
        "[[allow]]\npath = \"a.txt\"\nrule = \"canary\"\nreason = \"x\"\n",
    )
    .unwrap();
    assert_eq!(run(&d, &["scan", "--tree"], "").code, 2);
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
    fs::write(d.join("privacy/images.txt"), "pic.png\n").unwrap();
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

/// The repo must pass its own gate.
#[test]
fn self_scan_of_this_repo_is_clean() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let o = run(&root, &["scan", "--tree"], "");
    assert_eq!(o.code, 0, "{}", o.text);
}

fn commit_as(d: &Path, msg: &str, committer: (&str, &str)) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(d)
        .args(["commit", "-q", "--allow-empty", "-m", msg])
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

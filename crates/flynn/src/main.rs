//! `flynn`: the Mac side of the FLYNN KEY guard-card path.
//! Exit codes: 0 ok, 1 check failed, 2 usage error.

use flynn::approval::{self, Envelope};
use flynn::git::Git;
use flynn::manifest::{self, DEFAULT_TTL, Manifest, NAMESPACE, WAIVER_DEFAULT_TTL};
use flynn::signers::AllowedSigners;
use flynn::{approve, card, comment, miracle, sign, util};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: flynn <command>
  approve PR-NUMBER|HEAD-SHA [--key KEY.pub] [--out FILE] [--expires-hours 72] [--remote URL]
          [--format flynn-guard/1|flynn-guard/2|grid-approval/1] [--waive ID,ID]
                                    fetch main and the PR from GitHub into a fresh
                                    repository, compute the manifest, show the card,
                                    then (with --key) sign it with Touch ID;
                                    grid-approval/1 (the envelope) needs --key;
                                    flynn-guard/2 signs one fingerprint of the change;
                                    --waive (flynn-guard/2) names waivable checks the
                                    judge passes for this head (24 h default, 72 h max)
  manifest --base REV --head REV [--repo .] [--expires-hours 72] [--out FILE]
           base = the merge base with main: $(git merge-base origin/main HEAD)
  card MANIFEST [--repo .]          the card, for inspection only (NOT FOR APPROVAL)
  sign MIRACLE --key KEY.pub        Touch ID signature of locks/miracle.toml -> .sig (macOS);
                                    guard cards are signed only by `approve`
  verify --allowed-signers FILE MANIFEST SIG
  comment MANIFEST SIG              the PR comment body (manifest or envelope + signature; packed if long)
  phrase FILE                       the D-045 code phrase of a manifest or envelope
  recovery-enrolment [--pub KEY.pub]
                                    D-043: the second Mac's enrolment steps; with --pub,
                                    check the recovery key and print its allowed_signers line
  miracle [--repo .] [--flynn-pub KEY.pub] [--portal-repo OWNER/NAME]
                                    write locks/miracle.toml
  verify-miracle --flynn-key-fp SHA256:... [--repo .]
                                    MIRACLE check (as the judge runs it, at HEAD)";

enum Fail {
    Usage(String),
    Check(String),
}

impl From<String> for Fail {
    fn from(e: String) -> Fail {
        Fail::Check(e)
    }
}

struct Args {
    pos: Vec<String>,
    opts: BTreeMap<String, String>,
}

fn args(raw: &[String], allowed: &[&str], npos: usize) -> Result<Args, Fail> {
    let mut a = Args {
        pos: vec![],
        opts: BTreeMap::new(),
    };
    let mut it = raw.iter();
    while let Some(x) = it.next() {
        if let Some(k) = x.strip_prefix("--") {
            if !allowed.contains(&k) {
                return Err(Fail::Usage(format!("unknown option --{k}")));
            }
            let v = it
                .next()
                .ok_or(Fail::Usage(format!("--{k} needs a value")))?;
            if a.opts.insert(k.into(), v.clone()).is_some() {
                return Err(Fail::Usage(format!("--{k} given twice")));
            }
        } else {
            a.pos.push(x.clone());
        }
    }
    if a.pos.len() != npos {
        return Err(Fail::Usage(format!("expected {npos} argument(s)")));
    }
    Ok(a)
}

impl Args {
    fn get(&self, k: &str) -> Result<&str, Fail> {
        self.opts
            .get(k)
            .map(String::as_str)
            .ok_or(Fail::Usage(format!("missing --{k}")))
    }
    fn get_or<'a>(&'a self, k: &str, d: &'a str) -> &'a str {
        self.opts.get(k).map(String::as_str).unwrap_or(d)
    }
}

fn read(p: &str) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))
}

fn run(cmd: &str, raw: &[String]) -> Result<(), Fail> {
    match cmd {
        "manifest" => {
            let a = args(raw, &["base", "head", "repo", "expires-hours", "out"], 0)?;
            let ttl = ttl(&a, false)?;
            let git = Git::work_tree(a.get_or("repo", "."));
            let c = manifest::compute(&git, a.get("base")?, a.get("head")?)?;
            let m = Manifest::new(c, util::now_unix()?, ttl, util::random_nonce()?)?;
            let text = m.to_canonical();
            match a.opts.get("out") {
                Some(p) => {
                    std::fs::write(p, &text).map_err(|e| format!("{p}: {e}"))?;
                    eprintln!(
                        "wrote {p}: {} protected file(s), approval {}, weakening {}",
                        m.files.len(),
                        m.approval.as_str(),
                        m.weakening
                    );
                }
                None => print!("{text}"),
            }
        }
        "card" => {
            let a = args(raw, &["repo"], 1)?;
            let m = Manifest::parse(&read(&a.pos[0])?)?;
            let git = Git::work_tree(a.get_or("repo", "."));
            println!("{}", card::NOT_FOR_APPROVAL);
            print!("{}", card::render(&m, &git, None));
            println!("{}", card::NOT_FOR_APPROVAL);
        }
        "approve" => {
            let a = args(
                raw,
                &["key", "out", "expires-hours", "remote", "format", "waive"],
                1,
            )?;
            let target = approve::parse_target(&a.pos[0]).map_err(Fail::Usage)?;
            let envelope = approve_format(&a)?;
            let ttl = ttl(&a, a.opts.contains_key("waive"))?;
            let remote = a.get_or("remote", approve::OFFICIAL_REMOTE);
            approve::check_signing_remote(remote, a.opts.contains_key("key"))
                .map_err(Fail::Usage)?;
            // Fail before any work if there is no terminal to confirm on.
            let tty = match a.opts.contains_key("key") {
                true => Some(approve::open_tty()?),
                false => None,
            };
            let work =
                std::env::temp_dir().join(format!("flynn-approve-{}", util::random_nonce()?));
            let res = approve_in(&a, &target, remote, ttl, &work, tty, envelope);
            let _ = std::fs::remove_dir_all(&work);
            res?;
        }
        "sign" => {
            let a = args(raw, &["key"], 1)?;
            sign_file(Path::new(&a.pos[0]), Path::new(a.get("key")?))?;
        }
        "verify" => {
            let a = args(raw, &["allowed-signers"], 2)?;
            let allowed = AllowedSigners::parse(&read(a.get("allowed-signers")?)?)?;
            let text = read(&a.pos[0])?;
            let sig = read(&a.pos[1])?;
            let is_envelope = Envelope::parse(&text).is_ok();
            let ns = if is_envelope {
                approval::NAMESPACE
            } else if text.trim_start().starts_with('{') {
                NAMESPACE
            } else {
                miracle::NAMESPACE
            };
            let v = allowed.verify(text.as_bytes(), &sig, ns)?;
            println!(
                "good signature by {} ({}), flags 0x{:02x} (UP set; UV {}), counter {}",
                util::escape(&v.principals),
                v.fingerprint,
                v.flags,
                if v.flags & sshsig::FLAG_UV != 0 {
                    "set"
                } else {
                    "not set, not required"
                },
                v.counter
            );
            if let Ok(m) = Manifest::parse(&text) {
                let state = if util::now_unix()? >= m.expires_unix() {
                    "EXPIRED"
                } else {
                    "valid"
                };
                println!(
                    "guard manifest: approval {}, head {}, expires {} ({state})",
                    m.approval.as_str(),
                    m.head,
                    m.expires
                );
                if let Some(w) = &m.waive {
                    println!("  waives: {}", w.ids.join(", "));
                }
            }
            if let Ok(e) = Envelope::parse(&text) {
                println!(
                    "{} envelope: kind {}, role {}, expires {}\n  code phrase: {}",
                    approval::FORMAT,
                    e.kind.as_str(),
                    e.who.role.as_str(),
                    e.expires,
                    e.code_phrase()
                );
            }
        }
        "comment" => {
            let a = args(raw, &[], 2)?;
            let text = read(&a.pos[0])?;
            let sig = read(&a.pos[1])?;
            // Packed when the plain body would not fit a GitHub comment (D-113).
            let fences = if Envelope::parse(&text).is_ok() {
                (approval::card::ENVELOPE_FENCE, approval::card::SIG_FENCE)
            } else {
                Manifest::parse(&text)?;
                (comment::MANIFEST_FENCE, comment::SIG_FENCE)
            };
            print!(
                "{}",
                comment::render_fit_with(fences.0, fences.1, &text, &sig)?
            );
        }
        "phrase" => {
            let a = args(raw, &[], 1)?;
            let text = read(&a.pos[0])?;
            if Envelope::parse(&text).is_err() {
                Manifest::parse(&text).map_err(|e| {
                    format!(
                        "neither a {} envelope nor a guard manifest: {e}",
                        approval::FORMAT
                    )
                })?;
            }
            println!("{}", approval::phrase::phrase_for(&text));
        }
        "recovery-enrolment" => {
            let a = args(raw, &["pub"], 0)?;
            match a.opts.get("pub") {
                None => print!("{}", approval::enrol::enrolment_steps()),
                Some(p) => {
                    let (line, fp) = approval::enrol::recovery_line(&read(p)?)?;
                    println!(
                        "recovery key fingerprint: {fp}\nlocks/allowed_signers line (lands only with a FLYNN KEY guard card):\n{line}"
                    );
                }
            }
        }
        "miracle" => {
            let a = args(raw, &["repo", "flynn-pub", "portal-repo"], 0)?;
            let repo = Path::new(a.get_or("repo", "."));
            let pubkey = match a.opts.get("flynn-pub") {
                Some(p) => Some(read(p)?),
                None => None,
            };
            let text = miracle::compute(
                repo,
                pubkey.as_deref(),
                a.get_or("portal-repo", miracle::DEFAULT_REPO),
            )?;
            let out = repo.join(miracle::PATH);
            std::fs::write(&out, &text).map_err(|e| format!("{}: {e}", out.display()))?;
            let sig = repo.join(miracle::SIG_PATH);
            if sig.exists() {
                eprintln!(
                    "note: {} is now stale; sign again with `flynn sign {} --key ...`",
                    sig.display(),
                    out.display()
                );
            }
            println!("wrote {}", out.display());
            if let Some(p) = &pubkey {
                println!(
                    "\n  FLYNN KEY fingerprint: {}\n  Set the repo variable FLYNN_KEY_FP to exactly this value.",
                    miracle::flynn_fingerprint(p)?
                );
            }
        }
        "verify-miracle" => {
            let a = args(raw, &["flynn-key-fp", "repo"], 0)?;
            let repo = a.get_or("repo", ".");
            let git = Git::work_tree(repo);
            let head = git.commit("HEAD")?;
            println!(
                "{}",
                miracle::verify(
                    &Path::new(repo).join("locks"),
                    a.get("flynn-key-fp")?,
                    Some((&git, &head))
                )?
            );
        }
        _ => {
            return Err(Fail::Usage(format!(
                "unknown command {:?}",
                util::escape(cmd)
            )));
        }
    }
    Ok(())
}

/// What `flynn approve` signs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Format {
    /// `flynn-guard/1` (the default until the migration card, MIGRATION.md).
    V1,
    /// `flynn-guard/2`: the fingerprint, with these waived checks (maybe none).
    V2(Vec<String>),
    /// `grid-approval/1`, the envelope.
    Envelope,
}

/// `--format` and `--waive`. The envelope's `who` is the signing key, so it
/// needs `--key`. `--waive` means `flynn-guard/2`, and refuses unknown and
/// never-waivable check ids.
fn approve_format(a: &Args) -> Result<Format, Fail> {
    let waive = match a.opts.get("waive") {
        Some(w) => Some(flynn::checks::parse_waive_arg(w).map_err(Fail::Usage)?),
        None => None,
    };
    match (a.opts.get("format").map(String::as_str), waive) {
        (None | Some(manifest::FORMAT_V2), Some(ids)) => Ok(Format::V2(ids)),
        (Some(_), Some(_)) => Err(Fail::Usage(format!(
            "--waive needs --format {}",
            manifest::FORMAT_V2
        ))),
        (None | Some(manifest::FORMAT), None) => Ok(Format::V1),
        (Some(manifest::FORMAT_V2), None) => Ok(Format::V2(vec![])),
        (Some(approval::FORMAT), None) if a.opts.contains_key("key") => Ok(Format::Envelope),
        (Some(approval::FORMAT), None) => Err(Fail::Usage(format!(
            "--format {} needs --key (the envelope names its signer)",
            approval::FORMAT
        ))),
        (Some(other), None) => Err(Fail::Usage(format!(
            "--format must be {}, {} or {}, not {:?}",
            manifest::FORMAT,
            manifest::FORMAT_V2,
            approval::FORMAT,
            util::escape(other)
        ))),
    }
}

/// `KEY.pub` for a key given as `KEY` or `KEY.pub`.
fn pub_path(key: &Path) -> PathBuf {
    if key.extension().is_some_and(|e| e == "pub") {
        key.to_path_buf()
    } else {
        PathBuf::from(format!("{}.pub", key.display()))
    }
}

/// `--expires-hours`: default 72 h, at most 7 days; for a card that waives
/// checks default 24 h, at most 72 h (owner decision 2026-12-03
/// waiver-lifetime).
fn ttl(a: &Args, waives: bool) -> Result<i64, Fail> {
    let (default, max) = match waives {
        true => (WAIVER_DEFAULT_TTL, manifest::WAIVER_MAX_TTL),
        false => (DEFAULT_TTL, manifest::MAX_TTL),
    };
    let Some(h) = a.opts.get("expires-hours") else {
        return Ok(default);
    };
    let hours: i64 = h
        .parse()
        .map_err(|_| Fail::Usage("--expires-hours: not a number".into()))?;
    let ttl = hours.saturating_mul(3600);
    if ttl <= 0 || ttl > max {
        return Err(Fail::Usage(format!(
            "--expires-hours must be 1..={}",
            max / 3600
        )));
    }
    Ok(ttl)
}

/// `flynn approve`: everything comes from git fetched into `work` by flynn
/// itself; no manifest is ever taken from outside.
fn approve_in(
    a: &Args,
    target: &approve::Target,
    remote: &str,
    ttl: i64,
    work: &Path,
    tty: Option<std::fs::File>,
    format: Format,
) -> Result<(), Fail> {
    let f = approve::fetch(work, remote, target)?;
    let (created, nonce) = (util::now_unix()?, util::random_nonce()?);
    let (text, m, ns) = match &format {
        Format::V2(ids) if ids.is_empty() => {
            let c = manifest::compute(&f.git, &f.base, &f.head)?;
            let m = Manifest::new_v2(c, None, created, ttl, nonce)?;
            (m.to_canonical(), m, NAMESPACE)
        }
        // A waiver card binds the check table at the merge base, and may
        // cover a change with no protected path.
        Format::V2(ids) => {
            let (_, checks) = flynn::checks::at(&f.git, &f.base)
                .map_err(|e| format!("cannot waive checks: {e}"))?;
            let c = manifest::compute_any(&f.git, &f.base, &f.head)?;
            let waive = manifest::Waive {
                checks,
                ids: ids.clone(),
            };
            let m = Manifest::new_v2(c, Some(waive), created, ttl, nonce)?;
            (m.to_canonical(), m, NAMESPACE)
        }
        _ => {
            // An envelope names its signer: the FLYNN KEY given with --key.
            let signer = match format {
                Format::Envelope => Some(miracle::flynn_fingerprint(&read(
                    &pub_path(Path::new(a.get("key")?)).to_string_lossy(),
                )?)?),
                _ => None,
            };
            let c = manifest::compute(&f.git, &f.base, &f.head)?;
            approval::card::approval_text(c, signer.as_deref(), created, ttl, nonce)?
        }
    };
    let default_out = format!("flynn-pr-{}.json", f.pr);
    let out = a.get_or("out", &default_out).to_string();
    std::fs::write(&out, &text).map_err(|e| format!("{out}: {e}"))?;
    let phrase = approval::phrase::phrase_for(&text);
    let card = card::render_with(&m, &f.git, Some(f.pr), Some(&phrase));
    let mut head = String::new();
    head.push_str(&format!(
        "Fetched by flynn into a fresh repository (nothing taken from this checkout):\n  source  {}\n",
        util::escape(remote)
    ));
    if remote != approve::OFFICIAL_REMOTE {
        head.push_str(&format!(
            "  !!! NOT the official repository ({}). Do not sign a real card from it.\n",
            approve::OFFICIAL_REMOTE
        ));
    }
    head.push_str(&format!(
        "  PR      #{}  head {}\n  main    {}  merge base {}\n  wrote   {}\n\n",
        f.pr,
        f.head,
        f.main,
        f.base,
        util::escape(&out)
    ));
    print!("{head}{card}");
    let (Some(key), Some(tty)) = (a.opts.get("key"), tty) else {
        println!(
            "\nNot signed (no --key). To sign: flynn approve {} --key <FLYNN key>.pub",
            f.pr
        );
        return Ok(());
    };
    signable(&card)?;
    approve::confirm(tty, f.pr)?;
    // Sign the exact bytes the card was drawn from (in memory, on stdin),
    // never the file on disk.
    let sig = format!("{out}.sig");
    sign_text(&text, ns, Path::new(key), Path::new(&sig))?;
    println!(
        "next: flynn comment {} {}  (the PR comment body)",
        util::escape(&out),
        util::escape(&sig)
    );
    Ok(())
}

/// Sign only a card that ends in the OK verdict.
fn signable(card: &str) -> Result<(), Fail> {
    if !card.trim_end().ends_with(card::VERDICT_OK) {
        return Err(Fail::Check(
            "the card does not match the repository; refusing to sign".into(),
        ));
    }
    Ok(())
}

/// `flynn sign`: Touch ID signature of a MIRACLE (`locks/miracle.toml`)
/// -> FILE.sig. Guard manifests are refused: a guard card is signed only by
/// `flynn approve`, after its card was drawn from git.
fn sign_file(file: &Path, key: &Path) -> Result<(), Fail> {
    let text = read(&file.to_string_lossy())?;
    if text.trim_start().starts_with('{') {
        return Err(Fail::Check(
            "guard manifests are signed only by `flynn approve <PR>` (it draws the card from git first); refusing".into(),
        ));
    }
    let f = miracle::parse(&text)?;
    if f.get("format").map(String::as_str) != Some(miracle::FORMAT) {
        return Err(Fail::Check("not a MIRACLE; refusing to sign".into()));
    }
    if f.get("flynn.public_key")
        .is_none_or(|k| k.starts_with("PLACEHOLDER"))
    {
        return Err(Fail::Check(
            "MIRACLE still has the placeholder key; run `flynn miracle --flynn-pub ...` first"
                .into(),
        ));
    }
    sign_text(&text, miracle::NAMESPACE, key, &sign::sig_path(file))
}

/// Sign exactly `text` (fed to ssh-keygen on stdin) and write `sig_out`
/// only if the signature verifies over those bytes with `key`.
fn sign_text(text: &str, ns: &str, key: &Path, sig_out: &Path) -> Result<(), Fail> {
    use std::io::Write;
    if !Path::new(sign::SSH_KEYGEN).exists() || !Path::new(sign::PROVIDER).exists() {
        return Err(Fail::Check(format!(
            "needs macOS with {} and {} (see tools/flynn/README.md)",
            sign::SSH_KEYGEN,
            sign::PROVIDER
        )));
    }
    let pubf = pub_path(key);
    let pub_line = read(&pubf.to_string_lossy())?;
    let one = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-approval,grid-guard,grid-miracle\" {}",
        pub_line.trim()
    ))?;
    let c = sign::command(key, ns);
    eprintln!(
        ">>> Touch ID prompt: approve it now (key {})",
        util::escape(&c.key_file.display().to_string())
    );
    let mut child = std::process::Command::new(&c.program)
        .args(&c.args)
        .envs(c.env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", c.program))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "no stdin for ssh-keygen".to_string())?
        .write_all(text.as_bytes())
        .map_err(|e| format!("cannot feed ssh-keygen: {e}"))?;
    let o = child
        .wait_with_output()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    if !o.status.success() {
        return Err(Fail::Check("ssh-keygen -Y sign failed".into()));
    }
    let sig =
        String::from_utf8(o.stdout).map_err(|_| "ssh-keygen output is not text".to_string())?;
    let v = sign::keep_if_verified(text.as_bytes(), &sig, sig_out, |b, s| one.verify(b, s, ns))?;
    println!(
        "wrote {} (namespace {ns}, flags 0x{:02x}: UP set)\n\n  FLYNN KEY fingerprint: {}\n  (must equal the repo variable FLYNN_KEY_FP)",
        util::escape(&sig_out.display().to_string()),
        v.flags,
        v.fingerprint
    );
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(cmd, rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage(m)) => {
            eprintln!("flynn {}: {}\n{USAGE}", util::escape(cmd), util::escape(&m));
            ExitCode::from(2)
        }
        Err(Fail::Check(m)) => {
            eprintln!("flynn {}: {}", util::escape(cmd), util::escape(&m));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pub_path_names_the_public_key() {
        assert_eq!(pub_path(Path::new("k.pub")), PathBuf::from("k.pub"));
        assert_eq!(pub_path(Path::new("dir/k")), PathBuf::from("dir/k.pub"));
        assert_eq!(pub_path(Path::new("k.pubx")), PathBuf::from("k.pubx.pub"));
    }

    #[test]
    fn approve_format_choices() {
        let fmt = |v: &[&str]| {
            let raw: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            match args(&raw, &["format", "key", "waive"], 0).and_then(|a| approve_format(&a)) {
                Ok(b) => Ok(b),
                Err(Fail::Usage(m)) | Err(Fail::Check(m)) => Err(m),
            }
        };
        assert_eq!(fmt(&[]), Ok(Format::V1));
        assert_eq!(fmt(&["--format", "flynn-guard/1"]), Ok(Format::V1));
        assert_eq!(
            fmt(&["--format", "flynn-guard/1", "--key", "k.pub"]),
            Ok(Format::V1)
        );
        assert_eq!(
            fmt(&["--format", "grid-approval/1", "--key", "k.pub"]),
            Ok(Format::Envelope)
        );
        assert!(
            fmt(&["--format", "grid-approval/1"])
                .unwrap_err()
                .contains("needs --key")
        );
        assert!(fmt(&["--format", "x"]).unwrap_err().contains("not \"x\""));
    }

    fn opts(v: &[&str]) -> Args {
        let raw: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        match args(&raw, &["format", "key", "waive", "expires-hours"], 0) {
            Ok(a) => a,
            Err(_) => panic!("bad test args"),
        }
    }

    fn msg(r: Result<impl std::fmt::Debug, Fail>) -> String {
        match r {
            Ok(v) => panic!("expected an error, got {v:?}"),
            Err(Fail::Usage(m)) | Err(Fail::Check(m)) => m,
        }
    }

    #[test]
    fn approve_format_v2_and_waivers() {
        let f = |v: &[&str]| approve_format(&opts(v));
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            f(&["--format", "flynn-guard/2"]).ok(),
            Some(Format::V2(vec![]))
        );
        assert_eq!(
            f(&["--waive", "zoo-diff,tests"]).ok(),
            Some(Format::V2(ids(&["tests", "zoo-diff"])))
        );
        assert_eq!(
            f(&["--waive", "lint", "--format", "flynn-guard/2"]).ok(),
            Some(Format::V2(ids(&["lint"])))
        );
        for other in ["flynn-guard/1", "grid-approval/1"] {
            assert_eq!(
                msg(f(&["--waive", "lint", "--format", other, "--key", "k"])),
                "--waive needs --format flynn-guard/2"
            );
        }
        assert_eq!(
            msg(f(&["--waive", "privacy"])),
            "--waive: waive.ids: privacy is never waivable"
        );
        assert_eq!(
            msg(f(&["--waive", "nope"])),
            "--waive: waive.ids: unknown check \"nope\""
        );
        assert_eq!(
            msg(f(&["--format", "x"])),
            "--format must be flynn-guard/1, flynn-guard/2 or grid-approval/1, not \"x\""
        );
    }

    #[test]
    fn ttl_defaults_and_limits() {
        let t = |v: &[&str], w: bool| ttl(&opts(v), w);
        assert_eq!(t(&[], false).ok(), Some(72 * 3600));
        assert_eq!(t(&[], true).ok(), Some(24 * 3600));
        assert_eq!(t(&["--expires-hours", "168"], false).ok(), Some(168 * 3600));
        assert_eq!(t(&["--expires-hours", "72"], true).ok(), Some(72 * 3600));
        assert_eq!(t(&["--expires-hours", "1"], true).ok(), Some(3600));
        assert_eq!(
            msg(t(&["--expires-hours", "169"], false)),
            "--expires-hours must be 1..=168"
        );
        assert_eq!(
            msg(t(&["--expires-hours", "73"], true)),
            "--expires-hours must be 1..=72"
        );
        assert_eq!(
            msg(t(&["--expires-hours", "0"], true)),
            "--expires-hours must be 1..=72"
        );
        assert_eq!(
            msg(t(&["--expires-hours", "x"], false)),
            "--expires-hours: not a number"
        );
    }

    #[test]
    fn only_a_matching_card_is_signable() {
        assert!(signable(&format!("x\n{}\n", card::VERDICT_OK)).is_ok());
        assert!(signable(card::VERDICT_OK).is_ok());
        assert_eq!(
            msg(signable(&format!("x\n{}\n", card::VERDICT_NO))),
            "the card does not match the repository; refusing to sign"
        );
        assert!(signable("").is_err());
    }
}

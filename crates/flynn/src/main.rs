//! `flynn`: the Mac side of the FLYNN KEY guard-card path.
//! Exit codes: 0 ok, 1 check failed, 2 usage error.

use flynn::approval::{self, Envelope};
use flynn::git::Git;
use flynn::manifest::{self, DEFAULT_TTL, MAX_TTL, Manifest, NAMESPACE};
use flynn::quorra::ui;
use flynn::signers::AllowedSigners;
use flynn::{approve, card, comment, miracle, sign, util};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: flynn <command>
  approve PR-NUMBER|HEAD-SHA [--key KEY.pub] [--out FILE] [--expires-hours 72] [--remote URL]
          [--format flynn-guard/1|grid-approval/1]
                                    fetch main and the PR from GitHub into a fresh
                                    repository, compute the manifest, show the card,
                                    then (with --key) sign it with Touch ID;
                                    grid-approval/1 (the envelope) needs --key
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
                                    MIRACLE check (as the judge runs it, at HEAD)
  quorra answer ROUND.json --key KEY.pub [--corpus FILE] [--out FILE] [--expires-hours 72]
          [--notes-dir DIR]         corpus default: corpus.json beside ROUND.json;
                                    answer a QUORRA round on one screen, review the exact
                                    signed text, sign it with Touch ID; \"neither\" lines are
                                    saved only to DIR (default ~/.flynn/lora-notes, mode 0700)
                                    with their secret salts; an existing --out or --out.sig
                                    is refused; a session older than 30 minutes is refused";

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
            let ttl = ttl(&a)?;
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
            let a = args(raw, &["key", "out", "expires-hours", "remote", "format"], 1)?;
            let target = approve::parse_target(&a.pos[0]).map_err(Fail::Usage)?;
            let envelope = approve_format(&a)?;
            let ttl = ttl(&a)?;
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
            println!("{}", approval::phrase::code_phrase(text.as_bytes()));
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
        "quorra" => {
            let a = args(
                raw,
                &["key", "corpus", "out", "expires-hours", "notes-dir"],
                2,
            )?;
            if a.pos[0] != "answer" {
                return Err(Fail::Usage(
                    "quorra: the subcommand is `answer ROUND.json`".into(),
                ));
            }
            let ttl = ttl(&a)?;
            let key = PathBuf::from(a.get("key")?);
            let rules = ui::Rules::RECOMMENDED;
            let corpus = match a.opts.get("corpus") {
                Some(c) => PathBuf::from(c),
                None => ui::default_corpus(Path::new(&a.pos[1])),
            };
            let loaded =
                ui::Loaded::parse(&read(&a.pos[1])?, &read(&corpus.to_string_lossy())?, &rules)?;
            let signer = miracle::flynn_fingerprint(&read(&pub_path(&key).to_string_lossy())?)?;
            let home = std::env::var("HOME").ok();
            let notes_dir = match a.opts.get("notes-dir") {
                Some(d) => PathBuf::from(d),
                None => ui::default_notes_dir(home.as_deref())
                    .ok_or("no home directory: give --notes-dir".to_string())?,
            };
            let default_out = format!("quorra-round-{}.json", loaded.round.number);
            let out = PathBuf::from(a.get_or("out", &default_out));
            // Fail before drawing anything if there is no terminal.
            let tty = approve::open_tty()?;
            let sign_as = ui::SignAs {
                signer,
                created: util::now_unix()?,
                ttl,
                nonce: util::random_nonce()?,
            };
            let mut s = ui::Session::new(loaded, rules, sign_as);
            let outcome = ui::run(&mut s, &mut std::io::BufReader::new(&tty), &mut &tty)?;
            let ui::Outcome::Sign(env, notes) = outcome else {
                return Err(Fail::Check("quit; nothing signed".into()));
            };
            quorra_sign(&env, &notes, &key, &out, &notes_dir, util::now_unix()?)?;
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

/// `--format`: true for `grid-approval/1` (the envelope), false for
/// `flynn-guard/1` (the default until the migration card, MIGRATION.md).
/// The envelope's `who` is the signing key, so it needs `--key`.
fn approve_format(a: &Args) -> Result<bool, Fail> {
    match a.opts.get("format").map(String::as_str) {
        None | Some(manifest::FORMAT) => Ok(false),
        Some(approval::FORMAT) if a.opts.contains_key("key") => Ok(true),
        Some(approval::FORMAT) => Err(Fail::Usage(format!(
            "--format {} needs --key (the envelope names its signer)",
            approval::FORMAT
        ))),
        Some(other) => Err(Fail::Usage(format!(
            "--format must be {} or {}, not {:?}",
            manifest::FORMAT,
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

/// `--expires-hours` (default 72 h), bounded by `MAX_TTL`.
fn ttl(a: &Args) -> Result<i64, Fail> {
    let Some(h) = a.opts.get("expires-hours") else {
        return Ok(DEFAULT_TTL);
    };
    let hours: i64 = h
        .parse()
        .map_err(|_| Fail::Usage("--expires-hours: not a number".into()))?;
    let ttl = hours.saturating_mul(3600);
    if ttl <= 0 || ttl > MAX_TTL {
        return Err(Fail::Usage(format!(
            "--expires-hours must be 1..={}",
            MAX_TTL / 3600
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
    envelope: bool,
) -> Result<(), Fail> {
    let f = approve::fetch(work, remote, target)?;
    let c = manifest::compute(&f.git, &f.base, &f.head)?;
    // An envelope names its signer: the FLYNN KEY given with --key.
    let signer = match envelope {
        true => Some(miracle::flynn_fingerprint(&read(
            &pub_path(Path::new(a.get("key")?)).to_string_lossy(),
        )?)?),
        false => None,
    };
    let (text, m, ns) = approval::card::approval_text(
        c,
        signer.as_deref(),
        util::now_unix()?,
        ttl,
        util::random_nonce()?,
    )?;
    let default_out = format!("flynn-pr-{}.json", f.pr);
    let out = a.get_or("out", &default_out).to_string();
    std::fs::write(&out, &text).map_err(|e| format!("{out}: {e}"))?;
    let phrase = approval::phrase::code_phrase(text.as_bytes());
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
    if !card.trim_end().ends_with(card::VERDICT_OK) {
        return Err(Fail::Check(
            "the card does not match the repository; refusing to sign".into(),
        ));
    }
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

/// Sign the envelope the review screen drew (in memory, on stdin), then
/// save the "neither" lines for LORA. `now`: Unix seconds; a session older
/// than [`ui::SESSION_MAX_SECS`] is refused (its `created` is its start).
/// Nothing is written until the checks pass: an existing `out` or `out.sig`
/// is refused untouched, the signature file is kept only if it verifies, and
/// the envelope is written (never over a file) only after that, so a new
/// envelope is never left beside an old signature.
fn quorra_sign(
    env: &Envelope,
    notes: &[ui::Note],
    key: &Path,
    out: &Path,
    notes_dir: &Path,
    now: i64,
) -> Result<(), Fail> {
    quorra_sign_with(env, notes, out, notes_dir, now, |text, sig| {
        sign_text(text, approval::NAMESPACE, key, sig)
    })
}

/// [`quorra_sign`] with the signer given: `sign(text, sig_path)` must write
/// `sig_path` only if the signature verifies.
fn quorra_sign_with(
    env: &Envelope,
    notes: &[ui::Note],
    out: &Path,
    notes_dir: &Path,
    now: i64,
    sign: impl FnOnce(&str, &Path) -> Result<(), Fail>,
) -> Result<(), Fail> {
    use std::io::Write;
    ui::session_fresh(util::parse_utc(&env.created)?, now)?;
    let text = env.to_canonical();
    let shown = util::escape(&out.display().to_string());
    let sig = PathBuf::from(format!("{}.sig", out.display()));
    for p in [out, sig.as_path()] {
        if p.symlink_metadata().is_ok() {
            return Err(Fail::Check(format!(
                "{}: already exists; give another --out or move it away",
                util::escape(&p.display().to_string())
            )));
        }
    }
    sign(&text, &sig)?;
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = wrote {
        let _ = std::fs::remove_file(&sig);
        return Err(Fail::Check(format!("{shown}: {e}")));
    }
    let digest = approval::answer::envelope_digest(text.as_bytes());
    if let Some(p) = save_notes(notes_dir, &digest, &ui::notes_file(env, notes))? {
        println!(
            "saved your line(s) for LORA (this Mac only): {}",
            util::escape(&p.display().to_string())
        );
    }
    println!(
        "next: flynn comment {shown} {} > {}/{}",
        util::escape(&sig.display().to_string()),
        approval::answer::STORE_DIR,
        approval::answer::store_name(&digest)
    );
    Ok(())
}

/// Write the notes file `text` (owner-only, mode 0600) as `<digest>.notes`
/// in `dir`, creating `dir` (mode 0700). Nothing when `text` is empty. Never overwrites.
fn save_notes(dir: &Path, digest: &str, text: &str) -> Result<Option<PathBuf>, String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if text.is_empty() {
        return Ok(None);
    }
    let shown = |p: &Path| util::escape(&p.display().to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", shown(dir)))?;
    let p = ui::notes_path(dir, digest);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| format!("{}: {e}", shown(&p)))?;
    Ok(Some(p))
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
    signing_tools(Path::new(sign::SSH_KEYGEN), Path::new(sign::PROVIDER))?;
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
    let sig = signature(o)?;
    let v = sign::keep_if_verified(text.as_bytes(), &sig, sig_out, |b, s| one.verify(b, s, ns))?;
    println!(
        "wrote {} (namespace {ns}, flags 0x{:02x}: UP set)\n\n  FLYNN KEY fingerprint: {}\n  (must equal the repo variable FLYNN_KEY_FP)",
        util::escape(&sig_out.display().to_string()),
        v.flags,
        v.fingerprint
    );
    Ok(())
}

/// Signing needs Apple's `ssh-keygen` and its Secure Enclave provider, both
/// of them. The paths are passed in, so every answer can be tested on any
/// machine.
fn signing_tools(keygen: &Path, provider: &Path) -> Result<(), String> {
    if !keygen.exists() || !provider.exists() {
        return Err(format!(
            "needs macOS with {} and {} (see tools/flynn/README.md)",
            keygen.display(),
            provider.display()
        ));
    }
    Ok(())
}

/// The signature `ssh-keygen -Y sign` printed, only if it exited with
/// success.
fn signature(o: std::process::Output) -> Result<String, String> {
    if !o.status.success() {
        return Err("ssh-keygen -Y sign failed".into());
    }
    String::from_utf8(o.stdout).map_err(|_| "ssh-keygen output is not text".to_string())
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
            match args(&raw, &["format", "key"], 0).and_then(|a| approve_format(&a)) {
                Ok(b) => Ok(b),
                Err(Fail::Usage(m)) | Err(Fail::Check(m)) => Err(m),
            }
        };
        assert_eq!(fmt(&[]), Ok(false));
        assert_eq!(fmt(&["--format", "flynn-guard/1"]), Ok(false));
        assert_eq!(
            fmt(&["--format", "flynn-guard/1", "--key", "k.pub"]),
            Ok(false)
        );
        assert_eq!(
            fmt(&["--format", "grid-approval/1", "--key", "k.pub"]),
            Ok(true)
        );
        assert!(
            fmt(&["--format", "grid-approval/1"])
                .unwrap_err()
                .contains("needs --key")
        );
        assert!(fmt(&["--format", "x"]).unwrap_err().contains("not \"x\""));
    }
}

/// The checks between a drawn card and a signature.
#[cfg(test)]
mod signing_tests {
    use super::*;
    use flynn_testkit::{git, tempdir};

    fn opts(v: &[&str]) -> Args {
        let raw: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        match args(&raw, &["key", "out"], 0) {
            Ok(a) => a,
            Err(_) => panic!("bad test args"),
        }
    }

    /// The message of a check failure (exit code 1).
    fn check_failure(r: Result<(), Fail>) -> String {
        match r {
            Err(Fail::Check(m)) => m,
            Err(Fail::Usage(m)) => panic!("expected a check failure, got a usage error: {m}"),
            Ok(()) => panic!("expected a check failure, got success"),
        }
    }

    /// An origin repository: `main`, and PR #7 appending to a protected lock.
    fn origin_with_pr_7() -> PathBuf {
        let d = tempdir("signing-origin");
        let put = |p: &str, s: &str| {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, s).unwrap();
        };
        git(&d, &["init", "-q"]);
        put("locks/protected-paths.txt", "locks/\n");
        put("locks/a.lock", "one\n");
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-q", "-m", "base"]);
        git(&d, &["checkout", "-q", "-b", "pr"]);
        put("locks/a.lock", "one\ntwo\n");
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-q", "-m", "pr"]);
        let head = git(&d, &["rev-parse", "HEAD"]);
        git(&d, &["update-ref", "refs/pull/7/head", &head]);
        git(&d, &["checkout", "-q", "main"]);
        d
    }

    #[test]
    fn an_ok_card_goes_on_to_the_terminal_question() {
        let origin = origin_with_pr_7();
        let d = tempdir("signing-approve");
        let (out, work, answer) = (d.join("card.json"), d.join("work"), d.join("answer"));
        // Where the terminal should be: a file that already holds the right
        // answer. `confirm` refuses it unread, so nothing is ever signed and
        // the key (a path that does not exist) is never looked at.
        std::fs::write(&answer, "7\n").unwrap();
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&answer)
            .unwrap();
        let a = opts(&[
            "--key",
            &d.join("no-such-key.pub").to_string_lossy(),
            "--out",
            &out.to_string_lossy(),
        ]);
        let r = approve_in(
            &a,
            &approve::Target::Pr(7),
            &origin.to_string_lossy(),
            DEFAULT_TTL,
            &work,
            Some(tty),
            false,
        );
        // The card drawn from what flynn fetched and wrote is the OK one ...
        let m = Manifest::parse(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let card = card::render_with(&m, &Git::git_dir(&work.to_string_lossy()), Some(7), None);
        assert!(card.trim_end().ends_with(card::VERDICT_OK), "{card}");
        // ... so it is not refused as a card that does not match: flynn goes
        // on to the question, and stops there because a file is no terminal.
        assert_eq!(
            check_failure(r),
            "signing needs your terminal: the answer is not coming from one"
        );
        assert_eq!(std::fs::read_to_string(&answer).unwrap(), "7\n");
        assert!(!d.join("card.json.sig").exists());
    }

    #[test]
    fn signing_needs_both_ssh_keygen_and_the_provider() {
        // Empty stand-in files: only their presence is asked for, nothing
        // is run.
        let d = tempdir("signing-tools");
        let (keygen, provider, gone) = (d.join("ssh-keygen"), d.join("provider"), d.join("gone"));
        std::fs::write(&keygen, "").unwrap();
        std::fs::write(&provider, "").unwrap();
        assert_eq!(signing_tools(&keygen, &provider), Ok(()));
        // Either one missing, or both: refused, naming the two paths asked for.
        for (k, p) in [(&gone, &provider), (&keygen, &gone), (&gone, &gone)] {
            assert_eq!(
                signing_tools(k, p),
                Err(format!(
                    "needs macOS with {} and {} (see tools/flynn/README.md)",
                    k.display(),
                    p.display()
                )),
                "{k:?} {p:?}"
            );
        }
    }

    #[test]
    fn a_signature_is_ssh_keygen_output_only_after_success() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{ExitStatus, Output};
        // `raw` is a wait status: an exit code sits in the second byte, a
        // signal number in the first.
        let out = |raw: i32, stdout: &[u8]| Output {
            status: ExitStatus::from_raw(raw),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        };
        let sig = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        assert_eq!(signature(out(0, sig.as_bytes())), Ok(sig.to_string()));
        // Exit code 1, exit code 255 and death by signal 9: no signature,
        // whatever was printed.
        for raw in [1 << 8, 255 << 8, 9] {
            assert_eq!(
                signature(out(raw, sig.as_bytes())),
                Err("ssh-keygen -Y sign failed".to_string()),
                "{raw}"
            );
        }
        assert_eq!(
            signature(out(0, b"\xff\xfe")),
            Err("ssh-keygen output is not text".to_string())
        );
    }
}

/// `flynn quorra answer`: what runs before the screen, and after it.
#[cfg(test)]
mod quorra_tests {
    use super::*;
    use flynn_testkit::tempdir;

    const ROUND: &str = include_str!("../tests/fixtures/quorra/round.json");
    const CORPUS: &str = include_str!("../tests/fixtures/quorra/round-corpus.json");

    fn raw(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn usage(r: Result<(), Fail>) -> String {
        match r {
            Err(Fail::Usage(m)) => m,
            Err(Fail::Check(m)) => panic!("expected a usage error, got a check failure: {m}"),
            Ok(()) => panic!("expected a usage error, got success"),
        }
    }

    /// Unwrap a success (`Fail` has no `Debug`).
    fn ok(r: Result<(), Fail>) {
        if let Err(Fail::Check(m) | Fail::Usage(m)) = r {
            panic!("expected success, got: {m}");
        }
    }

    fn check(r: Result<(), Fail>) -> String {
        match r {
            Err(Fail::Check(m)) => m,
            Err(Fail::Usage(m)) => panic!("expected a check failure, got a usage error: {m}"),
            Ok(()) => panic!("expected a check failure, got success"),
        }
    }

    #[test]
    fn quorra_answer_checks_everything_before_the_terminal() {
        let d = tempdir("quorra-answer");
        let round = d.join("round-2.json");
        std::fs::write(&round, ROUND).unwrap();
        let r = round.display().to_string();
        let key = d.join("k").display().to_string();
        assert_eq!(
            usage(run("quorra", &raw(&["ask", &r, "--key", &key]))),
            "quorra: the subcommand is `answer ROUND.json`"
        );
        assert_eq!(usage(run("quorra", &raw(&["answer", &r]))), "missing --key");
        assert_eq!(
            usage(run(
                "quorra",
                &raw(&["answer", &r, "--key", &key, "--expires-hours", "0"])
            )),
            format!("--expires-hours must be 1..={}", MAX_TTL / 3600)
        );
        // No corpus beside the round file.
        let e = check(run("quorra", &raw(&["answer", &r, "--key", &key])));
        assert!(
            e.starts_with(&format!("{}: ", d.join("corpus.json").display())),
            "{e}"
        );
        // The wrong corpus.
        std::fs::write(d.join("corpus.json"), format!("{CORPUS} ")).unwrap();
        let e = check(run("quorra", &raw(&["answer", &r, "--key", &key])));
        assert_eq!(
            e,
            "the corpus file is not the one this round was planned on"
        );
        // The right corpus named with --corpus; then the key is read.
        let c = d.join("other.json");
        std::fs::write(&c, CORPUS).unwrap();
        let c = c.display().to_string();
        let e = check(run(
            "quorra",
            &raw(&["answer", &r, "--corpus", &c, "--key", &key]),
        ));
        assert!(e.starts_with(&format!("{key}.pub: ")), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn notes_are_saved_owner_only_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempdir("quorra-notes");
        let dir = d.join("lora").join("notes");
        assert_eq!(save_notes(&dir, "ab", ""), Ok(None));
        assert!(!dir.exists(), "nothing to save, nothing made");
        let p = save_notes(&dir, "ab", "quorra-notes/1\n").unwrap().unwrap();
        assert_eq!(p, dir.join("ab.notes"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "quorra-notes/1\n");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // The directory (and the one above it, made on the way) is owner-only.
        for q in [&dir, dir.parent().unwrap()] {
            let m = std::fs::metadata(q).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o700, "{}", q.display());
        }
        let e = save_notes(&dir, "ab", "other\n").unwrap_err();
        assert!(e.starts_with(&format!("{}: ", p.display())), "{e}");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "quorra-notes/1\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    const NOW: i64 = 1_796_119_300;

    /// A finished session: one "neither" line, ready to sign.
    fn signed_session() -> (Envelope, Vec<ui::Note>) {
        let rules = ui::Rules::RECOMMENDED;
        let l = ui::Loaded::parse(ROUND, CORPUS, &rules).unwrap();
        let mut s = ui::Session::new(
            l,
            rules,
            ui::SignAs {
                signer: format!("SHA256:{}", "A".repeat(43)),
                created: 1_796_119_200,
                ttl: 3600,
                nonce: "5a".repeat(16),
            },
        );
        for line in ["AN", "a line", "", "sign"] {
            s.apply(line).unwrap();
        }
        (s.outcome().unwrap().clone(), s.notes())
    }

    /// A signer that writes the signature file, as ssh-keygen does once the
    /// signature verified.
    fn fake_sig(_: &str, sig: &Path) -> Result<(), Fail> {
        std::fs::write(sig, "SIG").map_err(|e| Fail::Check(e.to_string()))
    }

    #[test]
    fn the_envelope_is_written_only_after_it_is_signed_and_never_over_a_file() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempdir("quorra-sign-ok");
        let (env, notes) = signed_session();
        let (out, nd) = (d.join("round.json"), d.join("lora"));
        let sig = d.join("round.json.sig");
        let seen = std::cell::RefCell::new(String::new());
        ok(quorra_sign_with(&env, &notes, &out, &nd, NOW, |t, p| {
            // At signing time nothing is on disk yet.
            assert!(!out.exists() && !p.exists());
            *seen.borrow_mut() = t.to_string();
            fake_sig(t, p)
        }));
        assert_eq!(*seen.borrow(), env.to_canonical());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), env.to_canonical());
        assert_eq!(std::fs::read_to_string(&sig).unwrap(), "SIG");
        let digest = approval::answer::envelope_digest(env.to_canonical().as_bytes());
        let n = std::fs::read_to_string(ui::notes_path(&nd, &digest)).unwrap();
        assert!(n.contains(&format!("salt {}\n", notes[0].salt)), "{n}");
        let m = std::fs::metadata(&nd).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o700);
        // A second run to the same --out is refused and changes nothing.
        let never = |_: &str, _: &Path| -> Result<(), Fail> { panic!("must not sign") };
        let e = check(quorra_sign_with(&env, &notes, &out, &nd, NOW, never));
        assert!(
            e.ends_with("already exists; give another --out or move it away"),
            "{e}"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), env.to_canonical());
        assert_eq!(std::fs::read_to_string(&sig).unwrap(), "SIG");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_old_signature_is_never_left_beside_a_new_envelope() {
        let d = tempdir("quorra-sign-old");
        let (env, notes) = signed_session();
        let (out, nd) = (d.join("round.json"), d.join("lora"));
        // Only an old .sig is there: refused, and it is kept as it was.
        std::fs::write(d.join("round.json.sig"), "OLD").unwrap();
        let never = |_: &str, _: &Path| -> Result<(), Fail> { panic!("must not sign") };
        let e = check(quorra_sign_with(&env, &notes, &out, &nd, NOW, never));
        assert!(e.contains("round.json.sig: already exists"), "{e}");
        assert!(!out.exists() && !nd.exists());
        assert_eq!(
            std::fs::read_to_string(d.join("round.json.sig")).unwrap(),
            "OLD"
        );
        // A signer that fails leaves nothing behind.
        std::fs::remove_file(d.join("round.json.sig")).unwrap();
        let fail = |_: &str, _: &Path| -> Result<(), Fail> { Err(Fail::Check("no touch".into())) };
        let e = check(quorra_sign_with(&env, &notes, &out, &nd, NOW, fail));
        assert_eq!(e, "no touch");
        assert!(!out.exists() && !nd.exists());
        assert!(!d.join("round.json.sig").exists());
        // The file appears while the owner is at Touch ID: the envelope is not
        // written over it, and the new signature is taken back.
        let e = check(quorra_sign_with(&env, &notes, &out, &nd, NOW, |t, p| {
            std::fs::write(&out, "RACE").unwrap();
            fake_sig(t, p)
        }));
        assert!(e.starts_with(&format!("{}: ", out.display())), "{e}");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "RACE");
        assert!(!d.join("round.json.sig").exists());
        assert!(!nd.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_session_left_open_too_long_is_not_signed() {
        let d = tempdir("quorra-sign-age");
        let (env, notes) = signed_session();
        let (out, nd) = (d.join("round.json"), d.join("lora"));
        let never = |_: &str, _: &Path| -> Result<(), Fail> { panic!("must not sign") };
        let e = check(quorra_sign_with(
            &env,
            &notes,
            &out,
            &nd,
            1_796_119_200 + ui::SESSION_MAX_SECS + 1,
            never,
        ));
        assert!(
            e.starts_with("this session is older than 30 minutes"),
            "{e}"
        );
        assert!(!out.exists() && !nd.exists());
        // At the limit it still signs.
        ok(quorra_sign_with(
            &env,
            &notes,
            &out,
            &nd,
            1_796_119_200 + ui::SESSION_MAX_SECS,
            fake_sig,
        ));
        assert!(out.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_saved_for_lora_unless_the_signature_was_made() {
        let d = tempdir("quorra-sign");
        let (env, notes) = signed_session();
        let (out, nd) = (d.join("round.json"), d.join("notes"));
        // No signing key here: signing fails, and nothing at all is written.
        let r = quorra_sign(&env, &notes, &d.join("no-key"), &out, &nd, NOW);
        assert!(!check(r).is_empty());
        assert!(
            !out.exists(),
            "the envelope is not written before it is signed"
        );
        assert!(!d.join("round.json.sig").exists());
        assert!(!nd.exists(), "the line is saved only after signing");
        let _ = std::fs::remove_dir_all(&d);
    }
}

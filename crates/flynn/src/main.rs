//! `flynn`: the Mac side of the FLYNN KEY guard-card path.
//! Exit codes: 0 ok, 1 check failed, 2 usage error.

use flynn::git::Git;
use flynn::manifest::{self, DEFAULT_TTL, MAX_TTL, Manifest, NAMESPACE};
use flynn::signers::AllowedSigners;
use flynn::{approve, card, comment, miracle, sign, util};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: flynn <command>
  approve PR-NUMBER|HEAD-SHA [--key KEY.pub] [--out FILE] [--expires-hours 72] [--remote URL]
                                    fetch main and the PR from GitHub into a fresh
                                    repository, compute the manifest, show the card,
                                    then (with --key) sign it with Touch ID
  manifest --base REV --head REV [--repo .] [--expires-hours 72] [--out FILE]
           base = the merge base with main: $(git merge-base origin/main HEAD)
  card MANIFEST [--repo .]          plain-language card: read it before you touch
  sign FILE --key KEY.pub           Touch ID signature -> FILE.sig (macOS)
  verify --allowed-signers FILE MANIFEST SIG
  comment MANIFEST SIG              the PR comment body (manifest + signature)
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
            print!("{}", card::render(&m, &git));
        }
        "approve" => {
            let a = args(raw, &["key", "out", "expires-hours", "remote"], 1)?;
            let target = approve::parse_target(&a.pos[0]).map_err(Fail::Usage)?;
            let ttl = ttl(&a)?;
            let remote = a.get_or("remote", approve::OFFICIAL_REMOTE);
            let work =
                std::env::temp_dir().join(format!("flynn-approve-{}", util::random_nonce()?));
            let res = approve_in(&a, &target, remote, ttl, &work);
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
            let ns = if text.trim_start().starts_with('{') {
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
        }
        "comment" => {
            let a = args(raw, &[], 2)?;
            let text = read(&a.pos[0])?;
            Manifest::parse(&text)?;
            print!("{}", comment::render(&text, &read(&a.pos[1])?));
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
) -> Result<(), Fail> {
    let f = approve::fetch(work, remote, target)?;
    let c = manifest::compute(&f.git, &f.base, &f.head)?;
    let m = Manifest::new(c, util::now_unix()?, ttl, util::random_nonce()?)?;
    let default_out = format!("flynn-pr-{}.json", f.pr);
    let out = a.get_or("out", &default_out).to_string();
    let text = m.to_canonical();
    std::fs::write(&out, &text).map_err(|e| format!("{out}: {e}"))?;
    let card = card::render(&m, &f.git);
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
    let Some(key) = a.opts.get("key") else {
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
    eprint!(
        "\nType the PR number ({}) to sign this card with Touch ID, anything else cancels: ",
        f.pr
    );
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    if answer.trim() != f.pr.to_string() {
        return Err(Fail::Check("cancelled; nothing signed".into()));
    }
    if read(&out)? != text {
        return Err(Fail::Check(format!(
            "{} changed after the card was shown; refusing to sign",
            util::escape(&out)
        )));
    }
    sign_file(Path::new(&out), Path::new(key))?;
    println!(
        "next: flynn comment {} {}.sig  (the PR comment body)",
        util::escape(&out),
        util::escape(&out)
    );
    Ok(())
}

/// Touch ID signature of a guard manifest or a MIRACLE -> FILE.sig.
fn sign_file(file: &Path, key: &Path) -> Result<(), Fail> {
    let text = read(&file.to_string_lossy())?;
    if text.trim_start().starts_with('{') {
        let m = Manifest::parse(&text)?;
        if util::now_unix()? >= m.expires_unix() {
            return Err(Fail::Check(format!("manifest expired at {}", m.expires)));
        }
    } else {
        let f = miracle::parse(&text)?;
        if f.get("format").map(String::as_str) != Some(miracle::FORMAT) {
            return Err(Fail::Check(
                "not a guard manifest or a MIRACLE; refusing to sign".into(),
            ));
        }
        if f.get("flynn.public_key")
            .is_none_or(|k| k.starts_with("PLACEHOLDER"))
        {
            return Err(Fail::Check(
                "MIRACLE still has the placeholder key; run `flynn miracle --flynn-pub ...` first"
                    .into(),
            ));
        }
    }
    if !Path::new(sign::SSH_KEYGEN).exists() || !Path::new(sign::PROVIDER).exists() {
        return Err(Fail::Check(format!(
            "needs macOS with {} and {} (see tools/flynn/README.md)",
            sign::SSH_KEYGEN,
            sign::PROVIDER
        )));
    }
    let out = sign::sig_path(file);
    if out.exists() {
        std::fs::remove_file(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let ns = if text.trim_start().starts_with('{') {
        NAMESPACE
    } else {
        miracle::NAMESPACE
    };
    let c = sign::command(file, key, ns);
    eprintln!(
        ">>> Touch ID prompt: approve it now (key {})",
        c.key_file.display()
    );
    let st = std::process::Command::new(&c.program)
        .args(&c.args)
        .envs(c.env.iter().map(|(k, v)| (k, v)))
        .status()
        .map_err(|e| format!("cannot run {}: {e}", c.program))?;
    if !st.success() {
        return Err(Fail::Check("ssh-keygen -Y sign failed".into()));
    }
    let pubf: PathBuf = if key.extension().is_some_and(|e| e == "pub") {
        key.to_path_buf()
    } else {
        PathBuf::from(format!("{}.pub", key.display()))
    };
    let pub_line = read(&pubf.to_string_lossy())?;
    let one = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        pub_line.trim()
    ))?;
    let sig = read(&out.to_string_lossy())?;
    let v = one.verify(text.as_bytes(), &sig, ns)?;
    println!(
        "wrote {} (namespace {ns}, flags 0x{:02x}: UP set)\n\n  FLYNN KEY fingerprint: {}\n  (must equal the repo variable FLYNN_KEY_FP)",
        out.display(),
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

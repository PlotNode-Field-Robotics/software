//! `flynn-lives`: arguments, files and exit codes only; the logic is in the
//! library. Exit codes: 0 = ok, 1 = a check failed (fail closed), 2 = usage.

use flynn_lives::api::{Gh, Resp, get_all};
use flynn_lives::{activity, allowlist, history, ledger, seal, settings, trust};
use std::collections::BTreeMap;
use std::process::ExitCode;

const USAGE: &str = "usage: flynn-lives <command> [--option value ...]
  collect --repo OWNER/NAME --org OWNER --out FILE
      read the settings endpoints with the token in GH_TOKEN
  baseline --collected FILE --out FILE --serial N [--accept-gaps SECTION,SECTION|auto] [--with-app yes|no]
      write a settings baseline from collected responses and the vars in env VARS_JSON;
      N must be higher than the last signed baseline's serial; `auto` accepts the
      GITHUB_TOKEN blind spots only when the read-only audit App was not used
  sign-baseline --baseline FILE --key KEY.pub
      (macOS, Touch ID) write FILE.sig, namespace grid-guard
  settings-audit --collected FILE --baseline FILE --sig FILE --allowed-signers FILE
                 --flynn-key-fp SHA256:... --trust-root FILE --ledger FILE [--ruleset-baseline FILE]
      compare live settings (and env VARS_JSON) with the signed baseline
  seal --repo OWNER/NAME --git-dir DIR --tip REF --sailer-app-id N --allowed-signers FILE
       --flynn-key-fp SHA256:... --trust-root FILE --ledger FILE --out FILE
       [--baseline FILE --baseline-sig FILE]
      append tonight's ci-ok verdicts, signed cards and settings baseline serial to the ledger
  history --repo OWNER/NAME --git-dir DIR --tip REF --ledger FILE --allowlist FILE
          --sailer-login LOGIN --flynn-key-fp SHA256:... --trust-root FILE --summary-out FILE
      walk main and its push activity; exit 1 and name every commit, push or
      attested build that is not accounted for
  The pin (--flynn-key-fp, vars.FLYNN_KEY_FP) must equal the FLYNN KEY in --trust-root
  (locks/miracle.toml).
  ledger-verify --ledger FILE [--previous FILE]
      check the hash chain, and that it only grew since --previous
  ledger-history --git-dir DIR --ref REF
      every first-parent commit of the ledger branch must hold a valid ledger that
      extends the one before it (no merges, no step back)";

struct Args(BTreeMap<String, String>);

impl Args {
    fn parse(raw: &[String], allowed: &[&str]) -> Result<Args, String> {
        let mut m = BTreeMap::new();
        let mut it = raw.iter();
        while let Some(k) = it.next() {
            let k = k
                .strip_prefix("--")
                .ok_or(format!("unexpected argument {k:?}"))?;
            if !allowed.contains(&k) {
                return Err(format!("unknown option --{k}"));
            }
            let v = it.next().ok_or(format!("--{k} needs a value"))?;
            if m.insert(k.to_string(), v.clone()).is_some() {
                return Err(format!("--{k} given twice"));
            }
        }
        Ok(Args(m))
    }
    fn get(&self, k: &str) -> Result<&str, Fail> {
        self.0
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| Fail::Usage(format!("--{k} is required")))
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.0.get(k).map(String::as_str)
    }
}

enum Fail {
    Usage(String),
    Check(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Fail {
        Fail::Check(s)
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn write(path: &str, text: &str) -> Result<(), String> {
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

/// `VARS_JSON` (the workflow's `toJSON(vars)`) as name -> value.
fn vars_from_env() -> Result<Option<BTreeMap<String, String>>, String> {
    match std::env::var("VARS_JSON") {
        Err(_) => Ok(None),
        Ok(t) if t.trim().is_empty() => Ok(None),
        Ok(t) => serde_json::from_str::<BTreeMap<String, String>>(&t)
            .map(Some)
            .map_err(|e| format!("VARS_JSON: {e}")),
    }
}

fn collected(path: &str) -> Result<settings::Collected, String> {
    serde_json::from_str::<BTreeMap<String, Resp>>(&read(path)?).map_err(|e| format!("{path}: {e}"))
}

fn run(cmd: &str, rest: &[String]) -> Result<(), Fail> {
    match cmd {
        "collect" => {
            let a = Args::parse(rest, &["repo", "org", "out"]).map_err(Fail::Usage)?;
            let c = settings::collect(&Gh, a.get("repo")?, a.get("org")?)?;
            write(
                a.get("out")?,
                &serde_json::to_string_pretty(&c).map_err(|e| e.to_string())?,
            )?;
            Ok(())
        }
        "baseline" => {
            let a = Args::parse(
                rest,
                &["collected", "out", "accept-gaps", "serial", "with-app"],
            )
            .map_err(Fail::Usage)?;
            let serial: u64 = a
                .get("serial")?
                .parse()
                .map_err(|_| Fail::Usage("--serial must be a number".into()))?;
            let with_app = match a.opt("with-app").unwrap_or("no") {
                "yes" => true,
                "no" => false,
                _ => return Err(Fail::Usage("--with-app is yes or no".into())),
            };
            let snap =
                settings::snapshot(&collected(a.get("collected")?)?, vars_from_env()?.as_ref());
            let accept: Vec<String> =
                settings::accept_list(a.opt("accept-gaps").unwrap_or(""), with_app);
            let b = settings::make_baseline(&snap, &accept, serial)?;
            write(a.get("out")?, &settings::render_baseline(&b))?;
            for (sec, why) in &snap.gaps {
                let state = if accept.contains(sec) {
                    "accepted"
                } else {
                    "NOT accepted (the audit will fail on it)"
                };
                println!("gap {sec}: {why}; needs {}; {state}", settings::needs(sec));
            }
            Ok(())
        }
        "sign-baseline" => {
            let a = Args::parse(rest, &["baseline", "key"]).map_err(Fail::Usage)?;
            sign_baseline(a.get("baseline")?, a.get("key")?)?;
            Ok(())
        }
        "settings-audit" => {
            let a = Args::parse(
                rest,
                &[
                    "collected",
                    "baseline",
                    "sig",
                    "allowed-signers",
                    "flynn-key-fp",
                    "ruleset-baseline",
                    "trust-root",
                    "ledger",
                ],
            )
            .map_err(Fail::Usage)?;
            let pin = trust::pinned(&read(a.get("trust-root")?)?, a.get("flynn-key-fp")?)?;
            let records = ledger::parse(&read_or_empty(a.get("ledger")?)?)?;
            let c = collected(a.get("collected")?)?;
            let vars = vars_from_env()?;
            let (bt, sig, signers) = (
                read(a.get("baseline")?)?,
                read(a.get("sig")?)?,
                read(a.get("allowed-signers")?)?,
            );
            let rb = a.opt("ruleset-baseline").map(read).transpose()?;
            let o = settings::audit(&settings::AuditInput {
                ledger: &records,
                collected: &c,
                vars: vars.as_ref(),
                baseline_text: &bt,
                baseline_sig: &sig,
                allowed_signers: &signers,
                flynn_key_fp: &pin,
                ruleset_baseline: rb.as_deref(),
            });
            print!("{}", settings::render(&o));
            if o.ok() {
                Ok(())
            } else {
                Err(Fail::Check(
                    "settings drifted or could not be verified".into(),
                ))
            }
        }
        "seal" => {
            let a = Args::parse(
                rest,
                &[
                    "repo",
                    "git-dir",
                    "tip",
                    "sailer-app-id",
                    "allowed-signers",
                    "flynn-key-fp",
                    "ledger",
                    "out",
                    "trust-root",
                    "baseline",
                    "baseline-sig",
                ],
            )
            .map_err(Fail::Usage)?;
            let pin = trust::pinned(&read(a.get("trust-root")?)?, a.get("flynn-key-fp")?)?;
            let bl = a.opt("baseline").map(read_or_empty).transpose()?;
            let bs = a.opt("baseline-sig").map(read_or_empty).transpose()?;
            let baseline = match (bl.as_deref(), bs.as_deref()) {
                (Some(t), Some(g)) if !t.is_empty() && !g.is_empty() => Some((t, g)),
                _ => None,
            };
            let app: u64 = a
                .get("sailer-app-id")?
                .parse()
                .map_err(|_| "--sailer-app-id must be a number".to_string())?;
            let repo = history::Repo::open(a.get("git-dir")?);
            let tip = repo.git.commit(a.get("tip")?)?;
            let (heads, prs) = merged_heads(&repo, &tip)?;
            let signers = read(a.get("allowed-signers")?)?;
            let old = read_or_empty(a.get("ledger")?)?;
            let (text, st) = seal::seal_ledger(
                &Gh,
                &seal::SealConfig {
                    repo: a.get("repo")?,
                    sailer_app_id: app,
                    allowed_signers: &signers,
                    flynn_key_fp: &pin,
                    extra_heads: &heads,
                    extra_prs: &prs,
                    baseline,
                },
                &old,
            )?;
            write(a.get("out")?, &text)?;
            println!(
                "sealed {} new verdict(s) and {} new card(s) over {} head(s)",
                st.verdicts_added, st.cards_added, st.heads
            );
            if st.baseline_added {
                println!("sealed a new settings baseline serial");
            }
            for n in &st.notes {
                println!("note: {n}");
            }
            Ok(())
        }
        "history" => {
            let a = Args::parse(
                rest,
                &[
                    "repo",
                    "git-dir",
                    "tip",
                    "ledger",
                    "allowlist",
                    "sailer-login",
                    "flynn-key-fp",
                    "summary-out",
                    "trust-root",
                ],
            )
            .map_err(Fail::Usage)?;
            let pin = trust::pinned(&read(a.get("trust-root")?)?, a.get("flynn-key-fp")?)?;
            let repo = history::Repo::open(a.get("git-dir")?);
            let tip = repo.git.commit(a.get("tip")?)?;
            let records = ledger::parse(&read(a.get("ledger")?)?)?;
            let allow = allowlist::Allowlist::parse(&read(a.get("allowlist")?)?)?;
            let items = get_all(
                &Gh,
                &format!("repos/{}/commits?sha={tip}", a.get("repo")?),
                "",
            )?;
            let metas = history::metas(&items);
            let overrides = history::load_overrides(&repo, &tip)?;
            let inp = history::Inputs {
                repo: &repo,
                tip: &tip,
                metas: &metas,
                ledger: &records,
                allow: &allow,
                sailer_login: a.get("sailer-login")?,
                flynn_key_fp: &pin,
            };
            let (mut rep, mut notes) = history::audit(&inp, &overrides)?;
            let reviewed = rep.reviewed();
            let off_chain = |c: &str| history::off_chain(&inp, &rep.covered, c);
            let known = activity::Known {
                chain: &rep.chain,
                sailer_merges: &rep.sailer_merges,
                reviewed: &reviewed,
                off_chain: &off_chain,
                allow: &allow,
                sailer_login: a.get("sailer-login")?,
            };
            // W-2: an unreadable activity feed fails the run, named.
            match activity::audit(&Gh, a.get("repo")?, &known) {
                Ok(f) => rep.activity = f,
                Err(e) => {
                    notes.push(format!("activity check failed: {e}"));
                    rep.activity = vec![format!("the activity check could not run: {e}")];
                }
            }
            let md = history::render(&rep, &notes, records.len());
            write(a.get("summary-out")?, &md)?;
            print!("{md}");
            if rep.ok() {
                Ok(())
            } else {
                Err(Fail::Check(format!(
                    "{} commit(s) on main are not accounted for; {} push or build problem(s)",
                    rep.findings.len(),
                    rep.activity.len()
                )))
            }
        }
        "ledger-verify" => {
            let a = Args::parse(rest, &["ledger", "previous"]).map_err(Fail::Usage)?;
            let new = read(a.get("ledger")?)?;
            let recs = ledger::parse(&new)?;
            if let Some(p) = a.opt("previous") {
                let old = read(p)?;
                ledger::parse(&old)?;
                if !ledger::is_extension(&old, &new) {
                    return Err(Fail::Check("the ledger is not an extension of the previous one (rewritten or truncated)".into()));
                }
            }
            println!(
                "ledger ok: {} record(s), head {}",
                recs.len(),
                ledger::head(&recs)
            );
            Ok(())
        }
        "ledger-history" => {
            let a = Args::parse(rest, &["git-dir", "ref"]).map_err(Fail::Usage)?;
            let repo = history::Repo::open(a.get("git-dir")?);
            let tip = repo.git.commit(a.get("ref")?)?;
            let mut versions = Vec::new();
            for c in repo.first_parent_chain(&tip)? {
                if repo.parents(&c)?.len() > 1 {
                    return Err(Fail::Check(format!(
                        "ledger commit {c} is a merge; the ledger branch is linear"
                    )));
                }
                let text = repo
                    .git
                    .file_at(&c, "ledger.jsonl")?
                    .ok_or_else(|| format!("ledger commit {c} has no ledger.jsonl"))?;
                let text =
                    String::from_utf8(text).map_err(|_| format!("ledger at {c} is not UTF-8"))?;
                versions.push((c, text));
            }
            let n = ledger::check_history(&versions)?;
            println!(
                "ledger history ok: {} commit(s), {n} record(s) at the tip",
                versions.len()
            );
            Ok(())
        }
        _ => Err(Fail::Usage(format!("unknown command {cmd:?}"))),
    }
}

fn read_or_empty(path: &str) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// Heads and PR numbers named by SAILER-style merge commits on main.
fn merged_heads(repo: &history::Repo, tip: &str) -> Result<(Vec<String>, Vec<u64>), String> {
    let (mut heads, mut prs) = (Vec::new(), Vec::new());
    for c in repo.first_parent_chain(tip)? {
        if let Some((pr, head)) = history::parse_merge_subject(&repo.subject(&c)?) {
            heads.push(head);
            prs.push(pr);
        }
    }
    Ok((heads, prs))
}

/// The `.pub` file next to a key (the key itself if it already ends in `.pub`).
fn pub_path(key: &std::path::Path) -> std::path::PathBuf {
    if key.extension().is_some_and(|e| e == "pub") {
        key.to_path_buf()
    } else {
        std::path::PathBuf::from(format!("{}.pub", key.display()))
    }
}

/// The Mac's Secure Enclave signer: `ssh-keygen` and its provider library
/// must both be there (paths passed in, so both answers are testable on any
/// machine).
fn mac_signer(keygen: &std::path::Path, provider: &std::path::Path) -> Result<(), String> {
    if keygen.exists() && provider.exists() {
        Ok(())
    } else {
        Err(
            "needs macOS with the Secure Enclave ssh-keygen provider (see tools/flynn/README.md)"
                .into(),
        )
    }
}

/// The signature `ssh-keygen -Y sign` printed, if it succeeded.
fn signature(o: std::process::Output) -> Result<String, String> {
    if !o.status.success() {
        return Err("ssh-keygen -Y sign failed".into());
    }
    String::from_utf8(o.stdout).map_err(|_| "ssh-keygen output is not text".to_string())
}

/// Mac side: sign the exact baseline bytes with the FLYNN KEY (Touch ID).
fn sign_baseline(baseline: &str, key: &str) -> Result<(), String> {
    use flynn::signers::AllowedSigners;
    use std::io::Write;
    let text = read(baseline)?;
    settings::parse_baseline(&text)?;
    mac_signer(
        std::path::Path::new(flynn::sign::SSH_KEYGEN),
        std::path::Path::new(flynn::sign::PROVIDER),
    )?;
    let key = std::path::Path::new(key);
    let pubf = pub_path(key);
    let one = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        read(&pubf.to_string_lossy())?.trim()
    ))?;
    let ns = flynn::manifest::NAMESPACE;
    let c = flynn::sign::command(key, ns);
    eprintln!(">>> Touch ID prompt: approve it now");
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
        .ok_or("no stdin for ssh-keygen")?
        .write_all(text.as_bytes())
        .map_err(|e| format!("cannot feed ssh-keygen: {e}"))?;
    let o = child
        .wait_with_output()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    let sig = signature(o)?;
    let out = flynn::sign::sig_path(std::path::Path::new(baseline));
    let v =
        flynn::sign::keep_if_verified(text.as_bytes(), &sig, &out, |b, s| one.verify(b, s, ns))?;
    println!(
        "wrote {} (FLYNN KEY fingerprint {}; must equal FLYNN_KEY_FP)",
        out.display(),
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
            eprintln!(
                "flynn-lives {}: {}\n{USAGE}",
                flynn::util::escape(cmd),
                flynn::util::escape(&m)
            );
            ExitCode::from(2)
        }
        Err(Fail::Check(m)) => {
            eprintln!(
                "flynn-lives {}: {}",
                flynn::util::escape(cmd),
                flynn::util::escape(&m)
            );
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn pub_path_appends_pub_only_when_missing() {
        assert_eq!(pub_path(Path::new("k.pub")), Path::new("k.pub"));
        assert_eq!(pub_path(Path::new("dir/k")), Path::new("dir/k.pub"));
        assert_eq!(pub_path(Path::new("k.pub2")), Path::new("k.pub2.pub"));
    }

    #[test]
    fn the_mac_signer_needs_both_ssh_keygen_and_the_provider() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let gone = Path::new(env!("CARGO_MANIFEST_DIR")).join("no-such-file");
        assert_eq!(mac_signer(&here, &here), Ok(()));
        for (k, p) in [(&here, &gone), (&gone, &here), (&gone, &gone)] {
            assert!(
                mac_signer(k, p).unwrap_err().contains("needs macOS"),
                "{k:?} {p:?}"
            );
        }
    }

    #[test]
    fn a_signature_is_ssh_keygen_stdout_only_when_it_succeeded() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{ExitStatus, Output};
        let out = |code: i32, stdout: &[u8]| Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        };
        let sig = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        assert_eq!(signature(out(0, sig.as_bytes())).as_deref(), Ok(sig));
        assert_eq!(
            signature(out(1, sig.as_bytes())).unwrap_err(),
            "ssh-keygen -Y sign failed"
        );
        assert_eq!(
            signature(out(0, b"\xff\xfe")).unwrap_err(),
            "ssh-keygen output is not text"
        );
    }
}

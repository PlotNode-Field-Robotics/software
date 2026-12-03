//! The nightly walk over `main`.
//!
//! Every commit on `main`'s first-parent chain must either
//! 1. be listed in the reviewed allowlist (known break-glass history), or
//! 2. be a SAILER merge: authored by the SAILER App, committed and signed by
//!    GitHub itself (what an API merge produces; a pusher cannot forge it),
//!    named `Merge PR #N (<head sha>)` with that head as its second parent,
//!    whose tree is exactly the judged head's tree, whose first parent is an
//!    ancestor of the head, that has a sealed `ci-ok` success for that head
//!    posted before the merge (the newest one before the merge decides), and,
//!    when the PR changed protected paths, a sealed FLYNN card that passes the
//!    judge's own card check against the change and the signers at the merge
//!    base, valid at merge time; or
//! 3. be covered by a signed override card (`locks/overrides/*.card`, a FLYNN
//!    card for the exact range, itself a protected file) whose base is
//!    accepted history (allowlisted, a SAILER merge on the chain, or the head
//!    of another override card that counts).
//!
//! A verdict that passed with waived checks (its summary's machine line,
//! `flynn::checks`) also needs a sealed `flynn-guard/2` card for that head
//! that waives at least those checks, valid at merge time against the
//! change and the check table at the merge base. Waivers still open on main
//! are listed in the report; they never turn it red.
//!
//! Anything else is a finding: a commit pushed while the ruleset was off with
//! no override. Commits that reach `main` only as the second parent of a
//! SAILER merge are the PR's commits, covered by that merge.

use crate::activity::Standing;
use crate::allowlist::Allowlist;
use crate::ledger::{Payload, Record};
use flynn::git::Git;
use flynn::manifest;
use flynn::protected;
use flynn::signers::AllowedSigners;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const WEB_FLOW: &str = "web-flow";
pub const OVERRIDES_DIR: &str = "locks/overrides/";

/// What the REST commit list says about one commit.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub subject: String,
    pub author_login: String,
    pub committer_login: String,
    pub verified: bool,
    pub reason: String,
    pub committed_at: String,
}

pub fn metas(items: &[Value]) -> BTreeMap<String, Meta> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    items
        .iter()
        .filter_map(|c| {
            let sha = c.get("sha")?.as_str()?.to_string();
            let commit = &c["commit"];
            Some((
                sha,
                Meta {
                    subject: s(commit, "message")
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                    author_login: s(&c["author"], "login"),
                    committer_login: s(&c["committer"], "login"),
                    verified: commit["verification"]["verified"].as_bool() == Some(true),
                    reason: s(&commit["verification"], "reason"),
                    committed_at: s(&commit["committer"], "date"),
                },
            ))
        })
        .collect()
}

/// `Merge PR #N (<40 hex>)` exactly, as SAILER's merge writes it.
pub fn parse_merge_subject(subject: &str) -> Option<(u64, String)> {
    let rest = subject.strip_prefix("Merge PR #")?;
    let (n, rest) = rest.split_once(" (")?;
    let head = rest.strip_suffix(')')?;
    if !n.bytes().all(|b| b.is_ascii_digit()) || !flynn::util::is_commit(head) {
        return None;
    }
    Some((n.parse().ok()?, head.to_string()))
}

/// Hermetic read-only git over a clone with full history.
pub struct Repo {
    dir: String,
    pub git: Git,
}

impl Repo {
    pub fn open(dir: &str) -> Repo {
        Repo {
            dir: dir.to_string(),
            git: Git::work_tree(dir),
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let out = std::process::Command::new(flynn::git::GIT)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-C", &self.dir, "-c", "core.hooksPath=/dev/null"])
            .args(args)
            .output()
            .map_err(|e| format!("cannot run git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {} failed: {}",
                args.first().copied().unwrap_or(""),
                flynn::util::clean(String::from_utf8_lossy(&out.stderr).trim(), 300)
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// First-parent chain ending at `tip`, oldest first.
    pub fn first_parent_chain(&self, tip: &str) -> Result<Vec<String>, String> {
        let out = self.run(&[
            "rev-list",
            "--first-parent",
            "--reverse",
            "--end-of-options",
            tip,
        ])?;
        Ok(out.lines().map(str::to_string).collect())
    }

    /// First-parent commits in `base..head`, oldest first.
    pub fn first_parent_range(&self, base: &str, head: &str) -> Result<Vec<String>, String> {
        let range = format!("{base}..{head}");
        let out = self.run(&[
            "rev-list",
            "--first-parent",
            "--reverse",
            "--end-of-options",
            &range,
        ])?;
        Ok(out.lines().map(str::to_string).collect())
    }

    pub fn parents(&self, c: &str) -> Result<Vec<String>, String> {
        let out = self.run(&["rev-list", "--parents", "-n", "1", "--end-of-options", c])?;
        Ok(out.split_whitespace().skip(1).map(str::to_string).collect())
    }

    /// The commit's subject line.
    pub fn subject(&self, c: &str) -> Result<String, String> {
        Ok(self
            .run(&["log", "-n", "1", "--format=%s", "--end-of-options", c])?
            .trim_end()
            .to_string())
    }

    pub fn tree(&self, c: &str) -> Result<String, String> {
        Ok(self
            .run(&[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{c}^{{tree}}"),
            ])?
            .trim()
            .to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub commit: String,
    pub subject: String,
    pub problems: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub checked: usize,
    pub merges_ok: usize,
    /// (commit, window) accepted from the allowlist.
    pub allowed: Vec<(String, String)>,
    /// Commits accepted because a signed override card covers them.
    pub overridden: Vec<String>,
    /// Every commit a valid override card covers, on the chain or not.
    pub covered: BTreeSet<String>,
    pub findings: Vec<Finding>,
    /// Allowlist entries that main does not reach.
    pub stale: Vec<String>,
    /// Main's first-parent chain, and the commits on it that passed as
    /// SAILER merges (for the activity check, W-2).
    pub chain: BTreeSet<String>,
    pub sailer_merges: BTreeSet<String>,
    /// Pushes, rewrites and attested builds the walk cannot see (W-2).
    pub activity: Vec<String>,
    /// Checks waived by a merge on main and not passed by a later merge
    /// (report only: never a finding).
    pub open_waivers: Vec<String>,
}

impl Report {
    /// Commits accepted as reviewed history (allowlist or override card).
    pub fn reviewed(&self) -> BTreeSet<String> {
        self.allowed
            .iter()
            .map(|(c, _)| c.clone())
            .chain(self.overridden.iter().cloned())
            .collect()
    }

    pub fn ok(&self) -> bool {
        self.findings.is_empty() && self.activity.is_empty()
    }
}

pub struct Inputs<'a> {
    pub repo: &'a Repo,
    pub tip: &'a str,
    pub metas: &'a BTreeMap<String, Meta>,
    pub ledger: &'a [Record],
    pub allow: &'a Allowlist,
    pub sailer_login: &'a str,
    pub flynn_key_fp: &'a str,
}

/// Override cards in main's tree: (path, comment-format text).
pub fn load_overrides(repo: &Repo, tip: &str) -> Result<Vec<(String, String)>, String> {
    let mut v = Vec::new();
    for e in repo.git.tree_entries(tip)? {
        if e.path.starts_with(OVERRIDES_DIR) && e.path.ends_with(".card") {
            let blob = repo.git.blob(&e.oid)?;
            v.push((
                e.path,
                String::from_utf8(blob).map_err(|_| "override card is not UTF-8".to_string())?,
            ));
        }
    }
    Ok(v)
}

/// An override card whose signature and manifest check out.
struct Override {
    path: String,
    base: String,
    head: String,
    /// `git rev-list --first-parent base..head`.
    range: Vec<String>,
}

/// The override cards whose signature (signers and pin at the tip) and
/// manifest (recomputed for `base..head`) check out.
fn valid_overrides(
    inp: &Inputs,
    overrides: &[(String, String)],
    notes: &mut Vec<String>,
) -> Vec<Override> {
    let mut v = Vec::new();
    let allowed = match inp
        .repo
        .git
        .file_at(inp.tip, "locks/allowed_signers")
        .map_err(|e| e.to_string())
        .and_then(|b| b.ok_or("locks/allowed_signers is missing".to_string()))
        .and_then(|b| String::from_utf8(b).map_err(|_| "allowed_signers is not UTF-8".to_string()))
        .and_then(|t| AllowedSigners::parse(&t))
    {
        Ok(a) => a,
        Err(e) => {
            notes.push(format!("override cards ignored: {e}"));
            return v;
        }
    };
    for (path, text) in overrides {
        let one = (|| -> Result<Override, String> {
            let (mtext, sig) = flynn::comment::parse(text)?;
            let (m, _fp) = crate::seal::verify_card(&mtext, &sig, &allowed, inp.flynn_key_fp)?;
            // A waiver card passes checks for one PR head; it never vouches
            // for history pushed past the gate.
            if m.waive.is_some() {
                return Err("a card that waives checks is not an override card".into());
            }
            let computed = manifest::compute(&inp.repo.git, &m.base, &m.head)?;
            let bad = manifest::mismatches(&m, &computed);
            if !bad.is_empty() {
                return Err(bad.join("; "));
            }
            let range = inp.repo.first_parent_range(&m.base, &m.head)?;
            Ok(Override {
                path: path.clone(),
                base: m.base,
                head: m.head,
                range,
            })
        })();
        match one {
            Ok(o) => v.push(o),
            Err(e) => notes.push(format!("override card {path} ignored: {e}")),
        }
    }
    v
}

/// The commits covered by the override cards that count.
///
/// A card shows the change from its base's tree to its head's tree, so it
/// vouches for the head only if the base's tree was already accepted. A card
/// counts only once its base is: allowlisted, a commit on main's
/// first-parent chain that passed as a verified SAILER merge (`merges`), or
/// the head of a card that already counts. A commit inside a card's range
/// is covered but is no base (its tree was never shown whole). Cards are
/// taken one at a time while one is ready, so their order does not matter; a
/// card whose base never becomes accepted covers nothing (fail closed).
fn covered_by_overrides(
    inp: &Inputs,
    cards: Vec<Override>,
    merges: &BTreeSet<String>,
    notes: &mut Vec<String>,
) -> BTreeSet<String> {
    let mut accepted = merges.clone();
    let mut covered = BTreeSet::new();
    let mut pending = cards;
    while let Some(i) = pending
        .iter()
        .position(|o| inp.allow.commits.contains_key(&o.base) || accepted.contains(&o.base))
    {
        let o = pending.remove(i);
        accepted.insert(o.head);
        covered.extend(o.range);
    }
    for o in pending {
        notes.push(format!(
            "override card {} ignored: its base {} is not accepted history (allowlisted, a SAILER merge on main, or the head of a card that counts)",
            o.path, o.base
        ));
    }
    covered
}

fn verdict_for<'a>(
    ledger: &'a [Record],
    head: &str,
    pr: u64,
    merged_at: &str,
) -> Option<&'a Payload> {
    ledger
        .iter()
        .map(|r| &r.body.payload)
        .filter(|p| match p {
            Payload::Verdict {
                head: h,
                pr: n,
                completed_at,
                ..
            } => h == head && (*n == 0 || *n == pr) && completed_at.as_str() <= merged_at,
            _ => false,
        })
        .max_by(|a, b| a.order_key().cmp(&b.order_key()))
}

/// Problems with one commit that claims to be a SAILER merge (empty = fine).
fn check_merge(inp: &Inputs, c: &str, meta: &Meta) -> Result<Vec<String>, String> {
    let mut p = Vec::new();
    let Some((pr, head)) = parse_merge_subject(&meta.subject) else {
        return Ok(vec![
            "not a SAILER merge: the subject is not `Merge PR #N (<head sha>)`".into(),
        ]);
    };
    let parents = inp.repo.parents(c)?;
    if parents.len() != 2 || parents[1] != head {
        return Ok(vec![
            "not a SAILER merge: the second parent is not the head named in the subject".into(),
        ]);
    }
    if meta.author_login != inp.sailer_login {
        p.push(format!(
            "author is {:?}, not the SAILER App {:?}",
            flynn::util::clean(&meta.author_login, 60),
            inp.sailer_login
        ));
    }
    if meta.committer_login != WEB_FLOW || !meta.verified || meta.reason != "valid" {
        p.push(format!(
            "not committed and signed by GitHub (committer {:?}, verified {}, reason {:?})",
            flynn::util::clean(&meta.committer_login, 60),
            meta.verified,
            flynn::util::clean(&meta.reason, 40)
        ));
    }
    let base = &parents[0];
    if inp.repo.tree(c)? != inp.repo.tree(&head)? {
        p.push("the merge's tree differs from the judged head's tree".into());
    }
    if !inp.repo.git.is_ancestor(base, &head)? {
        p.push("the first parent is not an ancestor of the judged head".into());
    }
    match verdict_for(inp.ledger, &head, pr, &meta.committed_at) {
        Some(Payload::Verdict { verdict, .. }) if verdict == "success" => {}
        Some(Payload::Verdict { verdict, .. }) => p.push(format!(
            "the newest sealed ci-ok verdict before the merge for head {head} is {verdict:?}"
        )),
        _ => p.push(format!(
            "no sealed ci-ok verdict for head {head} before the merge"
        )),
    }
    p.extend(check_card_if_needed(inp, base, &head, &meta.committed_at)?);
    if let Some(Payload::Verdict {
        verdict,
        waived,
        card,
        ..
    }) = verdict_for(inp.ledger, &head, pr, &meta.committed_at)
        && verdict == "success"
        && !waived.is_empty()
    {
        p.extend(check_waivers(
            inp,
            base,
            &head,
            waived,
            *card,
            &meta.committed_at,
        )?);
    }
    Ok(p)
}

/// A verdict that passed with `waived` checks: a sealed card for `head`
/// (the one in comment `card`, when the verdict names one) must waive at
/// least those checks and pass [`flynn::check_waiver_card`] at merge time,
/// against the change and `locks/checks.toml` at the merge base.
fn check_waivers(
    inp: &Inputs,
    base: &str,
    head: &str,
    waived: &[String],
    card: u64,
    merged_at: &str,
) -> Result<Vec<String>, String> {
    let git = &inp.repo.git;
    let what = format!("the ci-ok verdict waived {}", waived.join(", "));
    let checks = match flynn::checks::at(git, base) {
        Ok((_, d)) => d,
        Err(e) => return Ok(vec![format!("{what}, but {e}")]),
    };
    let computed = match manifest::compute_any(git, base, head) {
        Ok(c) => c,
        Err(e) => {
            return Ok(vec![format!(
                "{what}, but the change cannot be computed: {e}"
            )]);
        }
    };
    let signers = git
        .file_at(base, "locks/allowed_signers")?
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    let allowed = match AllowedSigners::parse(&signers) {
        Ok(a) => a,
        Err(e) => {
            return Ok(vec![format!(
                "{what}; signers at the merge base unusable: {e}"
            )]);
        }
    };
    let now = flynn::util::parse_utc(merged_at).map_err(|e| format!("merge time: {e}"))?;
    let mut reasons: Vec<String> = Vec::new();
    for r in inp.ledger {
        let Payload::Card {
            head: h,
            manifest,
            signature,
            comment_id,
            ..
        } = &r.body.payload
        else {
            continue;
        };
        if h != head || (card != 0 && *comment_id != card) {
            continue;
        }
        match flynn::check_waiver_card(
            manifest,
            signature,
            &allowed,
            inp.flynn_key_fp,
            &computed,
            &checks,
            now,
        ) {
            Ok(ok) => {
                let ids = ok.manifest.waive.map(|w| w.ids).unwrap_or_default();
                let missing: Vec<&str> = waived
                    .iter()
                    .filter(|w| !ids.contains(w))
                    .map(String::as_str)
                    .collect();
                if missing.is_empty() {
                    return Ok(vec![]);
                }
                reasons.push(format!(
                    "card in comment {comment_id} does not waive {}",
                    missing.join(", ")
                ));
            }
            Err(e) => reasons.push(format!("card in comment {comment_id}: {}", e.join("; "))),
        }
    }
    if reasons.is_empty() {
        reasons.push("no sealed waiver card for this head".into());
    }
    Ok(vec![format!(
        "{what} and no valid waiver card covers it ({})",
        reasons.join(" | ")
    )])
}

/// Open waivers, walking main oldest first: a check waived by the verdict
/// of SAILER merge `c` is open until a later merge's verdict passes without
/// waiving it. `open` maps a check id to its report line.
fn track_waivers(inp: &Inputs, c: &str, meta: &Meta, open: &mut BTreeMap<String, String>) {
    let Some((pr, head)) = parse_merge_subject(&meta.subject) else {
        return;
    };
    let Some(Payload::Verdict { waived, card, .. }) =
        verdict_for(inp.ledger, &head, pr, &meta.committed_at)
    else {
        return;
    };
    open.retain(|id, _| waived.contains(id));
    for id in waived {
        open.insert(
            id.clone(),
            format!(
                "{id}: waived by merge {} (PR #{pr}, card comment {card})",
                &c[..c.len().min(12)]
            ),
        );
    }
}

fn check_card_if_needed(
    inp: &Inputs,
    base: &str,
    head: &str,
    merged_at: &str,
) -> Result<Vec<String>, String> {
    let git = &inp.repo.git;
    let Some(policy) = git.file_at(base, protected::PATH)? else {
        return Ok(vec![format!(
            "{} is missing at the merge base",
            protected::PATH
        )]);
    };
    let prot = protected::parse(&String::from_utf8_lossy(&policy));
    let diff = git.raw_diff(base, head)?;
    let names: Vec<&str> = diff.iter().map(|c| c.path.as_str()).collect();
    if !names.iter().any(|n| protected::is_protected(n, &prot)) {
        return Ok(vec![]);
    }
    let computed = match manifest::compute(git, base, head) {
        Ok(c) => c,
        Err(e) => {
            return Ok(vec![format!(
                "protected paths changed and the change cannot be carded: {e}"
            )]);
        }
    };
    let signers = git
        .file_at(base, "locks/allowed_signers")?
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();
    let allowed = match AllowedSigners::parse(&signers) {
        Ok(a) => a,
        Err(e) => {
            return Ok(vec![format!(
                "protected paths changed; signers at the merge base unusable: {e}"
            )]);
        }
    };
    let now = flynn::util::parse_utc(merged_at).map_err(|e| format!("merge time: {e}"))?;
    let mut reasons: Vec<String> = Vec::new();
    for r in inp.ledger {
        if let Payload::Card {
            head: h,
            manifest,
            signature,
            comment_id,
            ..
        } = &r.body.payload
            && h == head
        {
            match flynn::check_card(
                manifest,
                signature,
                &allowed,
                inp.flynn_key_fp,
                &computed,
                now,
            ) {
                Ok(_) => return Ok(vec![]),
                Err(e) => reasons.push(format!("card in comment {comment_id}: {}", e.join("; "))),
            }
        }
    }
    if reasons.is_empty() {
        reasons.push("no sealed card for this head".into());
    }
    Ok(vec![format!(
        "protected paths changed and no valid FLYNN card covers this head ({})",
        reasons.join(" | ")
    )])
}

/// Walk main from its first commit to `tip`.
pub fn audit(
    inp: &Inputs,
    overrides: &[(String, String)],
) -> Result<(Report, Vec<String>), String> {
    let chain = inp.repo.first_parent_chain(inp.tip)?;
    let mut rep = Report::default();
    let mut notes = Vec::new();
    let cards = valid_overrides(inp, overrides, &mut notes);
    let mut open = BTreeMap::new();
    rep.chain = chain.iter().cloned().collect();
    rep.stale = inp
        .allow
        .commits
        .keys()
        .filter(|k| !reaches(inp, k))
        .cloned()
        .collect();
    let mut judged = Vec::new();
    for c in &chain {
        rep.checked += 1;
        let meta = inp.metas.get(c);
        let subject = meta.map_or(String::new(), |m| m.subject.clone());
        if let Some(w) = inp.allow.commits.get(c) {
            rep.allowed.push((c.clone(), w.clone()));
            continue;
        }
        let problems = match meta {
            None => vec!["GitHub's commit list has no record of this commit".to_string()],
            Some(m) => {
                let parents = inp.repo.parents(c)?;
                if parents.len() == 2 {
                    check_merge(inp, c, m)?
                } else {
                    vec![format!(
                        "pushed directly, not merged by SAILER ({} parent{})",
                        parents.len(),
                        if parents.len() == 1 { "" } else { "s" }
                    )]
                }
            }
        };
        if problems.is_empty() {
            rep.merges_ok += 1;
            rep.sailer_merges.insert(c.clone());
            if let Some(m) = meta {
                track_waivers(inp, c, m, &mut open);
            }
        } else {
            judged.push((c, subject, problems));
        }
    }
    let covered = covered_by_overrides(inp, cards, &rep.sailer_merges, &mut notes);
    for (c, subject, problems) in judged {
        if covered.contains(c) {
            rep.overridden.push(c.clone());
        } else {
            rep.findings.push(Finding {
                commit: c.clone(),
                subject: flynn::util::clean(&subject, 100),
                problems,
            });
        }
    }
    rep.covered = covered;
    rep.open_waivers = open.into_values().collect();
    Ok((rep, notes))
}

/// Main reaches `c`: it is the tip or one of its ancestors. A malformed id,
/// or a commit this clone does not have, is not reached.
fn reaches(inp: &Inputs, c: &str) -> bool {
    flynn::util::is_commit(c) && inp.repo.git.is_ancestor(c, inp.tip) == Ok(true)
}

/// How a commit that is not on main's first-parent chain stands (W-2).
///
/// A commit main still reaches (for example a SAILER merge that a later
/// fast-forward put under the second parent of another merge) is judged as
/// the walk judges a chain commit: allowlisted, covered by a valid override
/// card (`covered`, from [`Report::covered`]), or a SAILER merge that passes
/// every check of the walk. A commit main does not reach (pushed, then
/// force-pushed away) is [`Standing::Gone`] whatever the allowlist or the
/// cards say, so no reviewed entry can hide it.
pub fn off_chain(inp: &Inputs, covered: &BTreeSet<String>, c: &str) -> Result<Standing, String> {
    if !reaches(inp, c) {
        return Ok(Standing::Gone);
    }
    if inp.allow.commits.contains_key(c) || covered.contains(c) {
        return Ok(Standing::Reviewed);
    }
    let Some(meta) = inp.metas.get(c) else {
        return Ok(Standing::Unaccepted);
    };
    if inp.repo.parents(c)?.len() == 2 && check_merge(inp, c, meta)?.is_empty() {
        Ok(Standing::SailerMerge)
    } else {
        Ok(Standing::Unaccepted)
    }
}

/// Markdown for the job summary and the issue body. Public text: commit ids,
/// subjects (already public) and fixed phrases only.
pub fn render(rep: &Report, notes: &[String], ledger_len: usize) -> String {
    let mut s = String::new();
    s.push_str("## FLYNN LIVES: history of main\n\n");
    s.push_str(&format!(
        "- commits on main's first-parent chain: {}\n- SAILER merges with a sealed verdict (and card where needed): {}\n- known break-glass history (allowlist): {}\n- covered by a signed override card: {}\n- flagged: {}\n- sealed records in the ledger: {}\n",
        rep.checked, rep.merges_ok, rep.allowed.len(), rep.overridden.len(), rep.findings.len(), ledger_len
    ));
    for n in notes {
        s.push_str(&format!("- note: {n}\n"));
    }
    for c in &rep.stale {
        s.push_str(&format!(
            "- warning: allowlist entry {c} is not reachable from main\n"
        ));
    }
    if !rep.activity.is_empty() {
        s.push_str("\n### Flagged pushes and attested builds\n\n");
        for a in &rep.activity {
            s.push_str(&format!("- {a}\n"));
        }
    }
    if !rep.open_waivers.is_empty() {
        s.push_str("\n### Open waivers (report only)\n\n");
        for w in &rep.open_waivers {
            s.push_str(&format!("- {w}\n"));
        }
    }
    if !rep.findings.is_empty() {
        s.push_str("\n### Flagged commits\n\n");
        for f in &rep.findings {
            s.push_str(&format!("- `{}` {}\n", f.commit, f.subject));
            for p in &f.problems {
                s.push_str(&format!("  - {p}\n"));
            }
        }
    }
    s
}

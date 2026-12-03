//! The plain-language guard card Joshua reads before touching Touch ID.
//!
//! Trusted rendering (I20, review 2 R-02 / J-08):
//! - every line goes through [`util::escape`] on its way out, so no control,
//!   bidirectional or invisible character from a file, a path, a reason or
//!   an error reaches the terminal raw; a file holding any of them gets a
//!   loud `!!! CONTROL CHARS IN <path>` line;
//! - the header, the WEAKENING line, the file list and the verdict are drawn
//!   only from what this card computes from git ([`manifest::compute`]),
//!   never from the manifest it was handed. The manifest supplies only
//!   `base`/`head` (to compute from) and the validated `created`, `expires`
//!   and `nonce`;
//! - a `flynn-guard/2` card that waives checks opens with a boxed
//!   "THIS CARD WAIVES CHECKS" block: its ids (validated against the fixed
//!   vocabulary) with their texts from code, and the check table it binds,
//!   compared with `locks/checks.toml` at base read from git.

use crate::git::Git;
use crate::manifest::{self, Approval, Computed, DELETED, Manifest, Waive};
use crate::util::{self, needs_escape};

/// Files bigger than this (either side) are summarized, not shown.
const SHOW_MAX_BYTES: usize = 16 * 1024;
const SHOW_MAX_LINES: usize = 300;
const CONTEXT: usize = 2;

/// Longest printed line (characters, after escaping).
pub const LINE_MAX: usize = 200;
const CUT: &str = " …[cut]";

/// First and last line of `flynn card` (inspection only; approvals go
/// through `flynn approve`, which draws the card itself).
pub const NOT_FOR_APPROVAL: &str =
    "NOT FOR APPROVAL: inspection only. Sign guard cards only with `flynn approve <PR>`.";

pub const VERDICT_OK: &str = "Sign only if every line above is what you expect.";
pub const VERDICT_NO: &str =
    "DO NOT SIGN: this card could not be checked against the repository, or it differs.";

/// Owner decision 2026-12-03 d087-automatic: every card says so.
pub const D087_LINE: &str =
    "D-087: this card also passes a red or stale nightly for this head (automatic for every card).";

/// The table a waiver card binds, read from git at `base`: problems for
/// the card's check, and whether waivers are only in shadow on main.
fn waiver_table(g: &Git, base: &str, w: &Waive) -> (Vec<String>, bool) {
    match crate::checks::at(g, base) {
        Err(e) => (vec![format!("waiver: {e}")], false),
        Ok((_, d)) if d != w.checks => (
            vec![format!(
                "waiver: the card's check table is not {} at base ({d})",
                crate::checks::PATH
            )],
            false,
        ),
        Ok((t, _)) => (vec![], t.waivers == crate::checks::State::Shadow),
    }
}

/// The boxed block at the top of a card that waives checks.
pub fn waive_box(w: &Waive, head: &str, shadow: bool) -> Vec<String> {
    let mut body = vec![
        "THIS CARD WAIVES CHECKS".to_string(),
        format!(
            "The judge passes these checks for head {} even when they fail:",
            short(head)
        ),
    ];
    for id in &w.ids {
        let what = crate::checks::lookup(id).map_or("(unknown check)", |d| d.what);
        body.push(format!("  {id:<14} {what}"));
    }
    body.push(format!(
        "check table {} ({} at base)",
        w.checks,
        crate::checks::PATH
    ));
    if shadow {
        body.push("Waivers are in shadow on main: the judge only reports them.".into());
    }
    let width = body.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let rule = format!("+{}+", "-".repeat(width + 2));
    let mut out = vec![rule.clone()];
    out.extend(body.iter().map(|l| format!("| {l:<width$} |")));
    out.push(rule);
    out
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}

/// Escape `s` and cap it at [`LINE_MAX`] characters; true if it was cut.
fn cap(s: &str) -> (String, bool) {
    let e = util::escape(s);
    if e.chars().count() <= LINE_MAX {
        return (e, false);
    }
    let keep = LINE_MAX - CUT.chars().count();
    (e.chars().take(keep).collect::<String>() + CUT, true)
}

/// Render the card for `m`, recomputing the change from `g`. `pr` is the PR
/// number `flynn approve` resolved (None: inspection only).
pub fn render(m: &Manifest, g: &Git, pr: Option<u64>) -> String {
    render_with(m, g, pr, None)
}

/// [`render`] plus the D-045 code phrase of the bytes about to be signed
/// (`crate::approval::phrase`), shown in the SUMMARY right before Touch ID.
pub fn render_with(m: &Manifest, g: &Git, pr: Option<u64>, phrase: Option<&str>) -> String {
    let mut o = String::new();
    let mut line = |s: &str| {
        o.push_str(&cap(s).0);
        o.push('\n');
    };
    let compute = match m.waive {
        Some(_) => manifest::compute_any,
        None => manifest::compute,
    };
    let (c, mut problems): (Option<Computed>, Vec<String>) = match compute(g, &m.base, &m.head) {
        Ok(c) => {
            let mm = manifest::mismatches(m, &c);
            (Some(c), mm)
        }
        Err(e) => (
            None,
            vec![format!("could not compute the change from git: {e}")],
        ),
    };
    let mut shadow = false;
    if let Some(w) = &m.waive {
        let (p, s) = waiver_table(g, &m.base, w);
        problems.extend(p);
        shadow = s;
    }
    let ok = c.is_some() && problems.is_empty();

    let title = match c.as_ref().map(|c| c.approval) {
        Some(Approval::Guard) => "FLYNN KEY GUARD CARD",
        Some(Approval::Miracle) => "FLYNN KEY GUARD CARD: MIRACLE (trust root change)",
        None => "FLYNN KEY GUARD CARD: NOT CHECKED, DO NOT SIGN",
    };
    line(title);
    line(&"=".repeat(title.chars().count()));
    if let Some(w) = &m.waive {
        for l in waive_box(w, &m.head, shadow) {
            line(&l);
        }
    }
    match &c {
        Some(c) => {
            line(&format!(
                "You are approving: the change from {} to {} ({} protected file(s)).",
                short(&c.base),
                short(&c.head),
                c.files.len()
            ));
            line(&format!("  base    {}", c.base));
            line(&format!("  head    {}", c.head));
            line(&format!(
                "  policy  {} (locks/protected-paths.txt at base)",
                c.policy
            ));
        }
        None => {
            line("You cannot approve this: flynn could not compute the change from git.");
            line(&format!("  base    {} (from the manifest)", m.base));
            line(&format!("  head    {} (from the manifest)", m.head));
        }
    }
    line(&format!(
        "  valid   {} until {} (nonce {})",
        m.created, m.expires, m.nonce
    ));
    let keys = g
        .file_at(&m.base, crate::miracle::ALLOWED_SIGNERS)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| crate::signers::AllowedSigners::parse(&t).ok())
        .map(|a| a.signers)
        .unwrap_or_default();
    line("");
    if keys.is_empty() {
        line("  FLYNN KEY: none in locks/allowed_signers on main. This card cannot pass.");
    }
    for k in keys {
        line(&format!(
            "  FLYNN KEY on main: {}  ({})",
            k.key.fingerprint(),
            util::escape_max(&k.principals, 40)
        ));
    }
    line("  Check it equals the repo variable FLYNN_KEY_FP and your key (`flynn sign` prints it).");
    line("");
    if ok {
        line("  check   MATCHES this repository");
    } else {
        line("  check   DOES NOT MATCH this repository. Do not sign:");
        for x in &problems {
            line(&format!("          - {x}"));
        }
    }

    // File contents (computed files only), scanned before the verdict so
    // the control-character warning sits next to it.
    let shown: Vec<(String, Vec<String>, bool, bool)> = c
        .as_ref()
        .map(|c| {
            c.files
                .iter()
                .map(|f| {
                    let s = show_file(g, &c.base, &c.head, &f.path);
                    // A line too long to print whole means the file is not
                    // fully shown.
                    let cut = s.lines.iter().any(|l| cap(&format!("    {l}")).1);
                    (f.path.clone(), s.lines, s.shown && !cut, s.unsafe_chars)
                })
                .collect()
        })
        .unwrap_or_default();
    let dirty: Vec<&str> = shown
        .iter()
        .filter(|(p, _, _, u)| *u || needs_escape(p))
        .map(|(p, _, _, _)| p.as_str())
        .collect();
    let hidden = shown.iter().filter(|(_, _, v, _)| !v).count();
    let weakening = match &c {
        Some(c) if c.weakening => "YES",
        Some(_) => "no",
        None => "UNKNOWN",
    };

    line("");
    match &c {
        Some(c) if c.weakening => {
            line("WEAKENING: YES. This change can loosen the gate. Read it closely.");
            for r in &c.weakening_reasons {
                line(&format!("  - {r}"));
            }
        }
        Some(_) => line("WEAKENING: no (only append-only additions to ratchet locks)."),
        None => line("WEAKENING: UNKNOWN (not computed from git). Do not sign."),
    }
    for p in &dirty {
        line(&format!(
            "!!! CONTROL CHARS IN {p}: shown escaped as \\xNN / \\u{{NNNN}}; read it in the PR too"
        ));
    }
    if let Some(c) = &c {
        line(&format!(
            "BEHAVIOUR (zoo-diff): {}",
            crate::zoo::status(g, &c.base, &c.head).unwrap_or_else(|e| format!("unknown ({e})"))
        ));
    }
    line("");
    line("After you sign, SAILER still needs your approval in the `guard-approve`");
    line("environment (GitHub Mobile) before it merges.");
    line(D087_LINE);
    line("");
    match &c {
        Some(c) => {
            line("Protected files changed:");
            if c.files.is_empty() {
                line("  none (this card only waives checks)");
            }
            for f in &c.files {
                let what = if f.new == DELETED {
                    "DELETED".to_string()
                } else {
                    format!("mode {}  {}", f.mode, f.new)
                };
                line(&format!("  {}  ({what})", f.path));
            }
        }
        None => {
            line("Protected files the manifest claims (NOT checked against git):");
            if let Some(ch) = &m.change {
                line(&format!(
                    "  {} file(s), fingerprint {}",
                    ch.files, ch.fingerprint
                ));
            }
            for f in &m.files {
                line(&format!("  {}", f.path));
            }
        }
    }
    if !shown.is_empty() {
        line("");
        line("Old vs new (small text files; `-` removed, `+` added):");
        for (path, lines, visible, _) in &shown {
            line(&format!("--- {path}"));
            if !visible {
                line(
                    "    !!! NOT SHOWN: review in the PR (binary, large, or a line over 200 chars; only its hash is on this card)",
                );
            }
            for l in lines {
                line(&format!("    {l}"));
            }
        }
        if hidden > 0 {
            line("");
            line(&format!(
                "!!! {hidden} file(s) NOT SHOWN above: review them in the PR before you sign."
            ));
        }
    }
    if let Some(c) = &c {
        line("");
        line("What goes stale:");
        line(&format!(
            "  - This approval covers exactly head {}. Any new commit voids it.",
            short(&c.head)
        ));
        line(&format!(
            "  - It expires at {}. After that, make a new card.",
            m.expires
        ));
        line(&format!(
            "  - After it merges, main moves: every other open card with base {} goes stale.",
            short(&c.base)
        ));
        if c.files.iter().any(|f| f.path == crate::protected::PATH) {
            line("  - locks/protected-paths.txt changes, so the policy version changes:");
            line(&format!(
                "    every card made for policy {} must be made again.",
                &c.policy[..c.policy.len().min(19)]
            ));
        }
        if c.approval == Approval::Miracle {
            line(
                "  - The trust root changes (allowed_signers / MIRACLE): this same PR must carry a",
            );
            line("    freshly signed locks/miracle.toml and .sig, or the judge stops all merges.");
        }
    }
    line("");
    line("SUMMARY (the whole decision, right before Touch ID):");
    line(&format!("  weakening    {weakening}"));
    line(&format!(
        "  check        {}",
        if ok {
            "MATCHES this repository"
        } else {
            "DOES NOT MATCH this repository"
        }
    ));
    match &c {
        Some(c) => line(&format!(
            "  files        {} protected file(s)",
            c.files.len()
        )),
        None => line("  files        unknown (not computed)"),
    }
    if let Some(w) = &m.waive {
        line(&format!("  waives       {}", w.ids.join(", ")));
    }
    match pr {
        Some(n) => line(&format!("  PR           #{n}")),
        None => line("  PR           none (inspection only: NOT FOR APPROVAL)"),
    }
    line(&format!("  not shown    {hidden} file(s)"));
    if let Some(p) = phrase {
        line(&format!("  code phrase  {p}"));
        line("               (D-045: approve on the phone only if guard-approve shows the same)");
    }
    if !dirty.is_empty() {
        line(&format!(
            "  !!! control characters in {} file(s)",
            dirty.len()
        ));
    }
    line("");
    line(if ok { VERDICT_OK } else { VERDICT_NO });
    o
}

/// One file's old-vs-new view.
struct Shown {
    lines: Vec<String>,
    /// false = summary only (binary or large).
    shown: bool,
    /// Either side holds a character [`is_unsafe_char`] flags (other than
    /// the line breaks the view splits on).
    unsafe_chars: bool,
}

/// Split text into lines on `\n` only: a `\r` stays in the line (and is
/// shown escaped), so CRLF versus LF is never invisible.
fn split_lines(t: &str) -> Vec<&str> {
    if t.is_empty() {
        return vec![];
    }
    t.strip_suffix('\n').unwrap_or(t).split('\n').collect()
}

/// Old vs new lines for one file. Lines are returned raw: the caller escapes
/// every line it prints.
fn show_file(g: &Git, base: &str, head: &str, path: &str) -> Shown {
    let old = g.file_at(base, path).unwrap_or(None);
    let new = g.file_at(head, path).unwrap_or(None);
    let size = |b: &Option<Vec<u8>>| b.as_ref().map_or(0, Vec::len);
    let text = |b: &Option<Vec<u8>>| match b {
        None => Some(String::new()),
        Some(v) => String::from_utf8(v.clone()).ok(),
    };
    let (Some(ot), Some(nt)) = (text(&old), text(&new)) else {
        return Shown {
            lines: vec![format!("(binary: {} -> {} bytes)", size(&old), size(&new))],
            shown: false,
            unsafe_chars: false,
        };
    };
    let unsafe_chars = ot.split('\n').chain(nt.split('\n')).any(needs_escape);
    let ol = split_lines(&ot);
    let nl = split_lines(&nt);
    let summary = |lines: Vec<String>, shown: bool| Shown {
        lines,
        shown,
        unsafe_chars,
    };
    if size(&old).max(size(&new)) > SHOW_MAX_BYTES || ol.len().max(nl.len()) > SHOW_MAX_LINES {
        return summary(
            vec![format!("(large: {} -> {} lines)", ol.len(), nl.len())],
            false,
        );
    }
    if old.is_none() {
        let v = std::iter::once("(new file)".to_string())
            .chain(nl.iter().map(|l| format!("+ {l}")))
            .collect();
        return summary(v, true);
    }
    if new.is_none() {
        let v = std::iter::once("(deleted file)".to_string())
            .chain(ol.iter().map(|l| format!("- {l}")))
            .collect();
        return summary(v, true);
    }
    let d = diff_lines(&ol, &nl);
    if !d.is_empty() {
        summary(d, true)
    } else if ot != nt {
        summary(vec!["(only the final line break differs)".into()], true)
    } else {
        summary(
            vec!["(content unchanged; mode or type changed)".into()],
            true,
        )
    }
}

/// Minimal LCS line diff with `CONTEXT` lines of context; `...` between hunks.
pub fn diff_lines(a: &[&str], b: &[&str]) -> Vec<String> {
    let (n, m) = (a.len(), b.len());
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    // ops: (' ' | '-' | '+', text)
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[i][j + 1] > lcs[i + 1][j]) {
            ops.push(('+', b[j]));
            j += 1;
        } else {
            ops.push(('-', a[i]));
            i += 1;
        }
    }
    let changed: Vec<usize> = (0..ops.len()).filter(|&k| ops[k].0 != ' ').collect();
    if changed.is_empty() {
        return vec![];
    }
    let keep = |k: usize| {
        changed
            .iter()
            .any(|&c| k + CONTEXT >= c && k <= c + CONTEXT)
    };
    let mut out = Vec::new();
    let mut gap = false;
    for (k, (op, t)) in ops.iter().enumerate() {
        if keep(k) {
            if gap && !out.is_empty() {
                out.push("...".to_string());
            }
            gap = false;
            out.push(format!("{op} {t}"));
        } else {
            gap = true;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_shows_changes_with_context() {
        let a = ["1", "2", "3", "4", "5", "6", "7", "8"];
        let b = ["1", "2", "3", "four", "5", "6", "7", "8", "9"];
        let d = diff_lines(&a, &b);
        assert_eq!(
            d,
            vec![
                "  2", "  3", "- 4", "+ four", "  5", "  6", "...", "  7", "  8", "+ 9"
            ]
            .into_iter()
            .filter(|l| *l != "...")
            .map(String::from)
            .collect::<Vec<_>>()
        );
        assert!(diff_lines(&a, &a).is_empty());
    }

    #[test]
    fn diff_separates_far_hunks() {
        let a: Vec<String> = (0..20).map(|i| i.to_string()).collect();
        let mut b = a.clone();
        b[1] = "x".into();
        b[18] = "y".into();
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let b: Vec<&str> = b.iter().map(String::as_str).collect();
        let d = diff_lines(&a, &b);
        assert!(d.contains(&"...".to_string()));
        assert!(d.contains(&"- 1".to_string()) && d.contains(&"+ x".to_string()));
        assert!(d.contains(&"- 18".to_string()) && d.contains(&"+ y".to_string()));
    }
}

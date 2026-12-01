//! The plain-language guard card Joshua reads before touching Touch ID.

use crate::git::Git;
use crate::manifest::{self, Approval, DELETED, Manifest};

/// Files bigger than this (either side) are summarized, not shown.
const SHOW_MAX_BYTES: usize = 16 * 1024;
const SHOW_MAX_LINES: usize = 300;
const CONTEXT: usize = 2;

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}

/// Render the card. With `git`, the card also re-checks the manifest against
/// the repository and shows old vs new for small text files.
pub fn render(m: &Manifest, git: Option<&Git>) -> String {
    let mut o = String::new();
    let mut line = |s: &str| {
        o.push_str(s);
        o.push('\n');
    };
    let title = match m.approval {
        Approval::Guard => "FLYNN KEY GUARD CARD",
        Approval::Miracle => "FLYNN KEY GUARD CARD: MIRACLE (trust root change)",
    };
    line(title);
    line(&"=".repeat(title.len()));
    line(&format!(
        "You are approving: the change from {} to {} ({} protected file(s)).",
        short(&m.base),
        short(&m.head),
        m.files.len()
    ));
    line(&format!("  base    {}", m.base));
    line(&format!("  head    {}", m.head));
    line(&format!(
        "  policy  {} (locks/protected-paths.txt at base)",
        m.policy
    ));
    line(&format!(
        "  valid   {} until {} (nonce {})",
        m.created, m.expires, m.nonce
    ));
    if let Some(g) = git {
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
                crate::util::clean(&k.principals, 40)
            ));
        }
        line(
            "  Check it equals the repo variable FLYNN_KEY_FP and your key (`flynn sign` prints it).",
        );
        line("");
        match manifest::compute(g, &m.base, &m.head) {
            Ok(c) => {
                let mm = manifest::mismatches(m, &c);
                if mm.is_empty() {
                    line("  check   MATCHES this repository");
                } else {
                    line("  check   DOES NOT MATCH this repository. Do not sign:");
                    for x in mm {
                        line(&format!("          - {x}"));
                    }
                }
            }
            Err(e) => line(&format!("  check   could not re-check against git: {e}")),
        }
    }
    line("");
    if m.weakening {
        line("WEAKENING: YES. This change can loosen the gate. Read it closely.");
        for r in &m.weakening_reasons {
            line(&format!("  - {r}"));
        }
    } else {
        line("WEAKENING: no (only append-only additions to locks/*.lock).");
    }
    if let Some(g) = git {
        line(&format!(
            "BEHAVIOUR (zoo-diff): {}",
            crate::zoo::status(g, &m.base, &m.head).unwrap_or_else(|e| format!("unknown ({e})"))
        ));
    }
    line("");
    line("After you sign, SAILER still needs your approval in the `guard-approve`");
    line("environment (GitHub Mobile) before it merges.");
    line("");
    line("Protected files changed:");
    for f in &m.files {
        let what = if f.new == DELETED {
            "DELETED".to_string()
        } else {
            format!("mode {}  {}", f.mode, f.new)
        };
        line(&format!("  {}  ({what})", f.path));
    }
    if let Some(g) = git {
        line("");
        line("Old vs new (small text files; `-` removed, `+` added):");
        let mut hidden = 0;
        for f in &m.files {
            line(&format!("--- {}", f.path));
            let (lines, shown) = show_file(g, &m.base, &m.head, &f.path);
            if !shown {
                hidden += 1;
                line("    !!! NOT SHOWN: review in the PR (only its hash is on this card)");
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
    line("");
    line("What goes stale:");
    line(&format!(
        "  - This approval covers exactly head {}. Any new commit voids it.",
        short(&m.head)
    ));
    line(&format!(
        "  - It expires at {}. After that, make a new card.",
        m.expires
    ));
    line(&format!(
        "  - After it merges, main moves: every other open card with base {} goes stale.",
        short(&m.base)
    ));
    if m.files.iter().any(|f| f.path == crate::protected::PATH) {
        line("  - locks/protected-paths.txt changes, so the policy version changes:");
        line(&format!(
            "    every card made for policy {} must be made again.",
            &m.policy[..m.policy.len().min(19)]
        ));
    }
    if m.approval == Approval::Miracle {
        line("  - The trust root changes (allowed_signers / MIRACLE): this same PR must carry a");
        line("    freshly signed locks/miracle.toml and .sig, or the judge stops all merges.");
    }
    line("");
    line("Sign only if every line above is what you expect.");
    o
}

/// Old vs new lines for one file, and whether the content is shown
/// (false = summary only: binary or large).
fn show_file(g: &Git, base: &str, head: &str, path: &str) -> (Vec<String>, bool) {
    let old = g.file_at(base, path).unwrap_or(None);
    let new = g.file_at(head, path).unwrap_or(None);
    let size = |b: &Option<Vec<u8>>| b.as_ref().map_or(0, Vec::len);
    let text = |b: &Option<Vec<u8>>| match b {
        None => Some(String::new()),
        Some(v) => String::from_utf8(v.clone()).ok(),
    };
    let (Some(ot), Some(nt)) = (text(&old), text(&new)) else {
        return (
            vec![format!("(binary: {} -> {} bytes)", size(&old), size(&new))],
            false,
        );
    };
    let ol: Vec<&str> = if old.is_none() {
        vec![]
    } else {
        ot.lines().collect()
    };
    let nl: Vec<&str> = if new.is_none() {
        vec![]
    } else {
        nt.lines().collect()
    };
    if size(&old).max(size(&new)) > SHOW_MAX_BYTES || ol.len().max(nl.len()) > SHOW_MAX_LINES {
        return (
            vec![format!("(large: {} -> {} lines)", ol.len(), nl.len())],
            false,
        );
    }
    if old.is_none() {
        let v = std::iter::once("(new file)".to_string())
            .chain(nl.iter().map(|l| format!("+ {l}")))
            .collect();
        return (v, true);
    }
    if new.is_none() {
        let v = std::iter::once("(deleted file)".to_string())
            .chain(ol.iter().map(|l| format!("- {l}")))
            .collect();
        return (v, true);
    }
    let d = diff_lines(&ol, &nl);
    if d.is_empty() {
        (
            vec!["(content unchanged; mode or type changed)".into()],
            true,
        )
    } else {
        (d, true)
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

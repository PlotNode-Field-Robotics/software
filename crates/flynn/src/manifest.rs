//! The guard manifest: what Joshua signs with the FLYNN KEY.
//!
//! Canonical form: pretty-printed JSON with fields in a fixed order, ending in
//! one newline. `Manifest::parse` rejects anything that is not byte-for-byte
//! canonical, so one approval has exactly one text and one signature target.
//!
//! The deterministic part (everything except `created`, `expires`, `nonce`)
//! is recomputed by the judge from git and must match exactly.
//!
//! **Weakening** (conservative): see [`WEAKENING_RULES`]. Every protected
//! change is weakening except an append-only addition of lines to a
//! `locks/*.lock` file.

use crate::git::{Git, NULL_MODE, RawChange};
use crate::protected;
use crate::util::{format_utc, is_commit, is_hex, is_sha256_tag, parse_utc, sha256_tag};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FORMAT: &str = "flynn-guard/1";
/// SSHSIG namespace for guard cards and the MIRACLE.
pub const NAMESPACE: &str = "grid-guard";
pub const DEFAULT_TTL: i64 = 72 * 3600;
/// Longest allowed lifetime (`expires - created`). Bounds the nonce window.
pub const MAX_TTL: i64 = 7 * 86_400;
/// Trust-root files: a change to any of them makes the approval a `miracle`.
pub const MIRACLE_PATHS: [&str; 3] = [
    "locks/allowed_signers",
    "locks/miracle.toml",
    "locks/miracle.toml.sig",
];
pub const DELETED: &str = "deleted";

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    Guard,
    Miracle,
}

impl Approval {
    pub fn as_str(self) -> &'static str {
        match self {
            Approval::Guard => "guard",
            Approval::Miracle => "miracle",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    /// New git mode (`100644`, `100755`, `120000`), or `000000` if deleted.
    pub mode: String,
    /// `sha256:<hex>` of the new content, or `deleted`.
    pub new: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub approval: Approval,
    pub base: String,
    pub head: String,
    /// `sha256:` of `locks/protected-paths.txt` at `base` (policy version).
    pub policy: String,
    pub weakening: bool,
    pub weakening_reasons: Vec<String>,
    pub files: Vec<FileEntry>,
    pub created: String,
    pub expires: String,
    pub nonce: String,
}

/// The deterministic part of a manifest, as computed from git.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Computed {
    pub base: String,
    pub head: String,
    pub approval: Approval,
    pub policy: String,
    pub weakening: bool,
    pub weakening_reasons: Vec<String>,
    pub files: Vec<FileEntry>,
}

/// The weakening classifier, as a table (first matching row wins).
/// `true` = weakening. Information for Joshua, shown on the card; it does
/// not delay the merge.
pub const WEAKENING_RULES: [(&str, bool); 5] = [
    ("the approval is a MIRACLE (trust-root change)", true),
    ("the file is deleted, changes type, or changes mode", true),
    (
        "a ratchet lock (LOCK_POLARITY) is modified append-only: the old text is an exact prefix of the new, ending at a line break",
        false,
    ),
    (
        "an allow-list lock, or a locks/*.lock with no LOCK_POLARITY row, is modified append-only: more exemptions",
        true,
    ),
    (
        "anything else: new files (including under .github/), any edit to the gate crates, privacy/ (allow.toml), supply-chain exemptions, toolbox/, tools/, Cargo.*, workflows",
        true,
    ),
];

/// What appending a line to a lock means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarity {
    /// Each line is a requirement or a pin: appending tightens (not weakening).
    Ratchet,
    /// Each line is an exemption: appending loosens the gate (weakening).
    AllowList,
}

/// Per-lock polarity. A `locks/*.lock` not listed here is treated as an
/// allow-list (an append is weakening) until it gets a row.
pub const LOCK_POLARITY: [(&str, Polarity, &str); 4] = [
    (
        "locks/tests.lock",
        Polarity::Ratchet,
        "every line is a test that must exist",
    ),
    (
        "locks/actions.lock",
        Polarity::Ratchet,
        "a new pin is usable only by a workflow edit, which is weakening itself",
    ),
    (
        "locks/mutants-missed.lock",
        Polarity::AllowList,
        "every line is a missed mutant the judge accepts",
    ),
    (
        "locks/escape-hatches.lock",
        Polarity::AllowList,
        "every line is an escape hatch the judge accepts",
    ),
];

/// The polarity of a lock (`AllowList` when it has no row).
pub fn lock_polarity(path: &str) -> Polarity {
    LOCK_POLARITY
        .iter()
        .find(|(p, _, _)| *p == path)
        .map_or(Polarity::AllowList, |r| r.1)
}

/// `locks/<name>.lock` (directly under locks/).
pub fn is_lock_file(path: &str) -> bool {
    path.strip_prefix("locks/")
        .is_some_and(|n| !n.contains('/') && n.ends_with(".lock") && n.len() > 5)
}

/// Old text is a prefix of the new one, and ends at a line break (or is empty).
pub fn append_only(old: &[u8], new: &[u8]) -> bool {
    new.len() > old.len() && new.starts_with(old) && (old.is_empty() || old.ends_with(b"\n"))
}

/// Which `WEAKENING_RULES` row applies to one protected change (index).
pub fn weakening_rule(c: &RawChange, approval: Approval, blobs: Option<(&[u8], &[u8])>) -> usize {
    if approval == Approval::Miracle {
        return 0;
    }
    if c.status == 'D' || c.status == 'T' || (c.status == 'M' && c.old_mode != c.new_mode) {
        return 1;
    }
    if c.status == 'M'
        && is_lock_file(&c.path)
        && blobs.is_some_and(|(old, new)| append_only(old, new))
    {
        return match lock_polarity(&c.path) {
            Polarity::Ratchet => 2,
            Polarity::AllowList => 3,
        };
    }
    4
}

/// Weakening reason for one protected change (`None` = not weakening).
pub fn weakening_reason(
    git: &Git,
    c: &RawChange,
    approval: Approval,
) -> Result<Option<String>, String> {
    let blobs = if c.status == 'M' && is_lock_file(&c.path) {
        Some((git.blob(&c.old_oid)?, git.blob(&c.new_oid)?))
    } else {
        None
    };
    let rule = weakening_rule(
        c,
        approval,
        blobs.as_ref().map(|(o, n)| (o.as_slice(), n.as_slice())),
    );
    if !WEAKENING_RULES[rule].1 {
        return Ok(None);
    }
    let what = match (rule, c.status) {
        (0, _) => "part of a MIRACLE (trust-root) approval".to_string(),
        (1, 'D') => "deleted".into(),
        (1, 'T') => format!("type changed ({} -> {})", c.old_mode, c.new_mode),
        (1, _) => format!("mode changed ({} -> {})", c.old_mode, c.new_mode),
        (3, _) => "appended to an allow-list lock: more exemptions".into(),
        (_, 'A') => "added".into(),
        _ => "edited (only append-only additions to locks/*.lock are not weakening)".into(),
    };
    Ok(Some(format!("{}: {what}", c.path)))
}

/// Compute the deterministic part of the manifest for `base..head`.
/// `base` must be an ancestor of `head` (use the merge base with `main`).
pub fn compute(git: &Git, base: &str, head: &str) -> Result<Computed, String> {
    let base = git.commit(base)?;
    let head = git.commit(head)?;
    if !git.is_ancestor(&base, &head)? {
        return Err(format!(
            "base {base} is not an ancestor of head {head}; use the merge base with main"
        ));
    }
    let policy_text = git
        .file_at(&base, protected::PATH)?
        .ok_or(format!("{} does not exist at base {base}", protected::PATH))?;
    let policy = sha256_tag(&policy_text);
    let prot = protected::parse(
        std::str::from_utf8(&policy_text)
            .map_err(|_| format!("{} is not UTF-8", protected::PATH))?,
    );
    if prot.is_empty() {
        return Err(format!("{} is empty at base", protected::PATH));
    }
    let all = git.raw_diff(&base, &head)?;
    let names: Vec<&str> = all.iter().map(|c| c.path.as_str()).collect();
    let refused = protected::refused(&names, &prot);
    if !refused.is_empty() {
        return Err(format!("refused paths: {}", refused.join("; ")));
    }
    // D-061/D-101: new or changed build scripts and proc macros, wherever
    // they are, with what they reach.
    // A gitlink makes the tree listing fail; the submodule refusals below and
    // the guard's tree check own that case, so it is not an error here.
    let has_gitlink = all
        .iter()
        .any(|c| c.new_mode == "160000" || c.old_mode == "160000");
    // Judge round 1: decided before the call, not on its error (the guard
    // `Err(_) if has_gitlink` could not be told apart from always true).
    let build_hits = if has_gitlink {
        Default::default()
    } else {
        crate::buildscript::hits(git, &base, &head, &names)?
    };
    let mut changes: Vec<RawChange> = all
        .into_iter()
        .filter(|c| protected::is_protected(&c.path, &prot) || build_hits.contains(&c.path))
        .collect();
    changes.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    if changes.is_empty() {
        return Err("no protected path changes between base and head; no card needed".into());
    }
    let approval = if changes
        .iter()
        .any(|c| MIRACLE_PATHS.contains(&c.path.as_str()))
    {
        Approval::Miracle
    } else {
        Approval::Guard
    };
    let mut files = Vec::new();
    let mut reasons = Vec::new();
    for c in &changes {
        if c.new_mode == "160000" || c.old_mode == "160000" {
            return Err(format!("{}: submodule changes are not supported", c.path));
        }
        let (mode, new) = if c.status == 'D' {
            (NULL_MODE.to_string(), DELETED.to_string())
        } else {
            (c.new_mode.clone(), sha256_tag(&git.blob(&c.new_oid)?))
        };
        files.push(FileEntry {
            path: c.path.clone(),
            mode,
            new,
        });
        reasons.extend(weakening_reason(git, c, approval)?);
    }
    Ok(Computed {
        base,
        head,
        approval,
        policy,
        weakening: !reasons.is_empty(),
        weakening_reasons: reasons,
        files,
    })
}

impl Manifest {
    pub fn new(c: Computed, created: i64, ttl: i64, nonce: String) -> Result<Manifest, String> {
        if ttl <= 0 || ttl > MAX_TTL {
            return Err(format!("expiry must be between 1 s and {MAX_TTL} s"));
        }
        let m = Manifest {
            format: FORMAT.into(),
            approval: c.approval,
            base: c.base,
            head: c.head,
            policy: c.policy,
            weakening: c.weakening,
            weakening_reasons: c.weakening_reasons,
            files: c.files,
            created: format_utc(created),
            expires: format_utc(created + ttl),
            nonce,
        };
        m.validate()?;
        Ok(m)
    }

    pub fn to_canonical(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("manifest serializes");
        s.push('\n');
        s
    }

    /// Parse and validate; the text must be exactly canonical.
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let m: Manifest =
            serde_json::from_str(text).map_err(|e| format!("not a guard manifest: {e}"))?;
        m.validate()?;
        if m.to_canonical() != text {
            return Err("manifest is not in canonical form (re-run `flynn manifest`)".into());
        }
        Ok(m)
    }

    pub fn created_unix(&self) -> i64 {
        parse_utc(&self.created).unwrap_or(i64::MAX)
    }

    pub fn expires_unix(&self) -> i64 {
        parse_utc(&self.expires).unwrap_or(i64::MIN)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format != FORMAT {
            return Err(format!("manifest format must be {FORMAT}"));
        }
        if !is_commit(&self.base) || !is_commit(&self.head) {
            return Err("base and head must be full 40-hex commit ids".into());
        }
        if !is_sha256_tag(&self.policy) {
            return Err("policy must be sha256:<hex>".into());
        }
        if !is_hex(&self.nonce, 32) {
            return Err("nonce must be 32 lowercase hex characters".into());
        }
        if self.weakening != !self.weakening_reasons.is_empty() {
            return Err("weakening flag disagrees with weakening_reasons".into());
        }
        if self.files.is_empty() {
            return Err("manifest lists no files".into());
        }
        for w in self.files.windows(2) {
            if w[0].path.as_bytes() >= w[1].path.as_bytes() {
                return Err("files must be sorted by path with no duplicates".into());
            }
        }
        for f in &self.files {
            let ok = if f.new == DELETED {
                f.mode == NULL_MODE
            } else {
                is_sha256_tag(&f.new) && matches!(f.mode.as_str(), "100644" | "100755" | "120000")
            };
            let printable = f.path.bytes().all(|b| (0x20..=0x7e).contains(&b));
            if !ok || f.path.is_empty() || !printable {
                return Err(format!("bad file entry for {:?}", f.path));
            }
        }
        let miracle = self
            .files
            .iter()
            .any(|f| MIRACLE_PATHS.contains(&f.path.as_str()));
        if miracle != (self.approval == Approval::Miracle) {
            return Err("approval type disagrees with the files".into());
        }
        let (c, e) = (parse_utc(&self.created)?, parse_utc(&self.expires)?);
        if e <= c || e - c > MAX_TTL {
            return Err(format!(
                "expires must be after created and at most {} days later",
                MAX_TTL / 86_400
            ));
        }
        Ok(())
    }

    pub fn computed(&self) -> Computed {
        Computed {
            base: self.base.clone(),
            head: self.head.clone(),
            approval: self.approval,
            policy: self.policy.clone(),
            weakening: self.weakening,
            weakening_reasons: self.weakening_reasons.clone(),
            files: self.files.clone(),
        }
    }
}

/// Every way `m` differs from what git says (empty = matches).
pub fn mismatches(m: &Manifest, c: &Computed) -> Vec<String> {
    let mut v = Vec::new();
    let mut eq = |what: &str, a: String, b: String| {
        if a != b {
            v.push(format!(
                "{what}: card has {}, repo has {}",
                crate::util::clean(&a, 120),
                crate::util::clean(&b, 120)
            ));
        }
    };
    eq("base", m.base.clone(), c.base.clone());
    eq("head", m.head.clone(), c.head.clone());
    eq(
        "approval",
        m.approval.as_str().into(),
        c.approval.as_str().into(),
    );
    eq("policy", m.policy.clone(), c.policy.clone());
    eq(
        "weakening",
        m.weakening.to_string(),
        c.weakening.to_string(),
    );
    eq(
        "weakening_reasons",
        m.weakening_reasons.join("; "),
        c.weakening_reasons.join("; "),
    );
    let ours: BTreeMap<&str, &FileEntry> = m.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let theirs: BTreeMap<&str, &FileEntry> = c.files.iter().map(|f| (f.path.as_str(), f)).collect();
    for (p, f) in &ours {
        match theirs.get(p) {
            None => v.push(format!("{p}: on the card but not changed in the repo")),
            Some(g) if g != f => v.push(format!("{p}: content or mode differs from the card")),
            Some(_) => {}
        }
    }
    for p in theirs.keys() {
        if !ours.contains_key(p) {
            v.push(format!(
                "{p}: changed in the repo but missing from the card"
            ));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(path: &str, status: char, om: &str, nm: &str) -> RawChange {
        RawChange {
            old_mode: om.into(),
            new_mode: nm.into(),
            old_oid: String::new(),
            new_oid: String::new(),
            status,
            path: path.into(),
        }
    }

    #[test]
    fn weakening_table() {
        let g = Approval::Guard;
        let m = |p: &str| ch(p, 'M', "100644", "100644");
        let app: (&[u8], &[u8]) = (b"a\n", b"a\nb\n");
        // Row 2: append-only lock addition is the only non-weakening case.
        assert_eq!(weakening_rule(&m("locks/actions.lock"), g, Some(app)), 2);
        assert!(!WEAKENING_RULES[2].1);
        // Row 0: MIRACLE always weakens, even an append.
        assert_eq!(
            weakening_rule(&m("locks/actions.lock"), Approval::Miracle, Some(app)),
            0
        );
        // Row 1: delete, type change, mode change.
        assert_eq!(
            weakening_rule(&ch("locks/a.lock", 'D', "100644", "000000"), g, None),
            1
        );
        assert_eq!(
            weakening_rule(&ch("tools/x", 'T', "100644", "120000"), g, None),
            1
        );
        assert_eq!(
            weakening_rule(&ch("locks/a.lock", 'M', "100644", "100755"), g, Some(app)),
            1
        );
        // Row 3: an append to an allow-list lock, or to a lock with no
        // polarity row, is weakening (more exemptions).
        for p in [
            "locks/mutants-missed.lock",
            "locks/escape-hatches.lock",
            "locks/toolbox.lock",
            "locks/unknown.lock",
        ] {
            assert_eq!(weakening_rule(&m(p), g, Some(app)), 3, "{p}");
        }
        assert!(WEAKENING_RULES[3].1);
        assert_eq!(weakening_rule(&m("locks/tests.lock"), g, Some(app)), 2);
        // Row 4: everything else.
        for (old, new) in [
            (&b"a\nb\n"[..], &b"a\n"[..]),
            (b"a\n", b"x\na\n"),
            (b"a", b"ab\n"),
            (b"a\n", b"a\n"),
        ] {
            assert_eq!(
                weakening_rule(&m("locks/actions.lock"), g, Some((old, new))),
                4
            );
        }
        assert_eq!(
            weakening_rule(
                &ch(".github/workflows/new.yml", 'A', "000000", "100644"),
                g,
                None
            ),
            4
        );
        assert_eq!(
            weakening_rule(&ch("locks/new.lock", 'A', "000000", "100644"), g, None),
            4
        );
        for p in [
            "crates/xtask/src/main.rs",
            "privacy/allow.toml",
            "toolbox/Dockerfile",
            "tools/flynn/e5.sh",
            "Cargo.lock",
            "Cargo.toml",
            "locks/protected-paths.txt",
            "locks/sub/x.lock",
        ] {
            assert_eq!(weakening_rule(&m(p), g, Some(app)), 4, "{p}");
        }
        assert!(WEAKENING_RULES.iter().filter(|r| !r.1).count() == 1);
    }

    #[test]
    fn lock_file_and_append_only() {
        assert!(is_lock_file("locks/actions.lock") && is_lock_file("locks/toolbox.lock"));
        assert!(
            !is_lock_file("locks/.lock")
                && !is_lock_file("locks/a/b.lock")
                && !is_lock_file("x/locks/a.lock")
        );
        assert!(append_only(b"", b"a\n") && append_only(b"a\n", b"a\nb"));
        assert!(!append_only(b"a", b"ab") && !append_only(b"a\n", b"a\n"));
    }
}

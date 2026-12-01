//! The guard manifest: what Joshua signs with the FLYNN KEY.
//!
//! Canonical form: pretty-printed JSON with fields in a fixed order, ending in
//! one newline. `Manifest::parse` rejects anything that is not byte-for-byte
//! canonical, so one approval has exactly one text and one signature target.
//!
//! The deterministic part (everything except `created`, `expires`, `nonce`)
//! is recomputed by the judge from git and must match exactly.
//!
//! **Weakening** (conservative, documented in docs/gate.md). `true` if any
//! changed protected path:
//! - is deleted, or changes type (file <-> symlink, etc.); or
//! - is under `locks/` or `.github/` (lock files, the protected-path list,
//!   `allowed_signers`, workflows, composite actions) and loses at least one
//!   line: some line occurs fewer times in the new text than in the old
//!   (so replacing a line counts), or either side is not UTF-8.
//!
//! This is a cheap tripwire, not a proof: an edit to e.g. `crates/xtask/`
//! can weaken the gate without removing a line. The card shows the change;
//! Joshua's review is the control.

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
/// END OF LINE: a weakening change may merge only this long after signing.
pub const WEAKENING_DELAY: i64 = 24 * 3600;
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

fn line_guarded(path: &str) -> bool {
    path.starts_with("locks/") || path.starts_with(".github/")
}

/// Number of lines of `old` that are missing from `new` (multiset
/// difference). `None` if either side is not UTF-8.
pub fn removed_lines(old: &[u8], new: &[u8]) -> Option<usize> {
    let (old, new) = (
        std::str::from_utf8(old).ok()?,
        std::str::from_utf8(new).ok()?,
    );
    let mut count: BTreeMap<&str, i64> = BTreeMap::new();
    for l in old.split('\n') {
        *count.entry(l).or_default() += 1;
    }
    for l in new.split('\n') {
        *count.entry(l).or_default() -= 1;
    }
    Some(
        count
            .values()
            .filter(|&&n| n > 0)
            .map(|&n| n as usize)
            .sum(),
    )
}

/// Weakening reasons for one protected change (empty = not weakening).
pub fn weakening_reasons(git: &Git, c: &RawChange) -> Result<Vec<String>, String> {
    let mut r = Vec::new();
    match c.status {
        'D' => r.push(format!("{}: deleted", c.path)),
        'T' => r.push(format!(
            "{}: type changed ({} -> {})",
            c.path, c.old_mode, c.new_mode
        )),
        _ => {}
    }
    if c.status == 'M' && line_guarded(&c.path) {
        let old = git.blob(&c.old_oid)?;
        let new = git.blob(&c.new_oid)?;
        match removed_lines(&old, &new) {
            None => r.push(format!("{}: not UTF-8 text", c.path)),
            Some(0) => {}
            Some(n) => r.push(format!("{}: {n} line(s) removed", c.path)),
        }
    }
    Ok(r)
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
    let mut changes: Vec<RawChange> = git
        .raw_diff(&base, &head)?
        .into_iter()
        .filter(|c| protected::is_protected(&c.path, &prot))
        .collect();
    changes.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    if changes.is_empty() {
        return Err("no protected path changes between base and head; no card needed".into());
    }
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
        reasons.extend(weakening_reasons(git, c)?);
    }
    let approval = if changes
        .iter()
        .any(|c| MIRACLE_PATHS.contains(&c.path.as_str()))
    {
        Approval::Miracle
    } else {
        Approval::Guard
    };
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
            if !ok || f.path.is_empty() || f.path.chars().any(char::is_control) {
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

    #[test]
    fn removed_lines_counts_multiset() {
        assert_eq!(removed_lines(b"a\nb\n", b"a\nb\nc\n"), Some(0));
        assert_eq!(removed_lines(b"a\nb\n", b"a\n"), Some(1));
        assert_eq!(removed_lines(b"a\na\n", b"a\n"), Some(1));
        assert_eq!(removed_lines(b"a\nb\n", b"b\na\n"), Some(0));
        assert_eq!(removed_lines(b"x = 1\n", b"x = 2\n"), Some(1));
        assert_eq!(removed_lines(&[0xff], b"a"), None);
    }

    #[test]
    fn line_guard_scope() {
        assert!(line_guarded("locks/actions.lock"));
        assert!(line_guarded("locks/protected-paths.txt"));
        assert!(line_guarded(".github/workflows/judge.yml"));
        assert!(line_guarded(".github/actions/x/action.yml"));
        assert!(!line_guarded("crates/xtask/src/main.rs"));
    }
}

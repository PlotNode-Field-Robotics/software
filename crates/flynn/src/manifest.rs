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
//! ratchet `locks/*.lock` file, and a `locks/checks.toml` change that only
//! moves checks from shadow to enforce.
//!
//! **Two formats.** `flynn-guard/1` lists every changed protected file
//! (`files`) and every weakening reason. `flynn-guard/2` (owner decisions
//! 2026-12-03 card-fingerprint and waiver-format) signs one fingerprint of
//! the same information instead ([`Change`], [`fingerprint`]), so the card
//! has the same size for one file or a thousand, and may carry a `waive`
//! block ([`Waive`]). A `/1` text is byte-for-byte what it always was.

use crate::git::{Git, NULL_MODE, RawChange};
use crate::protected;
use crate::util::{format_utc, is_commit, is_hex, is_sha256_tag, parse_utc, sha256_tag};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FORMAT: &str = "flynn-guard/1";
/// The fingerprint format, which may also waive checks.
pub const FORMAT_V2: &str = "flynn-guard/2";
/// SSHSIG namespace for guard cards and the MIRACLE.
pub const NAMESPACE: &str = "grid-guard";
pub const DEFAULT_TTL: i64 = 72 * 3600;
/// Longest allowed lifetime (`expires - created`). Bounds the nonce window.
pub const MAX_TTL: i64 = 7 * 86_400;
/// Default and longest lifetime of a card that waives checks (owner
/// decision 2026-12-03 waiver-lifetime).
pub const WAIVER_DEFAULT_TTL: i64 = 86_400;
pub const WAIVER_MAX_TTL: i64 = 259_200;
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

/// `flynn-guard/2`: the whole change as one fingerprint.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// How many protected files changed (0 only on a waiver-only card).
    pub files: u64,
    /// [`fingerprint`] of the files and the weakening reasons.
    pub fingerprint: String,
}

/// `flynn-guard/2`: the checks this card passes for its exact head.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Waive {
    /// `sha256:` of `locks/checks.toml` at `base` (`crate::checks::digest`).
    pub checks: String,
    /// Waivable check ids, sorted, no duplicates, at least one.
    pub ids: Vec<String>,
}

/// A guard manifest in either format. For `flynn-guard/2`, `files` and
/// `weakening_reasons` are empty (the text does not carry them) and
/// `change` holds their fingerprint; for `flynn-guard/1`, `change` and
/// `waive` are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub change: Option<Change>,
    pub waive: Option<Waive>,
    pub created: String,
    pub expires: String,
    pub nonce: String,
}

/// The `flynn-guard/1` text, field for field as it always was.
#[derive(Serialize)]
struct V1<'a> {
    format: &'a str,
    approval: Approval,
    base: &'a str,
    head: &'a str,
    policy: &'a str,
    weakening: bool,
    weakening_reasons: &'a [String],
    files: &'a [FileEntry],
    created: &'a str,
    expires: &'a str,
    nonce: &'a str,
}

/// The `flynn-guard/2` text.
#[derive(Serialize)]
struct V2<'a> {
    format: &'a str,
    approval: Approval,
    base: &'a str,
    head: &'a str,
    policy: &'a str,
    weakening: bool,
    change: Option<&'a Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waive: Option<&'a Waive>,
    created: &'a str,
    expires: &'a str,
    nonce: &'a str,
}

/// What either text may hold; which fields a format needs is checked in
/// [`Manifest::parse`], and the canonical round trip refuses the rest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: String,
    approval: Approval,
    base: String,
    head: String,
    policy: String,
    weakening: bool,
    #[serde(default)]
    weakening_reasons: Option<Vec<String>>,
    #[serde(default)]
    files: Option<Vec<FileEntry>>,
    #[serde(default)]
    change: Option<Change>,
    #[serde(default)]
    waive: Option<Waive>,
    created: String,
    expires: String,
    nonce: String,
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
pub const WEAKENING_RULES: [(&str, bool); 6] = [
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
        "locks/checks.toml is modified and only moves checks (or the waiver mechanism) from shadow to enforce",
        false,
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
    if c.status == 'M'
        && c.path == crate::checks::PATH
        && blobs.is_some_and(|(old, new)| crate::checks::weakening(old, new).is_empty())
    {
        return 4;
    }
    5
}

/// Does [`weakening_reason`] need the old and new blobs of this change?
fn needs_blobs(c: &RawChange) -> bool {
    c.status == 'M' && (is_lock_file(&c.path) || c.path == crate::checks::PATH)
}

/// Weakening reason for one protected change (`None` = not weakening).
pub fn weakening_reason(
    git: &Git,
    c: &RawChange,
    approval: Approval,
) -> Result<Option<String>, String> {
    let blobs = if needs_blobs(c) {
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
        (_, _) if c.path == crate::checks::PATH => match &blobs {
            Some((o, n)) => crate::checks::weakening(o, n).join("; "),
            None => "edited".into(),
        },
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

/// The `flynn-guard/2` fingerprint of a computed change: `sha256:` over
///
/// ```text
/// flynn-guard/2 change
/// files <n>
/// reasons <m>
/// <mode> <new> <path>      one line per file, in the order of `files`
/// weakening <reason>       one line per weakening reason, in order
/// ```
///
/// `mode` and `new` are as in a `/1` file entry (`000000 deleted` for a
/// deleted file). It binds exactly what `files` and `weakening_reasons`
/// bind in `/1`. Paths and reasons must be printable ASCII, so no line
/// break can shift one line into another.
pub fn fingerprint(c: &Computed) -> Result<String, String> {
    let mut s = format!(
        "{FORMAT_V2} change\nfiles {}\nreasons {}\n",
        c.files.len(),
        c.weakening_reasons.len()
    );
    for f in &c.files {
        if !printable(&f.path) || !printable(&f.new) || !printable(&f.mode) {
            return Err(format!("bad file entry for {:?}", f.path));
        }
        s.push_str(&format!("{} {} {}\n", f.mode, f.new, f.path));
    }
    for r in &c.weakening_reasons {
        if !printable(r) {
            return Err("a weakening reason is not printable ASCII".into());
        }
        s.push_str(&format!("weakening {r}\n"));
    }
    Ok(sha256_tag(s.as_bytes()))
}

/// Printable ASCII (0x20..=0x7e) only.
fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// [`compute`]'s error for a change with no protected path.
pub const NOTHING_PROTECTED: &str =
    "no protected path changes between base and head; no card needed";

/// [`compute`], but a change with no protected path is a change of zero
/// files (a guard approval, not weakening, under the policy at `base`):
/// what a waiver-only `flynn-guard/2` card is checked against. Every other
/// error of [`compute`] stays an error.
pub fn compute_any(git: &Git, base: &str, head: &str) -> Result<Computed, String> {
    match compute(git, base, head) {
        Err(e) if e == NOTHING_PROTECTED => {
            let base = git.commit(base)?;
            let policy = git
                .file_at(&base, protected::PATH)?
                .ok_or(format!("{} does not exist at base {base}", protected::PATH))?;
            Ok(Computed {
                head: git.commit(head)?,
                base,
                approval: Approval::Guard,
                policy: sha256_tag(&policy),
                weakening: false,
                weakening_reasons: vec![],
                files: vec![],
            })
        }
        r => r,
    }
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
            change: None,
            waive: None,
            created: format_utc(created),
            expires: format_utc(created + ttl),
            nonce,
        };
        m.validate()?;
        Ok(m)
    }

    /// A `flynn-guard/2` manifest for `c`, waiving `waive` if given. A
    /// waiver card lives at most [`WAIVER_MAX_TTL`].
    pub fn new_v2(
        c: Computed,
        waive: Option<Waive>,
        created: i64,
        ttl: i64,
        nonce: String,
    ) -> Result<Manifest, String> {
        let max = max_ttl(waive.is_some());
        if ttl <= 0 || ttl > max {
            return Err(format!("expiry must be between 1 s and {max} s"));
        }
        let change = Change {
            files: c.files.len() as u64,
            fingerprint: fingerprint(&c)?,
        };
        let m = Manifest {
            format: FORMAT_V2.into(),
            approval: c.approval,
            base: c.base,
            head: c.head,
            policy: c.policy,
            weakening: c.weakening,
            weakening_reasons: vec![],
            files: vec![],
            change: Some(change),
            waive,
            created: format_utc(created),
            expires: format_utc(created + ttl),
            nonce,
        };
        m.validate()?;
        Ok(m)
    }

    pub fn to_canonical(&self) -> String {
        let mut s = if self.format == FORMAT_V2 {
            serde_json::to_string_pretty(&V2 {
                format: &self.format,
                approval: self.approval,
                base: &self.base,
                head: &self.head,
                policy: &self.policy,
                weakening: self.weakening,
                change: self.change.as_ref(),
                waive: self.waive.as_ref(),
                created: &self.created,
                expires: &self.expires,
                nonce: &self.nonce,
            })
        } else {
            serde_json::to_string_pretty(&V1 {
                format: &self.format,
                approval: self.approval,
                base: &self.base,
                head: &self.head,
                policy: &self.policy,
                weakening: self.weakening,
                weakening_reasons: &self.weakening_reasons,
                files: &self.files,
                created: &self.created,
                expires: &self.expires,
                nonce: &self.nonce,
            })
        }
        .expect("manifest serializes");
        s.push('\n');
        s
    }

    /// Parse and validate; the text must be exactly canonical.
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let w: Wire =
            serde_json::from_str(text).map_err(|e| format!("not a guard manifest: {e}"))?;
        let lists = w.files.is_some() || w.weakening_reasons.is_some();
        if w.format == FORMAT_V2 && lists {
            return Err(format!(
                "{FORMAT_V2} signs the change fingerprint, not files or weakening_reasons"
            ));
        }
        if w.format != FORMAT_V2 && (w.change.is_some() || w.waive.is_some()) {
            return Err(format!("only {FORMAT_V2} has change and waive"));
        }
        let m = Manifest {
            format: w.format,
            approval: w.approval,
            base: w.base,
            head: w.head,
            policy: w.policy,
            weakening: w.weakening,
            weakening_reasons: w.weakening_reasons.unwrap_or_default(),
            files: w.files.unwrap_or_default(),
            change: w.change,
            waive: w.waive,
            created: w.created,
            expires: w.expires,
            nonce: w.nonce,
        };
        m.validate()?;
        if m.to_canonical() != text {
            return Err("manifest is not in canonical form (re-run `flynn manifest`)".into());
        }
        Ok(m)
    }

    /// How many protected files the card covers.
    pub fn file_count(&self) -> usize {
        match &self.change {
            Some(c) => c.files as usize,
            None => self.files.len(),
        }
    }

    pub fn created_unix(&self) -> i64 {
        parse_utc(&self.created).unwrap_or(i64::MAX)
    }

    pub fn expires_unix(&self) -> i64 {
        parse_utc(&self.expires).unwrap_or(i64::MIN)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format != FORMAT && self.format != FORMAT_V2 {
            return Err(format!("manifest format must be {FORMAT} or {FORMAT_V2}"));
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
        if self.format == FORMAT_V2 {
            self.validate_v2()?;
        } else {
            self.validate_v1()?;
        }
        let (c, e) = (parse_utc(&self.created)?, parse_utc(&self.expires)?);
        if e <= c || e - c > MAX_TTL {
            return Err(format!(
                "expires must be after created and at most {} days later",
                MAX_TTL / 86_400
            ));
        }
        if self.waive.is_some() && e - c > WAIVER_MAX_TTL {
            return Err(format!(
                "a card that waives checks lives at most {} h",
                WAIVER_MAX_TTL / 3600
            ));
        }
        Ok(())
    }

    /// The `flynn-guard/1` rules: the file list and the weakening reasons.
    fn validate_v1(&self) -> Result<(), String> {
        if self.change.is_some() || self.waive.is_some() {
            return Err(format!("only {FORMAT_V2} has change and waive"));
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
        Ok(())
    }

    /// The `flynn-guard/2` rules: a fingerprint and no lists; zero files
    /// only on a waiver-only card (nothing protected changed: a guard
    /// approval, not weakening); `waive` names known waivable checks.
    fn validate_v2(&self) -> Result<(), String> {
        let Some(ch) = &self.change else {
            return Err(format!("{FORMAT_V2} needs a change fingerprint"));
        };
        if !self.files.is_empty() || !self.weakening_reasons.is_empty() {
            return Err(format!(
                "{FORMAT_V2} signs the change fingerprint, not files or weakening_reasons"
            ));
        }
        if !is_sha256_tag(&ch.fingerprint) {
            return Err("change.fingerprint must be sha256:<hex>".into());
        }
        if ch.files == 0
            && (self.waive.is_none() || self.weakening || self.approval != Approval::Guard)
        {
            return Err(
                "a card for no protected file must waive checks, be a guard approval and not weakening"
                    .into(),
            );
        }
        if let Some(w) = &self.waive {
            if !is_sha256_tag(&w.checks) {
                return Err("waive.checks must be sha256:<hex>".into());
            }
            crate::checks::check_waive_ids(&w.ids)?;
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

/// The longest lifetime of a card: [`WAIVER_MAX_TTL`] if it waives checks,
/// else [`MAX_TTL`].
pub fn max_ttl(waives: bool) -> i64 {
    if waives { WAIVER_MAX_TTL } else { MAX_TTL }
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
    if let Some(ch) = &m.change {
        eq("files", ch.files.to_string(), c.files.len().to_string());
        match fingerprint(c) {
            Ok(fp) if fp == ch.fingerprint => {}
            Ok(_) => v.push(
                "change fingerprint: a changed protected file, its mode or a weakening reason differs from the card"
                    .into(),
            ),
            Err(e) => v.push(format!("change fingerprint: {e}")),
        }
        return v;
    }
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
        // Row 5: everything else.
        for (old, new) in [
            (&b"a\nb\n"[..], &b"a\n"[..]),
            (b"a\n", b"x\na\n"),
            (b"a", b"ab\n"),
            (b"a\n", b"a\n"),
        ] {
            assert_eq!(
                weakening_rule(&m("locks/actions.lock"), g, Some((old, new))),
                5
            );
        }
        assert_eq!(
            weakening_rule(
                &ch(".github/workflows/new.yml", 'A', "000000", "100644"),
                g,
                None
            ),
            5
        );
        assert_eq!(
            weakening_rule(&ch("locks/new.lock", 'A', "000000", "100644"), g, None),
            5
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
            assert_eq!(weakening_rule(&m(p), g, Some(app)), 5, "{p}");
        }
        assert!(WEAKENING_RULES.iter().filter(|r| !r.1).count() == 2);
        assert!(!WEAKENING_RULES[4].1 && WEAKENING_RULES[5].1);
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

    fn table(edit: impl Fn(&mut crate::checks::Table)) -> Vec<u8> {
        let mut t = crate::checks::Table::initial();
        edit(&mut t);
        t.render().into_bytes()
    }

    #[test]
    fn checks_table_row() {
        use crate::checks::{PATH, State};
        let g = Approval::Guard;
        let m = ch(PATH, 'M', "100644", "100644");
        let base = table(|_| {});
        let enforce = table(|t| t.waivers = State::Enforce);
        let shadow = table(|t| t.states[0].1 = State::Shadow);
        // Shadow to enforce only: row 4, not weakening.
        assert_eq!(weakening_rule(&m, g, Some((&base, &enforce))), 4);
        assert_eq!(weakening_rule(&m, g, Some((&shadow, &base))), 4);
        // To shadow, unreadable, no blobs, added, mode change, MIRACLE.
        assert_eq!(weakening_rule(&m, g, Some((&base, &shadow))), 5);
        assert_eq!(weakening_rule(&m, g, Some((&base, b"x"))), 5);
        assert_eq!(weakening_rule(&m, g, None), 5);
        assert_eq!(
            weakening_rule(&ch(PATH, 'A', "000000", "100644"), g, Some((b"", &base))),
            5
        );
        assert_eq!(
            weakening_rule(
                &ch(PATH, 'M', "100644", "100755"),
                g,
                Some((&base, &enforce))
            ),
            1
        );
        assert_eq!(
            weakening_rule(&m, Approval::Miracle, Some((&base, &enforce))),
            0
        );
        // Another file with the same change is not this row.
        assert_eq!(
            weakening_rule(
                &ch("locks/other.toml", 'M', "100644", "100644"),
                g,
                Some((&base, &enforce))
            ),
            5
        );
        assert!(needs_blobs(&m));
        assert!(needs_blobs(&ch("locks/a.lock", 'M', "100644", "100644")));
        assert!(!needs_blobs(&ch(PATH, 'A', "000000", "100644")));
        assert!(!needs_blobs(&ch(
            "locks/other.toml",
            'M',
            "100644",
            "100644"
        )));
    }

    const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    fn computed(files: Vec<FileEntry>, reasons: &[&str]) -> Computed {
        Computed {
            base: "0".repeat(40),
            head: "1".repeat(40),
            approval: Approval::Guard,
            policy: sha256_tag(b"policy"),
            weakening: !reasons.is_empty(),
            weakening_reasons: reasons.iter().map(|r| r.to_string()).collect(),
            files,
        }
    }

    fn fe(path: &str, mode: &str, new: &str) -> FileEntry {
        FileEntry {
            path: path.into(),
            mode: mode.into(),
            new: new.into(),
        }
    }

    fn two() -> Computed {
        computed(
            vec![
                fe("locks/a.lock", "100644", &sha256_tag(b"a")),
                fe("tools/x", NULL_MODE, DELETED),
            ],
            &["tools/x: deleted"],
        )
    }

    fn waive(ids: &[&str]) -> Waive {
        Waive {
            checks: sha256_tag(b"checks"),
            ids: ids.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn fingerprint_binds_files_and_reasons_exactly() {
        let a = sha256_tag(b"a");
        let want = format!(
            "flynn-guard/2 change\nfiles 2\nreasons 1\n100644 {a} locks/a.lock\n000000 deleted tools/x\nweakening tools/x: deleted\n"
        );
        assert_eq!(fingerprint(&two()).unwrap(), sha256_tag(want.as_bytes()));
        assert_eq!(
            fingerprint(&computed(vec![], &[])).unwrap(),
            sha256_tag(b"flynn-guard/2 change\nfiles 0\nreasons 0\n")
        );
        let fp = fingerprint(&two()).unwrap();
        let changed = |f: &dyn Fn(&mut Computed)| {
            let mut c = two();
            f(&mut c);
            fingerprint(&c).unwrap()
        };
        assert_ne!(changed(&|c| c.files[0].mode = "100755".into()), fp);
        assert_ne!(changed(&|c| c.files[0].new = sha256_tag(b"b")), fp);
        assert_ne!(changed(&|c| c.files[0].path = "locks/b.lock".into()), fp);
        assert_ne!(changed(&|c| c.weakening_reasons[0] = "other".into()), fp);
        assert_ne!(changed(&|c| c.weakening_reasons.clear()), fp);
        assert_ne!(
            changed(&|c| {
                c.files.pop();
            }),
            fp
        );
        // Approval, base, head and policy are fields of their own.
        assert_eq!(changed(&|c| c.head = "2".repeat(40)), fp);
        // No line break or control character can enter a line.
        for bad in [("a\nb", 0), ("x\u{7f}", 1), ("1\n", 2)] {
            let mut c = two();
            match bad.1 {
                0 => c.files[0].path = bad.0.into(),
                1 => c.files[0].new = bad.0.into(),
                _ => c.files[0].mode = bad.0.into(),
            }
            assert!(fingerprint(&c).unwrap_err().starts_with("bad file entry"));
        }
        let mut c = two();
        c.weakening_reasons[0] = "\u{1b}[2J".into();
        assert_eq!(
            fingerprint(&c).unwrap_err(),
            "a weakening reason is not printable ASCII"
        );
        assert!(printable(" ~") && !printable("\u{1f}") && !printable("é"));
    }

    #[test]
    fn v2_text_is_exact_and_round_trips() {
        let c = two();
        let fp = fingerprint(&c).unwrap();
        let m = Manifest::new_v2(
            c,
            Some(waive(&["tests", "zoo-diff"])),
            T0,
            3600,
            NONCE.into(),
        )
        .unwrap();
        let text = m.to_canonical();
        let want = format!(
            "{{\n  \"format\": \"flynn-guard/2\",\n  \"approval\": \"guard\",\n  \"base\": \"{b}\",\n  \"head\": \"{h}\",\n  \"policy\": \"{p}\",\n  \"weakening\": true,\n  \"change\": {{\n    \"files\": 2,\n    \"fingerprint\": \"{fp}\"\n  }},\n  \"waive\": {{\n    \"checks\": \"{k}\",\n    \"ids\": [\n      \"tests\",\n      \"zoo-diff\"\n    ]\n  }},\n  \"created\": \"2026-12-01T10:00:00Z\",\n  \"expires\": \"2026-12-01T11:00:00Z\",\n  \"nonce\": \"{NONCE}\"\n}}\n",
            b = "0".repeat(40),
            h = "1".repeat(40),
            p = sha256_tag(b"policy"),
            k = sha256_tag(b"checks"),
        );
        assert_eq!(text, want);
        assert_eq!(Manifest::parse(&text).unwrap(), m);
        assert_eq!(m.file_count(), 2);
        assert!(m.files.is_empty() && m.weakening_reasons.is_empty());
        // Without a waiver: no waive key, and the plain lifetime.
        let plain = Manifest::new_v2(two(), None, T0, MAX_TTL, NONCE.into()).unwrap();
        let t = plain.to_canonical();
        assert!(!t.contains("waive") && t.contains("\"change\""));
        assert_eq!(Manifest::parse(&t).unwrap(), plain);
        // /1 stays /1, and counts its list.
        let v1 = Manifest::new(two(), T0, 3600, NONCE.into()).unwrap();
        assert_eq!(v1.file_count(), 2);
        assert!(
            v1.to_canonical().contains("\"files\": [") && !v1.to_canonical().contains("change")
        );
    }

    #[test]
    fn lifetimes() {
        assert_eq!((max_ttl(true), max_ttl(false)), (72 * 3600, 7 * 86_400));
        assert_eq!(WAIVER_DEFAULT_TTL, 24 * 3600);
        let w = || Some(waive(&["tests"]));
        assert!(Manifest::new_v2(two(), w(), T0, WAIVER_MAX_TTL, NONCE.into()).is_ok());
        assert_eq!(
            Manifest::new_v2(two(), w(), T0, WAIVER_MAX_TTL + 1, NONCE.into()).unwrap_err(),
            "expiry must be between 1 s and 259200 s"
        );
        assert!(Manifest::new_v2(two(), w(), T0, 0, NONCE.into()).is_err());
        assert!(Manifest::new_v2(two(), None, T0, MAX_TTL, NONCE.into()).is_ok());
        assert!(Manifest::new_v2(two(), None, T0, MAX_TTL + 1, NONCE.into()).is_err());
        // validate: a waiver text that claims a longer life is refused.
        let mut m = Manifest::new_v2(two(), w(), T0, 3600, NONCE.into()).unwrap();
        m.expires = format_utc(T0 + WAIVER_MAX_TTL + 1);
        assert_eq!(
            m.validate().unwrap_err(),
            "a card that waives checks lives at most 72 h"
        );
        m.expires = format_utc(T0 + WAIVER_MAX_TTL);
        assert!(m.validate().is_ok());
        m.expires = format_utc(T0 + MAX_TTL + 1);
        assert!(m.validate().unwrap_err().contains("at most 7 days later"));
    }

    #[test]
    fn v2_validation() {
        let ok =
            || Manifest::new_v2(two(), Some(waive(&["tests"])), T0, 3600, NONCE.into()).unwrap();
        let err = |f: &dyn Fn(&mut Manifest)| {
            let mut m = ok();
            f(&mut m);
            m.validate().unwrap_err()
        };
        assert!(ok().validate().is_ok());
        assert_eq!(
            err(&|m| m.change = None),
            "flynn-guard/2 needs a change fingerprint"
        );
        let lists = "flynn-guard/2 signs the change fingerprint, not files or weakening_reasons";
        assert_eq!(err(&|m| m.files = two().files), lists);
        assert_eq!(err(&|m| m.weakening_reasons = vec!["r".into()]), lists);
        assert_eq!(
            err(&|m| m.change.as_mut().unwrap().fingerprint = "sha256:x".into()),
            "change.fingerprint must be sha256:<hex>"
        );
        assert_eq!(
            err(&|m| m.waive.as_mut().unwrap().checks = "x".into()),
            "waive.checks must be sha256:<hex>"
        );
        assert_eq!(
            err(&|m| m.waive.as_mut().unwrap().ids = vec!["privacy".into()]),
            "waive.ids: privacy is never waivable"
        );
        assert_eq!(
            err(&|m| m.format = "flynn-guard/3".into()),
            "manifest format must be flynn-guard/1 or flynn-guard/2"
        );
        // Zero files: only a waiver card, a guard approval, not weakening.
        let zero = |f: &dyn Fn(&mut Manifest)| {
            let mut m = Manifest::new_v2(
                computed(vec![], &[]),
                Some(waive(&["zoo-diff"])),
                T0,
                3600,
                NONCE.into(),
            )
            .unwrap();
            f(&mut m);
            m.validate()
        };
        assert!(zero(&|_| {}).is_ok());
        let msg =
            "a card for no protected file must waive checks, be a guard approval and not weakening";
        assert_eq!(zero(&|m| m.waive = None).unwrap_err(), msg);
        assert_eq!(zero(&|m| m.weakening = true).unwrap_err(), msg);
        assert_eq!(zero(&|m| m.approval = Approval::Miracle).unwrap_err(), msg);
        assert!(Manifest::new_v2(computed(vec![], &[]), None, T0, 3600, NONCE.into()).is_err());
        // A /1 manifest may carry neither change nor waive.
        let mut v1 = Manifest::new(two(), T0, 3600, NONCE.into()).unwrap();
        v1.waive = Some(waive(&["tests"]));
        assert_eq!(
            v1.validate().unwrap_err(),
            "only flynn-guard/2 has change and waive"
        );
        v1.waive = None;
        v1.change = ok().change;
        assert_eq!(
            v1.validate().unwrap_err(),
            "only flynn-guard/2 has change and waive"
        );
    }

    #[test]
    fn parse_refuses_mixed_shapes() {
        let v2 = Manifest::new_v2(two(), None, T0, 3600, NONCE.into())
            .unwrap()
            .to_canonical();
        let with_files = v2.replacen("  \"change\"", "  \"files\": [],\n  \"change\"", 1);
        assert_eq!(
            Manifest::parse(&with_files).unwrap_err(),
            "flynn-guard/2 signs the change fingerprint, not files or weakening_reasons"
        );
        let with_reasons = v2.replacen(
            "  \"change\"",
            "  \"weakening_reasons\": [],\n  \"change\"",
            1,
        );
        assert!(
            Manifest::parse(&with_reasons)
                .unwrap_err()
                .contains("not files or weakening_reasons")
        );
        let v1 = Manifest::new(two(), T0, 3600, NONCE.into())
            .unwrap()
            .to_canonical();
        let fp = fingerprint(&two()).unwrap();
        let with_change = v1.replacen(
            "  \"created\"",
            &format!("  \"change\": {{\"files\": 2, \"fingerprint\": \"{fp}\"}},\n  \"created\""),
            1,
        );
        assert_eq!(
            Manifest::parse(&with_change).unwrap_err(),
            "only flynn-guard/2 has change and waive"
        );
        let with_waive = v1.replacen(
            "  \"created\"",
            &format!("  \"waive\": {{\"checks\": \"{fp}\", \"ids\": [\"tests\"]}},\n  \"created\""),
            1,
        );
        assert_eq!(
            Manifest::parse(&with_waive).unwrap_err(),
            "only flynn-guard/2 has change and waive"
        );
        // A /2 text with the change field null, or a /1 text missing its
        // reasons list, is not canonical or not valid.
        let fp2 = fingerprint(&two()).unwrap();
        let null_change = v2.replacen(
            &format!("{{\n    \"files\": 2,\n    \"fingerprint\": \"{fp2}\"\n  }}"),
            "null",
            1,
        );
        assert_eq!(
            Manifest::parse(&null_change).unwrap_err(),
            "flynn-guard/2 needs a change fingerprint"
        );
        let no_reasons = v1.replacen(
            "  \"weakening_reasons\": [\n    \"tools/x: deleted\"\n  ],\n",
            "",
            1,
        );
        assert!(Manifest::parse(&no_reasons).is_err());
        assert!(
            Manifest::parse(&v2.replacen("\"files\": 2", "\"files\": 2, \"x\": 1", 1)).is_err()
        );
    }

    #[test]
    fn mismatches_for_a_fingerprint_card() {
        let m = Manifest::new_v2(two(), None, T0, 3600, NONCE.into()).unwrap();
        assert!(mismatches(&m, &two()).is_empty());
        let mut c = two();
        c.files[0].new = sha256_tag(b"other");
        assert_eq!(
            mismatches(&m, &c),
            vec![
                "change fingerprint: a changed protected file, its mode or a weakening reason differs from the card"
            ]
        );
        let mut c = two();
        c.files.pop();
        c.weakening_reasons.clear();
        c.weakening = false;
        let v = mismatches(&m, &c);
        assert_eq!(v[0], "weakening: card has true, repo has false");
        assert_eq!(v[1], "files: card has 2, repo has 1");
        assert!(v[2].starts_with("change fingerprint: a changed"));
        assert_eq!(v.len(), 3);
        let mut c = two();
        c.files[0].path = "bad\npath".into();
        assert_eq!(
            mismatches(&m, &c),
            vec!["change fingerprint: bad file entry for \"bad\\npath\"".to_string()]
        );
        // /1 still compares file by file and the reasons as text.
        let v1 = Manifest::new(two(), T0, 3600, NONCE.into()).unwrap();
        let mut c = two();
        c.weakening_reasons[0] = "x".into();
        assert_eq!(
            mismatches(&v1, &c),
            vec!["weakening_reasons: card has tools/x: deleted, repo has x".to_string()]
        );
    }
}

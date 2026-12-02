//! Orchestration: scanning blobs, new git objects, trees, commit metadata and free text.
//!
//! Every text is scanned as written, after normalisation (`text::fold`), after each
//! decoding found in it (`text::decode_views`), and with line breaks joined. Diff mode
//! scans every object the range adds, whole (WP-3, J-03/J-04).

use crate::allow::Config;
use crate::git;
use crate::image;
use crate::matchers::{CANARY_FILE, Matchers};
use crate::text::{self, Blob, View};
use crate::{Finding, ids, line_sha256, rules};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

pub struct Scanner {
    pub cfg: Config,
    pub matchers: Matchers,
    findings: Vec<Finding>,
    warnings: Vec<Finding>,
    /// sha256 of images.txt pins that matched a blob.
    used_images: HashSet<String>,
    used_commit_exceptions: HashSet<String>,
    /// Set by a `meta --commits` run over a bare revision (every reachable commit).
    full_history: bool,
}

/// Stand-in label when a finding is about a path's own text: the path may itself be the leak.
const PATH_LABEL: &str = "<path-name>";

/// How many decodings deep a value may hide (base64 of hex of text = 2).
const MAX_DEPTH: usize = 2;

/// Commits whose committer time is at or after this instant must carry a +0000
/// offset (agents commit with `TZ=UTC` from stage 1). Older history only warns
/// (PG-12: 38 of 40 commits on main and the stage-1 bundle carry -0700).
/// 2026-12-03T00:00:00Z.
pub const UTC_REQUIRED_FROM: i64 = 1_796_256_000;

/// One hit before it becomes a finding.
struct H {
    rule: &'static str,
    channel: Option<String>,
    detail: Option<&'static str>,
}

impl H {
    fn of(rule: &'static str) -> H {
        H {
            rule,
            channel: None,
            detail: None,
        }
    }
}

impl Scanner {
    pub fn new(cfg: Config, matchers: Matchers) -> Scanner {
        Scanner {
            cfg,
            matchers,
            findings: Vec::new(),
            warnings: Vec::new(),
            used_images: HashSet::new(),
            used_commit_exceptions: HashSet::new(),
            full_history: false,
        }
    }

    fn push(&mut self, label: &str, line: usize, hash_of: &str, h: H) {
        let mut f = Finding::new(label, line, h.rule);
        f.channel = h.channel;
        f.detail = h.detail.map(str::to_string);
        f.line_hash = Some(line_sha256(hash_of));
        self.findings.push(f);
    }

    /// An image (or other container) found inside a text after decoding.
    fn embedded(&mut self, b: &[u8]) -> Vec<H> {
        match image::sniff(b, "") {
            Some(kind) => {
                let h = crate::bytes_sha256(b);
                if self.cfg.images.iter().any(|p| p.sha256 == h) {
                    self.used_images.insert(h);
                    image::check(b, kind).into_iter().map(H::of).collect()
                } else {
                    vec![H {
                        rule: ids::IMAGE_NOT_ALLOWED,
                        channel: None,
                        detail: Some(
                            "image embedded in text (decoded); not pinned in privacy/images.txt",
                        ),
                    }]
                }
            }
            None => vec![H {
                rule: ids::BINARY_NOT_ALLOWED,
                channel: None,
                detail: Some("archive or media container embedded in text (decoded)"),
            }],
        }
    }

    /// Every hit on one line: as written, normalised, and decoded (recursively).
    fn line_hits(
        &mut self,
        line: &str,
        skip_canaries: bool,
        structural: bool,
        depth: usize,
    ) -> Vec<H> {
        let mut out: Vec<H> = Vec::new();
        let folded = text::fold(line);
        let mut views = vec![line];
        if folded != line {
            views.push(&folded);
        }
        for v in views {
            if structural {
                out.extend(rules::scan_line(v).into_iter().map(H::of));
            }
            for h in self.matchers.check_line(v, skip_canaries) {
                out.push(H {
                    rule: h.rule,
                    channel: h.channel,
                    detail: None,
                });
            }
        }
        if structural && depth < MAX_DEPTH {
            for v in text::decode_views(&folded) {
                match v {
                    View::Text(t) => out.extend(self.line_hits(&t, skip_canaries, true, depth + 1)),
                    View::Binary(b) => out.extend(self.embedded(&b)),
                }
            }
        }
        let mut seen = BTreeSet::new();
        out.retain(|h| seen.insert((h.rule, h.channel.clone())));
        out
    }

    /// Scan a text (1-based lines): each line, wrapped base64 blocks, and the
    /// joined-lines pass for values broken over two lines.
    pub fn scan_text(&mut self, label: &str, body: &str, skip_canaries: bool, structural: bool) {
        let lines: Vec<&str> = body.lines().collect();
        let mut per_line: Vec<HashSet<(&'static str, Option<String>)>> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let hits = self.line_hits(line, skip_canaries, structural, 0);
            per_line.push(hits.iter().map(|h| (h.rule, h.channel.clone())).collect());
            for h in hits {
                self.push(label, i + 1, line, h);
            }
        }
        if !structural {
            for (n, h) in self.matchers.check_joined(&text::fold(body), skip_canaries) {
                let l = lines.get(n - 1).copied().unwrap_or("");
                self.push(
                    label,
                    n,
                    l,
                    H {
                        rule: h.rule,
                        channel: h.channel,
                        detail: None,
                    },
                );
            }
            return;
        }
        // Wrapped base64 (MIME, PEM-like blocks): decode each run of base64-only lines.
        let mut i = 0;
        while i < lines.len() {
            let mut run = String::new();
            let mut j = i;
            while let Some(t) = lines.get(j).and_then(|l| text::base64_line(l, j == i)) {
                run.push_str(t);
                j += 1;
                if lines[j - 1].trim_end().ends_with('=') {
                    break; // padding ends a block
                }
            }
            if j > i + 1 {
                let mut hits = Vec::new();
                if let Some(b) = text::base64_decode(run.as_bytes()) {
                    if let Some(t) = text::texty(&b) {
                        hits.extend(self.line_hits(&t.replace('\n', " "), skip_canaries, true, 1));
                    } else if b.len() >= text::MIN_EMBEDDED
                        && (image::sniff(&b, "").is_some() || text::container_magic(&b))
                    {
                        hits.extend(self.embedded(&b));
                    }
                }
                for h in hits {
                    self.push(label, i + 1, lines[i], h);
                }
            }
            i = j.max(i + 1);
        }
        // Joined lines: literal matchers over the whole text's alphanumerics, and the
        // structural rules over each adjacent pair (only hits neither line has alone).
        for (n, h) in self.matchers.check_joined(&text::fold(body), skip_canaries) {
            let l = lines.get(n - 1).copied().unwrap_or("");
            self.push(
                label,
                n,
                l,
                H {
                    rule: h.rule,
                    channel: h.channel,
                    detail: None,
                },
            );
        }
        for i in 0..lines.len().saturating_sub(1) {
            let (a, b) = (text::fold(lines[i]), text::fold(lines[i + 1]));
            let (a, b) = (a.trim_end(), b.trim_start());
            if a.is_empty() || b.is_empty() {
                continue;
            }
            let mut new: Vec<H> = Vec::new();
            for joined in [format!("{a}{b}"), format!("{a} {b}")] {
                for r in rules::scan_line(&joined) {
                    let k = (r, None);
                    if !per_line[i].contains(&k) && !per_line[i + 1].contains(&k) {
                        new.push(H::of(r));
                    }
                }
            }
            let mut seen = BTreeSet::new();
            new.retain(|h| seen.insert(h.rule));
            for h in new {
                self.push(label, i + 1, lines[i], h);
            }
        }
    }

    /// A path's own text (a file named after an identifier is a leak too).
    pub fn scan_path(&mut self, path: &str) {
        for h in self.line_hits(path, false, true, MAX_DEPTH) {
            self.push(PATH_LABEL, 0, path, h);
        }
    }

    /// Scan one file's bytes, whole.
    pub fn scan_blob(&mut self, path: &str, bytes: &[u8]) {
        self.scan_path(path);
        let skip_canaries = path == CANARY_FILE;
        let lossy = String::from_utf8_lossy(bytes).into_owned();
        if let Some(kind) = image::sniff(bytes, path) {
            let h = crate::bytes_sha256(bytes);
            if self.cfg.images.iter().any(|p| p.sha256 == h) {
                self.used_images.insert(h);
                for r in image::check(bytes, kind) {
                    self.findings.push(Finding::new(path, 0, r));
                }
            } else {
                let mut f = Finding::new(path, 0, ids::IMAGE_NOT_ALLOWED);
                f.detail = Some("image not pinned by sha256 in privacy/images.txt".into());
                self.findings.push(f);
            }
            // Text embedded in the image (comments, XMP) still goes through the literal matchers.
            self.scan_text(path, &lossy, skip_canaries, false);
            return;
        }
        match text::decode_blob(bytes) {
            Blob::Utf8(t) => {
                if path.ends_with(".rs") && bytes.contains(&0) {
                    let mut f = Finding::new(path, 0, ids::NUL_IN_SOURCE);
                    f.detail =
                        Some("NUL byte in Rust source (makes git treat it as binary)".into());
                    self.findings.push(f);
                }
                self.scan_text(path, &t, skip_canaries, true);
            }
            Blob::Wide { text, raw } => {
                self.scan_text(path, &text, skip_canaries, true);
                if let Some(r) = raw {
                    self.scan_text(path, &r, skip_canaries, true);
                }
            }
            Blob::Undecodable => {
                let mut f = Finding::new(path, 0, ids::BINARY_NOT_ALLOWED);
                f.detail = Some(
                    "not UTF-8/16/32 text and not a pinned image: non-text blobs are denied".into(),
                );
                self.findings.push(f);
                self.scan_text(path, &lossy, skip_canaries, false);
            }
        }
    }

    pub fn scan_tree(&mut self, repo: &Path) -> Result<(), String> {
        for p in git::list_tree(repo)? {
            let full = repo.join(&p);
            let Ok(md) = std::fs::symlink_metadata(&full) else {
                continue; // deleted in the working tree
            };
            if md.file_type().is_symlink() {
                // The link's target text is what git stores; never follow it.
                let t =
                    std::fs::read_link(&full).map_err(|e| format!("cannot read link {p}: {e}"))?;
                self.scan_blob(&p, t.as_os_str().as_encoded_bytes());
            } else if md.is_file() {
                let bytes = std::fs::read(&full).map_err(|e| format!("cannot read {p}: {e}"))?;
                self.scan_blob(&p, &bytes);
            }
            // Directories (submodules) are skipped: gitlinks are the guard's job.
        }
        Ok(())
    }

    /// Every object the range adds (`rev-list --objects`): blobs whole, tree entry
    /// names, raw commit and tag objects. Intermediate commits, type changes and
    /// binary-looking files all land in public history, so all are scanned.
    pub fn scan_diff(&mut self, repo: &Path, range: &str) -> Result<(), String> {
        let objs = git::new_objects(repo, range)?;
        let oids: Vec<&str> = objs.iter().map(|(o, _)| o.as_str()).collect();
        let data = git::cat_batch(repo, &oids)?;
        for ((oid, name), (kind, bytes)) in objs.iter().zip(data) {
            let short = &oid[..oid.len().min(12)];
            match kind.as_str() {
                "blob" => {
                    let label = if name.is_empty() {
                        format!("blob:{short}")
                    } else {
                        name.clone()
                    };
                    self.scan_blob(&label, &bytes);
                }
                "tree" => {
                    for entry in git::tree_entry_names(&bytes, oid.len() / 2)? {
                        let full = if name.is_empty() {
                            entry
                        } else {
                            format!("{name}/{entry}")
                        };
                        self.scan_path(&full);
                    }
                }
                "commit" | "tag" => {
                    let label = format!("{kind}:{short}");
                    self.scan_text(&label, &String::from_utf8_lossy(&bytes), false, true);
                }
                other => return Err(format!("unexpected object type {other}")),
            }
        }
        Ok(())
    }

    /// Commit metadata. A range without `..` is a full-history run: then
    /// commit exceptions that match nothing are findings too, and time-zone
    /// offsets only warn.
    pub fn scan_commits(&mut self, repo: &Path, range: &str) -> Result<(), String> {
        self.full_history = !range.contains("..");
        for c in git::log_commits(repo, range)? {
            let label = format!("commit:{}", &c.sha[..c.sha.len().min(12)]);
            // Exact-sha historical exceptions skip only the identity check.
            let excepted = self.cfg.commit_exceptions.iter().any(|e| e.sha == c.sha);
            if excepted {
                self.used_commit_exceptions.insert(c.sha.clone());
            }
            if !excepted && !self.cfg.identity_ok(&c.author_name, &c.author_email) {
                let mut f = Finding::new(&label, 0, ids::META_AUTHOR);
                f.detail = Some("author name+email not in privacy/identities.txt".into());
                self.findings.push(f);
            }
            if !excepted && !self.cfg.identity_ok(&c.committer_name, &c.committer_email) {
                let mut f = Finding::new(&label, 0, ids::META_COMMITTER);
                f.detail = Some("committer name+email not in privacy/identities.txt".into());
                self.findings.push(f);
            }
            if !utc(&c.author_tz) || !utc(&c.committer_tz) {
                let mut f = Finding::new(&label, 0, ids::META_TIMEZONE);
                f.detail = Some(
                    "author or committer time-zone offset is not +0000 (commit with TZ=UTC)".into(),
                );
                if self.full_history || c.committer_time < UTC_REQUIRED_FROM {
                    self.warnings.push(f);
                } else {
                    self.findings.push(f);
                }
            }
            // Identity strings are also literal-matched (private ids, canaries).
            let ident = format!(
                "{} {} {} {}",
                c.author_name, c.author_email, c.committer_name, c.committer_email
            );
            for h in self.matchers.check_line(&text::fold(&ident), false) {
                let mut f = Finding::new(&label, 0, h.rule);
                f.channel = h.channel;
                self.findings.push(f);
            }
            self.scan_text(&label, &c.message, false, true);
        }
        Ok(())
    }

    /// Free text such as a PR title, body and branch name.
    pub fn scan_stdin_text(&mut self, text: &str) {
        self.scan_text("<stdin>", text, false, true);
    }

    /// Apply allow.toml; with `check_unused` (whole-tree runs) stale entries and image pins
    /// fail. Returns (findings, warnings).
    pub fn finish(mut self, check_unused: bool) -> (Vec<Finding>, Vec<Finding>) {
        let (mut kept, used) =
            crate::allow::apply_allow(std::mem::take(&mut self.findings), &self.cfg.allow);
        if check_unused {
            kept.extend(crate::allow::unused_findings(&self.cfg.allow, &used));
            for p in &self.cfg.images {
                if !self.used_images.contains(&p.sha256) {
                    let mut f = Finding::new("privacy/images.txt", p.line, ids::IMAGES_UNUSED);
                    f.detail = Some("pinned image not found in the tree".into());
                    kept.push(f);
                }
            }
        }
        if self.full_history {
            kept.extend(crate::allow::unused_commit_exceptions(
                &self.cfg.commit_exceptions,
                &self.used_commit_exceptions,
            ));
        }
        let order = |a: &Finding, b: &Finding| {
            (&a.path, a.line, a.rule, &a.channel).cmp(&(&b.path, b.line, b.rule, &b.channel))
        };
        let same = |a: &mut Finding, b: &mut Finding| {
            (&a.path, a.line, a.rule, &a.channel) == (&b.path, b.line, b.rule, &b.channel)
        };
        kept.sort_by(order);
        kept.dedup_by(same);
        let mut warnings = self.warnings;
        warnings.sort_by(order);
        warnings.dedup_by(same);
        (kept, warnings)
    }
}

/// `+0000` (or git's `-0000` for "unknown, UTC").
fn utc(tz: &str) -> bool {
    tz == "+0000" || tz == "-0000"
}

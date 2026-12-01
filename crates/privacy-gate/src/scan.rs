//! Orchestration: scanning blobs, diffs, trees, commit metadata and free text.

use crate::allow::{self, Config};
use crate::git;
use crate::image;
use crate::matchers::{CANARY_FILE, Matchers};
use crate::{Finding, ids, rules};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

pub struct Scanner {
    pub cfg: Config,
    pub matchers: Matchers,
    findings: Vec<Finding>,
    used_images: HashSet<String>,
    used_commit_exceptions: HashSet<String>,
    /// Set by a `meta --commits` run over a bare revision (every reachable commit).
    full_history: bool,
}

/// Stand-in label when a finding is about a path's own text: the path may itself be the leak.
const PATH_LABEL: &str = "<path-name>";

impl Scanner {
    pub fn new(cfg: Config, matchers: Matchers) -> Scanner {
        Scanner {
            cfg,
            matchers,
            findings: Vec::new(),
            used_images: HashSet::new(),
            used_commit_exceptions: HashSet::new(),
            full_history: false,
        }
    }

    fn push_hits(
        &mut self,
        path: &str,
        line: usize,
        text: &str,
        skip_canaries: bool,
        structural: bool,
    ) {
        if structural {
            for r in rules::scan_line(text) {
                self.findings.push(Finding::new(path, line, r));
            }
        }
        for h in self.matchers.check_line(text, skip_canaries) {
            let mut f = Finding::new(path, line, h.rule);
            f.channel = h.channel;
            self.findings.push(f);
        }
    }

    /// Scan text lines (1-based numbering), optionally restricted to some lines.
    pub fn scan_text(
        &mut self,
        label: &str,
        text: &str,
        only: Option<&BTreeSet<usize>>,
        skip_canaries: bool,
        structural: bool,
    ) {
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if only.is_some_and(|s| !s.contains(&n)) {
                continue;
            }
            self.push_hits(label, n, line, skip_canaries, structural);
        }
    }

    /// Scan one file's bytes. `only` limits text findings to those lines (diff mode).
    pub fn scan_blob(&mut self, path: &str, bytes: &[u8], only: Option<&BTreeSet<usize>>) {
        // The path text itself (a file named after an identifier is a leak too).
        for h in self.matchers.check_line(path, false) {
            let mut f = Finding::new(PATH_LABEL, 0, h.rule);
            f.channel = h.channel;
            self.findings.push(f);
        }
        let skip_canaries = path == CANARY_FILE;
        let binary = bytes.iter().take(8192).any(|&b| b == 0);
        let text = String::from_utf8_lossy(bytes);
        if let Some(kind) = image::sniff(bytes, path) {
            if self.cfg.images.iter().any(|(p, _)| p == path) {
                self.used_images.insert(path.to_string());
                for r in image::check(bytes, kind) {
                    self.findings.push(Finding::new(path, 0, r));
                }
            } else {
                let mut f = Finding::new(path, 0, ids::IMAGE_NOT_ALLOWED);
                f.detail = Some("binary image not listed in privacy/images.txt".into());
                self.findings.push(f);
            }
            // Text embedded in the image (comments, XMP) still goes through the literal matchers.
            self.scan_text(path, &text, None, skip_canaries, false);
        } else {
            self.scan_text(path, &text, only, skip_canaries, !binary);
        }
    }

    pub fn scan_tree(&mut self, repo: &Path) -> Result<(), String> {
        for p in git::list_tree(repo)? {
            let full = repo.join(&p);
            if !full.is_file() {
                continue; // deleted in the working tree, or a submodule/directory entry
            }
            let bytes = std::fs::read(&full).map_err(|e| format!("cannot read {p}: {e}"))?;
            self.scan_blob(&p, &bytes, None);
        }
        Ok(())
    }

    pub fn scan_diff(&mut self, repo: &Path, range: &str) -> Result<(), String> {
        let head = git::range_head(range).to_string();
        for p in git::diff_files(repo, range)? {
            let bytes = match git::read_blob(repo, &head, &p) {
                Ok(b) => b,
                Err(e) => return Err(format!("cannot read {p} at {head}: {e}")),
            };
            let lines = git::added_lines(repo, range, &p)?;
            self.scan_blob(&p, &bytes, Some(&lines));
        }
        Ok(())
    }

    /// Commit metadata. A range without `..` is a full-history run: then
    /// commit exceptions that match nothing are findings too.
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
            // Identity strings are also literal-matched (private ids, canaries).
            let ident = format!(
                "{} {} {} {}",
                c.author_name, c.author_email, c.committer_name, c.committer_email
            );
            for h in self.matchers.check_line(&ident, false) {
                let mut f = Finding::new(&label, 0, h.rule);
                f.channel = h.channel;
                self.findings.push(f);
            }
            self.scan_text(&label, &c.message, None, false, true);
        }
        Ok(())
    }

    /// Free text such as a PR title/body.
    pub fn scan_stdin_text(&mut self, text: &str) {
        self.scan_text("<stdin>", text, None, false, true);
    }

    /// Apply allow.toml; with `check_unused` (whole-tree runs) stale entries and image entries fail.
    pub fn finish(mut self, check_unused: bool) -> Vec<Finding> {
        let (mut kept, used) =
            allow::apply_allow(std::mem::take(&mut self.findings), &self.cfg.allow);
        if check_unused {
            kept.extend(allow::unused_findings(&self.cfg.allow, &used));
            for (p, line) in &self.cfg.images {
                if !self.used_images.contains(p) {
                    let mut f = Finding::new("privacy/images.txt", *line, ids::IMAGES_UNUSED);
                    f.detail = Some("listed image not found in the tree".into());
                    kept.push(f);
                }
            }
        }
        if self.full_history {
            kept.extend(allow::unused_commit_exceptions(
                &self.cfg.commit_exceptions,
                &self.used_commit_exceptions,
            ));
        }
        kept.sort_by(|a, b| (&a.path, a.line, a.rule).cmp(&(&b.path, b.line, b.rule)));
        kept.dedup();
        kept
    }
}

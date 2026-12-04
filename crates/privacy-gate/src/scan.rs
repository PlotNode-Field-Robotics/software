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
    /// Review-final F8: decode work per scanned unit ([`WORK_BUDGET`]) and
    /// per scan ([`TOTAL_WORK_BUDGET`]).
    pub budget: usize,
    pub total_budget: usize,
    work: usize,
    total_work: usize,
    work_label: String,
    over_budget: bool,
    budget_reported: bool,
}

/// Stand-in label when a finding is about a path's own text: the path may itself be the leak.
const PATH_LABEL: &str = "<path-name>";

/// How many decodings deep a value may hide (base64 of hex of text = 2).
const MAX_DEPTH: usize = 2;

/// Review-final F8: decode work one file, object or text may cost (bytes of
/// lines decoded and views made, across every line). The largest file in
/// the tree needs under 1 MiB; one 250 KiB line built to make hundreds of
/// nested views needs over 20 MiB and runs out, and the scan fails closed
/// (`scan-budget`) instead of spending time without bound.
pub const WORK_BUDGET: usize = 16 * 1024 * 1024;
/// Review-final F8: decode work one whole scan may cost, so many files just
/// under [`WORK_BUDGET`] cannot hang the courier either.
pub const TOTAL_WORK_BUDGET: usize = 2 * 1024 * 1024 * 1024;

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
    /// sha256 of each matched value (emails only), for allow entries bound to values.
    values: Vec<String>,
}

impl H {
    fn of(rule: &'static str) -> H {
        H {
            rule,
            channel: None,
            detail: None,
            values: Vec::new(),
        }
    }

    fn lit(h: crate::matchers::Hit) -> H {
        H {
            rule: h.rule,
            channel: h.channel,
            detail: None,
            values: Vec::new(),
        }
    }
}

/// Structural hits on one view of a line, with value hashes for emails.
fn shape_hits(v: &str) -> Vec<H> {
    rules::scan_line(v)
        .into_iter()
        .map(|r| {
            let mut h = H::of(r);
            if r == ids::EMAIL {
                h.values = rules::email_values(v)
                    .iter()
                    .map(|e| line_sha256(e))
                    .collect();
            }
            h
        })
        .collect()
}

/// Merge hits with the same rule and channel (their value hashes are pooled).
fn dedup(hits: Vec<H>) -> Vec<H> {
    let mut out: Vec<H> = Vec::new();
    for h in hits {
        match out
            .iter_mut()
            .find(|o| o.rule == h.rule && o.channel == h.channel)
        {
            Some(o) => {
                for v in h.values {
                    if !o.values.contains(&v) {
                        o.values.push(v);
                    }
                }
            }
            None => out.push(h),
        }
    }
    out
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
            budget: WORK_BUDGET,
            total_budget: TOTAL_WORK_BUDGET,
            work: 0,
            total_work: 0,
            work_label: String::new(),
            over_budget: false,
            budget_reported: false,
        }
    }

    /// Spend decode work on the current unit; false once it is over budget.
    fn charge(&mut self, n: usize) -> bool {
        self.work = self.work.saturating_add(n);
        self.total_work = self.total_work.saturating_add(n);
        if self.work > self.budget || self.total_work > self.total_budget {
            self.over_budget = true;
        }
        !self.over_budget
    }

    /// Work left in the current unit and the whole scan.
    fn work_left(&self) -> usize {
        self.budget
            .saturating_sub(self.work)
            .min(self.total_budget.saturating_sub(self.total_work))
    }

    /// Start a new unit of the work budget (a blob, an object, a text).
    fn begin_unit(&mut self, label: &str) {
        self.work_label = label.to_string();
        self.work = 0;
        self.over_budget = self.total_work > self.total_budget;
        self.budget_reported = false;
    }

    fn push(&mut self, label: &str, line: usize, hash_of: &str, h: H) {
        let mut f = Finding::new(label, line, h.rule);
        f.channel = h.channel;
        f.detail = h.detail.map(str::to_string);
        f.line_hash = Some(line_sha256(hash_of));
        f.value_hashes = h.values;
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
                        values: Vec::new(),
                    }]
                }
            }
            None => vec![H {
                rule: ids::BINARY_NOT_ALLOWED,
                channel: None,
                detail: Some("archive or media container embedded in text (decoded)"),
                values: Vec::new(),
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
                out.extend(shape_hits(v));
            }
            out.extend(
                self.matchers
                    .check_line(v, skip_canaries)
                    .into_iter()
                    .map(H::lit),
            );
        }
        // Cyrillic/Greek look-alikes: every structural rule and the literal matchers see the
        // skeleton too (a lookalike letter must not hide a VIN, MAC, host or email).
        let skel = text::skeleton(&folded);
        if skel != folded {
            if structural {
                out.extend(shape_hits(&skel));
            }
            out.extend(
                self.matchers
                    .check_line(&skel, skip_canaries)
                    .into_iter()
                    .map(H::lit),
            );
        }
        self.charge(line.len());
        if structural && depth == 0 && !self.over_budget {
            // Heavier transforms, literal lists only (canaries, private ids): the line
            // reversed or rot13'd, and every deep decoding of it, each also reversed or
            // rot13'd. Bounded in `text::list_views`, and in work (review-final F8).
            let before = self.work_left();
            let mut left = before;
            let mut subjects = vec![folded.clone()];
            match text::list_views_within(&folded, &mut left) {
                Some(v) => {
                    self.charge(before - left);
                    subjects.extend(v);
                }
                None => {
                    self.over_budget = true;
                    subjects.clear();
                }
            }
            for t in subjects {
                if !self.charge(3 * t.len()) {
                    break;
                }
                for w in [text::reversed(&t), text::rot13(&t)]
                    .into_iter()
                    .chain((t != folded).then_some(t))
                {
                    let w = text::skeleton(&w);
                    out.extend(
                        self.matchers
                            .check_heavy(&w, skip_canaries)
                            .into_iter()
                            .map(H::lit),
                    );
                }
            }
        }
        if structural && depth < MAX_DEPTH && !self.over_budget {
            let views = text::decode_views(&folded);
            let cost = views
                .iter()
                .map(|v| match v {
                    View::Text(t) => t.len(),
                    View::Binary(b) => b.len(),
                })
                .sum();
            if !self.charge(cost) {
                return dedup(out);
            }
            for v in views {
                match v {
                    View::Text(t) => out.extend(self.line_hits(&t, skip_canaries, true, depth + 1)),
                    View::Binary(b) => out.extend(self.embedded(&b)),
                }
            }
        }
        dedup(out)
    }

    /// Scan a text (1-based lines): each line, wrapped base64 blocks, and the
    /// joined-lines pass for values broken over two lines.
    pub fn scan_text(&mut self, label: &str, body: &str, skip_canaries: bool, structural: bool) {
        // Review-final F8: the budget is per unit (a file, object or text).
        if label != self.work_label {
            self.begin_unit(label);
        }
        self.scan_text_lines(label, body, skip_canaries, structural);
        if self.over_budget && !self.budget_reported {
            self.budget_reported = true;
            let mut f = Finding::new(label, 0, ids::SCAN_BUDGET);
            f.detail = Some(format!(
                "decode work over its budget ({} MiB); the rest was not decoded, refused (fail closed)",
                self.budget / (1024 * 1024)
            ));
            self.findings.push(f);
        }
    }

    fn scan_text_lines(&mut self, label: &str, body: &str, skip_canaries: bool, structural: bool) {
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
            for (n, h) in self
                .matchers
                .check_joined(&text::skeleton(&text::fold(body)), skip_canaries)
            {
                let l = lines.get(n - 1).copied().unwrap_or("");
                self.push(label, n, l, H::lit(h));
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
                        && (image::sniff(&b, "").is_some() || text::compressed_magic(&b))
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
        for (n, h) in self
            .matchers
            .check_joined(&text::skeleton(&text::fold(body)), skip_canaries)
        {
            let l = lines.get(n - 1).copied().unwrap_or("");
            self.push(label, n, l, H::lit(h));
        }
        for i in 0..lines.len().saturating_sub(1) {
            let (a, b) = (
                text::skeleton(&text::fold(lines[i])),
                text::skeleton(&text::fold(lines[i + 1])),
            );
            let (a, b) = text::wrap_edges(&a, &b);
            if a.is_empty() || b.is_empty() {
                continue;
            }
            let mut new: Vec<H> = Vec::new();
            for joined in [format!("{a}{b}"), format!("{a} {b}")] {
                for h in shape_hits(&joined) {
                    let k = (h.rule, None);
                    if !per_line[i].contains(&k) && !per_line[i + 1].contains(&k) {
                        new.push(h);
                    }
                }
            }
            let new = dedup(new);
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
        self.begin_unit(path);
        self.scan_path(path);
        let skip_canaries = path == CANARY_FILE;
        let lossy = String::from_utf8_lossy(bytes).into_owned();
        if path.ends_with(".rs") && bytes.contains(&0) {
            let mut f = Finding::new(path, 0, ids::NUL_IN_SOURCE);
            f.detail = Some("NUL byte in Rust source (makes git treat it as binary)".into());
            self.findings.push(f);
        }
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
            // Metadata text (PNG text chunks, JPEG COM/EXIF/XMP strings): every rule,
            // pinned or not. Compressed text chunks cannot be read: fail closed.
            match image::metadata_text(bytes, kind) {
                Some(t) => self.scan_text(path, &t.join("\n"), skip_canaries, true),
                None => {
                    let mut f = Finding::new(path, 0, ids::IMAGE_UNPARSEABLE);
                    f.detail = Some("compressed or broken metadata text chunk".into());
                    self.findings.push(f);
                }
            }
            // The rest of the bytes still go through the literal matchers.
            self.scan_text(path, &lossy, skip_canaries, false);
            return;
        }
        match text::decode_blob(bytes) {
            Blob::Utf8(t) => self.scan_text(path, &t, skip_canaries, true),
            Blob::Wide { text, raw } => {
                self.scan_text(path, &text, skip_canaries, true);
                self.scan_text(path, &raw, skip_canaries, true);
            }
            Blob::Undecodable { why } => {
                let mut f = Finding::new(path, 0, ids::BINARY_NOT_ALLOWED);
                f.detail = Some(format!("{why}: non-text blobs are denied"));
                self.findings.push(f);
                // Denied anyway; scan what is readable so a leak is still named.
                self.scan_text(path, &lossy, skip_canaries, true);
            }
        }
    }

    fn gitlink(&mut self, path: &str) {
        let mut f = Finding::new(path, 0, ids::GITLINK);
        f.detail = Some("submodule commit pointer: its content cannot be scanned".into());
        self.findings.push(f);
        self.scan_path(path);
    }

    pub fn scan_tree(&mut self, repo: &Path) -> Result<(), String> {
        let links = git::index_gitlinks(repo)?;
        for p in &links {
            self.gitlink(p);
        }
        for p in git::list_tree(repo)?
            .into_iter()
            .filter(|p| !links.contains(p))
        {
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

    /// A raw commit object: every header and the message get every rule, except
    /// the base64 body of a signature header's armor
    /// (`git::split_signature_armor_blocks`), which the structural rules would
    /// misread (a VIN-shaped run in an SSH signature), and then only when the
    /// body decodes to a well-formed signature of the kind its BEGIN line
    /// claims (review-final F7: an SSHSIG blob or OpenPGP signature packets,
    /// every length field using exactly the bytes there are). Such a body
    /// still gets the literal lists (canaries, private ids), raw and decoded,
    /// and every rule over the printable runs of its decoded bytes (text in
    /// an opaque field). Any other body gets every rule, raw and decoded.
    fn scan_commit(&mut self, label: &str, raw: &str) {
        self.begin_unit(label);
        let (rest, blocks) = git::split_signature_armor_blocks(raw);
        self.scan_text(label, &rest, false, true);
        for b in blocks {
            self.scan_text(label, &b.body, false, false);
            // The base64 body without an OpenPGP checksum line (`=XXXX`) or padding.
            let body: String = b
                .body
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('='))
                .collect::<String>();
            match text::base64_decode(body.trim_end_matches('=').as_bytes()) {
                Some(d) if git::well_formed_signature(&b.begin, &d) => {
                    let runs = text::printable_runs(&d, text::MIN_RUN).join("\n");
                    self.scan_text(label, &runs, false, true);
                    self.scan_text(label, &String::from_utf8_lossy(&d), false, false);
                }
                Some(d) => {
                    // Not a real signature: every rule, on the armor and on
                    // what it decodes to.
                    self.scan_text(label, &b.body, false, true);
                    match text::texty(&d) {
                        Some(t) => self.scan_text(label, &t, false, true),
                        None => self.scan_text(label, &String::from_utf8_lossy(&d), false, true),
                    }
                    if d.len() >= text::MIN_EMBEDDED
                        && (image::sniff(&d, "").is_some() || text::compressed_magic(&d))
                    {
                        for h in self.embedded(&d) {
                            self.push(label, 0, &body, h);
                        }
                    }
                }
                // Not one base64 body: not a real signature, so every rule applies.
                None => self.scan_text(label, &b.body, false, true),
            }
        }
    }

    /// Every object the range adds (`rev-list --objects`): blobs whole, tree entry
    /// names, raw commit and tag objects. Intermediate commits, type changes and
    /// binary-looking files all land in public history, so all are scanned.
    pub fn scan_diff(&mut self, repo: &Path, range: &str) -> Result<(), String> {
        let objs = git::new_objects(repo, range)?;
        let oids: Vec<&str> = objs.iter().map(|(o, _)| o.as_str()).collect();
        let data = git::cat_batch(repo, &oids)?;
        let mut blobs: std::collections::HashMap<String, Vec<u8>> = Default::default();
        let mut unplaced: Vec<(String, String)> = Vec::new();
        for ((oid, name), (kind, bytes)) in objs.iter().zip(data) {
            let short = &oid[..oid.len().min(12)];
            match kind.as_str() {
                "blob" => {
                    unplaced.push((oid.clone(), name.clone()));
                    blobs.insert(oid.clone(), bytes);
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
                "commit" => {
                    let label = format!("commit:{short}");
                    self.scan_commit(&label, &String::from_utf8_lossy(&bytes));
                }
                "tag" => {
                    let label = format!("tag:{short}");
                    self.scan_text(&label, &String::from_utf8_lossy(&bytes), false, true);
                }
                other => return Err(format!("unexpected object type {other}")),
            }
        }
        // Every path each blob sits at in every new commit, minus (blob, path) pairs
        // already on the boundary: a copy at path B is scanned as B, whatever path A's
        // allow entry says, and an old blob under a new name is scanned under it.
        let (inside, edge) = git::range_commits(repo, range)?;
        let mut old: HashSet<(String, String)> = HashSet::new();
        for c in &edge {
            for (_, oid, path) in git::ls_tree(repo, c)? {
                old.insert((oid, path));
            }
        }
        let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
        for c in &inside {
            for (kind, oid, path) in git::ls_tree(repo, c)? {
                if old.contains(&(oid.clone(), path.clone())) {
                    continue;
                }
                if kind == "blob" {
                    pairs.insert((path, oid));
                } else {
                    self.gitlink(&path);
                }
            }
        }
        let missing: Vec<&str> = pairs
            .iter()
            .map(|(_, o)| o.as_str())
            .filter(|o| !blobs.contains_key(*o))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for (o, (_, bytes)) in missing.iter().zip(git::cat_batch(repo, &missing)?) {
            blobs.insert((*o).to_string(), bytes);
        }
        let placed: HashSet<&str> = pairs.iter().map(|(_, o)| o.as_str()).collect();
        for (path, oid) in &pairs {
            self.scan_blob(path, &blobs[oid]);
        }
        // A new blob no commit in the range places (e.g. reached only through a tag).
        for (oid, name) in unplaced
            .iter()
            .filter(|(o, _)| !placed.contains(o.as_str()))
        {
            let label = if name.is_empty() {
                format!("blob:{}", &oid[..oid.len().min(12)])
            } else {
                name.clone()
            };
            self.scan_blob(&label, &blobs[oid]);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(b: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, &x)| a | u32::from(x) << (16 - 8 * i));
            for i in 0..4 {
                s.push(if i <= c.len() {
                    char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        s
    }

    fn scanner() -> Scanner {
        // The repository's own privacy configuration (data, not source).
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../privacy");
        Scanner::new(
            Config::load(&p).unwrap(),
            Matchers::load(&p.join("canaries.txt"), None).unwrap(),
        )
    }

    /// Mutation timeout (D-058): the wrapped-base64 pass moves on from a line that starts
    /// no block (one line on), so a text of plain lines is scanned to its end.
    #[test]
    fn plain_lines_are_each_scanned_once() {
        crate::bounded::run(|| {
            let ten = ["303", "222", "4567"].join("-");
            let mut s = scanner();
            s.scan_text(
                "a.txt",
                &format!("plain words\nmore words\ncall {ten} now"),
                false,
                true,
            );
            let (f, _) = s.finish(false);
            let got: Vec<(usize, &str)> = f.iter().map(|x| (x.line, x.rule)).collect();
            assert_eq!(got, [(3, ids::PHONE)]);
        });
    }

    /// R7 (review-final F8): decode work is bounded per unit and per scan;
    /// running out fails closed with `scan-budget`, once per unit.
    #[test]
    fn decode_work_has_a_budget_per_unit_and_per_scan() {
        crate::bounded::run(|| {
            let line = "%41%42%43 QUJDREVGR0hJ &#67;&#68; 41424344aabbccdd ".repeat(200);
            let budget_findings = |s: Scanner| -> Vec<String> {
                let (f, _) = s.finish(false);
                f.iter()
                    .filter(|x| x.rule == ids::SCAN_BUDGET)
                    .map(|x| x.path.clone())
                    .collect()
            };
            let mut s = scanner();
            s.scan_text("a.txt", &line, false, true);
            assert!(budget_findings(s).is_empty(), "the real budget holds it");
            let mut s = scanner();
            s.budget = 4096;
            s.scan_text("a.txt", &line, false, true);
            s.scan_text("a.txt", &line, false, true);
            s.scan_text("b.txt", "plain words", false, true);
            assert_eq!(budget_findings(s), ["a.txt"]);
            // Each blob is its own unit, even under the same path.
            let mut s = scanner();
            s.budget = 4096;
            s.scan_blob("a.txt", b"plain words\n");
            s.scan_blob("a.txt", line.as_bytes());
            assert_eq!(budget_findings(s), ["a.txt"]);
            // The scan's total carries over units.
            let mut s = scanner();
            s.total_budget = 4096;
            s.scan_text("a.txt", &line, false, true);
            s.scan_text("b.txt", &line, false, true);
            assert_eq!(budget_findings(s), ["a.txt", "b.txt"]);
            let mut left = 64;
            assert!(text::list_views_within(&line, &mut left).is_none());
            assert_eq!(WORK_BUDGET, 16 << 20);
            assert_eq!(TOTAL_WORK_BUDGET, 2 << 30);
            let mut left = usize::MAX;
            assert!(text::list_views_within(&line, &mut left).is_some());
        });
    }

    /// Judge round 1 (mutants): the exact cost of a line with no views is
    /// 5 x its length (read 1, the heavy pass's own read 1, reversed,
    /// rot13'd and as is 3), so the budget's bounds are exact.
    #[test]
    fn decode_work_is_counted_exactly() {
        crate::bounded::run(|| {
            let over = |budget: usize, total: usize, texts: &[(&str, &str)]| -> Vec<String> {
                let mut s = scanner();
                s.budget = budget;
                s.total_budget = total;
                for (l, t) in texts {
                    s.scan_text(l, t, false, true);
                }
                let (f, _) = s.finish(false);
                f.iter()
                    .filter(|x| x.rule == ids::SCAN_BUDGET)
                    .map(|x| x.path.clone())
                    .collect()
            };
            let ten = "zzzzzzzzzz"; // 10 bytes, no decodings: costs 50
            assert!(
                over(50, usize::MAX, &[("a", ten)]).is_empty(),
                "at the budget"
            );
            assert_eq!(over(49, usize::MAX, &[("a", ten)]), ["a"]);
            // Many short lines add up (each line alone is far below the budget).
            let many = format!("{ten}\n").repeat(10); // costs 500
            assert_eq!(over(499, usize::MAX, &[("a", &many)]), ["a"]);
            assert!(over(500, usize::MAX, &[("a", &many)]).is_empty());
            // The scan's total, also exactly; a unit that starts with the total
            // spent is over before it costs anything (an empty text).
            assert_eq!(over(usize::MAX, 499, &[("a", &many)]), ["a"]);
            assert!(over(usize::MAX, 500, &[("a", &many), ("b", "")]).is_empty());
            assert_eq!(
                over(usize::MAX, 499, &[("a", &many), ("b", "")]),
                ["a", "b"]
            );
        });
    }

    /// Judge round 1 (mutants): a fake signature body that decodes to an
    /// archive is an embedded binary; a short one is not.
    #[test]
    fn a_fake_signature_holding_an_archive_is_embedded_binary() {
        crate::bounded::run(|| {
            let commit = |body: &[u8]| {
                format!(
                    "tree 1\ngpgsig -----BEGIN SSH SIGNATURE-----\n {}\n -----END SSH SIGNATURE-----\n\nm\n",
                    b64(body)
                )
            };
            let rules = |raw: &str| -> Vec<&'static str> {
                let mut s = scanner();
                s.scan_commit("commit:x", raw);
                let (f, _) = s.finish(false);
                f.iter().map(|x| x.rule).collect()
            };
            let mut gz = vec![0x1f, 0x8b, 8, 0];
            gz.extend([0x11u8; 20]);
            assert!(rules(&commit(&gz)).contains(&ids::BINARY_NOT_ALLOWED));
            assert!(rules(&commit(&[1, 2, 3, 4, 5, 6])).is_empty());
            assert!(
                rules(&commit(&[1u8; 20])).is_empty(),
                "long, but no container"
            );
        });
    }
}

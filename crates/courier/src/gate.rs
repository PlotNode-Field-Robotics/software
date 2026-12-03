//! The privacy gate, run as a library with the Mac's private identifier list.
//!
//! What is scanned for one request:
//! - every object the push would add (`<upstream main>..<head>`): blobs
//!   whole, tree entry names, raw commit objects (`Scanner::scan_diff`);
//! - commit metadata: author and committer against `privacy/identities.txt`,
//!   time-zone offsets, messages (`Scanner::scan_commits`);
//! - every text that becomes public: branch, base, PR title and body,
//!   comment, bundle ref names (`Scanner::scan_text`);
//! - hidden characters in all of the above ([`crate::hidden`]).
//!
//! The gate's config (`privacy/`) comes from upstream `main` as fetched from
//! GitHub in this run, never from the bundle, so a request cannot loosen it.
//! Gate warnings (time-zone offsets before the gate's cutoff) block here too:
//! everything the courier publishes is new.

use crate::hidden::{self, HIDDEN_CHAR};
use crate::util::clean;
use privacy_gate::Finding;
use privacy_gate::allow::Config;
use privacy_gate::matchers::{CANARY_FILE, Matchers};
use privacy_gate::scan::Scanner;
use std::path::Path;

/// The label the gate uses when a path's own text is the finding.
pub const PATH_LABEL: &str = "<path-name>";

/// Files of `privacy/` the gate reads (as the pre-push hook copies them).
pub const CONFIG_FILES: [&str; 5] = [
    "allow.toml",
    "images.txt",
    "canaries.txt",
    "identities.txt",
    "commit-exceptions.toml",
];

fn load(cfg_dir: &Path, private_ids: &Path) -> Result<(Config, Matchers), String> {
    let cfg = Config::load(cfg_dir)?;
    let canary_name = Path::new(CANARY_FILE)
        .file_name()
        .ok_or("bad canary file name")?;
    let m = Matchers::load(&cfg_dir.join(canary_name), Some(private_ids))?;
    Ok((cfg, m))
}

/// Run every check. `repo` is the scratch repository and `<base>..<head>`
/// range for a push, None for a text-only request (comment).
pub fn scan(
    cfg_dir: &Path,
    private_ids: &Path,
    repo: Option<(&Path, &str)>,
    texts: &[(String, &str)],
) -> Result<Vec<Finding>, String> {
    let (cfg, matchers) = load(cfg_dir, private_ids)?;
    if repo.is_some() && cfg.identities.is_empty() {
        return Err("privacy/identities.txt on upstream main is missing or empty".into());
    }
    let mut s = Scanner::new(cfg, matchers);
    if let Some((dir, range)) = repo {
        s.scan_diff(dir, range)?;
        s.scan_commits(dir, range)?;
    }
    for (label, text) in texts {
        s.scan_text(label, text, false, true);
    }
    let (mut all, warnings) = s.finish(false);
    all.extend(warnings);
    for (label, text) in texts {
        all.extend(hidden_in_text(label, text));
    }
    if let Some((dir, range)) = repo {
        all.extend(hidden_in_objects(dir, range)?);
    }
    redact_paths(&mut all, cfg_dir, private_ids)?;
    all.sort_by(|a, b| (&a.path, a.line, a.rule).cmp(&(&b.path, b.line, b.rule)));
    all.dedup_by(|a, b| {
        (&a.path, a.line, a.rule, &a.detail) == (&b.path, b.line, b.rule, &b.detail)
    });
    Ok(all)
}

fn hidden_finding(label: &str, line: usize, detail: String) -> Finding {
    let mut f = Finding::new(label, line, HIDDEN_CHAR);
    f.detail = Some(detail);
    f
}

/// Hidden characters in one labelled text.
pub fn hidden_in_text(label: &str, text: &str) -> Vec<Finding> {
    hidden::scan(text)
        .into_iter()
        .map(|h| {
            hidden_finding(
                label,
                h.line,
                format!("{} hides text", hidden::code_label(h.code)),
            )
        })
        .collect()
}

fn short(oid: &str) -> &str {
    &oid[..oid.len().min(12)]
}

/// Hidden characters in every new object: commit and tag objects, tree entry
/// names, and blobs that are UTF-8 text (other blobs are the gate's job:
/// binaries are denied, UTF-16/32 is decoded and scanned there).
pub fn hidden_in_objects(repo: &Path, range: &str) -> Result<Vec<Finding>, String> {
    let objs = privacy_gate::git::new_objects(repo, range)?;
    let oids: Vec<&str> = objs.iter().map(|(o, _)| o.as_str()).collect();
    let data = privacy_gate::git::cat_batch(repo, &oids)?;
    let mut out = Vec::new();
    for ((oid, name), (kind, bytes)) in objs.iter().zip(data) {
        match kind.as_str() {
            "commit" | "tag" => {
                let label = format!("{kind}:{}", short(oid));
                match std::str::from_utf8(&bytes) {
                    Ok(t) => out.extend(hidden_in_text(&label, t)),
                    Err(_) => out.push(hidden_finding(
                        &label,
                        0,
                        "object is not valid UTF-8 (encoding header or raw bytes)".into(),
                    )),
                }
            }
            "tree" => {
                for entry in privacy_gate::git::tree_entry_names(&bytes, oid.len() / 2)? {
                    let label = format!("tree:{}", short(oid));
                    if entry.contains('\u{fffd}') {
                        out.push(hidden_finding(
                            &label,
                            0,
                            "a path name is not valid UTF-8".into(),
                        ));
                    } else if let Some(c) = entry.chars().find(|&c| hidden::refused(c)) {
                        out.push(hidden_finding(
                            &label,
                            0,
                            format!("{} in a path name", hidden::code_label(c as u32)),
                        ));
                    }
                }
            }
            "blob" => {
                if let Ok(t) = std::str::from_utf8(&bytes) {
                    let label = if name.is_empty() {
                        format!("blob:{}", short(oid))
                    } else {
                        name.clone()
                    };
                    out.extend(hidden_in_text(&label, t));
                }
            }
            other => return Err(format!("unexpected object type {}", clean(other, 20))),
        }
    }
    Ok(out)
}

/// Labels the courier and the gate generate (not repository paths).
pub fn is_generated_label(l: &str) -> bool {
    if l == PATH_LABEL || l == "bundle:refs" {
        return true;
    }
    if let Some(field) = l.strip_prefix("request:") {
        return [
            "repo",
            "branch",
            "bundle_ref",
            "base",
            "title",
            "body",
            "comment",
        ]
        .contains(&field);
    }
    match l.split_once(':') {
        Some((k, v)) => {
            ["commit", "tag", "blob", "tree"].contains(&k)
                && (1..=12).contains(&v.len())
                && v.bytes().all(|b| b.is_ascii_hexdigit())
        }
        None => false,
    }
}

/// A finding names the file it is in. When the file's own path holds an
/// identifier (the gate reports that separately as `<path-name>`), the path
/// must not be printed with the other findings in it either: it is replaced
/// by `<path-name>`. The check is the gate's own path check with a fresh
/// scanner per path, with the gate's own config.
fn redact_paths(all: &mut [Finding], cfg_dir: &Path, private_ids: &Path) -> Result<(), String> {
    let mut paths: Vec<String> = all
        .iter()
        .map(|f| f.path.clone())
        .filter(|p| !is_generated_label(p))
        .collect();
    paths.sort();
    paths.dedup();
    let mut sensitive = Vec::new();
    for p in paths {
        // The gate's own config, allow entries included: a path that holds
        // an allowed test value (an RFC 5737 address, an example email) is
        // not hidden (N-6).
        let (cfg, m) = load(cfg_dir, private_ids)?;
        let mut s = Scanner::new(cfg, m);
        s.scan_path(&p);
        let (f, w) = s.finish(false);
        if !f.is_empty() || !w.is_empty() {
            sensitive.push(p);
        }
    }
    for f in all.iter_mut() {
        if sensitive.contains(&f.path) {
            f.path = PATH_LABEL.into();
        }
    }
    Ok(())
}

/// A finding from the private identifier list: the rule whose location alone
/// would tell an agent which of its candidates is on the list. Canaries are
/// public (`privacy/canaries.txt`) and structural hits are shapes, so they
/// are reported by location and never freeze the courier (N-6).
pub fn is_list_hit(f: &Finding) -> bool {
    f.rule == privacy_gate::ids::PRIVATE_ID
}

/// What the courier tells about findings (C-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationPolicy {
    /// Every finding names its location (the original D-050 wording).
    ShowAll,
    /// A private-list hit names nothing: no file, line, field, commit or
    /// count (Joshua, 2026-12-02: C-1 yes; canaries excluded since N-6).
    WithholdListHits,
}

/// The policy in force.
pub const LOCATION_POLICY: LocationPolicy = LocationPolicy::WithholdListHits;

/// The one place that decides whether a finding's location may be shown.
/// A file whose own path hits the private list yields a `private-id`
/// finding of its own, so the whole report is withheld then; a path that
/// only holds a structural value is shown as `<path-name>` with its rule.
pub fn may_show_location(f: &Finding, policy: LocationPolicy) -> bool {
    match policy {
        LocationPolicy::ShowAll => true,
        LocationPolicy::WithholdListHits => !is_list_hit(f),
    }
}

/// The only line a request with a withheld finding gets.
pub const WITHHELD: &str = "private-identifier hit, request blocked";

/// The report for a set of findings: one line each (see [`format_finding`]),
/// or, when any location must be withheld, only [`WITHHELD`] (Err).
pub fn report_lines(all: &[Finding], policy: LocationPolicy) -> Result<Vec<String>, String> {
    if all.iter().all(|f| may_show_location(f, policy)) {
        Ok(all.iter().map(format_finding).collect())
    } else {
        Err(WITHHELD.to_string())
    }
}

/// One line per finding: location, rule, `[REDACTED]`, fixed detail. Never a
/// matched value; control and invisible characters in paths become `?`.
pub fn format_finding(f: &Finding) -> String {
    let loc = if f.line == 0 {
        clean(&f.path, 300)
    } else {
        format!("{}:{}", clean(&f.path, 300), f.line)
    };
    let mut s = format!("{loc}: {} [REDACTED]", f.rule);
    if let Some(c) = &f.channel {
        s.push_str(&format!(" channel={}", clean(c, 60)));
    }
    if let Some(d) = &f.detail {
        s.push_str(&format!(" ({})", clean(d, 200)));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_labels() {
        for l in [
            "<path-name>",
            "bundle:refs",
            "request:title",
            "request:body",
            "request:comment",
            "request:branch",
            "request:base",
            "request:repo",
            "request:bundle_ref",
            "commit:0123456789ab",
            "tag:abc",
            "blob:0",
            "tree:ffffffffffff",
        ] {
            assert!(is_generated_label(l), "{l}");
        }
        for l in [
            "src/main.rs",
            "request:other",
            "commit:0123456789abc",
            "commit:",
            "commit:xyz",
            "notes:abc",
            "docs/commit:abc",
        ] {
            assert!(!is_generated_label(l), "{l}");
        }
    }

    #[test]
    fn finding_lines_carry_no_value() {
        let mut f = Finding::new("a/b\u{200b}.rs", 3, "email");
        f.detail = Some("why".into());
        f.channel = Some("pr-text".into());
        assert_eq!(
            format_finding(&f),
            "a/b?.rs:3: email [REDACTED] channel=pr-text (why)"
        );
        let g = Finding::new("x", 0, "gitlink");
        assert_eq!(format_finding(&g), "x: gitlink [REDACTED]");
    }

    #[test]
    fn list_hits_withhold_the_whole_report() {
        let phone = Finding::new("docs/a.md", 3, privacy_gate::ids::PHONE);
        let id = Finding::new("request:comment", 2732, privacy_gate::ids::PRIVATE_ID);
        let canary = Finding::new("commit:0123456789ab", 0, privacy_gate::ids::CANARY);
        let path = Finding::new(PATH_LABEL, 0, privacy_gate::ids::EMAIL);
        let path_id = Finding::new(PATH_LABEL, 0, privacy_gate::ids::PRIVATE_ID);
        // N-6: only the private list is a list hit; canaries are public.
        assert!(!is_list_hit(&phone) && !is_list_hit(&path) && !is_list_hit(&canary));
        assert!(is_list_hit(&id) && is_list_hit(&path_id));
        for f in [&phone, &id, &canary, &path] {
            assert!(may_show_location(f, LocationPolicy::ShowAll));
        }
        let w = LocationPolicy::WithholdListHits;
        assert!(may_show_location(&phone, w));
        assert!(may_show_location(&canary, w));
        assert!(
            may_show_location(&path, w),
            "a structural path keeps its label"
        );
        assert!(!may_show_location(&id, w));
        assert!(!may_show_location(&path_id, w));
        assert_eq!(LOCATION_POLICY, w, "Joshua's C-1 answer");
        assert_eq!(
            report_lines(&[phone.clone(), canary.clone(), path.clone()], w).unwrap(),
            vec![
                "docs/a.md:3: phone [REDACTED]".to_string(),
                "commit:0123456789ab: canary [REDACTED]".to_string(),
                "<path-name>: email [REDACTED]".to_string(),
            ]
        );
        assert_eq!(report_lines(&[], w).unwrap(), Vec::<String>::new());
        for set in [vec![phone.clone(), id.clone()], vec![path_id.clone()]] {
            let e = report_lines(&set, w).unwrap_err();
            assert_eq!(e, WITHHELD);
            assert!(!e.contains("2732") && !e.contains("request:") && !e.contains("docs/"));
        }
        assert_eq!(
            report_lines(&[phone, id], LocationPolicy::ShowAll)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn hidden_text_findings_name_label_line_and_code() {
        let f = hidden_in_text("request:body", "fine\nbad\u{202e}here");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].path, "request:body");
        assert_eq!(f[0].line, 2);
        assert_eq!(f[0].rule, HIDDEN_CHAR);
        assert_eq!(f[0].detail.as_deref(), Some("U+202E hides text"));
        assert!(hidden_in_text("x", "clean").is_empty());
    }

    #[test]
    fn config_files_match_the_pre_push_hook() {
        assert_eq!(
            CONFIG_FILES,
            [
                "allow.toml",
                "images.txt",
                "canaries.txt",
                "identities.txt",
                "commit-exceptions.toml"
            ]
        );
        assert_eq!(short("0123456789abcdef"), "0123456789ab");
        assert_eq!(short("abc"), "abc");
    }
}

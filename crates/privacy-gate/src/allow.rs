//! Repo-level configuration under `privacy/`: allow.toml, images.txt, identities.txt,
//! commit-exceptions.toml.

use crate::{Finding, ids};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowFile {
    #[serde(default)]
    allow: Vec<AllowEntry>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    pub path: String,
    pub rule: String,
    pub reason: String,
    /// sha256 (hex) of each excepted line, trimmed (`privacy-gate hash-line`). Every
    /// entry binds `lines` or `values`: a whole-file exception would also hide a real
    /// value added to the file later (PG-11).
    #[serde(default)]
    pub lines: Vec<String>,
    /// Email rule only: sha256 (hex) of each excepted address, lowercased
    /// (`privacy-gate hash-value`). A finding is excepted when every disallowed
    /// address on its line is listed. For generated files whose lines move
    /// (supply-chain/imports.lock).
    #[serde(default)]
    pub values: Vec<String>,
}

/// One allowed image, pinned by content (`<sha256> <path>` in images.txt).
#[derive(Clone, Debug)]
pub struct ImagePin {
    pub sha256: String,
    pub label: String,
    /// Line number in images.txt.
    pub line: usize,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitExceptionFile {
    #[serde(default)]
    exception: Vec<CommitException>,
}

/// A historical commit whose author/committer identity is excepted from the
/// identities check (content scans of its message still apply).
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct CommitException {
    pub sha: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub name: String,
    pub email: String,
}

#[derive(Default)]
pub struct Config {
    pub allow: Vec<AllowEntry>,
    /// Allowed binary images, pinned by sha256 of their bytes.
    pub images: Vec<ImagePin>,
    pub identities: Vec<Identity>,
    pub commit_exceptions: Vec<CommitException>,
}

pub fn parse_allow(text: &str) -> Result<Vec<AllowEntry>, String> {
    let f: AllowFile = toml::from_str(text).map_err(|e| format!("allow.toml: {}", e.message()))?;
    for (i, e) in f.allow.iter().enumerate() {
        let n = i + 1;
        if e.path.trim().is_empty() || e.reason.trim().is_empty() {
            return Err(format!(
                "allow.toml entry {n}: path and reason must be non-empty"
            ));
        }
        if !ids::ALLOWABLE.contains(&e.rule.as_str()) {
            return Err(format!(
                "allow.toml entry {n}: rule must be one of {}",
                ids::ALLOWABLE.join(", ")
            ));
        }
        if e.lines.is_empty() == e.values.is_empty() {
            return Err(format!(
                "allow.toml entry {n}: give exactly one of `lines` (line hashes) or `values` (value hashes); whole-file exceptions are not allowed"
            ));
        }
        if !e.values.is_empty() && e.rule != ids::EMAIL {
            return Err(format!(
                "allow.toml entry {n}: `values` is for rule email only"
            ));
        }
        for list in [&e.lines, &e.values] {
            let mut seen = std::collections::HashSet::new();
            for h in list {
                if !is_sha256_hex(h) || !seen.insert(h) {
                    return Err(format!(
                        "allow.toml entry {n}: hashes must be distinct 64-hex lowercase sha256 values"
                    ));
                }
            }
        }
    }
    Ok(f.allow)
}

/// `commit-exceptions.toml`: `[[exception]]` entries with a full 40-hex
/// lowercase `sha` and a non-empty `reason`; no duplicates.
pub fn parse_commit_exceptions(text: &str) -> Result<Vec<CommitException>, String> {
    let f: CommitExceptionFile =
        toml::from_str(text).map_err(|e| format!("commit-exceptions.toml: {}", e.message()))?;
    let mut seen = std::collections::HashSet::new();
    for (i, e) in f.exception.iter().enumerate() {
        let n = i + 1;
        let full_sha = e.sha.len() == 40
            && e.sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !full_sha {
            return Err(format!(
                "commit-exceptions.toml entry {n}: sha must be a full 40-hex lowercase commit id"
            ));
        }
        if e.reason.trim().is_empty() {
            return Err(format!(
                "commit-exceptions.toml entry {n}: reason must be non-empty"
            ));
        }
        if !seen.insert(e.sha.as_str()) {
            return Err(format!("commit-exceptions.toml entry {n}: duplicate sha"));
        }
    }
    Ok(f.exception)
}

/// `images.txt`: `<sha256 of the file> <path>` per line. A bare path (the old
/// format) is an error: images are pinned by content, not by name (WP-3).
pub fn parse_images(text: &str) -> Result<Vec<ImagePin>, String> {
    let mut out: Vec<ImagePin> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let n = i + 1;
        let (h, label) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
        if !is_sha256_hex(h) || label.trim().is_empty() {
            return Err(format!(
                "images.txt line {n}: expected `<sha256 of the file> <path>` (images are pinned by content)"
            ));
        }
        if out.iter().any(|p| p.sha256 == h) {
            return Err(format!("images.txt line {n}: duplicate sha256"));
        }
        out.push(ImagePin {
            sha256: h.to_string(),
            label: label.trim().to_string(),
            line: n,
        });
    }
    Ok(out)
}

/// Lines of `Name <email>`.
pub fn parse_identities(text: &str) -> Result<Vec<Identity>, String> {
    let mut out = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let ok = l.strip_suffix('>').and_then(|s| s.rsplit_once(" <"));
        let Some((name, email)) = ok else {
            return Err(format!(
                "identities line {}: expected `Name <email>`",
                i + 1
            ));
        };
        out.push(Identity {
            name: name.trim().to_string(),
            email: email.trim().to_lowercase(),
        });
    }
    Ok(out)
}

fn read_opt(p: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", p.display())),
    }
}

impl Config {
    /// Missing files mean "nothing allowed"; malformed files are errors.
    pub fn load(dir: &Path) -> Result<Config, String> {
        let allow = read_opt(&dir.join("allow.toml"))?
            .map(|t| parse_allow(&t))
            .transpose()?;
        let images = read_opt(&dir.join("images.txt"))?
            .map(|t| parse_images(&t))
            .transpose()?;
        let identities = read_opt(&dir.join("identities.txt"))?
            .map(|t| parse_identities(&t))
            .transpose()?;
        let commit_exceptions = read_opt(&dir.join("commit-exceptions.toml"))?
            .map(|t| parse_commit_exceptions(&t))
            .transpose()?;
        Ok(Config {
            allow: allow.unwrap_or_default(),
            images: images.unwrap_or_default(),
            identities: identities.unwrap_or_default(),
            commit_exceptions: commit_exceptions.unwrap_or_default(),
        })
    }

    pub fn identity_ok(&self, name: &str, email: &str) -> bool {
        let email = email.to_lowercase();
        self.identities
            .iter()
            .any(|i| i.name == name && i.email == email)
    }
}

/// Which parts of each allow entry matched: the entry, each line hash, each value hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Used {
    pub entry: bool,
    pub lines: Vec<bool>,
    pub values: Vec<bool>,
}

/// Drop findings covered by an entry: exact path and rule, and one of its line hashes,
/// or (emails) every matched value among its value hashes. Returns what was used.
pub fn apply_allow(findings: Vec<Finding>, entries: &[AllowEntry]) -> (Vec<Finding>, Vec<Used>) {
    let mut used: Vec<Used> = entries
        .iter()
        .map(|e| Used {
            entry: false,
            lines: vec![false; e.lines.len()],
            values: vec![false; e.values.len()],
        })
        .collect();
    let kept = findings
        .into_iter()
        .filter(|f| {
            let mut covered = false;
            for (i, e) in entries.iter().enumerate() {
                if e.rule != f.rule || e.path != f.path {
                    continue;
                }
                if let Some(k) = f
                    .line_hash
                    .as_ref()
                    .and_then(|h| e.lines.iter().position(|l| l == h))
                {
                    used[i].entry = true;
                    used[i].lines[k] = true;
                    covered = true;
                    continue;
                }
                let idx: Option<Vec<usize>> = f
                    .value_hashes
                    .iter()
                    .map(|h| e.values.iter().position(|v| v == h))
                    .collect();
                if let Some(idx) = idx.filter(|x| !x.is_empty()) {
                    used[i].entry = true;
                    for k in idx {
                        used[i].values[k] = true;
                    }
                    covered = true;
                }
            }
            !covered
        })
        .collect();
    (kept, used)
}

pub fn unused_findings(entries: &[AllowEntry], used: &[Used]) -> Vec<Finding> {
    let unused = |v: &[bool]| -> Vec<String> {
        v.iter()
            .enumerate()
            .filter(|(_, x)| !**x)
            .map(|(k, _)| (k + 1).to_string())
            .collect()
    };
    let mut out = Vec::new();
    for (i, (e, u)) in entries.iter().zip(used).enumerate() {
        let (l, v) = (unused(&u.lines), unused(&u.values));
        let detail = if !u.entry {
            format!(
                "entry {} (path {}, rule {}) matches nothing",
                i + 1,
                e.path,
                e.rule
            )
        } else if !l.is_empty() || !v.is_empty() {
            let (what, list) = if l.is_empty() {
                ("value", v)
            } else {
                ("line", l)
            };
            format!(
                "entry {} (path {}, rule {}): {what} hash(es) {} match nothing",
                i + 1,
                e.path,
                e.rule,
                list.join(", ")
            )
        } else {
            continue;
        };
        let mut f = Finding::new("privacy/allow.toml", 0, ids::ALLOW_UNUSED);
        f.detail = Some(detail);
        out.push(f);
    }
    out
}

/// Findings for commit exceptions that matched no commit (full-history runs only).
pub fn unused_commit_exceptions(
    entries: &[CommitException],
    used: &std::collections::HashSet<String>,
) -> Vec<Finding> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !used.contains(&e.sha))
        .map(|(i, e)| {
            let mut f = Finding::new(
                "privacy/commit-exceptions.toml",
                0,
                ids::COMMIT_EXCEPTION_UNUSED,
            );
            f.detail = Some(format!(
                "entry {} (sha {}) matches no commit in the scanned history",
                i + 1,
                e.sha
            ));
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const S1: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn commit_exceptions_parse_and_validate() {
        let ok = format!("[[exception]]\nsha = '{S1}'\nreason = 'bootstrap'\n");
        assert_eq!(parse_commit_exceptions(&ok).unwrap().len(), 1);
        assert!(parse_commit_exceptions("").unwrap().is_empty());
        for bad in [
            "[[exception]]\nsha = '0123456'\nreason = 'r'\n".to_string(),
            format!(
                "[[exception]]\nsha = '{}'\nreason = 'r'\n",
                S1.to_uppercase()
            ),
            format!("[[exception]]\nsha = '{S1}'\nreason = ' '\n"),
            format!("[[exception]]\nsha = '{S1}'\nreason = 'r'\nextra = 1\n"),
            format!("{ok}{ok}"),
        ] {
            assert!(parse_commit_exceptions(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unused_commit_exceptions_are_findings() {
        let e = parse_commit_exceptions(&format!("[[exception]]\nsha = '{S1}'\nreason = 'r'\n"))
            .unwrap();
        let mut used = std::collections::HashSet::new();
        assert_eq!(unused_commit_exceptions(&e, &used).len(), 1);
        used.insert(S1.to_string());
        assert!(unused_commit_exceptions(&e, &used).is_empty());
    }

    #[test]
    fn parse_and_validate_allow() {
        let h = crate::line_sha256("x");
        let ok = format!("[[allow]]\npath='a.txt'\nrule='vin'\nreason='fixture'\nlines=['{h}']\n");
        assert_eq!(parse_allow(&ok).unwrap().len(), 1);
        // Whole-file exceptions are gone; values are for emails only; not both.
        assert!(parse_allow("[[allow]]\npath='a.txt'\nrule='vin'\nreason='fixture'\n").is_err());
        let v = format!("[[allow]]\npath='a'\nrule='email'\nreason='r'\nvalues=['{h}']\n");
        assert!(parse_allow(&v).is_ok());
        assert!(parse_allow(&v.replace("email", "phone")).is_err());
        let both = format!("{}lines=['{h}']\n", v);
        assert!(parse_allow(&both).is_err());
        assert!(parse_allow("[[allow]]\npath='a'\nrule='vin'\nreason=' '\n").is_err());
        assert!(parse_allow("[[allow]]\npath='a'\nrule='canary'\nreason='x'\n").is_err());
        assert!(parse_allow("[[allow]]\npath='a'\nrule='vin'\nreason='x'\nextra=1\n").is_err());
        assert!(parse_allow("").unwrap().is_empty());
    }

    #[test]
    fn exact_path_and_rule_only() {
        let h = crate::line_sha256("the line");
        let e = parse_allow(&format!(
            "[[allow]]\npath='a.txt'\nrule='vin'\nreason='r'\nlines=['{h}']\n"
        ))
        .unwrap();
        let at = |p: &str, rule| {
            let mut f = Finding::new(p, 1, rule);
            f.line_hash = Some(h.clone());
            f
        };
        let fs = vec![
            at("a.txt", ids::VIN),
            at("a.txt", ids::EMAIL),
            at("b.txt", ids::VIN),
        ];
        let (kept, used) = apply_allow(fs, &e);
        assert_eq!(kept.len(), 2);
        assert!(used[0].entry);
        let none = Used {
            entry: false,
            lines: vec![false],
            values: vec![],
        };
        assert!(unused_findings(&e, &[none])[0].rule == ids::ALLOW_UNUSED);
    }

    #[test]
    fn line_bound_entries_except_only_their_lines() {
        let h1 = crate::line_sha256("  phone fixture one ");
        let h2 = crate::line_sha256("never seen");
        let e = parse_allow(&format!(
            "[[allow]]\npath='a.txt'\nrule='phone'\nreason='r'\nlines=['{h1}', '{h2}']\n"
        ))
        .unwrap();
        let mut hit = Finding::new("a.txt", 1, ids::PHONE);
        hit.line_hash = Some(crate::line_sha256("phone fixture one"));
        let mut other = Finding::new("a.txt", 2, ids::PHONE);
        other.line_hash = Some(crate::line_sha256("phone fixture two"));
        let (kept, used) = apply_allow(vec![hit, other], &e);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].line, 2);
        assert_eq!(used[0].lines, vec![true, false]);
        let u = unused_findings(&e, &used);
        assert_eq!(u.len(), 1);
        assert!(u[0].detail.as_deref().unwrap().contains("line hash(es) 2"));
        for bad in [
            "lines=['abc']".to_string(),
            format!("lines=['{}']", h1.to_uppercase()),
            format!("lines=['{h1}', '{h1}']"),
        ] {
            let t = format!("[[allow]]\npath='a'\nrule='phone'\nreason='r'\n{bad}\n");
            assert!(parse_allow(&t).is_err(), "{bad}");
        }
    }

    #[test]
    fn value_bound_entries_need_every_address_listed() {
        let addr = |u: &str| crate::line_sha256(&[u, "corp.io"].join("@"));
        let (a, b, c) = (addr("a"), addr("b"), addr("c"));
        let e = parse_allow(&format!(
            "[[allow]]\npath='l.lock'\nrule='email'\nreason='r'\nvalues=['{a}', '{b}', '{c}']\n"
        ))
        .unwrap();
        let mk = |vals: &[&String]| {
            let mut f = Finding::new("l.lock", 3, ids::EMAIL);
            f.value_hashes = vals.iter().map(|v| (*v).clone()).collect();
            f
        };
        let other = addr("x");
        let (kept, used) = apply_allow(
            vec![mk(&[&a]), mk(&[&a, &b]), mk(&[&a, &other]), mk(&[])],
            &e,
        );
        assert_eq!(
            kept.len(),
            2,
            "an unlisted address or no value keeps the finding"
        );
        assert_eq!(used[0].values, vec![true, true, false]);
        let u = unused_findings(&e, &used);
        assert!(u[0].detail.as_deref().unwrap().contains("value hash(es) 3"));
    }

    #[test]
    fn images_are_pinned_by_hash() {
        let h = crate::bytes_sha256(b"img");
        let v = parse_images(&format!("# c\n{h}  docs/pic.png\n")).unwrap();
        assert_eq!(
            (v[0].sha256.as_str(), v[0].label.as_str(), v[0].line),
            (h.as_str(), "docs/pic.png", 2)
        );
        assert!(parse_images("docs/pic.png\n").is_err());
        assert!(parse_images(&format!("{h}\n")).is_err());
        assert!(parse_images(&format!("{h} a\n{h} b\n")).is_err());
    }

    #[test]
    fn identities_parse() {
        let v = parse_identities("# c\nA B <X@Example.com>\n").unwrap();
        let c = Config {
            identities: v,
            ..Config::default()
        };
        assert!(c.identity_ok("A B", "x@example.com"));
        assert!(!c.identity_ok("A", "x@example.com"));
        assert!(parse_identities("no brackets").is_err());
    }

    // ---- mutation-hardening tests ----

    #[test]
    fn allow_errors_name_the_failing_entry() {
        let good = "[[allow]]\npath='a'\nrule='vin'\nreason='r'\nlines=['0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']\n";
        let blank_reason = "[[allow]]\npath='b'\nrule='vin'\nreason=' '\nlines=['0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']\n";
        let bad_rule = "[[allow]]\npath='b'\nrule='canary'\nreason='r'\nlines=['0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']\n";
        let e = parse_allow(&format!("{good}{blank_reason}")).unwrap_err();
        assert!(e.contains("entry 2:"), "{e}");
        let e = parse_allow(&format!("{good}{bad_rule}")).unwrap_err();
        assert!(e.contains("entry 2:"), "{e}");
        let e = parse_allow(&format!("{blank_reason}{good}")).unwrap_err();
        assert!(e.contains("entry 1:"), "{e}");
    }

    #[test]
    fn commit_exception_errors_name_the_failing_entry() {
        let ok = format!("[[exception]]\nsha = '{S1}'\nreason = 'r'\n");
        let short = "[[exception]]\nsha = 'abc'\nreason = 'r'\n";
        let blank = format!("[[exception]]\nsha = '{}'\nreason = ' '\n", "a".repeat(40));
        let dup = format!("[[exception]]\nsha = '{S1}'\nreason = 'again'\n");
        let e = parse_commit_exceptions(&format!("{ok}{short}")).unwrap_err();
        assert!(e.contains("entry 2:") && e.contains("40-hex"), "{e}");
        let e = parse_commit_exceptions(&format!("{ok}{blank}")).unwrap_err();
        assert!(e.contains("entry 2:") && e.contains("reason"), "{e}");
        let e = parse_commit_exceptions(&format!("{ok}{dup}")).unwrap_err();
        assert!(e.contains("entry 2:") && e.contains("duplicate"), "{e}");
        let e = parse_commit_exceptions(&format!("{short}{ok}")).unwrap_err();
        assert!(e.contains("entry 1:"), "{e}");
    }

    #[test]
    fn images_list_keeps_file_line_numbers() {
        let (h1, h2, h3) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        let v = parse_images(&format!(
            "# header\n\n{h1} foo.png\n  {h2}   bar.png  \n#skip\n{h3} baz.png"
        ))
        .unwrap();
        let got: Vec<(&str, &str, usize)> = v
            .iter()
            .map(|p| (p.sha256.as_str(), p.label.as_str(), p.line))
            .collect();
        assert_eq!(
            got,
            vec![
                (h1.as_str(), "foo.png", 3),
                (h2.as_str(), "bar.png", 4),
                (h3.as_str(), "baz.png", 6),
            ]
        );
        assert!(parse_images("").unwrap().is_empty());
        // A bare path (the old format), a short hash, a missing path and a repeated hash are errors.
        for bad in [
            "foo.png".to_string(),
            format!("{} foo.png", "a".repeat(63)),
            "a".repeat(64),
            format!("{} x\n{} y", "a".repeat(64), "a".repeat(64)),
        ] {
            assert!(parse_images(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_load_missing_files_mean_nothing_allowed_but_other_errors_surface() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "pg-allow-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let c = Config::load(&d).expect("an empty directory is a valid config");
        assert!(c.allow.is_empty() && c.images.is_empty());
        assert!(c.identities.is_empty() && c.commit_exceptions.is_empty());
        // A path that exists but cannot be read as a file is an error, not "missing".
        fs::create_dir(d.join("allow.toml")).unwrap();
        let e = Config::load(&d)
            .err()
            .expect("directory in place of a file");
        assert!(e.contains("cannot read"), "{e}");
        // Each file is picked up when present.
        fs::remove_dir(d.join("allow.toml")).unwrap();
        fs::write(d.join("images.txt"), format!("{} x.png\n", "a".repeat(64))).unwrap();
        fs::write(d.join("identities.txt"), "A B <a@example.com>\n").unwrap();
        let c = Config::load(&d).unwrap();
        assert_eq!(c.images.len(), 1);
        assert_eq!((c.images[0].label.as_str(), c.images[0].line), ("x.png", 1));
        assert!(c.identity_ok("A B", "a@example.com"));
    }
}

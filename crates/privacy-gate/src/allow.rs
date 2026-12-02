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
    /// Allowed binary images: (path, line number in images.txt).
    pub images: Vec<(String, usize)>,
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

pub fn parse_images(text: &str) -> Vec<(String, usize)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let l = l.trim();
            (!l.is_empty() && !l.starts_with('#')).then(|| (l.to_string(), i + 1))
        })
        .collect()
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
        let images = read_opt(&dir.join("images.txt"))?.map(|t| parse_images(&t));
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

/// Drop findings covered by an exact path+rule entry. Returns which entries were used.
pub fn apply_allow(findings: Vec<Finding>, entries: &[AllowEntry]) -> (Vec<Finding>, Vec<bool>) {
    let mut used = vec![false; entries.len()];
    let kept = findings
        .into_iter()
        .filter(|f| {
            let mut covered = false;
            for (i, e) in entries.iter().enumerate() {
                if e.rule == f.rule && e.path == f.path {
                    used[i] = true;
                    covered = true;
                }
            }
            !covered
        })
        .collect();
    (kept, used)
}

pub fn unused_findings(entries: &[AllowEntry], used: &[bool]) -> Vec<Finding> {
    entries
        .iter()
        .zip(used)
        .enumerate()
        .filter(|(_, (_, u))| !**u)
        .map(|(i, (e, _))| {
            let mut f = Finding::new("privacy/allow.toml", 0, ids::ALLOW_UNUSED);
            f.detail = Some(format!(
                "entry {} (path {}, rule {}) matches nothing",
                i + 1,
                e.path,
                e.rule
            ));
            f
        })
        .collect()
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
        let ok = "[[allow]]\npath='a.txt'\nrule='vin'\nreason='fixture'\n";
        assert_eq!(parse_allow(ok).unwrap().len(), 1);
        assert!(parse_allow("[[allow]]\npath='a'\nrule='vin'\nreason=' '\n").is_err());
        assert!(parse_allow("[[allow]]\npath='a'\nrule='canary'\nreason='x'\n").is_err());
        assert!(parse_allow("[[allow]]\npath='a'\nrule='vin'\nreason='x'\nextra=1\n").is_err());
        assert!(parse_allow("").unwrap().is_empty());
    }

    #[test]
    fn exact_path_and_rule_only() {
        let e = parse_allow("[[allow]]\npath='a.txt'\nrule='vin'\nreason='r'\n").unwrap();
        let fs = vec![
            Finding::new("a.txt", 1, ids::VIN),
            Finding::new("a.txt", 2, ids::EMAIL),
            Finding::new("b.txt", 1, ids::VIN),
        ];
        let (kept, used) = apply_allow(fs, &e);
        assert_eq!(kept.len(), 2);
        assert_eq!(used, vec![true]);
        assert!(unused_findings(&e, &[false])[0].rule == ids::ALLOW_UNUSED);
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
        let good = "[[allow]]\npath='a'\nrule='vin'\nreason='r'\n";
        let blank_reason = "[[allow]]\npath='b'\nrule='vin'\nreason=' '\n";
        let bad_rule = "[[allow]]\npath='b'\nrule='canary'\nreason='r'\n";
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
        let v = parse_images("# header\n\nfoo.png\n  bar.png  \n#skip\nbaz.png");
        assert_eq!(
            v,
            vec![
                ("foo.png".to_string(), 3),
                ("bar.png".to_string(), 4),
                ("baz.png".to_string(), 6),
            ]
        );
        assert!(parse_images("").is_empty());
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
        fs::write(d.join("images.txt"), "x.png\n").unwrap();
        fs::write(d.join("identities.txt"), "A B <a@example.com>\n").unwrap();
        let c = Config::load(&d).unwrap();
        assert_eq!(c.images, vec![("x.png".to_string(), 1)]);
        assert!(c.identity_ok("A B", "a@example.com"));
    }
}

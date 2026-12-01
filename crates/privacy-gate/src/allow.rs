//! Repo-level configuration under `privacy/`: allow.toml, images.txt, identities.txt.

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
        Ok(Config {
            allow: allow.unwrap_or_default(),
            images: images.unwrap_or_default(),
            identities: identities.unwrap_or_default(),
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

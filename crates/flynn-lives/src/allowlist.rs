//! The reviewed allowlist of known break-glass history (`locks/` file, so a
//! change needs a FLYNN KEY card). Every commit that reached `main` without a
//! SAILER merge is named here with the decision that approved it; the audit
//! never accepts one silently.
//!
//! ```toml
//! format = "flynn-lives-allowlist/1"
//!
//! [[window]]
//! id = "break-glass-1"
//! decision = "D-033"
//! reason = "ruleset off for under a minute to land the judge shell fix"
//! commits = ["<40-hex>", "<40-hex>"]
//! ```

use serde::Deserialize;
use std::collections::BTreeMap;

pub const FORMAT: &str = "flynn-lives-allowlist/1";
pub const PATH: &str = "locks/flynn-lives-allowlist.toml";

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    #[serde(default)]
    window: Vec<Window>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Window {
    id: String,
    decision: String,
    reason: String,
    commits: Vec<String>,
}

/// commit -> "<window id> (<decision>)"
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Allowlist {
    pub commits: BTreeMap<String, String>,
}

impl Allowlist {
    pub fn parse(text: &str) -> Result<Allowlist, String> {
        let f: File = toml::from_str(text).map_err(|e| format!("allowlist: {e}"))?;
        if f.format != FORMAT {
            return Err(format!("allowlist: format must be {FORMAT}"));
        }
        let mut commits = BTreeMap::new();
        let mut ids = std::collections::BTreeSet::new();
        for w in f.window {
            if w.id.trim().is_empty() || w.reason.trim().is_empty() || w.decision.trim().is_empty()
            {
                return Err(format!(
                    "allowlist window {:?}: id, decision and reason are required",
                    w.id
                ));
            }
            if !ids.insert(w.id.clone()) {
                return Err(format!("allowlist: window id {:?} used twice", w.id));
            }
            if w.commits.is_empty() {
                return Err(format!("allowlist window {:?}: no commits", w.id));
            }
            for c in w.commits {
                if !flynn::util::is_commit(&c) {
                    return Err(format!(
                        "allowlist window {:?}: {:?} is not a full 40-hex commit id",
                        w.id,
                        flynn::util::clean(&c, 60)
                    ));
                }
                if commits
                    .insert(c.clone(), format!("{} ({})", w.id, w.decision))
                    .is_some()
                {
                    return Err(format!("allowlist: commit {c} listed twice"));
                }
            }
        }
        Ok(Allowlist { commits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(n: char) -> String {
        n.to_string().repeat(40)
    }

    #[test]
    fn parses_windows() {
        let t = format!(
            "format = \"{FORMAT}\"\n[[window]]\nid = \"w1\"\ndecision = \"D-1\"\nreason = \"r\"\ncommits = [\"{}\", \"{}\"]\n[[window]]\nid = \"w2\"\ndecision = \"D-2\"\nreason = \"r\"\ncommits = [\"{}\"]\n",
            c('a'),
            c('b'),
            c('c')
        );
        let a = Allowlist::parse(&t).unwrap();
        assert_eq!(a.commits.len(), 3);
        assert_eq!(a.commits[&c('c')], "w2 (D-2)");
        assert!(
            Allowlist::parse(&format!("format = \"{FORMAT}\"\n"))
                .unwrap()
                .commits
                .is_empty()
        );
    }

    #[test]
    fn rejects_bad_files() {
        let w = |extra: &str| {
            format!(
                "format = \"{FORMAT}\"\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\n{extra}"
            )
        };
        assert!(
            Allowlist::parse(&w("commits = [\"abc\"]\n"))
                .unwrap_err()
                .contains("40-hex")
        );
        assert!(
            Allowlist::parse(&w("commits = []\n"))
                .unwrap_err()
                .contains("no commits")
        );
        assert!(
            Allowlist::parse(&w(&format!("commits = [\"{0}\", \"{0}\"]\n", c('a'))))
                .unwrap_err()
                .contains("twice")
        );
        assert!(Allowlist::parse(&w("commits = [\"x\"]\nextra = 1\n")).is_err());
        assert!(Allowlist::parse("format = \"other\"\n").is_err());
        assert!(Allowlist::parse(&format!("format = \"{FORMAT}\"\n[[window]]\nid = \"\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{}\"]\n", c('a'))).is_err());
        let dup_id = format!(
            "format = \"{FORMAT}\"\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{}\"]\n[[window]]\nid = \"w\"\ndecision = \"D\"\nreason = \"r\"\ncommits = [\"{}\"]\n",
            c('a'),
            c('b')
        );
        assert!(
            Allowlist::parse(&dup_id)
                .unwrap_err()
                .contains("used twice")
        );
    }

    #[test]
    fn each_required_field_is_required_on_its_own() {
        for (id, dec, why) in [
            ("", "D", "r"),
            ("w", "", "r"),
            ("w", "D", ""),
            ("w", "D", "  "),
        ] {
            let t = format!(
                "format = \"{FORMAT}\"\n[[window]]\nid = \"{id}\"\ndecision = \"{dec}\"\nreason = \"{why}\"\ncommits = [\"{}\"]\n",
                c('a')
            );
            assert!(
                Allowlist::parse(&t).unwrap_err().contains("required"),
                "{id:?} {dec:?} {why:?}"
            );
        }
    }
}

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
//!
//! # Optional (W-2): a reviewed push event the activity check would flag
//! # (for example a force-push during bootstrap), by its activity id.
//! [[activity]]
//! id = 123456789
//! decision = "D-..."
//! reason = "..."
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
    #[serde(default)]
    activity: Vec<Activity>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Activity {
    id: u64,
    decision: String,
    reason: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Window {
    id: String,
    decision: String,
    reason: String,
    commits: Vec<String>,
}

/// commit -> "<window id> (<decision>)"; activity id -> "<decision>"
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Allowlist {
    pub commits: BTreeMap<String, String>,
    pub activities: BTreeMap<u64, String>,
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
        let mut activities = BTreeMap::new();
        for a in f.activity {
            if a.reason.trim().is_empty() || a.decision.trim().is_empty() || a.id == 0 {
                return Err(format!(
                    "allowlist activity {}: a non-zero id, decision and reason are required",
                    a.id
                ));
            }
            if activities.insert(a.id, a.decision).is_some() {
                return Err(format!("allowlist: activity {} listed twice", a.id));
            }
        }
        Ok(Allowlist {
            commits,
            activities,
        })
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

    /// sha256 of the allowlisted commit ids, sorted, one per line with a
    /// trailing newline. Recompute after a reviewed change with
    /// `grep -oE '"[0-9a-f]{40}"' locks/flynn-lives-allowlist.toml | tr -d '"' | sort | sha256sum`.
    const ALLOWLISTED_COMMITS_SHA256: &str =
        "sha256:b53112727a2ded154b2da7d3ca204aadab4e03bda87ab0db93378a5010be5ec0";

    #[test]
    fn the_repositorys_allowlist_parses_with_its_decisions() {
        let a =
            Allowlist::parse(include_str!("../../../locks/flynn-lives-allowlist.toml")).unwrap();
        assert_eq!(a.commits.len(), 37);
        // The exact set, not only its size: swapping one entry for another fails.
        let ids: String = a.commits.keys().map(|c| format!("{c}\n")).collect();
        assert_eq!(
            flynn::util::sha256_tag(ids.as_bytes()),
            ALLOWLISTED_COMMITS_SHA256
        );
        assert_eq!(
            a.commits["68fa22f66915fa65cd44eb63cba2f50af7ed06ff"],
            "pr5-merge-displaced (D-112)"
        );
        assert_eq!(
            a.commits["80e37770a80f2dcce339de4835a30eefce9bcdfe"],
            "allowlist-80e3777 (D-139)"
        );
        assert_eq!(
            a.commits["9b8ab85dd5f78b1a53d2f4fbcd64e166f53f53c1"],
            "break-glass-1 (D-033)"
        );
        for c in [
            "c03796369bcf0872d324e1e55f37c7796c490b96",
            "6a546936cf957e176bec0adbdc63c430570b2182",
        ] {
            assert!(
                a.commits[c].contains("(D-097: approved after the fact by Joshua 2026-12-02)"),
                "{c}"
            );
        }
        assert!(a.activities.is_empty());
    }

    #[test]
    fn reviewed_activities() {
        let t = |extra: &str| format!("format = \"{FORMAT}\"\n{extra}");
        let a = Allowlist::parse(&t(
            "[[activity]]\nid = 7\ndecision = \"D-9\"\nreason = \"r\"\n",
        ))
        .unwrap();
        assert_eq!(a.activities[&7], "D-9");
        assert!(a.commits.is_empty());
        for bad in [
            "[[activity]]\nid = 0\ndecision = \"D\"\nreason = \"r\"\n",
            "[[activity]]\nid = 1\ndecision = \" \"\nreason = \"r\"\n",
            "[[activity]]\nid = 1\ndecision = \"D\"\nreason = \"\"\n",
            "[[activity]]\nid = 1\ndecision = \"D\"\n",
            "[[activity]]\nid = 1\ndecision = \"D\"\nreason = \"r\"\nx = 1\n",
        ] {
            assert!(Allowlist::parse(&t(bad)).is_err(), "{bad}");
        }
        let twice = "[[activity]]\nid = 1\ndecision = \"D\"\nreason = \"r\"\n".repeat(2);
        assert!(Allowlist::parse(&t(&twice)).unwrap_err().contains("twice"));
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

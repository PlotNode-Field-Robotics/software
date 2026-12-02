//! Literal matchers: public canaries and the local, never-committed private identifiers.
//! Neither type implements Debug or Display for its contents, on purpose.

use crate::ids;
use std::fs;
use std::path::Path;

/// Path of the canary file relative to the repo root; it lists the canaries so it must not hit itself.
pub const CANARY_FILE: &str = "privacy/canaries.txt";

pub struct Hit {
    pub rule: &'static str,
    pub channel: Option<String>,
}

#[derive(Default)]
pub struct Matchers {
    canaries: Vec<(String, String, String)>, // (channel, lowercase value, alnum-only form)
    private: Vec<(String, Option<String>)>,  // (lowercase raw, alnum-only form for longer ids)
}

/// Shortest alnum form the joined-lines pass matches (shorter ones would match
/// across unrelated words too often).
const JOINED_MIN: usize = 8;

fn alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

impl Matchers {
    pub fn is_empty(&self) -> bool {
        self.canaries.is_empty() && self.private.is_empty()
    }

    /// Canary file lines: `<channel> <value>`; `#` comments and blanks ignored.
    pub fn parse_canaries(text: &str) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let Some((ch, val)) = l.split_once(char::is_whitespace) else {
                return Err(format!(
                    "canaries line {}: expected `<channel> <value>`",
                    i + 1
                ));
            };
            let val = val.trim();
            if val.chars().count() < 8 {
                return Err(format!(
                    "canaries line {}: value shorter than 8 characters",
                    i + 1
                ));
            }
            out.push((ch.to_string(), val.to_lowercase()));
        }
        Ok(out)
    }

    pub fn load(canary_file: &Path, private_ids: Option<&Path>) -> Result<Matchers, String> {
        let text = fs::read_to_string(canary_file)
            .map_err(|e| format!("cannot read {}: {e}", canary_file.display()))?;
        let canaries = Self::parse_canaries(&text)?;
        if canaries.is_empty() {
            return Err(format!("{} lists no canaries", canary_file.display()));
        }
        let mut lines = Vec::new();
        if let Some(p) = private_ids {
            let text =
                fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            lines = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect();
            // An empty list silently turns the private matcher off (J-09.f).
            if lines.is_empty() {
                return Err(format!("{} lists no identifiers", p.display()));
            }
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        Ok(Self::from_parts(canaries, &refs))
    }

    pub fn from_parts(canaries: Vec<(String, String)>, private: &[&str]) -> Matchers {
        let canaries = canaries
            .into_iter()
            .map(|(ch, v)| {
                let n = alnum_lower(&v);
                (ch, v, n)
            })
            .collect();
        let private = private
            .iter()
            .map(|l| {
                let norm = alnum_lower(l);
                (
                    l.to_lowercase(),
                    (norm.chars().count() >= 6).then_some(norm),
                )
            })
            .collect();
        Matchers { canaries, private }
    }

    /// Hits on one line; `skip_canaries` is set for the canary file itself. Canaries also
    /// match with separators changed or dropped (`_` for `-`, spaces; PG-05).
    pub fn check_line(&self, line: &str, skip_canaries: bool) -> Vec<Hit> {
        let mut out = Vec::new();
        let low = line.to_lowercase();
        let norm = alnum_lower(line);
        if !skip_canaries {
            for (ch, v, n) in &self.canaries {
                if low.contains(v.as_str()) || (!n.is_empty() && norm.contains(n.as_str())) {
                    out.push(Hit {
                        rule: ids::CANARY,
                        channel: Some(ch.clone()),
                    });
                }
            }
        }
        if !self.private.is_empty() {
            let hit = self.private.iter().any(|(raw, n)| {
                low.contains(raw.as_str()) || n.as_ref().is_some_and(|n| norm.contains(n.as_str()))
            });
            if hit {
                out.push(Hit {
                    rule: ids::PRIVATE_ID,
                    channel: None,
                });
            }
        }
        out
    }

    /// The joined-lines pass: canaries and longer private ids matched against the
    /// alphanumerics of the whole text, so a value wrapped over lines (or split by
    /// comment markers) is still found. Returns (1-based line where it starts, hit).
    pub fn check_joined(&self, text: &str, skip_canaries: bool) -> Vec<(usize, Hit)> {
        let (s, lines) = crate::text::alnum_stream(text);
        let mut out = Vec::new();
        let mut find = |n: &str, rule: &'static str, channel: Option<&String>| {
            if n.chars().count() < JOINED_MIN {
                return;
            }
            for (i, _) in s.match_indices(n) {
                out.push((
                    lines[i],
                    Hit {
                        rule,
                        channel: channel.cloned(),
                    },
                ));
            }
        };
        if !skip_canaries {
            for (ch, _, n) in &self.canaries {
                find(n, ids::CANARY, Some(ch));
            }
        }
        for (_, n) in &self.private {
            if let Some(n) = n {
                find(n, ids::PRIVATE_ID, None);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Matchers {
        let c = Matchers::parse_canaries("# c\nchat  CANARY-ALPHA-0001\nlog CANARY-BETA-0002\n")
            .unwrap();
        Matchers::from_parts(c, &["(520) 555-0100x", "Zork"])
    }

    #[test]
    fn canary_names_channel_case_insensitive() {
        let h = m().check_line("leak canary-alpha-0001 here", false);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].rule, ids::CANARY);
        assert_eq!(h[0].channel.as_deref(), Some("chat"));
        assert!(m().check_line("canary-alpha-0001", true).is_empty());
    }

    #[test]
    fn private_ids_match_raw_and_normalised() {
        assert_eq!(
            m().check_line("see ZORK today", false)[0].rule,
            ids::PRIVATE_ID
        );
        assert_eq!(
            m().check_line("520.555.0100X", false)[0].rule,
            ids::PRIVATE_ID
        );
        assert!(m().check_line("nothing here", false).is_empty());
    }

    #[test]
    fn canary_survives_separator_changes_and_line_wraps() {
        let m = m();
        for v in [
            "x canary_alpha_0001 y",
            "x CANARY ALPHA 0001 y",
            "x canary.alpha.0001",
        ] {
            assert_eq!(
                m.check_line(v, false)[0].channel.as_deref(),
                Some("chat"),
                "{v}"
            );
        }
        let wrapped = "first line\n// see CANARY-AL\n// PHA-0001 here\n";
        let j = m.check_joined(wrapped, false);
        assert_eq!(j.len(), 1);
        assert_eq!((j[0].0, j[0].1.rule), (2, ids::CANARY));
        assert!(m.check_joined(wrapped, true).is_empty());
        let p = m.check_joined("name zo\nrk", false);
        assert!(
            p.is_empty(),
            "private ids shorter than 8 alnum chars are not joined"
        );
        let p = m.check_joined("call 520 555\n-0100x", false);
        assert_eq!((p[0].0, p[0].1.rule), (1, ids::PRIVATE_ID));
    }

    #[test]
    fn empty_private_list_is_an_error() {
        let d = std::env::temp_dir().join(format!("pg-m-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let c = d.join("canaries.txt");
        let ids = d.join("ids.txt");
        fs::write(&c, "chat CANARY-ALPHA-0001\n").unwrap();
        fs::write(&ids, "# only comments\n\n").unwrap();
        let err = Matchers::load(&c, Some(&ids)).err().unwrap();
        assert!(err.contains("lists no identifiers"));
        fs::write(&ids, "Zorgblatt\n").unwrap();
        assert!(!Matchers::load(&c, Some(&ids)).unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn canary_parse_errors() {
        assert!(Matchers::parse_canaries("onlychannel").is_err());
        assert!(Matchers::parse_canaries("ch short").is_err());
    }
}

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
    canaries: Vec<(String, String)>,        // (channel, lowercase value)
    private: Vec<(String, Option<String>)>, // (lowercase raw, alnum-only form for longer ids)
}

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
        let mut private = Vec::new();
        if let Some(p) = private_ids {
            let text =
                fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            for l in text.lines() {
                let l = l.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                let norm = alnum_lower(l);
                private.push((
                    l.to_lowercase(),
                    (norm.chars().count() >= 6).then_some(norm),
                ));
            }
        }
        Ok(Matchers { canaries, private })
    }

    pub fn from_parts(canaries: Vec<(String, String)>, private: &[&str]) -> Matchers {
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

    /// Hits on one line; `skip_canaries` is set for the canary file itself.
    pub fn check_line(&self, line: &str, skip_canaries: bool) -> Vec<Hit> {
        let mut out = Vec::new();
        let low = line.to_lowercase();
        if !skip_canaries {
            for (ch, v) in &self.canaries {
                if low.contains(v.as_str()) {
                    out.push(Hit {
                        rule: ids::CANARY,
                        channel: Some(ch.clone()),
                    });
                }
            }
        }
        if !self.private.is_empty() {
            let norm = alnum_lower(line);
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
    fn canary_parse_errors() {
        assert!(Matchers::parse_canaries("onlychannel").is_err());
        assert!(Matchers::parse_canaries("ch short").is_err());
    }
}

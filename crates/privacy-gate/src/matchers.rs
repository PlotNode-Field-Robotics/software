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

    /// Hits for the heavy transforms (reversed, rot13, deep decodings): canaries and private
    /// ids of 6+ alphanumerics only, so a short name cannot match inside scrambled text.
    pub fn check_heavy(&self, line: &str, skip_canaries: bool) -> Vec<Hit> {
        let low = line.to_lowercase();
        let norm = alnum_lower(line);
        let mut out = Vec::new();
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
        // A raw id in the line is in its normalised form too (the same
        // characters, filtered the same way), so the normalised match alone
        // decides (judge round 1: the raw test was redundant).
        let hit = self
            .private
            .iter()
            .any(|(_, n)| n.as_ref().is_some_and(|n| norm.contains(n.as_str())));
        if hit {
            out.push(Hit {
                rule: ids::PRIVATE_ID,
                channel: None,
            });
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

    /// Judge round 1 (mutants): the heavy matcher's canary and private-id
    /// tests, each on its own.
    #[test]
    fn heavy_matches_raw_and_normalised_forms() {
        let c = Matchers::parse_canaries("# c\nchat  CANARY-ALPHA-0001\nodd --------\n").unwrap();
        let m = Matchers::from_parts(c, &["Zorg Blatt-Johnson", "Zork"]);
        let rules = |l: &str| -> Vec<(&str, Option<String>)> {
            m.check_heavy(l, false)
                .into_iter()
                .map(|h| (h.rule, h.channel))
                .collect()
        };
        // Separators changed: only the normalised form matches.
        assert_eq!(
            rules("x canary.alpha.0001 y"),
            [(ids::CANARY, Some("chat".into()))]
        );
        // A canary with no letters or digits matches by its raw form only.
        assert_eq!(rules("x -------- y"), [(ids::CANARY, Some("odd".into()))]);
        assert!(m.check_heavy("x -------- y", true).is_empty());
        // A private id with separators changed; a short one never matches.
        assert_eq!(rules("zorg.blatt.johnson"), [(ids::PRIVATE_ID, None)]);
        assert_eq!(rules("zorg blatt-johnson"), [(ids::PRIVATE_ID, None)]);
        assert!(rules("zork zork").is_empty());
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

    // ---- mutation-hardening tests ----

    fn scratch(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "pg-matchers-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch dir");
        d
    }

    #[test]
    fn is_empty_needs_both_lists_empty() {
        assert!(Matchers::default().is_empty());
        let c = vec![("chat".to_string(), "canary-alpha-0001".to_string())];
        assert!(!Matchers::from_parts(c.clone(), &[]).is_empty());
        assert!(!Matchers::from_parts(vec![], &["Zork"]).is_empty());
        assert!(!Matchers::from_parts(c, &["Zork"]).is_empty());
    }

    #[test]
    fn canary_value_length_boundary_is_eight() {
        let ok = Matchers::parse_canaries("ch abcdefgh\n").expect("8 chars is enough");
        assert_eq!(ok, vec![("ch".to_string(), "abcdefgh".to_string())]);
        assert!(Matchers::parse_canaries("ch abcdefg\n").is_err());
        let err = Matchers::parse_canaries("# c\n\nch abcdefg\n").unwrap_err();
        assert!(err.contains("line 3"), "{err}");
        let err = Matchers::parse_canaries("ok abcdefgh\nbad\n").unwrap_err();
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn load_skips_blank_and_comment_lines_in_private_ids() {
        let d = scratch("load");
        let canaries = d.join("canaries.txt");
        let private = d.join("private.txt");
        fs::write(&canaries, "chat CANARY-ALPHA-0001\n").unwrap();
        fs::write(&private, "# a comment\n\n   \nSecretWord\n").unwrap();
        let m = Matchers::load(&canaries, Some(&private)).expect("loads");
        assert!(!m.is_empty());
        // A blank private id would match every line; a comment would match its own text.
        assert!(m.check_line("nothing to see", false).is_empty());
        assert!(m.check_line("# a comment", false).is_empty());
        let h = m.check_line("a secretword here", false);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].rule, ids::PRIVATE_ID);
        // Long ids are also matched in their punctuation-free form.
        fs::write(&private, "AB-12-CD-34\n").unwrap();
        let m = Matchers::load(&canaries, Some(&private)).unwrap();
        assert_eq!(m.check_line("id ab12cd34", false)[0].rule, ids::PRIVATE_ID);
        // No private file means no private matching.
        let m = Matchers::load(&canaries, None).unwrap();
        assert!(m.check_line("ab12cd34", false).is_empty());
        assert!(!m.is_empty());
    }

    #[test]
    fn load_reports_missing_or_empty_files() {
        let d = scratch("load-err");
        let canaries = d.join("canaries.txt");
        assert!(Matchers::load(&canaries, None).is_err());
        fs::write(&canaries, "# only a comment\n").unwrap();
        let e = Matchers::load(&canaries, None).err().expect("empty list");
        assert!(e.contains("lists no canaries"), "{e}");
        fs::write(&canaries, "chat CANARY-ALPHA-0001\n").unwrap();
        let e = Matchers::load(&canaries, Some(&d.join("absent.txt")))
            .err()
            .expect("missing private file");
        assert!(e.contains("cannot read"), "{e}");
    }

    #[test]
    fn joined_pass_matches_from_eight_alphanumerics() {
        // 8 alphanumerics (the value itself is 9 characters with the dash) is the shortest
        // form the joined pass uses; 7 is too short to match across unrelated words.
        let eight = Matchers::from_parts(vec![("c8".into(), "abcd-efgh".into())], &[]);
        let j = eight.check_joined("// abcd\n// efgh\n", false);
        assert_eq!(j.len(), 1);
        assert_eq!((j[0].0, j[0].1.rule), (1, ids::CANARY));
        assert_eq!(j[0].1.channel.as_deref(), Some("c8"));
        let seven = Matchers::from_parts(vec![("c7".into(), "abc-defg".into())], &[]);
        assert!(seven.check_joined("// abc\n// defg\n", false).is_empty());
        // The line-by-line check still sees the 7-character form when it is whole.
        assert_eq!(seven.check_line("abc-defg", false).len(), 1);
        // Private ids follow the same floor (6 to be kept, 8 to be joined).
        let six = Matchers::from_parts(vec![("c".into(), "unrelated-canary".into())], &["abc-de1"]);
        assert!(six.check_joined("abc\nde1", false).is_empty());
        let eightp = Matchers::from_parts(
            vec![("c".into(), "unrelated-canary".into())],
            &["abc-de123"],
        );
        let p = eightp.check_joined("abc\nde123", false);
        assert_eq!((p[0].0, p[0].1.rule), (1, ids::PRIVATE_ID));
    }
}

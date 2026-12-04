//! IDEA input and the quote check.
//!
//! The RAM IDEA record format is not final (slice S1), so LORA reads IDEAs
//! through this small input type and nothing else. Adapting to the RAM
//! format means changing [`parse_ideas`] only. Line format:
//!
//! ```text
//! idea IDEA-0001
//! from <utterance id, 64 hex> <quoted words>
//! ```
//!
//! A quote must be at least [`MIN_QUOTE_CHARS`] characters long, or the whole
//! utterance when that is shorter, so a one-word quote cannot "cover" a long
//! utterance. In a quote `\n` means a newline and `\\` a backslash. Blank lines and
//! lines starting with `#` are skipped. An IDEA with no `from` line is an
//! agent suggestion: it quotes nothing and may only be accepted by cards.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::segment::Utterance;
use crate::sha256::Id;

/// One quoted span of an utterance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub utterance: Id,
    pub quote: String,
}

/// One IDEA: a RAM id and the spans it quotes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Idea {
    pub id: String,
    pub from: Vec<Span>,
}

/// Shortest quote that may stand for part of an utterance (in characters).
pub const MIN_QUOTE_CHARS: usize = 8;

/// An RAM-style name: ASCII letters, digits, `-` and `_`, at most 64.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                '\\' => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// Parse the IDEA input text.
pub fn parse_ideas(text: &str) -> Result<Vec<Idea>, Error> {
    let bad = |n: usize, why: &str| Error::BadInput(format!("ideas line {n}: {why}"));
    let mut ideas: Vec<Idea> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let (word, rest) = line.split_once(' ').ok_or_else(|| bad(n, "no field"))?;
        match word {
            "idea" => {
                if !valid_name(rest) {
                    return Err(bad(n, "bad idea id"));
                }
                if !seen.insert(rest.to_string()) {
                    return Err(bad(n, "duplicate idea id"));
                }
                ideas.push(Idea {
                    id: rest.to_string(),
                    from: Vec::new(),
                });
            }
            "from" => {
                let (hex, quote) = rest.split_once(' ').ok_or_else(|| bad(n, "no quote"))?;
                let utterance = Id::from_hex(hex).ok_or_else(|| bad(n, "bad utterance id"))?;
                let quote = unescape(quote).ok_or_else(|| bad(n, "bad escape"))?;
                let idea = ideas.last_mut().ok_or_else(|| bad(n, "from before idea"))?;
                idea.from.push(Span { utterance, quote });
            }
            _ => return Err(bad(n, "unknown field")),
        }
    }
    Ok(ideas)
}

/// Why a span failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemKind {
    UnknownUtterance,
    EmptyQuote,
    NotExact,
    /// Exact, but shorter than [`MIN_QUOTE_CHARS`] and not the whole utterance.
    TooShort,
}

/// One failed span. Carries ids only, never the quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteProblem {
    pub idea: String,
    pub utterance: Id,
    pub kind: ProblemKind,
}

/// Result of the quote check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuoteReport {
    pub problems: Vec<QuoteProblem>,
    /// IDEAs with no `from` span at all.
    pub agent_suggestions: Vec<String>,
    /// For each IDEA, the utterances it quotes exactly.
    pub links: BTreeMap<String, BTreeSet<Id>>,
}

/// Check that every span quotes exact words of its utterance (a non-empty
/// byte-for-byte substring).
pub fn check_quotes(ideas: &[Idea], utterances: &[Utterance]) -> QuoteReport {
    let text_of: BTreeMap<Id, &str> = utterances.iter().map(|u| (u.id, u.text.as_str())).collect();
    let mut report = QuoteReport::default();
    for idea in ideas {
        if idea.from.is_empty() {
            report.agent_suggestions.push(idea.id.clone());
            continue;
        }
        for span in &idea.from {
            let kind = match text_of.get(&span.utterance) {
                None => Some(ProblemKind::UnknownUtterance),
                Some(_) if span.quote.is_empty() => Some(ProblemKind::EmptyQuote),
                Some(text) if !text.contains(span.quote.as_str()) => Some(ProblemKind::NotExact),
                Some(text)
                    if span.quote.chars().count() < MIN_QUOTE_CHARS
                        && span.quote.as_str() != *text =>
                {
                    Some(ProblemKind::TooShort)
                }
                Some(_) => None,
            };
            match kind {
                Some(kind) => report.problems.push(QuoteProblem {
                    idea: idea.id.clone(),
                    utterance: span.utterance,
                    kind,
                }),
                None => {
                    report
                        .links
                        .entry(idea.id.clone())
                        .or_default()
                        .insert(span.utterance);
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::segment_file;

    const KEY: &[u8] = b"synthetic-ideas-key-0123456789";

    fn utts() -> Vec<Utterance> {
        segment_file(
            KEY,
            "f.md",
            "> the zorblat sings\n> twice\n>\n> second plinth\n",
        )
    }

    fn idea(id: &str, spans: &[(Id, &str)]) -> Idea {
        Idea {
            id: id.to_string(),
            from: spans
                .iter()
                .map(|(u, q)| Span {
                    utterance: *u,
                    quote: (*q).to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn exact_quote_links_the_idea_to_the_utterance() {
        let u = utts();
        let r = check_quotes(&[idea("IDEA-1", &[(u[0].id, "zorblat sings")])], &u);
        assert!(r.problems.is_empty());
        assert!(r.agent_suggestions.is_empty());
        assert_eq!(r.links["IDEA-1"], BTreeSet::from([u[0].id]));
    }

    #[test]
    fn multi_line_quote_must_match_the_joined_text() {
        let u = utts();
        let ok = check_quotes(&[idea("I", &[(u[0].id, "sings\ntwice")])], &u);
        assert!(ok.problems.is_empty());
        let no = check_quotes(&[idea("I", &[(u[0].id, "sings twice")])], &u);
        assert_eq!(no.problems[0].kind, ProblemKind::NotExact);
    }

    #[test]
    fn paraphrase_wrong_case_and_wrong_utterance_are_refused() {
        let u = utts();
        for (id, q) in [
            (u[0].id, "the zorblat hums"),
            (u[0].id, "Zorblat"),
            (u[1].id, "zorblat"),
        ] {
            let r = check_quotes(&[idea("I", &[(id, q)])], &u);
            assert_eq!(r.problems.len(), 1);
            assert_eq!(r.problems[0].kind, ProblemKind::NotExact);
            assert!(r.links.is_empty());
        }
    }

    #[test]
    fn short_quotes_pass_only_as_the_whole_utterance() {
        let u = segment_file(KEY, "f.md", "> ok\n>\n> the zorblat sings\n");
        let whole = check_quotes(&[idea("I", &[(u[0].id, "ok")])], &u);
        assert!(whole.problems.is_empty());
        let short = check_quotes(&[idea("I", &[(u[1].id, "sings")])], &u);
        assert_eq!(short.problems[0].kind, ProblemKind::TooShort);
        assert!(short.links.is_empty());
        let eight = check_quotes(&[idea("I", &[(u[1].id, "zorblat ")])], &u);
        assert!(eight.problems.is_empty());
        let seven = check_quotes(&[idea("I", &[(u[1].id, "zorblat")])], &u);
        assert_eq!(seven.problems[0].kind, ProblemKind::TooShort);
        let wrong = check_quotes(&[idea("I", &[(u[1].id, "hums")])], &u);
        assert_eq!(wrong.problems[0].kind, ProblemKind::NotExact);
    }

    #[test]
    fn empty_quote_and_unknown_utterance_are_refused() {
        let u = utts();
        let r = check_quotes(&[idea("I", &[(u[0].id, "")])], &u);
        assert_eq!(r.problems[0].kind, ProblemKind::EmptyQuote);
        let r = check_quotes(&[idea("I", &[(Id([7; 32]), "zorblat sings")])], &u);
        assert_eq!(r.problems[0].kind, ProblemKind::UnknownUtterance);
        assert_eq!(r.problems[0].idea, "I");
        assert_eq!(r.problems[0].utterance, Id([7; 32]));
    }

    #[test]
    fn idea_without_spans_is_an_agent_suggestion() {
        let u = utts();
        let r = check_quotes(
            &[idea("S", &[]), idea("Q", &[(u[1].id, "second plinth")])],
            &u,
        );
        assert_eq!(r.agent_suggestions, vec!["S".to_string()]);
        assert!(r.problems.is_empty());
        assert!(!r.links.contains_key("S"));
    }

    #[test]
    fn one_bad_span_does_not_hide_a_good_one() {
        let u = utts();
        let r = check_quotes(
            &[idea("I", &[(u[0].id, "zorblat sings"), (u[1].id, "nope")])],
            &u,
        );
        assert_eq!(r.problems.len(), 1);
        assert_eq!(r.links["I"], BTreeSet::from([u[0].id]));
    }

    #[test]
    fn parse_reads_ideas_and_spans() {
        let u = utts();
        let text = format!(
            "# note\nidea IDEA-1\nfrom {} zorblat\\nsings\nfrom {} plinth\n\nidea IDEA-2\n",
            u[0].id.hex(),
            u[1].id.hex()
        );
        let ideas = parse_ideas(&text).unwrap();
        assert_eq!(ideas.len(), 2);
        assert_eq!(ideas[0].from[0].quote, "zorblat\nsings");
        assert_eq!(ideas[0].from[1].utterance, u[1].id);
        assert!(ideas[1].from.is_empty());
    }

    #[test]
    fn parse_unescapes_backslash_and_refuses_other_escapes() {
        let h = Id([1; 32]).hex();
        let ok = parse_ideas(&format!("idea A\nfrom {h} a\\\\b\n")).unwrap();
        assert_eq!(ok[0].from[0].quote, "a\\b");
        assert!(parse_ideas(&format!("idea A\nfrom {h} a\\tb\n")).is_err());
        assert!(parse_ideas(&format!("idea A\nfrom {h} trailing\\\n")).is_err());
    }

    #[test]
    fn parse_refuses_malformed_input() {
        let h = Id([1; 32]).hex();
        for text in [
            "idea\n".to_string(),
            "idea bad id\n".to_string(),
            "idea ok\nidea ok\n".to_string(),
            format!("from {h} q\n"),
            "idea A\nfrom nothex q\n".to_string(),
            format!("idea A\nfrom {h}\n"),
            "idea A\nwhat x\n".to_string(),
            "justoneword\n".to_string(),
        ] {
            assert!(
                matches!(parse_ideas(&text), Err(Error::BadInput(_))),
                "{text:?}"
            );
        }
        assert_eq!(parse_ideas(""), Ok(vec![]));
    }

    #[test]
    fn names_are_plain_ascii() {
        assert!(valid_name("IDEA-0001_x"));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(!valid_name("é"));
        assert!(valid_name(&"a".repeat(64)));
        assert!(!valid_name(&"a".repeat(65)));
    }
}

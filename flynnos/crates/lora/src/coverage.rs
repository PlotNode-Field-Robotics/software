//! Coverage: every utterance is covered by an IDEA or has a disposition.
//!
//! A disposition input line is `disp <utterance id> <kind> [<other id>]`
//! with kind `chatter`, `context`, `question` or `superseded-by` (which
//! names the utterance that replaces it).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::segment::Utterance;
use crate::sha256::Id;

/// Why an utterance needs no IDEA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DispKind {
    Chatter,
    Context,
    Question,
    SupersededBy(Id),
}

impl DispKind {
    /// The input and certificate keyword.
    pub fn name(&self) -> &'static str {
        match self {
            DispKind::Chatter => "chatter",
            DispKind::Context => "context",
            DispKind::Question => "question",
            DispKind::SupersededBy(_) => "superseded-by",
        }
    }
}

/// One disposition line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disposition {
    pub utterance: Id,
    pub kind: DispKind,
}

/// Parse disposition input; blank lines and `#` lines are skipped.
pub fn parse_dispositions(text: &str) -> Result<Vec<Disposition>, Error> {
    let bad = |n: usize, why: &str| Error::BadInput(format!("dispositions line {n}: {why}"));
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.first() != Some(&"disp") || parts.len() < 3 {
            return Err(bad(n, "expected `disp <id> <kind>`"));
        }
        let utterance = Id::from_hex(parts[1]).ok_or_else(|| bad(n, "bad utterance id"))?;
        let kind = match (parts[2], parts.len()) {
            ("chatter", 3) => DispKind::Chatter,
            ("context", 3) => DispKind::Context,
            ("question", 3) => DispKind::Question,
            ("superseded-by", 4) => {
                DispKind::SupersededBy(Id::from_hex(parts[3]).ok_or_else(|| bad(n, "bad id"))?)
            }
            _ => return Err(bad(n, "bad kind or arguments")),
        };
        out.push(Disposition { utterance, kind });
    }
    Ok(out)
}

/// The coverage result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    /// Utterances an IDEA quotes exactly.
    pub covered: BTreeSet<Id>,
    pub disposed: BTreeMap<Id, DispKind>,
    /// Utterances with neither, in canonical order. Blocks RAM PRs.
    pub undisposed: Vec<Id>,
}

/// Compute coverage. `links` is [`crate::ideas::QuoteReport::links`], so only
/// exact quotes cover. A disposition naming an unknown utterance, a repeated
/// one, or a `superseded-by` that is unknown or points at itself is an error.
pub fn compute(
    utterances: &[Utterance],
    links: &BTreeMap<String, BTreeSet<Id>>,
    dispositions: &[Disposition],
) -> Result<Coverage, Error> {
    let known: BTreeSet<Id> = utterances.iter().map(|u| u.id).collect();
    let mut disposed = BTreeMap::new();
    for d in dispositions {
        if !known.contains(&d.utterance) {
            return Err(Error::UnknownUtterance(d.utterance.hex()));
        }
        if let DispKind::SupersededBy(by) = d.kind {
            if !known.contains(&by) || by == d.utterance {
                return Err(Error::UnknownUtterance(by.hex()));
            }
        }
        if disposed.insert(d.utterance, d.kind).is_some() {
            return Err(Error::DuplicateDisposition(d.utterance.hex()));
        }
    }
    let covered: BTreeSet<Id> = links.values().flatten().copied().collect();
    let undisposed = utterances
        .iter()
        .map(|u| u.id)
        .filter(|id| !covered.contains(id) && !disposed.contains_key(id))
        .collect();
    Ok(Coverage {
        covered,
        disposed,
        undisposed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::segment_file;

    const KEY: &[u8] = b"synthetic-coverage-key-0123456";

    fn utts() -> Vec<Utterance> {
        segment_file(KEY, "f.md", "> aa\n>\n> bb\n>\n> cc\n>\n> dd\n")
    }

    fn links(pairs: &[(&str, Id)]) -> BTreeMap<String, BTreeSet<Id>> {
        let mut m: BTreeMap<String, BTreeSet<Id>> = BTreeMap::new();
        for (k, v) in pairs {
            m.entry((*k).to_string()).or_default().insert(*v);
        }
        m
    }

    #[test]
    fn nothing_covered_means_everything_undisposed_in_order() {
        let u = utts();
        let c = compute(&u, &BTreeMap::new(), &[]).unwrap();
        assert_eq!(c.undisposed, u.iter().map(|x| x.id).collect::<Vec<_>>());
        assert!(c.covered.is_empty());
    }

    #[test]
    fn covered_or_disposed_leaves_only_the_rest() {
        let u = utts();
        let d = [
            Disposition {
                utterance: u[1].id,
                kind: DispKind::Chatter,
            },
            Disposition {
                utterance: u[2].id,
                kind: DispKind::SupersededBy(u[3].id),
            },
        ];
        let c = compute(&u, &links(&[("I", u[0].id)]), &d).unwrap();
        assert_eq!(c.undisposed, vec![u[3].id]);
        assert_eq!(c.covered, BTreeSet::from([u[0].id]));
        assert_eq!(c.disposed.len(), 2);
    }

    #[test]
    fn full_coverage_has_no_undisposed() {
        let u = utts();
        let d: Vec<Disposition> = u[2..]
            .iter()
            .map(|x| Disposition {
                utterance: x.id,
                kind: DispKind::Context,
            })
            .collect();
        let c = compute(&u, &links(&[("I", u[0].id), ("J", u[1].id)]), &d).unwrap();
        assert!(c.undisposed.is_empty());
    }

    #[test]
    fn utterance_both_covered_and_disposed_is_fine() {
        let u = utts();
        let d = [Disposition {
            utterance: u[0].id,
            kind: DispKind::Question,
        }];
        let c = compute(&u, &links(&[("I", u[0].id)]), &d).unwrap();
        assert!(!c.undisposed.contains(&u[0].id));
    }

    #[test]
    fn bad_dispositions_are_errors() {
        let u = utts();
        let ghost = Id([5; 32]);
        let unknown = [Disposition {
            utterance: ghost,
            kind: DispKind::Chatter,
        }];
        assert!(matches!(
            compute(&u, &BTreeMap::new(), &unknown),
            Err(Error::UnknownUtterance(_))
        ));
        let dup = [
            Disposition {
                utterance: u[0].id,
                kind: DispKind::Chatter,
            },
            Disposition {
                utterance: u[0].id,
                kind: DispKind::Context,
            },
        ];
        assert!(matches!(
            compute(&u, &BTreeMap::new(), &dup),
            Err(Error::DuplicateDisposition(_))
        ));
        for by in [ghost, u[0].id] {
            let d = [Disposition {
                utterance: u[0].id,
                kind: DispKind::SupersededBy(by),
            }];
            assert!(matches!(
                compute(&u, &BTreeMap::new(), &d),
                Err(Error::UnknownUtterance(_))
            ));
        }
    }

    #[test]
    fn parse_reads_every_kind() {
        let a = Id([1; 32]).hex();
        let b = Id([2; 32]).hex();
        let text = format!("# c\ndisp {a} chatter\ndisp {a} context\n\ndisp {a} question\ndisp {a} superseded-by {b}\n");
        let d = parse_dispositions(&text).unwrap();
        let kinds: Vec<&str> = d.iter().map(|x| x.kind.name()).collect();
        assert_eq!(
            kinds,
            vec!["chatter", "context", "question", "superseded-by"]
        );
        assert_eq!(d[3].kind, DispKind::SupersededBy(Id([2; 32])));
        assert_eq!(d[0].utterance, Id([1; 32]));
    }

    #[test]
    fn parse_refuses_malformed_lines() {
        let a = Id([1; 32]).hex();
        for text in [
            "disp\n".to_string(),
            format!("disp {a}\n"),
            format!("disp {a} chatter extra\n"),
            format!("disp {a} superseded-by\n"),
            format!("disp {a} superseded-by nothex\n"),
            format!("disp {a} whatever\n"),
            "disp nothex chatter\n".to_string(),
            format!("note {a} chatter\n"),
        ] {
            assert!(
                matches!(parse_dispositions(&text), Err(Error::BadInput(_))),
                "{text:?}"
            );
        }
        assert_eq!(parse_dispositions(""), Ok(vec![]));
    }
}

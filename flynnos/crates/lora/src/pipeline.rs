//! The whole check, as one pure function; the binary only does file i/o.

use crate::cert::{build, Certificate};
use crate::coverage::{compute, parse_dispositions, Coverage};
use crate::error::Error;
use crate::ideas::{check_quotes, parse_ideas, ProblemKind, QuoteReport};
use crate::segment::SourceFile;
use crate::state::{advance, State};

/// Everything one run produces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub state: State,
    pub certificate: Certificate,
    pub quotes: QuoteReport,
    pub coverage: Coverage,
    pub utterance_count: usize,
}

impl Outcome {
    /// True when every quote is exact and no utterance is undisposed.
    pub fn clean(&self) -> bool {
        self.quotes.problems.is_empty() && self.coverage.undisposed.is_empty()
    }

    /// A plain report of ids and counts only, never source text.
    pub fn report(&self) -> String {
        let mut out = format!(
            "utterances {}\ncovered {}\ndisposed {}\nundisposed {}\nquote-problems {}\nagent-suggestions {}\n",
            self.utterance_count,
            self.coverage.covered.len(),
            self.coverage.disposed.len(),
            self.coverage.undisposed.len(),
            self.quotes.problems.len(),
            self.quotes.agent_suggestions.len(),
        );
        for id in &self.coverage.undisposed {
            out.push_str(&format!("undisposed {}\n", id.hex()));
        }
        for p in &self.quotes.problems {
            let why = match p.kind {
                ProblemKind::UnknownUtterance => "unknown-utterance",
                ProblemKind::EmptyQuote => "empty-quote",
                ProblemKind::NotExact => "not-exact",
                ProblemKind::TooShort => "too-short",
            };
            out.push_str(&format!(
                "quote-problem {} {} {}\n",
                p.idea,
                p.utterance.hex(),
                why
            ));
        }
        out
    }
}

/// Run every step. `Err` means a hard refusal (an edited source, bad input);
/// quote problems and undisposed utterances come back in the [`Outcome`].
pub fn run(
    key: &[u8],
    old: &State,
    sources: &[SourceFile],
    ideas_text: &str,
    dispositions_text: &str,
) -> Result<Outcome, Error> {
    let ideas = parse_ideas(ideas_text)?;
    let dispositions = parse_dispositions(dispositions_text)?;
    let (state, utterances) = advance(key, old, sources)?;
    let quotes = check_quotes(&ideas, &utterances);
    let coverage = compute(&utterances, &quotes.links, &dispositions)?;
    let certificate = build(&state.leaves, &coverage, &quotes);
    certificate.validate()?;
    Ok(Outcome {
        state,
        certificate,
        quotes,
        coverage,
        utterance_count: utterances.len(),
    })
}

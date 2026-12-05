//! Question cards in BITS probe shape, and the text the owner reads.
//!
//! A card's situation is a canonical probe text ([`probe_text`],
//! [`PROBE_FORMAT`]): the requirement id, the hash of the rule text the owner
//! reads, the scenario (id and text hash) if there is one, then start state,
//! commands and faults. So the signature pins the rule's wording too. Its SHA-256 is the
//! `situation` of the answer in the signed `kind answer` envelope, and the
//! same text replays later against CLU (stage 3/4). The card text
//! ([`Card::text`]) is drawn only from the validated corpus: the readings are
//! shown sorted, with no formaliser names, so the owner predicts blind.

use super::recognizer::{Agreed, Dispute};
use super::{Corpus, NEITHER, Probe, Req, Scenario};
use crate::util::{sha256_hex, sha256_tag};

/// The probe text format name.
pub const PROBE_FORMAT: &str = "bits-probe/2";

/// Why the card is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardKind {
    /// The formalisers disagree.
    Dispute,
    /// They agree; a random check against collapse.
    SpotCheck,
}

/// One question card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// `<req>.<scenario>`, or `<req>.p<10 hex of the situation>`.
    pub id: String,
    pub req: String,
    pub kind: CardKind,
    /// The canonical BITS probe text.
    pub probe_text: String,
    /// `sha256:<hex>` of `probe_text`.
    pub situation: String,
    /// The allowed answers: outcomes sorted, then [`NEITHER`].
    pub choices: Vec<String>,
    /// What the owner reads.
    pub text: String,
}

/// The canonical probe text of a situation. `rule` is the exact rule text
/// the card shows; its SHA-256 is a line of the text, so the signed
/// situation covers the wording the owner saw.
pub fn probe_text(req: &str, rule: &str, scenario: Option<&Scenario>, p: &Probe) -> String {
    let mut s = format!(
        "{PROBE_FORMAT}\nreq {req}\nrule-sha256 {}\n",
        sha256_hex(rule.as_bytes())
    );
    if let Some(sc) = scenario {
        s.push_str(&format!(
            "scenario {}\nscenario-sha256 {}\n",
            sc.id,
            sha256_hex(sc.text.as_bytes())
        ));
    }
    s.push_str(&p.lines());
    s
}

fn letter(i: usize) -> char {
    (b'A' + i as u8) as char
}

fn join_or(items: Vec<String>, sep: &str) -> String {
    if items.is_empty() {
        "(none)".into()
    } else {
        items.join(sep)
    }
}

/// Build a card. `outcomes` are the readings to offer (any order).
pub fn card(
    q: &Req,
    scenario: Option<&Scenario>,
    p: &Probe,
    mut outcomes: Vec<String>,
    kind: CardKind,
) -> Card {
    let probe_text = probe_text(&q.id, &q.text, scenario, p);
    let situation = sha256_tag(probe_text.as_bytes());
    let id = match scenario {
        Some(sc) => format!("{}.{}", q.id, sc.id),
        None => format!("{}.p{}", q.id, &situation[7..17]),
    };
    outcomes.sort();
    outcomes.dedup();
    outcomes.push(NEITHER.into());
    let why = match kind {
        CardKind::Dispute => "dispute",
        CardKind::SpotCheck => "spot check",
    };
    let mut t = format!("QUORRA QUESTION {id}  ({why})\n");
    t.push_str(&format!("rule       {}\n", q.text));
    if let Some(sc) = scenario {
        t.push_str(&format!("situation  {}\n", sc.text));
    }
    let shown = scenario.is_none() || p.size() > 0;
    if shown {
        t.push_str(&format!(
            "start      {}\n",
            join_or(
                p.start.iter().map(|(k, v)| format!("{k}={v}")).collect(),
                ", "
            )
        ));
        t.push_str(&format!(
            "commands   {}\n",
            join_or(
                p.commands
                    .iter()
                    .enumerate()
                    .map(|(i, c)| format!("{}. {c}", i + 1))
                    .collect(),
                "  "
            )
        ));
        t.push_str(&format!("faults     {}\n", join_or(p.faults.clone(), ", ")));
    }
    t.push_str("What should happen?\n");
    let last = outcomes.len() - 1;
    for (i, o) in outcomes.iter().enumerate() {
        let l = if i == last { 'N' } else { letter(i) };
        t.push_str(&format!("  {l}) {o}\n"));
    }
    t.push_str(&format!("probe      {situation}\n"));
    Card {
        id,
        req: q.id.clone(),
        kind,
        probe_text,
        situation,
        choices: outcomes,
        text: t,
    }
}

fn find<'a>(
    c: &'a Corpus,
    req: &str,
    scenario: Option<&str>,
) -> Option<(&'a Req, Option<&'a Scenario>)> {
    let q = c.reqs.iter().find(|q| q.id == req)?;
    match scenario {
        None => Some((q, None)),
        Some(id) => q
            .scenarios
            .iter()
            .find(|s| s.id == id)
            .map(|s| (q, Some(s))),
    }
}

/// The dispute cards, in RECOGNIZER's order. Unknown ids are skipped.
pub fn dispute_cards(c: &Corpus, ds: &[Dispute]) -> Vec<Card> {
    ds.iter()
        .filter_map(|d| {
            let (q, s) = find(c, &d.req, d.scenario.as_deref())?;
            Some(card(q, s, &d.probe, d.outcomes(), CardKind::Dispute))
        })
        .collect()
}

/// Spot-check cards: every label of the requirement is offered, so the
/// card does not give away what the formalisers agreed on.
pub fn spot_cards(c: &Corpus, agreed: &[Agreed]) -> Vec<Card> {
    agreed
        .iter()
        .filter_map(|a| {
            let (q, s) = find(c, &a.req, a.scenario.as_deref())?;
            Some(card(q, s, &a.probe, q.labels.clone(), CardKind::SpotCheck))
        })
        .collect()
}

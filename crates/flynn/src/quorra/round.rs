//! The round planner and the answers of a round (D-166 #1).
//!
//! One round is one press: about five question cards, plus RAM approvals
//! accepted as one list. Requirements with zero disagreements go in that
//! list (Batch A); design-detail ones (Batch B) go in it too but are shown
//! as a veto list, and any the owner vetoes are taken out before signing.
//! A requirement with an open question is never in the list (ambiguity
//! gate): its text is rewritten after the answer, so it is accepted in a
//! later round at its new revision.
//!
//! The list is enforced, not trusted: an item goes in only with a
//! RECOGNIZER [`Run`] on the same corpus digest that checked at least one
//! case and found zero disputes (D-166 #1).
//!
//! Spot checks (build-gate-tower §5.3 step 5): with [`Options::spot_check`]
//! on, each round asks one agreed case, picked by [`seed`] from the corpus
//! digest and the previous answer envelope's digest, so anyone can redo the
//! pick. Every round records the seed; the round's RAM CARD record is to
//! carry it next to the envelope digest.
//!
//! [`answers`] turns the owner's choices into the `what.answers` of a
//! `kind answer` envelope ([`crate::approval::What::answer`]).

use super::recognizer::Run;
use super::render::{Card, CardKind};
use crate::approval::answer::{ANSWERS_MAX, APPROVES_MAX, Answer, is_ram_approval};
use crate::util::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

/// About five questions per round (D-064, D-166 #1).
pub const QUESTIONS_PER_ROUND: usize = 5;

/// Which acceptance batch a requirement is in (S6 req-batches).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Batch {
    /// Accepted as one signed list.
    A,
    /// Design detail: in the list, shown as a veto list.
    B,
    /// Needs its own question card(s).
    Individual,
}

/// One requirement waiting for the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub batch: Batch,
    /// How many other items wait on it; higher goes first.
    pub blocks: u32,
    /// `ID:accept:rev:phash`, for an item with no open card.
    pub approval: Option<String>,
    /// Its open question cards.
    pub cards: Vec<Card>,
}

/// One press.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub number: usize,
    pub cards: Vec<Card>,
    /// Sorted, unique: the envelope's `approves` before vetoes.
    pub approves: Vec<String>,
    /// The Batch B part of `approves`, shown so the owner can veto.
    pub veto: Vec<String>,
    /// The spot-check seed ([`seed`]), the same for every round of a plan.
    pub seed: String,
}

/// How to plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Most cards per round, the spot check included.
    pub per_round: usize,
    /// The corpus digest every run must be bound to.
    pub corpus: String,
    /// The digest of the previous answer envelope, if any.
    pub previous: Option<String>,
    /// One seeded spot check per round (default on; owner question Q-D).
    pub spot_check: bool,
}

impl Options {
    /// [`QUESTIONS_PER_ROUND`] cards, spot checks on, no previous envelope.
    pub fn new(corpus: &str) -> Options {
        Options {
            per_round: QUESTIONS_PER_ROUND,
            corpus: corpus.into(),
            previous: None,
            spot_check: true,
        }
    }
}

/// The spot-check seed: SHA-256 (hex) of `quorra-seed/1`, the corpus digest
/// and the previous envelope digest (`none` for the first round).
pub fn seed(corpus: &str, previous: Option<&str>) -> String {
    sha256_hex(format!("quorra-seed/1\n{corpus}\n{}\n", previous.unwrap_or("none")).as_bytes())
}

fn check_item(it: &Item) -> Result<(), String> {
    let id = crate::util::clean(&it.id, 40);
    if let Some(c) = it.cards.iter().find(|c| c.req != it.id) {
        return Err(format!(
            "{id}: card {} is for another requirement",
            crate::util::clean(&c.id, 64)
        ));
    }
    match (&it.approval, it.cards.is_empty(), it.batch) {
        (Some(_), false, _) => Err(format!(
            "{id} has open questions, so it cannot be accepted in this list"
        )),
        (_, true, Batch::Individual) => Err(format!(
            "{id} needs a question card (a spot check when the formalisers agree)"
        )),
        (None, true, _) => Err(format!("{id} has neither an approval nor a card")),
        (Some(a), true, _) => {
            let ok = is_ram_approval(a)
                && a.split(':').next() == Some(it.id.as_str())
                && a.split(':').nth(1) == Some("accept");
            if ok {
                Ok(())
            } else {
                Err(format!("{id}: approval is not {id}:accept:rev:phash"))
            }
        }
        (None, false, _) => Ok(()),
    }
}

fn check_runs(items: &[Item], runs: &[Run], corpus: &str) -> Result<(), String> {
    if runs.iter().any(|r| r.corpus != corpus) {
        return Err("a RECOGNIZER run is bound to another corpus".into());
    }
    for it in items.iter().filter(|it| it.approval.is_some()) {
        if !runs
            .iter()
            .any(|r| r.req == it.id && r.disputes == 0 && r.cases > 0)
        {
            return Err(format!(
                "{} has no zero-dispute RECOGNIZER run on this corpus",
                crate::util::clean(&it.id, 40)
            ));
        }
    }
    Ok(())
}

/// Plan the rounds. Cards go by `blocks` (most first) then id, a
/// requirement's cards kept in one round when they fit; at most
/// `per_round` cards (one of them the spot check, from `spots`, when on)
/// and [`APPROVES_MAX`] approvals per round, the approvals from round 1 on.
pub fn plan(
    items: &[Item],
    runs: &[Run],
    spots: &[Card],
    o: &Options,
) -> Result<Vec<Round>, String> {
    let min = 1 + usize::from(o.spot_check);
    if o.per_round < min || o.per_round > ANSWERS_MAX {
        return Err(format!("per_round must be {min} to {ANSWERS_MAX}"));
    }
    let per_round = o.per_round - usize::from(o.spot_check);
    let mut ids = BTreeSet::new();
    let mut card_ids = BTreeSet::new();
    for it in items {
        check_item(it)?;
        if !ids.insert(&it.id) {
            return Err(format!("duplicate item {}", crate::util::clean(&it.id, 40)));
        }
    }
    let all_cards = items.iter().flat_map(|it| &it.cards).chain(spots);
    for c in all_cards {
        if !card_ids.insert(&c.id) {
            return Err(format!("duplicate card {}", crate::util::clean(&c.id, 64)));
        }
    }
    if let Some(c) = spots.iter().find(|c| c.kind != CardKind::SpotCheck) {
        return Err(format!(
            "{} is not a spot check",
            crate::util::clean(&c.id, 64)
        ));
    }
    check_runs(items, runs, &o.corpus)?;
    let seed = seed(&o.corpus, o.previous.as_deref());
    let mut picks: Vec<(String, &Card)> = if o.spot_check {
        spots
            .iter()
            .map(|c| (sha256_hex(format!("{seed}\n{}", c.situation).as_bytes()), c))
            .collect()
    } else {
        Vec::new()
    };
    picks.sort_by(|a, b| a.0.cmp(&b.0));
    let mut order: Vec<&Item> = items.iter().filter(|it| !it.cards.is_empty()).collect();
    order.sort_by(|a, b| b.blocks.cmp(&a.blocks).then_with(|| a.id.cmp(&b.id)));
    let mut chunks: Vec<Vec<Card>> = Vec::new();
    let mut cur: Vec<Card> = Vec::new();
    for it in order {
        if !cur.is_empty() && cur.len() + it.cards.len() > per_round {
            chunks.push(std::mem::take(&mut cur));
        }
        for c in &it.cards {
            if cur.len() == per_round {
                chunks.push(std::mem::take(&mut cur));
            }
            cur.push(c.clone());
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    let mut approves: Vec<(String, bool)> = items
        .iter()
        .filter_map(|it| it.approval.clone().map(|a| (a, it.batch == Batch::B)))
        .collect();
    approves.sort();
    let lists: Vec<&[(String, bool)]> = approves.chunks(APPROVES_MAX).collect();
    let n = chunks.len().max(lists.len());
    Ok((0..n)
        .map(|i| {
            let list = lists.get(i).copied().unwrap_or_default();
            let mut cards = chunks.get(i).cloned().unwrap_or_default();
            cards.extend(picks.get(i).map(|(_, c)| (*c).clone()));
            Round {
                number: i + 1,
                cards,
                approves: list.iter().map(|(a, _)| a.clone()).collect(),
                veto: list
                    .iter()
                    .filter(|(_, b)| *b)
                    .map(|(a, _)| a.clone())
                    .collect(),
                seed: seed.clone(),
            }
        })
        .collect())
}

/// The approvals left after the owner vetoes some of the round's veto list.
pub fn after_veto(r: &Round, vetoed: &[String]) -> Result<Vec<String>, String> {
    if let Some(v) = vetoed.iter().find(|v| !r.veto.contains(v)) {
        return Err(format!(
            "{} is not on round {}'s veto list",
            crate::util::clean(v, 120),
            r.number
        ));
    }
    Ok(r.approves
        .iter()
        .filter(|a| !vetoed.contains(a))
        .cloned()
        .collect())
}

/// The round's answers for the envelope: every card answered with one of
/// its choices, nothing else, sorted by card id.
pub fn answers(r: &Round, choices: &BTreeMap<String, String>) -> Result<Vec<Answer>, String> {
    if let Some(k) = choices
        .keys()
        .find(|k| !r.cards.iter().any(|c| &c.id == *k))
    {
        return Err(format!(
            "{} is not a card of this round",
            crate::util::clean(k, 64)
        ));
    }
    let mut out = Vec::new();
    for c in &r.cards {
        match choices.get(&c.id) {
            Some(ch) if c.choices.contains(ch) => out.push(Answer {
                card: c.id.clone(),
                situation: c.situation.clone(),
                choice: ch.clone(),
                note_sha256: None,
            }),
            Some(_) => return Err(format!("{}: not one of the choices", c.id)),
            None => return Err(format!("{}: no answer", c.id)),
        }
    }
    out.sort_by(|a, b| a.card.cmp(&b.card));
    Ok(out)
}

/// Contradiction check (D-064): situations answered differently, sorted.
/// Each goes back to the owner as one question.
pub fn contradictions(all: &[Answer]) -> Vec<String> {
    let mut seen: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for a in all {
        seen.entry(&a.situation).or_default().insert(&a.choice);
    }
    seen.into_iter()
        .filter(|(_, c)| c.len() > 1)
        .map(|(s, _)| s.to_string())
        .collect()
}

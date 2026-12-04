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
//! [`answers`] turns the owner's choices into the `what.answers` of a
//! `kind answer` envelope ([`crate::approval::What::answer`]).

use super::render::Card;
use crate::approval::answer::{ANSWERS_MAX, APPROVES_MAX, Answer, is_ram_approval};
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
}

fn check_item(it: &Item) -> Result<(), String> {
    let id = crate::util::clean(&it.id, 40);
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

/// Plan the rounds. Cards go by `blocks` (most first) then id, a
/// requirement's cards kept in one round when they fit; at most
/// `per_round` cards and [`APPROVES_MAX`] approvals per round, the
/// approvals from round 1 on.
pub fn plan(items: &[Item], per_round: usize) -> Result<Vec<Round>, String> {
    if per_round == 0 || per_round > ANSWERS_MAX {
        return Err(format!("per_round must be 1 to {ANSWERS_MAX}"));
    }
    let mut ids = BTreeSet::new();
    let mut card_ids = BTreeSet::new();
    for it in items {
        check_item(it)?;
        if !ids.insert(&it.id) {
            return Err(format!("duplicate item {}", crate::util::clean(&it.id, 40)));
        }
        for c in &it.cards {
            if !card_ids.insert(&c.id) {
                return Err(format!("duplicate card {}", crate::util::clean(&c.id, 64)));
            }
        }
    }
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
            Round {
                number: i + 1,
                cards: chunks.get(i).cloned().unwrap_or_default(),
                approves: list.iter().map(|(a, _)| a.clone()).collect(),
                veto: list
                    .iter()
                    .filter(|(_, b)| *b)
                    .map(|(a, _)| a.clone())
                    .collect(),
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

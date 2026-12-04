//! RECOGNIZER: find where the formalisers disagree and shrink each case.
//!
//! Two sources of disagreement, both deterministic:
//! - a scenario the formalisers labelled differently (the E6 method);
//! - a probe of a requirement's [`Space`] on which their toy models give
//!   different outcomes. The search enumerates every probe (state values ×
//!   command subsets in the space's order × fault subsets); each
//!   disagreement is shrunk greedily (drop a command, drop a fault, put a
//!   state key back to its default) while the formalisers still split the
//!   same way (the same outcome for each, [`grouping`]), so the result is
//!   minimal: no single removal keeps the dispute. Shrunk probes are
//!   de-duplicated.
//!
//! Advisory readings (D-107) take part like the others: a case is agreed
//! only when every reading agrees, so they can add disputes and nothing
//! else. [`runs`] summarises the result per requirement, bound to the
//! corpus digest, for the round planner.
//!
//! The result names the readings by outcome only; which formaliser said what
//! is kept for the record and never put on a card (the owner answers blind).

use super::{Corpus, Model, Probe, Req, Space};
use crate::util::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

/// One disagreement, ready to become a question card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispute {
    pub req: String,
    /// The scenario it came from; `None` for a searched probe.
    pub scenario: Option<String>,
    /// The (shrunk) situation.
    pub probe: Probe,
    /// Outcome to the formalisers who gave it.
    pub readings: BTreeMap<String, Vec<String>>,
}

impl Dispute {
    /// The distinct outcomes, sorted.
    pub fn outcomes(&self) -> Vec<String> {
        self.readings.keys().cloned().collect()
    }
}

/// An agreed case, a candidate for a spot check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    pub req: String,
    pub scenario: Option<String>,
    pub probe: Probe,
    pub outcome: String,
}

fn group(pairs: impl IntoIterator<Item = (String, String)>) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (who, label) in pairs {
        m.entry(label).or_default().push(who);
    }
    m
}

fn models<'a>(c: &'a Corpus, q: &Req) -> Vec<(&'a str, &'a Model)> {
    c.readings
        .iter()
        .filter_map(|r| r.models.get(&q.id).map(|m| (r.formaliser.as_str(), m)))
        .collect()
}

/// Outcome to the formalisers who gave it, for `p`.
pub fn grouping(ms: &[(&str, &Model)], p: &Probe, sp: &Space) -> BTreeMap<String, Vec<String>> {
    group(
        ms.iter()
            .map(|(w, m)| (w.to_string(), m.eval(p, sp).to_string())),
    )
}

/// Whether the models disagree on `p`.
pub fn disagree(ms: &[(&str, &Model)], p: &Probe, sp: &Space) -> bool {
    grouping(ms, p, sp).len() > 1
}

/// Every probe of `sp`, in a fixed order: state values (keys sorted, each
/// key's values in order, a default left unset), then command subsets by
/// size, then fault subsets.
pub fn enumerate(sp: &Space) -> Vec<Probe> {
    let mut states = vec![BTreeMap::new()];
    for (k, vs) in &sp.start {
        let mut next = Vec::new();
        for s in &states {
            for (i, v) in vs.iter().enumerate() {
                let mut s2: BTreeMap<String, String> = s.clone();
                if i > 0 {
                    s2.insert(k.clone(), v.clone());
                }
                next.push(s2);
            }
        }
        states = next;
    }
    let mut cmds: Vec<Vec<String>> = Vec::new();
    for k in 0..=sp.max_commands {
        subsets(&sp.commands, k, 0, &mut Vec::new(), &mut cmds);
    }
    let mut faults: Vec<Vec<String>> = Vec::new();
    for k in 0..=sp.faults.len() {
        subsets(&sp.faults, k, 0, &mut Vec::new(), &mut faults);
    }
    let mut out = Vec::new();
    for s in &states {
        for c in &cmds {
            for f in &faults {
                out.push(Probe {
                    start: s.clone(),
                    commands: c.clone(),
                    faults: f.clone(),
                });
            }
        }
    }
    out
}

fn subsets(
    items: &[String],
    k: usize,
    from: usize,
    cur: &mut Vec<String>,
    out: &mut Vec<Vec<String>>,
) {
    if cur.len() == k {
        out.push(cur.clone());
        return;
    }
    for i in from..items.len() {
        cur.push(items[i].clone());
        subsets(items, k, i + 1, cur, out);
        cur.pop();
    }
}

/// The candidate one step smaller than `p`, in a fixed order: drop each
/// command, then each fault, then unset each state key.
pub fn smaller(p: &Probe) -> Vec<Probe> {
    let mut out = Vec::new();
    for i in 0..p.commands.len() {
        let mut q = p.clone();
        q.commands.remove(i);
        out.push(q);
    }
    for i in 0..p.faults.len() {
        let mut q = p.clone();
        q.faults.remove(i);
        out.push(q);
    }
    for k in p.start.keys() {
        let mut q = p.clone();
        q.start.remove(k);
        out.push(q);
    }
    out
}

/// Shrink `p` while `still` holds: take the first smaller candidate that
/// keeps it, until none does.
pub fn shrink(p: &Probe, still: &dyn Fn(&Probe) -> bool) -> Probe {
    let mut cur = p.clone();
    while let Some(next) = smaller(&cur).into_iter().find(|q| still(q)) {
        cur = next;
    }
    cur
}

/// Search one requirement's space: every disagreement, shrunk and
/// de-duplicated, fewest parts first; and every agreed probe.
pub fn search(c: &Corpus, q: &Req) -> (Vec<Dispute>, Vec<Agreed>) {
    let Some(sp) = &q.space else {
        return (Vec::new(), Vec::new());
    };
    let ms = models(c, q);
    let mut found: BTreeSet<(usize, Probe)> = BTreeSet::new();
    let mut agreed = Vec::new();
    for p in enumerate(sp) {
        let got = grouping(&ms, &p, sp);
        if got.len() > 1 {
            let s = shrink(&p, &|x| grouping(&ms, x, sp) == got);
            found.insert((s.size(), s));
        } else if let Some(outcome) = got.into_keys().next() {
            agreed.push(Agreed {
                req: q.id.clone(),
                scenario: None,
                probe: p,
                outcome,
            });
        }
    }
    let disputes = found
        .into_iter()
        .map(|(_, p)| Dispute {
            req: q.id.clone(),
            scenario: None,
            readings: grouping(&ms, &p, sp),
            probe: p,
        })
        .collect();
    (disputes, agreed)
}

/// Compare the scenario labels of one requirement.
pub fn table(c: &Corpus, q: &Req) -> (Vec<Dispute>, Vec<Agreed>) {
    let mut disputes = Vec::new();
    let mut agreed = Vec::new();
    for s in &q.scenarios {
        let got = group(c.readings.iter().filter_map(|r| {
            r.labels
                .get(&s.id)
                .map(|l| (r.formaliser.clone(), l.clone()))
        }));
        if got.len() > 1 {
            disputes.push(Dispute {
                req: q.id.clone(),
                scenario: Some(s.id.clone()),
                probe: s.probe.clone(),
                readings: got,
            });
        } else if let Some(outcome) = got.into_keys().next() {
            agreed.push(Agreed {
                req: q.id.clone(),
                scenario: Some(s.id.clone()),
                probe: s.probe.clone(),
                outcome,
            });
        }
    }
    (disputes, agreed)
}

/// RECOGNIZER over a whole corpus: per requirement, the table disputes then
/// the searched ones; and the agreed cases.
pub fn run(c: &Corpus) -> (Vec<Dispute>, Vec<Agreed>) {
    let mut disputes = Vec::new();
    let mut agreed = Vec::new();
    for q in &c.reqs {
        for (d, a) in [table(c, q), search(c, q)] {
            disputes.extend(d);
            agreed.extend(a);
        }
    }
    (disputes, agreed)
}

/// `k` agreed cases for a spot check, picked by `seed` without a random
/// source: the cases sorted by SHA-256 of `seed`, requirement, scenario and
/// probe, then the first `k`. The same seed always picks the same cases.
pub fn spot_checks(agreed: &[Agreed], k: usize, seed: &str) -> Vec<Agreed> {
    let mut keyed: Vec<(String, &Agreed)> = agreed
        .iter()
        .map(|a| {
            let key = format!(
                "{seed}\n{}\n{}\n{}",
                a.req,
                a.scenario.as_deref().unwrap_or(""),
                a.probe.lines()
            );
            (sha256_hex(key.as_bytes()), a)
        })
        .collect();
    keyed.sort_by(|x, y| x.0.cmp(&y.0));
    keyed.into_iter().take(k).map(|(_, a)| a.clone()).collect()
}

/// RECOGNIZER's result for one requirement, as the planner needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub req: String,
    /// [`super::corpus_digest`] of the corpus it ran on.
    pub corpus: String,
    /// How many cases were checked: scenarios plus searched probes.
    pub cases: usize,
    pub disputes: usize,
}

/// Per requirement, in corpus order: cases checked and disputes found.
pub fn runs(c: &Corpus, corpus: &str) -> Vec<Run> {
    c.reqs
        .iter()
        .map(|q| {
            let (td, _) = table(c, q);
            let (sd, _) = search(c, q);
            Run {
                req: q.id.clone(),
                corpus: corpus.to_string(),
                cases: q.scenarios.len() + q.space.as_ref().map_or(0, |sp| enumerate(sp).len()),
                disputes: td.len() + sd.len(),
            }
        })
        .collect()
}

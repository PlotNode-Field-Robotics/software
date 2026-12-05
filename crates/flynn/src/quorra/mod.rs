//! QUORRA: predict-first intent (D-007 #19; build-gate-tower §5.3, §5.5).
//!
//! The deterministic half of the loop. Formalisers (Claude subagents, one a
//! contrarian; brief in `docs/quorra-formaliser-brief.txt`) read a
//! requirement's English alone and hand back either a label for every
//! scenario of a corpus, or a toy model (ordered rules over a small probe
//! space). Everything after that is plain code, so no model writes what the
//! owner reads:
//! - [`recognizer`]: RECOGNIZER, the disagreement search and the shrinker;
//! - [`render`]: a question card in BITS probe shape
//!   (`start state + commands (+ faults) -> outcome`) and its text;
//! - [`round`]: the round planner (about five questions per round, the
//!   zero-disagreement list in the same press, D-166 #1) and the answers
//!   that go into a `kind answer` envelope;
//! - [`ui`]: the owner's round screen (`flynn quorra answer`): a round file
//!   checked against its own hashes, one screen of cards and batches,
//!   keystroke checks, and the review that shows exactly what is signed.
//!
//! A corpus is JSON ([`Corpus`], format [`FORMAT`]). [`Corpus::parse`]
//! refuses anything incomplete or ambiguous: a duplicate JSON key, a
//! requirement with nothing to ask about, a missing or unknown label, a
//! condition naming something outside the space, fewer than
//! [`MIN_FORMALISERS`] core formalisers or not exactly one contrarian.
//! Advisory readings (D-107) are extra voices: they can only make a case
//! disputed (add a question), never count towards the committee.

pub mod recognizer;
pub mod render;
pub mod round;
pub mod ui;

use crate::approval::is_printable;
use crate::util::sha256_tag;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The corpus format name.
pub const FORMAT: &str = "quorra-corpus/1";
/// At least three core (non-advisory) formalisers (E6: pairs miss up to 60%).
pub const MIN_FORMALISERS: usize = 3;
/// Longest requirement or scenario text.
pub const TEXT_MAX: usize = 600;
/// Longest requirement id.
pub const REQ_ID_MAX: usize = 40;
/// Longest scenario id, so a card id (`<req>.<scenario>`) stays a token.
pub const SCENARIO_ID_MAX: usize = 16;
/// Longest label, state key or value, command or fault name.
pub const NAME_MAX: usize = 40;
/// Most labels per requirement (card letters A to H; N is "neither").
pub const LABELS_MAX: usize = 8;
/// Most probes one requirement's search may enumerate.
pub const SEARCH_MAX: u64 = 65_536;
/// The answer that is none of the readings.
pub const NEITHER: &str = "neither";

/// 1 to `max` characters of `[A-Za-z0-9._-]`.
pub fn is_name(s: &str, max: usize) -> bool {
    crate::approval::answer::is_token(s, max)
}

/// A QUORRA corpus: requirements, their scenarios or search space, and
/// every formaliser's reading.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    pub format: String,
    pub reqs: Vec<Req>,
    pub readings: Vec<Reading>,
}

/// One requirement under question.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Req {
    pub id: String,
    /// The public-safe English the formalisers read.
    pub text: String,
    /// The possible outcomes, as tokens.
    pub labels: Vec<String>,
    #[serde(default)]
    pub scenarios: Vec<Scenario>,
    #[serde(default)]
    pub space: Option<Space>,
}

/// A fixed situation every formaliser labels.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub probe: Probe,
}

/// BITS probe shape: start state, a command sequence, injected faults.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq, Default, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    #[serde(default)]
    pub start: BTreeMap<String, String>,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub faults: Vec<String>,
}

impl Probe {
    /// How big the probe is: set state keys, commands and faults.
    pub fn size(&self) -> usize {
        self.start.len() + self.commands.len() + self.faults.len()
    }

    /// The canonical lines: `start k=v` (keys sorted), `command c` (in
    /// order), `fault f` (in order), each ending in LF.
    pub fn lines(&self) -> String {
        let mut s = String::new();
        for (k, v) in &self.start {
            s.push_str(&format!("start {k}={v}\n"));
        }
        for c in &self.commands {
            s.push_str(&format!("command {c}\n"));
        }
        for f in &self.faults {
            s.push_str(&format!("fault {f}\n"));
        }
        s
    }
}

/// The probe space RECOGNIZER searches for a requirement. Each state key's
/// first value is its default (left out of a probe).
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Space {
    pub start: BTreeMap<String, Vec<String>>,
    pub commands: Vec<String>,
    #[serde(default)]
    pub faults: Vec<String>,
    pub max_commands: usize,
}

impl Space {
    /// How many probes the search enumerates.
    pub fn count(&self) -> u64 {
        let states = self
            .start
            .values()
            .fold(1u64, |n, v| n.saturating_mul(v.len() as u64));
        let mut seqs = 0u64;
        let mut c = 1u64; // C(n, k)
        let n = self.commands.len() as u64;
        for k in 0..=self.max_commands as u64 {
            seqs = seqs.saturating_add(c);
            c = c.saturating_mul(n.saturating_sub(k)) / (k + 1);
        }
        let faults = 1u64
            .checked_shl(self.faults.len() as u32)
            .unwrap_or(u64::MAX);
        states.saturating_mul(seqs).saturating_mul(faults)
    }
}

/// One formaliser's reading of the whole corpus.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    pub formaliser: String,
    pub contrarian: bool,
    /// An advisory reading (D-107): it can add disputes, it does not count
    /// towards [`MIN_FORMALISERS`] and it is never the contrarian.
    #[serde(default)]
    pub advisory: bool,
    /// Scenario id to label.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Requirement id to toy model.
    #[serde(default)]
    pub models: BTreeMap<String, Model>,
}

/// A toy model: the first rule whose conditions all hold gives the label.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub rules: Vec<Rule>,
    pub default: String,
}

/// `when` conditions: `key=value`, `key!=value` (start state; an unset key
/// has its default), `do:cmd`, `!do:cmd`, `fault:f`, `!fault:f`.
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub when: Vec<String>,
    pub then: String,
}

/// A parsed `when` condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    State {
        key: String,
        value: String,
        is: bool,
    },
    Command {
        name: String,
        is: bool,
    },
    Fault {
        name: String,
        is: bool,
    },
}

impl Cond {
    /// Parse one condition string.
    pub fn parse(s: &str) -> Result<Cond, String> {
        let (is, body) = match s.strip_prefix('!') {
            Some(b) => (false, b),
            None => (true, s),
        };
        let ok = |n: &str| is_name(n, NAME_MAX);
        let c = if let Some(n) = body.strip_prefix("do:") {
            ok(n).then(|| Cond::Command { name: n.into(), is })
        } else if let Some(n) = body.strip_prefix("fault:") {
            ok(n).then(|| Cond::Fault { name: n.into(), is })
        } else if is {
            let (k, v, is) = match s.split_once("!=") {
                Some((k, v)) => (k, v, false),
                None => s
                    .split_once('=')
                    .map_or(("", "", true), |(k, v)| (k, v, true)),
            };
            (ok(k) && ok(v)).then(|| Cond::State {
                key: k.into(),
                value: v.into(),
                is,
            })
        } else {
            None
        };
        c.ok_or_else(|| format!("bad condition {:?}", crate::util::clean(s, 80)))
    }

    /// Whether the condition holds for `p`, with `space` giving defaults.
    pub fn holds(&self, p: &Probe, space: &Space) -> bool {
        match self {
            Cond::State { key, value, is } => {
                let v = p
                    .start
                    .get(key)
                    .or_else(|| space.start.get(key).and_then(|v| v.first()));
                (v == Some(value)) == *is
            }
            Cond::Command { name, is } => p.commands.contains(name) == *is,
            Cond::Fault { name, is } => p.faults.contains(name) == *is,
        }
    }
}

impl Model {
    /// The model's outcome for `p`. Conditions are checked at parse time.
    pub fn eval(&self, p: &Probe, space: &Space) -> &str {
        self.rules
            .iter()
            .find(|r| {
                r.when
                    .iter()
                    .all(|c| Cond::parse(c).is_ok_and(|c| c.holds(p, space)))
            })
            .map_or(&self.default, |r| &r.then)
    }
}

fn need(ok: bool, msg: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(msg()) }
}

fn unique<'a>(items: impl IntoIterator<Item = &'a String>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|s| seen.insert(s))
}

fn text_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= TEXT_MAX && is_printable(s)
}

pub(crate) fn probe_ok(p: &Probe) -> bool {
    let n = |s: &String| is_name(s, NAME_MAX);
    p.start.iter().all(|(k, v)| n(k) && n(v))
        && p.commands.iter().all(n)
        && p.faults.iter().all(n)
        && unique(&p.faults)
}

fn space_ok(s: &Space) -> Result<(), String> {
    let n = |s: &String| is_name(s, NAME_MAX);
    need(
        s.start
            .iter()
            .all(|(k, v)| n(k) && !v.is_empty() && v.iter().all(n) && unique(v)),
        || "every state key needs one or more unique values".into(),
    )?;
    need(
        s.commands.iter().all(n)
            && unique(&s.commands)
            && s.faults.iter().all(n)
            && unique(&s.faults),
        || "commands and faults must be unique names".into(),
    )?;
    need(s.max_commands <= s.commands.len(), || {
        "max_commands is more than the commands".into()
    })?;
    need(s.count() <= SEARCH_MAX, || {
        format!("the search space is over {SEARCH_MAX} probes")
    })
}

fn cond_in_space(c: &Cond, sp: &Space) -> bool {
    match c {
        Cond::State { key, value, .. } => sp.start.get(key).is_some_and(|v| v.contains(value)),
        Cond::Command { name, .. } => sp.commands.contains(name),
        Cond::Fault { name, .. } => sp.faults.contains(name),
    }
}

fn model_ok(m: &Model, labels: &[String], sp: &Space) -> Result<(), String> {
    need(labels.contains(&m.default), || {
        format!(
            "default {:?} is not a label",
            crate::util::clean(&m.default, 40)
        )
    })?;
    for r in &m.rules {
        need(labels.contains(&r.then), || {
            format!(
                "rule outcome {:?} is not a label",
                crate::util::clean(&r.then, 40)
            )
        })?;
        for c in &r.when {
            need(cond_in_space(&Cond::parse(c)?, sp), || {
                format!(
                    "condition {:?} names something outside the space",
                    crate::util::clean(c, 80)
                )
            })?;
        }
    }
    Ok(())
}

impl Corpus {
    /// Parse and check a corpus; see [`Corpus::validate`].
    pub fn parse(json: &str) -> Result<Corpus, String> {
        let c: Corpus = serde_json::from_str(json).map_err(|e| format!("corpus: {e}"))?;
        if let Some(k) = duplicate_key(json) {
            return Err(format!(
                "corpus: duplicate key {:?}",
                crate::util::clean(&k, 80)
            ));
        }
        c.validate()?;
        Ok(c)
    }

    /// Fail closed on anything RECOGNIZER could misread.
    pub fn validate(&self) -> Result<(), String> {
        need(self.format == FORMAT, || format!("format must be {FORMAT}"))?;
        need(!self.reqs.is_empty(), || "no requirements".into())?;
        need(unique(self.reqs.iter().map(|r| &r.id)), || {
            "duplicate requirement id".into()
        })?;
        need(unique(self.scenario_ids()), || {
            "duplicate scenario id".into()
        })?;
        need(
            self.readings.iter().filter(|r| !r.advisory).count() >= MIN_FORMALISERS,
            || format!("at least {MIN_FORMALISERS} core formalisers"),
        )?;
        need(
            self.readings.iter().filter(|r| r.contrarian).count() == 1
                && self.readings.iter().all(|r| !(r.contrarian && r.advisory)),
            || "exactly one contrarian, and not an advisory one".into(),
        )?;
        need(
            self.readings
                .iter()
                .all(|r| is_name(&r.formaliser, NAME_MAX))
                && unique(self.readings.iter().map(|r| &r.formaliser)),
            || "formaliser names must be unique names".into(),
        )?;
        for q in &self.reqs {
            let what = crate::util::clean(&q.id, REQ_ID_MAX);
            need(is_name(&q.id, REQ_ID_MAX) && text_ok(&q.text), || {
                format!("requirement {what:?}: bad id or text")
            })?;
            need(
                (2..=LABELS_MAX).contains(&q.labels.len())
                    && q.labels
                        .iter()
                        .all(|l| is_name(l, NAME_MAX) && l != NEITHER)
                    && unique(&q.labels),
                || format!("{what}: 2 to {LABELS_MAX} unique labels, none `{NEITHER}`"),
            )?;
            need(!q.scenarios.is_empty() || q.space.is_some(), || {
                format!("{what}: needs scenarios or a space")
            })?;
            for s in &q.scenarios {
                need(
                    is_name(&s.id, SCENARIO_ID_MAX) && text_ok(&s.text) && probe_ok(&s.probe),
                    || format!("{what}: bad scenario {:?}", crate::util::clean(&s.id, 20)),
                )?;
            }
            if let Some(sp) = &q.space {
                space_ok(sp).map_err(|e| format!("{what}: {e}"))?;
            }
            for r in &self.readings {
                for s in &q.scenarios {
                    need(
                        r.labels.get(&s.id).is_some_and(|l| q.labels.contains(l)),
                        || format!("{}: no valid label for {}", r.formaliser, s.id),
                    )?;
                }
                match (&q.space, r.models.get(&q.id)) {
                    (Some(sp), Some(m)) => model_ok(m, &q.labels, sp)
                        .map_err(|e| format!("{}: {what}: {e}", r.formaliser))?,
                    (None, None) => {}
                    _ => {
                        return Err(format!(
                            "{}: a model for {what} iff it has a space",
                            r.formaliser
                        ));
                    }
                }
            }
        }
        let known: BTreeSet<&String> = self.scenario_ids().collect();
        let reqs: BTreeSet<&String> = self.reqs.iter().map(|q| &q.id).collect();
        need(
            self.readings.iter().all(|r| {
                r.labels.keys().all(|k| known.contains(k))
                    && r.models.keys().all(|k| reqs.contains(k))
            }),
            || "a reading names an unknown scenario or requirement".into(),
        )
    }

    fn scenario_ids(&self) -> impl Iterator<Item = &String> {
        self.reqs
            .iter()
            .flat_map(|q| q.scenarios.iter().map(|s| &s.id))
    }
}

/// The digest a planner run is bound to: `sha256:` of the corpus bytes as
/// committed.
pub fn corpus_digest(json: &str) -> String {
    sha256_tag(json.as_bytes())
}

/// The first object key that appears twice in one JSON object, if any.
/// serde keeps the last of two map keys silently; QUORRA refuses instead.
/// Run on text that already parsed as JSON.
pub fn duplicate_key(json: &str) -> Option<String> {
    let b = json.as_bytes();
    let mut stack: Vec<Option<BTreeSet<String>>> = Vec::new();
    let mut want_key = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i;
                i += 1;
                while b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                if want_key {
                    let key: String = serde_json::from_str(&json[start..=i]).unwrap_or_default();
                    if let Some(Some(seen)) = stack.last_mut()
                        && !seen.insert(key.clone())
                    {
                        return Some(key);
                    }
                    want_key = false;
                }
            }
            b'{' => {
                stack.push(Some(BTreeSet::new()));
                want_key = true;
            }
            b'[' => stack.push(None),
            b'}' | b']' => {
                stack.pop();
            }
            b',' => want_key = matches!(stack.last(), Some(Some(_))),
            _ => {}
        }
        i += 1;
    }
    None
}

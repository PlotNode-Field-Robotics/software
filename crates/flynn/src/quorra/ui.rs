//! The owner's round screen (`flynn quorra answer`, D-172 #5, issue #121).
//!
//! Pure screen logic: a round file and the keys typed in, out come the
//! screens (plain text) and, at the end, the one [`Envelope`] to sign. The
//! terminal driver ([`run`]) only moves lines between a reader, a writer and
//! a [`Session`], so a FlynnOS shell can reuse the same model later.
//!
//! "What is shown is what is signed":
//! - a round file is refused unless its corpus file has the digest it
//!   names, every card rebuilt from that corpus ([`render::card`]) hashes to
//!   the situation it names, and every approval's payload hashes to its
//!   `phash` ([`Loaded::parse`]);
//! - the review screen prints [`answer::render`] of the very envelope that
//!   [`Session::outcome`] hands to the signer, nothing re-read in between;
//! - only printable ASCII is ever drawn, and typed lines with anything else
//!   (escape codes, tabs) are refused.
//!
//! A "neither" answer asks for one typed line. Only its salted hash
//! ([`answer::note_sha256`]) goes into the envelope. The salt is 32 random
//! bytes made for that one line; it and the line go only to a local file for
//! LORA ([`notes_file`]), never into the repository, so the public hash
//! cannot be used to test guesses at the line.
//!
//! The choices in [`Rules`] are the plan's recommended answers, pending the
//! owner's OK; each is one field so a different answer is a one-line change.

use super::render::{self, Card, CardKind};
use super::round::{self, Round};
use super::{Corpus, LABELS_MAX, NEITHER, Probe, probe_ok};
use crate::approval::answer::{self, APPROVES_MAX, is_note, is_ram_approval, note_sha256};
use crate::approval::{
    Draft, Envelope, Kind, Role, SOFTWARE_SCOPE, Weakening, What, Who, is_printable,
};
use crate::util::{is_hex, is_sha256_tag, sha256_hex};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// The round file format name.
pub const FORMAT: &str = "quorra-round/1";
/// The tag a RAM payload hash is taken under (docs/ram.md §3).
pub const PAYLOAD_TAG: &str = "grid/payload/1";
/// Longest RAM payload in a round file (a RAM file is at most 64 KiB).
pub const PAYLOAD_MAX: usize = 65_536;
/// Width of the rule lines and of a list row's text.
pub const WIDTH: usize = 80;
/// Longest text shown on one list row.
pub const ROW_TEXT_MAX: usize = 48;
/// The notes file format name (LORA's copy of the typed lines).
pub const NOTES_FORMAT: &str = "quorra-notes/2";
/// The corpus file name beside a round file ([`default_corpus`]).
pub const CORPUS_FILE: &str = "corpus.json";
/// The oldest a session may be when it is signed, in seconds: the envelope's
/// `created` is the time the session started, so a screen left open longer
/// is refused ([`session_fresh`]) and the owner starts again.
pub const SESSION_MAX_SECS: i64 = 1800;
/// What the owner types on the review screen to sign.
pub const SIGN_WORD: &str = "sign";

/// The screen's choices. [`Rules::RECOMMENDED`] is the plan's answer to
/// each question (quorra-owner-ux §5), pending the owner's OK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// Most question cards on the one screen.
    pub max_cards: usize,
    /// Batch B rows shown on the main screen (`:b` lists them all).
    pub preview_rows: usize,
    /// Batch B starts accepted and a number vetoes (Q3); false: it starts
    /// not accepted and a number accepts.
    pub veto_list: bool,
    /// "Neither" needs a typed line (Q2); false: the line may be left empty.
    pub note_required: bool,
}

impl Rules {
    pub const RECOMMENDED: Rules = Rules {
        max_cards: 5,
        preview_rows: 6,
        veto_list: true,
        note_required: true,
    };
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FileRound {
    format: String,
    number: usize,
    of: usize,
    corpus: String,
    seed: String,
    cards: Vec<FileCard>,
    approves: Vec<FileApproval>,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FileCard {
    id: String,
    req: String,
    kind: String,
    /// The corpus scenario it asks about; absent for a searched probe.
    #[serde(default)]
    scenario: Option<String>,
    /// A searched probe; a scenario card takes the scenario's own.
    #[serde(default)]
    probe: Probe,
    outcomes: Vec<String>,
    situation: String,
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FileApproval {
    approval: String,
    batch: String,
    payload: String,
}

/// One approval on a list: the `ID:op:rev:phash` and what to show for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub approval: String,
    pub id: String,
    /// The operation (`accept`, `reject`, ...), shown on the list rows.
    pub op: String,
    pub rev: String,
    /// The first line of the record's text (or of its payload), clipped.
    pub text: String,
}

/// A round file that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub round: Round,
    pub of: usize,
    pub corpus: String,
    /// Batch A: accepted as one list, shown pre-accepted.
    pub batch_a: Vec<Row>,
    /// Batch B: the veto list, in `round.veto` order.
    pub batch_b: Vec<Row>,
}

/// `sha256(grid/payload/1 || payload)` as 64 hex (docs/ram.md §3).
pub fn payload_hash(payload: &str) -> String {
    sha256_hex(format!("{PAYLOAD_TAG}{payload}").as_bytes())
}

/// `s` cut to `max` characters, ending in `...` when cut.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max.saturating_sub(3)])
    }
}

/// The value of the payload line `<key>: <value>`, if there is one before
/// the text.
fn payload_field<'a>(payload: &'a str, key: &str) -> Option<&'a str> {
    let head = payload.split("\n\n").next().unwrap_or_default();
    head.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(": "))
}

fn check_card(f: &FileCard, corpus: &Corpus) -> Result<Card, String> {
    let id = crate::util::clean(&f.id, 64);
    let q = corpus
        .reqs
        .iter()
        .find(|q| q.id == f.req)
        .ok_or(format!("card {id}: its requirement is not in the corpus"))?;
    let outcomes_ok = (2..=LABELS_MAX).contains(&f.outcomes.len())
        && f.outcomes.iter().all(|o| q.labels.contains(o))
        && f.outcomes.iter().collect::<BTreeSet<_>>().len() == f.outcomes.len();
    if !outcomes_ok {
        return Err(format!(
            "card {id}: outcomes must be 2 or more of the requirement's labels, once each"
        ));
    }
    let sc = match &f.scenario {
        None if q.space.is_some() && probe_ok(&f.probe) => None,
        None => {
            return Err(format!(
                "card {id}: a searched probe needs a requirement with a space and a well-formed probe"
            ));
        }
        Some(_) if f.probe != Probe::default() => {
            return Err(format!(
                "card {id}: a scenario card takes its probe from the corpus"
            ));
        }
        Some(s) => Some(
            q.scenarios
                .iter()
                .find(|x| &x.id == s)
                .ok_or(format!("card {id}: its scenario is not in the corpus"))?,
        ),
    };
    if f.kind != "dispute" {
        return Err(format!(
            "card {id}: kind must be dispute (spot checks were dropped, D-172 #4)"
        ));
    }
    let probe = sc.map_or(&f.probe, |s| &s.probe);
    let c = render::card(q, sc, probe, f.outcomes.clone(), CardKind::Dispute);
    if c.id != f.id || c.situation != f.situation {
        return Err(format!(
            "card {id}: the corpus text does not hash to the situation in the round file; refusing"
        ));
    }
    Ok(c)
}

fn check_approval(f: &FileApproval) -> Result<(Row, bool), String> {
    let shown = crate::util::clean(&f.approval, 120);
    if !is_ram_approval(&f.approval) {
        return Err(format!("approval {shown} is not ID:op:rev:phash"));
    }
    let p: Vec<&str> = f.approval.split(':').collect();
    let payload_ok = !f.payload.is_empty()
        && f.payload.len() <= PAYLOAD_MAX
        && f.payload.ends_with('\n')
        && f.payload.split('\n').all(is_printable);
    if !payload_ok {
        return Err(format!(
            "approval {shown}: the payload must be printable ASCII lines ending in LF"
        ));
    }
    if payload_hash(&f.payload) != p[3] {
        return Err(format!(
            "approval {shown}: its payload does not hash to the phash; refusing"
        ));
    }
    if payload_field(&f.payload, "id") != Some(p[0])
        || payload_field(&f.payload, "rev") != Some(p[2])
    {
        return Err(format!(
            "approval {shown}: the payload is for another record or revision"
        ));
    }
    let b = match f.batch.as_str() {
        "A" => false,
        "B" => true,
        _ => return Err(format!("approval {shown}: batch must be A or B")),
    };
    let text = match f.payload.split_once("\n\n") {
        Some((_, t)) if !t.trim().is_empty() => t,
        _ => &f.payload,
    };
    let first = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default();
    Ok((
        Row {
            approval: f.approval.clone(),
            id: p[0].into(),
            op: p[1].into(),
            rev: p[2].into(),
            text: clip(first.trim(), ROW_TEXT_MAX),
        },
        b,
    ))
}

impl Loaded {
    /// Parse and check a round file against the corpus it was planned on
    /// (`corpus_json`, the bytes whose digest the round names). Every card
    /// is rebuilt from the corpus, so its text is the corpus text. Fails
    /// closed on anything that does not re-hash to what it names, on a
    /// duplicate JSON key and on more than `rules.max_cards` cards.
    pub fn parse(json: &str, corpus_json: &str, rules: &Rules) -> Result<Loaded, String> {
        let f: FileRound =
            serde_json::from_str(json).map_err(|e| format!("not a {FORMAT} file: {e}"))?;
        if let Some(k) = super::duplicate_key(json) {
            return Err(format!(
                "duplicate key {:?} in the round file",
                crate::util::clean(&k, 40)
            ));
        }
        if f.format != FORMAT {
            return Err(format!("format must be {FORMAT}"));
        }
        if f.number == 0 || f.number > f.of {
            return Err("number must be 1 to of".into());
        }
        if !is_sha256_tag(&f.corpus) || !is_hex(&f.seed, 64) {
            return Err("corpus must be sha256:<hex> and seed 64 hex".into());
        }
        if f.cards.len() > rules.max_cards {
            return Err(format!(
                "a round shows at most {} cards on one screen",
                rules.max_cards
            ));
        }
        if f.cards.is_empty() && f.approves.is_empty() {
            return Err("the round has no card and no approval".into());
        }
        if f.approves.len() > APPROVES_MAX {
            return Err(format!("a round carries at most {APPROVES_MAX} approvals"));
        }
        if super::corpus_digest(corpus_json) != f.corpus {
            return Err("the corpus file is not the one this round was planned on".into());
        }
        let corpus = Corpus::parse(corpus_json)?;
        let cards = f
            .cards
            .iter()
            .map(|c| check_card(c, &corpus))
            .collect::<Result<Vec<_>, _>>()?;
        if cards.iter().map(|c| &c.id).collect::<BTreeSet<_>>().len() != cards.len() {
            return Err("two cards have the same id".into());
        }
        if f.approves
            .windows(2)
            .any(|w| w[0].approval.as_bytes() >= w[1].approval.as_bytes())
        {
            return Err("approves must be sorted with no duplicates".into());
        }
        let (mut batch_a, mut batch_b) = (Vec::new(), Vec::new());
        for a in &f.approves {
            match check_approval(a)? {
                (row, true) => batch_b.push(row),
                (row, false) => batch_a.push(row),
            }
        }
        Ok(Loaded {
            round: Round {
                number: f.number,
                cards,
                approves: f.approves.iter().map(|a| a.approval.clone()).collect(),
                veto: batch_b.iter().map(|r| r.approval.clone()).collect(),
                seed: f.seed,
            },
            of: f.of,
            corpus: f.corpus,
            batch_a,
            batch_b,
        })
    }
}

/// One typed "neither" line with the secret salt its hash was made with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub card: String,
    /// 64 hex, random, made for this line only ([`answer::is_salt`]).
    pub salt: String,
    pub line: String,
}

/// Refuse a session that started more than [`SESSION_MAX_SECS`] before
/// `now` (the envelope's `created` is its start).
pub fn session_fresh(created: i64, now: i64) -> Result<(), String> {
    if now.saturating_sub(created) > SESSION_MAX_SECS {
        return Err(format!(
            "this session is older than {} minutes; start again so the signed time is recent",
            SESSION_MAX_SECS / 60
        ));
    }
    Ok(())
}

/// What the envelope is signed as: the parts the screen cannot choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignAs {
    /// The FLYNN KEY's fingerprint.
    pub signer: String,
    /// Unix seconds.
    pub created: i64,
    /// Seconds.
    pub ttl: i64,
    /// 32 hex, the one nonce of this session (notes are salted with it).
    pub nonce: String,
}

/// Which screen is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Cards and both batches.
    Main,
    /// Typing the line for card `n` (0-based), answered "neither".
    Note(usize),
    /// The whole Batch A list.
    ListA,
    /// The whole Batch B list.
    ListB,
    /// The signed text and the code phrase.
    Review,
    /// The owner typed [`SIGN_WORD`]: sign [`Session::outcome`].
    Sign,
    /// Quit; nothing is signed.
    Quit,
}

/// One owner session over one round.
#[derive(Debug, Clone)]
pub struct Session {
    pub loaded: Loaded,
    pub rules: Rules,
    pub sign_as: SignAs,
    mode: Mode,
    /// Per card: the index of the chosen answer in `card.choices`.
    picks: Vec<Option<usize>>,
    /// Per card: the typed "neither" line and the salt made for it.
    notes: Vec<Option<(String, String)>>,
    /// Where note salts come from ([`crate::util::random_salt`]).
    salt_src: fn() -> Result<String, String>,
    /// Per Batch B row: toggled away from the default.
    toggled: Vec<bool>,
    message: Option<String>,
    envelope: Option<Envelope>,
}

/// The letter of choice `i` of a card with `n` choices (the last is
/// "neither", always N), as `render::card` prints it.
pub fn letter(i: usize, n: usize) -> char {
    if i + 1 == n {
        'N'
    } else {
        (b'A' + i as u8) as char
    }
}

/// The choice a typed letter picks on a card with `n` choices.
pub fn pick(c: char, n: usize) -> Option<usize> {
    let c = c.to_ascii_uppercase();
    (0..n).find(|&i| letter(i, n) == c)
}

/// One main-screen line, checked: card letters (at most one group, given
/// for cards 1, 2, ... in order) and Batch B numbers to toggle.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keys {
    pub letters: Vec<usize>,
    pub toggles: Vec<usize>,
}

/// Check a main-screen line against the round: each letter must be a
/// choice of its card, each number a Batch B row (1-based in, 0-based out),
/// no number twice.
pub fn parse_keys(line: &str, cards: &[Card], b_rows: usize) -> Result<Keys, String> {
    let mut k = Keys::default();
    let mut letters_seen = false;
    for t in line.split(' ').filter(|t| !t.is_empty()) {
        if t.bytes().all(|b| b.is_ascii_alphabetic()) {
            if letters_seen {
                return Err("type the card letters as one group (for example AB)".into());
            }
            letters_seen = true;
            if t.len() > cards.len() {
                return Err(format!("{} letters for {} card(s)", t.len(), cards.len()));
            }
            for (i, (ch, c)) in t.chars().zip(cards).enumerate() {
                let p = pick(ch, c.choices.len())
                    .ok_or(format!("card {}: {ch} is not one of its letters", i + 1))?;
                k.letters.push(p);
            }
        } else if t.bytes().all(|b| b.is_ascii_digit()) {
            let n: usize = t.parse().unwrap_or(0);
            if n == 0 || n > b_rows {
                return Err(format!("{t} is not a Batch B number (1 to {b_rows})"));
            }
            if k.toggles.contains(&(n - 1)) {
                return Err(format!("{t} typed twice"));
            }
            k.toggles.push(n - 1);
        } else {
            return Err(format!(
                "{:?}: use letters for the cards and numbers for Batch B",
                clip(t, 20)
            ));
        }
    }
    Ok(k)
}

fn rule() -> String {
    format!("{}\n", "-".repeat(WIDTH))
}

impl Session {
    pub fn new(loaded: Loaded, rules: Rules, sign_as: SignAs) -> Session {
        let n = loaded.round.cards.len();
        let b = loaded.batch_b.len();
        Session {
            loaded,
            rules,
            sign_as,
            mode: Mode::Main,
            picks: vec![None; n],
            notes: vec![None; n],
            salt_src: crate::util::random_salt,
            toggled: vec![false; b],
            message: None,
            envelope: None,
        }
    }

    /// The same session with another source of note salts (tests).
    pub fn with_salt_source(mut self, f: fn() -> Result<String, String>) -> Session {
        self.salt_src = f;
        self
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn is_neither(&self, i: usize) -> bool {
        let c = &self.loaded.round.cards[i];
        self.picks[i].is_some_and(|p| c.choices[p] == NEITHER)
    }

    /// The first card answered "neither" still waiting for its line.
    fn pending_note(&self) -> Option<usize> {
        if !self.rules.note_required {
            return None;
        }
        (0..self.picks.len()).find(|&i| self.is_neither(i) && self.notes[i].is_none())
    }

    /// Is Batch B row `i` in the signed list?
    pub fn accepted_b(&self, i: usize) -> bool {
        self.rules.veto_list != self.toggled[i]
    }

    /// The approvals that are signed: Batch A and the accepted Batch B rows.
    pub fn vetoed(&self) -> Vec<String> {
        self.loaded
            .batch_b
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.accepted_b(*i))
            .map(|(_, r)| r.approval.clone())
            .collect()
    }

    /// The typed "neither" lines with their salts, in card order.
    pub fn notes(&self) -> Vec<Note> {
        self.loaded
            .round
            .cards
            .iter()
            .zip(&self.notes)
            .filter_map(|(c, n)| {
                n.clone().map(|(line, salt)| Note {
                    card: c.id.clone(),
                    salt,
                    line,
                })
            })
            .collect()
    }

    /// Build the envelope from the choices: [`round::answers`] and
    /// [`round::after_veto`] refuse anything not on the round; notes go in
    /// as their salted hashes.
    pub fn build(&self) -> Result<Envelope, String> {
        let cards = &self.loaded.round.cards;
        let mut choices = BTreeMap::new();
        for (c, p) in cards.iter().zip(&self.picks) {
            if let Some(p) = p {
                choices.insert(c.id.clone(), c.choices[*p].clone());
            }
        }
        let mut answers = round::answers(&self.loaded.round, &choices)?;
        let notes: BTreeMap<String, Note> = self
            .notes()
            .into_iter()
            .map(|n| (n.card.clone(), n))
            .collect();
        for a in &mut answers {
            if let Some(n) = notes.get(&a.card) {
                a.note_sha256 = Some(note_sha256(&self.sign_as.nonce, &a.card, &n.salt, &n.line));
            }
        }
        let approves = round::after_veto(&self.loaded.round, &self.vetoed())?;
        let d = Draft {
            kind: Kind::Answer,
            what: What::answer(answers, approves),
            scope: SOFTWARE_SCOPE.into(),
            who: Who {
                signer: self.sign_as.signer.clone(),
                role: Role::Joshua,
            },
            policy: BTreeMap::new(),
            weakening: Weakening::default(),
        };
        Envelope::new(
            d,
            self.sign_as.created,
            self.sign_as.ttl,
            self.sign_as.nonce.clone(),
        )
    }

    /// The envelope to sign, only after the owner typed [`SIGN_WORD`] on
    /// the review screen: the same value the review drew.
    pub fn outcome(&self) -> Option<&Envelope> {
        match self.mode {
            Mode::Sign => self.envelope.as_ref(),
            _ => None,
        }
    }

    /// Apply one typed line (without its line end). A refused line changes
    /// nothing but the message shown on the next screen.
    pub fn apply(&mut self, line: &str) -> Result<(), String> {
        self.message = None;
        let r = self.step(line);
        if let Err(e) = &r {
            self.message = Some(clip(e, WIDTH - 2));
        }
        r
    }

    fn step(&mut self, line: &str) -> Result<(), String> {
        if !is_printable(line) {
            return Err("plain keys only (letters, digits, spaces); line ignored".into());
        }
        let t = line.trim();
        match self.mode {
            Mode::Main => self.main_line(t),
            Mode::Note(i) => self.note_line(i, t),
            Mode::ListA | Mode::ListB => {
                self.mode = Mode::Main;
                Ok(())
            }
            Mode::Review => {
                self.mode = match t {
                    SIGN_WORD => Mode::Sign,
                    ":q" => Mode::Quit,
                    "" => Mode::Main,
                    _ => return Err(format!("type {SIGN_WORD} to sign, or Enter to go back")),
                };
                if self.mode == Mode::Main {
                    self.envelope = None;
                }
                Ok(())
            }
            Mode::Sign | Mode::Quit => Err("this session is over".into()),
        }
    }

    fn main_line(&mut self, t: &str) -> Result<(), String> {
        match t {
            ":q" => {
                self.mode = Mode::Quit;
                return Ok(());
            }
            ":a" => {
                self.mode = Mode::ListA;
                return Ok(());
            }
            ":b" => {
                self.mode = Mode::ListB;
                return Ok(());
            }
            "" => {
                let left = self.picks.iter().filter(|p| p.is_none()).count();
                if left > 0 {
                    return Err(format!("{left} card(s) still to answer"));
                }
                if let Some(i) = self.pending_note() {
                    self.mode = Mode::Note(i);
                    return Ok(());
                }
                self.envelope = Some(self.build()?);
                self.mode = Mode::Review;
                return Ok(());
            }
            _ => {}
        }
        let k = parse_keys(t, &self.loaded.round.cards, self.loaded.batch_b.len())?;
        for (i, p) in k.letters.iter().enumerate() {
            if self.picks[i] != Some(*p) {
                self.notes[i] = None;
            }
            self.picks[i] = Some(*p);
        }
        for i in k.toggles {
            self.toggled[i] = !self.toggled[i];
        }
        if let Some(i) = self.pending_note() {
            self.mode = Mode::Note(i);
        }
        Ok(())
    }

    fn note_line(&mut self, i: usize, t: &str) -> Result<(), String> {
        if t == ":back" {
            self.picks[i] = None;
            self.mode = Mode::Main;
            return Ok(());
        }
        if !is_note(t) {
            return Err(format!(
                "one line of 1 to {} plain characters, or :back",
                answer::NOTE_MAX
            ));
        }
        let salt = (self.salt_src)()?;
        if !answer::is_salt(&salt) {
            return Err("the random source gave a bad note salt".into());
        }
        self.notes[i] = Some((t.to_string(), salt));
        self.mode = match self.pending_note() {
            Some(j) => Mode::Note(j),
            None => Mode::Main,
        };
        Ok(())
    }

    /// The current screen, printable ASCII and LF only.
    pub fn screen(&self) -> String {
        let mut s = match self.mode {
            Mode::Main => self.main_screen(),
            Mode::Note(i) => self.note_screen(i),
            Mode::ListA => list_screen(
                "BATCH A (accepted as one list)",
                &self.loaded.batch_a,
                |_| true,
            ),
            Mode::ListB => list_screen("BATCH B (veto list)", &self.loaded.batch_b, |i| {
                self.accepted_b(i)
            }),
            Mode::Review => self.review_screen(),
            Mode::Sign => "Signing: approve the Touch ID prompt.\n".into(),
            Mode::Quit => "Quit. Nothing was signed.\n".into(),
        };
        if let Some(m) = &self.message {
            s.push_str(&format!("! {m}\n"));
        }
        s
    }

    fn answer_line(&self, i: usize) -> String {
        let c = &self.loaded.round.cards[i];
        match self.picks[i] {
            None => " your answer: -\n".into(),
            Some(p) => {
                let mut l = format!(
                    " your answer: {} {}\n",
                    letter(p, c.choices.len()),
                    c.choices[p]
                );
                if let Some((n, _)) = &self.notes[i] {
                    l.push_str(&format!(" your line:   {n}\n"));
                }
                l
            }
        }
    }

    fn main_screen(&self) -> String {
        let l = &self.loaded;
        let cards = &l.round.cards;
        let mut s = format!(
            "QUORRA round {} of {}   corpus {}   seed {}\n",
            l.round.number,
            l.of,
            clip(&l.corpus, 21),
            clip(&l.round.seed, 15)
        );
        for (i, c) in cards.iter().enumerate() {
            s.push_str(&rule());
            s.push_str(&format!("CARD {} of {}\n", i + 1, cards.len()));
            for line in c.text.lines() {
                s.push_str(&format!(" {line}\n"));
            }
            s.push_str(&self.answer_line(i));
        }
        s.push_str(&rule());
        s.push_str(&match l.batch_a.len() {
            0 => "BATCH A  none\n".into(),
            n => format!(
                "BATCH A  {n} requirement(s), zero disagreements measured: [x] accepted  (:a lists)\n"
            ),
        });
        let verb = if self.rules.veto_list {
            "accepted unless you veto: type numbers"
        } else {
            "not accepted unless you tick: type numbers"
        };
        s.push_str(&match l.batch_b.len() {
            0 => "BATCH B  none\n".into(),
            n => format!("BATCH B  {n} design detail(s), {verb}  (:b lists)\n"),
        });
        let shown = l.batch_b.len().min(self.rules.preview_rows);
        for i in 0..shown {
            s.push_str(&row_line(i, &l.batch_b[i], self.accepted_b(i)));
        }
        if l.batch_b.len() > shown {
            s.push_str(&format!("   ... {} more (:b)\n", l.batch_b.len() - shown));
        }
        s.push_str(&rule());
        let answered = self.picks.iter().filter(|p| p.is_some()).count();
        let neither = (0..cards.len()).filter(|&i| self.is_neither(i)).count();
        let approvals = l.round.approves.len() - self.vetoed().len();
        s.push_str(&format!(
            " cards answered {answered}/{}   neither {neither}   Batch B not accepted {}   approvals {approvals}\n",
            cards.len(),
            self.vetoed().len()
        ));
        s.push_str(" type: one letter per card in order (e.g. AB), numbers for Batch B\n");
        s.push_str(" Enter alone = review   :a :b = lists   :q = quit, nothing signed\n");
        s
    }

    fn note_screen(&self, i: usize) -> String {
        let c = &self.loaded.round.cards[i];
        format!(
            "CARD {} of {}  {}: you chose neither.\nType one line saying what you mean ({} plain characters at most).\nOnly a fingerprint of it is signed; the line stays on this Mac.\n:back = choose again\n",
            i + 1,
            self.loaded.round.cards.len(),
            c.id,
            answer::NOTE_MAX
        )
    }

    fn review_screen(&self) -> String {
        let Some(e) = &self.envelope else {
            return "nothing to review\n".into();
        };
        let mut s =
            String::from("REVIEW: the lines between the rules are exactly what Touch ID signs\n");
        s.push_str(&rule());
        s.push_str(&answer::render(e).unwrap_or_else(|m| format!("cannot draw: {m}\n")));
        s.push_str(&rule());
        let notes = self.notes();
        if !notes.is_empty() {
            s.push_str(
                "Your lines (kept on this Mac for LORA; only their fingerprints are signed):\n",
            );
            for n in notes {
                s.push_str(&format!("  {}: {}\n", n.card, n.line));
            }
        }
        s.push_str(&format!(
            "Type {SIGN_WORD} and Enter to sign with Touch ID.   Enter alone = back   :q = quit\n"
        ));
        s
    }
}

fn row_line(i: usize, r: &Row, accepted: bool) -> String {
    let mark = if accepted { 'x' } else { ' ' };
    format!(
        "{:>4} [{mark}] {} {} rev {}  {}\n",
        i + 1,
        r.id,
        r.op,
        r.rev,
        r.text
    )
}

fn list_screen(title: &str, rows: &[Row], accepted: impl Fn(usize) -> bool) -> String {
    let mut s = format!("{title}: {} item(s)\n", rows.len());
    s.push_str(&rule());
    for (i, r) in rows.iter().enumerate() {
        s.push_str(&row_line(i, r, accepted(i)));
    }
    s.push_str(&rule());
    s.push_str("Enter = back\n");
    s
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Sign this envelope; save these lines for LORA after signing.
    Sign(Box<Envelope>, Vec<Note>),
    Quit,
}

/// Drive a session: write the screen, read one line, apply it, until the
/// owner signs or quits. End of input quits.
pub fn run(
    s: &mut Session,
    input: &mut dyn std::io::BufRead,
    out: &mut dyn std::io::Write,
) -> Result<Outcome, String> {
    loop {
        let w = |e: std::io::Error| format!("cannot write to the terminal: {e}");
        out.write_all(format!("\n{}", s.screen()).as_bytes())
            .map_err(w)?;
        if s.mode == Mode::Quit {
            return Ok(Outcome::Quit);
        }
        if let Some(e) = s.outcome() {
            return Ok(Outcome::Sign(Box::new(e.clone()), s.notes()));
        }
        out.write_all(b"> ").and_then(|()| out.flush()).map_err(w)?;
        let mut line = Vec::new();
        let n = input
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("cannot read the answer: {e}"))?;
        if n == 0 {
            s.mode = Mode::Quit;
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        let _ = s.apply(text.trim_end_matches(['\n', '\r']));
    }
}

/// LORA's copy of the typed lines for envelope `e`: each with its card, its
/// secret salt and its note hash, so LORA can show the line was the one
/// signed. The salt lives only here. Empty when no line was typed. Written
/// only on the Mac (owner-only), never into the repository.
pub fn notes_file(e: &Envelope, notes: &[Note]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let digest = answer::envelope_digest(e.to_canonical().as_bytes());
    let mut s = format!("{NOTES_FORMAT}\nenvelope {digest}\nnonce {}\n", e.nonce);
    for n in notes {
        s.push_str(&format!(
            "\ncard {}\nsalt {}\nnote-sha256 {}\nline {}\n",
            n.card,
            n.salt,
            note_sha256(&e.nonce, &n.card, &n.salt, &n.line),
            n.line
        ));
    }
    s
}

/// The corpus a round file is checked against when none is named:
/// `corpus.json` in the round file's directory.
pub fn default_corpus(round: &std::path::Path) -> std::path::PathBuf {
    round.with_file_name(CORPUS_FILE)
}

/// Where the notes file of envelope digest `digest` goes in `dir`.
pub fn notes_path(dir: &std::path::Path, digest: &str) -> std::path::PathBuf {
    dir.join(format!("{digest}.notes"))
}

/// The default notes directory: `$HOME/.flynn/lora-notes`, outside any
/// repository. `None` without a home directory.
pub fn default_notes_dir(home: Option<&str>) -> Option<std::path::PathBuf> {
    home.filter(|h| !h.is_empty())
        .map(|h| std::path::Path::new(h).join(".flynn").join("lora-notes"))
}

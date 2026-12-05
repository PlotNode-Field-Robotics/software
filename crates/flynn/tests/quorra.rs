//! QUORRA (S7): corpus checks, RECOGNIZER (disagreement search and
//! shrinker), question cards in BITS probe shape, and the round planner.
//! Fixtures: `fixtures/quorra/e6.json` is the E6 corpus (5 requirements, 60
//! scenarios, three formalisers' labels) in public-safe words;
//! `fixtures/quorra/search.json` is a synthetic toy-model corpus. E6 ran
//! three independent readers and no contrarian; its third reader is marked
//! contrarian only because the format now requires exactly one.

use flynn::approval::answer::{APPROVES_MAX, Answer, validate as validate_answers};
use flynn::approval::{Kind, What};
use flynn::quorra::recognizer::{
    self, Agreed, Dispute, Run, disagree, enumerate, grouping, runs, search, shrink, smaller,
    spot_checks, table,
};
use flynn::quorra::render::{self, Card, CardKind, PROBE_FORMAT, card, dispute_cards, spot_cards};
use flynn::quorra::round::{
    Batch, Item, Options, QUESTIONS_PER_ROUND, Round, after_veto, answers, contradictions, plan,
    seed,
};
use flynn::quorra::{
    Cond, Corpus, FORMAT, LABELS_MAX, MIN_FORMALISERS, Model, NAME_MAX, NEITHER, Probe, REQ_ID_MAX,
    Rule, SCENARIO_ID_MAX, SEARCH_MAX, Space, TEXT_MAX, corpus_digest, duplicate_key, is_name,
};
use flynn::util::{sha256_hex, sha256_tag};
use std::collections::BTreeMap;

const E6: &str = include_str!("fixtures/quorra/e6.json");
const SEARCH: &str = include_str!("fixtures/quorra/search.json");

fn e6() -> Corpus {
    Corpus::parse(E6).unwrap()
}
fn searched() -> Corpus {
    Corpus::parse(SEARCH).unwrap()
}
fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}
fn probe(start: &[(&str, &str)], commands: &[&str], faults: &[&str]) -> Probe {
    Probe {
        start: start
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        commands: v(commands),
        faults: v(faults),
    }
}
fn readings(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    pairs.iter().map(|(k, w)| (k.to_string(), v(w))).collect()
}
fn json(c: &serde_json::Value) -> String {
    serde_json::to_string(c).unwrap()
}
fn e6_value() -> serde_json::Value {
    serde_json::from_str(E6).unwrap()
}
fn search_value() -> serde_json::Value {
    serde_json::from_str(SEARCH).unwrap()
}
fn refused(v: &serde_json::Value) -> String {
    Corpus::parse(&json(v)).unwrap_err()
}

// ---- the acceptance test: E6 ----

#[test]
fn e6_finds_the_five_known_disputes() {
    let c = e6();
    let (ds, agreed) = recognizer::run(&c);
    let ids: Vec<&str> = ds.iter().map(|d| d.scenario.as_deref().unwrap()).collect();
    assert_eq!(ids, ["1.09", "2.05", "2.06", "3.07", "5.10"]);
    assert_eq!(agreed.len(), 55);
    let reqs: Vec<&str> = ds.iter().map(|d| d.req.as_str()).collect();
    assert_eq!(reqs, ["REQ-1", "REQ-2", "REQ-2", "REQ-3", "REQ-5"]);
    assert_eq!(
        ds[0].readings,
        readings(&[
            (
                "install-needs-flynn-key",
                &["reader-alpha", "contrarian-charlie"]
            ),
            ("refuse", &["reader-bravo"])
        ])
    );
    assert_eq!(
        ds[1].readings,
        readings(&[
            ("auto-open", &["reader-bravo"]),
            ("refuse", &["reader-alpha", "contrarian-charlie"])
        ])
    );
    assert_eq!(
        ds[2].readings,
        readings(&[
            ("needs-flynn-key-with-card", &["contrarian-charlie"]),
            ("refuse", &["reader-alpha", "reader-bravo"])
        ])
    );
    assert_eq!(
        ds[3].readings,
        readings(&[
            ("needs-flynn-key", &["reader-alpha", "reader-bravo"]),
            ("no-approval", &["contrarian-charlie"])
        ])
    );
    assert_eq!(
        ds[4].readings,
        readings(&[
            ("invalid-or-stuck", &["contrarian-charlie"]),
            ("valid-end-state", &["reader-alpha", "reader-bravo"])
        ])
    );
    for q in &c.reqs {
        let n = ds.iter().filter(|d| d.req == q.id).count();
        assert!(n <= QUESTIONS_PER_ROUND, "{}: {n} questions", q.id);
    }
    // One round asks all five, one press (spot checks off).
    let cards = dispute_cards(&c, &ds);
    assert_eq!(cards.len(), 5);
    let items = e6_items(&cards);
    let digest = corpus_digest(E6);
    let rs = runs(&c, &digest);
    let mut o = Options::new(&digest);
    o.spot_check = false;
    let rounds = plan(&items, &rs, &[], &o).unwrap();
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0].cards.len(), 5);
}

fn e6_items(cards: &[Card]) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    for k in cards {
        match items.iter_mut().find(|it| it.id == k.req) {
            Some(it) => it.cards.push(k.clone()),
            None => items.push(Item {
                id: k.req.clone(),
                batch: Batch::Individual,
                blocks: 0,
                approval: None,
                cards: vec![k.clone()],
            }),
        }
    }
    items
}

#[test]
fn e6_runs_and_a_seeded_round() {
    let c = e6();
    let digest = corpus_digest(E6);
    assert_eq!(digest, sha256_tag(E6.as_bytes()));
    let rs = runs(&c, &digest);
    let got: Vec<(&str, usize, usize)> = rs
        .iter()
        .map(|r| (r.req.as_str(), r.cases, r.disputes))
        .collect();
    assert_eq!(
        got,
        [
            ("REQ-1", 12, 1),
            ("REQ-2", 12, 2),
            ("REQ-3", 12, 1),
            ("REQ-4", 12, 0),
            ("REQ-5", 12, 1)
        ]
    );
    assert!(rs.iter().all(|r| r.corpus == digest));
    let (ds, agreed) = recognizer::run(&c);
    let mut items = e6_items(&dispute_cards(&c, &ds));
    let req4 = format!("REQ-4:accept:1:{}", "c".repeat(64));
    items.push(Item {
        id: "REQ-4".into(),
        batch: Batch::A,
        blocks: 0,
        approval: Some(req4.clone()),
        cards: vec![],
    });
    let spots = spot_cards(&c, &agreed);
    let r = plan(&items, &rs, &spots, &Options::new(&digest)).unwrap();
    // 4 disputes + 1 spot check, then 1 + 1. Picks worked out outside Rust
    // (the spot order ranks sha256(seed, situation), and a situation now
    // covers the rule text).
    let ids: Vec<Vec<&str>> = r.iter().map(card_ids).collect();
    assert_eq!(
        ids,
        vec![
            vec![
                "REQ-1.1.09",
                "REQ-2.2.05",
                "REQ-2.2.06",
                "REQ-3.3.07",
                "REQ-3.3.04"
            ],
            vec!["REQ-5.5.10", "REQ-4.4.06"],
        ]
    );
    assert_eq!(r[0].approves, vec![req4]);
    assert_eq!(r[0].seed, seed(&digest, None));
    assert_eq!(r[1].seed, r[0].seed);
    // A list item whose requirement has a dispute is refused.
    items[0] = Item {
        id: "REQ-1".into(),
        batch: Batch::A,
        blocks: 0,
        approval: Some(format!("REQ-1:accept:1:{}", "c".repeat(64))),
        cards: vec![],
    };
    assert_eq!(
        plan(&items, &rs, &spots, &Options::new(&digest)).unwrap_err(),
        "REQ-1 has no zero-dispute RECOGNIZER run on this corpus"
    );
}

#[test]
fn e6_card_for_3_07() {
    let c = e6();
    let (ds, _) = recognizer::run(&c);
    let cards = dispute_cards(&c, &ds);
    let k = &cards[3];
    let q = &c.reqs[2];
    let sc = q.scenarios.iter().find(|s| s.id == "3.07").unwrap();
    let pt = format!(
        "bits-probe/2\nreq REQ-3\nrule-sha256 {}\nscenario 3.07\nscenario-sha256 {}\n",
        sha256_hex(q.text.as_bytes()),
        sha256_hex(sc.text.as_bytes())
    );
    assert_eq!(k.probe_text, pt);
    assert_eq!(k.situation, sha256_tag(pt.as_bytes()));
    assert_eq!(k.id, "REQ-3.3.07");
    assert_eq!(k.req, "REQ-3");
    assert_eq!(k.kind, CardKind::Dispute);
    assert_eq!(k.choices, v(&["needs-flynn-key", "no-approval", NEITHER]));
    let want = format!(
        "QUORRA QUESTION REQ-3.3.07  (dispute)\nrule       {}\nsituation  {}\n\
         What should happen?\n  A) needs-flynn-key\n  B) no-approval\n  N) neither\n\
         probe      {}\n",
        q.text, sc.text, k.situation
    );
    assert_eq!(k.text, want);
    // Blind: no formaliser name on any card.
    for k in &cards {
        for name in [
            "alpha",
            "bravo",
            "charlie",
            "reader",
            "contrarian",
            "formaliser",
        ] {
            assert!(!k.text.contains(name), "{name} on {}", k.id);
        }
    }
    assert!(cards.iter().all(|k| k.text.is_ascii()));
}

// ---- corpus checks ----

#[test]
fn constants() {
    assert_eq!(FORMAT, "quorra-corpus/1");
    assert_eq!(PROBE_FORMAT, "bits-probe/2");
    assert_eq!(MIN_FORMALISERS, 3);
    assert_eq!(QUESTIONS_PER_ROUND, 5);
    assert_eq!(NEITHER, "neither");
    assert_eq!(LABELS_MAX, 8);
    assert_eq!(SEARCH_MAX, 65_536);
    assert_eq!(
        (TEXT_MAX, REQ_ID_MAX, SCENARIO_ID_MAX, NAME_MAX),
        (600, 40, 16, 40)
    );
}

#[test]
fn names() {
    assert!(is_name("a.b_c-9", 7));
    assert!(!is_name("a.b_c-9", 6));
    assert!(!is_name("", 6));
    assert!(!is_name("a b", 6));
}

#[test]
fn corpus_parses_both_fixtures() {
    let c = e6();
    assert_eq!(c.reqs.len(), 5);
    assert_eq!(c.readings.len(), 3);
    assert_eq!(c.reqs.iter().map(|q| q.scenarios.len()).sum::<usize>(), 60);
    let s = searched();
    assert_eq!(s.reqs[0].space.as_ref().unwrap().max_commands, 3);
    assert!(s.readings[2].contrarian);
    assert!(!s.readings[0].contrarian);
}

#[test]
fn corpus_refusals() {
    let base = e6_value();
    let mut x = base.clone();
    x["format"] = "quorra-corpus/2".into();
    assert_eq!(refused(&x), "format must be quorra-corpus/1");
    let mut x = base.clone();
    x["reqs"] = serde_json::json!([]);
    assert_eq!(refused(&x), "no requirements");
    let mut x = base.clone();
    x["reqs"][1]["id"] = "REQ-1".into();
    assert_eq!(refused(&x), "duplicate requirement id");
    let mut x = base.clone();
    x["reqs"][1]["scenarios"][0]["id"] = "1.01".into();
    assert_eq!(refused(&x), "duplicate scenario id");
    let mut x = base.clone();
    x["readings"].as_array_mut().unwrap().pop();
    assert_eq!(refused(&x), "at least 3 core formalisers");
    // An advisory reading does not count towards the three.
    let mut extra = base["readings"][0].clone();
    extra["formaliser"] = "advisory-delta".into();
    extra["advisory"] = true.into();
    x["readings"].as_array_mut().unwrap().push(extra.clone());
    assert_eq!(refused(&x), "at least 3 core formalisers");
    let mut x = base.clone();
    x["readings"].as_array_mut().unwrap().push(extra.clone());
    let with_advisory = Corpus::parse(&json(&x)).unwrap();
    assert!(with_advisory.readings[3].advisory);
    assert!(!with_advisory.readings[0].advisory);
    let one = "exactly one contrarian, and not an advisory one";
    x["readings"][3]["contrarian"] = true.into();
    assert_eq!(refused(&x), one);
    x["readings"][2]["contrarian"] = false.into();
    assert_eq!(refused(&x), one);
    let mut x = base.clone();
    x["readings"][2]["contrarian"] = false.into();
    assert_eq!(refused(&x), one);
    x["readings"][0]["contrarian"] = true.into();
    x["readings"][1]["contrarian"] = true.into();
    assert_eq!(refused(&x), one);
    let mut x = base.clone();
    x["readings"][1]["formaliser"] = "reader-alpha".into();
    assert_eq!(refused(&x), "formaliser names must be unique names");
    let mut x = base.clone();
    x["readings"][1]["formaliser"] = "reader bravo".into();
    assert_eq!(refused(&x), "formaliser names must be unique names");
    let mut x = base.clone();
    x["unknown"] = 1.into();
    assert!(refused(&x).starts_with("corpus: unknown field"));
    let mut x = base.clone();
    x["reqs"][3]["scenarios"] = serde_json::json!([]);
    assert_eq!(refused(&x), "REQ-4: needs scenarios or a space");
    // A duplicate map key would silently keep the last label.
    let dup = E6.replacen(
        "\"1.01\": \"install-needs-flynn-key\",",
        "\"1.01\": \"install-no-approval\", \"1.01\": \"install-needs-flynn-key\",",
        1,
    );
    assert_ne!(dup, E6);
    assert_eq!(
        Corpus::parse(&dup).unwrap_err(),
        "corpus: duplicate key \"1.01\""
    );
}

#[test]
fn duplicate_keys() {
    assert_eq!(duplicate_key(r#"{"a":1,"b":2}"#), None);
    assert_eq!(duplicate_key(r#"{"a":1,"a":2}"#), Some("a".into()));
    assert_eq!(duplicate_key(r#"{"a":1,"\u0061":2}"#), Some("a".into()));
    assert_eq!(duplicate_key(r#"{"a\"b":1,"a\"b":2}"#), Some("a\"b".into()));
    assert_eq!(duplicate_key(r#"{"a\\":1,"b":"a\\"}"#), None);
    // Values, array items and other objects are not keys of this object.
    assert_eq!(duplicate_key(r#"{"a":"a","b":["a","a"]}"#), None);
    assert_eq!(duplicate_key(r#"{"x":{"a":1},"a":2}"#), None);
    assert_eq!(
        duplicate_key(r#"{"x":{"a":1,"b":2},"y":{"a":1,"a":2}}"#),
        Some("a".into())
    );
    assert_eq!(duplicate_key(r#"{"a":[1],"a":2}"#), Some("a".into()));
    assert_eq!(duplicate_key(r#"[{"a":1},{"a":2}]"#), None);
    assert_eq!(duplicate_key(r#"[{"a":1,"a":2}]"#), Some("a".into()));
    assert_eq!(duplicate_key(r#"["a","a"]"#), None);
    assert_eq!(duplicate_key("{}"), None);
}

#[test]
fn corpus_req_refusals() {
    let base = e6_value();
    let mut x = base.clone();
    x["reqs"][0]["text"] = "  ".into();
    assert_eq!(refused(&x), "requirement \"REQ-1\": bad id or text");
    let mut x = base.clone();
    x["reqs"][0]["text"] = "a\tb".into();
    assert_eq!(refused(&x), "requirement \"REQ-1\": bad id or text");
    let mut x = base.clone();
    x["reqs"][0]["text"] = "x".repeat(TEXT_MAX).into();
    assert!(Corpus::parse(&json(&x)).is_ok());
    x["reqs"][0]["text"] = "x".repeat(TEXT_MAX + 1).into();
    assert_eq!(refused(&x), "requirement \"REQ-1\": bad id or text");
    let mut x = base.clone();
    x["reqs"][4]["id"] = "R".repeat(REQ_ID_MAX + 1).into();
    assert!(refused(&x).ends_with(": bad id or text"));
    let labels_err = "REQ-4: 2 to 8 unique labels, none `neither`";
    let mut x = base.clone();
    x["reqs"][3]["labels"] = serde_json::json!(["merge-allowed"]);
    assert_eq!(refused(&x), labels_err);
    x["reqs"][3]["labels"] = serde_json::json!(["merge-allowed", "merge-allowed"]);
    assert_eq!(refused(&x), labels_err);
    x["reqs"][3]["labels"] = serde_json::json!(["merge-allowed", "neither"]);
    assert_eq!(refused(&x), labels_err);
    x["reqs"][3]["labels"] = serde_json::json!(["merge-allowed", "merge blocked"]);
    assert_eq!(refused(&x), labels_err);
    let nine: Vec<String> = (0..9).map(|i| format!("l{i}")).collect();
    x["reqs"][3]["labels"] = serde_json::json!(nine);
    assert_eq!(refused(&x), labels_err);
    let mut eight = nine.clone();
    eight.pop();
    eight[0] = "merge-allowed".into();
    eight[1] = "merge-blocked".into();
    x["reqs"][3]["labels"] = serde_json::json!(eight);
    assert!(Corpus::parse(&json(&x)).is_ok());
}

#[test]
fn corpus_scenario_and_label_refusals() {
    let base = e6_value();
    let mut x = base.clone();
    x["reqs"][0]["scenarios"][0]["text"] = "".into();
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    let mut x = base.clone();
    x["reqs"][0]["scenarios"][0]["probe"] = serde_json::json!({"faults": ["f", "f"]});
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    x["reqs"][0]["scenarios"][0]["probe"] = serde_json::json!({"start": {"k": "v v"}});
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    x["reqs"][0]["scenarios"][0]["probe"] = serde_json::json!({"start": {"k k": "v"}});
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    x["reqs"][0]["scenarios"][0]["probe"] = serde_json::json!({"commands": ["a b"]});
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    x["reqs"][0]["scenarios"][0]["probe"] = serde_json::json!({"faults": ["a b"]});
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.01\"");
    x["reqs"][0]["scenarios"][0]["probe"] =
        serde_json::json!({"start": {"k": "v"}, "commands": ["c", "c"], "faults": ["f"]});
    assert!(Corpus::parse(&json(&x)).is_ok());
    let mut x = base.clone();
    x["reqs"][0]["scenarios"][0]["id"] = "1.0123456789abcdef".into();
    assert_eq!(refused(&x), "REQ-1: bad scenario \"1.0123456789abcdef\"");
    let mut x = base.clone();
    x["readings"][2]["labels"]
        .as_object_mut()
        .unwrap()
        .remove("4.07");
    assert_eq!(refused(&x), "contrarian-charlie: no valid label for 4.07");
    let mut x = base.clone();
    x["readings"][1]["labels"]["4.07"] = "refuse".into();
    assert_eq!(refused(&x), "reader-bravo: no valid label for 4.07");
    let mut x = base.clone();
    x["readings"][1]["labels"]["9.99"] = "refuse".into();
    assert_eq!(
        refused(&x),
        "a reading names an unknown scenario or requirement"
    );
}

#[test]
fn corpus_model_and_space_refusals() {
    let base = search_value();
    let mut x = base.clone();
    x["readings"][0]["models"]
        .as_object_mut()
        .unwrap()
        .remove("REQ-P");
    assert_eq!(refused(&x), "A: a model for REQ-P iff it has a space");
    let mut x = base.clone();
    x["reqs"][0].as_object_mut().unwrap().remove("space");
    assert_eq!(refused(&x), "REQ-P: needs scenarios or a space");
    // With scenarios but no space, a model is one too many.
    x["reqs"][0]["scenarios"] =
        serde_json::json!([{"id": "p.1", "text": "A permission is removed."}]);
    for i in 0..3 {
        x["readings"][i]["labels"] = serde_json::json!({"p.1": "no-approval"});
    }
    assert_eq!(refused(&x), "A: a model for REQ-P iff it has a space");
    let mut x = base.clone();
    x["readings"][0]["models"]["REQ-Q"] = x["readings"][0]["models"]["REQ-P"].clone();
    assert_eq!(
        refused(&x),
        "a reading names an unknown scenario or requirement"
    );
    let mut x = base.clone();
    x["readings"][1]["models"]["REQ-P"]["default"] = "maybe".into();
    assert_eq!(refused(&x), "B: REQ-P: default \"maybe\" is not a label");
    let mut x = base.clone();
    x["readings"][1]["models"]["REQ-P"]["rules"][2]["then"] = "maybe".into();
    assert_eq!(
        refused(&x),
        "B: REQ-P: rule outcome \"maybe\" is not a label"
    );
    let mut x = base.clone();
    x["readings"][2]["models"]["REQ-P"]["rules"][1]["when"] = serde_json::json!(["do:a b"]);
    assert_eq!(refused(&x), "C: REQ-P: bad condition \"do:a b\"");
    let outside = |c: &str| format!("C: REQ-P: condition {c:?} names something outside the space");
    for c in [
        "do:fly",
        "fault:flood",
        "actor=boss",
        "zone=owner",
        "!do:fly",
        "actor!=boss",
    ] {
        let mut x = base.clone();
        x["readings"][2]["models"]["REQ-P"]["rules"][1]["when"] = serde_json::json!([c]);
        assert_eq!(refused(&x), outside(c), "{c}");
    }
    for c in [
        "do:rename-file",
        "fault:key-offline",
        "actor=agent",
        "actor!=owner",
    ] {
        let mut x = base.clone();
        x["readings"][2]["models"]["REQ-P"]["rules"][1]["when"] = serde_json::json!([c]);
        assert!(Corpus::parse(&json(&x)).is_ok(), "{c}");
    }
    let s0 = base["reqs"][0]["space"].clone();
    let mut x = base.clone();
    x["reqs"][0]["space"]["start"]["actor"] = serde_json::json!([]);
    assert_eq!(
        refused(&x),
        "REQ-P: every state key needs one or more unique values"
    );
    x["reqs"][0]["space"]["start"]["actor"] = serde_json::json!(["owner", "owner"]);
    assert_eq!(
        refused(&x),
        "REQ-P: every state key needs one or more unique values"
    );
    x["reqs"][0]["space"]["start"]["actor"] = serde_json::json!(["owner", "a b"]);
    assert_eq!(
        refused(&x),
        "REQ-P: every state key needs one or more unique values"
    );
    x["reqs"][0]["space"]["start"] = serde_json::json!({"a b": ["x"]});
    assert_eq!(
        refused(&x),
        "REQ-P: every state key needs one or more unique values"
    );
    let cf = "REQ-P: commands and faults must be unique names";
    x["reqs"][0]["space"] = s0.clone();
    x["reqs"][0]["space"]["commands"] = serde_json::json!(["a", "a", "b", "c"]);
    assert_eq!(refused(&x), cf);
    x["reqs"][0]["space"]["commands"] = serde_json::json!(["a", "b b", "c", "d"]);
    assert_eq!(refused(&x), cf);
    x["reqs"][0]["space"] = s0.clone();
    x["reqs"][0]["space"]["faults"] = serde_json::json!(["f", "f"]);
    assert_eq!(refused(&x), cf);
    x["reqs"][0]["space"]["faults"] = serde_json::json!(["f g"]);
    assert_eq!(refused(&x), cf);
    x["reqs"][0]["space"] = s0.clone();
    x["reqs"][0]["space"]["max_commands"] = 5.into();
    assert_eq!(refused(&x), "REQ-P: max_commands is more than the commands");
    x["reqs"][0]["space"]["max_commands"] = 4.into();
    assert!(Corpus::parse(&json(&x)).is_ok());
    // 2 states x 16 command subsets x 2^11 faults = 65 536: allowed; one more fault is not.
    let faults: Vec<String> = (0..11).map(|i| format!("f{i}")).collect();
    x["reqs"][0]["space"]["faults"] = serde_json::json!(faults);
    assert!(Corpus::parse(&json(&x)).is_ok());
    let faults: Vec<String> = (0..12).map(|i| format!("f{i}")).collect();
    x["reqs"][0]["space"]["faults"] = serde_json::json!(faults);
    assert_eq!(refused(&x), "REQ-P: the search space is over 65536 probes");
}

// ---- probes, conditions, models ----

#[test]
fn probe_size_and_lines() {
    let p = probe(&[("b", "2"), ("a", "1")], &["z", "y"], &["f2", "f1"]);
    assert_eq!(p.size(), 6);
    assert_eq!(
        p.lines(),
        "start a=1\nstart b=2\ncommand z\ncommand y\nfault f2\nfault f1\n"
    );
    assert_eq!(Probe::default().size(), 0);
    assert_eq!(Probe::default().lines(), "");
    assert_eq!(probe(&[("a", "1")], &[], &[]).size(), 1);
    assert_eq!(probe(&[], &["c"], &[]).size(), 1);
    assert_eq!(probe(&[], &[], &["f"]).size(), 1);
}

#[test]
fn space_count() {
    let mut s = Space {
        start: BTreeMap::from([
            ("a".into(), v(&["1", "2"])),
            ("b".into(), v(&["x", "y", "z"])),
        ]),
        commands: v(&["c1", "c2", "c3", "c4"]),
        faults: v(&["f"]),
        max_commands: 3,
    };
    // 6 states x (1 + 4 + 6 + 4) x 2
    assert_eq!(s.count(), 180);
    s.max_commands = 4;
    assert_eq!(s.count(), 192);
    s.max_commands = 0;
    assert_eq!(s.count(), 12);
    s.max_commands = 1;
    assert_eq!(s.count(), 60);
    s.max_commands = 2;
    s.faults = v(&["f", "g", "h"]);
    assert_eq!(s.count(), 6 * 11 * 8);
    s.start.clear();
    s.faults.clear();
    assert_eq!(s.count(), 11);
}

#[test]
fn conditions_parse() {
    let st = |k: &str, val: &str, is| Cond::State {
        key: k.into(),
        value: val.into(),
        is,
    };
    assert_eq!(Cond::parse("actor=agent"), Ok(st("actor", "agent", true)));
    assert_eq!(Cond::parse("actor!=agent"), Ok(st("actor", "agent", false)));
    assert_eq!(
        Cond::parse("do:x"),
        Ok(Cond::Command {
            name: "x".into(),
            is: true
        })
    );
    assert_eq!(
        Cond::parse("!do:x"),
        Ok(Cond::Command {
            name: "x".into(),
            is: false
        })
    );
    assert_eq!(
        Cond::parse("fault:f"),
        Ok(Cond::Fault {
            name: "f".into(),
            is: true
        })
    );
    assert_eq!(
        Cond::parse("!fault:f"),
        Ok(Cond::Fault {
            name: "f".into(),
            is: false
        })
    );
    for bad in [
        "", "actor", "=x", "x=", "!x=y", "!", "do:", "fault:", "do:a b", "a b=c", "a=b c", "!=x",
        "a!=",
    ] {
        assert_eq!(
            Cond::parse(bad),
            Err(format!("bad condition {bad:?}")),
            "{bad}"
        );
    }
}

#[test]
fn conditions_hold() {
    let sp = Space {
        start: BTreeMap::from([("actor".into(), v(&["owner", "agent"]))]),
        commands: v(&["a"]),
        faults: v(&["f"]),
        max_commands: 1,
    };
    let empty = Probe::default();
    let agent = probe(&[("actor", "agent")], &["a"], &["f"]);
    let c = |s: &str| Cond::parse(s).unwrap();
    assert!(c("actor=owner").holds(&empty, &sp));
    assert!(!c("actor=agent").holds(&empty, &sp));
    assert!(c("actor!=agent").holds(&empty, &sp));
    assert!(c("actor=agent").holds(&agent, &sp));
    assert!(!c("actor!=agent").holds(&agent, &sp));
    assert!(!c("other=x").holds(&empty, &sp));
    assert!(c("other!=x").holds(&empty, &sp));
    assert!(c("do:a").holds(&agent, &sp));
    assert!(!c("do:a").holds(&empty, &sp));
    assert!(c("!do:a").holds(&empty, &sp));
    assert!(!c("!do:a").holds(&agent, &sp));
    assert!(c("fault:f").holds(&agent, &sp));
    assert!(!c("fault:f").holds(&empty, &sp));
    assert!(c("!fault:f").holds(&empty, &sp));
    assert!(!c("!fault:f").holds(&agent, &sp));
}

#[test]
fn model_eval_first_rule_wins() {
    let sp = Space {
        start: BTreeMap::new(),
        commands: v(&["a", "b"]),
        faults: vec![],
        max_commands: 2,
    };
    let m = Model {
        rules: vec![
            Rule {
                when: v(&["do:a", "do:b"]),
                then: "both".into(),
            },
            Rule {
                when: v(&["do:a"]),
                then: "one".into(),
            },
        ],
        default: "none".into(),
    };
    assert_eq!(m.eval(&probe(&[], &["a", "b"], &[]), &sp), "both");
    assert_eq!(m.eval(&probe(&[], &["a"], &[]), &sp), "one");
    assert_eq!(m.eval(&probe(&[], &["b"], &[]), &sp), "none");
    assert_eq!(m.eval(&Probe::default(), &sp), "none");
}

// ---- RECOGNIZER ----

#[test]
fn enumerate_in_order() {
    let sp = Space {
        start: BTreeMap::from([("k".into(), v(&["d", "e"]))]),
        commands: v(&["a", "b", "c"]),
        faults: v(&["f"]),
        max_commands: 2,
    };
    let all = enumerate(&sp);
    assert_eq!(all.len() as u64, sp.count());
    assert_eq!(all.len(), 2 * 7 * 2);
    assert_eq!(all[0], Probe::default());
    assert_eq!(all[1], probe(&[], &[], &["f"]));
    assert_eq!(all[2], probe(&[], &["a"], &[]));
    assert_eq!(all[4], probe(&[], &["b"], &[]));
    assert_eq!(all[8], probe(&[], &["a", "b"], &[]));
    assert_eq!(all[10], probe(&[], &["a", "c"], &[]));
    assert_eq!(all[12], probe(&[], &["b", "c"], &[]));
    assert_eq!(all[13], probe(&[], &["b", "c"], &["f"]));
    assert_eq!(all[14], probe(&[("k", "e")], &[], &[]));
    assert_eq!(all[27], probe(&[("k", "e")], &["b", "c"], &["f"]));
    let s = searched();
    assert_eq!(enumerate(s.reqs[0].space.as_ref().unwrap()).len(), 60);
}

#[test]
fn smaller_candidates_in_order() {
    let p = probe(&[("a", "1"), ("b", "2")], &["x", "y"], &["f"]);
    assert_eq!(
        smaller(&p),
        vec![
            probe(&[("a", "1"), ("b", "2")], &["y"], &["f"]),
            probe(&[("a", "1"), ("b", "2")], &["x"], &["f"]),
            probe(&[("a", "1"), ("b", "2")], &["x", "y"], &[]),
            probe(&[("b", "2")], &["x", "y"], &["f"]),
            probe(&[("a", "1")], &["x", "y"], &["f"]),
        ]
    );
    assert!(smaller(&Probe::default()).is_empty());
}

#[test]
fn shrink_to_a_local_minimum() {
    let p = probe(&[("a", "1")], &["x", "y", "z"], &["f"]);
    let keep_y = |q: &Probe| q.commands.contains(&"y".to_string());
    assert_eq!(shrink(&p, &keep_y), probe(&[], &["y"], &[]));
    let keep_a = |q: &Probe| q.start.contains_key("a");
    assert_eq!(shrink(&p, &keep_a), probe(&[("a", "1")], &[], &[]));
    let never = |_: &Probe| false;
    assert_eq!(shrink(&p, &never), p);
}

#[test]
fn search_finds_and_shrinks_every_disagreement() {
    let c = searched();
    let q = &c.reqs[0];
    let (ds, agreed) = search(&c, q);
    assert_eq!(agreed.len(), 32);
    assert_eq!(agreed[0].probe, Probe::default());
    assert_eq!(agreed[0].outcome, "no-approval");
    assert_eq!(agreed[0].scenario, None);
    assert_eq!(agreed[0].req, "REQ-P");
    let want = vec![
        Dispute {
            req: "REQ-P".into(),
            scenario: None,
            probe: probe(&[], &["add-permission", "remove-permission"], &[]),
            readings: readings(&[("needs-key", &["A", "B"]), ("no-approval", &["C"])]),
        },
        Dispute {
            req: "REQ-P".into(),
            scenario: None,
            probe: probe(&[], &["delete-ci-rule", "remove-permission"], &[]),
            readings: readings(&[("needs-key", &["A", "B"]), ("no-approval", &["C"])]),
        },
        Dispute {
            req: "REQ-P".into(),
            scenario: None,
            probe: probe(&[("actor", "agent")], &["add-permission"], &[]),
            readings: readings(&[("needs-key", &["A", "C"]), ("refuse", &["B"])]),
        },
        // Three ways apart: kept whole, not shrunk into the two-way case above.
        Dispute {
            req: "REQ-P".into(),
            scenario: None,
            probe: probe(
                &[("actor", "agent")],
                &["add-permission", "remove-permission"],
                &[],
            ),
            readings: readings(&[
                ("needs-key", &["A"]),
                ("no-approval", &["C"]),
                ("refuse", &["B"]),
            ]),
        },
    ];
    assert_eq!(ds, want);
    assert_eq!(ds[2].outcomes(), v(&["needs-key", "refuse"]));
    // A table-only requirement has nothing to search, and the reverse.
    let e = e6();
    assert_eq!(search(&e, &e.reqs[0]), (vec![], vec![]));
    assert_eq!(table(&c, q), (vec![], vec![]));
    let (all, agreed_all) = recognizer::run(&c);
    assert_eq!(all, want);
    assert_eq!(agreed_all.len(), 32);
}

fn xy_models() -> (Space, Model, Model) {
    let sp = Space {
        start: BTreeMap::new(),
        commands: v(&["x", "y"]),
        faults: vec![],
        max_commands: 2,
    };
    let a = Model {
        rules: vec![Rule {
            when: v(&["do:x", "do:y"]),
            then: "k1".into(),
        }],
        default: "k0".into(),
    };
    let b = Model {
        rules: vec![Rule {
            when: v(&["do:x"]),
            then: "k2".into(),
        }],
        default: "k0".into(),
    };
    (sp, a, b)
}

#[test]
fn shrink_keeps_the_same_split() {
    let (sp, a, b) = xy_models();
    let ms: Vec<(&str, &Model)> = vec![("A", &a), ("B", &b)];
    let p = probe(&[], &["x", "y"], &[]);
    let g = grouping(&ms, &p, &sp);
    assert_eq!(g, readings(&[("k1", &["A"]), ("k2", &["B"])]));
    // {x} still disagrees (k0 against k2), but it is another dispute.
    assert!(disagree(&ms, &probe(&[], &["x"], &[]), &sp));
    assert_eq!(shrink(&p, &|q| grouping(&ms, q, &sp) == g), p);
    assert_eq!(
        shrink(&p, &|q| disagree(&ms, q, &sp)),
        probe(&[], &["x"], &[])
    );
}

#[test]
fn search_with_a_fault() {
    let model =
        |rules: serde_json::Value| serde_json::json!({"REQ-F": {"rules": rules, "default": "run"}});
    let x = serde_json::json!({
        "format": "quorra-corpus/1",
        "reqs": [{
            "id": "REQ-F",
            "text": "A job runs when started, even while the key is offline.",
            "labels": ["run", "stop"],
            "space": {"start": {}, "commands": ["go"], "faults": ["key-offline"], "max_commands": 1}
        }],
        "readings": [
            {"formaliser": "A", "contrarian": false,
             "models": model(serde_json::json!([{"when": ["fault:key-offline", "do:go"], "then": "stop"}]))},
            {"formaliser": "B", "contrarian": false, "models": model(serde_json::json!([]))},
            {"formaliser": "C", "contrarian": true,
             "models": model(serde_json::json!([{"when": ["!fault:key-offline"], "then": "run"}]))}
        ]
    });
    let c = Corpus::parse(&json(&x)).unwrap();
    let (ds, agreed) = search(&c, &c.reqs[0]);
    assert_eq!(agreed.len(), 3);
    assert_eq!(
        ds,
        vec![Dispute {
            req: "REQ-F".into(),
            scenario: None,
            probe: probe(&[], &["go"], &["key-offline"]),
            readings: readings(&[("run", &["B", "C"]), ("stop", &["A"])]),
        }]
    );
    let k = &dispute_cards(&c, &ds)[0];
    assert!(
        k.text
            .contains("\ncommands   1. go\nfaults     key-offline\n")
    );
    assert!(k.probe_text.ends_with("command go\nfault key-offline\n"));
}

#[test]
fn disagree_is_more_than_one_outcome() {
    let c = searched();
    let q = &c.reqs[0];
    let sp = q.space.as_ref().unwrap();
    let ms: Vec<(&str, &Model)> = c
        .readings
        .iter()
        .map(|r| (r.formaliser.as_str(), &r.models["REQ-P"]))
        .collect();
    assert!(!disagree(&ms, &Probe::default(), sp));
    assert!(disagree(
        &ms,
        &probe(&[("actor", "agent")], &["add-permission"], &[]),
        sp
    ));
    assert!(!disagree(
        &ms[..1],
        &probe(&[("actor", "agent")], &["add-permission"], &[]),
        sp
    ));
}

#[test]
fn spot_checks_are_seeded() {
    let c = e6();
    let (_, agreed) = recognizer::run(&c);
    let a = spot_checks(&agreed, 3, "seed-1");
    assert_eq!(a.len(), 3);
    // Worked out outside Rust (sha256 of "seed-1\n<req>\n<scenario>\n").
    let picked: Vec<&str> = a.iter().map(|x| x.scenario.as_deref().unwrap()).collect();
    assert_eq!(picked, ["4.03", "5.02", "1.02"]);
    assert_eq!(a, spot_checks(&agreed, 3, "seed-1"));
    let key = |x: &Agreed, seed: &str| {
        sha256_hex(
            format!(
                "{seed}\n{}\n{}\n{}",
                x.req,
                x.scenario.as_deref().unwrap_or(""),
                x.probe.lines()
            )
            .as_bytes(),
        )
    };
    let mut sorted = agreed.clone();
    sorted.sort_by_key(|x| key(x, "seed-1"));
    assert_eq!(a, sorted[..3].to_vec());
    assert_ne!(
        spot_checks(&agreed, 5, "seed-2"),
        spot_checks(&agreed, 5, "seed-1")
    );
    assert_eq!(spot_checks(&agreed, 100, "s").len(), 55);
    assert!(spot_checks(&agreed, 0, "s").is_empty());
    // A searched case (no scenario) keys on its probe lines.
    let s = searched();
    let (_, sa) = recognizer::run(&s);
    let picked = spot_checks(&sa, 1, "x");
    let mut sorted = sa.clone();
    sorted.sort_by_key(|x| key(x, "x"));
    assert_eq!(picked, sorted[..1].to_vec());
}

// ---- cards ----

#[test]
fn searched_cards_show_the_probe() {
    let c = searched();
    let (ds, agreed) = recognizer::run(&c);
    let cards = dispute_cards(&c, &ds);
    assert_eq!(cards.len(), 4);
    let k = &cards[2];
    let pt = format!(
        "bits-probe/2\nreq REQ-P\nrule-sha256 {}\nstart actor=agent\ncommand add-permission\n",
        sha256_hex(c.reqs[0].text.as_bytes())
    );
    let pt = pt.as_str();
    assert_eq!(k.probe_text, pt);
    assert_eq!(k.situation, sha256_tag(pt.as_bytes()));
    assert_eq!(k.id, format!("REQ-P.p{}", &sha256_hex(pt.as_bytes())[..10]));
    assert_eq!(k.choices, v(&["needs-key", "refuse", NEITHER]));
    let want = format!(
        "QUORRA QUESTION {}  (dispute)\nrule       {}\nstart      actor=agent\n\
         commands   1. add-permission\nfaults     (none)\nWhat should happen?\n\
         \x20 A) needs-key\n  B) refuse\n  N) neither\nprobe      {}\n",
        k.id, c.reqs[0].text, k.situation
    );
    assert_eq!(k.text, want);
    let two = &cards[0];
    assert!(
        two.text
            .contains("\ncommands   1. add-permission  2. remove-permission\n")
    );
    assert!(two.text.contains("\nstart      (none)\n"));
    // A spot check offers every label, so it gives nothing away.
    let spot = spot_cards(&c, &agreed[..1]);
    assert_eq!(spot[0].kind, CardKind::SpotCheck);
    assert_eq!(
        spot[0].choices,
        v(&["needs-key", "no-approval", "refuse", NEITHER])
    );
    let pt0 = format!(
        "bits-probe/2\nreq REQ-P\nrule-sha256 {}\n",
        sha256_hex(c.reqs[0].text.as_bytes())
    );
    let pt0 = pt0.as_str();
    assert_eq!(spot[0].probe_text, pt0);
    assert_eq!(
        spot[0].text,
        format!(
            "QUORRA QUESTION REQ-P.p{}  (spot check)\nrule       {}\nstart      (none)\n\
             commands   (none)\nfaults     (none)\nWhat should happen?\n  A) needs-key\n\
             \x20 B) no-approval\n  C) refuse\n  N) neither\nprobe      {}\n",
            &sha256_hex(pt0.as_bytes())[..10],
            c.reqs[0].text,
            sha256_tag(pt0.as_bytes())
        )
    );
}

#[test]
fn card_with_scenario_and_probe() {
    let mut c = e6();
    c.reqs[0].scenarios[0].probe = probe(&[("k", "v"), ("j", "w")], &["c"], &["f", "g"]);
    let q = &c.reqs[0];
    let sc = &q.scenarios[0];
    let k = card(
        q,
        Some(sc),
        &sc.probe,
        v(&["b", "a", "b"]),
        CardKind::Dispute,
    );
    let pt = format!(
        "bits-probe/2\nreq REQ-1\nrule-sha256 {}\nscenario 1.01\nscenario-sha256 {}\nstart j=w\nstart k=v\ncommand c\nfault f\nfault g\n",
        sha256_hex(q.text.as_bytes()),
        sha256_hex(sc.text.as_bytes())
    );
    assert_eq!(k.probe_text, pt);
    assert_eq!(
        render::probe_text("REQ-1", &q.text, Some(sc), &sc.probe),
        pt
    );
    assert_eq!(k.id, "REQ-1.1.01");
    assert_eq!(k.choices, v(&["a", "b", NEITHER]));
    assert!(k.text.contains(&format!(
        "\nsituation  {}\nstart      j=w, k=v\ncommands   1. c\nfaults     f, g\n",
        sc.text
    )));
    // Agreed scenario cards come through spot_cards, unknown ids are skipped.
    let a = Agreed {
        req: "REQ-1".into(),
        scenario: Some("1.02".into()),
        probe: Probe::default(),
        outcome: "install-no-approval".into(),
    };
    let mut gone = a.clone();
    gone.scenario = Some("9.99".into());
    let mut gone_req = a.clone();
    gone_req.req = "REQ-9".into();
    let cards = spot_cards(&c, &[a, gone, gone_req]);
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].id, "REQ-1.1.02");
    assert_eq!(
        cards[0].choices,
        v(&[
            "install-needs-flynn-key",
            "install-no-approval",
            "refuse",
            NEITHER
        ])
    );
    let d = Dispute {
        req: "REQ-9".into(),
        scenario: None,
        probe: Probe::default(),
        readings: BTreeMap::new(),
    };
    assert!(dispute_cards(&c, &[d]).is_empty());
}

// ---- rounds ----

fn mk_card(id: &str) -> Card {
    Card {
        id: id.into(),
        req: id.split('.').next().unwrap().into(),
        kind: CardKind::Dispute,
        probe_text: format!("bits-probe/2\nreq {id}\n"),
        situation: sha256_tag(id.as_bytes()),
        choices: v(&["x", "y", NEITHER]),
        text: String::new(),
    }
}
fn appr(id: &str) -> String {
    format!("{id}:accept:1:{}", "a".repeat(64))
}
fn item(id: &str, batch: Batch, blocks: u32, cards: &[&str]) -> Item {
    Item {
        id: id.into(),
        batch,
        blocks,
        approval: cards.is_empty().then(|| appr(id)),
        cards: cards.iter().map(|c| mk_card(c)).collect(),
    }
}
const CORP: &str = "sha256:corpus";
fn ok_runs(items: &[Item]) -> Vec<Run> {
    items
        .iter()
        .map(|it| Run {
            req: it.id.clone(),
            corpus: CORP.into(),
            cases: 1,
            disputes: 0,
        })
        .collect()
}
/// Plan with every item backed by a clean run and spot checks off.
fn p(items: &[Item], per_round: usize) -> Result<Vec<Round>, String> {
    let o = Options {
        per_round,
        corpus: CORP.into(),
        previous: None,
        spot_check: false,
    };
    plan(items, &ok_runs(items), &[], &o)
}
fn spot(id: &str) -> Card {
    let mut c = mk_card(id);
    c.kind = CardKind::SpotCheck;
    c
}
fn card_ids(r: &Round) -> Vec<&str> {
    r.cards.iter().map(|c| c.id.as_str()).collect()
}

#[test]
fn plan_orders_and_packs() {
    let items = vec![
        item(
            "REQ-T-0003",
            Batch::Individual,
            0,
            &["REQ-T-0003.a", "REQ-T-0003.b"],
        ),
        item("REQ-T-0001", Batch::A, 0, &[]),
        item(
            "REQ-T-0004",
            Batch::Individual,
            2,
            &["REQ-T-0004.a", "REQ-T-0004.b", "REQ-T-0004.c"],
        ),
        item("REQ-T-0002", Batch::B, 0, &[]),
        item(
            "REQ-T-0005",
            Batch::Individual,
            2,
            &["REQ-T-0005.a", "REQ-T-0005.b"],
        ),
        item("REQ-T-0006", Batch::A, 0, &["REQ-T-0006.a"]),
    ];
    let r = p(&items, 5).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].number, 1);
    assert_eq!(r[1].number, 2);
    // blocks first (0004 and 0005 tie: by id), a REQ's cards kept together.
    assert_eq!(
        card_ids(&r[0]),
        [
            "REQ-T-0004.a",
            "REQ-T-0004.b",
            "REQ-T-0004.c",
            "REQ-T-0005.a",
            "REQ-T-0005.b"
        ]
    );
    assert_eq!(
        card_ids(&r[1]),
        ["REQ-T-0003.a", "REQ-T-0003.b", "REQ-T-0006.a"]
    );
    assert_eq!(
        r[0].approves,
        v(&[&appr("REQ-T-0001"), &appr("REQ-T-0002")])
    );
    assert_eq!(r[0].veto, v(&[&appr("REQ-T-0002")]));
    assert!(r[1].approves.is_empty() && r[1].veto.is_empty());
    // Smaller rounds: a REQ that does not fit starts a new round.
    let r = p(&items, 4).unwrap();
    let ids: Vec<Vec<&str>> = r.iter().map(card_ids).collect();
    assert_eq!(
        ids,
        vec![
            vec!["REQ-T-0004.a", "REQ-T-0004.b", "REQ-T-0004.c"],
            vec![
                "REQ-T-0005.a",
                "REQ-T-0005.b",
                "REQ-T-0003.a",
                "REQ-T-0003.b"
            ],
            vec!["REQ-T-0006.a"],
        ]
    );
    // A REQ with more cards than a round splits across rounds.
    let r = p(&items, 2).unwrap();
    let ids: Vec<Vec<&str>> = r.iter().map(card_ids).collect();
    assert_eq!(
        ids,
        vec![
            vec!["REQ-T-0004.a", "REQ-T-0004.b"],
            vec!["REQ-T-0004.c"],
            vec!["REQ-T-0005.a", "REQ-T-0005.b"],
            vec!["REQ-T-0003.a", "REQ-T-0003.b"],
            vec!["REQ-T-0006.a"],
        ]
    );
    assert_eq!(p(&[], 5).unwrap(), vec![]);
    // Only approvals: one round, no cards.
    let r = p(&items[1..2], 5).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].cards.is_empty());
    assert_eq!(r[0].approves.len(), 1);
    assert!(r[0].veto.is_empty());
}

#[test]
fn plan_splits_a_long_list() {
    let items: Vec<Item> = (1..=APPROVES_MAX + 3)
        .map(|i| item(&format!("REQ-T-{i:04}"), Batch::A, 0, &[]))
        .collect();
    let r = p(&items, 5).unwrap();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].approves.len(), APPROVES_MAX);
    assert_eq!(r[1].approves.len(), 3);
    assert_eq!(
        r[1].approves[0],
        appr(&format!("REQ-T-{:04}", APPROVES_MAX + 1))
    );
}

#[test]
fn plan_refusals() {
    let ok = item("REQ-T-0001", Batch::A, 0, &[]);
    assert_eq!(
        p(std::slice::from_ref(&ok), 0).unwrap_err(),
        "per_round must be 1 to 64"
    );
    assert_eq!(
        p(std::slice::from_ref(&ok), 65).unwrap_err(),
        "per_round must be 1 to 64"
    );
    assert!(p(std::slice::from_ref(&ok), 64).is_ok());
    assert!(p(std::slice::from_ref(&ok), 1).is_ok());
    assert_eq!(
        p(&[ok.clone(), ok.clone()], 5).unwrap_err(),
        "duplicate item REQ-T-0001"
    );
    let a = item("REQ-T-0002", Batch::Individual, 0, &["X.1"]);
    assert_eq!(
        p(&[a], 5).unwrap_err(),
        "REQ-T-0002: card X.1 is for another requirement"
    );
    let a = item(
        "REQ-T-0002",
        Batch::Individual,
        0,
        &["REQ-T-0002.a", "REQ-T-0002.a"],
    );
    assert_eq!(p(&[a], 5).unwrap_err(), "duplicate card REQ-T-0002.a");
    let mut both = item("REQ-T-0004", Batch::A, 0, &["REQ-T-0004.x"]);
    both.approval = Some(appr("REQ-T-0004"));
    assert_eq!(
        p(&[both], 5).unwrap_err(),
        "REQ-T-0004 has open questions, so it cannot be accepted in this list"
    );
    let lone = item("REQ-T-0005", Batch::Individual, 0, &[]);
    assert_eq!(
        p(&[lone], 5).unwrap_err(),
        "REQ-T-0005 needs a question card (a spot check when the formalisers agree)"
    );
    let mut none = item("REQ-T-0006", Batch::B, 0, &[]);
    none.approval = None;
    assert_eq!(
        p(&[none], 5).unwrap_err(),
        "REQ-T-0006 has neither an approval nor a card"
    );
    let bad = "REQ-T-0007: approval is not REQ-T-0007:accept:rev:phash";
    for a in [
        appr("REQ-T-0008"),
        format!("REQ-T-0007:revise:1:{}", "a".repeat(64)),
        format!("REQ-T-0007:accept:0:{}", "a".repeat(64)),
        "REQ-T-0007".to_string(),
    ] {
        let mut it = item("REQ-T-0007", Batch::A, 0, &[]);
        it.approval = Some(a);
        assert_eq!(p(&[it], 5).unwrap_err(), bad);
    }
}

#[test]
fn veto_and_answers() {
    let items = vec![
        item("REQ-T-0001", Batch::A, 0, &[]),
        item("REQ-T-0002", Batch::B, 0, &[]),
        item("REQ-T-0003", Batch::B, 0, &[]),
        item(
            "REQ-T-0009",
            Batch::Individual,
            0,
            &["REQ-T-0009.b", "REQ-T-0009.a"],
        ),
    ];
    let r = p(&items, 5).unwrap().remove(0);
    assert_eq!(
        after_veto(&r, &[appr("REQ-T-0003")]).unwrap(),
        v(&[&appr("REQ-T-0001"), &appr("REQ-T-0002")])
    );
    assert_eq!(after_veto(&r, &[]).unwrap(), r.approves);
    assert_eq!(
        after_veto(&r, &[appr("REQ-T-0001")]).unwrap_err(),
        format!("{} is not on round 1's veto list", appr("REQ-T-0001"))
    );
    let mut ch = BTreeMap::from([
        ("REQ-T-0009.b".to_string(), "y".to_string()),
        ("REQ-T-0009.a".to_string(), NEITHER.to_string()),
    ]);
    let got = answers(&r, &ch).unwrap();
    assert_eq!(
        got,
        vec![
            Answer {
                card: "REQ-T-0009.a".into(),
                situation: sha256_tag(b"REQ-T-0009.a"),
                choice: NEITHER.into(),
                note_sha256: None,
            },
            Answer {
                card: "REQ-T-0009.b".into(),
                situation: sha256_tag(b"REQ-T-0009.b"),
                choice: "y".into(),
                note_sha256: None,
            },
        ]
    );
    // The answers and the list make a valid `kind answer` what.
    let approves = after_veto(&r, &[]).unwrap();
    assert_eq!(validate_answers(&got, &approves), Ok(()));
    let w = What::answer(got.clone(), approves);
    assert_eq!(w.digest, w.compute_digest(Kind::Answer));
    ch.insert("REQ-T-0009.a".into(), "z".into());
    assert_eq!(
        answers(&r, &ch).unwrap_err(),
        "REQ-T-0009.a: not one of the choices"
    );
    ch.remove("REQ-T-0009.a");
    assert_eq!(answers(&r, &ch).unwrap_err(), "REQ-T-0009.a: no answer");
    ch.insert("REQ-T-0009.a".into(), "x".into());
    ch.insert("OTHER.1".into(), "x".into());
    assert_eq!(
        answers(&r, &ch).unwrap_err(),
        "OTHER.1 is not a card of this round"
    );
}

#[test]
fn contradiction_check() {
    let a = |card: &str, sit: &str, ch: &str| Answer {
        card: card.into(),
        situation: sit.into(),
        choice: ch.into(),
        note_sha256: None,
    };
    let all = vec![
        a("c1", "sha256:2", "x"),
        a("c2", "sha256:2", "y"),
        a("c3", "sha256:1", "x"),
        a("c4", "sha256:1", "x"),
        a("c5", "sha256:0", "x"),
        a("c6", "sha256:0", "z"),
    ];
    assert_eq!(contradictions(&all), v(&["sha256:0", "sha256:2"]));
    assert!(contradictions(&all[2..4]).is_empty());
    assert!(contradictions(&[]).is_empty());
}

#[test]
fn plan_needs_clean_runs_on_this_corpus() {
    let items = vec![
        item("REQ-T-0001", Batch::A, 0, &[]),
        item("REQ-T-0002", Batch::B, 0, &[]),
        item("REQ-T-0003", Batch::Individual, 0, &["REQ-T-0003.a"]),
    ];
    let o = Options {
        spot_check: false,
        ..Options::new(CORP)
    };
    let good = ok_runs(&items);
    assert!(plan(&items, &good, &[], &o).is_ok());
    // The Individual item needs no run; the list items do.
    assert!(plan(&items, &good[..2], &[], &o).is_ok());
    assert_eq!(
        plan(&items, &good[1..], &[], &o).unwrap_err(),
        "REQ-T-0001 has no zero-dispute RECOGNIZER run on this corpus"
    );
    let mut r = good.clone();
    r[1].disputes = 1;
    assert_eq!(
        plan(&items, &r, &[], &o).unwrap_err(),
        "REQ-T-0002 has no zero-dispute RECOGNIZER run on this corpus"
    );
    let mut r = good.clone();
    r[1].cases = 0;
    assert_eq!(
        plan(&items, &r, &[], &o).unwrap_err(),
        "REQ-T-0002 has no zero-dispute RECOGNIZER run on this corpus"
    );
    let mut r = good.clone();
    r[2].corpus = "sha256:other".into();
    assert_eq!(
        plan(&items, &r, &[], &o).unwrap_err(),
        "a RECOGNIZER run is bound to another corpus"
    );
}

#[test]
fn plan_spot_checks() {
    assert_eq!(
        seed(CORP, None),
        sha256_hex(b"quorra-seed/1\nsha256:corpus\nnone\n")
    );
    let prev = "d".repeat(64);
    assert_eq!(
        seed(CORP, Some(&prev)),
        sha256_hex(format!("quorra-seed/1\nsha256:corpus\n{prev}\n").as_bytes())
    );
    let o = Options::new(CORP);
    assert_eq!(
        o,
        Options {
            per_round: 5,
            corpus: CORP.into(),
            previous: None,
            spot_check: true
        }
    );
    let items = vec![
        item("REQ-T-0001", Batch::A, 0, &[]),
        item(
            "REQ-T-0003",
            Batch::Individual,
            0,
            &[
                "REQ-T-0003.a",
                "REQ-T-0003.b",
                "REQ-T-0003.c",
                "REQ-T-0003.d",
                "REQ-T-0003.e",
            ],
        ),
    ];
    let runs = ok_runs(&items);
    let spots = vec![spot("S.1"), spot("S.2"), spot("S.3")];
    let order = |o: &Options| {
        let sd = seed(CORP, o.previous.as_deref());
        let mut ids: Vec<(String, &str)> = spots
            .iter()
            .map(|c| {
                (
                    sha256_hex(format!("{sd}\n{}", c.situation).as_bytes()),
                    c.id.as_str(),
                )
            })
            .collect();
        ids.sort();
        ids.into_iter().map(|(_, i)| i).collect::<Vec<_>>()
    };
    let r = plan(&items, &runs, &spots, &o).unwrap();
    let want = order(&o);
    assert_eq!(r.len(), 2);
    assert_eq!(
        card_ids(&r[0]),
        [
            "REQ-T-0003.a",
            "REQ-T-0003.b",
            "REQ-T-0003.c",
            "REQ-T-0003.d",
            want[0]
        ]
    );
    assert_eq!(card_ids(&r[1]), ["REQ-T-0003.e", want[1]]);
    assert_eq!(r[0].seed, seed(CORP, None));
    // Another previous envelope gives another seed; the pick follows it.
    let o2 = Options {
        previous: Some(prev.clone()),
        ..Options::new(CORP)
    };
    let r2 = plan(&items, &runs, &spots, &o2).unwrap();
    assert_eq!(r2[0].seed, seed(CORP, Some(&prev)));
    assert_eq!(r2[0].cards[4].id, order(&o2)[0]);
    // More rounds than spot checks: the rest go without one.
    let r = plan(&items, &runs, &spots[..1], &o).unwrap();
    assert_eq!(card_ids(&r[1]), ["REQ-T-0003.e"]);
    // Only a list: still one spot check.
    let r = plan(&items[..1], &runs, &spots, &o).unwrap();
    assert_eq!(card_ids(&r[0]), [want[0]]);
    // With spot checks a round needs room for one.
    let one = Options {
        per_round: 1,
        ..Options::new(CORP)
    };
    assert_eq!(
        plan(&items, &runs, &spots, &one).unwrap_err(),
        "per_round must be 2 to 64"
    );
    let two = Options {
        per_round: 2,
        ..Options::new(CORP)
    };
    assert_eq!(plan(&items, &runs, &spots, &two).unwrap()[0].cards.len(), 2);
    let max = Options {
        per_round: 65,
        ..Options::new(CORP)
    };
    assert_eq!(
        plan(&items, &runs, &spots, &max).unwrap_err(),
        "per_round must be 2 to 64"
    );
    assert_eq!(
        plan(&items, &runs, &[mk_card("S.1")], &o).unwrap_err(),
        "S.1 is not a spot check"
    );
    assert_eq!(
        plan(&items, &runs, &[spot("REQ-T-0003.a")], &o).unwrap_err(),
        "duplicate card REQ-T-0003.a"
    );
}

/// The signed situation covers the rule's wording (review finding): one
/// changed character of the rule text is another situation, so a signature
/// cannot be carried over to a card that says something else.
#[test]
fn the_rule_wording_is_part_of_the_signed_situation() {
    // Golden: sha256("abc"), known independently.
    assert_eq!(
        render::probe_text("R", "abc", None, &Probe::default()),
        "bits-probe/2\nreq R\nrule-sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
    );
    let c = e6();
    let q = &c.reqs[0];
    let sc = &q.scenarios[0];
    let k = card(q, Some(sc), &sc.probe, v(&["a", "b"]), CardKind::Dispute);
    assert!(k.probe_text.contains(&format!(
        "\nrule-sha256 {}\n",
        sha256_hex(q.text.as_bytes())
    )));
    let mut q2 = q.clone();
    q2.text.push('.');
    let k2 = card(&q2, Some(sc), &sc.probe, v(&["a", "b"]), CardKind::Dispute);
    assert_ne!(k2.probe_text, k.probe_text);
    assert_ne!(k2.situation, k.situation);
    assert_eq!(k2.id, k.id, "a scenario card keeps its id");
    // The rule line sits right after the requirement id, before the scenario.
    let lines: Vec<&str> = k.probe_text.lines().collect();
    assert!(lines[2].starts_with("rule-sha256 ") && lines[3].starts_with("scenario "));
}

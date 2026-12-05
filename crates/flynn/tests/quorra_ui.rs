//! The owner's round screen (`flynn quorra answer`, issue #121): the round
//! file is refused unless it re-hashes to what it names, the screens are
//! golden, keystrokes are checked, and the review shows exactly the
//! envelope that is handed to the signer. Fixture: `fixtures/quorra/round.json`,
//! a synthetic round (two dispute cards, one Batch A and two Batch B
//! approvals) planned on `fixtures/quorra/round-corpus.json`; their hashes
//! were computed independently of flynn.

use flynn::approval::answer::{self, NOTE_MAX, note_sha256};
use flynn::approval::phrase::code_phrase;
use flynn::approval::{Envelope, Kind};
use flynn::quorra::ui::{
    CORPUS_FILE, FORMAT, Keys, Loaded, Mode, NOTES_FORMAT, Note, Outcome, PAYLOAD_TAG, Rules,
    SESSION_MAX_SECS, SIGN_WORD, Session, SignAs, WIDTH, clip, default_corpus, default_notes_dir,
    letter, notes_file, notes_path, parse_keys, payload_hash, pick, run, session_fresh,
};
use std::io::Cursor;

const ROUND: &str = include_str!("fixtures/quorra/round.json");
const CORPUS: &str = include_str!("fixtures/quorra/round-corpus.json");
const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const LINE: &str = "Only when the new permission is smaller.";
const CARD1: &str = "REQ-T-0101.s1";
const CARD2: &str = "REQ-T-0102.p3a61a4ba04";

fn nonce() -> String {
    "5a".repeat(16)
}
fn signer() -> String {
    format!("SHA256:{}", "A".repeat(43))
}
fn sign_as() -> SignAs {
    SignAs {
        signer: signer(),
        created: T0,
        ttl: 3600,
        nonce: nonce(),
    }
}
fn loaded() -> Loaded {
    Loaded::parse(ROUND, CORPUS, &Rules::RECOMMENDED).unwrap()
}
/// The salt every test note gets (the real source is random).
const SALT: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
fn test_salt() -> Result<String, String> {
    Ok(SALT.to_string())
}
fn session() -> Session {
    Session::new(loaded(), Rules::RECOMMENDED, sign_as()).with_salt_source(test_salt)
}
fn session_with(rules: Rules) -> Session {
    Session::new(
        Loaded::parse(ROUND, CORPUS, &rules).unwrap(),
        rules,
        sign_as(),
    )
    .with_salt_source(test_salt)
}
fn note(card: &str, line: &str) -> Note {
    Note {
        card: card.into(),
        salt: SALT.into(),
        line: line.into(),
    }
}
fn feed(s: &mut Session, lines: &[&str]) {
    for l in lines {
        s.apply(l).unwrap();
    }
}
/// One edit of the fixture's JSON.
type Edit = fn(&mut serde_json::Value);

fn json(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap()
}
fn reload(v: &serde_json::Value) -> Loaded {
    Loaded::parse(&json(v), CORPUS, &Rules::RECOMMENDED).unwrap()
}
fn value() -> serde_json::Value {
    serde_json::from_str(ROUND).unwrap()
}
fn refused(v: &serde_json::Value) -> String {
    Loaded::parse(
        &serde_json::to_string_pretty(v).unwrap(),
        CORPUS,
        &Rules::RECOMMENDED,
    )
    .unwrap_err()
}

const MAIN0: &str = r#"QUORRA round 2 of 3   corpus sha256:15292ae7c56...   seed bd8553a90574...
--------------------------------------------------------------------------------
CARD 1 of 2
 QUORRA QUESTION REQ-T-0101.s1  (dispute)
 rule       Removing a permission from a plugin needs the owner key.
 situation  One change removes a plugin permission and adds another to the same plugin.
 What should happen?
   A) needs-key
   B) no-approval
   N) neither
 probe      sha256:df55dd2e5523f30761232a4161c09e2cb5c36b3278ec01e8b4ac06bd03e312b7
 your answer: -
--------------------------------------------------------------------------------
CARD 2 of 2
 QUORRA QUESTION REQ-T-0102.p3a61a4ba04  (dispute)
 rule       A failed update rolls back to the last good version.
 start      power=on
 commands   1. update  2. fail
 faults     disk-full
 What should happen?
   A) retry
   B) roll-back
   C) stop
   N) neither
 probe      sha256:3a61a4ba046a377c789dd5b826494cb9edbe417ca954797e8666d5e7169ca99d
 your answer: -
--------------------------------------------------------------------------------
BATCH A  1 requirement(s), zero disagreements measured: [x] accepted  (:a lists)
BATCH B  2 design detail(s), accepted unless you veto: type numbers  (:b lists)
   1 [x] REQ-T-0202 accept rev 1  Lists on the owner screen are numbered from one.
   2 [x] REQ-T-0203 accept rev 1  A refused line leaves every earlier choice as...
--------------------------------------------------------------------------------
 cards answered 0/2   neither 0   Batch B not accepted 0   approvals 3
 type: one letter per card in order (e.g. AB), numbers for Batch B
 Enter alone = review   :a :b = lists   :q = quit, nothing signed
"#;

const REVIEW: &str = r#"REVIEW: the lines between the rules are exactly what Touch ID signs
--------------------------------------------------------------------------------
GRID APPROVAL: answers (grid-approval/1, kind answer)
scope        PlotNode-Field-Robotics/software
signer       joshua SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
policy       none
created      2026-12-01T10:00:00Z
expires      2026-12-01T11:00:00Z
nonce        5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
ANSWERS      2
  REQ-T-0101.s1: needs-key  (situation sha256:df55dd2e5523f30761232a4161c09e2cb5c36b3278ec01e8b4ac06bd03e312b7)
  REQ-T-0102.p3a61a4ba04: neither  (situation sha256:3a61a4ba046a377c789dd5b826494cb9edbe417ca954797e8666d5e7169ca99d)
    note sha256:66636f82076ac726d007e3712074abb11ce9390b92dbfc347f16e1e30c7ba8bb  (your line is kept on this Mac)
APPROVES     2 (accepted as one list)
  REQ-T-0201 accept rev 1  content baa824342fc964aa19362d81d69aa0121a5befc6d81e9d8cb1268b1547686815
  REQ-T-0202 accept rev 1  content a309178d24d5dda8d7d3f95419a4c630b70fe4e1f28a01e8fced60d28cb07b9b
digest       sha256:80d13ad0dc7f89667d70d6ea23d9186c7ff4809255521caf7bf323529479ca3b
CODE PHRASE  borrow hockey stomach
--------------------------------------------------------------------------------
Your lines (kept on this Mac for LORA; only their fingerprints are signed):
  REQ-T-0102.p3a61a4ba04: Only when the new permission is smaller.
Type sign and Enter to sign with Touch ID.   Enter alone = back   :q = quit
"#;

const NOTE_SCREEN: &str = r#"CARD 2 of 2  REQ-T-0102.p3a61a4ba04: you chose neither.
Type one line saying what you mean (200 plain characters at most).
Only a fingerprint of it is signed; the line stays on this Mac.
:back = choose again
"#;

const LIST_B: &str = r#"BATCH B (veto list): 2 item(s)
--------------------------------------------------------------------------------
   1 [x] REQ-T-0202 accept rev 1  Lists on the owner screen are numbered from one.
   2 [ ] REQ-T-0203 accept rev 1  A refused line leaves every earlier choice as...
--------------------------------------------------------------------------------
Enter = back
"#;

// ------------------------------------------------------------ round file

#[test]
fn a_round_file_loads_into_the_round_the_screen_draws() {
    let l = loaded();
    assert_eq!(l.round.number, 2);
    assert_eq!(l.of, 3);
    assert_eq!(
        l.corpus,
        "sha256:15292ae7c56ec04479d31e3358be06fe2e0c7f901aa817988939c246e317fda8"
    );
    let ids: Vec<&str> = l.round.cards.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, [CARD1, CARD2]);
    assert_eq!(
        l.round.cards[1].choices,
        ["retry", "roll-back", "stop", "neither"]
    );
    assert_eq!(l.round.approves.len(), 3);
    assert_eq!(l.batch_a.len(), 1);
    assert_eq!(l.batch_a[0].id, "REQ-T-0201");
    assert_eq!(l.batch_a[0].rev, "1");
    assert_eq!(
        l.batch_a[0].text,
        "The gate refuses a change to a protected path..."
    );
    let b: Vec<&str> = l.batch_b.iter().map(|r| r.approval.as_str()).collect();
    assert_eq!(l.round.veto, b);
    assert_eq!(l.round.approves[1..], l.round.veto[..]);
    assert_eq!(
        l.batch_b[0].text,
        "Lists on the owner screen are numbered from one."
    );
    assert_eq!(FORMAT, "quorra-round/1");
}

#[test]
fn payload_hash_is_the_ram_phash() {
    // Golden: sha256("grid/payload/1" || payload), computed independently.
    let v = value();
    let p = v["approves"][0]["payload"].as_str().unwrap();
    assert_eq!(
        payload_hash(p),
        "baa824342fc964aa19362d81d69aa0121a5befc6d81e9d8cb1268b1547686815"
    );
    assert_eq!(PAYLOAD_TAG, "grid/payload/1");
    assert_ne!(payload_hash(&format!("{p} ")), payload_hash(p));
}

/// Every card is rebuilt from the corpus and every approval from its
/// payload: one changed character anywhere the screen draws from is
/// refused, never shown.
#[test]
fn any_edit_of_what_is_shown_is_refused() {
    let edits: Vec<(&str, Edit)> = vec![
        ("probe", |v| {
            v["cards"][1]["probe"]["start"]["power"] = "off".into()
        }),
        ("command", |v| {
            v["cards"][1]["probe"]["commands"][1] = "update".into()
        }),
        ("fault", |v| {
            v["cards"][1]["probe"]["faults"] = serde_json::json!([])
        }),
        ("situation", |v| {
            v["cards"][0]["situation"] = format!("sha256:{}", "0".repeat(64)).into()
        }),
        ("card id", |v| v["cards"][0]["id"] = "REQ-T-0101.s9".into()),
    ];
    for (what, f) in edits {
        let mut v = value();
        f(&mut v);
        let e = refused(&v);
        assert!(e.contains("does not hash to the situation"), "{what}: {e}");
    }
    // The offered choices are not part of the situation: another set loads,
    // and the chosen token itself is what the review shows and signs.
    let mut v = value();
    v["cards"][1]["outcomes"] = serde_json::json!(["retry", "stop"]);
    assert_eq!(
        reload(&v).round.cards[1].choices,
        ["retry", "stop", "neither"]
    );
    let mut v = value();
    let p = v["approves"][1]["payload"]
        .as_str()
        .unwrap()
        .replace("one.", "two.");
    v["approves"][1]["payload"] = p.into();
    assert!(refused(&v).contains("does not hash to the phash"));
    let mut v = value();
    let a = v["approves"][2]["approval"]
        .as_str()
        .unwrap()
        .replace(":9a3e", ":9a3f");
    v["approves"][2]["approval"] = a.into();
    assert!(refused(&v).contains("does not hash to the phash"));
}

#[test]
fn the_corpus_must_be_the_one_the_round_names() {
    // Any byte of the corpus (here the rule text) changes its digest.
    let edited = CORPUS.replace("needs the owner key", "needs no key");
    assert_ne!(edited, CORPUS);
    assert_eq!(
        Loaded::parse(ROUND, &edited, &Rules::RECOMMENDED).unwrap_err(),
        "the corpus file is not the one this round was planned on"
    );
    // A corpus whose scenario text changed, with the round re-pointed at
    // it: the card no longer hashes to its situation.
    let edited = CORPUS.replace("adds another", "adds two more");
    let mut v = value();
    v["corpus"] = flynn::quorra::corpus_digest(&edited).into();
    let e = Loaded::parse(&json(&v), &edited, &Rules::RECOMMENDED).unwrap_err();
    assert!(e.contains("does not hash to the situation"), "{e}");
    // A corpus that is not valid is refused even with a matching digest.
    let bad = "{\"format\": \"quorra-corpus/1\", \"reqs\": [], \"readings\": []}\n";
    v["corpus"] = flynn::quorra::corpus_digest(bad).into();
    assert_eq!(
        Loaded::parse(&json(&v), bad, &Rules::RECOMMENDED).unwrap_err(),
        "no requirements"
    );
    // The card text is the corpus text.
    let l = loaded();
    assert!(
        l.round.cards[0]
            .text
            .contains("rule       Removing a permission from a plugin needs the owner key.\n")
    );
    assert_eq!(
        default_corpus(std::path::Path::new("/r/round-2.json")),
        std::path::PathBuf::from("/r/corpus.json")
    );
    assert_eq!(CORPUS_FILE, "corpus.json");
}

#[test]
fn a_round_file_is_checked_field_by_field() {
    let cases: Vec<(&str, Edit)> = vec![
        ("format must be quorra-round/1", |v| {
            v["format"] = "quorra-round/2".into()
        }),
        ("number must be 1 to of", |v| v["number"] = 0.into()),
        ("number must be 1 to of", |v| v["number"] = 4.into()),
        ("corpus must be sha256:<hex> and seed 64 hex", |v| {
            v["corpus"] = "x".into()
        }),
        ("corpus must be sha256:<hex> and seed 64 hex", |v| {
            v["seed"] = "ab".into()
        }),
        ("the round has no card and no approval", |v| {
            v["cards"] = serde_json::json!([]);
            v["approves"] = serde_json::json!([]);
        }),
        (
            "kind must be dispute (spot checks were dropped, D-172 #4)",
            |v| v["cards"][0]["kind"] = "other".into(),
        ),
        ("its requirement is not in the corpus", |v| {
            v["cards"][0]["req"] = "REQ-T-0109".into()
        }),
        ("its scenario is not in the corpus", |v| {
            v["cards"][0]["scenario"] = "s2".into()
        }),
        ("a scenario card takes its probe from the corpus", |v| {
            v["cards"][0]["probe"] = serde_json::json!({"commands": ["update"]})
        }),
        ("a searched probe needs a requirement with a space", |v| {
            v["cards"][0].as_object_mut().unwrap().remove("scenario");
        }),
        ("a searched probe needs a requirement with a space", |v| {
            v["cards"][1]["probe"]["commands"][0] = "has space".into()
        }),
        ("outcomes must be 2 or more", |v| {
            v["cards"][0]["outcomes"] = serde_json::json!(["needs-key"])
        }),
        ("outcomes must be 2 or more", |v| {
            v["cards"][0]["outcomes"] = serde_json::json!(["needs-key", "neither"])
        }),
        ("outcomes must be 2 or more", |v| {
            v["cards"][0]["outcomes"] = serde_json::json!(["needs-key", "needs-key"])
        }),
        ("outcomes must be 2 or more", |v| {
            v["cards"][0]["outcomes"] = serde_json::json!(["needs-key", "retry"])
        }),
        ("outcomes must be 2 or more", |v| {
            v["cards"][1]["outcomes"] = serde_json::json!([
                "retry", "stop", "retry", "stop", "retry", "stop", "retry", "stop", "retry"
            ])
        }),
        ("two cards have the same id", |v| {
            let c = v["cards"][0].clone();
            v["cards"][1] = c;
        }),
        ("approves must be sorted with no duplicates", |v| {
            let a = v["approves"][0].clone();
            v["approves"][0] = v["approves"][1].clone();
            v["approves"][1] = a;
        }),
        ("approves must be sorted with no duplicates", |v| {
            let a = v["approves"][0].clone();
            v["approves"][1] = a;
        }),
        ("is not ID:op:rev:phash", |v| {
            v["approves"][0]["approval"] = "REQ-T-0201".into()
        }),
        ("batch must be A or B", |v| {
            v["approves"][0]["batch"] = "C".into()
        }),
        ("printable ASCII lines ending in LF", |v| {
            let p = v["approves"][0]["payload"]
                .as_str()
                .unwrap()
                .trim_end()
                .to_string();
            v["approves"][0]["payload"] = p.into();
        }),
        ("printable ASCII lines ending in LF", |v| {
            v["approves"][0]["payload"] = "id: x\u{1b}[2J\n".into()
        }),
        ("printable ASCII lines ending in LF", |v| {
            v["approves"][0]["payload"] = "".into()
        }),
        ("unknown field", |v| v["extra"] = 1.into()),
        ("unknown field", |v| {
            v["cards"][0]["rule"] = "shown text".into()
        }),
        ("missing field", |v| {
            v.as_object_mut().unwrap().remove("seed");
        }),
    ];
    for (want, f) in cases {
        let mut v = value();
        f(&mut v);
        let e = refused(&v);
        assert!(e.contains(want), "want {want:?}, got {e:?}");
    }
    // A duplicate JSON key is refused, not silently resolved: in a map
    // (serde would keep the last) and in a struct.
    let dup = ROUND.replacen(
        "\"power\": \"on\"",
        "\"power\": \"off\",\n          \"power\": \"on\"",
        1,
    );
    assert_ne!(dup, ROUND);
    assert_eq!(
        Loaded::parse(&dup, CORPUS, &Rules::RECOMMENDED).unwrap_err(),
        "duplicate key \"power\" in the round file"
    );
    let dup = ROUND.replacen("\"number\": 2,", "\"number\": 2,\n  \"number\": 1,", 1);
    assert_ne!(dup, ROUND);
    assert!(
        Loaded::parse(&dup, CORPUS, &Rules::RECOMMENDED)
            .unwrap_err()
            .contains("duplicate field `number`")
    );
    assert!(
        Loaded::parse("[]", CORPUS, &Rules::RECOMMENDED)
            .unwrap_err()
            .starts_with("not a quorra-round/1 file")
    );
    // Spot checks were dropped (D-172 #4): such a card is refused, not shown.
    let mut v = value();
    v["cards"][0]["kind"] = "spot-check".into();
    assert_eq!(
        refused(&v),
        format!("card {CARD1}: kind must be dispute (spot checks were dropped, D-172 #4)")
    );
    // And no card of the fixture says "spot check".
    assert!(
        !loaded()
            .round
            .cards
            .iter()
            .any(|c| c.text.contains("spot check"))
    );
}

#[test]
fn a_payload_must_be_for_the_record_and_revision_it_approves() {
    // A payload whose own id or rev differs from the approval, re-hashed so
    // only that check can refuse it.
    for (from, to) in [
        ("id: REQ-T-0201\n", "id: REQ-T-0209\n"),
        ("rev: 1\n", "rev: 2\n"),
    ] {
        let mut v = value();
        let p = v["approves"][0]["payload"]
            .as_str()
            .unwrap()
            .replace(from, to);
        let a = format!("REQ-T-0201:accept:1:{}", payload_hash(&p));
        v["approves"][0]["payload"] = p.into();
        v["approves"][0]["approval"] = a.into();
        assert!(
            refused(&v).contains("the payload is for another record or revision"),
            "{from}"
        );
    }
    // Text after the header shows on the row; a payload with no text shows
    // its first line.
    let mut v = value();
    let p = "id: REQ-T-0201\nop: propose\nrev: 1\n".to_string();
    v["approves"][0]["approval"] = format!("REQ-T-0201:accept:1:{}", payload_hash(&p)).into();
    v["approves"][0]["payload"] = p.into();
    assert_eq!(reload(&v).batch_a[0].text, "id: REQ-T-0201");
}

#[test]
fn more_cards_than_one_screen_holds_are_refused() {
    let one = Rules {
        max_cards: 1,
        ..Rules::RECOMMENDED
    };
    assert_eq!(
        Loaded::parse(ROUND, CORPUS, &one).unwrap_err(),
        "a round shows at most 1 cards on one screen"
    );
    let two = Rules {
        max_cards: 2,
        ..Rules::RECOMMENDED
    };
    assert!(Loaded::parse(ROUND, CORPUS, &two).is_ok());
    assert_eq!(Rules::RECOMMENDED.max_cards, 5);
    assert_eq!(Rules::RECOMMENDED.preview_rows, 6);
    assert_eq!(
        (
            Rules::RECOMMENDED.veto_list,
            Rules::RECOMMENDED.note_required
        ),
        (true, true)
    );
}

// --------------------------------------------------------------- screens

#[test]
fn golden_main_screen() {
    let s = session();
    assert_eq!(s.mode(), Mode::Main);
    assert_eq!(s.screen(), MAIN0);
    for line in s.screen().lines() {
        assert!(line.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{line}");
    }
}

#[test]
fn golden_note_review_and_list_screens() {
    let mut s = session();
    feed(&mut s, &["AN"]);
    assert_eq!(s.mode(), Mode::Note(1));
    assert_eq!(s.screen(), NOTE_SCREEN);
    feed(&mut s, &[LINE, "2", ":b"]);
    assert_eq!(s.mode(), Mode::ListB);
    assert_eq!(s.screen(), LIST_B);
    feed(&mut s, &["", ""]);
    assert_eq!(s.mode(), Mode::Review);
    assert_eq!(s.screen(), REVIEW);
}

#[test]
fn list_a_screen_and_back() {
    let mut s = session();
    feed(&mut s, &[":a"]);
    assert_eq!(s.mode(), Mode::ListA);
    assert_eq!(
        s.screen(),
        format!(
            "BATCH A (accepted as one list): 1 item(s)\n{r}\n   1 [x] REQ-T-0201 accept rev 1  The gate refuses a change to a protected path...\n{r}\nEnter = back\n",
            r = "-".repeat(WIDTH)
        )
    );
    feed(&mut s, &["anything"]);
    assert_eq!(s.mode(), Mode::Main);
    assert_eq!(s.screen(), MAIN0);
}

#[test]
fn main_screen_lines_follow_the_choices() {
    let mut s = session();
    feed(&mut s, &["BA 1"]);
    let t = s.screen();
    assert!(t.contains(" your answer: B no-approval\n"), "{t}");
    assert!(t.contains(" your answer: A retry\n"), "{t}");
    assert!(t.contains("   1 [ ] REQ-T-0202 accept rev 1"), "{t}");
    assert!(t.contains("   2 [x] REQ-T-0203 accept rev 1"), "{t}");
    assert!(
        t.contains(" cards answered 2/2   neither 0   Batch B not accepted 1   approvals 2\n"),
        "{t}"
    );
    // One preview row: the rest is behind :b.
    let one = Rules {
        preview_rows: 1,
        ..Rules::RECOMMENDED
    };
    let t = session_with(one).screen();
    assert!(t.contains("   1 [x] REQ-T-0202 accept rev 1"), "{t}");
    assert!(!t.contains("   2 [x]"), "{t}");
    assert!(t.contains("   ... 1 more (:b)\n"), "{t}");
    assert!(!MAIN0.contains("more (:b)"));
}

#[test]
fn empty_batches_say_none() {
    let mut v = value();
    v["approves"] = serde_json::json!([]);
    let t = Session::new(reload(&v), Rules::RECOMMENDED, sign_as()).screen();
    assert!(t.contains("BATCH A  none\nBATCH B  none\n"), "{t}");
}

// ------------------------------------------------------------- keystrokes

#[test]
fn letters_are_the_card_letters() {
    assert_eq!(letter(0, 3), 'A');
    assert_eq!(letter(1, 3), 'B');
    assert_eq!(letter(2, 3), 'N');
    assert_eq!(letter(2, 4), 'C');
    assert_eq!(pick('a', 3), Some(0));
    assert_eq!(pick('B', 3), Some(1));
    assert_eq!(pick('n', 3), Some(2));
    assert_eq!(pick('C', 3), None);
    assert_eq!(pick('C', 4), Some(2));
    assert_eq!(pick('Z', 4), None);
}

#[test]
fn keystrokes_are_checked_against_the_round() {
    let cards = loaded().round.cards;
    let ok = |l: &str| parse_keys(l, &cards, 2).unwrap();
    assert_eq!(ok(""), Keys::default());
    assert_eq!(
        ok("an"),
        Keys {
            letters: vec![0, 3],
            toggles: vec![]
        }
    );
    assert_eq!(
        ok(" BC  2 1 "),
        Keys {
            letters: vec![1, 2],
            toggles: vec![1, 0]
        }
    );
    assert_eq!(
        ok("1 A"),
        Keys {
            letters: vec![0],
            toggles: vec![0]
        }
    );
    let bad = |l: &str| parse_keys(l, &cards, 2).unwrap_err();
    assert_eq!(bad("C"), "card 1: C is not one of its letters");
    assert_eq!(bad("AD"), "card 2: D is not one of its letters");
    assert_eq!(bad("ABA"), "3 letters for 2 card(s)");
    assert_eq!(
        bad("A B"),
        "type the card letters as one group (for example AB)"
    );
    assert_eq!(bad("0"), "0 is not a Batch B number (1 to 2)");
    assert_eq!(bad("3"), "3 is not a Batch B number (1 to 2)");
    assert_eq!(
        bad("99999999999999999999999"),
        "99999999999999999999999 is not a Batch B number (1 to 2)"
    );
    assert_eq!(bad("1 1"), "1 typed twice");
    assert_eq!(
        bad("A1"),
        "\"A1\": use letters for the cards and numbers for Batch B"
    );
}

#[test]
fn a_refused_line_changes_nothing_but_the_message() {
    let mut s = session();
    feed(&mut s, &["B 2"]);
    let before = s.screen();
    for (line, msg) in [
        ("BX", "card 2: X is not one of its letters"),
        ("A 2 9", "9 is not a Batch B number (1 to 2)"),
        (
            "A\u{1b}[2J",
            "plain keys only (letters, digits, spaces); line ignored",
        ),
        (
            "A\t",
            "plain keys only (letters, digits, spaces); line ignored",
        ),
        ("", "1 card(s) still to answer"),
    ] {
        assert_eq!(s.apply(line).unwrap_err(), msg);
        assert_eq!(s.screen(), format!("{before}! {msg}\n"));
    }
    // The next good line clears the message.
    feed(&mut s, &["B"]);
    assert_eq!(s.screen(), before);
}

#[test]
fn neither_asks_for_one_line_and_keeps_it_off_the_envelope() {
    let mut s = session();
    feed(&mut s, &["NN"]);
    assert_eq!(s.mode(), Mode::Note(0));
    for bad in ["", "   ", &"x".repeat(NOTE_MAX + 1)] {
        let e = s.apply(bad).unwrap_err();
        assert_eq!(e, "one line of 1 to 200 plain characters, or :back");
        assert_eq!(s.mode(), Mode::Note(0));
    }
    feed(&mut s, &["  first line  "]);
    assert_eq!(s.mode(), Mode::Note(1));
    feed(&mut s, &["second line"]);
    assert_eq!(s.mode(), Mode::Main);
    assert_eq!(
        s.notes(),
        [note(CARD1, "first line"), note(CARD2, "second line")]
    );
    // Retyping N keeps the line; another letter drops it.
    feed(&mut s, &["NA"]);
    assert_eq!(s.notes(), [note(CARD1, "first line")]);
    let e = s.build().unwrap();
    let t = e.to_canonical();
    assert!(!t.contains("first line"), "{t}");
    let a = e.what.answers.clone().unwrap();
    assert_eq!(
        a[0].note_sha256.as_deref(),
        Some(note_sha256(&nonce(), CARD1, SALT, "first line").as_str())
    );
    assert_eq!(a[1].note_sha256, None);
    assert!(answer::note_matches(&e, CARD1, SALT, "first line"));
    assert!(!answer::note_matches(
        &e,
        CARD1,
        &"d4".repeat(32),
        "first line"
    ));
}

#[test]
fn back_from_a_note_clears_that_answer() {
    let mut s = session();
    feed(&mut s, &["AN", ":back"]);
    assert_eq!(s.mode(), Mode::Main);
    assert!(s.screen().contains(" your answer: -\n"));
    assert!(s.notes().is_empty());
    assert_eq!(s.apply("").unwrap_err(), "1 card(s) still to answer");
}

#[test]
fn a_note_line_may_be_optional_by_rule() {
    let free = Rules {
        note_required: false,
        ..Rules::RECOMMENDED
    };
    let mut s = session_with(free);
    feed(&mut s, &["AN"]);
    assert_eq!(s.mode(), Mode::Main);
    feed(&mut s, &[""]);
    assert_eq!(s.mode(), Mode::Review);
    let a = s.build().unwrap().what.answers.unwrap();
    assert_eq!(a[1].choice, "neither");
    assert_eq!(a[1].note_sha256, None);
}

#[test]
fn batch_b_vetoes_by_number_and_toggles_back() {
    let mut s = session();
    let l = loaded();
    assert_eq!(s.vetoed(), Vec::<String>::new());
    assert!(s.accepted_b(0) && s.accepted_b(1));
    feed(&mut s, &["2"]);
    assert_eq!(s.vetoed(), [l.batch_b[1].approval.clone()]);
    assert!(s.accepted_b(0) && !s.accepted_b(1));
    feed(&mut s, &["2"]);
    assert!(s.vetoed().is_empty());
    feed(&mut s, &["AB 1 2"]);
    assert_eq!(s.vetoed().len(), 2);
    let e = s.build().unwrap();
    assert_eq!(
        e.what.approves.unwrap(),
        [l.batch_a[0].approval.clone()],
        "Batch A always goes in"
    );
}

#[test]
fn batch_b_can_be_a_tick_list_by_rule() {
    let tick = Rules {
        veto_list: false,
        ..Rules::RECOMMENDED
    };
    let mut s = session_with(tick);
    assert!(!s.accepted_b(0) && !s.accepted_b(1));
    assert!(
        s.screen()
            .contains("not accepted unless you tick: type numbers")
    );
    assert!(s.screen().contains("   1 [ ] REQ-T-0202"));
    feed(&mut s, &["AB 1"]);
    let l = loaded();
    assert_eq!(s.vetoed(), [l.batch_b[1].approval.clone()]);
    assert_eq!(
        s.build().unwrap().what.approves.unwrap(),
        [l.batch_a[0].approval.clone(), l.batch_b[0].approval.clone()]
    );
}

#[test]
fn review_answers_sign_back_or_quit_only() {
    let mut s = session();
    feed(&mut s, &["AB", ""]);
    assert_eq!(s.mode(), Mode::Review);
    assert!(s.outcome().is_none(), "nothing to sign before the word");
    assert_eq!(
        s.apply("yes").unwrap_err(),
        "type sign to sign, or Enter to go back"
    );
    assert_eq!(s.mode(), Mode::Review);
    feed(&mut s, &[""]);
    assert_eq!(s.mode(), Mode::Main);
    assert!(s.outcome().is_none());
    feed(&mut s, &["", ":q"]);
    assert_eq!(s.mode(), Mode::Quit);
    assert!(s.outcome().is_none());
    assert_eq!(s.screen(), "Quit. Nothing was signed.\n");
    assert_eq!(s.apply("sign").unwrap_err(), "this session is over");
    let mut s = session();
    feed(&mut s, &[":q"]);
    assert_eq!(s.mode(), Mode::Quit);
    assert_eq!(SIGN_WORD, "sign");
}

#[test]
fn an_envelope_that_cannot_be_built_stays_on_the_main_screen() {
    // No cards and every approval vetoed: nothing left to sign.
    let mut v = value();
    v["cards"] = serde_json::json!([]);
    v["approves"] = serde_json::json!([v["approves"][1].clone()]);
    let mut s = Session::new(reload(&v), Rules::RECOMMENDED, sign_as());
    feed(&mut s, &["1"]);
    assert_eq!(
        s.apply("").unwrap_err(),
        "an answer envelope must carry an answer or an approval"
    );
    assert_eq!(s.mode(), Mode::Main);
}

// ------------------------------------------------- shown == signed

/// The review prints `answer::render` of the very envelope handed to the
/// signer, and its code phrase is the phrase of the bytes signed.
#[test]
fn what_is_shown_is_what_is_signed() {
    let mut s = session();
    feed(&mut s, &["AN", LINE, "2", "", SIGN_WORD]);
    assert_eq!(s.mode(), Mode::Sign);
    let e = s.outcome().unwrap().clone();
    let rendered = answer::render(&e).unwrap();
    let r = "-".repeat(WIDTH);
    let inner = REVIEW
        .split_once(&format!("{r}\n"))
        .unwrap()
        .1
        .split_once(&format!("{r}\n"))
        .unwrap()
        .0;
    assert_eq!(inner, rendered);
    let canon = e.to_canonical();
    assert!(REVIEW.contains(&format!("CODE PHRASE  {}\n", code_phrase(canon.as_bytes()))));
    assert_eq!(Envelope::parse(&canon).unwrap(), e);
    assert_eq!(e.kind, Kind::Answer);
    assert_eq!(e.nonce, nonce());
    assert_eq!(e.who.signer, signer());
    assert_eq!(e.created, "2026-12-01T10:00:00Z");
    assert_eq!(e.expires, "2026-12-01T11:00:00Z");
    // The same choices built again give the same bytes.
    assert_eq!(s.build().unwrap(), e);
    // Golden digest of the signed bytes.
    assert_eq!(
        answer::envelope_digest(canon.as_bytes()),
        "10c6136082c4218059f99bdc4fe8c8ec6cec622738f7bd82cd56b2901b6f605b"
    );
    assert!(!canon.contains(LINE));
    // Another choice is another text: going back and changing a letter
    // changes what is shown and what is signed together.
    let mut t = session();
    feed(&mut t, &["BN", LINE, "2", ""]);
    let shown = t.screen();
    feed(&mut t, &[SIGN_WORD]);
    let f = t.outcome().unwrap();
    assert_ne!(f, &e);
    assert!(shown.contains(&answer::render(f).unwrap()));
    assert!(shown.contains(&format!("  {CARD1}: no-approval  (situation")));
    assert_eq!(t.screen(), "Signing: approve the Touch ID prompt.\n");
}

// ------------------------------------------------------------- the driver

#[test]
fn the_driver_moves_lines_until_sign() {
    let mut s = session();
    let mut input = Cursor::new(format!("AN\r\n{LINE}\n2\n\n{SIGN_WORD}\n").into_bytes());
    let mut out = Vec::new();
    let o = run(&mut s, &mut input, &mut out).unwrap();
    let Outcome::Sign(e, notes) = o else {
        panic!("expected a signature request");
    };
    assert_eq!(Some(e.as_ref()), s.outcome());
    assert_eq!(notes, [note(CARD2, LINE)]);
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.starts_with(&format!("\n{MAIN0}> ")), "{shown}");
    assert!(shown.contains(&format!("\n{REVIEW}> ")), "{shown}");
    assert!(shown.ends_with("\nSigning: approve the Touch ID prompt.\n"));
    assert_eq!(shown.matches("> ").count(), 5);
}

#[test]
fn the_driver_quits_on_quit_or_end_of_input() {
    for keys in ["", "AB\n", ":q\n", "AB\n\n:q\n"] {
        let mut s = session();
        let mut out = Vec::new();
        let o = run(&mut s, &mut Cursor::new(keys.as_bytes().to_vec()), &mut out).unwrap();
        assert_eq!(o, Outcome::Quit, "{keys:?}");
        assert!(
            String::from_utf8(out)
                .unwrap()
                .ends_with("\nQuit. Nothing was signed.\n")
        );
    }
    // A refused line is shown and the session goes on.
    let mut s = session();
    let mut out = Vec::new();
    run(&mut s, &mut Cursor::new(b"Q\n:q\n".to_vec()), &mut out).unwrap();
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("! card 1: Q is not one of its letters\n")
    );
}

#[test]
fn the_driver_reports_a_terminal_that_fails() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("gone"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut s = session();
    let e = run(&mut s, &mut Cursor::new(Vec::new()), &mut Broken).unwrap_err();
    assert_eq!(e, "cannot write to the terminal: gone");
}

// ------------------------------------------------------- LORA's notes file

#[test]
fn the_notes_file_holds_the_lines_and_their_hashes() {
    let mut s = session();
    feed(&mut s, &["AN", LINE, "", SIGN_WORD]);
    let e = s.outcome().unwrap();
    let d = answer::envelope_digest(e.to_canonical().as_bytes());
    assert_eq!(
        notes_file(e, &s.notes()),
        format!(
            "{NOTES_FORMAT}\nenvelope {d}\nnonce {n}\n\ncard {CARD2}\nsalt {SALT}\nnote-sha256 sha256:66636f82076ac726d007e3712074abb11ce9390b92dbfc347f16e1e30c7ba8bb\nline {LINE}\n",
            n = nonce()
        )
    );
    assert_eq!(notes_file(e, &[]), "");
    assert_eq!(NOTES_FORMAT, "quorra-notes/2");
    assert_eq!(
        notes_path(std::path::Path::new("/n"), "ab"),
        std::path::PathBuf::from("/n/ab.notes")
    );
    assert_eq!(
        default_notes_dir(Some("/h")),
        Some(std::path::PathBuf::from("/h/.flynn/lora-notes"))
    );
    assert_eq!(default_notes_dir(Some("")), None);
    assert_eq!(default_notes_dir(None), None);
}

#[test]
fn clip_cuts_with_dots() {
    assert_eq!(clip("abcdef", 6), "abcdef");
    assert_eq!(clip("abcdefg", 6), "abc...");
    assert_eq!(clip("abcdefg", 2), "...");
}

// ----------------------------------------------------- salts, spot checks, age

/// The real salt source is the OS RNG: each note gets its own 32 random
/// bytes, the hash in the envelope is made with them, and the salt appears
/// only in the notes list (never in the signed bytes).
#[test]
fn each_note_gets_its_own_random_secret_salt() {
    let mut s = Session::new(loaded(), Rules::RECOMMENDED, sign_as());
    feed(&mut s, &["NN", "same line", "same line"]);
    let n = s.notes();
    assert_eq!(n.len(), 2);
    for x in &n {
        assert!(answer::is_salt(&x.salt), "{}", x.salt);
        assert_eq!(x.line, "same line");
    }
    assert_ne!(n[0].salt, n[1].salt);
    // Changing card 1 drops only its note; card 2 keeps its line and salt.
    feed(&mut s, &["AN"]);
    assert_eq!(s.notes().len(), 1);
    assert_eq!(s.notes()[0].card, CARD2);
    assert_eq!(
        s.notes()[0].salt,
        n[1].salt,
        "an unchanged note keeps its salt"
    );
    // Changing card 2 and typing the line again makes a new salt.
    feed(&mut s, &["AB", "AN", "same line"]);
    assert_eq!(s.notes()[0].line, "same line");
    assert_ne!(s.notes()[0].salt, n[1].salt);
    assert_ne!(s.notes()[0].salt, n[0].salt);
    let e = s.build().unwrap();
    let canon = e.to_canonical();
    for x in s.notes() {
        assert!(!canon.contains(&x.salt), "the salt is never signed");
        assert!(answer::note_matches(&e, &x.card, &x.salt, &x.line));
    }
    // Same line, same nonce and card, another salt: another hash.
    let h = |salt: &str| note_sha256(&nonce(), CARD2, salt, "same line");
    assert_ne!(h(&n[0].salt), h(&n[1].salt));
}

#[test]
fn a_bad_salt_from_the_random_source_refuses_the_line() {
    fn short() -> Result<String, String> {
        Ok("abc".into())
    }
    fn broken() -> Result<String, String> {
        Err("no randomness".into())
    }
    for (f, want) in [
        (
            short as fn() -> Result<String, String>,
            "the random source gave a bad note salt",
        ),
        (broken, "no randomness"),
    ] {
        let mut s = Session::new(loaded(), Rules::RECOMMENDED, sign_as()).with_salt_source(f);
        feed(&mut s, &["AN"]);
        assert_eq!(s.apply("a line").unwrap_err(), want);
        assert_eq!(s.mode(), Mode::Note(1), "the line is not kept");
        assert!(s.notes().is_empty());
    }
}

#[test]
fn the_notes_file_keeps_the_salt_beside_the_line() {
    let mut s = session();
    feed(&mut s, &["AN", LINE, "", SIGN_WORD]);
    let t = notes_file(s.outcome().unwrap(), &s.notes());
    assert!(t.contains(&format!("\nsalt {SALT}\n")));
    assert!(!s.outcome().unwrap().to_canonical().contains(SALT));
}

#[test]
fn a_session_must_be_recent_to_sign() {
    assert_eq!(SESSION_MAX_SECS, 1800);
    assert_eq!(session_fresh(T0, T0), Ok(()));
    assert_eq!(session_fresh(T0, T0 + SESSION_MAX_SECS), Ok(()));
    let e = session_fresh(T0, T0 + SESSION_MAX_SECS + 1).unwrap_err();
    assert_eq!(
        e,
        "this session is older than 30 minutes; start again so the signed time is recent"
    );
    // A clock that stepped back is not "old".
    assert_eq!(session_fresh(T0, T0 - 5), Ok(()));
}

#[test]
fn list_rows_show_the_operation() {
    let l = loaded();
    assert_eq!(l.batch_a[0].op, "accept");
    let mut v = value();
    let old = v["approves"][1]["approval"].as_str().unwrap().to_string();
    // A reject row (payload hash unchanged: only the op in the id differs).
    v["approves"][1]["approval"] = old.replace(":accept:", ":reject:").into();
    let r = reload(&v);
    assert_eq!(r.batch_b[0].op, "reject");
    let mut s = Session::new(r, Rules::RECOMMENDED, sign_as());
    s.apply(":b").unwrap();
    assert!(
        s.screen()
            .contains("   1 [x] REQ-T-0202 reject rev 1  Lists")
    );
}

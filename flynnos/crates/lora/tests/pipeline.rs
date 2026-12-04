//! End-to-end checks on synthetic fixtures only. None of this text is real.

use lora::cert::{sign, TestSigner};
use lora::merkle;
use lora::pipeline::{run, Outcome};
use lora::segment::SourceFile;
use lora::state::State;
use lora::{Error, Id};

const KEY_A: &[u8] = b"synthetic-pipeline-key-a-0123";
const KEY_B: &[u8] = b"synthetic-pipeline-key-b-0123";

const WORDS: [&str; 6] = ["quokka", "wombat", "numbat", "dingo", "bilby", "echidna"];

fn source(name: &str, content: &str) -> SourceFile {
    SourceFile {
        name: name.to_string(),
        content: content.to_string(),
    }
}

fn fixture_sources() -> Vec<SourceFile> {
    vec![
        source(
            "2000-01-01-one.md",
            "# synthetic\n> the quokka plans a fence\n>\n> wombat chatter\nagent line\n> numbat question?\n",
        ),
        source("2000-01-02-two.md", "> a dingo builds a gate\n>\n> bilby asks nothing\n"),
    ]
}

fn first(key: &[u8], ideas: &str, disps: &str) -> Outcome {
    run(key, &State::default(), &fixture_sources(), ideas, disps).unwrap()
}

fn ids(o: &Outcome) -> Vec<Id> {
    o.state.leaves.clone()
}

#[test]
fn ids_are_stable_across_runs_and_change_with_the_key() {
    let a1 = first(KEY_A, "", "");
    let a2 = first(KEY_A, "", "");
    let b = first(KEY_B, "", "");
    assert_eq!(a1.utterance_count, 5);
    assert_eq!(ids(&a1), ids(&a2));
    assert_eq!(
        a1.certificate.encode().unwrap(),
        a2.certificate.encode().unwrap()
    );
    for (x, y) in ids(&a1).iter().zip(ids(&b).iter()) {
        assert_ne!(x, y);
    }
    assert_ne!(a1.certificate.root, b.certificate.root);
}

#[test]
fn an_edit_to_an_old_source_file_is_refused_on_the_next_run() {
    let a = first(KEY_A, "", "");
    let mut edited = fixture_sources();
    edited[0].content = edited[0].content.replace("fence", "fench");
    assert_eq!(
        run(KEY_A, &a.state, &edited, "", ""),
        Err(Error::SourceEdited("2000-01-01-one.md".to_string()))
    );
}

#[test]
fn appending_a_new_file_grows_the_root_consistently() {
    let a = first(KEY_A, "", "");
    let mut more = fixture_sources();
    more.push(source("2000-01-03-three.md", "> echidna adds a roof\n"));
    let b = run(KEY_A, &a.state, &more, "", "").unwrap();
    assert_eq!(b.utterance_count, 6);
    assert!(merkle::grows(&ids(&a), &ids(&b)));
    assert_ne!(a.certificate.root, b.certificate.root);
}

#[test]
fn every_utterance_is_covered_or_disposed_or_reported() {
    let u = first(KEY_A, "", "");
    assert_eq!(u.coverage.undisposed.len(), 5);
    assert!(!u.clean());
    let l = ids(&u);
    let ideas = format!(
        "idea IDEA-1\nfrom {} quokka plans\nidea IDEA-2\nfrom {} dingo builds\n",
        l[0].hex(),
        l[3].hex()
    );
    let disps = format!(
        "disp {} chatter\ndisp {} question\ndisp {} context\n",
        l[1].hex(),
        l[2].hex(),
        l[4].hex()
    );
    let partial = first(KEY_A, &ideas, &format!("disp {} chatter\n", l[1].hex()));
    assert_eq!(partial.coverage.undisposed, vec![l[2], l[4]]);
    assert!(!partial.clean());
    assert!(partial
        .report()
        .contains(&format!("undisposed {}", l[2].hex())));
    let full = first(KEY_A, &ideas, &disps);
    assert!(full.coverage.undisposed.is_empty());
    assert!(full.clean());
    assert!(full.report().contains("undisposed 0\n"));
}

#[test]
fn a_paraphrased_idea_is_a_quote_problem_and_does_not_cover() {
    let l = ids(&first(KEY_A, "", ""));
    let ideas = format!(
        "idea IDEA-1\nfrom {} the quokka designs a fence\n",
        l[0].hex()
    );
    let o = first(KEY_A, &ideas, "");
    assert_eq!(o.quotes.problems.len(), 1);
    assert!(!o.clean());
    assert!(o.coverage.undisposed.contains(&l[0]));
    assert!(o.report().contains("not-exact"));
}

#[test]
fn certificate_and_report_hold_no_source_text() {
    let l = ids(&first(KEY_A, "", ""));
    let ideas = format!(
        "idea IDEA-1\nfrom {} the quokka plans a fence\nidea IDEA-2\n",
        l[0].hex()
    );
    let o = first(KEY_A, &ideas, &format!("disp {} chatter\n", l[1].hex()));
    let signed = sign(
        &o.certificate.encode().unwrap(),
        &TestSigner {
            key: b"synthetic-signer-key".to_vec(),
        },
    )
    .unwrap();
    let state = o.state.encode(KEY_A);
    for word in WORDS {
        assert!(!state.contains(word), "{word} leaked into the state file");
    }
    for text in [signed, o.report()] {
        for word in WORDS
            .iter()
            .chain(["fence", "gate", "synthetic", "chatter?", "2000-01"].iter())
        {
            assert!(!text.contains(word), "{word} leaked");
        }
    }
}

#[test]
fn state_file_round_trip_keeps_the_next_run_equivalent() {
    let a = first(KEY_A, "", "");
    let reloaded = State::decode(KEY_A, &a.state.encode(KEY_A)).unwrap();
    let again = run(KEY_A, &reloaded, &fixture_sources(), "", "").unwrap();
    assert_eq!(again.state, a.state);
}

#[test]
fn bad_ideas_input_is_a_hard_error() {
    assert!(matches!(
        run(
            KEY_A,
            &State::default(),
            &fixture_sources(),
            "garbage\n",
            ""
        ),
        Err(Error::BadInput(_))
    ));
    assert!(matches!(
        run(
            KEY_A,
            &State::default(),
            &fixture_sources(),
            "",
            "garbage\n"
        ),
        Err(Error::BadInput(_))
    ));
}

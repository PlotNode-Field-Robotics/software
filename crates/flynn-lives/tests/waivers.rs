//! FLYNN LIVES and waiver cards: a verdict that passed with waived checks
//! needs a sealed `flynn-guard/2` card covering them, and open waivers are
//! reported (never red). Throwaway git repos, synthetic API data and a
//! software test key only.

use flynn::checks::{self, Table};
use flynn::git::Git;
use flynn::manifest::{self, Manifest, NAMESPACE, Waive};
use flynn_lives::allowlist::Allowlist;
use flynn_lives::history::{self, Inputs, Repo};
use flynn_lives::ledger::{self, Payload, Record};
use flynn_lives::seal;
use flynn_testkit::{TestKey, git, tempdir};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SAILER: &str = "sailer-test[bot]";
const T_MERGE: &str = "2026-12-01T12:00:00Z";
const T_BEFORE: &str = "2026-12-01T11:00:00Z";
const T_CARD: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const NONCE: &str = "00112233445566778899aabbccddeeff";

fn write(d: &Path, p: &str, s: &str) {
    let f = d.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, s).unwrap();
}

fn commit(d: &Path, msg: &str) -> String {
    git(d, &["add", "-A"]);
    git(d, &["commit", "-q", "-m", msg]);
    git(d, &["rev-parse", "HEAD"])
}

struct Fx {
    dir: PathBuf,
    key: TestKey,
    pin: String,
    root: String,
    line: String,
}

fn fx(table: bool) -> Fx {
    let key = TestKey::sk(5);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let allowed = flynn::signers::AllowedSigners::parse(&line).unwrap();
    let pin = allowed.signers[0].key.fingerprint();
    let d = tempdir("lives-waive");
    git(&d, &["init", "-q"]);
    write(&d, "locks/protected-paths.txt", ".github/\nlocks/\n");
    write(&d, "locks/allowed_signers", &format!("{line}\n"));
    if table {
        write(&d, checks::PATH, &Table::initial().render());
    }
    write(&d, "src/lib.rs", "pub fn a() {}\n");
    let root = commit(&d, "root");
    Fx {
        dir: d,
        key,
        pin,
        root,
        line,
    }
}

impl Fx {
    /// The comment body of a signed `flynn-guard/2` card for `base..head`
    /// that waives `ids` (none: a plain fingerprint card).
    fn body(&self, base: &str, head: &str, ids: &[&str], ttl: i64) -> String {
        let g = Git::work_tree(self.dir.to_str().unwrap());
        let c = manifest::compute_any(&g, base, head).unwrap();
        let w = (!ids.is_empty()).then(|| Waive {
            checks: checks::digest(Table::initial().render().as_bytes()),
            ids: ids.iter().map(|s| s.to_string()).collect(),
        });
        let m = Manifest::new_v2(c, w, T_CARD, ttl, NONCE.into()).unwrap();
        let text = m.to_canonical();
        let sig = self.key.sign(text.as_bytes(), NAMESPACE, 0x21, 1);
        flynn::comment::render(&text, &sig)
    }

    fn tip(&self) -> String {
        git(&self.dir, &["rev-parse", "HEAD"])
    }

    /// Branch from main's tip, change `file`, merge as SAILER would.
    /// Returns (merge base, head, merge commit).
    fn merged(&self, pr: u64, file: &str, body: &str) -> (String, String, String) {
        let base = self.tip();
        git(&self.dir, &["checkout", "-q", "-b", "pr", &base]);
        write(&self.dir, file, body);
        let h = commit(&self.dir, "pr work");
        git(&self.dir, &["checkout", "-q", "main"]);
        git(&self.dir, &["branch", "-q", "-D", "pr"]);
        git(
            &self.dir,
            &[
                "merge",
                "--no-ff",
                "-q",
                "-m",
                &format!("Merge PR #{pr} ({h})"),
                &h,
            ],
        );
        (base, h, self.tip())
    }

    /// A sealed waiver card for `base..head`, as comment `id`.
    fn card(&self, base: &str, head: &str, ids: &[&str], ttl: i64, id: u64) -> Payload {
        let body = self.body(base, head, ids, ttl);
        let allowed = flynn::signers::AllowedSigners::parse(&self.line).unwrap();
        let mut v = seal::cards(5, &[json!({ "id": id, "body": body })], &allowed, &self.pin);
        assert_eq!(v.len(), 1, "a flynn-guard/2 card seals");
        v.remove(0)
    }
}

fn verdict(head: &str, id: u64, concl: &str, waived: &[&str], card: u64) -> Payload {
    Payload::Verdict {
        pr: 5,
        head: head.into(),
        check_run_id: id,
        verdict: concl.into(),
        completed_at: T_BEFORE.into(),
        evidence: "sha256:".to_string() + &"0".repeat(64),
        waived: waived.iter().map(|s| s.to_string()).collect(),
        card,
    }
}

fn ledger_of(ps: Vec<Payload>) -> Vec<Record> {
    let mut v = Vec::new();
    ledger::append_new(&mut v, ps);
    v
}

fn meta(sha: &str, pr: u64, head: &str) -> Value {
    json!({
        "sha": sha,
        "commit": { "message": format!("Merge PR #{pr} ({head})"), "committer": { "date": T_MERGE },
                    "verification": { "verified": true, "reason": "valid" } },
        "author": { "login": SAILER }, "committer": { "login": "web-flow" }
    })
}

fn run(fx: &Fx, items: &[Value], ledger: &[Record]) -> history::Report {
    audit(fx, items, ledger, &[]).0
}

fn audit(
    fx: &Fx,
    items: &[Value],
    ledger: &[Record],
    overrides: &[(String, String)],
) -> (history::Report, Vec<String>) {
    let repo = Repo::open(fx.dir.to_str().unwrap());
    let allow = Allowlist::parse(&format!(
        "format = \"flynn-lives-allowlist/1\"\n[[window]]\nid = \"w\"\ndecision = \"D-1\"\nreason = \"test\"\ncommits = [\"{}\"]\n",
        fx.root
    ))
    .unwrap();
    let metas: BTreeMap<String, history::Meta> = history::metas(items);
    let tip = fx.tip();
    let inp = Inputs {
        repo: &repo,
        tip: &tip,
        metas: &metas,
        ledger,
        allow: &allow,
        sailer_login: SAILER,
        flynn_key_fp: &fx.pin,
    };
    history::audit(&inp, overrides).unwrap()
}

fn problems(r: &history::Report) -> Vec<String> {
    r.findings.iter().flat_map(|f| f.problems.clone()).collect()
}

#[test]
fn a_waived_verdict_needs_a_sealed_card_that_covers_it() {
    let fx = fx(true);
    let (base, h, m) = fx.merged(5, "src/lib.rs", "pub fn b() {}\n");
    let items = [meta(&m, 5, &h)];
    let card = fx.card(&base, &h, &["zoo-diff"], 3 * 3600, 77);
    // No card.
    let r = run(
        &fx,
        &items,
        &ledger_of(vec![verdict(&h, 1, "success", &["zoo-diff"], 77)]),
    );
    assert_eq!(
        problems(&r),
        vec![
            "the ci-ok verdict waived zoo-diff and no valid waiver card covers it (no sealed waiver card for this head)"
        ]
    );
    assert!(r.open_waivers.is_empty());
    // The card covers it.
    let l = ledger_of(vec![
        verdict(&h, 1, "success", &["zoo-diff"], 77),
        card.clone(),
    ]);
    let r = run(&fx, &items, &l);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.ok());
    assert_eq!(
        r.open_waivers,
        vec![format!(
            "zoo-diff: waived by merge {} (PR #5, card comment 77)",
            &m[..12]
        )]
    );
    let md = history::render(&r, &[], l.len());
    assert!(
        md.contains(&format!(
            "\n### Open waivers (report only)\n\n- zoo-diff: waived by merge {} (PR #5, card comment 77)\n",
            &m[..12]
        )),
        "{md}"
    );
    // Any card for the head counts when the verdict names none (card 0).
    let l = ledger_of(vec![
        verdict(&h, 1, "success", &["zoo-diff"], 0),
        card.clone(),
    ]);
    assert!(run(&fx, &items, &l).findings.is_empty());
    // The verdict names another comment: this card does not count.
    let l = ledger_of(vec![
        verdict(&h, 1, "success", &["zoo-diff"], 78),
        card.clone(),
    ]);
    assert!(problems(&run(&fx, &items, &l))[0].ends_with("(no sealed waiver card for this head)"));
    // The verdict waived more than the card does.
    let l = ledger_of(vec![
        verdict(&h, 1, "success", &["tests", "zoo-diff"], 77),
        card.clone(),
    ]);
    assert_eq!(
        problems(&run(&fx, &items, &l)),
        vec![
            "the ci-ok verdict waived tests, zoo-diff and no valid waiver card covers it (card in comment 77 does not waive tests)"
        ]
    );
    // Expired at merge time (made 10:00 for one hour, merged 12:00).
    let short = fx.card(&base, &h, &["zoo-diff"], 3600, 77);
    let l = ledger_of(vec![verdict(&h, 1, "success", &["zoo-diff"], 77), short]);
    let p = problems(&run(&fx, &items, &l));
    assert!(
        p[0].contains("(card in comment 77: card expired at 2026-12-01T11:00:00Z)"),
        "{p:?}"
    );
    // A failed verdict is a finding of its own; no waiver check on top.
    let l = ledger_of(vec![verdict(&h, 1, "failure", &["zoo-diff"], 77)]);
    let p = problems(&run(&fx, &items, &l));
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("is \"failure\""), "{p:?}");
    // A plain success needs no waiver card and leaves nothing open.
    let r = run(
        &fx,
        &items,
        &ledger_of(vec![verdict(&h, 1, "success", &[], 0)]),
    );
    assert!(r.findings.is_empty() && r.open_waivers.is_empty());
    assert!(!history::render(&r, &[], 1).contains("Open waivers"));
    // Last (it moves main on): only a card for another head does not count.
    let (b2, h2, _) = fx.merged(6, "src/lib.rs", "pub fn other() {}\n");
    let elsewhere = fx.card(&b2, &h2, &["zoo-diff"], 3 * 3600, 77);
    let l = ledger_of(vec![verdict(&h, 1, "success", &["zoo-diff"], 0), elsewhere]);
    let r = run(&fx, &items, &l);
    assert!(
        problems(&r).iter().any(|p| p
            == "the ci-ok verdict waived zoo-diff and no valid waiver card covers it (no sealed waiver card for this head)"),
        "{:?}",
        problems(&r)
    );
}

#[test]
fn a_waived_verdict_without_a_check_table_at_the_merge_base_is_flagged() {
    let fx = fx(false);
    let (base, h, m) = fx.merged(5, "src/lib.rs", "pub fn b() {}\n");
    let l = ledger_of(vec![verdict(&h, 1, "success", &["tests"], 0)]);
    assert_eq!(
        problems(&run(&fx, &[meta(&m, 5, &h)], &l)),
        vec![format!(
            "the ci-ok verdict waived tests, but locks/checks.toml does not exist at {base}"
        )]
    );
}

#[test]
fn open_waivers_close_when_a_later_merge_passes_without_them() {
    let fx = fx(true);
    let (b1, h1, m1) = fx.merged(5, "src/lib.rs", "pub fn b() {}\n");
    let (b2, h2, m2) = fx.merged(6, "src/lib.rs", "pub fn c() {}\n");
    let v = |h: &str, id: u64, w: &[&str], pr: u64| {
        let mut p = verdict(h, id, "success", w, 0);
        if let Payload::Verdict { pr: n, .. } = &mut p {
            *n = pr;
        }
        p
    };
    // Merge 1 waives tests and zoo-diff, merge 2 waives tests only.
    let mut ps = vec![
        v(&h1, 1, &["tests", "zoo-diff"], 5),
        v(&h2, 2, &["tests"], 6),
        fx.card(&b1, &h1, &["tests", "zoo-diff"], 3 * 3600, 71),
        fx.card(&b2, &h2, &["tests"], 3 * 3600, 72),
    ];
    let items = vec![meta(&m1, 5, &h1), meta(&m2, 6, &h2)];
    let r = run(&fx, &items, &ledger_of(ps.clone()));
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(
        r.open_waivers,
        vec![format!(
            "tests: waived by merge {} (PR #6, card comment 0)",
            &m2[..12]
        )]
    );
    // Merge 3 passes without waivers: nothing is open any more.
    let (_, h3, m3) = fx.merged(7, "src/lib.rs", "pub fn d() {}\n");
    ps.push(v(&h3, 3, &[], 7));
    let mut items = items;
    items.push(meta(&m3, 7, &h3));
    let r = run(&fx, &items, &ledger_of(ps));
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(r.open_waivers.is_empty());
}

/// The override-card rule (a card counts only once its base is accepted
/// history) meets waivers in two places: a waived merge is accepted history
/// only when its waiver card covers it, and a waiver card is never an
/// override card.
#[test]
fn waivers_and_override_cards() {
    let fx = fx(true);
    let (b1, h1, m1) = fx.merged(5, "src/lib.rs", "pub fn b() {}\n");
    // A break-glass push on top of the waived merge, then its override card.
    write(&fx.dir, "locks/x.lock", "x\n");
    let p = commit(&fx.dir, "break-glass push");
    let ovr = |ids: &[&str]| -> Vec<(String, String)> {
        vec![(
            "locks/overrides/p.card".into(),
            fx.body(&m1, &p, ids, 3 * 3600),
        )]
    };
    let items = [
        meta(&m1, 5, &h1),
        json!({
            "sha": p,
            "commit": { "message": "break-glass push", "committer": { "date": T_MERGE },
                        "verification": { "verified": false, "reason": "unsigned" } },
            "author": { "login": "dev" }, "committer": { "login": "dev" }
        }),
    ];
    let waived = verdict(&h1, 1, "success", &["zoo-diff"], 71);
    let covering = fx.card(&b1, &h1, &["zoo-diff"], 3 * 3600, 71);
    // The waiver is covered: the merge is accepted, so a plain /2 override
    // card based on it counts.
    let l = ledger_of(vec![waived.clone(), covering]);
    let (r, notes) = audit(&fx, &items, &l, &ovr(&[]));
    assert!(r.findings.is_empty(), "{:?} {notes:?}", r.findings);
    assert_eq!(r.overridden, vec![p.clone()]);
    // Not covered: the merge is a finding and no accepted base, so the
    // override card based on it covers nothing.
    let (r, notes) = audit(&fx, &items, &ledger_of(vec![waived.clone()]), &ovr(&[]));
    assert_eq!(r.findings.len(), 2, "{:?}", r.findings);
    assert!(r.overridden.is_empty());
    assert!(
        notes.iter().any(|n| n
            == &format!("override card locks/overrides/p.card ignored: its base {m1} is not accepted history (allowlisted, a SAILER merge on main, or the head of a card that counts)")),
        "{notes:?}"
    );
    // A waiver card is never an override card, even for the right range.
    let l = ledger_of(vec![waived, fx.card(&b1, &h1, &["zoo-diff"], 3 * 3600, 71)]);
    let (r, notes) = audit(&fx, &items, &l, &ovr(&["tests"]));
    assert!(r.overridden.is_empty());
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].commit, p);
    assert_eq!(
        notes,
        vec![
            "override card locks/overrides/p.card ignored: a card that waives checks is not an override card"
        ]
    );
}

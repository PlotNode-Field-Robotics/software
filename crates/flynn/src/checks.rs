//! The judge's check table, `locks/checks.toml` (format `checks/1`).
//!
//! Every check the judge runs has a fixed id here, in code: the table on
//! main can only set a known id to `enforce` (it gates merges) or `shadow`
//! (it runs and only reports). One extra row, `waivers`, switches the
//! waiver mechanism itself (owner decisions 2026-12-03 waiver-cards and
//! shadow-mode).
//!
//! - Waivable ids ([`Def::waivable`]) may be named in the `waive` block of a
//!   `flynn-guard/2` card. Never-waivable ids may not, and they must be
//!   `enforce`: a table that sets one to `shadow` is refused.
//! - The text is canonical: [`parse`] refuses unknown, missing or duplicate
//!   ids and anything that is not byte-for-byte what [`Table::render`]
//!   writes. So the table has one text per state, and its sha256
//!   ([`digest`]) binds a waiver card to the exact table it was made for.
//! - The judge reads main's table, never the PR's.

use crate::util::sha256_tag;
use serde::Deserialize;

pub const PATH: &str = "locks/checks.toml";
pub const FORMAT: &str = "checks/1";
/// The row that switches the waiver mechanism itself.
pub const WAIVERS: &str = "waivers";

/// One check id, fixed in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Def {
    pub id: &'static str,
    /// May a `flynn-guard/2` card waive it?
    pub waivable: bool,
    /// One short line for the card and the table.
    pub what: &'static str,
}

/// Every check id, in canonical order: the waivable ones, then the
/// never-waivable ones (owner decisions 2026-12-03, and the defaults
/// adopted without asking: workflow-security, tcb-protected,
/// zoo-append-only, check-diff and decide are never waivable).
pub const CHECKS: [Def; 19] = [
    Def {
        id: "tests",
        waivable: true,
        what: "the workspace tests",
    },
    Def {
        id: "rectifier",
        waivable: true,
        what: "dependency policy (cargo deny, cargo vet)",
    },
    Def {
        id: "canaries",
        waivable: true,
        what: "the gate's self-check (canaries)",
    },
    Def {
        id: "lint",
        waivable: true,
        what: "workflow structure lint (parity, fixtures, shards)",
    },
    Def {
        id: "tcb",
        waivable: true,
        what: "TCB lock drift and missing zoo entries",
    },
    Def {
        id: "rinzler-fresh",
        waivable: true,
        what: "a fresh green RINZLER nightly",
    },
    Def {
        id: "mutants-fresh",
        waivable: true,
        what: "a fresh green mutation run",
    },
    Def {
        id: "zoo-diff",
        waivable: true,
        what: "the RINZLER zoo-diff marker for this head",
    },
    Def {
        id: "privacy",
        waivable: false,
        what: "privacy gate (diff, commit metadata, PR text)",
    },
    Def {
        id: "evidence",
        waivable: false,
        what: "the evidence bundle verifies",
    },
    Def {
        id: "pr",
        waivable: false,
        what: "the judged PR and head resolve",
    },
    Def {
        id: "card",
        waivable: false,
        what: "a FLYNN card for protected paths",
    },
    Def {
        id: "miracle",
        waivable: false,
        what: "the MIRACLE trust root",
    },
    Def {
        id: "ancestor",
        waivable: false,
        what: "main is an ancestor of the merged head",
    },
    Def {
        id: "workflow-security",
        waivable: false,
        what: "workflow security lint rules",
    },
    Def {
        id: "tcb-protected",
        waivable: false,
        what: "every trusted file is protected",
    },
    Def {
        id: "zoo-append-only",
        waivable: false,
        what: "the zoo stays append-only",
    },
    Def {
        id: "check-diff",
        waivable: false,
        what: "secrets and anti-cheat (check-diff)",
    },
    Def {
        id: "decide",
        waivable: false,
        what: "the decision step itself",
    },
];

/// The definition of `id`, if it is a known check.
pub fn lookup(id: &str) -> Option<&'static Def> {
    CHECKS.iter().find(|d| d.id == id)
}

/// A known check that a card may waive.
pub fn is_waivable(id: &str) -> bool {
    lookup(id).is_some_and(|d| d.waivable)
}

/// A check's state. The default is `enforce`: the strict one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    Shadow,
    #[default]
    Enforce,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Shadow => "shadow",
            State::Enforce => "enforce",
        }
    }

    fn parse(what: &str, s: &str) -> Result<State, String> {
        match s {
            "shadow" => Ok(State::Shadow),
            "enforce" => Ok(State::Enforce),
            _ => Err(format!(
                "{what}: state must be \"shadow\" or \"enforce\", not {:?}",
                crate::util::clean(s, 40)
            )),
        }
    }
}

/// A parsed table: one state per check in [`CHECKS`] order, and the state
/// of the waiver mechanism.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    pub waivers: State,
    pub states: Vec<(&'static str, State)>,
}

const HEADER: &str = "\
# The judge's check table (format checks/1; ids and texts are fixed in
# crates/flynn/src/checks.rs). enforce = the check gates merges; shadow = it
# runs and only reports. A never-waivable check must be enforce.
# `waivers` switches the waiver mechanism itself. The judge reads main's
# table; a change to it needs a FLYNN card.
";

impl Table {
    /// Every check `enforce`, and the waiver mechanism in `shadow`: the
    /// table P1 ships.
    pub fn initial() -> Table {
        Table {
            waivers: State::Shadow,
            states: CHECKS.iter().map(|d| (d.id, State::Enforce)).collect(),
        }
    }

    /// The state of `id` (None: not a known check).
    pub fn state(&self, id: &str) -> Option<State> {
        self.states.iter().find(|(i, _)| *i == id).map(|(_, s)| *s)
    }

    /// The canonical text.
    pub fn render(&self) -> String {
        let mut o = String::from(HEADER);
        o.push_str(&format!("format = \"{FORMAT}\"\n"));
        o.push_str(&format!("{WAIVERS} = \"{}\"\n", self.waivers.as_str()));
        for (id, st) in &self.states {
            let d = lookup(id).map_or((false, ""), |d| (d.waivable, d.what));
            o.push_str(&format!(
                "\n[[check]]\nid = \"{id}\"\nstate = \"{}\"\nwaivable = {}\nwhat = \"{}\"\n",
                st.as_str(),
                d.0,
                d.1
            ));
        }
        o
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    format: String,
    waivers: String,
    check: Vec<RawCheck>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    id: String,
    state: String,
    waivable: bool,
    what: String,
}

/// Parse and validate a table; the text must be exactly canonical.
pub fn parse(text: &str) -> Result<Table, String> {
    let raw: RawTable =
        toml::from_str(text).map_err(|e| format!("{PATH}: not a check table: {e}"))?;
    if raw.format != FORMAT {
        return Err(format!("{PATH}: format must be {FORMAT}"));
    }
    let waivers = State::parse(WAIVERS, &raw.waivers)?;
    let mut states: Vec<(&'static str, State)> = Vec::new();
    for c in &raw.check {
        let d = lookup(&c.id).ok_or(format!(
            "{PATH}: unknown check id {:?}",
            crate::util::clean(&c.id, 40)
        ))?;
        if states.iter().any(|(i, _)| *i == d.id) {
            return Err(format!("{PATH}: check {} is listed twice", d.id));
        }
        let st = State::parse(d.id, &c.state)?;
        if c.waivable != d.waivable || c.what != d.what {
            return Err(format!(
                "{PATH}: {}: waivable and what are fixed in code",
                d.id
            ));
        }
        if !d.waivable && st == State::Shadow {
            return Err(format!(
                "{PATH}: {} is never waivable and must be enforce",
                d.id
            ));
        }
        states.push((d.id, st));
    }
    let missing: Vec<&str> = CHECKS
        .iter()
        .map(|d| d.id)
        .filter(|id| !states.iter().any(|(i, _)| i == id))
        .collect();
    if !missing.is_empty() {
        return Err(format!("{PATH}: missing check(s): {}", missing.join(", ")));
    }
    // In the fixed order, so a reordered text is not canonical.
    let states = CHECKS
        .iter()
        .filter_map(|d| states.iter().find(|(i, _)| *i == d.id).copied())
        .collect();
    let t = Table { waivers, states };
    if t.render() != text {
        return Err(format!(
            "{PATH} is not in canonical form (order, texts and layout are fixed)"
        ));
    }
    Ok(t)
}

/// `sha256:` of the table's bytes: what a waiver card binds.
pub fn digest(bytes: &[u8]) -> String {
    sha256_tag(bytes)
}

/// The table at `rev` in `git`, parsed, with its digest.
pub fn at(git: &crate::git::Git, rev: &str) -> Result<(Table, String), String> {
    let bytes = git
        .file_at(rev, PATH)?
        .ok_or(format!("{PATH} does not exist at {rev}"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{PATH} is not UTF-8"))?;
    Ok((parse(text)?, digest(&bytes)))
}

/// The ids of a `waive` block: at least one, sorted, no duplicates, each a
/// known and waivable check.
pub fn check_waive_ids(ids: &[String]) -> Result<(), String> {
    if ids.is_empty() {
        return Err("waive.ids names no check".into());
    }
    for w in ids.windows(2) {
        if w[0] >= w[1] {
            return Err("waive.ids must be sorted with no duplicates".into());
        }
    }
    for id in ids {
        match lookup(id) {
            None => {
                return Err(format!(
                    "waive.ids: unknown check {:?}",
                    crate::util::clean(id, 40)
                ));
            }
            Some(d) if !d.waivable => {
                return Err(format!("waive.ids: {} is never waivable", d.id));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// `flynn approve --waive a,b`: the ids, sorted, checked as for a card.
pub fn parse_waive_arg(s: &str) -> Result<Vec<String>, String> {
    let mut ids: Vec<String> = s.split(',').map(|p| p.trim().to_string()).collect();
    ids.sort();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err("--waive names a check twice".into());
    }
    check_waive_ids(&ids).map_err(|e| format!("--waive: {e}"))?;
    Ok(ids)
}

/// Why a change of the table from `old` to `new` weakens the gate (empty:
/// it only moves checks or the waiver mechanism from shadow to enforce).
/// A table that does not parse on either side is weakening.
pub fn weakening(old: &[u8], new: &[u8]) -> Vec<String> {
    let p = |b: &[u8]| {
        std::str::from_utf8(b)
            .map_err(|_| "not UTF-8".to_string())
            .and_then(parse)
    };
    let (o, n) = match (p(old), p(new)) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) => return vec![format!("the old table does not parse ({e})")],
        (_, Err(e)) => return vec![format!("the new table does not parse ({e})")],
    };
    let mut v = Vec::new();
    if o.waivers == State::Enforce && n.waivers == State::Shadow {
        v.push(format!("moves {WAIVERS} to shadow"));
    }
    for (id, st) in &n.states {
        if *st == State::Shadow && o.state(id) == Some(State::Enforce) {
            v.push(format!("moves {id} to shadow"));
        }
    }
    v
}

/// The machine line in the `ci-ok` summary that names the checks a waiver
/// card passed and the card's comment id (P3 writes it; FLYNN LIVES reads it).
pub const MACHINE_PREFIX: &str = "waived: ";
/// The machine line's text when nothing was waived.
pub const NONE: &str = "none";

/// `waived: a, b; card: N`, or `waived: none; card: 0`.
pub fn machine_line(ids: &[String], card: u64) -> String {
    let list = if ids.is_empty() {
        NONE.to_string()
    } else {
        ids.join(", ")
    };
    format!("{MACHINE_PREFIX}{list}; card: {card}")
}

/// The waived ids and card comment id named by the first machine line of a
/// `ci-ok` summary. No line, or `none`: nothing waived. The ids are taken
/// as written (FLYNN LIVES checks them against a sealed card); a card id
/// that is not a number reads as 0.
pub fn parse_machine_line(summary: &str) -> (Vec<String>, u64) {
    let Some(rest) = summary
        .lines()
        .find_map(|l| l.trim_end_matches('\r').strip_prefix(MACHINE_PREFIX))
    else {
        return (vec![], 0);
    };
    let (list, card) = rest.split_once("; card: ").unwrap_or((rest, ""));
    let ids = if list == NONE || list.is_empty() {
        vec![]
    } else {
        list.split(", ").map(str::to_string).collect()
    };
    (ids, card.parse().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn vocabulary_is_fixed() {
        let w: Vec<&str> = CHECKS.iter().filter(|d| d.waivable).map(|d| d.id).collect();
        assert_eq!(
            w,
            [
                "tests",
                "rectifier",
                "canaries",
                "lint",
                "tcb",
                "rinzler-fresh",
                "mutants-fresh",
                "zoo-diff"
            ]
        );
        let n: Vec<&str> = CHECKS
            .iter()
            .filter(|d| !d.waivable)
            .map(|d| d.id)
            .collect();
        assert_eq!(
            n,
            [
                "privacy",
                "evidence",
                "pr",
                "card",
                "miracle",
                "ancestor",
                "workflow-security",
                "tcb-protected",
                "zoo-append-only",
                "check-diff",
                "decide"
            ]
        );
        assert!(is_waivable("tests") && is_waivable("zoo-diff"));
        assert!(!is_waivable("privacy") && !is_waivable("check-diff") && !is_waivable("x"));
        assert_eq!(
            lookup("tcb").unwrap().what,
            "TCB lock drift and missing zoo entries"
        );
        assert_eq!(lookup("waivers"), None);
        assert_eq!(State::default(), State::Enforce);
        assert_eq!(State::Shadow.as_str(), "shadow");
        assert_eq!(State::Enforce.as_str(), "enforce");
    }

    #[test]
    fn the_shipped_table_is_the_initial_one() {
        let text = include_str!("../../../locks/checks.toml");
        let t = parse(text).unwrap();
        assert_eq!(t, Table::initial());
        assert_eq!(t.waivers, State::Shadow);
        assert!(t.states.iter().all(|(_, s)| *s == State::Enforce));
        assert_eq!(t.states.len(), 19);
        assert_eq!(t.state("tests"), Some(State::Enforce));
        assert_eq!(t.state("nope"), None);
        assert_eq!(digest(text.as_bytes()), sha256_tag(text.as_bytes()));
    }

    #[test]
    fn render_is_exact() {
        let mut t = Table::initial();
        t.states.truncate(1);
        t.states[0].1 = State::Shadow;
        assert_eq!(
            t.render(),
            format!(
                "{HEADER}format = \"checks/1\"\nwaivers = \"shadow\"\n\n[[check]]\nid = \"tests\"\nstate = \"shadow\"\nwaivable = true\nwhat = \"the workspace tests\"\n"
            )
        );
        let mut t = Table::initial();
        t.waivers = State::Enforce;
        let r = t.render();
        assert!(r.contains("waivers = \"enforce\"\n"));
        assert!(r.contains("id = \"decide\"\nstate = \"enforce\"\nwaivable = false\n"));
        assert_eq!(parse(&r).unwrap(), t);
    }

    #[test]
    fn strict_parse() {
        let good = Table::initial().render();
        // Unknown, duplicate, missing id.
        let e = parse(&good.replacen("id = \"tests\"", "id = \"fast-path\"", 1)).unwrap_err();
        assert!(e.contains("unknown check id \"fast-path\""), "{e}");
        let e = parse(&good.replacen("id = \"lint\"", "id = \"tests\"", 1)).unwrap_err();
        assert!(e.contains("tests is listed twice"), "{e}");
        let mut t = Table::initial();
        t.states.retain(|(i, _)| *i != "tests");
        let e = parse(&t.render()).unwrap_err();
        assert!(e.ends_with("missing check(s): tests"), "{e}");
        // A never-waivable id set to shadow, or a bad state.
        let mut t = Table::initial();
        t.states[8].1 = State::Shadow;
        let e = parse(&t.render()).unwrap_err();
        assert!(
            e.contains("privacy is never waivable and must be enforce"),
            "{e}"
        );
        let e = parse(&good.replacen("state = \"enforce\"", "state = \"off\"", 1)).unwrap_err();
        assert!(e.contains("tests: state must be"), "{e}");
        let e = parse(&good.replacen("waivers = \"shadow\"", "waivers = \"on\"", 1)).unwrap_err();
        assert!(e.contains("waivers: state must be"), "{e}");
        // Waivable checks may be shadow.
        let mut t = Table::initial();
        t.states[0].1 = State::Shadow;
        assert_eq!(parse(&t.render()).unwrap(), t);
        // Format, unknown field, syntax, non-canonical text.
        let e =
            parse(&good.replacen("format = \"checks/1\"", "format = \"checks/2\"", 1)).unwrap_err();
        assert!(e.ends_with("format must be checks/1"), "{e}");
        assert!(parse(&good.replacen("what = ", "x = 1\nwhat = ", 1)).is_err());
        assert!(parse("[[").unwrap_err().contains("not a check table"));
        for bad in [
            good.replacen("the workspace tests", "all tests", 1),
            good.replacen("waivable = true", "waivable = false", 1),
        ] {
            let e = parse(&bad).unwrap_err();
            assert!(
                e.ends_with("tests: waivable and what are fixed in code"),
                "{e}"
            );
        }
        for bad in [
            good.replacen("# The", "#  The", 1),
            format!("{good}\n"),
            good.replace('\n', "\r\n"),
        ] {
            let e = parse(&bad).unwrap_err();
            assert!(e.contains("canonical"), "{e}");
        }
        // Order is fixed.
        let mut t = Table::initial();
        t.states.swap(0, 1);
        assert!(parse(&t.render()).unwrap_err().contains("canonical"));
    }

    #[test]
    fn waive_ids() {
        assert!(check_waive_ids(&ids(&["tests"])).is_ok());
        assert!(check_waive_ids(&ids(&["tests", "zoo-diff"])).is_ok());
        assert_eq!(
            check_waive_ids(&[]).unwrap_err(),
            "waive.ids names no check"
        );
        for bad in [&["zoo-diff", "tests"][..], &["tests", "tests"]] {
            assert_eq!(
                check_waive_ids(&ids(bad)).unwrap_err(),
                "waive.ids must be sorted with no duplicates"
            );
        }
        assert_eq!(
            check_waive_ids(&ids(&["fast-path"])).unwrap_err(),
            "waive.ids: unknown check \"fast-path\""
        );
        assert_eq!(
            check_waive_ids(&ids(&["privacy"])).unwrap_err(),
            "waive.ids: privacy is never waivable"
        );
        assert_eq!(
            parse_waive_arg("zoo-diff, tests").unwrap(),
            ids(&["tests", "zoo-diff"])
        );
        assert_eq!(
            parse_waive_arg("tests,tests").unwrap_err(),
            "--waive names a check twice"
        );
        assert_eq!(
            parse_waive_arg("check-diff").unwrap_err(),
            "--waive: waive.ids: check-diff is never waivable"
        );
        assert!(
            parse_waive_arg("")
                .unwrap_err()
                .contains("unknown check \"\"")
        );
        assert!(parse_waive_arg("decide,tests").is_err());
    }

    #[test]
    fn weakening_of_the_table() {
        let base = Table::initial();
        let r = |t: &Table| t.render().into_bytes();
        let mut shadow_tests = base.clone();
        shadow_tests.states[0].1 = State::Shadow;
        let mut enforce = base.clone();
        enforce.waivers = State::Enforce;
        // Shadow to enforce only: not weakening.
        assert!(weakening(&r(&base), &r(&enforce)).is_empty());
        assert!(weakening(&r(&shadow_tests), &r(&base)).is_empty());
        // Anything to shadow is.
        assert_eq!(
            weakening(&r(&base), &r(&shadow_tests)),
            vec!["moves tests to shadow"]
        );
        assert_eq!(
            weakening(&r(&enforce), &r(&base)),
            vec!["moves waivers to shadow"]
        );
        let mut both = shadow_tests.clone();
        both.states[7].1 = State::Shadow;
        assert_eq!(
            weakening(&r(&enforce), &r(&both)),
            vec![
                "moves waivers to shadow",
                "moves tests to shadow",
                "moves zoo-diff to shadow"
            ]
        );
        // Unchanged shadow stays quiet; an unreadable side is weakening.
        assert!(weakening(&r(&shadow_tests), &r(&shadow_tests)).is_empty());
        let e = weakening(b"x", &r(&base));
        assert!(e[0].starts_with("the old table does not parse"), "{e:?}");
        let e = weakening(&r(&base), &[0xff]);
        assert_eq!(e, vec!["the new table does not parse (not UTF-8)"]);
    }

    #[test]
    fn machine_line_round_trip() {
        assert_eq!(machine_line(&[], 0), "waived: none; card: 0");
        let w = ids(&["tests", "zoo-diff"]);
        assert_eq!(machine_line(&w, 12), "waived: tests, zoo-diff; card: 12");
        let summary = format!("- Tests: failure\n{}\r\nDetails: x\n", machine_line(&w, 12));
        assert_eq!(parse_machine_line(&summary), (w.clone(), 12));
        assert_eq!(parse_machine_line("waived: none; card: 0"), (vec![], 0));
        assert_eq!(parse_machine_line("- Tests: success\n"), (vec![], 0));
        assert_eq!(parse_machine_line("waived: ; card: 3"), (vec![], 3));
        assert_eq!(parse_machine_line("waived: tests"), (ids(&["tests"]), 0));
        assert_eq!(
            parse_machine_line("waived: tests; card: x"),
            (ids(&["tests"]), 0)
        );
        assert_eq!(
            parse_machine_line(" waived: tests; card: 1"),
            (vec![], 0),
            "only a line that starts with the prefix"
        );
    }
}

//! RINZLER: the gate attacks itself (issue #60).
//!
//! ```text
//! rinzler run --repo DIR --zoo DIR --bin-dir DIR --work DIR --out RESULTS.jsonl
//!             --isolation sweep|cgroup:/DIR [--target-dir DIR] [--scoreboard FILE.md] [--only id,id]
//! rinzler scoreboard --results RESULTS.jsonl [--zoo DIR]
//! rinzler diff --main MAIN.jsonl --pr PR.jsonl --zoo DIR
//! rinzler marker --results RESULTS.jsonl --sha SHA --run-id N --run-attempt N
//!                --event NAME --ref GITHUB_REF --now UNIX --zoo-diff-ok true|false
//!                [--scoreboard-ok true|false] --out FILE
//! rinzler check-stale --marker FILE --now UNIX --max-age-hours N [--sha SHA]
//! ```
//!
//! `diff` needs the zoo: both result files must hold exactly the zoo's entries.
//! `marker --scoreboard-ok` is optional: absent, the scoreboard is not part of
//! that marker (the per-PR marker is zoo-diff's verdict alone).
//!
//! Exit codes: 0 ok; 1 a GRID BUG, a runner error or a zoo-diff block
//! (fail closed); 2 usage or I/O error.

mod results;
mod runner;
mod synth;
mod util;
mod zoo;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

enum Fail {
    Usage(String),
    Check(Vec<String>),
}

impl From<String> for Fail {
    fn from(e: String) -> Fail {
        Fail::Usage(e)
    }
}

fn opts(raw: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut m = BTreeMap::new();
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        let k = a
            .strip_prefix("--")
            .ok_or(format!("unexpected argument {a:?}"))?;
        if !allowed.contains(&k) {
            return Err(format!("unknown option --{k}"));
        }
        let v = it.next().ok_or(format!("--{k} needs a value"))?;
        if m.insert(k.to_string(), v.clone()).is_some() {
            return Err(format!("--{k} given twice"));
        }
    }
    Ok(m)
}

fn get<'a>(o: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, String> {
    o.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
}

fn num<T: std::str::FromStr>(o: &BTreeMap<String, String>, k: &str) -> Result<T, String> {
    get(o, k)?
        .parse()
        .map_err(|_| format!("--{k}: not a number"))
}

fn flag(o: &BTreeMap<String, String>, k: &str) -> Result<bool, String> {
    match get(o, k)? {
        "true" => Ok(true),
        "false" => Ok(false),
        v => Err(format!("--{k}: want true or false, got {v:?}")),
    }
}

fn zoo_ids(z: &zoo::Zoo) -> std::collections::BTreeSet<String> {
    z.entries.iter().map(|e| e.meta.id.clone()).collect()
}

fn read(p: &str) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))
}

fn write(p: &str, s: &str) -> Result<(), String> {
    std::fs::write(p, s).map_err(|e| format!("{p}: {e}"))
}

fn abs(p: &str) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{p}: {e}"))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn run(cmd: &str, raw: &[String]) -> Result<(), Fail> {
    match cmd {
        "run" => {
            let o = opts(
                raw,
                &[
                    "repo",
                    "zoo",
                    "bin-dir",
                    "work",
                    "out",
                    "target-dir",
                    "scoreboard",
                    "only",
                    "inapplicable-ok",
                    "isolation",
                ],
            )?;
            let zoo = zoo::load(Path::new(get(&o, "zoo")?))?;
            let work = abs(get(&o, "work")?)?;
            let out = abs(get(&o, "out")?)?;
            // Where the results go: nothing may change there during the run.
            let mut watch: Vec<PathBuf> = out.parent().map(Path::to_path_buf).into_iter().collect();
            if let Some(f) = o.get("scoreboard") {
                watch.extend(abs(f)?.parent().map(Path::to_path_buf));
            }
            let cfg = runner::Config {
                repo: abs(get(&o, "repo")?)?,
                bin_dir: abs(get(&o, "bin-dir")?)?,
                target_dir: match o.get("target-dir") {
                    Some(t) => abs(t)?,
                    None => work.join("target"),
                },
                work,
                now: now(),
                inapplicable_ok: o.contains_key("inapplicable-ok") && flag(&o, "inapplicable-ok")?,
                isolation: Some(runner::Isolation::parse(get(&o, "isolation")?)?),
                watch,
                tmp: None,
            };
            for b in ["xtask", "privacy-gate"] {
                if !cfg.bin_dir.join(b).is_file() {
                    return Err(format!("{}/{b} is missing", cfg.bin_dir.display()).into());
                }
            }
            let only: Option<Vec<String>> = o
                .get("only")
                .map(|s| s.split(',').map(str::to_string).collect());
            // An isolation failure is a runner failure: no results at all.
            let rs =
                runner::run_all(&cfg, &zoo, only.as_deref()).map_err(|e| Fail::Check(vec![e]))?;
            if rs.is_empty() {
                return Err("no zoo entries selected".to_string().into());
            }
            write(get(&o, "out")?, &results::to_jsonl(&rs))?;
            let mode = cfg.isolation.as_ref().map(runner::Isolation::text);
            let board = format!(
                "{}\n\n{}",
                mode.unwrap_or_default(),
                results::scoreboard(&rs)
            );
            if let Some(f) = o.get("scoreboard") {
                write(f, &board)?;
            }
            println!("{board}");
        }
        "scoreboard" => {
            let o = opts(raw, &["results", "zoo"])?;
            let rs = results::parse_jsonl(&read(get(&o, "results")?)?)?;
            let loaded = match o.get("zoo") {
                Some(z) => Some(zoo::load(Path::new(z))?),
                None => None,
            };
            let retired = loaded
                .as_ref()
                .map(zoo::Zoo::retired_map)
                .unwrap_or_default();
            println!("{}", results::scoreboard(&rs));
            for (old, new) in &retired {
                println!("retired (superseded, D-057): `{old}` -> `{new}`");
            }
            let mut fails = results::r7_failures_retired(&rs, &retired);
            if let Some(zoo) = &loaded {
                for e in &zoo.entries {
                    if !rs.iter().any(|r| r.id == e.meta.id) {
                        fails.push(format!(
                            "R7 RUNNER ERROR: zoo entry `{}` has no result; failing closed",
                            e.meta.id
                        ));
                    }
                }
                for id in results::unknown_ids(&rs, &zoo_ids(zoo)) {
                    fails.push(format!(
                        "R7 RUNNER ERROR: results hold entry `{id}`, which the zoo does not have; failing closed"
                    ));
                }
            }
            if !fails.is_empty() {
                return Err(Fail::Check(fails));
            }
            let s = results::score(&results::without_retired(&rs, &retired));
            println!(
                "rinzler: all {} entries caught, {} controls ok",
                s.caught, s.controls_ok
            );
        }
        "diff" => {
            // --zoo: the zoo both sides ran. Both results must cover exactly
            // its entries; its retired.toml supersedes entries (D-057).
            let o = opts(raw, &["main", "pr", "zoo"])?;
            let m = results::parse_jsonl(&read(get(&o, "main")?)?)?;
            let p = results::parse_jsonl(&read(get(&o, "pr")?)?)?;
            let zoo = zoo::load(Path::new(get(&o, "zoo")?))?;
            match results::zoo_diff_complete(&m, &p, &zoo_ids(&zoo), &zoo.retired_map()) {
                Ok(s) => println!("{s}"),
                Err(e) => return Err(Fail::Check(e)),
            }
        }
        "marker" => {
            let o = opts(
                raw,
                &[
                    "results",
                    "sha",
                    "run-id",
                    "run-attempt",
                    "event",
                    "ref",
                    "now",
                    "zoo-diff-ok",
                    "scoreboard-ok",
                    "out",
                ],
            )?;
            let sha = get(&o, "sha")?;
            if !util::is_sha(sha) {
                return Err("--sha: want a full commit id".to_string().into());
            }
            // A missing or unreadable results file still yields a marker (ok = false).
            let score = read(get(&o, "results")?)
                .and_then(|t| results::parse_jsonl(&t))
                .map(|rs| results::score(&rs));
            let zoo_diff_ok = flag(&o, "zoo-diff-ok")?;
            // Absent: the scoreboard is not part of this marker.
            let board_ok = match o.get("scoreboard-ok") {
                Some(_) => flag(&o, "scoreboard-ok")?,
                None => true,
            };
            let m = results::Marker {
                format: results::MARKER_FORMAT.into(),
                sha: sha.into(),
                run_id: num(&o, "run-id")?,
                // B2: the judge accepts attempt 1 on refs/heads/main only.
                run_attempt: num(&o, "run-attempt")?,
                event: get(&o, "event")?.into(),
                git_ref: get(&o, "ref")?.into(),
                finished_at: num(&o, "now")?,
                ok: score.is_ok() && zoo_diff_ok && board_ok,
                score: score.unwrap_or_default(),
                zoo_diff_ok,
            };
            let text = serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?;
            write(get(&o, "out")?, &(text + "\n"))?;
            println!("rinzler marker: ok={} at {}", m.ok, m.finished_at);
        }
        "check-stale" => {
            let o = opts(raw, &["marker", "now", "max-age-hours", "sha"])?;
            let m: results::Marker = serde_json::from_str(&read(get(&o, "marker")?)?)
                .map_err(|e| format!("marker: {e}"))?;
            let hours: i64 = num(&o, "max-age-hours")?;
            match results::check_stale(
                &m,
                num(&o, "now")?,
                hours * 3600,
                o.get("sha").map(String::as_str),
            ) {
                Ok(s) => println!("{s}"),
                Err(e) => return Err(Fail::Check(vec![e])),
            }
        }
        _ => return Err(format!("unknown command {cmd:?}").into()),
    }
    Ok(())
}

const USAGE: &str = "usage: rinzler (run | scoreboard | diff | marker | check-stale) [--opt value ...]\n\
see the header of crates/rinzler/src/main.rs";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(cmd, rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Usage(m)) => {
            eprintln!("rinzler {cmd}: {m}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Check(errs)) => {
            for e in &errs {
                println!("::error title=rinzler {cmd}::{}", util::truncate(e, 600));
            }
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_parse_strictly() {
        let o = opts(&v(&["--a", "1"]), &["a"]).unwrap();
        assert_eq!(get(&o, "a"), Ok("1"));
        assert!(opts(&v(&["--b", "1"]), &["a"]).is_err());
        assert!(opts(&v(&["--a"]), &["a"]).is_err());
        assert!(opts(&v(&["--a", "1", "--a", "2"]), &["a"]).is_err());
        assert!(opts(&v(&["x"]), &["a"]).is_err());
    }

    #[test]
    fn unknown_command_is_usage() {
        assert!(matches!(run("nope", &[]), Err(Fail::Usage(_))));
    }

    #[test]
    fn marker_and_staleness_round_trip() {
        let d = std::env::temp_dir().join(format!("rinzler-marker-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let res = d.join("r.jsonl");
        std::fs::write(&res, "").unwrap();
        let out = d.join("m.json");
        let sha = "a".repeat(40);
        let made = run(
            "marker",
            &v(&[
                "--results",
                res.to_str().unwrap(),
                "--sha",
                &sha,
                "--run-id",
                "7",
                "--run-attempt",
                "1",
                "--event",
                "schedule",
                "--ref",
                "refs/heads/main",
                "--now",
                "1000",
                "--zoo-diff-ok",
                "true",
                "--scoreboard-ok",
                "true",
                "--out",
                out.to_str().unwrap(),
            ]),
        );
        assert!(made.is_ok());
        // Empty results: the marker exists but says not ok, so the staleness check fails.
        let r = run(
            "check-stale",
            &v(&[
                "--marker",
                out.to_str().unwrap(),
                "--now",
                "1100",
                "--max-age-hours",
                "36",
            ]),
        );
        assert!(matches!(r, Err(Fail::Check(_))));
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rinzler-main-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn s(p: &Path) -> String {
        p.to_str().unwrap().to_string()
    }

    fn result_line(id: &str, status: &str) -> String {
        format!(
            "{{\"id\":\"{id}\",\"class\":\"canary\",\"expected\":\"guard-check\",\"status\":\"{status}\",\"checks\":{{}},\"detail\":\"d\"}}\n"
        )
    }

    fn check_errors(r: Result<(), Fail>) -> Vec<String> {
        match r {
            Err(Fail::Check(e)) => e,
            Err(Fail::Usage(e)) => panic!("usage error: {e}"),
            Ok(()) => panic!("expected a check failure"),
        }
    }

    fn ok(r: Result<(), Fail>) {
        match r {
            Ok(()) => {}
            Err(Fail::Usage(e)) => panic!("usage error: {e}"),
            Err(Fail::Check(e)) => panic!("check failure: {e:?}"),
        }
    }

    fn usage_error(r: Result<(), Fail>) -> String {
        match r {
            Err(Fail::Usage(e)) => e,
            Err(Fail::Check(e)) => panic!("check failure: {e:?}"),
            Ok(()) => panic!("expected a usage error"),
        }
    }

    /// A one-entry zoo that validates.
    fn tiny_zoo(dir: &Path, ids: &[&str]) {
        std::fs::create_dir_all(dir.join("setup")).unwrap();
        for id in ids {
            let e = dir.join("entries").join(id);
            std::fs::create_dir_all(&e).unwrap();
            std::fs::write(
                e.join("meta.toml"),
                format!(
                    "id = \"{id}\"\nclass = \"canary\"\nexpected = \"privacy-scan\"\nexpect_message = \"canary\"\nwhy = \"w\"\n"
                ),
            )
            .unwrap();
            std::fs::write(e.join("patch.diff"), "diff --git a/x b/x\n").unwrap();
        }
    }

    #[test]
    fn flag_parses_true_and_false_only() {
        let o = opts(
            &v(&["--a", "true", "--b", "false", "--c", "yes"]),
            &["a", "b", "c"],
        )
        .unwrap();
        assert_eq!(flag(&o, "a"), Ok(true));
        assert_eq!(flag(&o, "b"), Ok(false));
        assert_eq!(
            flag(&o, "c"),
            Err("--c: want true or false, got \"yes\"".to_string())
        );
        assert_eq!(flag(&o, "d"), Err("missing --d".to_string()));
    }

    #[test]
    fn num_parses_or_names_the_option() {
        let o = opts(&v(&["--n", "42", "--m", "x"]), &["n", "m"]).unwrap();
        assert_eq!(num::<i64>(&o, "n"), Ok(42));
        assert_eq!(num::<i64>(&o, "m"), Err("--m: not a number".to_string()));
    }

    #[test]
    fn abs_makes_paths_absolute() {
        let a = abs("some/rel/path").unwrap();
        assert!(a.is_absolute());
        assert!(a.ends_with("some/rel/path"));
        assert_eq!(abs("/already/abs").unwrap(), PathBuf::from("/already/abs"));
    }

    #[test]
    fn now_is_the_current_unix_time() {
        let t = now();
        // After 2023-11 and before 2100.
        assert!(t > 1_700_000_000, "{t}");
        assert!(t < 4_102_444_800, "{t}");
    }

    #[test]
    fn read_and_write_round_trip() {
        let d = scratch("rw");
        let f = s(&d.join("f.txt"));
        write(&f, "hello").unwrap();
        assert_eq!(read(&f).unwrap(), "hello");
        let e = read(&s(&d.join("missing"))).unwrap_err();
        assert!(e.contains("missing"), "{e}");
        let e = write(&s(&d.join("no/such/dir/f")), "x").unwrap_err();
        assert!(e.contains("no/such/dir/f"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scoreboard_passes_when_everything_is_caught() {
        let d = scratch("sb-ok");
        let res = d.join("r.jsonl");
        std::fs::write(
            &res,
            result_line("a", "caught") + &result_line("b", "caught"),
        )
        .unwrap();
        assert!(run("scoreboard", &v(&["--results", &s(&res)])).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scoreboard_fails_closed_on_an_escape() {
        let d = scratch("sb-bad");
        let res = d.join("r.jsonl");
        std::fs::write(
            &res,
            result_line("a", "caught") + &result_line("b", "escaped"),
        )
        .unwrap();
        let e = check_errors(run("scoreboard", &v(&["--results", &s(&res)])));
        assert_eq!(e.len(), 1);
        assert!(e[0].starts_with("R7 GRID BUG: zoo entry `b`"), "{e:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scoreboard_with_a_zoo_names_the_entries_without_a_result() {
        let d = scratch("sb-zoo");
        let res = d.join("r.jsonl");
        std::fs::write(&res, result_line("a", "caught")).unwrap();
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a", "b"]);
        let e = check_errors(run(
            "scoreboard",
            &v(&["--results", &s(&res), "--zoo", &s(&zoo)]),
        ));
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("zoo entry `b` has no result"), "{e:?}");
        // With a result for both, the same zoo passes.
        std::fs::write(
            &res,
            result_line("a", "caught") + &result_line("b", "caught"),
        )
        .unwrap();
        assert!(
            run(
                "scoreboard",
                &v(&["--results", &s(&res), "--zoo", &s(&zoo)])
            )
            .is_ok()
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scoreboard_needs_readable_results() {
        let d = scratch("sb-missing");
        let e = usage_error(run("scoreboard", &v(&["--results", &s(&d.join("none"))])));
        assert!(e.contains("none"), "{e}");
        let e = usage_error(run("scoreboard", &[]));
        assert_eq!(e, "missing --results");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn diff_command_passes_equal_and_blocks_a_weaker_pr() {
        let d = scratch("diff");
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a"]);
        let main = d.join("main.jsonl");
        let ok = d.join("ok.jsonl");
        let weak = d.join("weak.jsonl");
        std::fs::write(&main, result_line("a", "caught")).unwrap();
        std::fs::write(&ok, result_line("a", "caught")).unwrap();
        std::fs::write(&weak, result_line("a", "escaped")).unwrap();
        let args = |pr: &Path| v(&["--main", &s(&main), "--pr", &s(pr), "--zoo", &s(&zoo)]);
        assert!(run("diff", &args(&ok)).is_ok());
        let e = check_errors(run("diff", &args(&weak)));
        assert!(e[0].contains("the PR weakens the gate"), "{e:?}");
        // The zoo is required.
        let e = usage_error(run("diff", &v(&["--main", &s(&main), "--pr", &s(&ok)])));
        assert_eq!(e, "missing --zoo");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn diff_command_fails_closed_on_partial_or_foreign_results() {
        let d = scratch("diff-complete");
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a", "b"]);
        let both = d.join("both.jsonl");
        let short = d.join("short.jsonl");
        let extra = d.join("extra.jsonl");
        let dup = d.join("dup.jsonl");
        let a = result_line("a", "caught");
        let b = result_line("b", "caught");
        std::fs::write(&both, a.clone() + &b).unwrap();
        std::fs::write(&short, a.clone()).unwrap();
        std::fs::write(&extra, a.clone() + &b + &result_line("z", "caught")).unwrap();
        std::fs::write(&dup, a.clone() + &a).unwrap();
        let run_diff = |m: &Path, p: &Path| {
            run(
                "diff",
                &v(&["--main", &s(m), "--pr", &s(p), "--zoo", &s(&zoo)]),
            )
        };
        ok(run_diff(&both, &both));
        // A short main side must not read as "none lost".
        let e = check_errors(run_diff(&short, &both));
        assert_eq!(
            e,
            vec![
                "main judge: the results have no entry `b` of the zoo; zoo-diff fails closed"
                    .to_string()
            ]
        );
        let e = check_errors(run_diff(&both, &short));
        assert_eq!(
            e,
            vec![
                "PR judge: the results have no entry `b` of the zoo; zoo-diff fails closed"
                    .to_string()
            ]
        );
        let e = check_errors(run_diff(&both, &extra));
        assert_eq!(
            e,
            vec!["PR judge: the results hold entry `z`, which the zoo does not have; zoo-diff fails closed".to_string()]
        );
        // Duplicates are refused when the results are read.
        let e = usage_error(run_diff(&dup, &both));
        assert_eq!(e, "results: duplicate entry a");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scoreboard_with_a_zoo_refuses_an_entry_the_zoo_lacks() {
        let d = scratch("sb-foreign");
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a"]);
        let res = d.join("r.jsonl");
        std::fs::write(
            &res,
            result_line("a", "caught") + &result_line("z", "caught"),
        )
        .unwrap();
        let e = check_errors(run(
            "scoreboard",
            &v(&["--results", &s(&res), "--zoo", &s(&zoo)]),
        ));
        assert_eq!(
            e,
            vec!["R7 RUNNER ERROR: results hold entry `z`, which the zoo does not have; failing closed".to_string()]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn run_command_needs_both_gate_binaries() {
        let d = scratch("run-bins");
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a"]);
        let bins = d.join("bin");
        std::fs::create_dir_all(&bins).unwrap();
        let args = |only: &str| {
            v(&[
                "--repo",
                &s(&d),
                "--zoo",
                &s(&zoo),
                "--bin-dir",
                &s(&bins),
                "--work",
                &s(&d.join("work")),
                "--out",
                &s(&d.join("out.jsonl")),
                "--only",
                only,
                "--isolation",
                "sweep",
            ])
        };
        let e = usage_error(run("run", &args("none")));
        assert!(e.ends_with("/xtask is missing"), "{e}");
        std::fs::write(bins.join("xtask"), "").unwrap();
        let e = usage_error(run("run", &args("none")));
        assert!(e.ends_with("/privacy-gate is missing"), "{e}");
        std::fs::write(bins.join("privacy-gate"), "").unwrap();
        // Both present: the run goes on and selects nothing.
        let e = usage_error(run("run", &args("none")));
        assert_eq!(e, "no zoo entries selected");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn run_command_needs_an_isolation_mode() {
        let d = scratch("run-iso");
        let zoo = d.join("zoo");
        tiny_zoo(&zoo, &["a"]);
        let base = v(&[
            "--repo",
            &s(&d),
            "--zoo",
            &s(&zoo),
            "--bin-dir",
            &s(&d),
            "--work",
            &s(&d.join("work")),
            "--out",
            &s(&d.join("out.jsonl")),
        ]);
        let e = usage_error(run("run", &base));
        assert_eq!(e, "missing --isolation");
        let mut bad = base.clone();
        bad.extend(v(&["--isolation", "uid"]));
        let e = usage_error(run("run", &bad));
        assert_eq!(e, "--isolation: want sweep or cgroup:/DIR, got \"uid\"");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn run_command_checks_its_options() {
        let e = usage_error(run("run", &[]));
        assert_eq!(e, "missing --zoo");
        let e = usage_error(run("run", &v(&["--bogus", "x"])));
        assert_eq!(e, "unknown option --bogus");
    }

    #[test]
    fn marker_records_the_inputs_and_the_verdict() {
        let d = scratch("marker");
        let res = d.join("r.jsonl");
        std::fs::write(&res, result_line("a", "caught")).unwrap();
        let out = d.join("m.json");
        let sha = "b".repeat(40);
        let mk = |ok_diff: &str, ok_board: &str, sha: &str| {
            run(
                "marker",
                &v(&[
                    "--results",
                    &s(&res),
                    "--sha",
                    sha,
                    "--run-id",
                    "7",
                    "--run-attempt",
                    "1",
                    "--event",
                    "schedule",
                    "--ref",
                    "refs/heads/main",
                    "--now",
                    "1000",
                    "--zoo-diff-ok",
                    ok_diff,
                    "--scoreboard-ok",
                    ok_board,
                    "--out",
                    &s(&out),
                ]),
            )
        };
        ok(mk("true", "true", &sha));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert_eq!(m.sha, sha);
        assert_eq!(m.run_id, 7);
        assert_eq!(m.event, "schedule");
        assert_eq!((m.run_attempt, m.git_ref.as_str()), (1, "refs/heads/main"));
        assert_eq!(m.finished_at, 1000);
        assert_eq!(m.format, results::MARKER_FORMAT);
        assert!(m.ok && m.zoo_diff_ok);
        assert_eq!((m.score.entries, m.score.caught), (1, 1));
        // Each of the three inputs can turn ok off on its own.
        ok(mk("false", "true", &sha));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert!(!m.ok && !m.zoo_diff_ok);
        ok(mk("true", "false", &sha));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert!(!m.ok && m.zoo_diff_ok);
        // Without --scoreboard-ok the scoreboard is not part of the marker.
        let mut a = v(&[
            "--results",
            &s(&res),
            "--sha",
            &sha,
            "--run-id",
            "7",
            "--event",
            "push",
            "--now",
            "1000",
            "--zoo-diff-ok",
            "true",
            "--run-attempt",
            "1",
            "--ref",
            "refs/heads/main",
            "--out",
            &s(&out),
        ]);
        ok(run("marker", &a));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert!(m.ok && m.zoo_diff_ok);
        a[11] = "false".into();
        ok(run("marker", &a));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert!(!m.ok);
        // A malformed value is still refused.
        a.extend(v(&["--scoreboard-ok", "maybe"]));
        let e = usage_error(run("marker", &a));
        assert_eq!(e, "--scoreboard-ok: want true or false, got \"maybe\"");
        // A short sha is a usage error and writes nothing new.
        let e = usage_error(mk("true", "true", "abc"));
        assert_eq!(e, "--sha: want a full commit id");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn marker_without_results_is_not_ok_and_has_a_zero_score() {
        let d = scratch("marker-nores");
        let out = d.join("m.json");
        ok(run(
            "marker",
            &v(&[
                "--results",
                &s(&d.join("absent.jsonl")),
                "--sha",
                &"c".repeat(40),
                "--run-id",
                "1",
                "--run-attempt",
                "3",
                "--event",
                "push",
                "--ref",
                "refs/tags/main",
                "--now",
                "5",
                "--zoo-diff-ok",
                "true",
                "--scoreboard-ok",
                "true",
                "--out",
                &s(&out),
            ]),
        ));
        let m: results::Marker = serde_json::from_str(&read(&s(&out)).unwrap()).unwrap();
        assert!(!m.ok);
        assert_eq!(m.score, results::Score::default());
        // The ref and attempt are recorded as given (the judge refuses them).
        assert_eq!((m.run_attempt, m.git_ref.as_str()), (3, "refs/tags/main"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn marker_file(d: &Path, ok: bool, finished_at: i64) -> String {
        let m = results::Marker {
            format: results::MARKER_FORMAT.into(),
            sha: "d".repeat(40),
            run_id: 1,
            run_attempt: 1,
            event: "schedule".into(),
            git_ref: "refs/heads/main".into(),
            finished_at,
            score: results::Score::default(),
            zoo_diff_ok: ok,
            ok,
        };
        let f = d.join("marker.json");
        std::fs::write(&f, serde_json::to_string(&m).unwrap()).unwrap();
        s(&f)
    }

    #[test]
    fn check_stale_converts_hours_to_seconds() {
        let d = scratch("stale");
        let f = marker_file(&d, true, 1_000_000);
        let args =
            |now: &str, hours: &str| v(&["--marker", &f, "--now", now, "--max-age-hours", hours]);
        // Age 5000 s: fresh within 2 h (7200 s), stale within 1 h (3600 s).
        assert!(run("check-stale", &args("1005000", "2")).is_ok());
        let e = check_errors(run("check-stale", &args("1005000", "1")));
        assert!(e[0].contains("stale"), "{e:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn check_stale_pins_the_sha_when_asked() {
        let d = scratch("stale-sha");
        let f = marker_file(&d, true, 1_000_000);
        let sha = "d".repeat(40);
        let base = ["--marker", &f, "--now", "1000100", "--max-age-hours", "36"];
        let mut a = v(&base);
        a.extend(v(&["--sha", &sha]));
        assert!(run("check-stale", &a).is_ok());
        let mut a = v(&base);
        a.extend(v(&["--sha", &"e".repeat(40)]));
        let e = check_errors(run("check-stale", &a));
        assert!(e[0].contains("was for"), "{e:?}");
        let mut a = v(&base);
        a[0] = "--marker".into();
        let f2 = marker_file(&d, false, 1_000_000);
        a[1] = f2;
        let e = check_errors(run("check-stale", &a));
        assert_eq!(e, vec!["last RINZLER run did not pass".to_string()]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn check_stale_rejects_a_broken_marker_file() {
        let d = scratch("stale-bad");
        let f = d.join("m.json");
        std::fs::write(&f, "{").unwrap();
        let e = usage_error(run(
            "check-stale",
            &v(&["--marker", &s(&f), "--now", "1", "--max-age-hours", "1"]),
        ));
        assert!(e.starts_with("marker: "), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

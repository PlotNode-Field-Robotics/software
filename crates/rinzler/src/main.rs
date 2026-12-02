//! RINZLER: the gate attacks itself (issue #60).
//!
//! ```text
//! rinzler run --repo DIR --zoo DIR --bin-dir DIR --work DIR --out RESULTS.jsonl
//!             [--target-dir DIR] [--scoreboard FILE.md] [--only id,id]
//! rinzler scoreboard --results RESULTS.jsonl [--zoo DIR]
//! rinzler diff --main MAIN.jsonl --pr PR.jsonl
//! rinzler marker --results RESULTS.jsonl --sha SHA --run-id N --event NAME
//!                --now UNIX --zoo-diff-ok true|false --scoreboard-ok true|false --out FILE
//! rinzler check-stale --marker FILE --now UNIX --max-age-hours N [--sha SHA]
//! ```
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
                ],
            )?;
            let zoo = zoo::load(Path::new(get(&o, "zoo")?))?;
            let work = abs(get(&o, "work")?)?;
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
            };
            for b in ["xtask", "privacy-gate"] {
                if !cfg.bin_dir.join(b).is_file() {
                    return Err(format!("{}/{b} is missing", cfg.bin_dir.display()).into());
                }
            }
            let only: Option<Vec<String>> = o
                .get("only")
                .map(|s| s.split(',').map(str::to_string).collect());
            let rs = runner::run_all(&cfg, &zoo, only.as_deref());
            if rs.is_empty() {
                return Err("no zoo entries selected".to_string().into());
            }
            write(get(&o, "out")?, &results::to_jsonl(&rs))?;
            let board = results::scoreboard(&rs);
            if let Some(f) = o.get("scoreboard") {
                write(f, &board)?;
            }
            println!("{board}");
        }
        "scoreboard" => {
            let o = opts(raw, &["results", "zoo"])?;
            let rs = results::parse_jsonl(&read(get(&o, "results")?)?)?;
            println!("{}", results::scoreboard(&rs));
            let mut fails = results::r7_failures(&rs);
            if let Some(z) = o.get("zoo") {
                let zoo = zoo::load(Path::new(z))?;
                for e in &zoo.entries {
                    if !rs.iter().any(|r| r.id == e.meta.id) {
                        fails.push(format!(
                            "R7 RUNNER ERROR: zoo entry `{}` has no result; failing closed",
                            e.meta.id
                        ));
                    }
                }
            }
            if !fails.is_empty() {
                return Err(Fail::Check(fails));
            }
            let s = results::score(&rs);
            println!(
                "rinzler: all {} entries caught, {} controls ok",
                s.caught, s.controls_ok
            );
        }
        "diff" => {
            let o = opts(raw, &["main", "pr"])?;
            let m = results::parse_jsonl(&read(get(&o, "main")?)?)?;
            let p = results::parse_jsonl(&read(get(&o, "pr")?)?)?;
            match results::zoo_diff(&m, &p) {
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
                    "event",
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
            let board_ok = flag(&o, "scoreboard-ok")?;
            let m = results::Marker {
                format: results::MARKER_FORMAT.into(),
                sha: sha.into(),
                run_id: num(&o, "run-id")?,
                event: get(&o, "event")?.into(),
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
                "--event",
                "schedule",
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
}

//! Command line: `scan --diff <range> | --tree` and `meta --commits <range> | --text -`.

use crate::allow::Config;
use crate::matchers::{CANARY_FILE, Matchers};
use crate::report;
use crate::scan::Scanner;
use std::io::{Read, Write};
use std::path::PathBuf;

const USAGE: &str = "usage: privacy-gate scan (--diff <base>..<head> | --tree) [opts]\n       \
privacy-gate meta (--commits <range> | --text -) [opts]\n\
opts: --json  --repo <dir>  --private-ids <file>\n\
exit: 0 clean, 1 findings, 2 usage or config error\n";

enum Mode {
    Diff(String),
    Tree,
    Commits(String),
    Text,
}

struct Opts {
    mode: Mode,
    json: bool,
    repo: PathBuf,
    private_ids: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let (cmd, rest) = args.split_first().ok_or("missing subcommand")?;
    let (mut mode, mut json, mut repo, mut ids) = (None, false, PathBuf::from("."), None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = |what: &str| it.next().cloned().ok_or(format!("{a} needs {what}"));
        match (cmd.as_str(), a.as_str()) {
            ("scan", "--diff") => mode = Some(Mode::Diff(val("a range")?)),
            ("scan", "--tree") => mode = Some(Mode::Tree),
            ("meta", "--commits") => mode = Some(Mode::Commits(val("a range")?)),
            ("meta", "--text") => {
                if val("`-`")? != "-" {
                    return Err("--text only accepts `-` (stdin)".into());
                }
                mode = Some(Mode::Text);
            }
            (_, "--json") => json = true,
            (_, "--repo") => repo = PathBuf::from(val("a directory")?),
            (_, "--private-ids") => ids = Some(PathBuf::from(val("a file")?)),
            _ => return Err(format!("unknown argument for `{cmd}`: {a}")),
        }
    }
    if cmd != "scan" && cmd != "meta" {
        return Err(format!("unknown subcommand: {cmd}"));
    }
    Ok(Opts {
        mode: mode.ok_or("missing mode")?,
        json,
        repo,
        private_ids: ids,
    })
}

/// Returns the process exit code.
pub fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            let _ = write!(err, "privacy-gate: {e}\n{USAGE}");
            return 2;
        }
    };
    match execute(&o, stdin) {
        Ok(findings) => {
            let s = if o.json {
                report::json(&findings)
            } else {
                report::human(&findings)
            };
            let _ = out.write_all(s.as_bytes());
            i32::from(!findings.is_empty())
        }
        Err(e) => {
            let _ = writeln!(err, "privacy-gate: error: {e}");
            2
        }
    }
}

fn execute(o: &Opts, stdin: &mut dyn Read) -> Result<Vec<crate::Finding>, String> {
    let dir = o.repo.join("privacy");
    let cfg = Config::load(&dir)?;
    let matchers = Matchers::load(&o.repo.join(CANARY_FILE), o.private_ids.as_deref())?;
    if matches!(o.mode, Mode::Commits(_)) && cfg.identities.is_empty() {
        return Err("privacy/identities.txt is missing or empty".into());
    }
    let mut s = Scanner::new(cfg, matchers);
    let whole_tree = matches!(o.mode, Mode::Tree);
    match &o.mode {
        Mode::Tree => s.scan_tree(&o.repo)?,
        Mode::Diff(r) => s.scan_diff(&o.repo, r)?,
        Mode::Commits(r) => s.scan_commits(&o.repo, r)?,
        Mode::Text => {
            let mut buf = Vec::new();
            stdin
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read stdin: {e}"))?;
            s.scan_stdin_text(&String::from_utf8_lossy(&buf));
        }
    }
    Ok(s.finish(whole_tree))
}

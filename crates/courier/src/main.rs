//! `courier run [--dry-run]` | `courier verify-log` | `courier help`.
//! Exit: 0 clean, 1 something blocked, 2 an error or a failed request.

use courier::env::{REEXEC_MARK, clean_env, home_from, is_clean};
use courier::github::GhApi;
use courier::identity::{self, COURIER_HOME, COURIER_USER};
use courier::layout::Layout;
use courier::run::{Ctx, run};
use courier::{PRIVATE_IDS_SUBPATH, Settings, log, util};
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};

const USAGE: &str = "usage: courier run [--dry-run]   publish (or, with --dry-run, only check) every request in the inbox\n       \
courier verify-log           check published.log's hash chain and its anchor\n       \
courier help\n\
run only as the user `courier` (launchd; tools/courier/README.md)\n\
inbox: /Users/Shared/grid-courier/inbox (<id>.bundle, then <id>.toml); results: status.txt next to it\n\
exit: 0 clean, 1 something blocked, 2 an error or a failed request\n";

fn main() -> ExitCode {
    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let marked = args.first().is_some_and(|a| a == REEXEC_MARK);
    if marked {
        args.remove(0);
    }
    let home = match home_from(std::env::var_os("HOME")) {
        Ok(h) => h,
        Err(e) => return fail(&e),
    };
    // Re-run with exactly the clean environment (see `courier::env`).
    let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    if !is_clean(&vars, &home) {
        if marked {
            return fail("the environment is still not clean after re-exec");
        }
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => return fail(&format!("cannot find this executable: {e}")),
        };
        // Run and wait, not `exec`: no early exit in the tree (escape-hatch
        // rule, D-099). The child gets exactly the clean environment; this
        // process only waits and passes its exit code on (a signal: 2).
        return match Command::new(exe)
            .arg(REEXEC_MARK)
            .args(&args)
            .env_clear()
            .envs(clean_env(&home))
            .status()
        {
            Ok(st) => ExitCode::from(st.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(2)),
            Err(err) => fail(&format!("cannot re-run with a clean environment: {err}")),
        };
    }
    let args: Option<Vec<String>> = args.into_iter().map(|a| a.into_string().ok()).collect();
    let Some(args) = args else {
        return fail("arguments must be UTF-8");
    };
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = std::io::stdout();
    ExitCode::from(cli(&argv, &home, &mut out))
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("courier: {}", util::clean(msg, 500));
    ExitCode::from(2)
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Run { dry_run: bool },
    VerifyLog,
    Help,
    Usage,
}

fn parse(argv: &[&str]) -> Cmd {
    match argv {
        ["run"] => Cmd::Run { dry_run: false },
        ["run", "--dry-run"] => Cmd::Run { dry_run: true },
        ["verify-log"] => Cmd::VerifyLog,
        ["help"] | ["--help"] | ["-h"] => Cmd::Help,
        _ => Cmd::Usage,
    }
}

fn cli(argv: &[&str], home: &Path, out: &mut dyn Write) -> u8 {
    let layout = Layout::production(home);
    match parse(argv) {
        Cmd::Run { dry_run } => {
            let who = identity::check_home_is(home, Path::new(COURIER_HOME))
                .and_then(|()| identity::check(Path::new(identity::ID), COURIER_USER, home));
            if let Err(e) = who {
                eprintln!("courier: {}", util::clean(&e, 500));
                return 2;
            }
            let settings = Settings::production(home);
            let ids = home.join(PRIVATE_IDS_SUBPATH);
            let chflags = Path::new(log::CHFLAGS);
            let ctx = Ctx {
                settings: &settings,
                layout: &layout,
                private_ids: &ids,
                dry_run,
                now: util::now_secs(),
                chflags: chflags.exists().then_some(chflags),
            };
            let mut api = GhApi::new(home);
            match run(&ctx, &mut api, out) {
                Ok(s) => {
                    let _ = writeln!(
                        out,
                        "courier: {} published, {} blocked, {} failed, {} clean in dry run",
                        s.published, s.blocked, s.failed, s.would_publish
                    );
                    s.exit_code()
                }
                Err(e) => {
                    eprintln!("courier: {}", util::clean(&e, 500));
                    2
                }
            }
        }
        Cmd::VerifyLog => match log::verify(&layout.log()) {
            Ok(h) => {
                let _ = writeln!(out, "published.log: {} line(s), head {}", h.lines, h.hash);
                0
            }
            Err(e) => {
                eprintln!("courier: {}", util::clean(&e, 500));
                2
            }
        },
        Cmd::Help => {
            let _ = out.write_all(USAGE.as_bytes());
            0
        }
        Cmd::Usage => {
            eprint!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_read_exactly() {
        assert_eq!(parse(&["run"]), Cmd::Run { dry_run: false });
        assert_eq!(parse(&["run", "--dry-run"]), Cmd::Run { dry_run: true });
        assert_eq!(parse(&["verify-log"]), Cmd::VerifyLog);
        for h in ["help", "--help", "-h"] {
            assert_eq!(parse(&[h]), Cmd::Help);
        }
        for bad in [
            &[][..],
            &["run", "--dry"],
            &["run", "--dry-run", "x"],
            &["--dry-run", "run"],
            &["verify-log", "--dry-run"],
            &["RUN"],
        ] {
            assert_eq!(parse(bad), Cmd::Usage, "{bad:?}");
        }
    }
}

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
use std::os::unix::process::CommandExt;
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
        let err = Command::new(exe)
            .arg(REEXEC_MARK)
            .args(&args)
            .env_clear()
            .envs(clean_env(&home))
            .exec();
        return fail(&format!("cannot re-exec with a clean environment: {err}"));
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

fn cli(argv: &[&str], home: &Path, out: &mut dyn Write) -> u8 {
    let layout = Layout::production(home);
    match argv {
        ["run"] | ["run", "--dry-run"] => {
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
                dry_run: argv.get(1) == Some(&"--dry-run"),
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
        ["verify-log"] => match log::verify(&layout.log()) {
            Ok(h) => {
                let _ = writeln!(out, "published.log: {} line(s), head {}", h.lines, h.hash);
                0
            }
            Err(e) => {
                eprintln!("courier: {}", util::clean(&e, 500));
                2
            }
        },
        ["help"] | ["--help"] | ["-h"] => {
            let _ = out.write_all(USAGE.as_bytes());
            0
        }
        _ => {
            eprint!("{USAGE}");
            2
        }
    }
}

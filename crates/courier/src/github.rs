//! GitHub REST through the bot's `gh` login. The courier never sees a token:
//! `gh` reads its own config directory (`GH_CONFIG_DIR`) and talks to GitHub.
//! Bodies go to `gh api --input -` on stdin, never on the command line.

use crate::Settings;
use crate::request::{check_base, check_branch};
use crate::util::clean;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One REST call. `body` None means no request body.
pub trait Api {
    /// Checks before the first write in a run (binary, login files).
    fn preflight(&mut self) -> Result<(), String>;
    fn call(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String>;
}

/// The real client: the root-owned `gh` with the bot's config directory.
pub struct GhApi {
    pub gh: PathBuf,
    pub home: PathBuf,
    pub config_dir: PathBuf,
}

impl GhApi {
    pub fn new(home: &Path) -> GhApi {
        GhApi {
            gh: PathBuf::from(crate::GH),
            home: home.to_path_buf(),
            config_dir: home.join(crate::GH_CONFIG_SUBDIR),
        }
    }

    /// The `gh api` command for one call (pure; tested).
    pub fn command(&self, method: &str, path: &str, with_body: bool) -> Result<Command, String> {
        check_method(method)?;
        check_api_path(path)?;
        let mut c = Command::new(&self.gh);
        c.env_clear()
            .envs(crate::env::CHILD_ENV)
            .env("HOME", &self.home)
            .env("GH_CONFIG_DIR", &self.config_dir)
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("GH_NO_EXTENSION_UPDATE_NOTIFIER", "1")
            .env("GH_SPINNER_DISABLED", "1")
            .env("NO_COLOR", "1")
            .current_dir("/")
            .args(["api", "--method", method])
            .args(["-H", "Accept: application/vnd.github+json"])
            .args(["-H", "X-GitHub-Api-Version: 2022-11-28"]);
        if with_body {
            c.args(["--input", "-"]);
        }
        c.arg(path);
        Ok(c)
    }
}

impl Api for GhApi {
    fn preflight(&mut self) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        check_trusted_binary(&self.gh, 0)?;
        // The courier user owns its home (checked at start-up, C-2).
        let uid = std::fs::metadata(&self.home)
            .map_err(|e| format!("HOME: {e}"))?
            .uid();
        check_login_dir(&self.config_dir, uid)
    }

    fn call(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        use std::io::Write;
        let mut c = self.command(method, path, body.is_some())?;
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child =
            crate::util::retry_busy(|| c.spawn()).map_err(|e| format!("cannot run gh: {e}"))?;
        let input = body.map(Value::to_string).unwrap_or_default();
        let mut stdin = child.stdin.take().ok_or("gh: no stdin")?;
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child.wait_with_output().map_err(|e| format!("gh: {e}"))?;
        let wrote = writer
            .join()
            .map_err(|_| "gh: writer panicked".to_string())?;
        if !out.status.success() {
            return Err(format!(
                "gh api {method} failed: {}",
                clean(String::from_utf8_lossy(&out.stderr).trim(), 300)
            ));
        }
        wrote.map_err(|e| format!("gh: cannot write the request body: {e}"))?;
        parse_response(&out.stdout)
    }
}

/// gh prints nothing for 204 No Content.
pub fn parse_response(b: &[u8]) -> Result<Value, String> {
    if b.iter().all(u8::is_ascii_whitespace) {
        return Ok(Value::Null);
    }
    serde_json::from_slice(b).map_err(|_| "gh returned something that is not JSON".to_string())
}

pub fn check_method(m: &str) -> Result<(), String> {
    if ["GET", "POST", "PATCH"].contains(&m) {
        Ok(())
    } else {
        Err("only GET, POST and PATCH are used".into())
    }
}

/// API paths the courier builds: `user`, or `repos/<o>/<r>/...` with a small
/// character set (no `{placeholders}` gh would expand, no spaces, no `..`).
pub fn check_api_path(p: &str) -> Result<(), String> {
    let ok_chars = p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-?=&:".contains(&b));
    if !ok_chars || p.contains("..") || p.starts_with('/') {
        return Err("unexpected API path".into());
    }
    if p == "user" || p.starts_with("repos/") {
        Ok(())
    } else {
        Err("unexpected API path".into())
    }
}

/// The `gh` binary must be owned by `want_uid` (root) and neither it nor its
/// folder writable by anyone else: otherwise any process running as Joshua
/// (an agent included) could swap it.
pub fn check_trusted_binary(p: &Path, want_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = p.parent().ok_or("gh path has no folder")?;
    for (what, path) in [("gh", p), ("gh's folder", dir)] {
        let md = std::fs::symlink_metadata(path)
            .map_err(|e| format!("{what} {}: {e}", path.display()))?;
        if md.file_type().is_symlink() {
            return Err(format!("{what} {} is a symlink", path.display()));
        }
        // Mode first: a binary anyone can write is refused whoever owns it.
        if md.permissions().mode() & 0o022 != 0 {
            return Err(format!(
                "{what} {} is writable by group or others",
                path.display()
            ));
        }
        if md.uid() != want_uid {
            return Err(format!(
                "{what} {} is not owned by root (install gh from GitHub's signed .pkg)",
                path.display()
            ));
        }
    }
    Ok(())
}

/// The bot's gh config folder: a real folder owned by the courier user
/// (`uid`), 0700, and its login file (if any) the courier's alone, 0600
/// (C-2). Only metadata is read, never the file's content.
pub fn check_login_dir(dir: &Path, uid: u32) -> Result<(), String> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Err(format!(
            "bot gh login folder {} is missing (see tools/courier/README.md: setup)",
            dir.display()
        ));
    }
    crate::layout::check_private_dir(dir, uid, "bot gh login folder")?;
    crate::layout::check_private_if_present(&dir.join("hosts.yml"), uid, "bot gh login file")?;
    Ok(())
}

/// The newest courier log anchor GitHub holds (C-4): from the bot's most
/// recently updated PRs on the upstream repository, the anchor with the
/// highest sequence number. Bodies of PRs by anyone else are ignored.
pub fn remote_anchor(api: &mut dyn Api, s: &Settings) -> Result<Option<(u64, String)>, String> {
    let list = api.call(
        "GET",
        &format!(
            "repos/{}/pulls?state=all&sort=updated&direction=desc&per_page=100",
            s.upstream_repo
        ),
        None,
    )?;
    let items = list.as_array().ok_or("GitHub's PR list is not a list")?;
    Ok(items
        .iter()
        .filter(|p| {
            p["user"]["login"]
                .as_str()
                .is_some_and(|l| l.eq_ignore_ascii_case(&s.bot_login))
                && p["head"]["repo"]["full_name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&s.fork_repo))
        })
        .filter_map(|p| crate::log::parse_trailer(p["body"].as_str()?))
        .max_by_key(|(seq, _)| *seq))
}

/// `gh` must be logged in as the bot before anything is published (else a
/// PR or comment could go out under Joshua's own account).
pub fn ensure_bot(api: &mut dyn Api, login: &str) -> Result<(), String> {
    let v = api.call("GET", "user", None)?;
    match v.get("login").and_then(Value::as_str) {
        Some(l) if l == login => Ok(()),
        Some(_) => {
            Err("gh is logged in as another account, not the bot; refusing to publish".into())
        }
        None => Err("gh did not say which account it is logged in as".into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pr {
    pub number: u64,
    pub url: String,
    pub created: bool,
}

fn pr_from(v: &Value, s: &Settings, created: bool, commit: &str) -> Result<Pr, String> {
    let number = v
        .get("number")
        .and_then(Value::as_u64)
        .ok_or("GitHub's answer has no PR number")?;
    let url = v.get("html_url").and_then(Value::as_str).unwrap_or("");
    let want = format!("https://github.com/{}/pull/{number}", s.upstream_repo);
    if url != want {
        return Err("GitHub's answer names an unexpected PR URL".into());
    }
    // The PR must show exactly the commit that was scanned and pushed.
    if v["head"]["sha"].as_str() != Some(commit) {
        return Err("the PR's head commit is not the scanned commit".into());
    }
    Ok(Pr {
        number,
        url: want,
        created,
    })
}

/// The PR text and target.
pub struct PrText<'a> {
    pub branch: &'a str,
    pub base: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub draft: bool,
}

/// The open PR from `<bot>:<branch>` into the upstream repository: update its
/// title, body and base, or open one. Its head must be `commit`.
pub fn open_or_update_pr(
    api: &mut dyn Api,
    s: &Settings,
    t: &PrText,
    commit: &str,
) -> Result<Pr, String> {
    let PrText {
        branch,
        base,
        title,
        body,
        draft,
    } = *t;
    check_branch(branch)?;
    check_base(base)?;
    let head = format!("{}:{branch}", s.fork_owner());
    let list = api.call(
        "GET",
        &format!(
            "repos/{}/pulls?state=open&per_page=100&head={head}",
            s.upstream_repo
        ),
        None,
    )?;
    let items = list.as_array().ok_or("GitHub's PR list is not a list")?;
    let mine: Vec<&Value> = items
        .iter()
        .filter(|p| {
            let h = &p["head"];
            h["ref"].as_str() == Some(branch)
                && h["repo"]["full_name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(&s.fork_repo))
        })
        .collect();
    match mine.as_slice() {
        [] => {
            let v = api.call(
                "POST",
                &format!("repos/{}/pulls", s.upstream_repo),
                Some(&json!({
                    "title": title,
                    "body": body,
                    "head": head,
                    "base": base,
                    "draft": draft,
                    "maintainer_can_modify": false,
                })),
            )?;
            pr_from(&v, s, true, commit)
        }
        [one] => {
            let n = one["number"]
                .as_u64()
                .ok_or("GitHub's PR list has no number")?;
            let v = api.call(
                "PATCH",
                &format!("repos/{}/pulls/{n}", s.upstream_repo),
                Some(&json!({ "title": title, "body": body, "base": base })),
            )?;
            pr_from(&v, s, false, commit)
        }
        _ => Err("more than one open PR from this fork branch; close the extras first".into()),
    }
}

/// Post a comment on an issue or PR of the upstream repository. Returns the
/// comment id and URL.
pub fn post_comment(
    api: &mut dyn Api,
    s: &Settings,
    issue: u64,
    text: &str,
) -> Result<(u64, String), String> {
    let v = api.call(
        "POST",
        &format!("repos/{}/issues/{issue}/comments", s.upstream_repo),
        Some(&json!({ "body": text })),
    )?;
    let id = v
        .get("id")
        .and_then(Value::as_u64)
        .ok_or("GitHub's answer has no comment id")?;
    let url = v.get("html_url").and_then(Value::as_str).unwrap_or("");
    let ok = [
        format!(
            "https://github.com/{}/issues/{issue}#issuecomment-{id}",
            s.upstream_repo
        ),
        format!(
            "https://github.com/{}/pull/{issue}#issuecomment-{id}",
            s.upstream_repo
        ),
    ];
    if !ok.iter().any(|u| u == url) {
        return Err("GitHub's answer names an unexpected comment URL".into());
    }
    Ok((id, url.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gh_command_is_hermetic_and_takes_bodies_on_stdin() {
        let g = GhApi::new(Path::new("/opt/test-home"));
        assert_eq!(g.gh, Path::new("/usr/local/bin/gh"));
        let c = g.command("POST", "repos/o/r/pulls", true).unwrap();
        assert_eq!(c.get_program(), "/usr/local/bin/gh");
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "api",
                "--method",
                "POST",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "X-GitHub-Api-Version: 2022-11-28",
                "--input",
                "-",
                "repos/o/r/pulls"
            ]
        );
        let envs: Vec<(String, String)> = c
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|v| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();
        let get = |k: &str| envs.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
        assert_eq!(
            get("GH_CONFIG_DIR"),
            Some("/opt/test-home/.config/gh-grid-bot")
        );
        assert_eq!(get("HOME"), Some("/opt/test-home"));
        assert_eq!(get("PATH"), Some("/usr/bin:/bin"));
        assert_eq!(get("GH_PROMPT_DISABLED"), Some("1"));
        assert_eq!(get("GH_TOKEN"), None);
        assert_eq!(get("GITHUB_TOKEN"), None);
        assert_eq!(get("GH_HOST"), None);
        assert_eq!(c.get_current_dir(), Some(Path::new("/")));
        let g2 = g.command("GET", "user", false).unwrap();
        let a2: Vec<String> = g2
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!a2.contains(&"--input".to_string()));
        assert_eq!(a2.last().map(String::as_str), Some("user"));
        assert!(g.command("DELETE", "user", false).is_err());
        assert!(g.command("PUT", "user", false).is_err());
        assert!(g.command("GET", "repos/{owner}/x", false).is_err());
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn call_runs_gh_with_the_body_on_stdin() {
        let d = std::env::temp_dir().join(format!("courier-ghcall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let seen = d.join("seen.txt");
        let ok = script(
            &d,
            "gh-ok",
            &format!(
                "echo \"$@\" > {s}.args\ncat > {s}\necho \"$GH_CONFIG_DIR\" > {s}.env\necho '{{\"number\": 3}}'",
                s = seen.display()
            ),
        );
        let mut g = GhApi::new(&d);
        g.gh = ok;
        let v = g
            .call("POST", "repos/o/r/pulls", Some(&json!({"title": "t"})))
            .unwrap();
        assert_eq!(v, json!({"number": 3}));
        assert_eq!(std::fs::read_to_string(&seen).unwrap(), "{\"title\":\"t\"}");
        let args = std::fs::read_to_string(d.join("seen.txt.args")).unwrap();
        assert!(args.ends_with("--input - repos/o/r/pulls\n"), "{args}");
        assert_eq!(
            std::fs::read_to_string(d.join("seen.txt.env"))
                .unwrap()
                .trim(),
            d.join(".config/gh-grid-bot").display().to_string()
        );
        let v = g.call("GET", "user", None).unwrap();
        assert_eq!(v, json!({"number": 3}));
        g.gh = script(&d, "gh-empty", "cat > /dev/null");
        assert_eq!(g.call("GET", "user", None).unwrap(), Value::Null);
        g.gh = script(&d, "gh-bad", "echo 'HTTP 404: Not Found' >&2\nexit 1");
        let e = g.call("GET", "user", None).unwrap_err();
        assert_eq!(e, "gh api GET failed: HTTP 404: Not Found");
        g.gh = script(&d, "gh-junk", "echo '<html>'");
        assert!(
            g.call("GET", "user", None)
                .unwrap_err()
                .contains("not JSON")
        );
        g.gh = d.join("missing");
        assert!(
            g.call("GET", "user", None)
                .unwrap_err()
                .starts_with("cannot run gh")
        );
        assert!(g.call("DELETE", "user", None).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn preflight_checks_binary_then_login_folder() {
        let d = std::env::temp_dir().join(format!("courier-ghpre-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut g = GhApi::new(&d);
        // A gh anyone can write is refused, whoever owns it.
        g.gh = script(&d, "gh", "exit 0");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&g.gh, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(g.preflight().unwrap_err().contains("writable"));
        // A root-owned system binary passes the binary check; then the login folder counts.
        g.gh = PathBuf::from("/usr/bin/env");
        assert!(g.preflight().unwrap_err().contains("is missing"));
        std::fs::create_dir_all(&g.config_dir).unwrap();
        std::fs::set_permissions(&g.config_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(g.preflight().unwrap_err().contains("chmod 700"));
        std::fs::set_permissions(&g.config_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(g.preflight().is_ok());
        g.home = d.join("no-home");
        assert!(g.preflight().unwrap_err().starts_with("HOME"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn api_paths_and_methods() {
        for ok in [
            "user",
            "repos/o/r/pulls",
            "repos/o/r/pulls?state=open&per_page=100&head=bot:wip/x",
        ] {
            assert!(check_api_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "/user",
            "users/x",
            "repos/o/r/../x",
            "repos/o r",
            "repos/{owner}",
            "graphql",
            "repos/o/r#x",
        ] {
            assert!(check_api_path(bad).is_err(), "{bad}");
        }
        assert!(check_method("GET").is_ok());
        assert!(check_method("POST").is_ok());
        assert!(check_method("PATCH").is_ok());
        assert!(check_method("get").is_err());
        assert!(check_method("DELETE").is_err());
    }

    struct One(Value);
    impl Api for One {
        fn preflight(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn call(&mut self, m: &str, p: &str, _: Option<&Value>) -> Result<Value, String> {
            assert_eq!(m, "GET");
            assert_eq!(
                p,
                "repos/Org-X/software/pulls?state=all&sort=updated&direction=desc&per_page=100"
            );
            Ok(self.0.clone())
        }
    }

    #[test]
    fn the_newest_bot_anchor_is_found() {
        let s = Settings {
            upstream_repo: "Org-X/software".into(),
            upstream_url: "u".into(),
            fork_repo: "bot-x/software".into(),
            fork_url: "f".into(),
            bot_login: "bot-x".into(),
            push_config: vec![],
            push_env: vec![],
        };
        let h = |c: char| c.to_string().repeat(64);
        let pr = |login: &str, fork: &str, seq: u64, c: char| {
            json!({
                "user": { "login": login },
                "head": { "repo": { "full_name": fork } },
                "body": format!("x<!-- courier-log seq={seq} head={} -->", h(c)),
            })
        };
        let list = json!([
            pr("bot-x", "bot-x/software", 4, 'a'),
            pr("Bot-X", "BOT-X/software", 9, 'b'),
            pr("someone", "bot-x/software", 50, 'c'),
            pr("bot-x", "someone/software", 60, 'd'),
            { "user": { "login": "bot-x" }, "head": { "repo": { "full_name": "bot-x/software" } }, "body": null },
            { "user": { "login": "bot-x" }, "head": { "repo": { "full_name": "bot-x/software" } }, "body": "no anchor" },
        ]);
        assert_eq!(
            remote_anchor(&mut One(list), &s).unwrap(),
            Some((9, h('b')))
        );
        assert_eq!(remote_anchor(&mut One(json!([])), &s).unwrap(), None);
        assert!(
            remote_anchor(&mut One(json!({})), &s)
                .unwrap_err()
                .contains("not a list")
        );
    }

    #[test]
    fn responses() {
        assert_eq!(parse_response(b"").unwrap(), Value::Null);
        assert_eq!(parse_response(b" \n").unwrap(), Value::Null);
        assert_eq!(parse_response(b"{\"a\":1}").unwrap(), json!({"a":1}));
        assert!(parse_response(b"<html>").is_err());
    }

    #[test]
    fn binary_trust_checks() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = std::env::temp_dir().join(format!("courier-gh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let gh = d.join("gh");
        std::fs::write(&gh, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = std::fs::metadata(&gh).unwrap().uid();
        assert!(check_trusted_binary(&gh, me).is_ok());
        let e = check_trusted_binary(&gh, me.wrapping_add(1)).unwrap_err();
        assert!(e.contains("not owned by root"), "{e}");
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            check_trusted_binary(&gh, me)
                .unwrap_err()
                .contains("writable")
        );
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(
            check_trusted_binary(&gh, me)
                .unwrap_err()
                .contains("writable")
        );
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            check_trusted_binary(&gh, me)
                .unwrap_err()
                .contains("folder")
        );
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = d.join("gh-link");
        std::os::unix::fs::symlink(&gh, &link).unwrap();
        assert!(
            check_trusted_binary(&link, me)
                .unwrap_err()
                .contains("symlink")
        );
        assert!(check_trusted_binary(&d.join("missing"), me).is_err());

        // Login folder: the courier's own, 0700; hosts.yml 0600 if present.
        let cfg = d.join("cfg");
        assert!(
            check_login_dir(&cfg, me)
                .unwrap_err()
                .contains("is missing")
        );
        std::fs::write(&cfg, b"").unwrap();
        assert!(
            check_login_dir(&cfg, me)
                .unwrap_err()
                .contains("not a directory")
        );
        std::fs::remove_file(&cfg).unwrap();
        std::fs::create_dir(&cfg).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check_login_dir(&cfg, me).is_ok());
        assert!(
            check_login_dir(&cfg, me + 1)
                .unwrap_err()
                .contains("not owned")
        );
        let hosts = cfg.join("hosts.yml");
        std::fs::write(&hosts, b"x").unwrap();
        std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_login_dir(&cfg, me).unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(check_login_dir(&cfg, me).is_err());
        std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_login_dir(&cfg, me).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }
}

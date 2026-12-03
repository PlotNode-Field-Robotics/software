//! Pushing to the bot fork. The refusal list lives here: never `main` (or
//! any protected branch name), never a tag, never any URL but the bot fork,
//! never anything under the upstream organisation.

use crate::Settings;
use crate::git::Git;
use crate::request::check_branch;

/// The push URL must be exactly the bot fork, and must not point into the
/// upstream organisation in any spelling.
pub fn check_push_url(s: &Settings, url: &str) -> Result<(), String> {
    if url == s.upstream_url {
        return Err("refusing to push to the upstream repository".into());
    }
    let low = url.to_ascii_lowercase();
    let org = s.upstream_owner().to_ascii_lowercase();
    if org.is_empty() || low.contains(&format!("/{org}/")) || low.contains(&format!(":{org}/")) {
        return Err("refusing to push to the upstream organisation".into());
    }
    if url != s.fork_url {
        return Err("refusing to push anywhere but the bot fork".into());
    }
    Ok(())
}

/// `refs/heads/<branch>` for a branch the courier may push to.
pub fn dest_ref(branch: &str) -> Result<String, String> {
    check_branch(branch).map_err(|e| format!("branch {e}"))?;
    Ok(format!("refs/heads/{branch}"))
}

/// `git push` arguments: one explicit `<commit>:refs/heads/<branch>`
/// refspec (never `+`, never tags). With `lease`, a forced update only if the
/// fork branch is still at the given commit (`""`: only if it does not exist).
pub fn push_args(
    s: &Settings,
    commit: &str,
    branch: &str,
    lease: Option<&str>,
) -> Result<Vec<String>, String> {
    check_push_url(s, &s.fork_url)?;
    if !crate::util::is_oid(commit) {
        return Err("push source must be a full commit id".into());
    }
    let dst = dest_ref(branch)?;
    let mut a = vec![
        "push".to_string(),
        "--porcelain".into(),
        "--no-verify".into(),
        "--no-follow-tags".into(),
        "--no-signed".into(),
    ];
    if let Some(old) = lease {
        if !(old.is_empty() || crate::util::is_oid(old)) {
            return Err("lease must be a commit id or empty".into());
        }
        a.push(format!("--force-with-lease={dst}:{old}"));
    }
    a.push("--end-of-options".into());
    a.push(s.fork_url.clone());
    a.push(format!("{commit}:{dst}"));
    Ok(a)
}

/// Push `commit` to the fork branch, then read the branch back from the fork
/// and require that it is exactly `commit`.
pub fn push(
    repo: &Git,
    s: &Settings,
    commit: &str,
    branch: &str,
    lease: Option<&str>,
) -> Result<(), String> {
    let args = push_args(s, commit, branch, lease)?;
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    repo.run_with(&refs, &s.push_config, &s.push_env)?;
    check_remote(remote_branch(s, branch)?.as_deref(), commit)
}

/// The fork branch, read back after the push, must be exactly `commit`.
pub fn check_remote(remote: Option<&str>, commit: &str) -> Result<(), String> {
    if remote == Some(commit) {
        Ok(())
    } else {
        Err("after the push the fork branch is not at the scanned commit".into())
    }
}

/// The fork branch's commit, read live from the fork (None if absent).
pub fn remote_branch(s: &Settings, branch: &str) -> Result<Option<String>, String> {
    let dst = dest_ref(branch)?;
    let out = Git::none().run(&["ls-remote", "--end-of-options", &s.fork_url, &dst])?;
    let heads = crate::git::parse_heads(&out)?;
    Ok(heads.into_iter().find(|(_, n)| *n == dst).map(|(o, _)| o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn test_settings() -> Settings {
        Settings {
            upstream_repo: "Org-X/software".into(),
            upstream_url: "https://example.test/Org-X/software.git".into(),
            fork_repo: "bot-x/software".into(),
            fork_url: "https://example.test/bot-x/software.git".into(),
            bot_login: "bot-x".into(),
            push_config: vec![],
            push_env: vec![],
        }
    }

    #[test]
    fn production_settings_point_at_the_bot_fork_only() {
        let s = Settings::production(Path::new("/opt/test-home"));
        assert_eq!(
            s.fork_url,
            "https://github.com/plotnode-grid-bot/software.git"
        );
        assert_eq!(
            s.upstream_url,
            "https://github.com/PlotNode-Field-Robotics/software.git"
        );
        assert_eq!(s.fork_owner(), "plotnode-grid-bot");
        assert_eq!(s.bot_login, "plotnode-grid-bot");
        assert_eq!(s.upstream_owner(), "PlotNode-Field-Robotics");
        s.validate().unwrap();
        assert!(check_push_url(&s, &s.fork_url).is_ok());
        assert!(check_push_url(&s, &s.upstream_url).is_err());
        assert!(
            check_push_url(
                &s,
                "https://github.com/plotnode-field-robotics/software.git"
            )
            .is_err()
        );
        assert!(
            check_push_url(
                &s,
                "https://github.com/PlotNode-Field-Robotics/firmware.git"
            )
            .is_err()
        );
        // scp-style URL, assembled so this file holds no address-shaped text.
        let scp = format!("git{}github.com:PlotNode-Field-Robotics/software.git", '@');
        assert!(check_push_url(&s, &scp).is_err());
        assert!(check_push_url(&s, "https://github.com/plotnode-grid-bot/other.git").is_err());
        assert!(check_push_url(&s, "https://github.com/plotnode-grid-bot/software").is_err());
        assert_eq!(
            s.push_config,
            [
                "credential.helper=",
                "credential.helper=!/usr/local/bin/gh auth git-credential"
            ]
        );
        let env: Vec<&str> = s.push_env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            env,
            [
                "HOME",
                "GH_CONFIG_DIR",
                "GH_PROMPT_DISABLED",
                "GH_NO_UPDATE_NOTIFIER"
            ]
        );
        assert_eq!(s.push_env[1].1, "/opt/test-home/.config/gh-grid-bot");
        assert!(
            s.push_env
                .iter()
                .all(|(k, _)| k != "GH_TOKEN" && k != "GITHUB_TOKEN")
        );
    }

    #[test]
    fn settings_validation_refuses_confused_setups() {
        let ok = test_settings();
        ok.validate().unwrap();
        let mut same = ok.clone();
        same.fork_url = same.upstream_url.clone();
        assert!(same.validate().is_err());
        let mut org_fork = ok.clone();
        org_fork.fork_repo = "Org-X/software".into();
        org_fork.bot_login = "Org-X".into();
        assert!(org_fork.validate().is_err());
        let mut not_bot = ok.clone();
        not_bot.bot_login = "someone".into();
        assert!(not_bot.validate().unwrap_err().contains("owned by the bot"));
        let mut bad = ok.clone();
        bad.fork_repo = "bot-x".into();
        assert!(bad.validate().unwrap_err().contains("owner/name"));
        let mut bad2 = ok.clone();
        bad2.upstream_repo = "Org X/software".into();
        assert!(bad2.validate().unwrap_err().contains("owner/name"));
        let mut url_into_org = ok.clone();
        url_into_org.fork_url = "https://example.test/org-x/fork.git".into();
        assert!(url_into_org.validate().is_err());
        let mut case = ok.clone();
        case.fork_repo = "ORG-X/software".into();
        case.bot_login = "ORG-X".into();
        assert!(case.validate().unwrap_err().contains("differ"));
    }

    #[test]
    fn read_back_must_match() {
        let c = "a".repeat(40);
        assert!(check_remote(Some(&c), &c).is_ok());
        assert!(check_remote(Some(&"b".repeat(40)), &c).is_err());
        assert!(
            check_remote(None, &c)
                .unwrap_err()
                .contains("not at the scanned commit")
        );
    }

    #[test]
    fn push_args_are_one_explicit_refspec() {
        let s = test_settings();
        let c = "a".repeat(40);
        let a = push_args(&s, &c, "wip/x", None).unwrap();
        assert_eq!(
            a,
            [
                "push",
                "--porcelain",
                "--no-verify",
                "--no-follow-tags",
                "--no-signed",
                "--end-of-options",
                "https://example.test/bot-x/software.git",
                &format!("{c}:refs/heads/wip/x"),
            ]
        );
        let old = "b".repeat(40);
        let l = push_args(&s, &c, "wip/x", Some(&old)).unwrap();
        assert!(l.contains(&format!("--force-with-lease=refs/heads/wip/x:{old}")));
        let n = push_args(&s, &c, "wip/x", Some("")).unwrap();
        assert!(n.contains(&"--force-with-lease=refs/heads/wip/x:".to_string()));
        assert!(push_args(&s, &c, "wip/x", Some("zz")).is_err());
        for b in [
            "main",
            "MAIN",
            "master",
            "HEAD",
            "gh-pages",
            "refs/heads/x",
            "a:b",
            "+x",
            "-f",
        ] {
            assert!(push_args(&s, &c, b, None).is_err(), "{b}");
        }
        assert!(push_args(&s, "HEAD", "wip/x", None).is_err());
        assert!(push_args(&s, &"A".repeat(40), "wip/x", None).is_err());
        let mut evil = s.clone();
        evil.fork_url = evil.upstream_url.clone();
        assert!(push_args(&evil, &c, "wip/x", None).is_err());
        assert_eq!(dest_ref("wip/x").unwrap(), "refs/heads/wip/x");
        assert!(dest_ref("main").unwrap_err().starts_with("branch "));
    }
}

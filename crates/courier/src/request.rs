//! The sidecar request (`<id>.toml`, next to `<id>.bundle`).
//!
//! ```toml
//! version = 1
//! kind = "pr"                  # "pr" (push + open/update PR), "push", or "comment"
//! repo = "PlotNode-Field-Robotics/software"
//! branch = "wip/s2-example"    # branch on the bot fork (pr, push)
//! bundle_sha256 = "<64 hex>"   # sha256 of <id>.bundle (pr, push)
//! bundle_ref = "HEAD"          # optional: which ref of the bundle (default: its only one)
//! force = false                # optional: allow a non-fast-forward update (leased)
//! base = "main"                # pr: must be "main" (ALLOWED_BASES)
//! title = "..."                # pr
//! body = """..."""             # pr
//! draft = false                # pr, optional
//! issue = 12                   # comment: issue or PR number in repo
//! comment = """..."""          # comment
//! ```
//!
//! Unknown fields and fields the kind does not use are refused, so nothing
//! can ride along unscanned.

use crate::util::{is_sha256_hex, safe_name};
use serde::Deserialize;

pub const MAX_TITLE_CHARS: usize = 256;
/// GitHub's limit for PR bodies and comments.
pub const MAX_TEXT_CHARS: usize = 65_536;
pub const MAX_BRANCH: usize = 100;
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: i64,
    kind: String,
    repo: String,
    branch: Option<String>,
    bundle_sha256: Option<String>,
    bundle_ref: Option<String>,
    force: Option<bool>,
    base: Option<String>,
    title: Option<String>,
    body: Option<String>,
    draft: Option<bool>,
    issue: Option<i64>,
    comment: Option<String>,
}

/// What to push (pr and push kinds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushSpec {
    pub branch: String,
    pub bundle_sha256: String,
    pub bundle_ref: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Push(PushSpec),
    Pr {
        push: PushSpec,
        base: String,
        title: String,
        body: String,
        draft: bool,
    },
    Comment {
        issue: u64,
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub repo: String,
    pub action: Action,
}

impl Request {
    pub fn push(&self) -> Option<&PushSpec> {
        match &self.action {
            Action::Push(p) | Action::Pr { push: p, .. } => Some(p),
            Action::Comment { .. } => None,
        }
    }

    /// Every text that becomes public, with the label findings are named by.
    pub fn texts(&self) -> Vec<(String, &str)> {
        let mut v: Vec<(String, &str)> = vec![("request:repo".into(), self.repo.as_str())];
        if let Some(p) = self.push() {
            v.push(("request:branch".into(), p.branch.as_str()));
            if let Some(r) = &p.bundle_ref {
                v.push(("request:bundle_ref".into(), r.as_str()));
            }
        }
        match &self.action {
            Action::Pr {
                base, title, body, ..
            } => {
                v.push(("request:base".into(), base.as_str()));
                v.push(("request:title".into(), title.as_str()));
                v.push(("request:body".into(), body.as_str()));
            }
            Action::Comment { text, .. } => v.push(("request:comment".into(), text.as_str())),
            Action::Push(_) => {}
        }
        v
    }
}

/// A request id (file stem): `[A-Za-z0-9][A-Za-z0-9._-]{0,79}`.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=80).contains(&b.len()) && b[0].is_ascii_alphanumeric() && safe_name(id)
}

/// The only PR bases (C-6): SAILER merges into `main` alone, so a PR into
/// any other branch (`flynn-ledger` included) has no business existing.
pub const ALLOWED_BASES: [&str; 1] = ["main"];

/// Longest PR body a request may carry: GitHub's limit less the room the
/// courier's log anchor needs (C-4).
pub const MAX_BODY_CHARS: usize = MAX_TEXT_CHARS - crate::log::TRAILER_RESERVE;

pub fn check_base(base: &str) -> Result<(), String> {
    check_ref_syntax(base)?;
    if !ALLOWED_BASES.contains(&base) {
        return Err("PRs may only target main".into());
    }
    Ok(())
}

/// Branch names the courier refuses to push to, whatever the case.
pub const REFUSED_BRANCHES: [&str; 5] = ["main", "master", "head", "gh-pages", "trunk"];

/// A branch name the courier will push to (also used for `base`, without the
/// refusal list): ASCII letters, digits and `._-/`, git-valid, no `..`,
/// `//`, `@{`, leading `-`/`.`/`/`, trailing `/`/`.`/`.lock`, no component
/// starting with `.`.
pub fn check_ref_syntax(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_BRANCH {
        return Err(format!("must be 1 to {MAX_BRANCH} characters"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err("may only hold ASCII letters, digits and . _ - /".into());
    }
    let bad_edges =
        name.starts_with(['-', '.', '/']) || name.ends_with(['/', '.']) || name.ends_with(".lock");
    let bad_inner = name.contains("..")
        || name.contains("//")
        || name
            .split('/')
            .any(|c| c.starts_with('.') || c.ends_with(".lock"));
    if bad_edges || bad_inner {
        return Err("is not a valid branch name".into());
    }
    if name.starts_with("refs/") {
        return Err("must be a short branch name, not refs/...".into());
    }
    Ok(())
}

pub fn check_branch(name: &str) -> Result<(), String> {
    check_ref_syntax(name)?;
    if REFUSED_BRANCHES
        .iter()
        .any(|r| name.eq_ignore_ascii_case(r))
    {
        return Err("is a protected branch name; the courier never pushes to it".into());
    }
    Ok(())
}

fn need<T>(v: Option<T>, field: &str, kind: &str) -> Result<T, String> {
    v.ok_or(format!("request:{field}: required for kind = \"{kind}\""))
}

fn forbid<T>(v: &Option<T>, field: &str, kind: &str) -> Result<(), String> {
    match v {
        Some(_) => Err(format!("request:{field}: not used by kind = \"{kind}\"")),
        None => Ok(()),
    }
}

fn text_len(field: &str, s: &str, max: usize) -> Result<(), String> {
    if s.trim().is_empty() {
        return Err(format!("request:{field}: empty"));
    }
    if s.chars().count() > max {
        return Err(format!("request:{field}: longer than {max} characters"));
    }
    Ok(())
}

/// Parse and validate. `allowed_repo` is the only accepted `repo`.
pub fn parse(id: &str, bytes: &[u8], allowed_repo: &str) -> Result<Request, String> {
    if !valid_id(id) {
        return Err("request id (file name) is not [A-Za-z0-9][A-Za-z0-9._-]{0,79}".into());
    }
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err("request file is too large".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "request file is not UTF-8".to_string())?;
    // toml's error text quotes the offending input; the request is agent text
    // that may hold a leak, so only say that it failed.
    let raw: Raw = toml::from_str(text).map_err(|_| {
        "request file is not valid TOML for this schema (unknown field, wrong type or syntax)"
            .to_string()
    })?;
    if raw.version != 1 {
        return Err("request:version: must be 1".into());
    }
    if raw.repo != allowed_repo {
        return Err("request:repo: not a repository the courier publishes to".into());
    }
    let kind = raw.kind.as_str();
    let push = |raw: &Raw| -> Result<PushSpec, String> {
        let branch = need(raw.branch.clone(), "branch", kind)?;
        check_branch(&branch).map_err(|e| format!("request:branch: {e}"))?;
        let sha = need(raw.bundle_sha256.clone(), "bundle_sha256", kind)?;
        if !is_sha256_hex(&sha) {
            return Err("request:bundle_sha256: must be 64 lowercase hex characters".into());
        }
        if let Some(r) = &raw.bundle_ref {
            check_bundle_ref(r).map_err(|e| format!("request:bundle_ref: {e}"))?;
        }
        Ok(PushSpec {
            branch,
            bundle_sha256: sha,
            bundle_ref: raw.bundle_ref.clone(),
            force: raw.force.unwrap_or(false),
        })
    };
    let action = match kind {
        "push" => {
            for (f, set) in [
                ("base", raw.base.is_some()),
                ("title", raw.title.is_some()),
                ("body", raw.body.is_some()),
                ("draft", raw.draft.is_some()),
                ("issue", raw.issue.is_some()),
                ("comment", raw.comment.is_some()),
            ] {
                if set {
                    return Err(format!("request:{f}: not used by kind = \"push\""));
                }
            }
            Action::Push(push(&raw)?)
        }
        "pr" => {
            forbid(&raw.issue, "issue", kind)?;
            forbid(&raw.comment, "comment", kind)?;
            let p = push(&raw)?;
            let base = need(raw.base, "base", kind)?;
            check_base(&base).map_err(|e| format!("request:base: {e}"))?;
            let title = need(raw.title, "title", kind)?;
            text_len("title", &title, MAX_TITLE_CHARS)?;
            if title.contains(['\n', '\r']) {
                return Err("request:title: must be one line".into());
            }
            let body = need(raw.body, "body", kind)?;
            text_len("body", &body, MAX_BODY_CHARS)?;
            Action::Pr {
                push: p,
                base,
                title,
                body,
                draft: raw.draft.unwrap_or(false),
            }
        }
        "comment" => {
            for (f, set) in [
                ("branch", raw.branch.is_some()),
                ("bundle_sha256", raw.bundle_sha256.is_some()),
                ("bundle_ref", raw.bundle_ref.is_some()),
                ("force", raw.force.is_some()),
                ("base", raw.base.is_some()),
                ("title", raw.title.is_some()),
                ("body", raw.body.is_some()),
                ("draft", raw.draft.is_some()),
            ] {
                if set {
                    return Err(format!("request:{f}: not used by kind = \"comment\""));
                }
            }
            let issue = need(raw.issue, "issue", kind)?;
            if !(1..=100_000_000).contains(&issue) {
                return Err("request:issue: must be a positive issue or PR number".into());
            }
            let text = need(raw.comment, "comment", kind)?;
            text_len("comment", &text, MAX_TEXT_CHARS)?;
            Action::Comment {
                issue: issue as u64,
                text,
            }
        }
        _ => return Err("request:kind: must be \"pr\", \"push\" or \"comment\"".into()),
    };
    Ok(Request {
        id: id.to_string(),
        repo: raw.repo,
        action,
    })
}

/// A bundle ref the courier will fetch: `HEAD` or `refs/...` with the branch
/// character set (so it is safe inside a refspec).
pub fn check_bundle_ref(r: &str) -> Result<(), String> {
    if r == "HEAD" {
        return Ok(());
    }
    let rest = r
        .strip_prefix("refs/")
        .ok_or("must be HEAD or start with refs/")?;
    check_ref_syntax(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "Org-X/software";

    fn sha() -> String {
        "ab".repeat(32)
    }

    fn pr_toml(extra: &str) -> String {
        format!(
            "version = 1\nkind = \"pr\"\nrepo = \"{REPO}\"\nbranch = \"wip/s2-x\"\nbundle_sha256 = \"{}\"\nbase = \"main\"\ntitle = \"T\"\nbody = \"\"\"B\nline 2\"\"\"\n{extra}",
            sha()
        )
    }

    #[test]
    fn parses_a_pr_request() {
        let r = parse("req-1", pr_toml("draft = true\n").as_bytes(), REPO).unwrap();
        assert_eq!(r.id, "req-1");
        assert_eq!(
            r.action,
            Action::Pr {
                push: PushSpec {
                    branch: "wip/s2-x".into(),
                    bundle_sha256: sha(),
                    bundle_ref: None,
                    force: false
                },
                base: "main".into(),
                title: "T".into(),
                body: "B\nline 2".into(),
                draft: true,
            }
        );
        let labels: Vec<String> = r.texts().into_iter().map(|(l, _)| l).collect();
        assert_eq!(
            labels,
            [
                "request:repo",
                "request:branch",
                "request:base",
                "request:title",
                "request:body"
            ]
        );
        assert_eq!(r.push().unwrap().branch, "wip/s2-x");
    }

    #[test]
    fn parses_push_and_comment_requests() {
        let t = format!(
            "version = 1\nkind = \"push\"\nrepo = \"{REPO}\"\nbranch = \"b\"\nbundle_sha256 = \"{}\"\nbundle_ref = \"refs/heads/b\"\nforce = true\n",
            sha()
        );
        let r = parse("p", t.as_bytes(), REPO).unwrap();
        let p = r.push().unwrap();
        assert!(p.force);
        assert_eq!(p.bundle_ref.as_deref(), Some("refs/heads/b"));
        let labels: Vec<String> = r.texts().into_iter().map(|(l, _)| l).collect();
        assert_eq!(
            labels,
            ["request:repo", "request:branch", "request:bundle_ref"]
        );

        let c = format!(
            "version = 1\nkind = \"comment\"\nrepo = \"{REPO}\"\nissue = 7\ncomment = \"hello\"\n"
        );
        let r = parse("c", c.as_bytes(), REPO).unwrap();
        assert_eq!(
            r.action,
            Action::Comment {
                issue: 7,
                text: "hello".into()
            }
        );
        assert!(r.push().is_none());
        let labels: Vec<String> = r.texts().into_iter().map(|(l, _)| l).collect();
        assert_eq!(labels, ["request:repo", "request:comment"]);
    }

    fn err(t: &str) -> String {
        parse("x", t.as_bytes(), REPO).unwrap_err()
    }

    #[test]
    fn refuses_bad_requests_naming_the_field() {
        assert!(err(&pr_toml("smuggled = \"x\"\n")).contains("not valid TOML"));
        assert!(
            err(&pr_toml("").replace("version = 1", "version = 2")).starts_with("request:version")
        );
        assert!(err(&pr_toml("").replace(REPO, "Org-X/other")).starts_with("request:repo"));
        assert!(
            err(&pr_toml("").replace("kind = \"pr\"", "kind = \"merge\""))
                .starts_with("request:kind")
        );
        assert!(err(&pr_toml("").replace("wip/s2-x", "main")).starts_with("request:branch"));
        assert!(err(&pr_toml("").replace("wip/s2-x", "MAIN")).starts_with("request:branch"));
        assert!(
            err(&pr_toml("").replace("wip/s2-x", "refs/heads/x")).starts_with("request:branch")
        );
        assert!(err(&pr_toml("").replace(&sha(), "abc")).starts_with("request:bundle_sha256"));
        assert!(
            err(&pr_toml("").replace(&sha(), &sha().to_uppercase()))
                .starts_with("request:bundle_sha256")
        );
        assert!(
            err(&pr_toml("").replace("title = \"T\"", "title = \"  \""))
                .starts_with("request:title: empty")
        );
        assert!(
            err(&pr_toml("").replace("title = \"T\"", "title = \"a\\nb\""))
                .starts_with("request:title: must be one line")
        );
        assert!(
            err(&pr_toml("").replace("title = \"T\"", &format!("title = \"{}\"", "t".repeat(257))))
                .contains("longer than")
        );
        assert!(
            parse(
                "x",
                pr_toml("")
                    .replace("title = \"T\"", &format!("title = \"{}\"", "t".repeat(256)))
                    .as_bytes(),
                REPO
            )
            .is_ok()
        );
        assert!(
            err(&pr_toml("").replace("base = \"main\"", "base = \"../x\""))
                .starts_with("request:base")
        );
        assert!(err(&pr_toml("issue = 3\n")).starts_with("request:issue: not used"));
        assert!(err(&pr_toml("comment = \"c\"\n")).starts_with("request:comment: not used"));
        assert!(err(&pr_toml("bundle_ref = \"heads/x\"\n")).starts_with("request:bundle_ref"));
        assert!(
            err(&pr_toml("").replace("base = \"main\"\n", ""))
                .starts_with("request:base: required")
        );
        assert!(
            err(&pr_toml("").replace("title = \"T\"\n", "")).starts_with("request:title: required")
        );
        assert!(
            err(&pr_toml("").replace(&format!("bundle_sha256 = \"{}\"\n", sha()), ""))
                .starts_with("request:bundle_sha256: required")
        );
        assert!(
            err(&pr_toml("").replace("branch = \"wip/s2-x\"\n", ""))
                .starts_with("request:branch: required")
        );
        let body_gone = pr_toml("").replace("body = \"\"\"B\nline 2\"\"\"\n", "");
        assert!(err(&body_gone).starts_with("request:body: required"));
        let long_body = pr_toml("").replace("B\nline 2", &"b".repeat(MAX_BODY_CHARS + 1));
        assert!(err(&long_body).contains("longer than"));
        let max_body = pr_toml("").replace("B\nline 2", &"b".repeat(MAX_BODY_CHARS));
        assert!(parse("x", max_body.as_bytes(), REPO).is_ok());
        assert_eq!(MAX_BODY_CHARS, 65_408);
    }

    #[test]
    fn prs_may_only_target_main() {
        for b in ["flynn-ledger", "wip/other", "Main", "master", "release"] {
            let e = err(&pr_toml("").replace("base = \"main\"", &format!("base = \"{b}\"")));
            assert_eq!(e, "request:base: PRs may only target main", "{b}");
        }
        assert!(check_base("main").is_ok());
        assert!(check_base("refs/heads/main").is_err());
        assert_eq!(ALLOWED_BASES, ["main"]);
    }

    #[test]
    fn comment_kind_refuses_push_fields_and_bad_numbers() {
        let base = format!("version = 1\nkind = \"comment\"\nrepo = \"{REPO}\"\ncomment = \"c\"\n");
        for extra in [
            "branch = \"b\"",
            &format!("bundle_sha256 = \"{}\"", sha()),
            "bundle_ref = \"HEAD\"",
            "force = false",
            "base = \"main\"",
            "title = \"t\"",
            "body = \"b\"",
            "draft = false",
        ] {
            let e = err(&format!("{base}issue = 1\n{extra}\n"));
            assert!(e.contains("not used by kind = \"comment\""), "{extra}: {e}");
        }
        assert!(err(&format!("{base}issue = 0\n")).starts_with("request:issue"));
        assert!(err(&format!("{base}issue = -4\n")).starts_with("request:issue"));
        assert!(err(&format!("{base}issue = 100000001\n")).starts_with("request:issue"));
        assert!(parse("x", format!("{base}issue = 100000000\n").as_bytes(), REPO).is_ok());
        assert!(err(&base).starts_with("request:issue: required"));
        let empty = format!(
            "version = 1\nkind = \"comment\"\nrepo = \"{REPO}\"\nissue = 1\ncomment = \" \"\n"
        );
        assert!(err(&empty).starts_with("request:comment: empty"));
        let none = format!("version = 1\nkind = \"comment\"\nrepo = \"{REPO}\"\nissue = 1\n");
        assert!(err(&none).starts_with("request:comment: required"));
    }

    #[test]
    fn push_kind_refuses_pr_and_comment_fields() {
        let base = format!(
            "version = 1\nkind = \"push\"\nrepo = \"{REPO}\"\nbranch = \"b\"\nbundle_sha256 = \"{}\"\n",
            sha()
        );
        assert!(parse("x", base.as_bytes(), REPO).is_ok());
        for (extra, field) in [
            ("base = \"main\"", "base"),
            ("title = \"t\"", "title"),
            ("body = \"b\"", "body"),
            ("draft = true", "draft"),
            ("issue = 1", "issue"),
            ("comment = \"c\"", "comment"),
        ] {
            let e = err(&format!("{base}{extra}\n"));
            assert_eq!(e, format!("request:{field}: not used by kind = \"push\""));
        }
    }

    #[test]
    fn parse_error_never_echoes_the_input() {
        let secret_shaped = "zz-input-token-abc";
        let e = err(&format!(
            "version = 1\nkind = \"pr\"\n{secret_shaped} = = \n"
        ));
        assert!(!e.contains(secret_shaped), "{e}");
        let e = parse("x", b"\xff\xfe", REPO).unwrap_err();
        assert!(e.contains("not UTF-8"));
        let big = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert!(parse("x", &big, REPO).unwrap_err().contains("too large"));
        assert!(
            parse("x", &vec![b' '; MAX_REQUEST_BYTES], REPO)
                .unwrap_err()
                .contains("TOML")
        );
    }

    #[test]
    fn ids() {
        assert!(valid_id("a"));
        assert!(valid_id("s2-courier.v1_2"));
        assert!(valid_id(&"a".repeat(80)));
        assert!(!valid_id(&"a".repeat(81)));
        assert!(!valid_id(""));
        assert!(!valid_id(".hidden"));
        assert!(!valid_id("-x"));
        assert!(!valid_id("_x"));
        assert!(!valid_id("a/b"));
        assert!(!valid_id("a b"));
        assert!(
            parse("../x", pr_toml("").as_bytes(), REPO)
                .unwrap_err()
                .contains("request id")
        );
    }

    #[test]
    fn branch_syntax() {
        for ok in [
            "wip/s2-x",
            "a",
            "fix_1.2",
            "a/b/c",
            "x-lock",
            &"b".repeat(MAX_BRANCH),
        ] {
            assert!(check_branch(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-x",
            ".x",
            "/x",
            "x/",
            "x.",
            "x.lock",
            "a..b",
            "a//b",
            "a/.b",
            "a/b.lock/c",
            "a@{b",
            "a b",
            "a:b",
            "a~b",
            "a^b",
            "a\\b",
            "a*b",
            "a?b",
            "a[b",
            "refs/heads/x",
            "main",
            "Main",
            "master",
            "HEAD",
            "gh-pages",
            "trunk",
            "caf\u{e9}",
            &"b".repeat(MAX_BRANCH + 1),
        ] {
            assert!(check_branch(bad).is_err(), "{bad}");
        }
        assert!(check_ref_syntax("main").is_ok());
    }

    #[test]
    fn bundle_refs() {
        assert!(check_bundle_ref("HEAD").is_ok());
        assert!(check_bundle_ref("refs/heads/wip/x").is_ok());
        assert!(check_bundle_ref("refs/heads/main").is_ok());
        assert!(check_bundle_ref("heads/x").is_err());
        assert!(check_bundle_ref("refs/heads/a:b").is_err());
        assert!(check_bundle_ref("refs/").is_err());
        assert!(check_bundle_ref("head").is_err());
    }
}

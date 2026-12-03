//! `flynn approve`: the card for a PR, computed by flynn itself.
//!
//! flynn creates a fresh bare repository, fetches `main` and the PR's head
//! from the repository URL (by default the official one) into it, and takes
//! the merge base there. Nothing comes from the caller's checkout, and no
//! manifest is ever handed in: the manifest, the card and the signature all
//! come from what flynn fetched.

use crate::git::Git;
use crate::util::{escape, is_commit};
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

/// The public repository guard cards are made for.
pub const OFFICIAL_REMOTE: &str = "https://github.com/PlotNode-Field-Robotics/software";

const MAIN_REF: &str = "refs/flynn/main";
const PULL_PREFIX: &str = "refs/flynn/pull/";

/// What to approve: a PR number, or the PR's 40-hex head commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Pr(u64),
    Head(String),
}

pub fn parse_target(s: &str) -> Result<Target, String> {
    if is_commit(s) {
        return Ok(Target::Head(s.to_string()));
    }
    let digits = !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    match s.parse::<u64>() {
        // No leading zero: that also refuses 0 itself, in every spelling.
        Ok(n) if digits && !s.starts_with('0') => Ok(Target::Pr(n)),
        _ => Err(format!(
            "{:?}: want a PR number or a full 40-hex head commit",
            escape(s)
        )),
    }
}

/// The fetched repository and what was resolved in it.
pub struct Fetched {
    pub git: Git,
    pub pr: u64,
    pub main: String,
    pub head: String,
    /// The merge base of `main` and `head`.
    pub base: String,
}

/// Fetch `main` and the target PR from `remote` into a new bare repository
/// at `dir` (must not exist) and resolve the PR, its head and the merge base.
/// A head commit must be the head of exactly one PR.
pub fn fetch(dir: &Path, remote: &str, target: &Target) -> Result<Fetched, String> {
    let git = Git::init_bare(dir)?;
    let mut specs = vec![format!("+refs/heads/main:{MAIN_REF}")];
    match target {
        Target::Pr(n) => specs.push(format!("+refs/pull/{n}/head:{PULL_PREFIX}{n}")),
        Target::Head(_) => specs.push(format!("+refs/pull/*/head:{PULL_PREFIX}*")),
    }
    git.fetch(remote, &specs).map_err(|e| match target {
        Target::Pr(n) => format!("PR #{n} not found on the remote, or the fetch failed: {e}"),
        Target::Head(_) => format!("fetch failed: {e}"),
    })?;
    let refs = git.refs("refs/flynn/")?;
    let main = refs
        .iter()
        .find(|(_, r)| r == MAIN_REF)
        .map(|(o, _)| o.clone())
        .ok_or("the remote has no main branch")?;
    let pulls: Vec<(u64, String)> = refs
        .iter()
        .filter_map(|(o, r)| {
            r.strip_prefix(PULL_PREFIX)
                .and_then(|n| n.parse::<u64>().ok())
                .map(|n| (n, o.clone()))
        })
        .collect();
    let (pr, head) = match target {
        Target::Pr(n) => pulls
            .iter()
            .find(|(p, _)| p == n)
            .cloned()
            .ok_or(format!("PR #{n} not found on the remote"))?,
        Target::Head(sha) => {
            let hits: Vec<&(u64, String)> = pulls.iter().filter(|(_, o)| o == sha).collect();
            match hits.as_slice() {
                [one] => (*one).clone(),
                [] => return Err(format!("no PR has head {sha}")),
                many => {
                    let ns: Vec<String> = many.iter().map(|(n, _)| format!("#{n}")).collect();
                    return Err(format!(
                        "head {sha} is the head of several PRs ({}); approve by PR number",
                        ns.join(", ")
                    ));
                }
            }
        }
    };
    let base = git.merge_base(&main, &head)?;
    Ok(Fetched {
        git,
        pr,
        main,
        head,
        base,
    })
}

/// A real card is signed only for the official repository: `--remote`
/// (for tests and card-only runs) and `--key` do not go together. The
/// comparison is byte-for-byte.
pub fn check_signing_remote(remote: &str, signing: bool) -> Result<(), String> {
    if signing && remote != OFFICIAL_REMOTE {
        return Err(format!(
            "--key is refused with --remote {:?}: cards are signed only for {OFFICIAL_REMOTE}",
            escape(remote)
        ));
    }
    Ok(())
}

/// The terminal Joshua types into (`/dev/tty`), never stdin: an agent can
/// pipe stdin (`echo 12 | flynn approve ...`), it cannot type at his
/// terminal. Refuses when there is no terminal.
pub fn open_tty() -> Result<std::fs::File, String> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("signing needs your terminal (/dev/tty): {e}"))?;
    if !f.is_terminal() {
        return Err("signing needs your terminal: /dev/tty is not a terminal".into());
    }
    Ok(f)
}

/// Ask on `tty` for the PR number; Ok only if exactly that was typed.
/// `tty` must be a terminal (a file or a pipe is refused unread).
pub fn confirm(tty: std::fs::File, pr: u64) -> Result<(), String> {
    if !tty.is_terminal() {
        return Err("signing needs your terminal: the answer is not coming from one".into());
    }
    let mut w = &tty;
    write!(
        w,
        "\nType the PR number ({pr}) to sign this card with Touch ID, anything else cancels: "
    )
    .and_then(|()| w.flush())
    .map_err(|e| format!("cannot write to the terminal: {e}"))?;
    let mut answer = String::new();
    std::io::BufReader::new(&tty)
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read the answer: {e}"))?;
    if answer.trim() != pr.to_string() {
        return Err("cancelled; nothing signed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(parse_target("12"), Ok(Target::Pr(12)));
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(parse_target(sha), Ok(Target::Head(sha.into())));
        for bad in [
            "",
            "0",
            "012",
            "-1",
            "12a",
            "card.json",
            "1234567890",
            "0123456789ABCDEF0123456789abcdef01234567",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(parse_target("1\u{1b}[2J").unwrap_err().contains("\\x1b"));
    }

    #[test]
    fn key_only_for_the_official_remote() {
        assert!(check_signing_remote(OFFICIAL_REMOTE, true).is_ok());
        assert!(check_signing_remote("/tmp/origin", false).is_ok());
        for r in [
            "/tmp/origin",
            "https://github.com/PlotNode-Field-Robotics/software.git",
            "https://github.com/PlotNode-Field-Robotics/software/",
            "https://github.com/plotnode-field-robotics/software",
        ] {
            assert!(check_signing_remote(r, true).is_err(), "{r}");
        }
    }

    #[test]
    fn confirmation_never_comes_from_a_file_or_pipe() {
        // `echo 7 | flynn approve 7 --key ...` must not sign: an answer that
        // does not come from a terminal is refused, even when it is right.
        let p = std::env::temp_dir().join(format!("flynn-tty-{}", std::process::id()));
        std::fs::write(&p, "7\n").unwrap();
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();
        let e = confirm(f, 7).unwrap_err();
        assert!(e.contains("terminal"), "{e}");
        let _ = std::fs::remove_file(&p);
    }
}

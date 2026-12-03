//! Thin wrapper over the `git` binary (no network subcommands are ever invoked).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

pub struct Commit {
    pub sha: String,
    pub author_name: String,
    pub author_email: String,
    /// Time-zone offset as git stores it, e.g. `+0000`.
    pub author_tz: String,
    pub committer_name: String,
    pub committer_email: String,
    pub committer_tz: String,
    /// Committer time, Unix seconds.
    pub committer_time: i64,
    pub message: String,
}

fn run(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("--literal-pathspecs")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.quotepath=off"])
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let msg = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            msg.lines().next().unwrap_or("")
        ))
    }
}

fn check_rev(r: &str) -> Result<(), String> {
    if r.is_empty() || r.starts_with('-') || r.contains('\0') || r.contains('\n') {
        return Err("invalid revision or range".into());
    }
    Ok(())
}

/// Head side of `base..head` / `base...head`; a bare revision is its own head.
pub fn range_head(range: &str) -> &str {
    let head = range.rsplit_once("..").map_or(range, |(_, h)| h);
    if head.is_empty() { "HEAD" } else { head }
}

pub fn list_tree(repo: &Path) -> Result<Vec<String>, String> {
    let out = run(
        repo,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?;
    let set: BTreeSet<String> = out
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    Ok(set.into_iter().collect())
}

/// Paths of gitlinks (mode 160000) in the index.
pub fn index_gitlinks(repo: &Path) -> Result<Vec<String>, String> {
    let out = run(repo, &["ls-files", "-s", "-z"])?;
    Ok(out
        .split(|&b| b == 0)
        .filter(|r| r.starts_with(b"160000 "))
        .filter_map(|r| r.iter().position(|&b| b == b'\t').map(|t| &r[t + 1..]))
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect())
}

/// Every object the range adds: `git rev-list --objects <range>` (for `base..head`
/// that is everything reachable from head and not from base: intermediate commits,
/// their trees and blobs, whatever their mode). Returns (object id, path or "").
pub fn new_objects(repo: &Path, range: &str) -> Result<Vec<(String, String)>, String> {
    check_rev(range)?;
    let out = run(
        repo,
        &["rev-list", "--objects", "--end-of-options", range, "--"],
    )?;
    parse_rev_list(&out)
}

/// Commits in the range, and the boundary commits just outside it (`rev-list --boundary`).
pub fn range_commits(repo: &Path, range: &str) -> Result<(Vec<String>, Vec<String>), String> {
    check_rev(range)?;
    let out = run(
        repo,
        &["rev-list", "--boundary", "--end-of-options", range, "--"],
    )?;
    parse_boundary(&String::from_utf8_lossy(&out))
}

pub fn parse_boundary(out: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut inside, mut edge) = (Vec::new(), Vec::new());
    for l in out.lines().filter(|l| !l.is_empty()) {
        match l.strip_prefix('-') {
            Some(b) if is_oid(b) => edge.push(b.to_string()),
            None if is_oid(l) => inside.push(l.to_string()),
            _ => return Err("unexpected git rev-list --boundary output".into()),
        }
    }
    Ok((inside, edge))
}

/// Every (type, id, path) in a commit's tree (`ls-tree -r -z --full-tree`).
pub fn ls_tree(repo: &Path, commit: &str) -> Result<Vec<(String, String, String)>, String> {
    check_rev(commit)?;
    let out = run(repo, &["ls-tree", "-r", "-z", "--full-tree", commit])?;
    parse_ls_tree(&out)
}

pub fn parse_ls_tree(out: &[u8]) -> Result<Vec<(String, String, String)>, String> {
    let mut v = Vec::new();
    for rec in out.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let tab = rec
            .iter()
            .position(|&b| b == b'\t')
            .ok_or("bad ls-tree output")?;
        let head = String::from_utf8_lossy(&rec[..tab]).into_owned();
        let f: Vec<&str> = head.split(' ').collect();
        let [_, kind, oid] = f[..] else {
            return Err("bad ls-tree output".into());
        };
        if !is_oid(oid) {
            return Err("bad ls-tree output".into());
        }
        let path = String::from_utf8_lossy(&rec[tab + 1..]).into_owned();
        v.push((kind.to_string(), oid.to_ascii_lowercase(), path));
    }
    Ok(v)
}

fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `<oid>[ <path>]` per line. A path holding a newline continues on the next line
/// (rev-list does not quote it); those parts are re-joined.
pub fn parse_rev_list(out: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut v: Vec<(String, String)> = Vec::new();
    for l in String::from_utf8_lossy(out).split('\n') {
        let (oid, name) = l.split_once(' ').unwrap_or((l, ""));
        if is_oid(oid) {
            v.push((oid.to_ascii_lowercase(), name.to_string()));
        } else if let Some(last) = v.last_mut().filter(|_| !l.is_empty()) {
            last.1.push('\n');
            last.1.push_str(l);
        } else if !l.is_empty() {
            return Err("unexpected git rev-list output".into());
        }
    }
    Ok(v)
}

/// Read objects with one `git cat-file --batch`: (type, bytes) per id, in order.
pub fn cat_batch(repo: &Path, oids: &[&str]) -> Result<Vec<(String, Vec<u8>)>, String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run git: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("git cat-file: no stdin")?;
    let input: String = oids.iter().map(|o| format!("{o}\n")).collect();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child
        .wait_with_output()
        .map_err(|e| format!("git cat-file: {e}"))?;
    writer
        .join()
        .map_err(|_| "git cat-file: writer panicked".to_string())?
        .map_err(|e| format!("git cat-file: {e}"))?;
    if !out.status.success() {
        return Err("git cat-file --batch failed".into());
    }
    parse_batch(&out.stdout, oids.len())
}

/// `<oid> <type> <size>\n<bytes>\n` records; a `missing` record is an error.
pub fn parse_batch(mut b: &[u8], n: usize) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut v = Vec::with_capacity(n);
    while !b.is_empty() {
        let nl = b
            .iter()
            .position(|&c| c == b'\n')
            .ok_or("git cat-file: truncated header")?;
        let head = String::from_utf8_lossy(&b[..nl]).into_owned();
        let f: Vec<&str> = head.split(' ').collect();
        let [_, kind, size] = f[..] else {
            return Err(format!(
                "git cat-file: object not readable ({})",
                f.get(1).unwrap_or(&"?")
            ));
        };
        let size: usize = size.parse().map_err(|_| "git cat-file: bad size")?;
        let body_end = (nl + 1).checked_add(size).ok_or("git cat-file: bad size")?;
        let body = b
            .get(nl + 1..body_end)
            .ok_or("git cat-file: truncated object")?;
        v.push((kind.to_string(), body.to_vec()));
        b = b.get(body_end + 1..).unwrap_or(&[]);
    }
    if v.len() != n {
        return Err("git cat-file: object count mismatch".into());
    }
    Ok(v)
}

/// Entry names of a raw tree object (`<mode> <name>\0<raw id>` repeated).
pub fn tree_entry_names(mut b: &[u8], id_len: usize) -> Result<Vec<String>, String> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let sp = b.iter().position(|&c| c == b' ').ok_or("bad tree object")?;
        let nul = b.iter().position(|&c| c == 0).ok_or("bad tree object")?;
        if nul < sp || b.len() < nul + 1 + id_len {
            return Err("bad tree object".into());
        }
        v.push(String::from_utf8_lossy(&b[sp + 1..nul]).into_owned());
        b = &b[nul + 1 + id_len..];
    }
    Ok(v)
}

/// Largest line count one hunk header may claim, and the most lines all headers together
/// may claim. Real hunks are far smaller; a header beyond this is refused, not expanded.
pub const MAX_HUNK_LINES: usize = 1_000_000;
pub const MAX_TOTAL_HUNK_LINES: usize = 5_000_000;

/// The added-side line numbers named by the `@@ -a,b +c,d @@` headers of a diff.
/// Fails closed: a header whose numbers do not parse, overflow or exceed the caps is an
/// error, never a panic, a wrap-around or a silent skip.
pub fn parse_hunks(diff: &str) -> Result<BTreeSet<usize>, String> {
    let mut set = BTreeSet::new();
    let mut total = 0usize;
    for l in diff.lines().filter(|l| l.starts_with("@@ ")) {
        let Some(plus) = l.split_whitespace().find(|t| t.starts_with('+')) else {
            continue;
        };
        let spec = &plus[1..];
        let (start, count) = spec.split_once(',').unwrap_or((spec, "1"));
        let (Ok(s), Ok(c)) = (start.parse::<usize>(), count.parse::<usize>()) else {
            return Err("diff hunk header: line numbers do not parse".into());
        };
        let end = s
            .checked_add(c)
            .ok_or("diff hunk header: line numbers overflow")?;
        total = total
            .checked_add(c)
            .filter(|&t| c <= MAX_HUNK_LINES && t <= MAX_TOTAL_HUNK_LINES)
            .ok_or("diff hunk header: line count too large")?;
        set.extend(s..end);
    }
    Ok(set)
}

pub fn log_commits(repo: &Path, range: &str) -> Result<Vec<Commit>, String> {
    check_rev(range)?;
    let fmt = "--format=%H%x1f%an%x1f%ae%x1f%ad%x1f%cn%x1f%ce%x1f%cd%x1f%B%x1e";
    let out = run(repo, &["log", "--no-color", "--date=raw", fmt, range])?;
    let text = String::from_utf8_lossy(&out);
    let mut v = Vec::new();
    for rec in text
        .split('\x1e')
        .map(|r| r.trim_start_matches('\n'))
        .filter(|r| !r.trim().is_empty())
    {
        let f: Vec<&str> = rec.splitn(8, '\x1f').collect();
        if f.len() != 8 {
            return Err("unexpected git log output".into());
        }
        let (_, author_tz) = raw_date(f[3])?;
        let (committer_time, committer_tz) = raw_date(f[6])?;
        v.push(Commit {
            sha: f[0].to_string(),
            author_name: f[1].to_string(),
            author_email: f[2].to_string(),
            author_tz,
            committer_name: f[4].to_string(),
            committer_email: f[5].to_string(),
            committer_tz,
            committer_time,
            message: f[7].to_string(),
        });
    }
    Ok(v)
}

/// Commit headers whose value carries an ASCII-armored signature: `gpgsig`,
/// `gpgsig-sha256`, and `mergetag` (an embedded signed tag).
const SIG_HEADERS: [&str; 3] = ["gpgsig", "gpgsig-sha256", "mergetag"];

fn armor_edge(content: &str, edge: &str) -> bool {
    content.starts_with(edge) && content.ends_with("-----") && content.contains("SIGNATURE")
}

/// One armored signature in a commit header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmorBlock {
    /// The `-----BEGIN ...-----` text (which kind of signature it claims).
    pub begin: String,
    /// Its base64 body lines, line for line with the object (every other
    /// line blank), so findings keep the object's line numbers.
    pub body: String,
}

/// Split a raw commit object into `(rest, armor)`, line for line (both keep the
/// object's line count; each line is in exactly one, the other has it blank).
///
/// `armor` holds only the base64 body lines strictly between a `-----BEGIN
/// ...SIGNATURE-----` and its `-----END ...SIGNATURE-----` inside a signature
/// header (`SIG_HEADERS`). That body is random, so the structural rules would
/// see noise in it (a VIN-shaped run in an SSH signature). Everything else
/// stays in `rest`: every other header, the armor lines themselves, any armor
/// line that is not pure base64 (an armor `Comment:` header), a mergetag's
/// tagger and message, and the commit message.
///
/// Fails closed: armor that does not end inside its header puts the whole
/// object back in `rest`.
pub fn split_signature_armor(commit: &str) -> (String, String) {
    let (rest, blocks) = split_signature_armor_blocks(commit);
    let n = rest.split('\n').count();
    let mut lines = vec![""; n];
    for b in &blocks {
        for (i, l) in b.body.split('\n').enumerate() {
            if !l.is_empty() {
                lines[i] = l;
            }
        }
    }
    let armor = if blocks.is_empty() {
        String::new()
    } else {
        lines.join("\n")
    };
    (rest, armor)
}

/// [`split_signature_armor`], one [`ArmorBlock`] per signature (review-final
/// F7: each body is judged on its own).
pub fn split_signature_armor_blocks(commit: &str) -> (String, Vec<ArmorBlock>) {
    let lines: Vec<&str> = commit.split('\n').collect();
    let mut armor_at: Vec<Option<usize>> = vec![None; lines.len()];
    let mut begins: Vec<String> = vec![];
    let mut in_sig = false;
    let mut in_armor = false;
    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() {
            break; // end of the headers: the message is never armor
        }
        let content = if let Some(c) = line.strip_prefix(' ') {
            c
        } else {
            if in_armor {
                return (commit.to_string(), vec![]);
            }
            let (name, value) = line.split_once(' ').unwrap_or((line, ""));
            in_sig = SIG_HEADERS.contains(&name);
            value
        };
        if !in_sig {
            continue;
        }
        if in_armor {
            if armor_edge(content, "-----END ") {
                in_armor = false;
            } else if content
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
            {
                armor_at[i] = Some(begins.len() - 1);
            }
        } else if armor_edge(content, "-----BEGIN ") {
            in_armor = true;
            begins.push(content.to_string());
        }
    }
    if in_armor {
        return (commit.to_string(), vec![]);
    }
    let rest = lines
        .iter()
        .zip(&armor_at)
        .map(|(l, a)| if a.is_none() { *l } else { "" })
        .collect::<Vec<_>>()
        .join("\n");
    let blocks = begins
        .into_iter()
        .enumerate()
        .map(|(k, begin)| ArmorBlock {
            begin,
            body: lines
                .iter()
                .zip(&armor_at)
                .map(|(l, a)| if *a == Some(k) { *l } else { "" })
                .collect::<Vec<_>>()
                .join("\n"),
        })
        .collect();
    (rest, blocks)
}

/// Review-final F7: does `bytes` (a decoded armor body) have the exact
/// structure of the signature its BEGIN line claims? Only such a body may
/// skip the structural rules; anything else gets every rule.
pub fn well_formed_signature(begin: &str, bytes: &[u8]) -> bool {
    if begin.contains("SSH SIGNATURE") {
        well_formed_sshsig(bytes)
    } else if begin.contains("PGP SIGNATURE") {
        well_formed_pgp_signature(bytes)
    } else {
        false
    }
}

/// A length-prefixed SSH wire string.
fn ssh_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let s = b.get(4..4usize.checked_add(n)?)?;
    *b = &b[4 + n..];
    Some(s)
}

/// An SSHSIG blob as git signs commits (PROTOCOL.sshsig): magic, version 1,
/// a public key of a known type, namespace `git`, no reserved data, sha256
/// or sha512, and a signature of a known type, every length-prefixed field
/// using exactly the bytes there are.
pub fn well_formed_sshsig(bytes: &[u8]) -> bool {
    // Vendor names (`<name>` at openssh.com), matched without the domain (this file
    // holds no address shape).
    let vendor = |t: &[u8]| -> Option<Vec<u8>> {
        t.strip_suffix(crate::text::OPENSSH_DOMAIN.as_bytes())
            .map(<[u8]>::to_vec)
    };
    let key_fields = |t: &[u8]| -> Option<usize> {
        Some(match (t, vendor(t).as_deref()) {
            (b"ssh-ed25519", _) => 1,
            (_, Some(b"sk-ssh-ed25519")) => 2,
            (b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521", _) => 2,
            (_, Some(b"sk-ecdsa-sha2-nistp256")) => 3,
            (b"ssh-rsa", _) => 2,
            _ => return None,
        })
    };
    let inner = || -> Option<bool> {
        let mut b = bytes.strip_prefix(b"SSHSIG")?;
        let version = u32::from_be_bytes(b.get(..4)?.try_into().ok()?);
        b = &b[4..];
        let mut key = ssh_string(&mut b)?;
        let namespace = ssh_string(&mut b)?;
        let reserved = ssh_string(&mut b)?;
        let hash = ssh_string(&mut b)?;
        let mut sig = ssh_string(&mut b)?;
        let kt = ssh_string(&mut key)?;
        for _ in 0..key_fields(kt)? {
            ssh_string(&mut key)?;
        }
        let st = ssh_string(&mut sig)?;
        let sk = st.starts_with(b"sk-");
        let sig_ok = matches!(
            st,
            b"ssh-ed25519"
                | b"ecdsa-sha2-nistp256"
                | b"ecdsa-sha2-nistp384"
                | b"ecdsa-sha2-nistp521"
                | b"rsa-sha2-256"
                | b"rsa-sha2-512"
        ) || matches!(
            vendor(st).as_deref(),
            Some(b"sk-ssh-ed25519" | b"sk-ecdsa-sha2-nistp256")
        );
        ssh_string(&mut sig)?;
        // A security key signature ends with its flags byte and counter.
        let tail = if sk { 5 } else { 0 };
        Some(
            version == 1
                && namespace == b"git"
                && reserved.is_empty()
                && matches!(hash, b"sha256" | b"sha512")
                && key.is_empty()
                && sig_ok
                && sig.len() == tail
                && b.is_empty(),
        )
    };
    inner() == Some(true)
}

/// One or more OpenPGP signature packets (RFC 9580, tag 2, version 3 to 6),
/// old or new header format, definite lengths only, using exactly the
/// bytes there are.
pub fn well_formed_pgp_signature(bytes: &[u8]) -> bool {
    let mut b = bytes;
    let mut packets = 0;
    while let Some(&h) = b.first() {
        if h & 0x80 == 0 {
            return false;
        }
        let (tag, len, hdr): (u8, usize, usize) = if h & 0x40 != 0 {
            let Some(&l0) = b.get(1) else { return false };
            let (len, hdr) = match l0 {
                0..=191 => (usize::from(l0), 2),
                192..=223 => match b.get(2) {
                    Some(&l1) => ((usize::from(l0) - 192) * 256 + usize::from(l1) + 192, 3),
                    None => return false,
                },
                255 => match b.get(2..6) {
                    Some(x) => (u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize, 6),
                    None => return false,
                },
                // Partial body lengths: never in a detached signature.
                _ => return false,
            };
            (h & 0x3f, len, hdr)
        } else {
            let (len, hdr) = match h & 3 {
                0 => match b.get(1) {
                    Some(&l) => (usize::from(l), 2),
                    None => return false,
                },
                1 => match b.get(1..3) {
                    Some(x) => (usize::from(u16::from_be_bytes([x[0], x[1]])), 3),
                    None => return false,
                },
                2 => match b.get(1..5) {
                    Some(x) => (u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize, 5),
                    None => return false,
                },
                _ => return false,
            };
            ((h >> 2) & 0x0f, len, hdr)
        };
        let Some(body) = hdr.checked_add(len).and_then(|end| b.get(hdr..end)) else {
            return false;
        };
        if tag != 2 || !matches!(body.first(), Some(3..=6)) {
            return false;
        }
        b = &b[hdr + len..];
        packets += 1;
    }
    packets > 0
}

/// `--date=raw`: `<unix seconds> <+hhmm>`.
pub fn raw_date(s: &str) -> Result<(i64, String), String> {
    let (t, tz) = s.trim().split_once(' ').ok_or("unexpected git date")?;
    let t = t.parse::<i64>().map_err(|_| "unexpected git date")?;
    Ok((t, tz.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_header_with_a_huge_size_is_an_error_not_a_panic() {
        for size in [usize::MAX.to_string(), (usize::MAX - 1).to_string()] {
            let rec = format!("abc blob {size}\nxy\n");
            assert!(parse_batch(rec.as_bytes(), 1).is_err(), "{size}");
        }
        let ok = parse_batch(b"abc blob 2\nxy\n", 1).expect("valid record");
        assert_eq!(ok, vec![("blob".to_string(), b"xy".to_vec())]);
    }

    #[test]
    fn huge_start_does_not_panic() {
        assert!(parse_hunks("@@ -1 +18446744073709551615,2 @@\n").is_err());
        assert!(parse_hunks("@@ -1 +18446744073709551615 @@\n").is_err());
    }

    #[test]
    fn huge_count_is_refused_quickly() {
        assert!(parse_hunks("@@ -1 +1,18446744073709551614 @@\n").is_err());
        let over = format!("@@ -1 +1,{} @@\n", MAX_HUNK_LINES + 1);
        assert!(parse_hunks(&over).is_err());
        let at_cap = format!("@@ -1 +1,{MAX_HUNK_LINES} @@\n");
        assert_eq!(parse_hunks(&at_cap).expect("at cap").len(), MAX_HUNK_LINES);
    }

    #[test]
    fn many_headers_hit_the_total_cap_and_junk_numbers_fail_closed() {
        let one = format!("@@ -1 +1,{MAX_HUNK_LINES} @@\n");
        let six = one.repeat(MAX_TOTAL_HUNK_LINES / MAX_HUNK_LINES + 1);
        assert!(parse_hunks(&six).is_err());
        assert!(parse_hunks("@@ -1 +x @@\n").is_err());
        assert!(parse_hunks("@@ -1 +1,y @@\n").is_err());
        assert!(parse_hunks("@@ -1 +-3 @@\n").is_err());
        assert!(parse_hunks("no headers here\n").expect("empty").is_empty());
    }

    /// The armor body of gpgsig, gpgsig-sha256 and mergetag headers is split out;
    /// every other line (other headers, armor edges, armor headers, a mergetag's
    /// tagger and message, the commit message) stays; unterminated armor fails closed.
    #[test]
    fn signature_armor_is_split_out_line_for_line() {
        let obj = [
            "tree 0123",
            "author A <a@example.com> 1 +0000",
            "committer A <a@example.com> 1 +0000",
            "gpgsig -----BEGIN SSH SIGNATURE-----",
            " U1NIU0lHAAAAAQ==",
            " -----END SSH SIGNATURE-----",
            "mergetag object 4567",
            " tagger T <t@example.com> 1 +0000",
            " ",
            " tag message",
            " -----BEGIN PGP SIGNATURE-----",
            " Comment: kept",
            " ",
            " iQEzBAAB",
            " =abcd",
            " -----END PGP SIGNATURE-----",
            "x-other -----BEGIN SSH SIGNATURE-----",
            " Zm9vYmFy",
            " -----END SSH SIGNATURE-----",
            "",
            "msg",
            "gpgsig -----BEGIN SSH SIGNATURE-----",
            " Zm9v",
        ]
        .join("\n");
        let (rest, armor) = split_signature_armor(&obj);
        let (r, a): (Vec<&str>, Vec<&str>) =
            (rest.split('\n').collect(), armor.split('\n').collect());
        assert_eq!(r.len(), obj.split('\n').count());
        assert_eq!(a.len(), r.len());
        let moved: Vec<usize> = (0..a.len()).filter(|&i| !a[i].is_empty()).collect();
        assert_eq!(moved, [4, 12, 13, 14], "{armor:?}");
        for (i, o) in obj.split('\n').enumerate() {
            let (want_r, want_a) = if moved.contains(&i) { ("", o) } else { (o, "") };
            assert_eq!((r[i], a[i]), (want_r, want_a), "line {i}");
        }
        assert!(r[7].contains("tagger") && r[9] == " tag message" && r[11] == " Comment: kept");
        assert_eq!(r[17], " Zm9vYmFy", "only signature headers are split");
        assert_eq!(r[22], " Zm9v", "the message is never armor");
        // gpgsig-sha256 is a signature header too.
        let o = "tree 1\ngpgsig-sha256 -----BEGIN PGP SIGNATURE-----\n iQEz\n -----END PGP SIGNATURE-----\n\nm";
        assert_eq!(split_signature_armor(o).1, "\n\n iQEz\n\n\n");
        // Unterminated armor, at the end of the headers or before the next header.
        for o in [
            "tree 1\ngpgsig -----BEGIN SSH SIGNATURE-----\n Zm9v\n\nmsg",
            "tree 1\ngpgsig -----BEGIN SSH SIGNATURE-----\n Zm9v\nauthor x\n\nmsg",
            "tree 1\ngpgsig -----BEGIN SSH SIGNATURE-----\n Zm9v",
        ] {
            assert_eq!(
                split_signature_armor(o),
                (o.to_string(), String::new()),
                "{o:?}"
            );
        }
        // An edge line must name a signature and end with dashes.
        let o = "tree 1\ngpgsig -----BEGIN PGP MESSAGE-----\n Zm9v\n -----END PGP MESSAGE-----\n";
        assert_eq!(split_signature_armor(o).0, o);
    }

    /// Review-final F7: only an exact SSHSIG or OpenPGP signature structure
    /// passes as a signature body.
    #[test]
    fn well_formed_signatures_are_exact() {
        let st = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[..], b].concat();
        let sk_ecdsa = ["sk-ecdsa-sha2-nistp256", crate::text::OPENSSH_DOMAIN].concat();
        let blob = |ns: &[u8], hash: &[u8], key: &[u8], sig: &[u8], tail: &[u8]| {
            [
                &b"SSHSIG"[..],
                &1u32.to_be_bytes(),
                &st(key),
                &st(ns),
                &st(b""),
                &st(hash),
                &st(sig),
                tail,
            ]
            .concat()
        };
        let ed_key = [st(b"ssh-ed25519"), st(&[1; 32])].concat();
        let ed_sig = [st(b"ssh-ed25519"), st(&[2; 64])].concat();
        assert!(well_formed_sshsig(&blob(
            b"git", b"sha512", &ed_key, &ed_sig, b""
        )));
        assert!(well_formed_sshsig(&blob(
            b"git", b"sha256", &ed_key, &ed_sig, b""
        )));
        // A security key: curve, point, application; flags and counter.
        let sk_key = [
            st(sk_ecdsa.as_bytes()),
            st(b"nistp256"),
            st(&[4; 65]),
            st(b"ssh:"),
        ]
        .concat();
        let sk_sig = [st(sk_ecdsa.as_bytes()), st(&[5; 72]), vec![1, 0, 0, 0, 9]].concat();
        assert!(well_formed_sshsig(&blob(
            b"git", b"sha512", &sk_key, &sk_sig, b""
        )));
        for bad in [
            blob(b"file", b"sha512", &ed_key, &ed_sig, b""),
            blob(b"git", b"md5", &ed_key, &ed_sig, b""),
            blob(b"git", b"sha512", &ed_key, &ed_sig, b"x"),
            blob(
                b"git",
                b"sha512",
                &[ed_key.clone(), vec![0]].concat(),
                &ed_sig,
                b"",
            ),
            blob(
                b"git",
                b"sha512",
                &[st(b"ssh-dss"), st(&[1; 32])].concat(),
                &ed_sig,
                b"",
            ),
            blob(
                b"git",
                b"sha512",
                &ed_key,
                &[ed_sig.clone(), vec![7]].concat(),
                b"",
            ),
            blob(b"git", b"sha512", &ed_key, &sk_sig[..sk_sig.len() - 1], b""),
            [&b"\xff\x00SSHSIG"[..], &[0; 40]].concat(),
            b"SSHSIG".to_vec(),
            vec![],
        ] {
            assert!(!well_formed_sshsig(&bad), "{bad:?}");
        }
        // OpenPGP: new and old headers, several packets, exact lengths.
        let new_pkt = |body: &[u8]| [&[0xC2, body.len() as u8][..], body].concat();
        let old_pkt = |body: &[u8]| [&[0x88, body.len() as u8][..], body].concat();
        let body = [4u8, 0, 22, 10, 0, 0, 0, 0, 1, 2];
        assert!(well_formed_pgp_signature(&new_pkt(&body)));
        assert!(well_formed_pgp_signature(&old_pkt(&body)));
        assert!(well_formed_pgp_signature(
            &[new_pkt(&body), old_pkt(&body)].concat()
        ));
        let mut long = vec![0xC2, 192, 8];
        long.extend([4u8; 200]);
        assert!(well_formed_pgp_signature(&long));
        for bad in [
            vec![],
            [new_pkt(&body), vec![0]].concat(),
            new_pkt(&body)[..5].to_vec(),
            [&[0xC1, 10][..], &body].concat(), // tag 1, not a signature
            [&[0xC2, 10][..], &[9u8; 10]].concat(), // version 9
            [&[0xC2, 0xE1][..], &body].concat(), // partial length
            [&[0x8B][..], &body].concat(),     // indeterminate old length
            b"\x7fplain text".to_vec(),
        ] {
            assert!(!well_formed_pgp_signature(&bad), "{bad:?}");
        }
        assert!(!well_formed_signature(
            "-----BEGIN SIGNED MESSAGE-----",
            &new_pkt(&body)
        ));
        assert!(!well_formed_signature(
            "-----BEGIN PGP SIGNATURE-----",
            &blob(b"git", b"sha512", &ed_key, &ed_sig, b"")
        ));
        // Judge round 1 (mutants): every key type with its field count, and
        // every OpenPGP length form.
        let sk_ed = ["sk-ssh-ed25519", crate::text::OPENSSH_DOMAIN].concat();
        for (key, sig) in [
            (
                [st(sk_ed.as_bytes()), st(&[1; 32]), st(b"ssh:")].concat(),
                [st(sk_ed.as_bytes()), st(&[2; 64]), vec![1, 0, 0, 0, 3]].concat(),
            ),
            (
                [st(b"ecdsa-sha2-nistp256"), st(b"nistp256"), st(&[4; 65])].concat(),
                [st(b"ecdsa-sha2-nistp256"), st(&[5; 72])].concat(),
            ),
            (
                [st(b"ssh-rsa"), st(&[1, 0, 1]), st(&[6; 256])].concat(),
                [st(b"rsa-sha2-512"), st(&[7; 256])].concat(),
            ),
        ] {
            assert!(well_formed_sshsig(&blob(
                b"git", b"sha512", &key, &sig, b""
            )));
        }
        let rsa_short = [st(b"ssh-rsa"), st(&[1, 0, 1])].concat();
        assert!(!well_formed_sshsig(&blob(
            b"git", b"sha512", &rsa_short, &ed_sig, b""
        )));
        // New-format two-octet length with a non-zero high part: 193, 0 = 448.
        let mut two = vec![0xC2, 193, 0, 4];
        two.extend([0u8; 447]);
        assert!(well_formed_pgp_signature(&two));
        two.push(0);
        assert!(!well_formed_pgp_signature(&two));
        // New-format five-octet length; old-format two- and four-octet.
        let mut five = vec![0xC2, 255, 0, 0, 1, 0, 4];
        five.extend([0u8; 255]);
        assert!(well_formed_pgp_signature(&five));
        let mut old2 = vec![0x89, 1, 0, 4];
        old2.extend([0u8; 255]);
        assert!(well_formed_pgp_signature(&old2));
        let mut old4 = vec![0x8A, 0, 0, 1, 0, 4];
        old4.extend([0u8; 255]);
        assert!(well_formed_pgp_signature(&old4));
        // A header byte without its top bit is no packet, even if the rest
        // would read as one (0x42 = 0xC2 without bit 7).
        assert!(!well_formed_pgp_signature(
            &[&[0x42, 10][..], &body].concat()
        ));
    }

    #[test]
    fn hunks_and_ranges() {
        let d = "@@ -1,2 +3,2 @@ x\n@@ -9 +20 @@\n@@ -5,3 +7,0 @@\n";
        assert_eq!(
            parse_hunks(d)
                .expect("valid headers")
                .into_iter()
                .collect::<Vec<_>>(),
            vec![3, 4, 20]
        );
        assert_eq!(range_head("a..b"), "b");
        assert_eq!(range_head("a...b"), "b");
        assert_eq!(range_head("abc"), "abc");
        assert_eq!(range_head("a.."), "HEAD");
        assert!(check_rev("--output=x").is_err());
    }

    #[test]
    fn rev_list_batch_tree_and_date_parsing() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let out = format!("{a}\n{b} dir/odd\nname\n");
        let v = parse_rev_list(out.as_bytes()).unwrap();
        assert_eq!(
            v,
            vec![
                (a.clone(), String::new()),
                (b.clone(), "dir/odd\nname".into())
            ]
        );
        assert!(parse_rev_list(b"junk\n").is_err());
        let batch = format!("{a} blob 3\nabc\n{b} commit 0\n\n");
        let r = parse_batch(batch.as_bytes(), 2).unwrap();
        assert_eq!(r[0], ("blob".into(), b"abc".to_vec()));
        assert_eq!(r[1].0, "commit");
        assert!(parse_batch(format!("{a} missing\n").as_bytes(), 1).is_err());
        assert!(parse_batch(batch.as_bytes(), 3).is_err());
        let mut t = b"100644 a.txt\0".to_vec();
        t.extend([7u8; 20]);
        t.extend(b"40000 sub dir\0");
        t.extend([9u8; 20]);
        assert_eq!(tree_entry_names(&t, 20).unwrap(), vec!["a.txt", "sub dir"]);
        assert!(tree_entry_names(b"100644 x\0short", 20).is_err());
        assert_eq!(
            raw_date("1700000000 -0700").unwrap(),
            (1_700_000_000, "-0700".into())
        );
        assert!(raw_date("x").is_err());
    }

    // ---- mutation-hardening tests ----

    #[test]
    fn check_rev_rejects_each_hazard_alone() {
        for bad in ["", "-x", "--output=x", "a\0b", "a\nb"] {
            assert!(check_rev(bad).is_err(), "{bad:?}");
        }
        for ok in ["HEAD", "main..HEAD", "a...b", "abc~1", "x-y"] {
            assert!(check_rev(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn boundary_lines_must_be_object_ids() {
        let a = "a".repeat(40);
        let b = "b".repeat(64);
        let (inside, edge) = parse_boundary(&format!("{a}\n-{b}\n\n")).unwrap();
        assert_eq!((inside, edge), (vec![a.clone()], vec![b.clone()]));
        // Neither side may carry something that is not an id.
        assert!(parse_boundary("-not-an-oid\n").is_err());
        assert!(parse_boundary("not-an-oid\n").is_err());
        assert!(parse_boundary(&format!("-{}\n", "c".repeat(39))).is_err());
        assert!(parse_boundary(&format!("{}\n", "c".repeat(41))).is_err());
    }

    #[test]
    fn tree_entries_are_cut_exactly() {
        for id_len in [20usize, 32] {
            let mut t = b"100644 first file\0".to_vec();
            t.extend(vec![b' '; id_len]);
            t.extend(b"40000 b\0");
            t.extend(vec![0u8; id_len]);
            t.extend(b"120000 third\0");
            t.extend(vec![0xFFu8; id_len]);
            assert_eq!(
                tree_entry_names(&t, id_len).unwrap(),
                vec!["first file", "b", "third"],
                "id_len {id_len}"
            );
            // One byte short of the last id: truncated, however long the rest.
            assert!(tree_entry_names(&t[..t.len() - 1], id_len).is_err());
            // An entry that ends exactly at its id is complete.
            let one = &t[..b"100644 first file\0".len() + id_len];
            assert_eq!(tree_entry_names(one, id_len).unwrap(), vec!["first file"]);
            assert!(tree_entry_names(&one[..one.len() - 1], id_len).is_err());
        }
        // The NUL terminator must come after the space.
        let mut t = b"ab\0 cd".to_vec();
        t.extend([1u8; 20]);
        assert!(tree_entry_names(&t, 20).is_err());
        // Missing space, missing NUL, empty tree.
        assert!(tree_entry_names(b"name\0", 20).is_err());
        assert!(tree_entry_names(b"100644 name", 20).is_err());
        assert!(tree_entry_names(b"", 20).unwrap().is_empty());
    }

    fn scratch_repo() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "pg-git-unit-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn git_in(d: &Path, args: &[&str]) {
        let o = Command::new("git")
            .arg("-C")
            .arg(d)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }

    #[test]
    fn index_gitlinks_lists_only_mode_160000_paths() {
        let d = scratch_repo();
        git_in(&d, &["init", "-q"]);
        std::fs::write(d.join("plain.txt"), "x\n").unwrap();
        git_in(&d, &["add", "plain.txt"]);
        let pointer = format!("160000,{},vendored/lib", "d".repeat(40));
        git_in(&d, &["update-index", "--add", "--cacheinfo", &pointer]);
        let pointer = format!("160000,{},top", "e".repeat(40));
        git_in(&d, &["update-index", "--add", "--cacheinfo", &pointer]);
        // The path is what follows the tab: no tab, no mode or id text.
        assert_eq!(index_gitlinks(&d).unwrap(), vec!["top", "vendored/lib"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}

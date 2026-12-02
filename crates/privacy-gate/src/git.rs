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
    let lines: Vec<&str> = commit.split('\n').collect();
    let mut armor_at = vec![false; lines.len()];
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
                return (commit.to_string(), String::new());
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
                armor_at[i] = true;
            }
        } else if armor_edge(content, "-----BEGIN ") {
            in_armor = true;
        }
    }
    if in_armor {
        return (commit.to_string(), String::new());
    }
    let pick = |want: bool| {
        lines
            .iter()
            .zip(&armor_at)
            .map(|(l, a)| if *a == want { *l } else { "" })
            .collect::<Vec<_>>()
            .join("\n")
    };
    (pick(false), pick(true))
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

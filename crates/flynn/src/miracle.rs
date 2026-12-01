//! MIRACLE: the first FLYNN KEY signature, over the gate's trust state.
//!
//! `flynn miracle --repo .` writes `locks/miracle.toml` (deterministic for a
//! given work tree); `flynn sign locks/miracle.toml --key ...` signs it.
//! The judge runs `xtask verify-miracle` on main.
//!
//! Stage 0 checks only: the signature is valid (allowed_signers, namespace
//! `grid-guard`, UP), it was made by the key named in the file, and
//! `locks/allowed_signers` still hashes to the value in the file.
//! Follow-up (full chain, not built): prove that main's current guard state
//! equals the MIRACLE state, or is reached from it only through merged,
//! valid guard cards (replaying each card's per-file hashes in merge order).

use crate::git::Git;
use crate::protected;
use crate::signers::AllowedSigners;
use crate::util::sha256_hex;
use std::collections::BTreeMap;
use std::path::Path;

pub const FORMAT: &str = "flynn-miracle/1";
pub const PATH: &str = "locks/miracle.toml";
pub const SIG_PATH: &str = "locks/miracle.toml.sig";
pub const ALLOWED_SIGNERS: &str = "locks/allowed_signers";
pub const RULESET_BASELINE: &str = "locks/ruleset-baseline.json";
pub const PLACEHOLDER: &str = "PLACEHOLDER: run flynn miracle --flynn-pub <key.pub> on the Mac";
pub const NOT_BUILT: &str = "not-built-stage-0";
pub const DEFAULT_REPO: &str = "PlotNode-Field-Robotics/software";
pub const PORTAL_WORKFLOW: &str = ".github/workflows/attest.yml";
pub const PORTAL_REF: &str = "refs/heads/main";
/// What `actions/attest-build-provenance` produces.
pub const PORTAL_PREDICATE: &str = "https://slsa.dev/provenance/v1";

/// Expected live ruleset (checked against `locks/ruleset-baseline.json`).
pub const RULESET_NAME: &str = "main-tower";
pub const SAILER_APP_ID: u64 = 6_012_624;

fn q(s: &str) -> Result<String, String> {
    if s.chars().any(char::is_control) {
        return Err(format!("control character in {s:?}"));
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Check the checked-in ruleset baseline and summarize it.
/// Fails unless it is exactly the stage-0 `main-tower` shape.
pub fn ruleset_summary(json: &str) -> Result<BTreeMap<&'static str, String>, String> {
    use serde_json::Value;
    let v: Value = serde_json::from_str(json).map_err(|e| format!("ruleset baseline: {e}"))?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    if s("name") != RULESET_NAME || s("enforcement") != "active" || s("target") != "branch" {
        return Err(
            "ruleset baseline: want name main-tower, target branch, enforcement active".into(),
        );
    }
    let inc = &v["conditions"]["ref_name"]["include"];
    if inc != &serde_json::json!(["~DEFAULT_BRANCH"]) {
        return Err("ruleset baseline: must target the default branch only".into());
    }
    let bypass = v["bypass_actors"]
        .as_array()
        .ok_or("ruleset baseline: no bypass_actors")?;
    let want_bypass = serde_json::json!([
        {"actor_id": SAILER_APP_ID, "actor_type": "Integration", "bypass_mode": "always"}
    ]);
    if v["bypass_actors"] != want_bypass || bypass.len() != 1 {
        return Err("ruleset baseline: bypass must be exactly Integration 6012624 always".into());
    }
    let rules = v["rules"].as_array().ok_or("ruleset baseline: no rules")?;
    let mut types: Vec<String> = Vec::new();
    for r in rules {
        let t = r["type"]
            .as_str()
            .ok_or("ruleset baseline: rule without type")?;
        if t == "required_status_checks" {
            let checks = &r["parameters"]["required_status_checks"];
            if checks != &serde_json::json!([{"context": "ci-ok", "integration_id": SAILER_APP_ID}])
            {
                return Err(
                    "ruleset baseline: required check must be ci-ok from integration 6012624"
                        .into(),
                );
            }
            types.push(format!(
                "required_status_checks(ci-ok @ integration {SAILER_APP_ID})"
            ));
        } else {
            types.push(t.to_string());
        }
    }
    types.sort();
    let want = [
        "deletion",
        "non_fast_forward",
        "required_status_checks(ci-ok @ integration 6012624)",
        "update",
    ];
    if types != want {
        return Err(format!("ruleset baseline: rules must be exactly {want:?}"));
    }
    let mut m = BTreeMap::new();
    m.insert("baseline_sha256", sha256_hex(json.as_bytes()));
    m.insert("name", RULESET_NAME.to_string());
    m.insert("enforcement", "active".to_string());
    m.insert("bypass", format!("Integration {SAILER_APP_ID} always"));
    m.insert("rules", types.join(", "));
    Ok(m)
}

/// Read a tracked file from the work tree as (git mode, content).
fn read_tracked(root: &Path, rel: &str) -> Result<(String, Vec<u8>), String> {
    let p = root.join(rel);
    let meta = std::fs::symlink_metadata(&p).map_err(|e| format!("{rel}: {e}"))?;
    if meta.file_type().is_symlink() {
        let t = std::fs::read_link(&p).map_err(|e| format!("{rel}: {e}"))?;
        return Ok((
            "120000".into(),
            t.to_string_lossy().into_owned().into_bytes(),
        ));
    }
    if !meta.is_file() {
        return Err(format!("{rel}: not a regular file"));
    }
    #[cfg(unix)]
    let exec = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let exec = false;
    let data = std::fs::read(&p).map_err(|e| format!("{rel}: {e}"))?;
    Ok((if exec { "100755" } else { "100644" }.into(), data))
}

/// Compute `locks/miracle.toml` for the work tree at `root`.
/// `flynn_pub`: the FLYNN KEY `.pub` line, or `None` for the placeholder.
pub fn compute(root: &Path, flynn_pub: Option<&str>, repo: &str) -> Result<String, String> {
    let root_s = root.to_str().ok_or("repo path is not UTF-8")?;
    let git = Git::work_tree(root_s);
    let mut tracked = git.ls_files()?;
    tracked.retain(|p| p != PATH && p != SIG_PATH);
    tracked.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    if !tracked.iter().any(|p| p == ALLOWED_SIGNERS) {
        return Err(format!("{ALLOWED_SIGNERS} is not tracked"));
    }
    let (_, policy) = read_tracked(root, protected::PATH)?;
    let prot = protected::parse(std::str::from_utf8(&policy).map_err(|_| "policy not UTF-8")?);
    if prot.is_empty() {
        return Err("protected-paths list is empty".into());
    }
    let mut guard_lines = String::new();
    let mut count = 0usize;
    let mut locks = Vec::new();
    for p in &tracked {
        let in_locks = p.starts_with("locks/");
        if !(protected::is_protected(p, &prot) || in_locks) {
            continue;
        }
        let (mode, data) = read_tracked(root, p)?;
        let h = sha256_hex(&data);
        if protected::is_protected(p, &prot) {
            guard_lines.push_str(&format!("{mode} {h} {p}\n"));
            count += 1;
        }
        if in_locks {
            locks.push((p.clone(), h));
        }
    }
    let (_, allowed) = read_tracked(root, ALLOWED_SIGNERS)?;
    let allowed_text = std::str::from_utf8(&allowed).map_err(|_| "allowed_signers not UTF-8")?;
    let public_key = match flynn_pub {
        None => PLACEHOLDER.to_string(),
        Some(line) => {
            let k = sshsig::PublicKey::from_openssh(line.trim()).map_err(|e| e.to_string())?;
            if k.alg != sshsig::ALG_SK {
                return Err("the FLYNN KEY must be a security-key (sk-ecdsa) P-256 key".into());
            }
            let signers = AllowedSigners::parse(allowed_text)?;
            if !signers.signers.iter().any(|s| s.key.blob == k.blob) {
                return Err(format!(
                    "the FLYNN KEY ({}) is not in {ALLOWED_SIGNERS}; add it first",
                    k.fingerprint()
                ));
            }
            // Type and key data only: a comment could carry a host name.
            let mut it = line.split_whitespace();
            format!("{} {}", it.next().unwrap_or(""), it.next().unwrap_or(""))
        }
    };
    let (_, baseline) = read_tracked(root, RULESET_BASELINE)?;
    let rs = ruleset_summary(std::str::from_utf8(&baseline).map_err(|_| "baseline not UTF-8")?)?;

    let mut o = String::new();
    o.push_str("# MIRACLE: the first FLYNN KEY signature over the gate's trust state.\n");
    o.push_str("# Generated by `flynn miracle`; signed with `flynn sign locks/miracle.toml`.\n");
    o.push_str("# Do not edit by hand: the signature covers these exact bytes.\n");
    o.push_str(&format!(
        "# [flynn] public_key: the FLYNN KEY, type {} (Secure Enclave).\n",
        sshsig::ALG_SK
    ));
    o.push_str(&format!("format = {}\n\n", q(FORMAT)?));
    o.push_str("[flynn]\n");
    o.push_str(&format!("public_key = {}\n", q(&public_key)?));
    o.push_str(&format!(
        "allowed_signers_sha256 = {}\n\n",
        q(&sha256_hex(&allowed))?
    ));
    o.push_str("[guard]\n");
    o.push_str(&format!("policy_sha256 = {}\n", q(&sha256_hex(&policy))?));
    o.push_str(&format!(
        "paths_sha256 = {}\n",
        q(&sha256_hex(guard_lines.as_bytes()))?
    ));
    o.push_str(&format!("paths_count = {count}\n\n"));
    o.push_str("[locks]\n");
    for (p, h) in &locks {
        o.push_str(&format!("{} = {}\n", q(p)?, q(h)?));
    }
    o.push_str("\n[ruleset]\n");
    for (k, v) in &rs {
        o.push_str(&format!("{k} = {}\n", q(v)?));
    }
    o.push_str("\n[portal]\n");
    o.push_str(&format!("repo = {}\n", q(repo)?));
    o.push_str(&format!("workflow = {}\n", q(PORTAL_WORKFLOW)?));
    o.push_str(&format!("ref = {}\n", q(PORTAL_REF)?));
    o.push_str(&format!("predicate_type = {}\n\n", q(PORTAL_PREDICATE)?));
    o.push_str("[not_built]\n");
    o.push_str(&format!("yori_seed = {}\n", q(NOT_BUILT)?));
    o.push_str(&format!("zoo = {}\n", q(NOT_BUILT)?));
    Ok(o)
}

/// Parse the restricted TOML that `compute` writes: comments, `[section]`
/// headers, and `key = "string"` / `key = integer` lines. Keys are
/// `section.key`. Anything else is an error.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut section = String::new();
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim();
        let n = i + 1;
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || s.is_empty() {
                return Err(format!("miracle line {n}: bad section"));
            }
            section = s.to_string();
            continue;
        }
        let (k, v) = l
            .split_once(" = ")
            .ok_or(format!("miracle line {n}: not key = value"))?;
        let k = unquote(k).unwrap_or_else(|| k.to_string());
        let v = match unquote(v) {
            Some(s) => s,
            None if v.bytes().all(|b| b.is_ascii_digit()) && !v.is_empty() => v.to_string(),
            None => return Err(format!("miracle line {n}: bad value")),
        };
        let key = if section.is_empty() {
            k
        } else {
            format!("{section}.{k}")
        };
        if out.insert(key, v).is_some() {
            return Err(format!("miracle line {n}: duplicate key"));
        }
    }
    Ok(out)
}

fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                _ => return None,
            },
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// Stage-0 MIRACLE check over a directory holding `miracle.toml`,
/// `miracle.toml.sig` and `allowed_signers` (normally `locks/`).
/// Returns a one-line summary.
pub fn verify(locks_dir: &Path) -> Result<String, String> {
    let rd = |name: &str| {
        std::fs::read(locks_dir.join(name))
            .map_err(|e| format!("{}/{name}: {e}", locks_dir.display()))
    };
    let toml_bytes = rd("miracle.toml")?;
    let toml = std::str::from_utf8(&toml_bytes).map_err(|_| "miracle.toml is not UTF-8")?;
    let fields = parse(toml)?;
    let get = |k: &str| fields.get(k).ok_or(format!("miracle.toml: missing {k}"));
    if get("format")? != FORMAT {
        return Err(format!("miracle.toml: format must be {FORMAT}"));
    }
    let pk_line = get("flynn.public_key")?;
    if pk_line.starts_with("PLACEHOLDER") {
        return Err("MIRACLE is not set up yet (placeholder key); the gate fails closed until the FLYNN KEY signs it".into());
    }
    let sig = rd("miracle.toml.sig").map_err(|e| format!("MIRACLE is not signed: {e}"))?;
    let sig = String::from_utf8(sig).map_err(|_| "miracle.toml.sig is not UTF-8")?;
    let allowed = rd("allowed_signers")?;
    if sha256_hex(&allowed) != *get("flynn.allowed_signers_sha256")? {
        return Err("allowed_signers changed since the MIRACLE was signed (re-sign the MIRACLE in the same PR)".into());
    }
    let signers = AllowedSigners::parse(
        std::str::from_utf8(&allowed).map_err(|_| "allowed_signers is not UTF-8")?,
    )?;
    let v = signers.verify(&toml_bytes, &sig, crate::manifest::NAMESPACE)?;
    let named = sshsig::PublicKey::from_openssh(pk_line)
        .map_err(|e| format!("miracle.toml public_key: {e}"))?;
    if named.fingerprint() != v.fingerprint {
        return Err("MIRACLE was signed by a key other than the FLYNN KEY it names".into());
    }
    Ok(format!(
        "MIRACLE ok: signed by {} ({}), flags 0x{:02x}; allowed_signers matches",
        v.principals, v.fingerprint, v.flags
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_in_baseline_matches_the_live_ruleset_shape() {
        let s = ruleset_summary(include_str!("../../../locks/ruleset-baseline.json")).unwrap();
        assert_eq!(s["name"], "main-tower");
        assert_eq!(s["bypass"], "Integration 6012624 always");
    }

    #[test]
    fn baseline_rejects_drift() {
        let good = include_str!("../../../locks/ruleset-baseline.json");
        for (from, to) in [
            ("\"active\"", "\"evaluate\""),
            ("\"always\"", "\"pull_request\""),
            ("\"non_fast_forward\"", "\"creation\""),
            ("\"ci-ok\"", "\"ci\""),
        ] {
            assert!(good.contains(from), "{from}");
            assert!(
                ruleset_summary(&good.replacen(from, to, 1)).is_err(),
                "{from}"
            );
        }
    }

    #[test]
    fn restricted_toml_parser() {
        let t = "# c\nformat = \"x\"\n\n[a]\nk = \"v \\\"q\\\"\"\nn = 12\n[locks]\n\"locks/a b\" = \"h\"\n";
        let m = parse(t).unwrap();
        assert_eq!(m["format"], "x");
        assert_eq!(m["a.k"], "v \"q\"");
        assert_eq!(m["a.n"], "12");
        assert_eq!(m["locks.locks/a b"], "h");
        assert!(parse("k = v\n").is_err());
        assert!(parse("k = \"a\"\nk = \"b\"\n").is_err());
        assert!(parse("[a b]\n").is_err());
    }
}

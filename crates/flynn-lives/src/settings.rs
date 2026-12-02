//! The nightly settings audit (D-052): GitHub's live settings against a
//! FLYNN-signed baseline file.
//!
//! Three steps, each pure and tested on recorded API responses:
//! 1. [`collect`]: GET every settings endpoint with the job's own token and
//!    keep status and body (a refused read is recorded, not hidden).
//! 2. [`snapshot`]: normalize the responses into named *sections*. A section
//!    that could not be read is a *gap*, with the permission it needs.
//! 3. [`audit`]: check the baseline's signature (FLYNN KEY, namespace
//!    `grid-guard`, signers on main, pinned fingerprint), compare section by
//!    section, and report every drifted field by its path.
//!
//! A gap fails the run unless the signed baseline lists the section under
//! `accepted_gaps`, so a blind spot is always a decision Joshua signed.
//! Account ids (reviewer ids, bot ids) never appear in the baseline: they are
//! stored as short hashes, except the few values listed in [`PLAIN_VARS`].

use crate::api::{Api, Resp};
use flynn::manifest::NAMESPACE;
use flynn::signers::AllowedSigners;
use flynn::util::sha256_hex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Format 2 adds `serial` (W-6): a signed, increasing number. The ledger
/// keeps the highest serial seen, so an older signed baseline cannot be
/// replayed.
pub const FORMAT: &str = "flynn-settings-baseline/2";
pub const BASELINE_PATH: &str = "locks/settings-baseline.json";
pub const SIG_PATH: &str = "locks/settings-baseline.json.sig";
pub const RULESET_NAME: &str = "main-tower";
pub const GUARD_ENV: &str = "guard-approve";
/// The environment that holds the read-only audit App's secrets (W-3).
pub const AUDIT_ENV: &str = "flynn-audit";
/// The ledger branch (W-5).
pub const LEDGER_BRANCH: &str = "flynn-ledger";
/// Repo variables whose values are public (a key fingerprint, an App id) and
/// are kept readable in the baseline. Every other value is stored as sha256.
pub const PLAIN_VARS: [&str; 2] = ["FLYNN_KEY_FP", "SAILER_APP_ID"];

/// Which permission a section needs when the job's token cannot read it.
pub fn needs(section: &str) -> &'static str {
    match section {
        "repo" => "Metadata: read",
        "rulesets" | "effective_rules_main" | "effective_rules_ledger" | "branch_main" => {
            "Metadata: read (public repo) or Administration: read"
        }
        "ruleset_bypass" => {
            "repository Administration: read (a GitHub App or fine-grained token; GITHUB_TOKEN cannot see bypass actors)"
        }
        "branch_protection" => "repository Administration: read",
        "environments" | "environment_branch_policies" => {
            "repository Actions: read (GITHUB_TOKEN `actions: read`)"
        }
        "environment_variables" => "repository Variables: read (not available to GITHUB_TOKEN)",
        "actions_permissions" => "repository Administration: read (not available to GITHUB_TOKEN)",
        "installed_apps" => {
            "organization Administration: read (list app installations; not available to GITHUB_TOKEN)"
        }
        "repo_vars" => "the workflow must pass toJSON(vars) in env VARS_JSON",
        _ => "unknown",
    }
}

fn h12(s: &str) -> String {
    sha256_hex(s.as_bytes())[..12].to_string()
}

/// Percent-encode a path segment (environment names).
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn strs<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

// ---------------------------------------------------------------- collect

/// key -> response, as written by `flynn-lives collect`.
pub type Collected = BTreeMap<String, Resp>;

pub fn collect(api: &dyn Api, repo: &str, org: &str) -> Result<Collected, String> {
    let mut c = Collected::new();
    let get = |c: &mut Collected, key: String, path: String| -> Result<Resp, String> {
        let r = api.get(&path)?;
        c.insert(key, r.clone());
        Ok(r)
    };
    let r = get(&mut c, "repo".into(), format!("repos/{repo}"))?;
    let default = if r.ok() {
        strs(&r.body, "default_branch").to_string()
    } else {
        String::new()
    };
    let default = if default.is_empty() {
        "main".to_string()
    } else {
        default
    };
    let list = get(
        &mut c,
        "rulesets".into(),
        format!("repos/{repo}/rulesets?per_page=100"),
    )?;
    if let (true, Some(items)) = (list.ok(), list.body.as_array()) {
        for it in items {
            if let Some(id) = it.get("id").and_then(Value::as_u64) {
                get(
                    &mut c,
                    format!("ruleset:{id}"),
                    format!("repos/{repo}/rulesets/{id}"),
                )?;
            }
        }
    }
    get(
        &mut c,
        "rules_main".into(),
        format!("repos/{repo}/rules/branches/{}", enc(&default)),
    )?;
    get(
        &mut c,
        "rules_ledger".into(),
        format!("repos/{repo}/rules/branches/{LEDGER_BRANCH}"),
    )?;
    get(
        &mut c,
        "branch_main".into(),
        format!("repos/{repo}/branches/{}", enc(&default)),
    )?;
    get(
        &mut c,
        "branch_protection".into(),
        format!("repos/{repo}/branches/{}/protection", enc(&default)),
    )?;
    let envs = get(
        &mut c,
        "environments".into(),
        format!("repos/{repo}/environments?per_page=100"),
    )?;
    if let (true, Some(items)) = (envs.ok(), envs.body["environments"].as_array()) {
        for e in items {
            let n = strs(e, "name");
            if n.is_empty() {
                continue;
            }
            get(
                &mut c,
                format!("env_vars:{n}"),
                format!("repos/{repo}/environments/{}/variables", enc(n)),
            )?;
            get(
                &mut c,
                format!("env_branches:{n}"),
                format!(
                    "repos/{repo}/environments/{}/deployment-branch-policies",
                    enc(n)
                ),
            )?;
        }
    }
    get(
        &mut c,
        "actions_permissions".into(),
        format!("repos/{repo}/actions/permissions"),
    )?;
    get(
        &mut c,
        "actions_workflow".into(),
        format!("repos/{repo}/actions/permissions/workflow"),
    )?;
    get(
        &mut c,
        "installations".into(),
        format!("orgs/{org}/installations?per_page=100"),
    )?;
    Ok(c)
}

// --------------------------------------------------------------- snapshot

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Snapshot {
    pub sections: BTreeMap<String, Value>,
    /// section -> why it could not be read
    pub gaps: BTreeMap<String, String>,
}

pub fn norm_var(name: &str, value: &str) -> Value {
    if PLAIN_VARS.contains(&name) {
        json!({ "value": value })
    } else {
        json!({ "sha256": sha256_hex(value.as_bytes()) })
    }
}

fn norm_vars(m: &BTreeMap<String, String>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), norm_var(k, v))).collect())
}

fn strip_urls(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| k.as_str() != "url" && !k.ends_with("_url"))
                .map(|(k, x)| (k.clone(), strip_urls(x)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(strip_urls).collect()),
        o => o.clone(),
    }
}

fn norm_env(e: &Value) -> Value {
    let empty = vec![];
    let rules = e["protection_rules"].as_array().unwrap_or(&empty);
    let rule = |t: &str| rules.iter().find(|r| strs(r, "type") == t);
    let mut reviewers: Vec<String> = rule("required_reviewers")
        .and_then(|r| r["reviewers"].as_array())
        .map(|a| {
            a.iter()
                .map(|x| {
                    format!(
                        "{}:{}",
                        strs(x, "type"),
                        h12(&x["reviewer"]
                            .get("id")
                            .map(Value::to_string)
                            .unwrap_or_default())
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    reviewers.sort();
    let dbp = match e.get("deployment_branch_policy") {
        Some(Value::Object(m)) => json!({
            "protected_branches": m.get("protected_branches").and_then(Value::as_bool),
            "custom_branch_policies": m.get("custom_branch_policies").and_then(Value::as_bool),
        }),
        _ => Value::Null,
    };
    json!({
        "can_admins_bypass": e.get("can_admins_bypass").and_then(Value::as_bool),
        "reviewers": reviewers,
        "prevent_self_review": rule("required_reviewers").and_then(|r| r.get("prevent_self_review")).and_then(Value::as_bool).unwrap_or(false),
        "wait_timer": rule("wait_timer").and_then(|r| r.get("wait_timer")).and_then(Value::as_u64).unwrap_or(0),
        "branch_policy_rule": rule("branch_policy").is_some(),
        "deployment_branch_policy": dbp,
    })
}

fn gap(s: &mut Snapshot, sec: &str, why: String) {
    s.gaps.insert(sec.to_string(), why);
}

/// Normalize collected responses (and the workflow's `vars`, if given).
pub fn snapshot(c: &Collected, vars: Option<&BTreeMap<String, String>>) -> Snapshot {
    let mut s = Snapshot::default();
    let ok = |k: &str| c.get(k).filter(|r| r.ok());
    let why = |k: &str| match c.get(k) {
        Some(r) => format!("HTTP {} on {k}", r.status),
        None => format!("{k} was not collected"),
    };

    // repo
    match ok("repo") {
        Some(r) => {
            s.sections.insert(
                "repo".into(),
                json!({
                    "default_branch": strs(&r.body, "default_branch"),
                    "visibility": strs(&r.body, "visibility"),
                }),
            );
        }
        None => gap(&mut s, "repo", why("repo")),
    }

    // rulesets, bypass actors, effective rules
    let mut names_by_id: BTreeMap<u64, String> = BTreeMap::new();
    match ok("rulesets") {
        None => {
            gap(&mut s, "rulesets", why("rulesets"));
            gap(&mut s, "ruleset_bypass", why("rulesets"));
        }
        Some(list) => {
            let mut rs = Map::new();
            let mut bypass = Map::new();
            let mut bypass_gap = false;
            let mut detail_gap: Option<String> = None;
            for it in list.body.as_array().map(Vec::as_slice).unwrap_or_default() {
                let id = it.get("id").and_then(Value::as_u64).unwrap_or(0);
                let name = strs(it, "name").to_string();
                names_by_id.insert(id, name.clone());
                let key = format!("ruleset:{id}");
                let Some(d) = ok(&key) else {
                    detail_gap = Some(why(&key));
                    continue;
                };
                let mut entry = json!({
                    "target": strs(&d.body, "target"),
                    "enforcement": strs(&d.body, "enforcement"),
                    "conditions": strip_urls(&d.body["conditions"]),
                    "rules": strip_urls(&d.body["rules"]),
                });
                if rs.contains_key(&name) {
                    detail_gap = Some(format!("two rulesets are named {name:?}"));
                    entry = Value::Null;
                }
                rs.insert(name.clone(), entry);
                match d.body.get("bypass_actors") {
                    Some(b) => {
                        bypass.insert(name, strip_urls(b));
                    }
                    None => bypass_gap = true,
                }
            }
            match detail_gap {
                Some(w) => gap(&mut s, "rulesets", w),
                None => {
                    s.sections.insert("rulesets".into(), Value::Object(rs));
                }
            }
            if bypass_gap {
                gap(
                    &mut s,
                    "ruleset_bypass",
                    "the ruleset response carries no bypass_actors for this token".into(),
                );
            } else {
                s.sections
                    .insert("ruleset_bypass".into(), Value::Object(bypass));
            }
        }
    }
    for (key, sec) in [
        ("rules_main", "effective_rules_main"),
        ("rules_ledger", "effective_rules_ledger"),
    ] {
        match ok(key).and_then(|r| r.body.as_array()) {
            Some(a) => {
                let mut v: Vec<String> = a
                    .iter()
                    .map(|r| {
                        let id = r.get("ruleset_id").and_then(Value::as_u64).unwrap_or(0);
                        format!(
                            "{}@{}/{}",
                            strs(r, "type"),
                            strs(r, "ruleset_source"),
                            names_by_id
                                .get(&id)
                                .cloned()
                                .unwrap_or_else(|| format!("id:{id}"))
                        )
                    })
                    .collect();
                v.sort();
                s.sections.insert(sec.into(), json!(v));
            }
            None => gap(&mut s, sec, why(key)),
        }
    }
    match ok("branch_main") {
        Some(r) => {
            s.sections.insert(
                "branch_main".into(),
                json!({
                    "name": strs(&r.body, "name"),
                    "protected": r.body.get("protected").and_then(Value::as_bool),
                }),
            );
        }
        None => gap(&mut s, "branch_main", why("branch_main")),
    }
    match c.get("branch_protection") {
        Some(r) if r.ok() => {
            s.sections
                .insert("branch_protection".into(), strip_urls(&r.body));
        }
        Some(r) if r.status == 404 && strs(&r.body, "message") == "Branch not protected" => {
            s.sections.insert("branch_protection".into(), json!("none"));
        }
        _ => gap(&mut s, "branch_protection", why("branch_protection")),
    }

    // environments
    match ok("environments").and_then(|r| r.body["environments"].as_array()) {
        None => {
            for sec in [
                "environments",
                "environment_branch_policies",
                "environment_variables",
            ] {
                gap(&mut s, sec, why("environments"));
            }
        }
        Some(list) => {
            let mut envs = Map::new();
            let mut pol = Map::new();
            let mut evars = Map::new();
            let (mut pol_gap, mut var_gap) = (None, None);
            for e in list {
                let n = strs(e, "name").to_string();
                envs.insert(n.clone(), norm_env(e));
                match ok(&format!("env_branches:{n}")) {
                    Some(r) => {
                        let mut v: Vec<String> = r.body["branch_policies"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                            .iter()
                            .map(|p| format!("{}:{}", strs(p, "type"), strs(p, "name")))
                            .collect();
                        v.sort();
                        pol.insert(n.clone(), json!(v));
                    }
                    None => pol_gap = Some(why(&format!("env_branches:{n}"))),
                }
                match ok(&format!("env_vars:{n}")) {
                    Some(r) => {
                        let m: BTreeMap<String, String> = r.body["variables"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                            .iter()
                            .map(|v| (strs(v, "name").to_string(), strs(v, "value").to_string()))
                            .collect();
                        evars.insert(n, norm_vars(&m));
                    }
                    None => var_gap = Some(why(&format!("env_vars:{n}"))),
                }
            }
            s.sections
                .insert("environments".into(), Value::Object(envs));
            match pol_gap {
                Some(w) => gap(&mut s, "environment_branch_policies", w),
                None => {
                    s.sections
                        .insert("environment_branch_policies".into(), Value::Object(pol));
                }
            }
            match var_gap {
                Some(w) => gap(&mut s, "environment_variables", w),
                None => {
                    s.sections
                        .insert("environment_variables".into(), Value::Object(evars));
                }
            }
        }
    }

    // Actions permissions
    match (ok("actions_permissions"), ok("actions_workflow")) {
        (Some(a), Some(w)) => {
            s.sections.insert("actions_permissions".into(), json!({
                "enabled": a.body.get("enabled").and_then(Value::as_bool),
                "allowed_actions": strs(&a.body, "allowed_actions"),
                "sha_pinning_required": a.body.get("sha_pinning_required").and_then(Value::as_bool),
                "default_workflow_permissions": strs(&w.body, "default_workflow_permissions"),
                "can_approve_pull_request_reviews": w.body.get("can_approve_pull_request_reviews").and_then(Value::as_bool),
            }));
        }
        _ => gap(
            &mut s,
            "actions_permissions",
            format!(
                "{}; {}",
                why("actions_permissions"),
                why("actions_workflow")
            ),
        ),
    }

    // installed Apps
    match ok("installations").and_then(|r| r.body["installations"].as_array()) {
        Some(list) => {
            let mut v: Vec<Value> = list
                .iter()
                .map(|i| {
                    let mut events: Vec<&str> = i["events"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(Value::as_str)
                        .collect();
                    events.sort_unstable();
                    json!({
                        "app_slug": strs(i, "app_slug"),
                        "app_id": i.get("app_id").and_then(Value::as_u64),
                        "repository_selection": strs(i, "repository_selection"),
                        "permissions": i.get("permissions").cloned().unwrap_or(Value::Null),
                        "events": events,
                        "suspended": !i.get("suspended_at").is_none_or(Value::is_null),
                    })
                })
                .collect();
            v.sort_by(|a, b| strs(a, "app_slug").cmp(strs(b, "app_slug")));
            s.sections.insert("installed_apps".into(), json!(v));
        }
        None => gap(&mut s, "installed_apps", why("installations")),
    }

    // repo variables, as the workflow sees them
    match vars {
        Some(m) => {
            s.sections.insert("repo_vars".into(), norm_vars(m));
        }
        None => gap(&mut s, "repo_vars", "VARS_JSON was not provided".into()),
    }
    s
}

// --------------------------------------------------------------- baseline

#[derive(Debug, Clone, PartialEq)]
pub struct Baseline {
    /// 1, 2, ...: each new baseline Joshua signs takes the next number.
    pub serial: u64,
    pub accepted_gaps: BTreeSet<String>,
    pub sections: BTreeMap<String, Value>,
}

/// Rebuild a value with every object's keys sorted (stable text).
pub fn sorted(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let b: BTreeMap<&String, Value> = m.iter().map(|(k, x)| (k, sorted(x))).collect();
            Value::Object(b.into_iter().map(|(k, x)| (k.clone(), x)).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
        o => o.clone(),
    }
}

pub fn render_baseline(b: &Baseline) -> String {
    let v = sorted(&json!({
        "format": FORMAT,
        "serial": b.serial,
        "accepted_gaps": b.accepted_gaps.iter().collect::<Vec<_>>(),
        "sections": b.sections,
    }));
    let mut s = serde_json::to_string_pretty(&v).expect("baseline serializes");
    s.push('\n');
    s
}

pub fn parse_baseline(text: &str) -> Result<Baseline, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("baseline: {e}"))?;
    if strs(&v, "format") != FORMAT {
        return Err(format!("baseline: format must be {FORMAT}"));
    }
    let gaps = v["accepted_gaps"]
        .as_array()
        .ok_or("baseline: accepted_gaps must be a list")?
        .iter()
        .map(|g| {
            g.as_str()
                .map(str::to_string)
                .ok_or("baseline: accepted_gaps holds a non-string")
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let sections = v["sections"]
        .as_object()
        .ok_or("baseline: sections must be an object")?
        .iter()
        .map(|(k, x)| (k.clone(), x.clone()))
        .collect();
    let serial = v["serial"]
        .as_u64()
        .filter(|n| *n >= 1)
        .ok_or("baseline: serial must be a number from 1 up")?;
    let b = Baseline {
        serial,
        accepted_gaps: gaps,
        sections,
    };
    if render_baseline(&b) != text {
        return Err(
            "baseline is not in canonical form (regenerate it with `flynn-lives baseline`)".into(),
        );
    }
    Ok(b)
}

/// What a token without the audit App cannot read (W-3): accepted as blind
/// spots only while the App does not exist.
pub const GITHUB_TOKEN_GAPS: [&str; 4] = [
    "ruleset_bypass",
    "environment_variables",
    "actions_permissions",
    "installed_apps",
];

/// `--accept-gaps`: a comma list, or `auto` (the GITHUB_TOKEN blind spots
/// without the App, none with it).
pub fn accept_list(arg: &str, with_app: bool) -> Vec<String> {
    match arg {
        "auto" if with_app => Vec::new(),
        "auto" => GITHUB_TOKEN_GAPS.iter().map(|s| s.to_string()).collect(),
        list => list
            .split(',')
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

/// Build a baseline from a snapshot. `accept` must name gaps that exist;
/// `serial` must be higher than the last signed baseline's.
pub fn make_baseline(snap: &Snapshot, accept: &[String], serial: u64) -> Result<Baseline, String> {
    if serial == 0 {
        return Err("serial must be a number from 1 up".into());
    }
    for a in accept {
        if !snap.gaps.contains_key(a) {
            return Err(format!(
                "{a:?} is not a gap in this snapshot (gaps: {:?})",
                snap.gaps.keys().collect::<Vec<_>>()
            ));
        }
    }
    Ok(Baseline {
        serial,
        accepted_gaps: accept.iter().cloned().collect(),
        sections: snap.sections.clone(),
    })
}

/// W-6: the baseline must not be older than the newest one the ledger has
/// sealed (same serial: the same bytes).
pub fn check_serial(
    base: &Baseline,
    text: &str,
    ledger: &[crate::ledger::Record],
) -> Result<(), String> {
    let Some((mark, digest)) = crate::ledger::baseline_mark(ledger) else {
        return Ok(());
    };
    let mine = flynn::util::sha256_tag(text.as_bytes());
    if base.serial < mark {
        return Err(format!(
            "baseline serial {} is older than serial {mark}, already sealed in the ledger (an old baseline put back?)",
            base.serial
        ));
    }
    if base.serial == mark && mine != digest {
        return Err(format!(
            "baseline serial {mark} differs from the baseline sealed under that serial"
        ));
    }
    Ok(())
}

/// Check the FLYNN KEY signature over the exact baseline bytes.
pub fn verify_baseline(
    text: &str,
    sig: &str,
    allowed_signers: &str,
    pinned_fp: &str,
) -> Result<String, String> {
    let allowed = AllowedSigners::parse(allowed_signers)?;
    let v = allowed.verify(text.as_bytes(), sig, NAMESPACE)?;
    flynn::check_pin(pinned_fp, &v)?;
    Ok(v.fingerprint)
}

// ------------------------------------------------------------------ audit

fn flatten(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                flatten(
                    &if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    },
                    x,
                    out,
                );
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for (i, x) in a.iter().enumerate() {
                flatten(&format!("{prefix}[{i}]"), x, out);
            }
        }
        o => {
            out.insert(prefix.to_string(), o.to_string());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub field: String,
    pub live: String,
    pub baseline: String,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub drift: Vec<Drift>,
    /// Blind spots not accepted by the baseline: (section, why, what it needs).
    pub unaccepted_gaps: Vec<Gap>,
    /// Accepted blind spots, for the summary.
    pub accepted_gaps: Vec<String>,
    /// Failures that are not field drift (signature, invariants, consistency).
    pub errors: Vec<String>,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.drift.is_empty() && self.unaccepted_gaps.is_empty() && self.errors.is_empty()
    }
}

fn short(s: &str) -> String {
    flynn::util::clean(s, 90)
}

/// (section, why unreadable, what it needs)
pub type Gap = (String, String, String);

pub fn compare(live: &Snapshot, base: &Baseline) -> (Vec<Drift>, Vec<Gap>, Vec<String>) {
    let mut drift = Vec::new();
    let mut unaccepted = Vec::new();
    let mut accepted = Vec::new();
    for (sec, why) in &live.gaps {
        if base.accepted_gaps.contains(sec) {
            accepted.push(sec.clone());
        } else {
            unaccepted.push((sec.clone(), why.clone(), needs(sec).to_string()));
        }
    }
    let all: BTreeSet<&String> = live.sections.keys().chain(base.sections.keys()).collect();
    for sec in all {
        if live.gaps.contains_key(sec) {
            continue; // unreadable tonight: reported as a gap, not compared
        }
        let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
        if let Some(v) = live.sections.get(sec) {
            flatten(sec, v, &mut a);
        } else {
            a.insert(sec.clone(), "absent".into());
        }
        if let Some(v) = base.sections.get(sec) {
            flatten(sec, v, &mut b);
        } else {
            b.insert(sec.clone(), "absent".into());
        }
        let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for k in keys {
            let (x, y) = (a.get(k), b.get(k));
            if x != y {
                drift.push(Drift {
                    field: k.clone(),
                    live: x.map_or("absent".into(), |s| short(s)),
                    baseline: y.map_or("absent".into(), |s| short(s)),
                });
            }
        }
    }
    (drift, unaccepted, accepted)
}

/// Checks that hold whatever the baseline says (the settings the gate's own
/// workflows rely on).
pub fn invariants(live: &Snapshot, vars: Option<&BTreeMap<String, String>>) -> Vec<String> {
    let mut e = Vec::new();
    if let Some(envs) = live.sections.get("environments") {
        match envs.get(GUARD_ENV) {
            None => e.push(format!("environment {GUARD_ENV} does not exist")),
            Some(g) => {
                if g["can_admins_bypass"] != json!(false) {
                    e.push(format!(
                        "environments.{GUARD_ENV}.can_admins_bypass must be false"
                    ));
                }
                let r = g["reviewers"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                if r.len() != 1 || !r[0].as_str().is_some_and(|x| x.starts_with("User:")) {
                    e.push(format!(
                        "environments.{GUARD_ENV}.reviewers must be exactly one User"
                    ));
                } else if let Some(id) = vars.and_then(|m| m.get("GUARD_APPROVER_ID"))
                    && r[0].as_str() != Some(&format!("User:{}", h12(id)))
                {
                    e.push(format!(
                        "environments.{GUARD_ENV}.reviewers is not the user in GUARD_APPROVER_ID"
                    ));
                }
            }
        }
        // W-3: the audit App's secrets are usable from main only.
        if let Some(a) = envs.get(AUDIT_ENV) {
            if a["deployment_branch_policy"]["custom_branch_policies"] != json!(true) {
                e.push(format!(
                    "environments.{AUDIT_ENV} must allow selected branches only (deployment branch policy)"
                ));
            }
            if let Some(p) = live.sections.get("environment_branch_policies")
                && p.get(AUDIT_ENV) != Some(&json!(["branch:main"]))
            {
                e.push(format!(
                    "environment_branch_policies.{AUDIT_ENV} must be exactly the branch main"
                ));
            }
        }
    }
    // W-5: the ledger branch is append-only at the git level, with no bypass.
    if let Some(rules) = live
        .sections
        .get("effective_rules_ledger")
        .and_then(Value::as_array)
    {
        let rules: Vec<&str> = rules.iter().filter_map(Value::as_str).collect();
        for want in ["deletion", "non_fast_forward"] {
            if !rules.iter().any(|r| r.starts_with(&format!("{want}@"))) {
                e.push(format!(
                    "branch {LEDGER_BRANCH} has no `{want}` rule (a ruleset with no bypass must protect it)"
                ));
            }
        }
        if let Some(bypass) = live.sections.get("ruleset_bypass") {
            for r in &rules {
                let name = r.rsplit_once('/').map_or("", |(_, n)| n);
                if bypass
                    .get(name)
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
                {
                    e.push(format!(
                        "ruleset {name:?} protecting {LEDGER_BRANCH} has bypass actors"
                    ));
                }
            }
        }
    }
    e
}

/// The checked-in ruleset baseline and the signed settings baseline must agree.
pub fn ruleset_consistency(base: &Baseline, ruleset_json: &str) -> Vec<String> {
    let mut e = Vec::new();
    let v: Value = match serde_json::from_str(ruleset_json) {
        Ok(v) => v,
        Err(x) => return vec![format!("locks/ruleset-baseline.json: {x}")],
    };
    if let Some(r) = base
        .sections
        .get("rulesets")
        .and_then(|m| m.get(RULESET_NAME))
    {
        for k in ["target", "enforcement", "conditions", "rules"] {
            if sorted(&r[k]) != sorted(&v[k]) {
                e.push(format!("rulesets.{RULESET_NAME}.{k} in the signed baseline differs from locks/ruleset-baseline.json"));
            }
        }
    } else {
        e.push(format!("the signed baseline has no ruleset {RULESET_NAME}"));
    }
    if let Some(b) = base
        .sections
        .get("ruleset_bypass")
        .and_then(|m| m.get(RULESET_NAME))
        && sorted(b) != sorted(&v["bypass_actors"])
    {
        e.push(format!("ruleset_bypass.{RULESET_NAME} in the signed baseline differs from locks/ruleset-baseline.json"));
    }
    e
}

pub struct AuditInput<'a> {
    /// The sealed ledger: its highest baseline serial is the floor (W-6).
    pub ledger: &'a [crate::ledger::Record],
    pub collected: &'a Collected,
    pub vars: Option<&'a BTreeMap<String, String>>,
    pub baseline_text: &'a str,
    pub baseline_sig: &'a str,
    pub allowed_signers: &'a str,
    pub flynn_key_fp: &'a str,
    pub ruleset_baseline: Option<&'a str>,
}

pub fn audit(inp: &AuditInput) -> Outcome {
    let mut o = Outcome::default();
    if let Err(e) = verify_baseline(
        inp.baseline_text,
        inp.baseline_sig,
        inp.allowed_signers,
        inp.flynn_key_fp,
    ) {
        o.errors.push(format!("baseline signature: {e}"));
        return o;
    }
    let base = match parse_baseline(inp.baseline_text) {
        Ok(b) => b,
        Err(e) => {
            o.errors.push(e);
            return o;
        }
    };
    if let Err(e) = check_serial(&base, inp.baseline_text, inp.ledger) {
        o.errors.push(e);
        return o;
    }
    let live = snapshot(inp.collected, inp.vars);
    let (drift, unaccepted, accepted) = compare(&live, &base);
    o.drift = drift;
    o.unaccepted_gaps = unaccepted;
    o.accepted_gaps = accepted;
    o.errors.extend(invariants(&live, inp.vars));
    if let Some(r) = inp.ruleset_baseline {
        o.errors.extend(ruleset_consistency(&base, r));
    }
    o
}

pub fn render(o: &Outcome) -> String {
    let mut s = String::from("## FLYNN LIVES: settings audit\n\n");
    if o.ok() {
        s.push_str("No drift from the signed baseline.\n");
    }
    for e in &o.errors {
        s.push_str(&format!("- FAIL {e}\n"));
    }
    for d in &o.drift {
        s.push_str(&format!(
            "- DRIFT `{}`: live {}, signed baseline {}\n",
            d.field, d.live, d.baseline
        ));
    }
    for (sec, why, need) in &o.unaccepted_gaps {
        s.push_str(&format!(
            "- UNREADABLE `{sec}` ({why}); needs {need}. Not in the baseline's accepted_gaps.\n"
        ));
    }
    for g in &o.accepted_gaps {
        s.push_str(&format!(
            "- not verified (accepted in the signed baseline): `{g}`, needs {}\n",
            needs(g)
        ));
    }
    s
}

//! Settings audit on recorded, synthetic API responses (no network).

use flynn::manifest::NAMESPACE;
use flynn_lives::api::{Recorded, Resp};
use flynn_lives::settings::{self, AuditInput, Baseline, Collected};
use flynn_testkit::TestKey;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const REPO: &str = "example-org/example-repo";

fn resp(status: u16, body: Value) -> Resp {
    Resp {
        status,
        body,
        link: None,
    }
}

fn ruleset_body() -> Value {
    json!({
        "id": 1, "name": "main-tower", "target": "branch", "source_type": "Repository",
        "source": REPO, "enforcement": "active",
        "conditions": { "ref_name": { "exclude": [], "include": ["~DEFAULT_BRANCH"] } },
        "rules": [
            { "type": "deletion" }, { "type": "non_fast_forward" }, { "type": "update" },
            { "type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": false, "do_not_enforce_on_create": false,
                "required_status_checks": [{ "context": "ci-ok", "integration_id": 4242 }] } }
        ],
        "bypass_actors": [{ "actor_id": 4242, "actor_type": "Integration", "bypass_mode": "always" }],
        "_links": { "self": { "href": "https://api.example.com/x" } }, "node_id": "n", "created_at": "t", "updated_at": "t"
    })
}

fn env(name: &str, admin_bypass: bool, reviewer: Option<u64>) -> Value {
    let mut rules = vec![json!({ "type": "branch_policy" })];
    if let Some(id) = reviewer {
        rules.push(
            json!({ "type": "required_reviewers", "prevent_self_review": false,
            "reviewers": [{ "type": "User", "reviewer": { "id": id, "login": "someone" } }] }),
        );
    }
    json!({ "name": name, "can_admins_bypass": admin_bypass, "protection_rules": rules,
            "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } })
}

/// What the job's own token sees: public ruleset view (no bypass actors), the
/// environments, and refusals for the admin-only endpoints.
fn token_view() -> Collected {
    let mut rs = ruleset_body();
    rs.as_object_mut().unwrap().remove("bypass_actors");
    let mut c = Collected::new();
    let mut put = |k: &str, r: Resp| {
        c.insert(k.to_string(), r);
    };
    put(
        "repo",
        resp(
            200,
            json!({ "default_branch": "main", "visibility": "public", "id": 5 }),
        ),
    );
    put(
        "rulesets",
        resp(
            200,
            json!([{ "id": 1, "name": "main-tower", "target": "branch", "enforcement": "active" }]),
        ),
    );
    put("ruleset:1", resp(200, rs));
    put(
        "rules_main",
        resp(
            200,
            json!([
                { "type": "update", "ruleset_source": REPO, "ruleset_id": 1 },
                { "type": "deletion", "ruleset_source": REPO, "ruleset_id": 1 },
            ]),
        ),
    );
    put(
        "rules_ledger",
        resp(
            200,
            json!([
                { "type": "deletion", "ruleset_source": REPO, "ruleset_id": 2 },
                { "type": "non_fast_forward", "ruleset_source": REPO, "ruleset_id": 2 },
            ]),
        ),
    );
    put(
        "branch_main",
        resp(
            200,
            json!({ "name": "main", "protected": true, "commit": { "sha": "x" } }),
        ),
    );
    put(
        "branch_protection",
        resp(404, json!({ "message": "Branch not protected" })),
    );
    put(
        "environments",
        resp(
            200,
            json!({ "total_count": 2, "environments": [
        env("guard-approve", false, Some(1001)), env("sailer", false, None) ] }),
        ),
    );
    for n in ["guard-approve", "sailer"] {
        put(
            &format!("env_vars:{n}"),
            resp(
                403,
                json!({ "message": "Resource not accessible by integration" }),
            ),
        );
        put(
            &format!("env_branches:{n}"),
            resp(
                200,
                json!({ "branch_policies": [{ "name": "main", "type": "branch" }] }),
            ),
        );
    }
    put(
        "actions_permissions",
        resp(
            403,
            json!({ "message": "Resource not accessible by integration" }),
        ),
    );
    put(
        "actions_workflow",
        resp(
            403,
            json!({ "message": "Resource not accessible by integration" }),
        ),
    );
    put(
        "installations",
        resp(
            403,
            json!({ "message": "Resource not accessible by integration" }),
        ),
    );
    c
}

fn vars() -> BTreeMap<String, String> {
    [
        ("FLYNN_KEY_FP", &format!("SHA256:{}", "A".repeat(43))[..]),
        ("SAILER_APP_ID", "4242"),
        ("MCP_BOT_ID", "2002"),
        ("GUARD_APPROVER_ID", "1001"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

struct Signed {
    text: String,
    sig: String,
    signers: String,
    pin: String,
}

fn sign_with(key: &TestKey, text: &str) -> String {
    key.sign(text.as_bytes(), NAMESPACE, 0x21, 1)
}

fn signed(c: &Collected, v: &BTreeMap<String, String>) -> Signed {
    let key = TestKey::sk(3);
    let snap = settings::snapshot(c, Some(v));
    let accept: Vec<String> = snap.gaps.keys().cloned().collect();
    let b = settings::make_baseline(&snap, &accept, 1).unwrap();
    let text = settings::render_baseline(&b);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let pin = flynn::signers::AllowedSigners::parse(&line)
        .unwrap()
        .signers[0]
        .key
        .fingerprint();
    Signed {
        sig: sign_with(&key, &text),
        text,
        signers: line,
        pin,
    }
}

fn audit(s: &Signed, c: &Collected, v: &BTreeMap<String, String>) -> settings::Outcome {
    settings::audit(&AuditInput {
        ledger: &[],
        collected: c,
        vars: Some(v),
        baseline_text: &s.text,
        baseline_sig: &s.sig,
        allowed_signers: &s.signers,
        flynn_key_fp: &s.pin,
        ruleset_baseline: None,
    })
}

fn fields(o: &settings::Outcome) -> Vec<String> {
    o.drift.iter().map(|d| d.field.clone()).collect()
}

#[test]
fn the_unchanged_settings_pass_and_blind_spots_are_listed() {
    let (c, v) = (token_view(), vars());
    let s = signed(&c, &v);
    let o = audit(&s, &c, &v);
    assert!(o.ok(), "{}", settings::render(&o));
    assert_eq!(
        o.accepted_gaps,
        vec![
            "actions_permissions",
            "environment_variables",
            "installed_apps",
            "ruleset_bypass"
        ]
    );
    let md = settings::render(&o);
    assert!(
        md.contains("No drift")
            && md.contains("not verified")
            && md.contains("Administration: read")
    );
}

#[test]
fn the_baseline_holds_no_account_ids() {
    let (c, v) = (token_view(), vars());
    let t = signed(&c, &v).text;
    for id in ["1001", "2002", "someone"] {
        assert!(!t.contains(id), "{id} leaked into the baseline");
    }
    // Public values stay readable; hashed ones are still compared.
    assert!(t.contains("SAILER_APP_ID") && t.contains("\"4242\""));
    assert!(t.contains("sha256"));
}

#[test]
fn ruleset_drift_names_the_field() {
    let v = vars();
    let base = token_view();
    let s = signed(&base, &v);
    let mut c = token_view();
    let mut r = c["ruleset:1"].body.clone();
    r["enforcement"] = json!("disabled");
    r["rules"].as_array_mut().unwrap().pop();
    c.insert("ruleset:1".into(), resp(200, r));
    c.insert(
        "rules_main".into(),
        resp(
            200,
            json!([{ "type": "update", "ruleset_source": REPO, "ruleset_id": 1 }]),
        ),
    );
    let f = fields(&audit(&s, &c, &v));
    assert!(
        f.contains(&"rulesets.main-tower.enforcement".to_string()),
        "{f:?}"
    );
    assert!(
        f.iter()
            .any(|x| x.starts_with("rulesets.main-tower.rules[3]")),
        "{f:?}"
    );
    assert!(
        f.iter().any(|x| x.starts_with("effective_rules_main[")),
        "{f:?}"
    );
    // A second ruleset appearing is drift too.
    let mut c2 = token_view();
    c2.insert(
        "rulesets".into(),
        resp(
            200,
            json!([
        { "id": 1, "name": "main-tower", "target": "branch", "enforcement": "active" },
        { "id": 2, "name": "extra", "target": "branch", "enforcement": "active" } ]),
        ),
    );
    c2.insert(
        "ruleset:2".into(),
        resp(
            200,
            json!({ "target": "branch", "enforcement": "active", "conditions": {}, "rules": [] }),
        ),
    );
    assert!(
        fields(&audit(&s, &c2, &v))
            .iter()
            .any(|x| x.starts_with("rulesets.extra"))
    );
}

#[test]
fn environment_drift_and_invariants() {
    let v = vars();
    let s = signed(&token_view(), &v);
    // Admin bypass switched on.
    let mut c = token_view();
    c.insert(
        "environments".into(),
        resp(
            200,
            json!({ "environments": [
        env("guard-approve", true, Some(1001)), env("sailer", false, None) ] }),
        ),
    );
    let o = audit(&s, &c, &v);
    assert!(fields(&o).contains(&"environments.guard-approve.can_admins_bypass".to_string()));
    assert!(
        o.errors
            .iter()
            .any(|e| e.contains("can_admins_bypass must be false"))
    );
    // The reviewer changed to someone else.
    let mut c = token_view();
    c.insert(
        "environments".into(),
        resp(
            200,
            json!({ "environments": [
        env("guard-approve", false, Some(9009)), env("sailer", false, None) ] }),
        ),
    );
    let o = audit(&s, &c, &v);
    assert!(
        fields(&o).contains(&"environments.guard-approve.reviewers[0]".to_string()),
        "{:?}",
        fields(&o)
    );
    assert!(o.errors.iter().any(|e| e.contains("GUARD_APPROVER_ID")));
    // No reviewer at all, and the environment gone.
    let mut c = token_view();
    c.insert("environments".into(), resp(200, json!({ "environments": [env("guard-approve", false, None), env("sailer", false, None)] })));
    assert!(
        audit(&s, &c, &v)
            .errors
            .iter()
            .any(|e| e.contains("exactly one User"))
    );
    let mut c = token_view();
    c.insert(
        "environments".into(),
        resp(200, json!({ "environments": [env("sailer", false, None)] })),
    );
    let o = audit(&s, &c, &v);
    assert!(o.errors.iter().any(|e| e.contains("does not exist")) && !o.ok());
    // A new environment, and a changed branch policy list.
    let mut c = token_view();
    c.insert("environments".into(), resp(200, json!({ "environments": [
        env("guard-approve", false, Some(1001)), env("sailer", false, None), env("fresh", false, None) ] })));
    c.insert("env_vars:fresh".into(), resp(403, json!({})));
    c.insert(
        "env_branches:fresh".into(),
        resp(200, json!({ "branch_policies": [] })),
    );
    assert!(
        fields(&audit(&s, &c, &v))
            .iter()
            .any(|x| x.starts_with("environments.fresh"))
    );
    let mut c = token_view();
    c.insert(
        "env_branches:sailer".into(),
        resp(
            200,
            json!({ "branch_policies": [{ "name": "*", "type": "branch" }] }),
        ),
    );
    assert!(
        fields(&audit(&s, &c, &v)).contains(&"environment_branch_policies.sailer[0]".to_string())
    );
}

#[test]
fn variable_drift_names_the_variable_and_never_prints_hashed_values() {
    let c = token_view();
    let v = vars();
    let s = signed(&c, &v);
    let mut v2 = v.clone();
    v2.insert("FLYNN_KEY_FP".into(), format!("SHA256:{}", "B".repeat(43)));
    v2.insert("MCP_BOT_ID".into(), "7777".into());
    v2.insert("NEW_VAR".into(), "x".into());
    v2.remove("SAILER_APP_ID");
    let o = audit(&s, &c, &v2);
    let f = fields(&o);
    for want in [
        "repo_vars.FLYNN_KEY_FP.value",
        "repo_vars.MCP_BOT_ID.sha256",
        "repo_vars.NEW_VAR.sha256",
        "repo_vars.SAILER_APP_ID.value",
    ] {
        assert!(f.contains(&want.to_string()), "{want} in {f:?}");
    }
    assert!(!settings::render(&o).contains("7777"));
    // Without VARS_JSON the section is unreadable and the run fails.
    let o = settings::audit(&AuditInput {
        ledger: &[],
        vars: None,
        ..inp(&s, &c, &v)
    });
    assert!(
        o.unaccepted_gaps
            .iter()
            .any(|g| g.0 == "repo_vars" && g.2.contains("VARS_JSON"))
    );
    assert!(!o.ok());
}

fn inp<'a>(s: &'a Signed, c: &'a Collected, v: &'a BTreeMap<String, String>) -> AuditInput<'a> {
    AuditInput {
        ledger: &[],
        collected: c,
        vars: Some(v),
        baseline_text: &s.text,
        baseline_sig: &s.sig,
        allowed_signers: &s.signers,
        flynn_key_fp: &s.pin,
        ruleset_baseline: None,
    }
}

#[test]
fn a_blind_spot_not_accepted_in_the_signed_baseline_fails() {
    let (c, v) = (token_view(), vars());
    let snap = settings::snapshot(&c, Some(&v));
    // Accept only some of the gaps.
    let b = settings::make_baseline(&snap, &["installed_apps".to_string()], 1).unwrap();
    let key = TestKey::sk(3);
    let text = settings::render_baseline(&b);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let pin = flynn::signers::AllowedSigners::parse(&line)
        .unwrap()
        .signers[0]
        .key
        .fingerprint();
    let s = Signed {
        sig: sign_with(&key, &text),
        text,
        signers: line,
        pin,
    };
    let o = audit(&s, &c, &v);
    let names: Vec<&str> = o.unaccepted_gaps.iter().map(|g| g.0.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "actions_permissions",
            "environment_variables",
            "ruleset_bypass"
        ]
    );
    assert!(!o.ok());
    // And a readable section turning unreadable (token lost a permission) is a gap too.
    let s2 = signed(&c, &v);
    let mut lost = token_view();
    lost.insert("environments".into(), resp(403, json!({})));
    let o = audit(&s2, &lost, &v);
    assert!(
        o.unaccepted_gaps
            .iter()
            .any(|g| g.0 == "environments" && g.2.contains("Actions: read"))
    );
    // A gap cannot be accepted unless it is one.
    assert!(settings::make_baseline(&snap, &["environments".to_string()], 1).is_err());
}

#[test]
fn a_readable_section_that_was_a_gap_is_compared() {
    // The baseline was made with an admin view; tonight's token sees less.
    let v = vars();
    let mut admin = token_view();
    let mut r = ruleset_body();
    r["id"] = json!(1);
    admin.insert("ruleset:1".into(), resp(200, r));
    admin.insert("installations".into(), resp(200, json!({ "installations": [
        { "app_slug": "sailer-test", "app_id": 4242, "repository_selection": "selected",
          "permissions": { "contents": "write", "checks": "write" }, "events": ["push", "check_run"], "suspended_at": null } ] })));
    let s = signed(&admin, &v);
    assert!(s.text.contains("sailer-test") && s.text.contains("\"bypass_mode\""));
    // Same view: fine. App permission widened: drift names the field.
    assert!(audit(&s, &admin, &v).ok());
    let mut widened = admin.clone();
    widened.insert("installations".into(), resp(200, json!({ "installations": [
        { "app_slug": "sailer-test", "app_id": 4242, "repository_selection": "all",
          "permissions": { "contents": "write", "checks": "write", "administration": "write" }, "events": ["push"], "suspended_at": null } ] })));
    let f = fields(&audit(&s, &widened, &v));
    for want in [
        "installed_apps[0].permissions.administration",
        "installed_apps[0].repository_selection",
        "installed_apps[0].events[1]",
    ] {
        assert!(f.contains(&want.to_string()), "{want} in {f:?}");
    }
    // A new bypass actor.
    let mut bypass = admin.clone();
    let mut r = ruleset_body();
    r["bypass_actors"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "actor_id": 1, "actor_type": "RepositoryRole", "bypass_mode": "always" }));
    bypass.insert("ruleset:1".into(), resp(200, r));
    assert!(
        fields(&audit(&s, &bypass, &v))
            .contains(&"ruleset_bypass.main-tower[1].actor_id".to_string())
    );
    // Tonight's token cannot see what the baseline recorded: a blind spot the
    // baseline did not accept fails the run instead of passing silently.
    let o = audit(&s, &token_view(), &v);
    let names: Vec<&str> = o.unaccepted_gaps.iter().map(|g| g.0.as_str()).collect();
    assert_eq!(names, vec!["installed_apps", "ruleset_bypass"]);
    assert!(!o.ok() && o.drift.is_empty());
}

#[test]
fn the_signature_is_checked_before_anything_else() {
    let (c, v) = (token_view(), vars());
    let s = signed(&c, &v);
    // Tampered baseline bytes.
    let bad = Signed {
        text: s.text.replacen("\"active\"", "\"evaluate\"", 1),
        sig: s.sig.clone(),
        signers: s.signers.clone(),
        pin: s.pin.clone(),
    };
    let o = audit(&bad, &c, &v);
    assert!(o.errors[0].contains("baseline signature") && o.drift.is_empty());
    // Signed by another key.
    let other = TestKey::sk(4);
    let bad = Signed {
        sig: sign_with(&other, &s.text),
        text: s.text.clone(),
        signers: s.signers.clone(),
        pin: s.pin.clone(),
    };
    assert!(audit(&bad, &c, &v).errors[0].contains("baseline signature"));
    // Wrong pin, wrong namespace, missing signature, no signers.
    let bad = Signed {
        pin: format!("SHA256:{}", "C".repeat(43)),
        text: s.text.clone(),
        sig: s.sig.clone(),
        signers: s.signers.clone(),
    };
    assert!(audit(&bad, &c, &v).errors[0].contains("signature"));
    let ns = TestKey::sk(3).sign(s.text.as_bytes(), "grid-miracle", 0x21, 1);
    let bad = Signed {
        sig: ns,
        text: s.text.clone(),
        signers: s.signers.clone(),
        pin: s.pin.clone(),
    };
    assert!(audit(&bad, &c, &v).errors[0].contains("signature"));
    let bad = Signed {
        sig: String::new(),
        text: s.text.clone(),
        signers: s.signers.clone(),
        pin: s.pin.clone(),
    };
    assert!(!audit(&bad, &c, &v).ok());
    let bad = Signed {
        signers: String::new(),
        text: s.text.clone(),
        sig: s.sig.clone(),
        pin: s.pin.clone(),
    };
    assert!(!audit(&bad, &c, &v).ok());
}

#[test]
fn a_correctly_signed_but_non_canonical_or_wrong_format_baseline_is_refused() {
    let (c, v) = (token_view(), vars());
    let key = TestKey::sk(3);
    let line = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}",
        key.pub_line("")
    );
    let pin = flynn::signers::AllowedSigners::parse(&line)
        .unwrap()
        .signers[0]
        .key
        .fingerprint();
    let s0 = signed(&c, &v);
    for text in [
        s0.text.replace("  ", "\t"),
        s0.text.replace("flynn-settings-baseline/2", "other/1"),
        "{}".to_string(),
        "not json".to_string(),
        s0.text
            .replace("\"accepted_gaps\": [", "\"accepted_gaps\": [1,"),
    ] {
        let s = Signed {
            sig: sign_with(&key, &text),
            text,
            signers: line.clone(),
            pin: pin.clone(),
        };
        let o = audit(&s, &c, &v);
        assert!(!o.ok() && o.errors.len() == 1, "{:?}", o.errors);
    }
}

#[test]
fn the_signed_baseline_must_agree_with_the_checked_in_ruleset_file() {
    let (c, v) = (token_view(), vars());
    let mut admin = c.clone();
    admin.insert("ruleset:1".into(), resp(200, ruleset_body()));
    let s = signed(&admin, &v);
    let mut file = ruleset_body();
    for k in [
        "id",
        "name",
        "source_type",
        "source",
        "_links",
        "node_id",
        "created_at",
        "updated_at",
    ] {
        file.as_object_mut().unwrap().remove(k);
    }
    let text = serde_json::to_string_pretty(&file).unwrap();
    let ok = |rb: Option<&str>| {
        settings::audit(&AuditInput {
            ledger: &[],
            ruleset_baseline: rb,
            ..inp(&s, &admin, &v)
        })
    };
    assert!(ok(Some(&text)).ok());
    let mut weaker = file.clone();
    weaker["rules"].as_array_mut().unwrap().pop();
    assert!(
        ok(Some(&weaker.to_string()))
            .errors
            .iter()
            .any(|e| e.contains("rules"))
    );
    let mut bypass = file.clone();
    bypass["bypass_actors"] = json!([]);
    assert!(
        ok(Some(&bypass.to_string()))
            .errors
            .iter()
            .any(|e| e.contains("ruleset_bypass"))
    );
    assert!(
        ok(Some("not json"))
            .errors
            .iter()
            .any(|e| e.contains("ruleset-baseline"))
    );
}

#[test]
fn collect_records_refusals_instead_of_hiding_them() {
    let api = Recorded::default()
        .with(
            &format!("repos/{REPO}"),
            200,
            json!({ "default_branch": "trunk" }),
        )
        .with(
            &format!("repos/{REPO}/rulesets?per_page=100"),
            200,
            json!([{ "id": 7, "name": "r" }]),
        )
        .with(&format!("repos/{REPO}/rulesets/7"), 200, json!({}))
        .with(
            &format!("repos/{REPO}/rules/branches/trunk"),
            200,
            json!([]),
        )
        .with(&format!("repos/{REPO}/branches/trunk"), 200, json!({}))
        .with(
            &format!("repos/{REPO}/branches/trunk/protection"),
            403,
            json!({ "message": "no" }),
        )
        .with(
            &format!("repos/{REPO}/environments?per_page=100"),
            200,
            json!({ "environments": [{ "name": "a b" }] }),
        )
        .with(
            &format!("repos/{REPO}/environments/a%20b/variables"),
            403,
            json!({}),
        )
        .with(
            &format!("repos/{REPO}/environments/a%20b/deployment-branch-policies"),
            200,
            json!({}),
        )
        .with(&format!("repos/{REPO}/actions/permissions"), 403, json!({}))
        .with(
            &format!("repos/{REPO}/actions/permissions/workflow"),
            403,
            json!({}),
        )
        .with(
            "orgs/example-org/installations?per_page=100",
            403,
            json!({}),
        )
        .with(
            &format!("repos/{REPO}/rules/branches/flynn-ledger"),
            200,
            json!([]),
        );
    let c = settings::collect(&api, REPO, "example-org").unwrap();
    let keys: Vec<&str> = c.keys().map(String::as_str).collect();
    for k in [
        "repo",
        "rulesets",
        "ruleset:7",
        "rules_main",
        "rules_ledger",
        "branch_main",
        "branch_protection",
        "environments",
        "env_vars:a b",
        "env_branches:a b",
        "actions_permissions",
        "actions_workflow",
        "installations",
    ] {
        assert!(keys.contains(&k), "{k} in {keys:?}");
    }
    assert_eq!(c["branch_protection"].status, 403);
    let snap = settings::snapshot(&c, None);
    assert!(
        snap.gaps.contains_key("branch_protection") && snap.gaps.contains_key("installed_apps")
    );
    // A transport failure stops the collection (nothing partial is audited).
    assert!(settings::collect(&Recorded::default(), REPO, "example-org").is_err());
    // The collected file round-trips through JSON (what `collect --out` writes).
    let text = serde_json::to_string(&c).unwrap();
    assert_eq!(serde_json::from_str::<Collected>(&text).unwrap(), c);
}

#[test]
fn baseline_text_is_canonical_and_round_trips() {
    let (c, v) = (token_view(), vars());
    let snap = settings::snapshot(&c, Some(&v));
    let accept: Vec<String> = snap.gaps.keys().cloned().collect();
    let b = settings::make_baseline(&snap, &accept, 1).unwrap();
    let t = settings::render_baseline(&b);
    assert_eq!(settings::parse_baseline(&t).unwrap(), b);
    assert!(t.ends_with("}\n") && t.starts_with("{\n  \"accepted_gaps\""));
    let _: Baseline = b;
}

#[test]
fn needs_names_a_permission_for_every_section_the_snapshot_can_gap() {
    let snap = settings::snapshot(&Collected::new(), None);
    assert!(snap.gaps.len() >= 10);
    for g in snap.gaps.keys() {
        assert_ne!(settings::needs(g), "unknown", "{g}");
    }
}

#[test]
fn urls_are_stripped_but_other_fields_are_kept() {
    let mut c = token_view();
    c.insert("branch_protection".into(), resp(200, json!({
        "url": "https://api.example.com/p", "enforce_admins": { "url": "https://api.example.com/e", "enabled": true },
        "required_status_checks": { "contexts_url": "https://api.example.com/c", "strict": true, "contexts": ["ci-ok"] }
    })));
    let snap = settings::snapshot(&c, None);
    assert_eq!(
        snap.sections["branch_protection"],
        json!({
            "enforce_admins": { "enabled": true },
            "required_status_checks": { "strict": true, "contexts": ["ci-ok"] }
        })
    );
    // The same for a ruleset's conditions and rules.
    let mut r = ruleset_body();
    r["conditions"]["html_url"] = json!("https://example.com/x");
    r["rules"][0]["url"] = json!("https://example.com/y");
    c.insert("ruleset:1".into(), resp(200, r));
    let snap = settings::snapshot(&c, None);
    assert_eq!(
        snap.sections["rulesets"]["main-tower"]["conditions"],
        json!({ "ref_name": { "exclude": [], "include": ["~DEFAULT_BRANCH"] } })
    );
    assert_eq!(
        snap.sections["rulesets"]["main-tower"]["rules"][0],
        json!({ "type": "deletion" })
    );
}

#[test]
fn branch_protection_states_are_told_apart() {
    let snap = |r: Resp| {
        let mut c = token_view();
        c.insert("branch_protection".into(), r);
        settings::snapshot(&c, None)
    };
    assert_eq!(
        snap(resp(404, json!({ "message": "Branch not protected" }))).sections["branch_protection"],
        json!("none")
    );
    // Another 404, or a refusal that happens to carry the same words, is a blind spot.
    assert!(
        snap(resp(404, json!({ "message": "Not Found" })))
            .gaps
            .contains_key("branch_protection")
    );
    assert!(
        snap(resp(403, json!({ "message": "Branch not protected" })))
            .gaps
            .contains_key("branch_protection")
    );
    assert!(
        snap(resp(500, json!({})))
            .gaps
            .contains_key("branch_protection")
    );
    // A classic protection that appears later is drift against "none".
    let v = vars();
    let s = signed(&token_view(), &v);
    let mut c = token_view();
    c.insert(
        "branch_protection".into(),
        resp(200, json!({ "enforce_admins": { "enabled": false } })),
    );
    let f = fields(&audit(&s, &c, &v));
    assert_eq!(
        f,
        vec![
            "branch_protection",
            "branch_protection.enforce_admins.enabled"
        ]
    );
}

#[test]
fn actions_permissions_are_compared_when_readable() {
    let v = vars();
    let mut open = token_view();
    open.insert(
        "actions_permissions".into(),
        resp(
            200,
            json!({ "enabled": true, "allowed_actions": "selected", "sha_pinning_required": true }),
        ),
    );
    open.insert("actions_workflow".into(), resp(200, json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false })));
    let snap = settings::snapshot(&open, Some(&v));
    assert_eq!(
        snap.sections["actions_permissions"],
        json!({
        "enabled": true, "allowed_actions": "selected", "sha_pinning_required": true,
        "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false })
    );
    assert!(!snap.gaps.contains_key("actions_permissions"));
    let s = signed(&open, &v);
    let mut loosened = open.clone();
    loosened.insert("actions_workflow".into(), resp(200, json!({ "default_workflow_permissions": "write", "can_approve_pull_request_reviews": true })));
    let f = fields(&audit(&s, &loosened, &v));
    assert_eq!(
        f,
        vec![
            "actions_permissions.can_approve_pull_request_reviews",
            "actions_permissions.default_workflow_permissions"
        ]
    );
    // One of the two endpoints refused: still a blind spot.
    let mut half = open.clone();
    half.insert("actions_workflow".into(), resp(403, json!({})));
    assert!(
        settings::snapshot(&half, Some(&v))
            .gaps
            .contains_key("actions_permissions")
    );
}

#[test]
fn environment_branch_policy_and_wait_timer_are_part_of_the_baseline() {
    let v = vars();
    let s = signed(&token_view(), &v);
    let mut c = token_view();
    let mut e = env("guard-approve", false, Some(1001));
    e["deployment_branch_policy"] =
        json!({ "protected_branches": true, "custom_branch_policies": false });
    e["protection_rules"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "type": "wait_timer", "wait_timer": 30 }));
    c.insert(
        "environments".into(),
        resp(
            200,
            json!({ "environments": [e, env("sailer", false, None)] }),
        ),
    );
    let f = fields(&audit(&s, &c, &v));
    for want in [
        "environments.guard-approve.deployment_branch_policy.protected_branches",
        "environments.guard-approve.deployment_branch_policy.custom_branch_policies",
        "environments.guard-approve.wait_timer",
    ] {
        assert!(f.contains(&want.to_string()), "{want} in {f:?}");
    }
    // The normalized form itself.
    let snap = settings::snapshot(&token_view(), Some(&v));
    assert_eq!(
        snap.sections["environments"]["sailer"]["deployment_branch_policy"],
        json!({ "protected_branches": false, "custom_branch_policies": true })
    );
    assert_eq!(
        snap.sections["environments"]["sailer"]["reviewers"],
        json!([])
    );
}

#[test]
fn empty_values_are_not_the_same_as_missing_ones() {
    let snap = |sections: Value| settings::Snapshot {
        sections: sections
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        gaps: BTreeMap::new(),
    };
    let base = |sections: Value| Baseline {
        serial: 1,
        accepted_gaps: Default::default(),
        sections: sections
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    let f = |live: Value, b: Value| -> Vec<String> {
        settings::compare(&snap(live), &base(b))
            .0
            .into_iter()
            .map(|d| d.field)
            .collect()
    };
    // An empty object or list on one side only is drift on that very field.
    assert_eq!(
        f(
            json!({ "s": { "a": {} } }),
            json!({ "s": { "a": { "k": 1 } } })
        ),
        vec!["s.a", "s.a.k"]
    );
    assert_eq!(
        f(json!({ "s": { "a": [] } }), json!({ "s": { "a": ["x"] } })),
        vec!["s.a", "s.a[0]"]
    );
    assert!(
        f(
            json!({ "s": { "a": {}, "b": [] } }),
            json!({ "s": { "a": {}, "b": [] } })
        )
        .is_empty()
    );
    // A whole section on one side only.
    assert_eq!(f(json!({ "s": 1 }), json!({})), vec!["s"]);
    assert_eq!(f(json!({}), json!({ "s": 1 })), vec!["s"]);
}

#[test]
fn drift_reports_both_values_readably() {
    let v = vars();
    let s = signed(&token_view(), &v);
    let mut c = token_view();
    let mut r = c["ruleset:1"].body.clone();
    r["enforcement"] = json!("disabled");
    c.insert("ruleset:1".into(), resp(200, r));
    let o = audit(&s, &c, &v);
    let d = o
        .drift
        .iter()
        .find(|d| d.field == "rulesets.main-tower.enforcement")
        .unwrap();
    assert_eq!(
        (d.live.as_str(), d.baseline.as_str()),
        ("\"disabled\"", "\"active\"")
    );
    assert!(settings::render(&o).contains(
        "DRIFT `rulesets.main-tower.enforcement`: live \"disabled\", signed baseline \"active\""
    ));
    // A very long value is cut, not dumped.
    let mut c = token_view();
    let mut r = c["ruleset:1"].body.clone();
    r["conditions"]["ref_name"]["include"] = json!(["x".repeat(500)]);
    c.insert("ruleset:1".into(), resp(200, r));
    let o = audit(&s, &c, &v);
    assert!(o.drift.iter().all(|d| d.live.len() < 200));
}

#[test]
fn accepted_gaps_auto_depends_on_the_audit_app() {
    // W-3: with the read-only App, nothing is accepted by default.
    assert!(settings::accept_list("auto", true).is_empty());
    assert_eq!(
        settings::accept_list("auto", false),
        settings::GITHUB_TOKEN_GAPS.map(String::from).to_vec()
    );
    assert_eq!(settings::accept_list("a,,b", true), ["a", "b"]);
    assert!(settings::accept_list("", false).is_empty());
}

#[test]
fn baseline_serials_are_required_and_never_go_back() {
    // W-6.
    let snap = settings::Snapshot::default();
    assert!(settings::make_baseline(&snap, &[], 0).is_err());
    let b1 = settings::make_baseline(&snap, &[], 1).unwrap();
    let t1 = settings::render_baseline(&b1);
    assert!(t1.contains("\"serial\": 1"), "{t1}");
    assert_eq!(settings::parse_baseline(&t1).unwrap().serial, 1);
    for bad in [
        t1.replace("\"serial\": 1", "\"serial\": 0"),
        t1.replace("\"serial\": 1", "\"serial\": \"1\""),
        t1.replace(",\n  \"serial\": 1", ""),
    ] {
        assert!(settings::parse_baseline(&bad).is_err(), "{bad}");
    }
    let mark = |serial: u64, text: &str| {
        let mut v = Vec::new();
        flynn_lives::ledger::append_new(
            &mut v,
            vec![flynn_lives::ledger::Payload::Baseline {
                serial,
                digest: flynn::util::sha256_tag(text.as_bytes()),
                signer: "SHA256:x".into(),
            }],
        );
        v
    };
    assert!(settings::check_serial(&b1, &t1, &[]).is_ok());
    assert!(settings::check_serial(&b1, &t1, &mark(1, &t1)).is_ok());
    assert!(
        settings::check_serial(&b1, &t1, &mark(2, "x"))
            .unwrap_err()
            .contains("older than serial 2")
    );
    assert!(
        settings::check_serial(&b1, &t1, &mark(1, "x"))
            .unwrap_err()
            .contains("differs")
    );
    let b3 = settings::make_baseline(&snap, &[], 3).unwrap();
    assert!(settings::check_serial(&b3, &settings::render_baseline(&b3), &mark(2, "x")).is_ok());
}

#[test]
fn the_ledger_branch_must_be_append_only_without_bypass() {
    // W-5.
    let (c, v) = (token_view(), vars());
    let snap = settings::snapshot(&c, Some(&v));
    assert_eq!(
        snap.sections["effective_rules_ledger"],
        json!([
            format!("deletion@{REPO}/id:2"),
            format!("non_fast_forward@{REPO}/id:2")
        ])
    );
    assert!(settings::invariants(&snap, Some(&v)).is_empty());
    let mut c2 = token_view();
    c2.insert(
        "rules_ledger".into(),
        resp(
            200,
            json!([{ "type": "deletion", "ruleset_source": REPO, "ruleset_id": 2 }]),
        ),
    );
    let e = settings::invariants(&settings::snapshot(&c2, Some(&v)), Some(&v));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("no `non_fast_forward` rule"), "{e:?}");
    c2.insert("rules_ledger".into(), resp(200, json!([])));
    assert_eq!(
        settings::invariants(&settings::snapshot(&c2, Some(&v)), Some(&v)).len(),
        2
    );
    // Unreadable: a gap (fails unless the signed baseline accepts it).
    c2.insert("rules_ledger".into(), resp(403, json!({})));
    let snap = settings::snapshot(&c2, Some(&v));
    assert!(snap.gaps.contains_key("effective_rules_ledger"));
    // With bypass actors visible (the App), a bypass on that ruleset fails.
    let mut snap = settings::snapshot(&c, Some(&v));
    snap.sections.insert(
        "ruleset_bypass".into(),
        json!({ "id:2": [{ "actor_id": 1, "actor_type": "RepositoryRole" }], "main-tower": [] }),
    );
    let e = settings::invariants(&snap, Some(&v));
    assert!(
        e.iter()
            .any(|x| x.contains("\"id:2\" protecting flynn-ledger has bypass actors")),
        "{e:?}"
    );
    snap.sections
        .insert("ruleset_bypass".into(), json!({ "id:2": [] }));
    assert!(settings::invariants(&snap, Some(&v)).is_empty());
}

#[test]
fn the_audit_apps_environment_is_main_only() {
    // W-3.
    let v = vars();
    let mut c = token_view();
    let mut envs = c["environments"].body.clone();
    let audit_env = |custom: bool| {
        json!({ "name": "flynn-audit", "can_admins_bypass": true, "protection_rules": [],
                "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": custom } })
    };
    envs["environments"]
        .as_array_mut()
        .unwrap()
        .push(audit_env(true));
    c.insert("environments".into(), resp(200, envs.clone()));
    let pol = |names: Value| resp(200, json!({ "branch_policies": names }));
    c.insert(
        "env_branches:flynn-audit".into(),
        pol(json!([{ "type": "branch", "name": "main" }])),
    );
    c.insert("env_vars:flynn-audit".into(), resp(403, json!({})));
    for n in ["guard-approve", "sailer"] {
        c.insert(format!("env_branches:{n}"), pol(json!([])));
    }
    let ok = settings::invariants(&settings::snapshot(&c, Some(&v)), Some(&v));
    assert!(ok.is_empty(), "{ok:?}");
    c.insert(
        "env_branches:flynn-audit".into(),
        pol(json!([{ "type": "branch", "name": "main" }, { "type": "branch", "name": "wip/*" }])),
    );
    let e = settings::invariants(&settings::snapshot(&c, Some(&v)), Some(&v));
    assert!(
        e.iter()
            .any(|x| x.contains("must be exactly the branch main")),
        "{e:?}"
    );
    envs["environments"].as_array_mut().unwrap().pop();
    envs["environments"]
        .as_array_mut()
        .unwrap()
        .push(audit_env(false));
    c.insert("environments".into(), resp(200, envs));
    let e = settings::invariants(&settings::snapshot(&c, Some(&v)), Some(&v));
    assert!(
        e.iter().any(|x| x.contains("selected branches only")),
        "{e:?}"
    );
}

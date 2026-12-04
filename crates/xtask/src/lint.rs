//! `xtask lint-workflows`: enforce the gate's workflow rules on
//! `.github/workflows/*.yml`.
//!
//! Rules (each violation is reported, all must pass):
//! 1. top-level `permissions: {}` (jobs grant their own, least privilege);
//!    a job's `permissions` must be a mapping (no `write-all` / `read-all`).
//! 2. no `pull_request_target` trigger (in any `on:` form).
//! 3. every remote `uses:` is pinned to a full 40-hex commit SHA
//!    (`docker://` images to an `@sha256:` digest), and, when an actions lock
//!    is given, that `owner/repo@sha` is listed in it.
//! 4. every `actions/checkout` step sets `persist-credentials: false`.
//! 5. no `${{ github.event.* }}` / `${{ github.head_ref }}` inside `run:`
//!    (pass such values through `env:` instead).
//! 6. every `actions/upload-artifact` step sets `retention-days` to 1..=3.
//! 7. no `${{ }}` at all inside a `script:` input (github-script); no
//!    `inputs.*`, `steps.*.outputs` or `needs.*.outputs` inside `run:`.
//! 8. job `container:` images are the `locks/toolbox.lock` image (when given);
//!    service images are pinned by digest.
//! 9. D-147 (`product-root-outside-sandbox`): no workflow, and no composite
//!    action but the sandbox actions, names the product root.

use std::collections::BTreeSet;
use yaml_rust2::{Yaml, YamlLoader};

pub const MAX_RETENTION_DAYS: i64 = 3;

/// Parse `locks/actions.lock`: one `owner/repo@<sha>` per line, optional
/// trailing text (version comment); `#` starts a comment line.
pub fn parse_actions_lock(text: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = line.split_whitespace().next().unwrap_or_default();
        match entry.split_once('@') {
            Some((repo, sha)) if is_owner_repo(repo) && is_sha40(sha) => {
                set.insert(entry.to_string());
            }
            _ => {
                return Err(format!(
                    "actions.lock line {}: want owner/repo@<40-hex sha>",
                    i + 1
                ));
            }
        }
    }
    Ok(set)
}

/// `locks/toolbox.lock`: one non-comment line, `<image>@sha256:<64 hex>`.
pub fn parse_toolbox_lock(text: &str) -> Result<String, String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    match lines.as_slice() {
        [img] if image_pinned(img) => Ok(img.to_string()),
        _ => Err("toolbox.lock: want exactly one `<image>@sha256:<digest>` line".into()),
    }
}

fn is_sha40(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_name_part(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && s != "."
        && s != ".."
}

fn is_owner_repo(s: &str) -> bool {
    matches!(s.split_once('/'), Some((o, r)) if is_name_part(o) && is_name_part(r))
}

/// Check one `uses:` value. Returns the `owner/repo@sha` lock key for remote actions.
fn check_uses(uses: &str) -> Result<Option<String>, String> {
    if let Some(rest) = uses.strip_prefix("./") {
        if rest.split('/').any(|p| p == "..") {
            return Err(format!("local action path escapes the repo: {uses}"));
        }
        return Ok(None);
    }
    if let Some(image) = uses.strip_prefix("docker://") {
        return match image.rsplit_once("@sha256:") {
            Some((_, d)) if d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(None),
            _ => Err(format!(
                "docker action not pinned by @sha256 digest: {uses}"
            )),
        };
    }
    let Some((path, rev)) = uses.split_once('@') else {
        return Err(format!("action not pinned (no @<sha>): {uses}"));
    };
    let mut parts = path.splitn(3, '/');
    let (owner, repo) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    if !is_name_part(owner) || !is_name_part(repo) {
        return Err(format!("bad action reference: {uses}"));
    }
    if !is_sha40(rev) {
        return Err(format!("action not pinned to a full commit sha: {uses}"));
    }
    Ok(Some(format!("{owner}/{repo}@{rev}")))
}

fn key<'a>(map: &'a Yaml, k: &str) -> Option<&'a Yaml> {
    match map {
        Yaml::Hash(h) => h.get(&Yaml::String(k.to_string())),
        _ => None,
    }
}

fn is_false(y: &Yaml) -> bool {
    matches!(y, Yaml::Boolean(false)) || matches!(y, Yaml::String(s) if s == "false")
}

fn as_int(y: &Yaml) -> Option<i64> {
    match y {
        Yaml::Integer(i) => Some(*i),
        Yaml::String(s) | Yaml::Real(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Lowercased expression bodies `${{ ... }}` found in a script.
fn expressions(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = script;
    while let Some(start) = rest.find("${{") {
        let after = &rest[start + 3..];
        match after.find("}}") {
            Some(end) => {
                out.push(after[..end].to_ascii_lowercase());
                rest = &after[end + 2..];
            }
            None => {
                out.push(after.to_ascii_lowercase());
                break;
            }
        }
    }
    out
}

/// Expressions whose value can carry attacker-chosen text into a shell:
/// event payload fields, head ref, workflow/action inputs, and outputs of
/// earlier steps or jobs (which may echo untrusted data).
fn tainted_expression(expr: &str) -> bool {
    let e: String = expr
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .replace('"', "'");
    let step_or_job = ["steps.", "steps[", "needs.", "needs["]
        .iter()
        .any(|p| e.contains(p));
    let outputs = e.contains(".outputs") || e.contains("['outputs']");
    e.contains("github.event")
        || e.contains("github.head_ref")
        || e.contains("github[")
        || e.contains("inputs.")
        || e.contains("inputs[")
        || (step_or_job && outputs)
}

fn image_pinned(image: &str) -> bool {
    matches!(image.rsplit_once("@sha256:"), Some((_, d)) if d.len() == 64 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// `<file>: <message>`, or `<rule>: <file>: <rest>` when the message starts
/// with a hardening rule id (`wf-*`, review F11): the annotation's rule id
/// then names the property, not just the command.
/// Rule id (D-147, N4: a reminder, not a control): the product root is
/// named in a workflow, or in a composite action that is not one of the
/// sandbox actions. Product code is built and run only inside those (no
/// network, no token, no cache); every other job would build it on the
/// runner.
pub const PRODUCT_OUTSIDE_SANDBOX: &str = "product-root-outside-sandbox";

/// The composite actions that may name the product root.
pub const PRODUCT_SANDBOX_ACTIONS: [&str; 3] = [
    "actions/judge-tests-run/action.yml",
    "actions/judge-rectifier/action.yml",
    "actions/mutants-shard/action.yml",
];

/// Does `text` name the product root as a path word: not inside a longer
/// name (`flynnos-x`, `flynnosx`, `my_flynnos`, `flynnos.yml`)?
fn names_product_root(text: &str) -> bool {
    let root = flynn::protected::PRODUCT_ROOT;
    let part = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    text.match_indices(root).any(|(i, _)| {
        !text[..i].chars().next_back().is_some_and(part)
            && !text[i + root.len()..].chars().next().is_some_and(part)
    })
}

/// Rule [`PRODUCT_OUTSIDE_SANDBOX`] over one YAML document: every string
/// in it, keys and values (comments are not part of the document).
fn check_product_root(doc: &Yaml, err: &mut dyn FnMut(String)) {
    let mut all = vec![];
    strings_in(doc, &mut all);
    if let Some(s) = all.iter().find(|s| names_product_root(s)) {
        err(format!(
            "{PRODUCT_OUTSIDE_SANDBOX}: the product root `{}` is named here (`{}`); only the sandbox actions (judge-tests-run, judge-rectifier, mutants-shard) may name it: product code is never built or run on a runner outside them",
            flynn::protected::PRODUCT_ROOT,
            crate::util::truncate(
                s.lines()
                    .find(|l| names_product_root(l))
                    .unwrap_or(s)
                    .trim(),
                120
            )
        ));
    }
}

fn with_name(name: &str, m: &str) -> String {
    match m.split_once(": ") {
        Some((id, rest)) if id == PRODUCT_OUTSIDE_SANDBOX => format!("{id}: {name}: {rest}"),
        Some((id, rest))
            if id.starts_with("wf-")
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            format!("{id}: {name}: {rest}")
        }
        _ => format!("{name}: {m}"),
    }
}

/// Lint one workflow file. `lock` = allowed `owner/repo@sha` set, if enforced.
#[cfg(test)]
pub fn lint_workflow(name: &str, text: &str, lock: Option<&BTreeSet<String>>) -> Vec<String> {
    lint_workflow_with(name, text, lock, None)
}

/// As `lint_workflow`; `toolbox` = the only allowed job `container:` image
/// (`locks/toolbox.lock`), if enforced. Service images must be digest-pinned.
pub fn lint_workflow_with(
    name: &str,
    text: &str,
    lock: Option<&BTreeSet<String>>,
    toolbox: Option<&str>,
) -> Vec<String> {
    let mut errs = Vec::new();
    let mut err = |m: String| errs.push(with_name(name, &m));
    check_prebuilt_tools(name, text, &mut err);

    let docs = match YamlLoader::load_from_str(text) {
        Ok(d) => d,
        Err(e) => {
            err(format!("YAML parse error: {e}"));
            return errs;
        }
    };
    let [doc] = docs.as_slice() else {
        err("expected exactly one YAML document".into());
        return errs;
    };
    if !matches!(doc, Yaml::Hash(_)) {
        err("top level is not a mapping".into());
        return errs;
    }
    match key(doc, "permissions") {
        Some(Yaml::Hash(h)) if h.is_empty() => {}
        _ => err("top-level `permissions: {}` is required".into()),
    }
    if triggers(doc).iter().any(|t| t == "pull_request_target") {
        err("pull_request_target trigger (forbidden)".into());
    }

    check_run_name(name, doc, &mut err);
    check_hardening(name, doc, &mut err);
    check_product_root(doc, &mut err);

    // Every workflow (review-2 J-02.1): a failure piped into `tee` must
    // still fail its step.
    {
        let shell = key(doc, "defaults")
            .and_then(|d| key(d, "run"))
            .and_then(|r| key(r, "shell"))
            .and_then(Yaml::as_str);
        if shell != Some("bash") {
            err(
                "top-level `defaults: run: shell: bash` is required (pipefail in every workflow)"
                    .into(),
            );
        }
        // No job or step may switch back to another shell.
        if let Some(Yaml::Hash(jobs)) = key(doc, "jobs") {
            for (jn, job) in jobs {
                let jn = jn.as_str().unwrap_or("?");
                let job_shell = key(job, "defaults")
                    .and_then(|d| key(d, "run"))
                    .and_then(|r| key(r, "shell"));
                if job_shell.is_some_and(|v| v.as_str() != Some("bash")) {
                    err(format!(
                        "job {jn}: `defaults: run: shell` must be bash (pipefail)"
                    ));
                }
                if let Some(Yaml::Array(steps)) = key(job, "steps") {
                    for (i, st) in steps.iter().enumerate() {
                        if key(st, "shell").is_some_and(|v| v.as_str() != Some("bash")) {
                            err(format!(
                                "job {jn} step #{}: `shell` must be bash (pipefail)",
                                i + 1
                            ));
                        }
                    }
                }
            }
        }
    }

    let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
        err("no `jobs:` mapping".into());
        return errs;
    };
    for (job_name, job) in jobs {
        let jn = job_name.as_str().unwrap_or("?");
        match key(job, "permissions") {
            None | Some(Yaml::Hash(_)) => {}
            Some(_) => err(format!(
                "job {jn}: `permissions` must be an explicit mapping"
            )),
        }
        let image = match key(job, "container") {
            Some(Yaml::String(s)) => Some(s.as_str()),
            Some(c @ Yaml::Hash(_)) => Some(key(c, "image").and_then(Yaml::as_str).unwrap_or("")),
            _ => None,
        };
        if image.is_some() {
            // R7 (2026-12-01): a container job's default shell is `sh`, where `[[ ]]`
            // is not a builtin, so guards like `[[ x =~ re ]] || exit` misfire.
            let shell = key(job, "defaults")
                .and_then(|d| key(d, "run"))
                .and_then(|r| key(r, "shell"))
                .and_then(Yaml::as_str);
            if shell != Some("bash") {
                err(format!(
                    "job {jn}: container jobs must set `defaults: run: shell: bash`"
                ));
            }
        }
        if let Some(img) = image {
            if !image_pinned(img) {
                err(format!(
                    "job {jn}: container image not pinned by @sha256 digest"
                ));
            } else if toolbox.is_some_and(|tb| tb != img) {
                err(format!(
                    "job {jn}: container image is not the locks/toolbox.lock image"
                ));
            }
        }
        if let Some(Yaml::Hash(services)) = key(job, "services") {
            for (sn, svc) in services {
                let img = key(svc, "image")
                    .and_then(Yaml::as_str)
                    .or(svc.as_str())
                    .unwrap_or("");
                if !image_pinned(img) {
                    err(format!(
                        "job {jn}: service {} image not pinned by @sha256 digest",
                        sn.as_str().unwrap_or("?")
                    ));
                }
            }
        }
        if let Some(u) = key(job, "uses").and_then(Yaml::as_str) {
            check_pin(u, lock, &mut |m| err(format!("job {jn}: {m}")));
        }
        let steps = match key(job, "steps") {
            Some(Yaml::Array(s)) => s.as_slice(),
            _ => &[],
        };
        lint_steps(&format!("job {jn}"), steps, lock, &mut err);
    }
    errs
}

/// Fields a `run-name:` expression may read: numeric or hex values GitHub
/// assigns, never attacker-chosen text (titles, branch names, bodies).
const RUN_NAME_SAFE: [&str; 6] = [
    "github.event_name",
    "github.event.issue.number",
    "github.event.pull_request.number",
    "github.event.check_run.head_sha",
    "github.run_number",
    "github.sha",
];

/// `run-name:` rules: it shows in the GitHub Mobile approval prompt, so every
/// expression in it may only read RUN_NAME_SAFE fields (plus `format`, string
/// literals and `&&`/`||`/`==`); and SAILER's merge.yml must have one.
fn check_run_name(name: &str, doc: &Yaml, err: &mut dyn FnMut(String)) {
    let Some(rn) = key(doc, "run-name") else {
        if name == "merge.yml" {
            err("`run-name:` is required (the approval prompt must name the PR)".into());
        }
        return;
    };
    let Some(text) = rn.as_str() else {
        err("`run-name` must be a string".into());
        return;
    };
    for e in expressions(text) {
        // Drop string literals, then every safe field; whatever context is left is unsafe.
        let mut rest = String::new();
        let mut in_lit = false;
        for c in e.chars() {
            match (c, in_lit) {
                ('\'', _) => in_lit = !in_lit,
                (_, false) => rest.push(c),
                _ => {}
            }
        }
        let mut rest: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
        for f in RUN_NAME_SAFE {
            rest = rest.replace(f, "");
        }
        let bad = [
            "github.", "github[", "inputs", "steps", "needs", "env.", "vars.", "secrets", "matrix",
            "job.",
        ]
        .iter()
        .any(|p| rest.contains(p));
        if bad || tainted_expression(&e) && !RUN_NAME_SAFE.iter().any(|f| e.contains(f)) {
            err(format!(
                "`run-name` expression `{}` reads a field that is not allowed there",
                e.trim()
            ));
        }
    }
}

/// Per-step rules shared by workflow jobs and composite actions.
fn lint_steps(
    scope: &str,
    steps: &[Yaml],
    lock: Option<&BTreeSet<String>>,
    err: &mut dyn FnMut(String),
) {
    for (i, step) in steps.iter().enumerate() {
        let label = key(step, "name")
            .and_then(Yaml::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("#{}", i + 1));
        let mut serr = |m: String| err(format!("{scope} step {label}: {m}"));
        // R7 (2026-12-01, PR #3): an App token narrowed to `permission-contents: write`
        // cannot merge changes to workflow files (GitHub answers 403), so guard cards
        // touching .github/workflows could never land. Require workflows: write with it.
        if key(step, "uses")
            .and_then(Yaml::as_str)
            .is_some_and(|u| u.starts_with("actions/create-github-app-token@"))
        {
            let with = key(step, "with");
            let perm = |k: &str| with.and_then(|w| key(w, k)).and_then(Yaml::as_str);
            if perm("permission-contents") == Some("write")
                && perm("permission-workflows") != Some("write")
            {
                serr("app token with `permission-contents: write` must also request `permission-workflows: write` (else merges touching workflow files fail with 403)".into());
            }
        }
        if let Some(run) = key(step, "run").and_then(Yaml::as_str) {
            for e in expressions(run) {
                if tainted_expression(&e) {
                    serr(format!(
                        "`${{{{{}}}}}` interpolated into run: (use env:)",
                        e.trim()
                    ));
                }
            }
        }
        if let Some(script) = key(step, "with")
            .and_then(|w| key(w, "script"))
            .and_then(Yaml::as_str)
            && script.contains("${{")
        {
            serr("`${{ }}` inside `script:` (pass values through env: and process.env)".into());
        }
        let Some(uses) = key(step, "uses").and_then(Yaml::as_str) else {
            continue;
        };
        check_pin(uses, lock, &mut serr);
        let action = uses.split('@').next().unwrap_or_default();
        let with = key(step, "with");
        if action == "actions/checkout"
            && !with
                .and_then(|w| key(w, "persist-credentials"))
                .is_some_and(is_false)
        {
            serr("actions/checkout needs `persist-credentials: false`".into());
        }
        if action == "actions/upload-artifact" {
            match with.and_then(|w| key(w, "retention-days")).and_then(as_int) {
                Some(d) if (1..=MAX_RETENTION_DAYS).contains(&d) => {}
                _ => serr(format!(
                    "actions/upload-artifact needs `retention-days` 1..={MAX_RETENTION_DAYS}"
                )),
            }
        }
    }
}

/// Lint a composite action (`.github/actions/<name>/action.yml`): the same
/// step rules as workflows, every `run:` step declares `shell: bash`, and
/// only composite actions are allowed (no JS/docker actions of our own).
pub fn lint_action(name: &str, text: &str, lock: Option<&BTreeSet<String>>) -> Vec<String> {
    let mut errs = Vec::new();
    let mut err = |m: String| errs.push(with_name(name, &m));
    check_prebuilt_tools(name, text, &mut err);
    let docs = match YamlLoader::load_from_str(text) {
        Ok(d) => d,
        Err(e) => {
            err(format!("YAML parse error: {e}"));
            return errs;
        }
    };
    let [doc] = docs.as_slice() else {
        err("expected exactly one YAML document".into());
        return errs;
    };
    if !PRODUCT_SANDBOX_ACTIONS.contains(&name) {
        check_product_root(doc, &mut err);
    }
    let runs = key(doc, "runs");
    if runs.and_then(|r| key(r, "using")).and_then(Yaml::as_str) != Some("composite") {
        err("only `runs: using: composite` actions are allowed".into());
        return errs;
    }
    let steps = match runs.and_then(|r| key(r, "steps")) {
        Some(Yaml::Array(s)) => s.as_slice(),
        _ => &[],
    };
    for (i, step) in steps.iter().enumerate() {
        if key(step, "run").is_some() && key(step, "shell").and_then(Yaml::as_str) != Some("bash") {
            err(format!(
                "step #{}: composite `run:` steps must set `shell: bash`",
                i + 1
            ));
        }
    }
    check_action_hardening(name, steps, &mut err);
    lint_steps("action", steps, lock, &mut err);
    errs
}

/// D-169: the self-test builds its judge tools once per run and hands them to
/// its other jobs in this environment variable; `judge-tools` takes them only
/// after a sha256 check, and only in judge-selftest.yml (fixture-gate.sh).
/// The name may appear only in `PREBUILT_TOOLS_FILES`: no other workflow or
/// action may set it.
pub const PREBUILT_TOOLS_ENV: &str = "JUDGE_TOOLS_PREBUILT";
pub const PREBUILT_TOOLS_FILES: [&str; 2] =
    ["judge-selftest.yml", "actions/judge-tools/action.yml"];

/// A plain substring check, so a workflow that builds the name at run time
/// is not caught here: the binding control is the runtime gate in
/// judge-tools (fixture-gate.sh refuses the variable outside
/// judge-selftest.yml). This lint only reports the plain spelling early.
fn check_prebuilt_tools(name: &str, text: &str, err: &mut dyn FnMut(String)) {
    if !PREBUILT_TOOLS_FILES.contains(&name) && text.contains(PREBUILT_TOOLS_ENV) {
        err(format!(
            "{PREBUILT_TOOLS_ENV}: prebuilt judge tools (D-169) are for judge-selftest.yml only"
        ));
    }
}

/// The judge's test, guard, canary and RECTIFIER jobs and the self-test must run
/// the same step source: in both files, jobs `PARITY_JOBS` have the same
/// `runs-on`, `permissions`, `timeout-minutes` and `strategy` (the
/// mutants-run shard matrix), the same sequence of
/// `uses:` steps with the same `with:` keys, and no `run:` steps (all logic
/// lives in the shared composite actions under `.github/actions/`). D-115:
/// the judge has no mutants-run job any more (mutation testing runs nightly
/// on main); `MUTANTS_RUN_JOB` keeps the two files in step if it comes back.
pub const PARITY_JOBS: [&str; 6] = [
    "tests-run",
    "mutants-run",
    "tests-check",
    "guard",
    "canaries",
    "rectifier",
];

/// D-115: the judge may run no mutation testing per PR (it runs nightly on
/// main). Then job `mutants-run` and top-level `env: MUTANTS_SHARDS` are gone
/// from both files. Gone from one file only, or the job gone while the env
/// stays, is refused.
pub const MUTANTS_RUN_JOB: &str = "mutants-run";

fn has_job(doc: &Yaml, name: &str) -> bool {
    key(doc, "jobs").and_then(|x| key(x, name)).is_some()
}

fn has_shards_env(doc: &Yaml) -> bool {
    key(doc, "env")
        .and_then(|e| key(e, MUTANTS_SHARDS_ENV))
        .is_some()
}

/// D-169: judge.yml's tests-run starts beside verify, so the two must admit
/// the same triggering runs. When judge.yml has a job verify, its `if:` and
/// tests-run's must be the same non-empty expression.
pub fn check_admission(judge: &str) -> Vec<String> {
    let doc = first_doc(judge);
    let jobs = key(&doc, "jobs");
    if jobs.and_then(|x| key(x, "verify")).is_none() {
        return vec![];
    }
    let cond = |job: &str| {
        jobs.and_then(|x| key(x, job))
            .and_then(|j| key(j, "if"))
            .and_then(Yaml::as_str)
            .map(str::trim)
    };
    match (cond("verify"), cond("tests-run")) {
        (Some(a), Some(b)) if a == b && !a.is_empty() => vec![],
        _ => vec![
            "judge.yml: jobs verify and tests-run must have the same non-empty `if:` (they admit the same triggering runs, D-169)".into(),
        ],
    }
}

pub fn check_selftest_parity(judge: &str, selftest: &str) -> Vec<String> {
    let mut errs = check_admission(judge);
    let (Ok(j), Ok(s)) = (
        YamlLoader::load_from_str(judge),
        YamlLoader::load_from_str(selftest),
    ) else {
        return vec!["judge parity: YAML parse error".into()];
    };
    let (Some(j), Some(s)) = (j.first(), s.first()) else {
        return vec!["judge parity: empty file".into()];
    };
    if shards_env(j) != shards_env(s) {
        errs.push(format!(
            "judge parity: top-level env {MUTANTS_SHARDS_ENV} differs between judge.yml and judge-selftest.yml"
        ));
    }
    for name in PARITY_JOBS {
        if name == MUTANTS_RUN_JOB && !has_job(j, name) && !has_job(s, name) {
            if has_shards_env(j) || has_shards_env(s) {
                errs.push(format!(
                    "judge parity: top-level env {MUTANTS_SHARDS_ENV} without job {name}"
                ));
            }
            continue;
        }
        let jj = key(j, "jobs").and_then(|x| key(x, name));
        let sj = key(s, "jobs").and_then(|x| key(x, name));
        let (Some(jj), Some(sj)) = (jj, sj) else {
            errs.push(format!(
                "judge parity: job {name} must exist in judge.yml and judge-selftest.yml"
            ));
            continue;
        };
        for k in [
            "runs-on",
            "permissions",
            "timeout-minutes",
            "container",
            "strategy",
        ] {
            if key(jj, k) != key(sj, k) {
                errs.push(format!("judge parity: job {name}: `{k}` differs"));
            }
        }
        let shape = |job: &Yaml| -> Result<Vec<(String, Vec<String>)>, String> {
            let Some(Yaml::Array(steps)) = key(job, "steps") else {
                return Err("no steps".into());
            };
            let mut out = Vec::new();
            for st in steps {
                if key(st, "run").is_some() {
                    return Err(
                        "has a `run:` step (put the logic in the shared composite action)".into(),
                    );
                }
                let uses = key(st, "uses")
                    .and_then(Yaml::as_str)
                    .ok_or("step without uses")?
                    .to_string();
                let mut with: Vec<String> = match key(st, "with") {
                    Some(Yaml::Hash(h)) => h
                        .keys()
                        .filter_map(Yaml::as_str)
                        .map(str::to_string)
                        .collect(),
                    _ => vec![],
                };
                with.sort();
                out.push((uses, with));
            }
            Ok(out)
        };
        match (shape(jj), shape(sj)) {
            (Ok(a), Ok(b)) if a == b => {
                if !a
                    .iter()
                    .any(|(u, _)| u.starts_with("./.github/actions/judge-"))
                {
                    errs.push(format!("judge parity: job {name} does not use a shared ./.github/actions/judge-* action"));
                }
            }
            (Ok(_), Ok(_)) => errs.push(format!(
                "judge parity: job {name}: steps differ between judge.yml and judge-selftest.yml"
            )),
            (Err(e), _) => errs.push(format!("judge parity: judge.yml job {name}: {e}")),
            (_, Err(e)) => errs.push(format!("judge parity: judge-selftest.yml job {name}: {e}")),
        }
    }
    errs
}

/// D-115: the judge's two shapes, beyond the jobs' step parity. In both,
/// judge.yml's `ci-ok` must need `CI_OK_NEEDS` and each file's `tests-check`
/// must need `tests-run` (judge.yml's also `verify`). With job `mutants-run`,
/// both `tests-check` jobs must also need it, and the shared
/// judge-tests-check action must take `mutants-shards` and pass
/// `--mutants-shards`. Without it, that action must take no `mutants-shards`
/// and call `check-tests --no-mutants`, and `mutants-nightly.yml` must be
/// the nightly whose marker the guard reads: on schedule and
/// workflow_dispatch only, with an `if: always()` job whose `if: always()`
/// upload-artifact step is named `mutants-nightly-marker`.
pub const NIGHTLY_WORKFLOW: &str = "mutants-nightly.yml";
pub const NIGHTLY_MARKER: &str = "mutants-nightly-marker";
pub const TESTS_CHECK_ACTION_FILE: &str = "actions/judge-tests-check/action.yml";
const CI_OK_NEEDS: [&str; 5] = ["verify", "guard", "tests-check", "canaries", "rectifier"];

fn needs_of(doc: &Yaml, job: &str) -> Vec<String> {
    match key(doc, "jobs")
        .and_then(|x| key(x, job))
        .and_then(|j| key(j, "needs"))
    {
        Some(Yaml::String(s)) => vec![s.clone()],
        Some(Yaml::Array(a)) => a
            .iter()
            .filter_map(Yaml::as_str)
            .map(str::to_string)
            .collect(),
        _ => vec![],
    }
}

fn require_needs(file: &str, doc: &Yaml, job: &str, want: &[&str], errs: &mut Vec<String>) {
    let have = needs_of(doc, job);
    let missing: Vec<&str> = want
        .iter()
        .copied()
        .filter(|w| !have.iter().any(|h| h == w))
        .collect();
    if !missing.is_empty() {
        errs.push(format!(
            "{file}: job {job} must need {}",
            missing.join(", ")
        ));
    }
}

fn first_doc(text: &str) -> Yaml {
    YamlLoader::load_from_str(text)
        .ok()
        .and_then(|d| d.into_iter().next())
        .unwrap_or(Yaml::Null)
}

fn is_always(y: &Yaml) -> bool {
    key(y, "if").and_then(Yaml::as_str).map(str::trim) == Some("always()")
}

fn has_marker_upload(job: &Yaml) -> bool {
    let Some(Yaml::Array(steps)) = key(job, "steps") else {
        return false;
    };
    is_always(job)
        && steps.iter().any(|st| {
            is_always(st)
                && key(st, "uses")
                    .and_then(Yaml::as_str)
                    .is_some_and(|u| u.starts_with("actions/upload-artifact@"))
                && key(st, "with")
                    .and_then(|w| key(w, "name"))
                    .and_then(Yaml::as_str)
                    == Some(NIGHTLY_MARKER)
        })
}

pub fn check_mutants_shape(
    judge: &str,
    selftest: &str,
    nightly: Option<&str>,
    tests_check_action: Option<&str>,
) -> Vec<String> {
    let mut errs = Vec::new();
    // A YAML error in either file is check_selftest_parity's finding.
    let (Ok(j), Ok(s)) = (
        YamlLoader::load_from_str(judge),
        YamlLoader::load_from_str(selftest),
    ) else {
        return errs;
    };
    let (Some(j), Some(s)) = (j.first(), s.first()) else {
        return errs;
    };
    let mutants = has_job(j, MUTANTS_RUN_JOB);
    let run: &[&str] = if mutants {
        &["tests-run", MUTANTS_RUN_JOB]
    } else {
        &["tests-run"]
    };
    let mut judge_run = vec!["verify"];
    judge_run.extend_from_slice(run);
    require_needs("judge.yml", j, "tests-check", &judge_run, &mut errs);
    require_needs("judge-selftest.yml", s, "tests-check", run, &mut errs);
    require_needs("judge.yml", j, "ci-ok", &CI_OK_NEEDS, &mut errs);

    let a = tests_check_action.map(first_doc).unwrap_or(Yaml::Null);
    let takes_shards = key(&a, "inputs")
        .and_then(|i| key(i, "mutants-shards"))
        .is_some();
    let script: String = match key(&a, "runs").and_then(|r| key(r, "steps")) {
        Some(Yaml::Array(steps)) => steps
            .iter()
            .filter_map(|st| key(st, "run").and_then(Yaml::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    let passes_shards = script.contains("--mutants-shards");
    let no_mutants = script.contains("--no-mutants");
    if tests_check_action.is_none() {
        errs.push(format!(
            "{TESTS_CHECK_ACTION_FILE}: missing (judge.yml's tests-check uses it)"
        ));
    } else if mutants && !(takes_shards && passes_shards && !no_mutants) {
        errs.push(format!(
            "{TESTS_CHECK_ACTION_FILE}: with job {MUTANTS_RUN_JOB} it must take input mutants-shards and pass --mutants-shards (not --no-mutants) to check-tests"
        ));
    } else if !mutants && (takes_shards || passes_shards || !no_mutants) {
        errs.push(format!(
            "{TESTS_CHECK_ACTION_FILE}: without job {MUTANTS_RUN_JOB} it must take no input mutants-shards and call check-tests --no-mutants"
        ));
    }
    if mutants {
        return errs;
    }
    let Some(nightly) = nightly else {
        errs.push(format!(
            "{NIGHTLY_WORKFLOW}: missing (without job {MUTANTS_RUN_JOB} the guard reads its {NIGHTLY_MARKER})"
        ));
        return errs;
    };
    let n = first_doc(nightly);
    let mut on = triggers(&n);
    on.sort();
    if on != ["schedule", "workflow_dispatch"] {
        errs.push(format!(
            "{NIGHTLY_WORKFLOW}: must run on schedule and workflow_dispatch only"
        ));
    }
    let marker = match key(&n, "jobs") {
        Some(Yaml::Hash(jobs)) => jobs.values().any(has_marker_upload),
        _ => false,
    };
    if !marker {
        errs.push(format!(
            "{NIGHTLY_WORKFLOW}: needs an `if: always()` job with an `if: always()` actions/upload-artifact step named {NIGHTLY_MARKER}"
        ));
    }
    errs
}

/// The shared guard and RECTIFIER actions have a self-test mode
/// (`selftest-fixture`: trust inputs read from a checked-in fixture instead of
/// main and the API). Only `judge-selftest.yml` may turn it on; every other
/// workflow that uses them must pass exactly `selftest-fixture: ""`.
pub const GUARD_ACTION: &str = "./.github/actions/judge-guard";
pub const RECTIFIER_ACTION: &str = "./.github/actions/judge-rectifier";
pub const TESTS_RUN_ACTION: &str = "./.github/actions/judge-tests-run";
/// (action, the self-test must name a fixture). judge-tests-run's fixture
/// (a source overlay) is optional in the self-test: its parity job runs the
/// plain commit, an extra job runs the hostile overlay.
const FIXTURE_ACTIONS: [(&str, bool); 3] = [
    (GUARD_ACTION, true),
    (RECTIFIER_ACTION, true),
    (TESTS_RUN_ACTION, false),
];

/// A local `uses:` path as GitHub resolves it: no leading `./`, no trailing
/// `/`, compared case-insensitively.
fn norm_uses(u: &str) -> String {
    let u = u.trim();
    u.strip_prefix("./")
        .unwrap_or(u)
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// The mutants-run shard count has one source per workflow: top-level
/// `env: MUTANTS_SHARDS`. Every judge-tests-run step with a non-empty
/// `shard` must pass exactly `${{ matrix.k }}/${{ env.MUTANTS_SHARDS }}`
/// from a job whose `strategy.matrix.k` is 0..MUTANTS_SHARDS-1 (matrices
/// cannot read env), and every judge-tests-check step must pass
/// `mutants-shards: ${{ env.MUTANTS_SHARDS }}`. D-115: a workflow without
/// that env key whose judge-tests-check steps pass no `mutants-shards` runs
/// no mutation testing, and needs neither.
pub const MUTANTS_SHARDS_ENV: &str = "MUTANTS_SHARDS";
const SHARD_EXPR: &str = "${{ matrix.k }}/${{ env.MUTANTS_SHARDS }}";
const SHARDS_EXPR: &str = "${{ env.MUTANTS_SHARDS }}";
const TESTS_CHECK_ACTION: &str = "./.github/actions/judge-tests-check";

fn shards_env(doc: &Yaml) -> Option<u64> {
    key(doc, "env")
        .and_then(|e| key(e, MUTANTS_SHARDS_ENV))
        .and_then(Yaml::as_str)
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| (1..=256).contains(n))
}

pub fn check_mutants_shards(name: &str, text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else {
        return vec![format!("{name}: YAML parse error")];
    };
    let Some(doc) = docs.first() else {
        return vec![];
    };
    let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
        return vec![];
    };
    let n = shards_env(doc);
    let mut errs = Vec::new();
    for (jn, job) in jobs {
        let jn = jn.as_str().unwrap_or("?");
        let Some(Yaml::Array(steps)) = key(job, "steps") else {
            continue;
        };
        for st in steps {
            let uses = norm_uses(key(st, "uses").and_then(Yaml::as_str).unwrap_or(""));
            let with = |k: &str| {
                key(st, "with")
                    .and_then(|w| key(w, k))
                    .and_then(Yaml::as_str)
            };
            let sharded =
                uses == norm_uses(TESTS_RUN_ACTION) && with("shard").is_some_and(|v| !v.is_empty());
            let checks = uses == norm_uses(TESTS_CHECK_ACTION)
                && (has_shards_env(doc)
                    || key(st, "with")
                        .and_then(|w| key(w, "mutants-shards"))
                        .is_some());
            if !sharded && !checks {
                continue;
            }
            let Some(n) = n else {
                errs.push(format!(
                    "{name}: job {jn}: mutants shards need top-level env {MUTANTS_SHARDS_ENV} (a number 1..256)"
                ));
                continue;
            };
            if checks && with("mutants-shards") != Some(SHARDS_EXPR) {
                errs.push(format!(
                    "{name}: job {jn}: mutants-shards must be {SHARDS_EXPR}"
                ));
            }
            if sharded {
                if with("shard") != Some(SHARD_EXPR) {
                    errs.push(format!("{name}: job {jn}: shard must be {SHARD_EXPR}"));
                }
                let ks: Option<Vec<u64>> = key(job, "strategy")
                    .and_then(|s| key(s, "matrix"))
                    .and_then(|m| key(m, "k"))
                    .and_then(Yaml::as_vec)
                    .and_then(|v| {
                        v.iter()
                            .map(|y| y.as_i64().and_then(|i| u64::try_from(i).ok()))
                            .collect()
                    });
                if ks != Some((0..n).collect()) {
                    errs.push(format!(
                        "{name}: job {jn}: strategy.matrix.k must be exactly 0..{} ({MUTANTS_SHARDS_ENV} = {n})",
                        n - 1
                    ));
                }
            }
        }
    }
    errs
}

/// D-115 (part-C review nit): the nightly's shard count has one source per
/// workflow. Every `mutants-shard` and `mutants-verdict` step passes
/// `shards` as a number or `${{ env.SHARDS }}` (top-level env SHARDS), 1..256,
/// and all of them in one workflow agree; a `mutants-shard` step passes
/// `k: ${{ matrix.k }}` from a job whose `strategy.matrix.k` is exactly
/// 0..shards-1 (matrices cannot read env), and a job name that shows
/// `${{ matrix.k }}/N` shows that count.
const SHARD_ACTION: &str = "./.github/actions/mutants-shard";
const VERDICT_ACTION: &str = "./.github/actions/mutants-verdict";
const SHARDS_ENV_EXPR: &str = "${{ env.SHARDS }}";
const MATRIX_K: &str = "${{ matrix.k }}";

fn nightly_shard_count(doc: &Yaml, v: &str) -> Option<u64> {
    let raw = if v == SHARDS_ENV_EXPR {
        key(doc, "env")
            .and_then(|e| key(e, "SHARDS"))
            .and_then(Yaml::as_str)?
    } else {
        v
    };
    raw.parse::<u64>().ok().filter(|n| (1..=256).contains(n))
}

pub fn check_nightly_shards(name: &str, text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else {
        return vec![format!("{name}: YAML parse error")];
    };
    let Some(doc) = docs.first() else {
        return vec![];
    };
    let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
        return vec![];
    };
    let mut errs = Vec::new();
    let mut counts = std::collections::BTreeSet::new();
    for (jn, job) in jobs {
        let jn = jn.as_str().unwrap_or("?");
        let Some(Yaml::Array(steps)) = key(job, "steps") else {
            continue;
        };
        for st in steps {
            let uses = norm_uses(key(st, "uses").and_then(Yaml::as_str).unwrap_or(""));
            let shard = uses == norm_uses(SHARD_ACTION);
            if !shard && uses != norm_uses(VERDICT_ACTION) {
                continue;
            }
            let with = |k: &str| {
                key(st, "with")
                    .and_then(|w| key(w, k))
                    .and_then(Yaml::as_str)
            };
            let Some(n) = with("shards").and_then(|v| nightly_shard_count(doc, v)) else {
                errs.push(format!(
                    "{name}: job {jn}: shards must be a number 1..256 or {SHARDS_ENV_EXPR} (top-level env SHARDS, 1..256)"
                ));
                continue;
            };
            counts.insert(n);
            if !shard {
                continue;
            }
            if with("k") != Some(MATRIX_K) {
                errs.push(format!("{name}: job {jn}: k must be {MATRIX_K}"));
            }
            let ks: Option<Vec<u64>> = key(job, "strategy")
                .and_then(|s| key(s, "matrix"))
                .and_then(|m| key(m, "k"))
                .and_then(Yaml::as_vec)
                .and_then(|v| {
                    v.iter()
                        .map(|y| y.as_i64().and_then(|i| u64::try_from(i).ok()))
                        .collect()
                });
            if ks != Some((0..n).collect()) {
                errs.push(format!(
                    "{name}: job {jn}: strategy.matrix.k must be exactly 0..{} (shards = {n})",
                    n - 1
                ));
            }
            if let Some((_, rest)) = key(job, "name")
                .and_then(Yaml::as_str)
                .and_then(|t| t.split_once(&format!("{MATRIX_K}/")))
            {
                let shown: String = rest.chars().take_while(char::is_ascii_digit).collect();
                if shown != n.to_string() {
                    errs.push(format!(
                        "{name}: job {jn}: its name shows /{shown}, but shards = {n}"
                    ));
                }
            }
        }
    }
    if counts.len() > 1 {
        errs.push(format!(
            "{name}: mutants-shard and mutants-verdict steps disagree on the shard count ({counts:?})"
        ));
    }
    errs
}

pub fn check_guard_fixture(name: &str, text: &str) -> Vec<String> {
    let Ok(docs) = YamlLoader::load_from_str(text) else {
        return vec![format!("{name}: YAML parse error")];
    };
    let Some(Yaml::Hash(jobs)) = docs.first().and_then(|d| key(d, "jobs")) else {
        return vec![];
    };
    let selftest = name == "judge-selftest.yml";
    let mut errs = Vec::new();
    for (jn, job) in jobs {
        let jn = jn.as_str().unwrap_or("?");
        let Some(Yaml::Array(steps)) = key(job, "steps") else {
            continue;
        };
        for st in steps {
            let uses = key(st, "uses").and_then(Yaml::as_str).unwrap_or("");
            // GitHub matches input names case-insensitively, so a case variant
            // (or a duplicate) of an input could override the checked one.
            if let Some(Yaml::Hash(w)) = key(st, "with") {
                let keys: Vec<&str> = w.keys().filter_map(Yaml::as_str).collect();
                for (i, k) in keys.iter().enumerate() {
                    let kl = k.to_ascii_lowercase();
                    if keys[..i].iter().any(|o| o.eq_ignore_ascii_case(k)) {
                        errs.push(format!("{name}: job {jn}: `with:` key {k} repeats another key in a different case"));
                    }
                    if kl == "selftest-fixture" && *k != "selftest-fixture" {
                        errs.push(format!(
                            "{name}: job {jn}: `with:` key {k} must be spelled selftest-fixture"
                        ));
                    }
                    if norm_uses(uses).starts_with(".github/actions/") && *k != kl {
                        errs.push(format!("{name}: job {jn}: `with:` key {k} for a local action must be lower case"));
                    }
                    if !selftest
                        && kl == "selftest-fixture"
                        && w.get(&Yaml::String(k.to_string())).and_then(Yaml::as_str) != Some("")
                    {
                        errs.push(format!(
                            "{name}: job {jn}: selftest-fixture must be \"\" outside judge-selftest.yml"
                        ));
                    }
                }
            }
            let Some((action, required)) = FIXTURE_ACTIONS
                .iter()
                .find(|(a, _)| norm_uses(a) == norm_uses(uses))
                .copied()
            else {
                continue;
            };
            let short = action.trim_start_matches("./.github/actions/");
            let with = |k: &str| {
                key(st, "with")
                    .and_then(|w| key(w, k))
                    .and_then(Yaml::as_str)
            };
            if !selftest && action == GUARD_ACTION {
                // (bot-id/flynn-key-fp case variants are rejected above.)
                for (k, want) in [
                    ("bot-id", "${{ vars.MCP_BOT_ID }}"),
                    ("flynn-key-fp", "${{ vars.FLYNN_KEY_FP }}"),
                ] {
                    if with(k) != Some(want) {
                        errs.push(format!(
                            "{name}: job {jn}: judge-guard {k} must be exactly {want}"
                        ));
                    }
                }
            }
            let fx = key(st, "with").and_then(|w| key(w, "selftest-fixture"));
            match (selftest, fx.and_then(Yaml::as_str)) {
                (false, Some("")) => {}
                (false, _) => errs.push(format!(
                    "{name}: job {jn}: {short} must have selftest-fixture: \"\" (fixture mode is for judge-selftest.yml only)"
                )),
                (true, Some(v)) if !v.is_empty() || !required => {}
                (true, _) => errs.push(format!(
                    "{name}: job {jn}: {short} in the self-test must name its fixture"
                )),
            }
        }
    }
    errs
}

// ---------------------------------------------------------------------------
// Workflow hardening rules (J-25): things a probe workflow got past the lint.
// ---------------------------------------------------------------------------

/// Gate-path workflows: they may not write `$GITHUB_ENV` / `$GITHUB_PATH`
/// (an earlier step could steer every later step, including the key-holding one).
/// The composite actions under `.github/actions/` run on the gate path too.
pub const GATE_WORKFLOWS: [&str; 7] = [
    "judge.yml",
    "judge-selftest.yml",
    "merge.yml",
    "evidence.yml",
    "attest.yml",
    "derezz.yml",
    // D-115: its marker unblocks every PR (none on main yet).
    NIGHTLY_WORKFLOW,
];

/// Workflows allowed to hold `id-token: write`. `attest.yml` is the only
/// attestation signer; `exp-e4.yml` is the stage-0 attestation experiment
/// (wip/experiments push or dispatch only, never a gate trigger).
pub const ID_TOKEN_WORKFLOWS: [&str; 2] = ["attest.yml", "exp-e4.yml"];

/// Single (workflow, job id) pairs also allowed `id-token: write`: the
/// toolbox image attestation job, and FLYNN LIVES' ledger attestation
/// (D-110). Top-level `id-token` stays refused there, and so does any
/// other job of those workflows.
pub const ID_TOKEN_JOBS: [(&str, &str); 2] = [
    ("toolbox.yml", "attest"),
    ("flynn-lives.yml", "publish-ledger"),
];

/// `continue-on-error` is refused everywhere except these (workflow, job id)
/// pairs: judge-selftest's must-fail jobs assert that a step fails closed;
/// FLYNN LIVES' `watch` job reports each check's outcome on its own and
/// fails the run at the end (D-111).
pub const CONTINUE_ON_ERROR_JOBS: [(&str, &str); 3] = [
    ("judge-selftest.yml", "rectifier-unconfigured"),
    // D-115 (part-C review S2): the nightly's verdict must refuse a fixed
    // weakened assertion with exactly mutant-missed.
    ("judge-selftest.yml", "tests-check-weakened"),
    ("flynn-lives.yml", "watch"),
];

/// Composite-action steps allowed `continue-on-error`: only a download of
/// artifacts that may legitimately not exist.
pub const CONTINUE_ON_ERROR_ACTION_USES: [&str; 1] = ["actions/download-artifact"];

/// Local `uses: ./x` must live under `.github/`; these are the exceptions
/// (workflow, path prefix): RINZLER runs the action of the tree it checks out.
pub const LOCAL_USES_ALLOW: [(&str, &str); 2] = [
    (
        "rinzler.yml",
        "./head/.github/actions/install-cargo-mutants",
    ),
    // rinzler-pr.yml's main-side job: main's own tree (its `validate` job
    // refuses any ref but refs/heads/main), never PR data.
    (
        "rinzler-pr.yml",
        "./main/.github/actions/install-cargo-mutants",
    ),
];

/// Bare contexts: dumping one into a shell prints every secret or payload field.
const WHOLE_CONTEXTS: [&str; 12] = [
    "github", "secrets", "env", "vars", "inputs", "steps", "needs", "job", "jobs", "runner",
    "matrix", "strategy",
];

/// Container `options:` / `volumes:` fragments that break the job's sandbox.
const CONTAINER_BAD: [&str; 13] = [
    "--privileged",
    "--cap-add",
    "--security-opt",
    "--device",
    "--pid",
    "--ipc",
    "--userns",
    "--uts",
    "--network=host",
    "--net=host",
    "--network host",
    "--net host",
    "docker.sock",
];

/// True when `expr` (an expression body) is a whole context, possibly wrapped
/// in `toJSON(...)` / `fromJSON(...)`: `github`, `toJSON(secrets)`.
fn whole_context_expression(expr: &str) -> bool {
    let mut e: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    loop {
        let inner = ["tojson(", "fromjson("]
            .iter()
            .find_map(|p| e.strip_prefix(p).and_then(|r| r.strip_suffix(')')))
            .map(str::to_string);
        match inner {
            Some(i) => e = i,
            None => break,
        }
    }
    WHOLE_CONTEXTS.contains(&e.as_str())
}

fn strings_in(y: &Yaml, out: &mut Vec<String>) {
    match y {
        Yaml::String(s) => out.push(s.clone()),
        Yaml::Array(a) => a.iter().for_each(|v| strings_in(v, out)),
        Yaml::Hash(h) => h.iter().for_each(|(k, v)| {
            strings_in(k, out);
            strings_in(v, out);
        }),
        _ => {}
    }
}

fn mentions_self_hosted(y: &Yaml) -> bool {
    let mut v = Vec::new();
    strings_in(y, &mut v);
    v.iter()
        .any(|s| s.to_ascii_lowercase().contains("self-hosted"))
}

/// A floating GitHub-hosted runner label: `<os>-latest` and anything that
/// starts with it (`macos-latest-large`, `ubuntu-latest-xl`), plus the labels
/// GitHub's runner list gives without an OS version (`ubuntu-slim`,
/// `xcode-*`). Everything is pinned, runners included.
fn floating_runner_label(s: &str) -> bool {
    let l = s.trim().to_ascii_lowercase();
    l == "ubuntu-slim"
        || l.starts_with("xcode-")
        || ["ubuntu", "macos", "windows"]
            .iter()
            .any(|os| l.strip_prefix(os).is_some_and(|r| r.starts_with("-latest")))
}

/// `Ok` for a literal, pinned label; the reason otherwise.
fn pinned_literal_label(s: &str) -> Result<(), String> {
    if s.contains("${{") {
        Err(format!(
            "`{}` is an expression, not a literal label",
            s.trim()
        ))
    } else if floating_runner_label(s) {
        Err(format!(
            "floating runner label `{}`; pin it (ubuntu-24.04, macos-15)",
            s.trim()
        ))
    } else {
        Ok(())
    }
}

/// The `<name>` of a `runs-on` that is exactly `${{ matrix.<name> }}`.
fn matrix_ref(s: &str) -> Option<&str> {
    let name = s
        .trim()
        .strip_prefix("${{")?
        .strip_suffix("}}")?
        .trim()
        .strip_prefix("matrix.")?;
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    .then_some(name)
}

/// Every value `matrix.<name>` can take in the job's `strategy.matrix`: the
/// `<name>` list and the `include` entries that set it. Each must be a literal
/// pinned label; a matrix given as an expression, a missing key or a
/// non-string value is refused.
fn matrix_runner_problem(job: &Yaml, name: &str) -> Option<String> {
    let bad = |why: String| Some(format!("`runs-on: ${{{{ matrix.{name} }}}}`: {why}"));
    let Some(m) = key(job, "strategy").and_then(|s| key(s, "matrix")) else {
        return bad("the job has no strategy.matrix".into());
    };
    if !matches!(m, Yaml::Hash(_)) {
        return bad("strategy.matrix must be a literal mapping, not an expression".into());
    }
    let mut vals: Vec<&Yaml> = Vec::new();
    match key(m, name) {
        None => {}
        Some(Yaml::Array(a)) => vals.extend(a.iter()),
        Some(_) => return bad(format!("strategy.matrix.{name} must be a list of labels")),
    }
    match key(m, "include") {
        None => {}
        Some(Yaml::Array(entries)) => {
            for e in entries {
                if !matches!(e, Yaml::Hash(_)) {
                    return bad("strategy.matrix.include must hold mappings".into());
                }
                vals.extend(key(e, name));
            }
        }
        Some(_) => return bad("strategy.matrix.include must be a literal list".into()),
    }
    if vals.is_empty() {
        return bad(format!("strategy.matrix has no value for `{name}`"));
    }
    for v in vals {
        let Some(label) = v.as_str() else {
            return bad(format!(
                "strategy.matrix.{name} holds a value that is not a string label"
            ));
        };
        if let Err(why) = pinned_literal_label(label) {
            return bad(why);
        }
    }
    None
}

/// Why this job's `runs-on` is not accepted, if it is not: a literal pinned
/// label, a list of them, or exactly `${{ matrix.<name> }}` over literal
/// pinned labels in the same job. Every other expression, a missing key and
/// the `{ group, labels }` form (see `wf-self-hosted`) are not.
fn runs_on_problem(job: &Yaml) -> Option<String> {
    let form = |got: &str| {
        Some(format!(
            "`runs-on` must be a literal label, a list of literal labels, or exactly `${{{{ matrix.<name> }}}}` over literal labels (got {got})"
        ))
    };
    match key(job, "runs-on") {
        None => form("nothing"),
        Some(Yaml::String(s)) => match matrix_ref(s) {
            Some(name) => matrix_runner_problem(job, name),
            None => pinned_literal_label(s).err(),
        },
        Some(Yaml::Array(a)) => {
            if a.is_empty() {
                return form("an empty list");
            }
            a.iter().find_map(|y| match y {
                Yaml::String(s) => pinned_literal_label(s).err(),
                _ => Some("`runs-on` list entries must be literal labels".to_string()),
            })
        }
        Some(Yaml::Hash(h)) if h.contains_key(&Yaml::String("group".into())) => None,
        Some(Yaml::Hash(_)) => form("a mapping"),
        Some(_) => form("a value that is not a string or list"),
    }
}

fn id_token_write(perms: Option<&Yaml>) -> bool {
    perms
        .and_then(|p| key(p, "id-token"))
        .and_then(Yaml::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("write"))
}

fn check_run_text(label: &str, run: &str, gate: bool, err: &mut dyn FnMut(String)) {
    for e in expressions(run) {
        if whole_context_expression(&e) {
            err(format!(
                "wf-whole-context: {label}: whole-context expression `${{{{ {} }}}}` in run: (it prints every field, secrets included)",
                e.trim()
            ));
        }
    }
    if gate && (run.contains("GITHUB_ENV") || run.contains("GITHUB_PATH")) {
        err(format!(
            "wf-gate-env: {label}: writes to $GITHUB_ENV / $GITHUB_PATH are refused on the gate path"
        ));
    }
}

fn check_local_uses(wf: &str, label: &str, uses: &str, err: &mut dyn FnMut(String)) {
    let Some(rest) = uses.strip_prefix("./") else {
        return;
    };
    // Review F10: no `..`, `.` or empty segment, so a prefix check cannot be
    // walked out of (`./.github/../x`).
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        err(format!(
            "wf-local-uses: {label}: local `uses: {uses}` has an empty, `.` or `..` path segment"
        ));
        return;
    }
    let under_github = rest.split('/').next() == Some(".github");
    let allowed = LOCAL_USES_ALLOW.iter().any(|(w, p)| *w == wf && uses == *p);
    if !under_github && !allowed {
        err(format!(
            "wf-local-uses: {label}: local `uses: {uses}` must live under .github/ (a checked-out tree is untrusted)"
        ));
    }
}

fn check_container_text(label: &str, y: &Yaml, err: &mut dyn FnMut(String)) {
    let mut v = Vec::new();
    for k in ["options", "volumes"] {
        if let Some(x) = key(y, k) {
            strings_in(x, &mut v);
        }
    }
    for s in v {
        let low = s.to_ascii_lowercase();
        if let Some(bad) = CONTAINER_BAD.iter().find(|b| low.contains(**b)) {
            err(format!(
                "wf-container: {label}: container option/volume `{}` breaks the sandbox (`{bad}`)",
                s.trim()
            ));
        }
    }
}

/// J-25: reject what the first rule set let through. Own function and hunk so
/// the pipefail rules above can change independently.
fn check_hardening(wf: &str, doc: &Yaml, err: &mut dyn FnMut(String)) {
    let gate = GATE_WORKFLOWS.contains(&wf);
    let id_token_ok = ID_TOKEN_WORKFLOWS.contains(&wf);
    if !id_token_ok && id_token_write(key(doc, "permissions")) {
        err("wf-id-token: top-level `id-token: write` is only allowed in attest.yml".into());
    }
    if let Some(c) = key(doc, "continue-on-error")
        && !is_false(c)
    {
        err("wf-continue-on-error: top-level `continue-on-error` is refused".into());
    }
    let Some(Yaml::Hash(jobs)) = key(doc, "jobs") else {
        return;
    };
    for (job_name, job) in jobs {
        let jn = job_name.as_str().unwrap_or("?");
        let jl = format!("job {jn}");
        let reusable = key(job, "uses").is_some();
        let runs_on = key(job, "runs-on");
        let direct = runs_on.is_some_and(mentions_self_hosted);
        // `${{ matrix.runner }}`: look at the matrix values too.
        let via_matrix = runs_on.is_some_and(|r| {
            let mut v = Vec::new();
            strings_in(r, &mut v);
            v.iter().any(|s| s.contains("matrix."))
                && key(job, "strategy").is_some_and(mentions_self_hosted)
        });
        if direct || via_matrix {
            err(format!(
                "wf-self-hosted: {jl}: `runs-on` self-hosted runners are refused"
            ));
        }
        if !reusable && let Some(why) = runs_on_problem(job) {
            err(format!("wf-runner-pinned: {jl}: {why}"));
        }
        if key(job, "runs-on").and_then(|r| key(r, "group")).is_some() {
            err(format!(
                "wf-self-hosted: {jl}: `runs-on: group:` (runner groups) is refused"
            ));
        }
        if !reusable {
            match key(job, "timeout-minutes") {
                Some(Yaml::String(s)) if s.contains("${{") => {}
                Some(t) if as_int(t).is_some_and(|n| n > 0) => {}
                _ => err(format!("wf-timeout: {jl}: `timeout-minutes` is required")),
            }
        }
        if let Some(c) = key(job, "continue-on-error")
            && !is_false(c)
            && !CONTINUE_ON_ERROR_JOBS.contains(&(wf, jn))
        {
            err(format!(
                "wf-continue-on-error: {jl}: `continue-on-error` is refused"
            ));
        }
        if key(job, "secrets").and_then(Yaml::as_str) == Some("inherit") {
            err(format!(
                "wf-secrets-inherit: {jl}: `secrets: inherit` is refused (pass named secrets)"
            ));
        }
        if !id_token_ok
            && !ID_TOKEN_JOBS.contains(&(wf, jn))
            && id_token_write(key(job, "permissions"))
        {
            err(format!(
                "wf-id-token: {jl}: `id-token: write` is only allowed in attest.yml"
            ));
        }
        if let Some(u) = key(job, "uses").and_then(Yaml::as_str) {
            check_local_uses(wf, &jl, u, err);
        }
        if let Some(c) = key(job, "container") {
            check_container_text(&format!("{jl} container"), c, err);
        }
        if let Some(Yaml::Hash(services)) = key(job, "services") {
            for (sn, svc) in services {
                check_container_text(
                    &format!("{jl} service {}", sn.as_str().unwrap_or("?")),
                    svc,
                    err,
                );
            }
        }
        let Some(Yaml::Array(steps)) = key(job, "steps") else {
            continue;
        };
        for (i, st) in steps.iter().enumerate() {
            let label = format!(
                "{jl} step {}",
                key(st, "name")
                    .and_then(Yaml::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("#{}", i + 1))
            );
            if let Some(c) = key(st, "continue-on-error")
                && !is_false(c)
                && !CONTINUE_ON_ERROR_JOBS.contains(&(wf, jn))
            {
                err(format!(
                    "wf-continue-on-error: {label}: `continue-on-error` is refused"
                ));
            }
            if let Some(run) = key(st, "run").and_then(Yaml::as_str) {
                check_run_text(&label, run, gate, err);
            }
            if let Some(u) = key(st, "uses").and_then(Yaml::as_str) {
                check_local_uses(wf, &label, u, err);
            }
        }
    }
}

/// J-25 for composite actions: they run on the gate path, so no `$GITHUB_ENV`
/// / `$GITHUB_PATH` writes, no whole-context dumps, no stray local actions.
fn check_action_hardening(name: &str, steps: &[Yaml], err: &mut dyn FnMut(String)) {
    for (i, st) in steps.iter().enumerate() {
        let label = format!(
            "step {}",
            key(st, "name")
                .and_then(Yaml::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("#{}", i + 1))
        );
        if let Some(c) = key(st, "continue-on-error")
            && !is_false(c)
        {
            let action = key(st, "uses")
                .and_then(Yaml::as_str)
                .and_then(|u| u.split('@').next())
                .unwrap_or_default();
            if !CONTINUE_ON_ERROR_ACTION_USES.contains(&action) {
                err(format!(
                    "wf-continue-on-error: {label}: `continue-on-error` is refused"
                ));
            }
        }
        if let Some(run) = key(st, "run").and_then(Yaml::as_str) {
            check_run_text(&label, run, true, err);
        }
        if let Some(u) = key(st, "uses").and_then(Yaml::as_str) {
            check_local_uses(name, &label, u, err);
        }
    }
}

/// Event names from `on:` in any of its forms (string, list, mapping).
fn triggers(doc: &Yaml) -> Vec<String> {
    // YAML 1.1 parsers read a bare `on` key as boolean true; accept both.
    let on = key(doc, "on").or_else(|| match doc {
        Yaml::Hash(h) => h.get(&Yaml::Boolean(true)),
        _ => None,
    });
    match on {
        Some(Yaml::String(s)) => vec![s.clone()],
        Some(Yaml::Array(a)) => a
            .iter()
            .filter_map(Yaml::as_str)
            .map(str::to_string)
            .collect(),
        Some(Yaml::Hash(h)) => h
            .keys()
            .filter_map(Yaml::as_str)
            .map(str::to_string)
            .collect(),
        _ => vec![],
    }
}

fn check_pin(uses: &str, lock: Option<&BTreeSet<String>>, err: &mut dyn FnMut(String)) {
    match check_uses(uses) {
        Err(e) => err(e),
        Ok(Some(k)) => {
            if let Some(lock) = lock
                && !lock.contains(&k)
            {
                err(format!("{k} is not listed in locks/actions.lock"));
            }
        }
        Ok(None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

    fn good() -> String {
        format!(
            "name: ok\non:\n  pull_request:\npermissions: {{}}\ndefaults:\n  run:\n    shell: bash\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@{SHA} # v7.0.1\n        with:\n          persist-credentials: false\n      - name: use env\n        env:\n          HEAD: ${{{{ github.event.pull_request.head.sha }}}}\n        run: echo \"$HEAD\" ${{{{ runner.os }}}}\n      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n        with:\n          name: x\n          path: x\n          retention-days: 3\n"
        )
    }

    #[test]
    fn the_product_root_is_named_only_in_the_sandbox_actions() {
        let step = "      - name: build the product\n        run: cargo test --manifest-path flynnos/Cargo.toml\n";
        let wf = format!("{}{step}", good());
        assert_eq!(
            lint_workflow("evidence.yml", &wf, None),
            vec!["product-root-outside-sandbox: evidence.yml: the product root `flynnos` is named here (`cargo test --manifest-path flynnos/Cargo.toml`); only the sandbox actions (judge-tests-run, judge-rectifier, mutants-shard) may name it: product code is never built or run on a runner outside them".to_string()]
        );
        // Anywhere in the document: an env value, a path filter, a key, an input.
        for extra in [
            "        env:\n          P: flynnos\n",
            "        working-directory: ./flynnos\n",
            "        with:\n          dir: \"flynnos\"\n",
            "        env:\n          flynnos: x\n",
        ] {
            let e = lint_workflow(
                "x.yml",
                &format!("{}      - run: echo\n{extra}", good()),
                None,
            );
            assert_eq!(e.len(), 1, "{extra}: {e:?}");
            assert!(
                e[0].starts_with("product-root-outside-sandbox: x.yml: "),
                "{e:?}"
            );
        }
        // Not the root: longer names, another case, a comment.
        for free in [
            "      - run: ls flynnos-evil flynnosx my_flynnos flynnos.yml xflynnos FlynnOS\n",
            "      - run: echo hi # flynnos/Cargo.toml\n",
        ] {
            let e = lint_workflow("x.yml", &format!("{}{free}", good()), None);
            assert_eq!(e, Vec::<String>::new(), "{free}");
        }
        assert!(lint_workflow("x.yml", &good(), None).is_empty());
        // Composite actions: only the three sandbox actions may name it.
        let action = "name: a\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: ls \"$SRC/flynnos\"\n";
        for ok in PRODUCT_SANDBOX_ACTIONS {
            assert_eq!(lint_action(ok, action, None), Vec::<String>::new(), "{ok}");
        }
        assert_eq!(PRODUCT_SANDBOX_ACTIONS.len(), 3);
        for other in [
            "actions/judge-tests-check/action.yml",
            "actions/judge-tools/action.yml",
            "actions/judge-tests-run-x/action.yml",
        ] {
            assert_eq!(
                lint_action(other, action, None),
                vec![format!(
                    "product-root-outside-sandbox: {other}: the product root `flynnos` is named here (`ls \"$SRC/flynnos\"`); only the sandbox actions (judge-tests-run, judge-rectifier, mutants-shard) may name it: product code is never built or run on a runner outside them"
                )]
            );
        }
        // An action that is not composite is still read.
        let e = lint_action(
            "actions/x/action.yml",
            "name: flynnos\nruns:\n  using: node20\n",
            None,
        );
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].starts_with("product-root-outside-sandbox: actions/x/action.yml: "));
        for (text, want) in [
            ("flynnos", true),
            ("a/flynnos/b", true),
            ("\"flynnos\"", true),
            ("x flynnos-x flynnos", true),
            ("", false),
            ("flynnos-", false),
            ("-flynnos", false),
            ("flynnos_", false),
            (".flynnos", false),
            ("flynno", false),
        ] {
            assert_eq!(names_product_root(text), want, "{text:?}");
        }
        assert_eq!(
            with_name("f.yml", "product-root-outside-sandbox: x"),
            "product-root-outside-sandbox: f.yml: x"
        );
        assert_eq!(
            with_name("f.yml", "product-root: x"),
            "f.yml: product-root: x"
        );
    }

    fn lock() -> BTreeSet<String> {
        parse_actions_lock(&format!(
            "# comment\nactions/checkout@{SHA} v7.0.1\nactions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 v7.0.2\n"
        ))
        .unwrap()
    }

    #[test]
    fn good_workflow_passes() {
        let e = lint_workflow("good.yml", &good(), Some(&lock()));
        assert!(e.is_empty(), "{e:?}");
    }

    #[test]
    fn missing_top_level_permissions_fails() {
        let t = good().replace("permissions: {}\n", "");
        let e = lint_workflow("w.yml", &t, None);
        assert!(
            e.iter().any(|m| m.contains("top-level `permissions: {}`")),
            "{e:?}"
        );
    }

    #[test]
    fn non_empty_top_level_permissions_fails() {
        let t = good().replace("permissions: {}\n", "permissions:\n  contents: read\n");
        assert!(!lint_workflow("w.yml", &t, None).is_empty());
        let t = good().replace("permissions: {}\n", "permissions: write-all\n");
        assert!(!lint_workflow("w.yml", &t, None).is_empty());
    }

    #[test]
    fn job_write_all_fails() {
        let t = good().replace(
            "    permissions:\n      contents: read\n",
            "    permissions: write-all\n",
        );
        let e = lint_workflow("w.yml", &t, None);
        assert!(e.iter().any(|m| m.contains("explicit mapping")), "{e:?}");
    }

    #[test]
    fn pull_request_target_trigger_fails_in_every_form() {
        let forms = [
            "  pull_request_target:\n",
            "  pull_request_target:\n    types: [opened]\n",
        ];
        for f in forms {
            let t = good().replace("  pull_request:\n", f);
            let e = lint_workflow("w.yml", &t, None);
            assert!(
                e.iter().any(|m| m.contains("pull_request_target")),
                "{f}: {e:?}"
            );
        }
        for on in [
            "on: pull_request_target\n",
            "on: [push, pull_request_target]\n",
        ] {
            let t = good().replace("on:\n  pull_request:\n", on);
            let e = lint_workflow("w.yml", &t, None);
            assert!(
                e.iter().any(|m| m.contains("pull_request_target")),
                "{on}: {e:?}"
            );
        }
    }

    #[test]
    fn pull_request_target_in_a_comment_is_fine() {
        let t = format!("# no pull_request_target here\n{}", good());
        assert!(lint_workflow("w.yml", &t, None).is_empty());
    }

    #[test]
    fn unpinned_actions_fail() {
        for bad in [
            "actions/checkout@v7",
            "actions/checkout@3d3c42e",
            "actions/checkout",
            "docker://alpine:3",
        ] {
            let t = good().replace(&format!("actions/checkout@{SHA}"), bad);
            let e = lint_workflow("w.yml", &t, None);
            assert!(
                e.iter()
                    .any(|m| m.contains("pinned") || m.contains("bad action")),
                "{bad}: {e:?}"
            );
        }
    }

    #[test]
    fn docker_digest_and_local_actions_pass_pin_check() {
        assert_eq!(
            check_uses(&format!("docker://alpine@sha256:{}", "a".repeat(64))),
            Ok(None)
        );
        assert_eq!(check_uses("./.github/actions/x"), Ok(None));
        assert!(check_uses("./../evil").is_err());
        assert_eq!(
            check_uses(&format!("o/r/sub/path@{SHA}")),
            Ok(Some(format!("o/r@{SHA}")))
        );
    }

    #[test]
    fn pin_not_in_lock_fails() {
        let other = "1111111111111111111111111111111111111111";
        let t = good().replace(SHA, other);
        let e = lint_workflow("w.yml", &t, Some(&lock()));
        assert!(
            e.iter()
                .any(|m| m.contains("not listed in locks/actions.lock")),
            "{e:?}"
        );
        assert!(lint_workflow("w.yml", &t, None).is_empty());
    }

    #[test]
    fn checkout_without_persist_false_fails() {
        let t = good().replace(
            "          persist-credentials: false\n",
            "          fetch-depth: 1\n",
        );
        assert!(
            lint_workflow("w.yml", &t, None)
                .iter()
                .any(|m| m.contains("persist-credentials"))
        );
        let t = good().replace("persist-credentials: false", "persist-credentials: true");
        assert!(
            lint_workflow("w.yml", &t, None)
                .iter()
                .any(|m| m.contains("persist-credentials"))
        );
    }

    #[test]
    fn event_interpolation_in_run_fails() {
        for expr in [
            "github.event.pull_request.title",
            "github.head_ref",
            " github . event.issue.body ",
            "github['event']",
        ] {
            let t = good().replace("run: echo \"$HEAD\"", &format!("run: echo ${{{{{expr}}}}}"));
            let e = lint_workflow("w.yml", &t, None);
            assert!(
                e.iter().any(|m| m.contains("interpolated into run")),
                "{expr}: {e:?}"
            );
        }
    }

    #[test]
    fn run_name_rules() {
        let with = |rn: &str| format!("run-name: {rn}\n{}", good());
        let ok = [
            "'PR ${{ github.event.issue.number }}'",
            "\"${{ github.event_name == 'issue_comment' && format('PR #{0}', github.event.issue.number) || format('head {0}', github.event.check_run.head_sha) }}\"",
            "plain text",
        ];
        for rn in ok {
            let e = lint_workflow("w.yml", &with(rn), None);
            assert!(e.is_empty(), "{rn}: {e:?}");
        }
        for rn in [
            "'${{ github.event.pull_request.title }}'",
            "'${{ github.head_ref }}'",
            "'${{ github.event.issue.title }}'",
            "'${{ github.event.comment.body }}'",
            "'${{ inputs.x }}'",
            "'${{ needs.d.outputs.pr }}'",
            "'${{ vars.X }}'",
            "'${{ format(github.event.issue.number, github.event.issue.title) }}'",
        ] {
            let e = lint_workflow("w.yml", &with(rn), None);
            assert!(e.iter().any(|m| m.contains("run-name")), "{rn}: {e:?}");
        }
        // merge.yml must have one
        let e = lint_workflow("merge.yml", &good(), None);
        assert!(e.iter().any(|m| m.contains("run-name")), "{e:?}");
        // good() carries the pipefail defaults every workflow needs.
        assert!(
            lint_workflow(
                "merge.yml",
                &with("'PR ${{ github.event.issue.number }}'"),
                None
            )
            .is_empty()
        );
    }

    #[test]
    fn inputs_and_outputs_in_run_fail() {
        for expr in [
            "inputs.name",
            "github.event.inputs.x",
            "steps.a.outputs.b",
            "needs.j.outputs.k",
            "steps['a']['outputs']['b']",
        ] {
            let t = good().replace(
                "run: echo \"$HEAD\"",
                &format!("run: echo ${{{{ {expr} }}}}"),
            );
            let e = lint_workflow("w.yml", &t, None);
            assert!(
                e.iter().any(|m| m.contains("interpolated into run")),
                "{expr}: {e:?}"
            );
        }
        for ok in ["steps.a.outcome", "matrix.arch", "runner.temp", "env.X"] {
            let t = good().replace("run: echo \"$HEAD\"", &format!("run: echo ${{{{ {ok} }}}}"));
            assert!(lint_workflow("w.yml", &t, None).is_empty(), "{ok}");
        }
    }

    #[test]
    fn any_expression_in_github_script_fails() {
        let step = "      - uses: actions/github-script@0000000000000000000000000000000000000001\n        with:\n          script: console.log('${{ github.sha }}')\n";
        let t = format!("{}{step}", good());
        let e = lint_workflow("w.yml", &t, None);
        assert!(e.iter().any(|m| m.contains("inside `script:`")), "{e:?}");
        let clean = step.replace("'${{ github.sha }}'", "process.env.SHA");
        assert!(lint_workflow("w.yml", &format!("{}{clean}", good()), None).is_empty());
    }

    #[test]
    fn toolbox_lock_parse() {
        let img = format!("ghcr.io/o/toolbox@sha256:{}", "c".repeat(64));
        assert_eq!(
            parse_toolbox_lock(&format!("# x\n{img}\n")),
            Ok(img.clone())
        );
        assert!(parse_toolbox_lock("ghcr.io/o/toolbox:latest\n").is_err());
        assert!(parse_toolbox_lock(&format!("{img}\n{img}\n")).is_err());
        let real = include_str!("../../../locks/toolbox.lock");
        assert!(parse_toolbox_lock(real).is_ok());
    }

    #[test]
    fn containers_must_be_the_toolbox_image() {
        let tb = format!("ghcr.io/o/toolbox@sha256:{}", "a".repeat(64));
        let with_container = |img: &str| {
            good().replace(
                "    runs-on: ubuntu-24.04\n",
                &format!("    runs-on: ubuntu-24.04\n    defaults:\n      run:\n        shell: bash\n    container:\n      image: {img}\n"),
            )
        };
        assert!(lint_workflow_with("w.yml", &with_container(&tb), None, Some(&tb)).is_empty());
        let no_shell =
            with_container(&tb).replace("    defaults:\n      run:\n        shell: bash\n", "");
        assert!(
            lint_workflow_with("w.yml", &no_shell, None, Some(&tb))
                .iter()
                .any(|m| m.contains("shell: bash"))
        );
        let other = format!("ghcr.io/o/other@sha256:{}", "b".repeat(64));
        assert!(
            lint_workflow_with("w.yml", &with_container(&other), None, Some(&tb))
                .iter()
                .any(|m| m.contains("toolbox.lock"))
        );
        assert!(
            lint_workflow_with("w.yml", &with_container("debian:13"), None, None)
                .iter()
                .any(|m| m.contains("not pinned"))
        );
        let svc = good().replace(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    services:\n      db:\n        image: postgres:17\n",
        );
        assert!(
            lint_workflow("w.yml", &svc, None)
                .iter()
                .any(|m| m.contains("service db"))
        );
    }

    fn parity_job(name: &str, extra_with: &str) -> String {
        format!(
            "  {name}:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@{SHA}\n        with:\n          persist-credentials: false\n      - uses: ./.github/actions/judge-{name}\n        with:\n          expected-sha: x\n{extra_with}"
        )
    }

    fn parity_file(extra_with: &str) -> String {
        format!(
            "permissions: {{}}\njobs:\n{}{}{}{}{}",
            parity_job("tests-run", extra_with),
            parity_job("tests-check", extra_with),
            parity_job("guard", extra_with),
            parity_job("canaries", extra_with),
            parity_job("rectifier", extra_with)
        )
    }

    #[test]
    fn verify_and_tests_run_admit_the_same_runs() {
        let j = |v: &str, t: &str| {
            format!("jobs:\n  verify:\n{v}    runs-on: x\n  tests-run:\n{t}    runs-on: x\n")
        };
        let c = "    if: a == 'b'\n";
        assert!(check_admission(&j(c, c)).is_empty());
        assert!(check_admission(&j(c, "    if: \"a == 'b' \"\n")).is_empty());
        let bad = |t: &str| {
            check_admission(t)
                == vec!["judge.yml: jobs verify and tests-run must have the same non-empty `if:` (they admit the same triggering runs, D-169)".to_string()]
        };
        assert!(bad(&j(c, "    if: a == 'c'\n")));
        assert!(bad(&j(c, "")));
        assert!(bad(&j("", c)));
        assert!(bad(&j("    if: \" \"\n", "    if: \" \"\n")));
        assert!(check_admission("jobs:\n  tests-run:\n    runs-on: x\n").is_empty());
        assert!(
            check_selftest_parity(&j(c, "    if: a == 'c'\n"), "jobs: {}\n")
                .iter()
                .any(|e| e.contains("same non-empty `if:`"))
        );
    }

    #[test]
    fn prebuilt_tools_only_in_selftest() {
        let hit = |errs: Vec<String>| errs.iter().any(|e| e.contains(PREBUILT_TOOLS_ENV));
        let wf = "name: w\non: push\npermissions: {}\njobs:\n  j:\n    env:\n      JUDGE_TOOLS_PREBUILT: x\n";
        let plain = wf.replace("JUDGE_TOOLS_PREBUILT", "OTHER");
        assert!(hit(lint_workflow("judge.yml", wf, None)));
        assert!(!hit(lint_workflow("judge.yml", &plain, None)));
        assert!(!hit(lint_workflow("judge-selftest.yml", wf, None)));
        let act = "name: a\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo \"$JUDGE_TOOLS_PREBUILT\"\n";
        let act_plain = act.replace("JUDGE_TOOLS_PREBUILT", "OTHER");
        assert!(hit(lint_action(
            "actions/judge-guard/action.yml",
            act,
            None
        )));
        assert!(!hit(lint_action(
            "actions/judge-guard/action.yml",
            &act_plain,
            None
        )));
        assert!(!hit(lint_action(
            "actions/judge-tools/action.yml",
            act,
            None
        )));
        assert_eq!(
            lint_action("actions/judge-canaries/action.yml", act, None)
                .iter()
                .filter(
                    |e| e.contains("prebuilt judge tools (D-169) are for judge-selftest.yml only")
                )
                .count(),
            1
        );
    }

    #[test]
    fn guard_fixture_only_in_selftest() {
        let wf = |v: &str| {
            format!(
                "jobs:\n  guard:\n    steps:\n      - uses: ./.github/actions/judge-guard\n        with:\n          bot-id: ${{{{ vars.MCP_BOT_ID }}}}\n          flynn-key-fp: ${{{{ vars.FLYNN_KEY_FP }}}}\n          selftest-fixture: {v}\n"
            )
        };
        assert!(check_guard_fixture("judge.yml", &wf("\"\"")).is_empty());
        assert!(
            !check_guard_fixture("judge.yml", &wf("crates/flynn/tests/fixtures/selftest"))
                .is_empty()
        );
        assert!(
            !check_guard_fixture(
                "merge.yml",
                "jobs:\n  d:\n    steps:\n      - uses: ./.github/actions/judge-guard\n"
            )
            .is_empty()
        );
        assert!(check_guard_fixture("judge-selftest.yml", &wf("fx")).is_empty());
        let rect = |v: &str| {
            format!(
                "jobs:\n  rectifier:\n    steps:\n      - uses: ./.github/actions/judge-rectifier\n        with:\n          selftest-fixture: {v}\n"
            )
        };
        assert!(check_guard_fixture("judge.yml", &rect("\"\"")).is_empty());
        assert!(
            check_guard_fixture("judge.yml", &rect("crates/xtask/tests/fixtures/rectifier"))
                .iter()
                .any(|e| e.contains("judge-rectifier"))
        );
        assert!(check_guard_fixture("judge-selftest.yml", &rect("fx")).is_empty());
        assert!(!check_guard_fixture("judge-selftest.yml", &rect("\"\"")).is_empty());
        // judge-tests-run: "" required in production, optional in the self-test.
        let tr = |v: &str| {
            format!(
                "jobs:\n  tests-run:\n    steps:\n      - uses: ./.github/actions/judge-tests-run\n        with:\n          selftest-fixture: {v}\n"
            )
        };
        assert!(check_guard_fixture("judge.yml", &tr("\"\"")).is_empty());
        assert!(!check_guard_fixture("judge.yml", &tr("fx")).is_empty());
        assert!(check_guard_fixture("judge-selftest.yml", &tr("\"\"")).is_empty());
        assert!(check_guard_fixture("judge-selftest.yml", &tr("fx")).is_empty());
        // R7 (P4 re-review of ec45415): two bypasses of the fixture check.
        for action in ["judge-tests-run", "judge-guard", "judge-rectifier"] {
            let slash = format!(
                "jobs:\n  j:\n    steps:\n      - uses: ./.github/actions/{action}/\n        with:\n          selftest-fixture: fx\n"
            );
            assert!(
                check_guard_fixture("judge.yml", &slash)
                    .iter()
                    .any(|e| e.contains("selftest-fixture")),
                "trailing slash: {action}"
            );
            let upper = format!(
                "jobs:\n  j:\n    steps:\n      - uses: ./.github/actions/{action}\n        with:\n          selftest-fixture: \"\"\n          SELFTEST-FIXTURE: fx\n"
            );
            let e = check_guard_fixture("judge.yml", &upper);
            assert!(
                e.iter()
                    .any(|m| m.contains("SELFTEST-FIXTURE must be spelled")),
                "{action}: {e:?}"
            );
            assert!(
                e.iter().any(|m| m.contains("different case")),
                "{action}: {e:?}"
            );
            // Case variants are rejected in the self-test too.
            assert!(!check_guard_fixture("judge-selftest.yml", &upper).is_empty());
        }
        // Upper-case path and an unknown action carrying a fixture are caught too.
        let caps = "jobs:\n  j:\n    steps:\n      - uses: ./.github/actions/Judge-Guard\n        with:\n          selftest-fixture: fx\n";
        assert!(!check_guard_fixture("judge.yml", caps).is_empty());
        let other = "jobs:\n  j:\n    steps:\n      - uses: ./.github/actions/other\n        with:\n          selftest-fixture: fx\n";
        assert!(!check_guard_fixture("merge.yml", other).is_empty());
        let unpinned = wf("\"\"").replace("${{ vars.FLYNN_KEY_FP }}", "SHA256:abc");
        assert!(!check_guard_fixture("judge.yml", &unpinned).is_empty());
        assert!(!check_guard_fixture("judge-selftest.yml", &wf("\"\"")).is_empty());
        let repo = |f: &str| {
            std::fs::read_to_string(format!(
                "{}/../../.github/workflows/{f}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        for f in ["judge.yml", "merge.yml", "judge-selftest.yml"] {
            assert!(check_guard_fixture(f, &repo(f)).is_empty(), "{f}");
        }
        assert!(
            repo("judge.yml").contains(GUARD_ACTION) && repo("merge.yml").contains(GUARD_ACTION)
        );
        assert!(repo("judge.yml").contains(RECTIFIER_ACTION));
    }

    #[test]
    fn every_workflow_needs_bash_pipefail_defaults() {
        let with = good();
        let base = with.replacen("defaults:\n  run:\n    shell: bash\n", "", 1);
        assert_ne!(base, with);
        // The gate workflows and any other workflow (review-2 J-02.1: derezz.yml).
        for name in [
            "judge.yml",
            "judge-selftest.yml",
            "merge.yml",
            "evidence.yml",
            "derezz.yml",
            "other.yml",
        ] {
            assert!(
                lint_workflow(name, &base, None)
                    .iter()
                    .any(|e| e.contains("pipefail")),
                "{name}"
            );
            assert!(
                !lint_workflow(name, &with, None)
                    .iter()
                    .any(|e| e.contains("pipefail")),
                "{name}"
            );
        }
        // R7 (P4 review of 8572365): a job or step cannot switch the shell back.
        let with = base.replacen(
            "permissions: {}\n",
            "permissions: {}\ndefaults:\n  run:\n    shell: bash\n",
            1,
        );
        let job_sh = with.replacen(
            "    runs-on: ubuntu-24.04\n",
            "    runs-on: ubuntu-24.04\n    defaults:\n      run:\n        shell: sh\n",
            1,
        );
        assert!(
            lint_workflow("judge.yml", &job_sh, None)
                .iter()
                .any(|e| e.contains("job a: `defaults: run: shell` must be bash"))
        );
        let step_sh = with.replacen(
            "      - name: use env\n",
            "      - name: use env\n        shell: sh\n",
            1,
        );
        assert!(
            lint_workflow("judge.yml", &step_sh, None)
                .iter()
                .any(|e| e.contains("`shell` must be bash"))
        );
        let step_bash = with.replacen(
            "      - name: use env\n",
            "      - name: use env\n        shell: bash\n",
            1,
        );
        assert!(lint_workflow("judge.yml", &step_bash, None).is_empty());
    }

    #[test]
    fn selftest_parity_holds_for_same_steps_with_different_values() {
        let a = parity_file("");
        let b = a.replace("expected-sha: x", "expected-sha: y");
        assert!(
            check_selftest_parity(&a, &b).is_empty(),
            "{:?}",
            check_selftest_parity(&a, &b)
        );
    }

    #[test]
    fn merge_rechecks_the_pr_inside_the_lock_and_reads_only_trusted_comments() {
        // R7 (review-2 J-06/PF-06, J-09.a), on the real workflow files.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        let merge = read(".github/workflows/merge.yml");
        let lock_step = merge
            .split("- name: Re-check the PR, ci-ok and the merge-request comment (inside the lock)")
            .nth(1)
            .expect("inside-lock re-check step");
        let lock_step = lock_step.split("- name: ").next().unwrap_or("");
        for need in [
            "repos/$REPO/pulls/$PR",
            ".state == \"open\"",
            ".draft == false",
            ".base.ref == \"main\"",
            ".base.repo.id == ($ENV.REPO_ID | tonumber)",
            ".head.sha == $ENV.SHA",
        ] {
            assert!(lock_step.contains(need), "merge lock step lacks {need}");
        }
        assert!(merge.contains("--jq '[.[] | select((.user.id | tostring) == $ENV.BOT_ID)]'"));
        let guard = read(".github/actions/judge-guard/action.yml");
        assert_eq!(guard.matches("--jq \"$trusted\"").count(), 2);
    }

    #[test]
    fn mutation_runs_cap_lints_and_bound_builds() {
        // R7 (P4 review): a PR's #![deny(..)]/[lints] must not turn missed
        // mutants into "unviable" ones; endless builds must end as timeouts.
        // Read at run time (repository files outside this package).
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        // The nightly (D-115) and the baseline run cargo-mutants through
        // `xtask mutants-run` (the sealed mutants path, D-053), whose policy
        // is in mutrun.rs; RINZLER's native fallback has its own copy.
        for (what, text) in [
            (
                "nightly mutants",
                read(".github/actions/mutants-shard/action.yml"),
            ),
            (
                "mutants baseline",
                read(".github/workflows/mutants-baseline.yml"),
            ),
        ] {
            assert!(
                text.contains("mutants-run --cargo-mutants"),
                "{what}: not through mutants-run"
            );
        }
        // mutants-run's own argv, from the code (review-final F3: a test
        // does not read its own package's source), and RINZLER's source.
        for (what, text) in [
            (
                "mutants-run",
                crate::mutrun::cargo_mutants_argv(&[], 1, "out").join(" "),
            ),
            ("RINZLER", read("crates/rinzler/src/runner.rs")),
        ] {
            assert!(
                text.contains("--cap-lints=true"),
                "{what}: --cap-lints=true missing"
            );
            assert!(
                text.contains("--build-timeout=600"),
                "{what}: --build-timeout=600 missing"
            );
        }
    }

    #[test]
    fn mutants_shard_count_has_one_source() {
        let wf = |env: &str, ks: &str, shard: &str, shards: &str| {
            format!(
                "env:\n{env}jobs:\n  m:\n    strategy:\n      matrix:\n        k: [{ks}]\n    steps:\n      - uses: ./.github/actions/judge-tests-run\n        with:\n          shard: {shard}\n  c:\n    steps:\n      - uses: ./.github/actions/judge-tests-check\n        with:\n          mutants-shards: {shards}\n"
            )
        };
        let env = "  MUTANTS_SHARDS: \"3\"\n";
        let good = wf(env, "0, 1, 2", SHARD_EXPR, SHARDS_EXPR);
        assert!(
            check_mutants_shards("w.yml", &good).is_empty(),
            "{:?}",
            check_mutants_shards("w.yml", &good)
        );
        for bad in [
            wf(env, "0, 1", SHARD_EXPR, SHARDS_EXPR),
            wf(env, "0, 1, 2", "${{ matrix.k }}/3", SHARDS_EXPR),
            wf(env, "0, 1, 2", SHARD_EXPR, "\"3\""),
            wf("  OTHER: x\n", "0, 1, 2", SHARD_EXPR, SHARDS_EXPR),
        ] {
            assert!(!check_mutants_shards("w.yml", &bad).is_empty(), "{bad}");
        }
        // The tests (shard "") need no matrix.
        let tests = "jobs:\n  t:\n    steps:\n      - uses: ./.github/actions/judge-tests-run\n        with:\n          shard: \"\"\n";
        assert!(check_mutants_shards("w.yml", tests).is_empty());
        // D-115: a tests-check step without mutants inputs needs no env.
        let plain = "jobs:\n  c:\n    steps:\n      - uses: ./.github/actions/judge-tests-check\n        with:\n          base-sha: x\n";
        assert!(check_mutants_shards("w.yml", plain).is_empty());
    }

    /// R7 (D-115): the PR judge plans and runs no mutation testing, its
    /// tests-check passes `--no-mutants`, and its guard (shared with
    /// SAILER's merge) checks the nightly mutants marker with the D-087
    /// card rule; the nightly runs main's code only, read-only.
    /// Nit (part-C review): the nightly's shard count, its matrix and its
    /// job name agree, per workflow; the real files pass.
    #[test]
    fn nightly_shard_count_matrix_and_name_agree() {
        let wf = |env: &str, jname: &str, ks: &str, k: &str, shards: &str, vshards: &str| {
            format!(
                "{env}jobs:\n  shard:\n    name: {jname}\n    strategy:\n      matrix:\n        k: [{ks}]\n    steps:\n      - uses: ./.github/actions/mutants-shard\n        with:\n          k: {k}\n          shards: {shards}\n  verdict:\n    steps:\n      - uses: ./.github/actions/mutants-verdict/\n        with:\n          shards: {vshards}\n"
            )
        };
        let env = "env:\n  SHARDS: \"3\"\n";
        let e = "\"${{ env.SHARDS }}\"";
        let mk = "\"${{ matrix.k }}\"";
        let name = "\"m (shard ${{ matrix.k }}/3)\"";
        let good = wf(env, name, "0, 1, 2", mk, e, e);
        assert_eq!(check_nightly_shards("w.yml", &good), Vec::<String>::new());
        // Literal counts are fine too, without env; and a name without /N.
        let lit = wf("", "plain", "0, 1, 2", mk, "\"3\"", "\"3\"");
        assert_eq!(check_nightly_shards("w.yml", &lit), Vec::<String>::new());
        let bad = |t: String, want: &str| {
            let errs = check_nightly_shards("w.yml", &t);
            assert!(errs.iter().any(|x| x.contains(want)), "{want}: {errs:?}");
        };
        bad(
            wf(env, "\"m (shard ${{ matrix.k }}/24)\"", "0, 1, 2", mk, e, e),
            "w.yml: job shard: its name shows /24, but shards = 3",
        );
        bad(
            wf(env, name, "0, 1", mk, e, e),
            "w.yml: job shard: strategy.matrix.k must be exactly 0..2 (shards = 3)",
        );
        bad(
            wf(env, name, "1, 2, 3", mk, e, e),
            "strategy.matrix.k must be exactly 0..2",
        );
        bad(
            wf(env, name, "0, 1, 2", "\"1\"", e, e),
            "w.yml: job shard: k must be ${{ matrix.k }}",
        );
        bad(
            wf(env, name, "0, 1, 2", mk, e, "\"4\""),
            "disagree on the shard count ({3, 4})",
        );
        for (envx, shards) in [
            ("", e),
            ("env:\n  SHARDS: \"0\"\n", e),
            ("env:\n  SHARDS: \"257\"\n", e),
            ("env:\n  SHARDS: \"x\"\n", e),
            (env, "\"${{ env.OTHER }}\""),
        ] {
            bad(
                wf(envx, "plain", "0, 1, 2", mk, shards, "\"3\""),
                "w.yml: job shard: shards must be a number 1..256",
            );
        }
        bad(
            wf(env, "plain", "0, 1, 2", mk, e, "\"0\""),
            "w.yml: job verdict: shards must be a number 1..256",
        );
        assert_eq!(nightly_shard_count(&Yaml::Null, "256"), Some(256));
        assert_eq!(nightly_shard_count(&Yaml::Null, "1"), Some(1));
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for f in ["mutants-nightly.yml", "judge-selftest.yml"] {
            let t = std::fs::read_to_string(root.join(".github/workflows").join(f)).unwrap();
            assert!(t.contains("mutants-shard"), "{f}");
            assert_eq!(check_nightly_shards(f, &t), Vec::<String>::new(), "{f}");
        }
    }

    #[test]
    fn d115_the_judge_runs_no_mutants_and_checks_the_nightly() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        let judge = read(".github/workflows/judge.yml");
        for gone in ["mutants-run", "mutants-plan", "MUTANTS_SHARDS", "shard:"] {
            assert!(!judge.contains(gone), "judge.yml still has {gone}");
        }
        let check = read(".github/actions/judge-tests-check/action.yml");
        assert!(check.contains("--no-mutants"));
        assert!(
            !check.contains("--mutants "),
            "judge-tests-check passes mutants evidence"
        );
        let run = read(".github/actions/judge-tests-run/action.yml");
        assert!(!run.contains("mutants-run") && !run.contains("mutants-plan"));
        let guard = read(".github/actions/judge-guard/action.yml");
        assert!(guard.contains("fetch_markers mutants-nightly-marker"));
        assert!(guard.contains(
            "\"$J/xtask\" mutants-fresh --mutants-api \"$MN\" --git-dir .git --rev \"$MIRACLE_AT\" --now \"$NOW\" \\\n          --guard \"$W/guard.json\" --head \"$EXPECTED_SHA\""
        ));
        let nightly = read(".github/workflows/mutants-nightly.yml");
        assert!(
            !nightly.contains("pull_request"),
            "the nightly takes no PR trigger"
        );
        assert!(nightly.contains("schedule:") && nightly.contains("workflow_dispatch:"));
        for w in [
            "contents: write",
            "actions: write",
            "pull-requests: write",
            "secrets.",
        ] {
            assert!(!nightly.contains(w), "mutants-nightly.yml has {w}");
        }
        assert!(nightly.contains("name: mutants-nightly-marker"));
    }

    /// D-146 (the night shift): mutation runs in full at 08:00 UTC on a
    /// schedule and by dispatch only, 12 shards at a time (the baseline
    /// too); RINZLER also runs on a push to main that touches judge paths,
    /// and never cancels a run in progress.
    #[test]
    fn night_shift_workflow_shapes() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read =
            |f: &str| std::fs::read_to_string(root.join(".github/workflows").join(f)).unwrap();
        let on_of = |doc: &Yaml| -> Yaml {
            key(doc, "on")
                .or_else(|| match doc {
                    Yaml::Hash(h) => h.get(&Yaml::Boolean(true)),
                    _ => None,
                })
                .cloned()
                .unwrap()
        };
        let nightly = read("mutants-nightly.yml");
        let n = first_doc(&nightly);
        let mut on = triggers(&n);
        on.sort();
        assert_eq!(on, ["schedule", "workflow_dispatch"]);
        assert!(nightly.contains("    - cron: \"0 8 * * *\""));
        assert!(nightly.contains(
            "if [ \"$FULL\" = true ] || [ \"$GITHUB_EVENT_NAME\" = schedule ]; then flag=(--full); fi"
        ));
        for (f, want) in [
            (
                "mutants-nightly.yml",
                "max-parallel: ${{ github.event_name == 'schedule' && 12 || 6 }}",
            ),
            ("mutants-baseline.yml", "max-parallel: 12"),
        ] {
            let text = read(f);
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| l.trim_start().starts_with("max-parallel:"))
                .collect();
            assert_eq!(lines.len(), 1, "{f}");
            assert!(lines[0].trim().starts_with(want), "{f}: {}", lines[0]);
        }
        // The marker says what the run was (D-146 review N3).
        assert!(
            nightly.contains(
                "mode=\"$MODE\"; [[ \"$mode\" =~ ^(full|diff|none)$ ]] || mode=plan-failed"
            )
        );
        assert!(nightly.contains("xtask mutants-marker --mode \"$mode\" "));
        let r = first_doc(&read("rinzler.yml"));
        let on = on_of(&r);
        let mut t = triggers(&r);
        t.sort();
        assert_eq!(t, ["push", "schedule", "workflow_dispatch"]);
        let push = key(&on, "push").unwrap();
        let list = |k: &str| -> Vec<String> {
            key(push, k)
                .and_then(Yaml::as_vec)
                .map(|v| {
                    v.iter()
                        .filter_map(Yaml::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        assert_eq!(list("branches"), ["main"]);
        let paths = list("paths");
        for p in [
            "crates/xtask/**",
            "crates/flynn/**",
            "crates/rinzler/**",
            "zoo/**",
            "locks/**",
            ".github/**",
            "Cargo.lock",
            "**/Cargo.toml",
            "toolbox/**",
            "supply-chain/**",
            "deny.toml",
            "rust-toolchain.toml",
        ] {
            assert!(paths.iter().any(|x| x == p), "{p}");
        }
        assert!(!paths.iter().any(|x| x.starts_with("docs")));
        assert!(paths.iter().any(|x| x == "tools/**"));
        assert!(!paths.iter().any(|x| x.contains("exp-zoo")));
        let c = key(&r, "concurrency").unwrap();
        assert!(key(c, "cancel-in-progress").is_some_and(is_false));
        // RINZLER's nightly runs clear of the 08:00 mutation window.
        assert!(read("rinzler.yml").contains("    - cron: \"17 6 * * *\""));
        // A dispatch can never replace a pending scheduled mutation run.
        let c = key(&n, "concurrency").unwrap();
        assert_eq!(
            key(c, "group").and_then(Yaml::as_str),
            Some("mutants-nightly-${{ github.ref }}-${{ github.event_name }}")
        );
        assert!(key(c, "cancel-in-progress").is_some_and(is_false));
    }

    /// D-115: both files with job mutants-run, or both without it (and
    /// without top-level env MUTANTS_SHARDS); never a half state.
    #[test]
    fn selftest_parity_accepts_both_mutants_shapes_and_refuses_half_states() {
        let jobs = |names: &[&str]| -> String {
            names.iter().map(|n| parity_job(n, "")).collect::<String>()
        };
        let all = jobs(&PARITY_JOBS);
        let none = jobs(&["tests-run", "tests-check", "guard", "canaries", "rectifier"]);
        let env = "env:\n  MUTANTS_SHARDS: \"3\"\n";
        let file = |env: &str, jobs: &str| format!("permissions: {{}}\n{env}jobs:\n{jobs}");
        let half = vec![
            "judge parity: job mutants-run must exist in judge.yml and judge-selftest.yml"
                .to_string(),
        ];
        let env_only =
            "judge parity: top-level env MUTANTS_SHARDS without job mutants-run".to_string();
        let differs = "judge parity: top-level env MUTANTS_SHARDS differs between judge.yml and judge-selftest.yml".to_string();
        // Today's shape, with and without the env, and the D-115 shape.
        for (a, b) in [
            (file("", &all), file("", &all)),
            (file(env, &all), file(env, &all)),
            (file("", &none), file("", &none)),
        ] {
            assert_eq!(check_selftest_parity(&a, &b), Vec::<String>::new());
        }
        // The job in one file only, either way round.
        assert_eq!(
            check_selftest_parity(&file("", &none), &file("", &all)),
            half
        );
        assert_eq!(
            check_selftest_parity(&file("", &all), &file("", &none)),
            half
        );
        // The job gone from both, the env left in one or both (any value).
        assert_eq!(
            check_selftest_parity(&file(env, &none), &file("", &none)),
            vec![differs.clone(), env_only.clone()]
        );
        assert_eq!(
            check_selftest_parity(&file("", &none), &file(env, &none)),
            vec![differs, env_only.clone()]
        );
        assert_eq!(
            check_selftest_parity(&file(env, &none), &file(env, &none)),
            vec![env_only.clone()]
        );
        let bad = "env:\n  MUTANTS_SHARDS: x\n";
        assert_eq!(
            check_selftest_parity(&file(bad, &none), &file(bad, &none)),
            vec![env_only]
        );
        // Only mutants-run may be gone: any other parity job gone from both is refused.
        let no_check = jobs(&["tests-run", "mutants-run", "guard", "canaries", "rectifier"]);
        assert_eq!(
            check_selftest_parity(&file("", &no_check), &file("", &no_check)),
            vec![
                "judge parity: job tests-check must exist in judge.yml and judge-selftest.yml"
                    .to_string()
            ]
        );
    }

    /// D-115: a judge-tests-check step needs `mutants-shards` and the env
    /// only while the workflow has either; with neither it needs nothing.
    #[test]
    fn tests_check_needs_mutants_shards_only_with_mutants() {
        let wf = |env: &str, with: &str| {
            format!(
                "{env}jobs:\n  c:\n    steps:\n      - uses: ./.github/actions/judge-tests-check\n        with:\n          base-sha: x\n{with}"
            )
        };
        let env = "env:\n  MUTANTS_SHARDS: \"3\"\n";
        let need_env = vec![
            "w.yml: job c: mutants shards need top-level env MUTANTS_SHARDS (a number 1..256)"
                .to_string(),
        ];
        let need_input =
            vec!["w.yml: job c: mutants-shards must be ${{ env.MUTANTS_SHARDS }}".to_string()];
        let shards = format!("          mutants-shards: {SHARDS_EXPR}\n");
        // Both shapes pass.
        assert_eq!(
            check_mutants_shards("w.yml", &wf("", "")),
            Vec::<String>::new()
        );
        assert_eq!(
            check_mutants_shards("w.yml", &wf(env, &shards)),
            Vec::<String>::new()
        );
        // The input without the env (a string or a number) is refused.
        assert_eq!(check_mutants_shards("w.yml", &wf("", &shards)), need_env);
        assert_eq!(
            check_mutants_shards("w.yml", &wf("", "          mutants-shards: 3\n")),
            need_env
        );
        // The env without the input is refused; a bad env value too.
        assert_eq!(check_mutants_shards("w.yml", &wf(env, "")), need_input);
        assert_eq!(
            check_mutants_shards("w.yml", &wf("env:\n  MUTANTS_SHARDS: \"0\"\n", "")),
            need_env
        );
    }

    /// The half state: job mutants-run in both files, env MUTANTS_SHARDS
    /// gone from both. Parity holds (the env is absent alike), so the shard
    /// rule refuses it, once per job that reads the env.
    #[test]
    fn mutants_run_without_the_shards_env_is_refused() {
        let mrun = parity_job("mutants-run", &format!("          shard: {SHARD_EXPR}\n"))
            .replace("./.github/actions/judge-mutants-run", TESTS_RUN_ACTION)
            .replace(
                "  mutants-run:\n",
                "  mutants-run:\n    strategy:\n      matrix:\n        k: [0, 1, 2]\n",
            );
        let check = parity_job(
            "tests-check",
            &format!("          mutants-shards: {SHARDS_EXPR}\n"),
        );
        let file = |env: &str| {
            format!(
                "permissions: {{}}\n{env}jobs:\n{}{mrun}{check}{}{}{}",
                parity_job("tests-run", ""),
                parity_job("guard", ""),
                parity_job("canaries", ""),
                parity_job("rectifier", "")
            )
        };
        let with_env = file("env:\n  MUTANTS_SHARDS: \"3\"\n");
        assert_eq!(
            check_selftest_parity(&with_env, &with_env),
            Vec::<String>::new()
        );
        assert_eq!(
            check_mutants_shards("judge.yml", &with_env),
            Vec::<String>::new()
        );
        let half = file("");
        assert_eq!(check_selftest_parity(&half, &half), Vec::<String>::new());
        assert_eq!(
            check_mutants_shards("judge.yml", &half),
            vec![
                "judge.yml: job mutants-run: mutants shards need top-level env MUTANTS_SHARDS (a number 1..256)".to_string(),
                "judge.yml: job tests-check: mutants shards need top-level env MUTANTS_SHARDS (a number 1..256)".to_string(),
            ]
        );
    }

    const SHAPE_ACTION_MUTANTS: &str = "inputs:\n  mutants-shards:\n    required: true\nruns:\n  using: composite\n  steps:\n    - uses: actions/download-artifact@x\n    - run: xtask check-tests --mutants \"$M\" --mutants-shards \"$S\"\n      shell: bash\n";
    const SHAPE_ACTION_NONE: &str = "inputs:\n  base-sha:\n    required: true\nruns:\n  using: composite\n  steps:\n    - run: echo first\n      shell: bash\n    - run: xtask check-tests --no-mutants\n      shell: bash\n";
    const SHAPE_NIGHTLY: &str = "on:\n  schedule:\n    - cron: \"17 4 * * *\"\n  workflow_dispatch:\njobs:\n  plan:\n    steps:\n      - run: echo plan\n  verdict:\n    if: always()\n    steps:\n      - run: echo verdict\n      - uses: actions/upload-artifact@x\n        if: always()\n        with:\n          name: mutants-nightly-marker\n";

    /// judge.yml and judge-selftest.yml in one shape: mutants-run and its
    /// needs (the selftest's needs a string when only tests-run).
    fn shape_files(mutants: bool) -> (String, String) {
        let ci_ok = "  ci-ok:\n    needs: [verify, guard, tests-check, canaries, rectifier]\n";
        if mutants {
            (
                format!(
                    "jobs:\n  mutants-run: {{}}\n  tests-check:\n    needs: [verify, tests-run, mutants-run]\n{ci_ok}"
                ),
                "jobs:\n  mutants-run: {}\n  tests-check:\n    needs: [tests-run, mutants-run]\n"
                    .to_string(),
            )
        } else {
            (
                format!("jobs:\n  tests-check:\n    needs: [verify, tests-run]\n{ci_ok}"),
                "jobs:\n  tests-check:\n    needs: tests-run\n".to_string(),
            )
        }
    }

    /// D-115: both shapes pass with their own action (and, without
    /// mutants-run, the nightly); each `needs` the shape relies on is required.
    #[test]
    fn mutants_shape_pins_the_needs() {
        let none = Vec::<String>::new();
        let (jm, sm) = shape_files(true);
        let (jn, sn) = shape_files(false);
        let a = Some(SHAPE_ACTION_MUTANTS);
        let an = Some(SHAPE_ACTION_NONE);
        let n = Some(SHAPE_NIGHTLY);
        // Both shapes; the mutants shape needs no nightly.
        assert_eq!(check_mutants_shape(&jm, &sm, None, a), none);
        assert_eq!(check_mutants_shape(&jm, &sm, n, a), none);
        assert_eq!(check_mutants_shape(&jn, &sn, n, an), none);
        // Extra needs are fine.
        let extra = jm.replace("mutants-run]\n", "mutants-run, other]\n");
        assert_eq!(check_mutants_shape(&extra, &sm, None, a), none);
        // tests-check without mutants-run, in either file.
        let j_drop = jm.replace("[verify, tests-run, mutants-run]", "[verify, tests-run]");
        assert_eq!(
            check_mutants_shape(&j_drop, &sm, None, a),
            vec!["judge.yml: job tests-check must need mutants-run".to_string()]
        );
        let s_drop = sm.replace("[tests-run, mutants-run]", "[tests-run]");
        assert_eq!(
            check_mutants_shape(&jm, &s_drop, None, a),
            vec!["judge-selftest.yml: job tests-check must need mutants-run".to_string()]
        );
        // Without mutants-run: verify and tests-run are still required.
        let j_bare = jn.replace("[verify, tests-run]", "[other]");
        assert_eq!(
            check_mutants_shape(&j_bare, &sn, n, an),
            vec!["judge.yml: job tests-check must need verify, tests-run".to_string()]
        );
        let s_bare = sn.replace("needs: tests-run", "needs: verify");
        assert_eq!(
            check_mutants_shape(&jn, &s_bare, n, an),
            vec!["judge-selftest.yml: job tests-check must need tests-run".to_string()]
        );
        // ci-ok must need every required check, in both shapes.
        for (j, s, nightly, action) in [(&jm, &sm, None, a), (&jn, &sn, n, an)] {
            let no_tests = j.replace("guard, tests-check, canaries", "guard, canaries");
            assert_eq!(
                check_mutants_shape(&no_tests, s, nightly, action),
                vec!["judge.yml: job ci-ok must need tests-check".to_string()]
            );
            let gone = j.replace(
                "  ci-ok:\n    needs: [verify, guard, tests-check, canaries, rectifier]\n",
                "  ci-ok: {}\n",
            );
            assert_eq!(
                check_mutants_shape(&gone, s, nightly, action),
                vec!["judge.yml: job ci-ok must need verify, guard, tests-check, canaries, rectifier".to_string()]
            );
        }
        // A YAML error is check_selftest_parity's finding, not this one's.
        assert_eq!(check_mutants_shape("a: [", &sm, None, a), none);
        assert_eq!(check_mutants_shape(&jm, "a: [", None, a), none);
        assert_eq!(check_mutants_shape("", &sm, None, a), none);
    }

    /// D-115: the judge-tests-check action in the same tree matches the shape.
    #[test]
    fn mutants_shape_couples_the_tests_check_action() {
        let (jm, sm) = shape_files(true);
        let (jn, sn) = shape_files(false);
        let n = Some(SHAPE_NIGHTLY);
        let with_mutants = vec![
            "actions/judge-tests-check/action.yml: with job mutants-run it must take input mutants-shards and pass --mutants-shards (not --no-mutants) to check-tests".to_string(),
        ];
        let without = vec![
            "actions/judge-tests-check/action.yml: without job mutants-run it must take no input mutants-shards and call check-tests --no-mutants".to_string(),
        ];
        let missing = vec![
            "actions/judge-tests-check/action.yml: missing (judge.yml's tests-check uses it)"
                .to_string(),
        ];
        assert_eq!(check_mutants_shape(&jm, &sm, n, None), missing);
        assert_eq!(check_mutants_shape(&jn, &sn, n, None), missing);
        // Each action in the other shape.
        assert_eq!(
            check_mutants_shape(&jm, &sm, n, Some(SHAPE_ACTION_NONE)),
            with_mutants
        );
        assert_eq!(
            check_mutants_shape(&jn, &sn, n, Some(SHAPE_ACTION_MUTANTS)),
            without
        );
        // Mutants shape: no input, no flag, or --no-mutants as well.
        let no_input =
            SHAPE_ACTION_MUTANTS.replace("mutants-shards:\n    required", "other:\n    required");
        let no_flag = SHAPE_ACTION_MUTANTS.replace(" --mutants-shards \"$S\"", "");
        let both = SHAPE_ACTION_MUTANTS.replace("check-tests", "check-tests --no-mutants");
        for bad in [&no_input, &no_flag, &both, &"a: [".to_string()] {
            assert_eq!(
                check_mutants_shape(&jm, &sm, n, Some(bad)),
                with_mutants,
                "{bad}"
            );
        }
        // No-mutants shape: the input, the flag, or no --no-mutants.
        let input = SHAPE_ACTION_NONE.replace("base-sha:", "mutants-shards:");
        let flag = SHAPE_ACTION_NONE.replace("--no-mutants", "--no-mutants --mutants-shards 3");
        let plain = SHAPE_ACTION_NONE.replace(" --no-mutants", "");
        let steps_gone = "inputs: {}\nruns:\n  using: composite\n".to_string();
        for bad in [&input, &flag, &plain, &steps_gone] {
            assert_eq!(
                check_mutants_shape(&jn, &sn, n, Some(bad)),
                without,
                "{bad}"
            );
        }
    }

    /// D-115: without mutants-run, mutants-nightly.yml must be the nightly
    /// whose marker the guard reads.
    #[test]
    fn mutants_shape_pins_the_nightly_without_mutants_run() {
        let (jn, sn) = shape_files(false);
        let an = Some(SHAPE_ACTION_NONE);
        let check = |nightly: &str| check_mutants_shape(&jn, &sn, Some(nightly), an);
        assert_eq!(
            check_mutants_shape(&jn, &sn, None, an),
            vec!["mutants-nightly.yml: missing (without job mutants-run the guard reads its mutants-nightly-marker)".to_string()]
        );
        let triggers = vec![
            "mutants-nightly.yml: must run on schedule and workflow_dispatch only".to_string(),
        ];
        let marker = vec![
            "mutants-nightly.yml: needs an `if: always()` job with an `if: always()` actions/upload-artifact step named mutants-nightly-marker".to_string(),
        ];
        // Triggers: one more, one fewer, PR events; the list form is fine.
        let push =
            SHAPE_NIGHTLY.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n");
        let no_dispatch = SHAPE_NIGHTLY.replace("  workflow_dispatch:\n", "");
        let pr = SHAPE_NIGHTLY.replace(
            "  schedule:\n    - cron: \"17 4 * * *\"\n",
            "  pull_request:\n",
        );
        for bad in [&push, &no_dispatch, &pr] {
            assert_eq!(check(bad), triggers, "{bad}");
        }
        let list = SHAPE_NIGHTLY.replace(
            "on:\n  schedule:\n    - cron: \"17 4 * * *\"\n  workflow_dispatch:\n",
            "on: [workflow_dispatch, schedule]\n",
        );
        assert_eq!(check(&list), Vec::<String>::new());
        // The marker upload: each property broken alone.
        let job_if = SHAPE_NIGHTLY.replace(
            "    if: always()\n    steps:\n      - run: echo verdict",
            "    steps:\n      - run: echo verdict",
        );
        let step_if = SHAPE_NIGHTLY.replace("        if: always()\n", "        if: success()\n");
        let name = SHAPE_NIGHTLY.replace("name: mutants-nightly-marker", "name: other-marker");
        let uses = SHAPE_NIGHTLY.replace("actions/upload-artifact@x", "actions/cache@x");
        for bad in [&job_if, &step_if, &name, &uses] {
            assert_eq!(check(bad), marker, "{bad}");
        }
        // An empty or unrelated file fails both.
        for bad in ["", "a: [", "on: schedule\njobs: []\n"] {
            let mut want = triggers.clone();
            want.extend(marker.clone());
            assert_eq!(check(bad), want, "{bad}");
        }
        assert!(GATE_WORKFLOWS.contains(&NIGHTLY_WORKFLOW));
    }

    #[test]
    fn selftest_parity_catches_drift() {
        let a = parity_file("");
        let extra_key = parity_file("          more: 1\n");
        assert!(!check_selftest_parity(&a, &extra_key).is_empty());
        let with_run = a.replacen(
            "      - uses: ./.github/actions/judge-tests-run\n",
            "      - run: echo hi\n      - uses: ./.github/actions/judge-tests-run\n",
            1,
        );
        assert!(
            check_selftest_parity(&a, &with_run)
                .iter()
                .any(|e| e.contains("`run:` step"))
        );
        let perms = a.replacen("      contents: read\n", "      contents: write\n", 1);
        assert!(
            check_selftest_parity(&a, &perms)
                .iter()
                .any(|e| e.contains("permissions"))
        );
        let shards = a.replacen(
            "  tests-run:\n",
            "  tests-run:\n    strategy:\n      matrix:\n        k: [0, 1]\n",
            1,
        );
        assert!(
            check_selftest_parity(&a, &shards)
                .iter()
                .any(|e| e.contains("`strategy` differs"))
        );
        let missing = a.replace("  tests-check:", "  other:");
        assert!(
            check_selftest_parity(&a, &missing)
                .iter()
                .any(|e| e.contains("must exist"))
        );
        let not_shared = a.replace("./.github/actions/judge-", "./.github/actions/x-");
        assert!(
            check_selftest_parity(&not_shared, &not_shared)
                .iter()
                .any(|e| e.contains("shared"))
        );
    }

    #[test]
    fn composite_actions_are_linted() {
        let good_action = "name: a\nruns:\n  using: composite\n  steps:\n    - name: s\n      shell: bash\n      env:\n        X: ${{ inputs.x }}\n      run: echo \"$X\"\n    - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9\n      with:\n        name: n\n        path: p\n        retention-days: 1\n".to_string();
        assert!(
            lint_action("a", &good_action, None).is_empty(),
            "{:?}",
            lint_action("a", &good_action, None)
        );
        let tainted = good_action.replace("run: echo \"$X\"", "run: echo ${{ inputs.x }}");
        assert!(
            lint_action("a", &tainted, None)
                .iter()
                .any(|e| e.contains("interpolated"))
        );
        let no_shell = good_action.replace("      shell: bash\n", "");
        assert!(
            lint_action("a", &no_shell, None)
                .iter()
                .any(|e| e.contains("shell: bash"))
        );
        let js = "runs:\n  using: node24\n  main: x.js\n";
        assert!(
            lint_action("a", js, None)
                .iter()
                .any(|e| e.contains("composite"))
        );
        let unpinned = good_action.replace("@cf430e030ddbb5b0abf93d22962f4752f3646cd9", "@v7");
        assert!(!lint_action("a", &unpinned, None).is_empty());
    }

    #[test]
    fn retention_days_required_and_bounded() {
        let t = good().replace("          retention-days: 3\n", "");
        assert!(
            lint_workflow("w.yml", &t, None)
                .iter()
                .any(|m| m.contains("retention-days"))
        );
        let t = good().replace("retention-days: 3", "retention-days: 7");
        assert!(
            lint_workflow("w.yml", &t, None)
                .iter()
                .any(|m| m.contains("retention-days"))
        );
    }

    #[test]
    fn job_level_reusable_workflow_must_be_pinned() {
        let t = format!(
            "{}  b:\n    uses: org/repo/.github/workflows/x.yml@main\n",
            good()
        );
        assert!(
            lint_workflow("w.yml", &t, None)
                .iter()
                .any(|m| m.contains("job b"))
        );
    }

    #[test]
    fn app_token_with_contents_write_needs_workflows_write() {
        let step = |extra: &str| {
            good()
                + &format!(
                    "  t:\n    runs-on: ubuntu-24.04\n    permissions: {{}}\n    steps:\n      - id: token\n        uses: actions/create-github-app-token@{}\n        with:\n          permission-contents: write\n{extra}",
                    "a".repeat(40)
                )
        };
        let bad = lint_workflow("w.yml", &step(""), None);
        assert!(
            bad.iter().any(|m| m.contains("permission-workflows")),
            "{bad:?}"
        );
        let ok = lint_workflow(
            "w.yml",
            &step("          permission-workflows: write\n"),
            None,
        );
        assert!(
            !ok.iter().any(|m| m.contains("permission-workflows")),
            "{ok:?}"
        );
    }

    #[test]
    fn garbage_yaml_fails() {
        assert!(!lint_workflow("w.yml", "a: [", None).is_empty());
        assert!(!lint_workflow("w.yml", "- a\n- b\n", None).is_empty());
    }

    #[test]
    fn lock_parse_rejects_bad_lines() {
        assert!(parse_actions_lock("actions/checkout@v7\n").is_err());
        assert!(parse_actions_lock("checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n").is_err());
        assert_eq!(lock().len(), 2);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    /// R7: the reviewer's probe workflow (J-25); it passed the lint before WP-10.
    const PROBE: &str = include_str!("../tests/fixtures/wf-probe-kitchen-sink.yml");

    fn job(extra: &str) -> String {
        format!(
            "name: t\non:\n  push:\npermissions: {{}}\ndefaults:\n  run:\n    shell: bash\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n{extra}    steps:\n      - run: echo hi\n"
        )
    }

    fn has(errs: &[String], needle: &str) -> bool {
        errs.iter().any(|e| e.contains(needle))
    }

    /// Review F11: every hardening finding starts with its own rule id, so
    /// a zoo entry matches one property, not "any lint error".
    #[test]
    fn hardening_findings_carry_their_rule_id() {
        let e = lint_workflow("judge.yml", PROBE, None);
        for (needle, id) in [
            ("self-hosted runners are refused", "wf-self-hosted"),
            ("`continue-on-error` is refused", "wf-continue-on-error"),
            ("`timeout-minutes` is required", "wf-timeout"),
            ("`secrets: inherit` is refused", "wf-secrets-inherit"),
            ("`id-token: write` is only allowed", "wf-id-token"),
            ("`--privileged`", "wf-container"),
            ("whole-context expression", "wf-whole-context"),
            ("$GITHUB_ENV / $GITHUB_PATH", "wf-gate-env"),
            ("local `uses: ./scripts/local-action`", "wf-local-uses"),
        ] {
            let line = e
                .iter()
                .find(|x| x.contains(needle))
                .unwrap_or_else(|| panic!("{needle}: {e:?}"));
            assert!(line.starts_with(&format!("{id}: judge.yml: ")), "{line}");
        }
        // Other findings keep `<file>: <message>`.
        assert_eq!(
            with_name("x.yml", "no `jobs:` mapping"),
            "x.yml: no `jobs:` mapping"
        );
        assert_eq!(with_name("x.yml", "wf-Bad: m"), "x.yml: wf-Bad: m");
    }

    #[test]
    fn probe_is_refused_for_every_property() {
        let e = lint_workflow("judge.yml", PROBE, None);
        for needle in [
            "self-hosted runners are refused",
            "`continue-on-error` is refused",
            "`timeout-minutes` is required",
            "`secrets: inherit` is refused",
            "`id-token: write` is only allowed in attest.yml",
            "`--privileged`",
            "whole-context expression `${{ tojson(github) }}`",
            "whole-context expression `${{ secrets }}`",
            "$GITHUB_ENV / $GITHUB_PATH",
            "local `uses: ./scripts/local-action`",
        ] {
            assert!(has(&e, needle), "probe not refused for `{needle}`: {e:?}");
        }
    }

    #[test]
    fn plain_job_passes() {
        assert!(lint_workflow("x.yml", &job(""), None).is_empty());
    }

    #[test]
    fn timeout_must_be_a_positive_number_or_an_expression() {
        let t = |v: &str| {
            let w = job("").replace("timeout-minutes: 5", &format!("timeout-minutes: {v}"));
            has(
                &lint_workflow("x.yml", &w, None),
                "`timeout-minutes` is required",
            )
        };
        for (v, refused) in [
            ("1", false),
            ("'7'", false),
            ("${{ inputs.minutes }}", false),
            ("0", true),
            ("-3", true),
            ("abc", true),
            ("'soon'", true),
        ] {
            assert_eq!(t(v), refused, "{v}");
        }
    }

    #[test]
    fn continue_on_error_false_is_allowed_at_the_top() {
        let w = |v: &str| {
            job("").replace(
                "defaults:\n",
                &format!("continue-on-error: {v}\ndefaults:\n"),
            )
        };
        assert!(!has(
            &lint_workflow("x.yml", &w("false"), None),
            "continue-on-error"
        ));
        assert!(has(
            &lint_workflow("x.yml", &w("true"), None),
            "top-level `continue-on-error` is refused"
        ));
    }

    #[test]
    fn a_self_hosted_matrix_counts_only_when_runs_on_reads_the_matrix() {
        let strategy = "    strategy:\n      matrix:\n        r: [self-hosted]\n";
        let plain = job(strategy);
        assert!(!has(&lint_workflow("x.yml", &plain, None), "self-hosted"));
        let via = plain.replace("runs-on: ubuntu-24.04", "runs-on: ${{ matrix.r }}");
        assert!(has(
            &lint_workflow("x.yml", &via, None),
            "self-hosted runners are refused"
        ));
    }

    #[test]
    fn missing_timeout_refused_but_reusable_call_exempt() {
        let t = job("").replace("    timeout-minutes: 5\n", "");
        assert!(has(
            &lint_workflow("x.yml", &t, None),
            "`timeout-minutes` is required"
        ));
        let t = format!(
            "name: t\non:\n  push:\npermissions: {{}}\njobs:\n  a:\n    uses: o/r/.github/workflows/w.yml@{SHA}\n"
        );
        assert!(!has(&lint_workflow("x.yml", &t, None), "timeout-minutes"));
    }

    #[test]
    fn floating_runner_labels_refused_and_pinned_ones_pass() {
        assert!(floating_runner_label("ubuntu-latest"));
        assert!(floating_runner_label(" macos-latest "));
        assert!(floating_runner_label("Windows-Latest"));
        assert!(!floating_runner_label("ubuntu-24.04"));
        assert!(!floating_runner_label("macos-15"));
        assert!(!floating_runner_label("latest"));
        for l in [
            "macos-latest-large",
            "macos-latest-xlarge",
            "ubuntu-latest-xl",
            "windows-latest-8-cores",
            "ubuntu-slim",
            "Ubuntu-Slim",
            "xcode-27",
        ] {
            assert!(floating_runner_label(l), "{l}");
        }
        for l in [
            "ubuntu-24.04-arm",
            "macos-15-intel",
            "windows-2025",
            "slim",
            "ubuntu",
            "ubuntu-slimmer-24.04",
            "latest-ubuntu",
            "xcode",
        ] {
            assert!(!floating_runner_label(l), "{l}");
        }
        assert!(!floating_runner_label("my-latest"));
        // direct label
        let t = job("").replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest");
        assert!(has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        let t = job("");
        assert!(!has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        // list form
        let t = job("").replace("runs-on: ubuntu-24.04", "runs-on: [macos-latest]");
        assert!(has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        // through the matrix
        let m = "    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-15]\n";
        let t = job(m).replace("runs-on: ubuntu-24.04", "runs-on: ${{ matrix.os }}");
        assert!(has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        let m = "    strategy:\n      matrix:\n        os: [ubuntu-24.04, macos-15]\n";
        let t = job(m).replace("runs-on: ubuntu-24.04", "runs-on: ${{ matrix.os }}");
        assert!(!has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        // a matrix the runner does not read is not a runner label
        let m = "    strategy:\n      matrix:\n        os: [ubuntu-latest]\n";
        assert!(!has(
            &lint_workflow("x.yml", &job(m), None),
            "wf-runner-pinned"
        ));
    }

    fn runs_on_of(text: &str) -> Option<String> {
        let docs = YamlLoader::load_from_str(text).unwrap();
        let jobs = key(&docs[0], "jobs").unwrap();
        runs_on_problem(key(jobs, "a").unwrap())
    }

    fn job_with(runs_on: &str, strategy: &str) -> String {
        format!("jobs:\n  a:\n    runs-on: {runs_on}\n{strategy}")
    }

    #[test]
    fn literal_labels_are_pinned_or_say_why() {
        assert_eq!(pinned_literal_label("ubuntu-24.04"), Ok(()));
        assert_eq!(pinned_literal_label(" macos-15 "), Ok(()));
        assert_eq!(
            pinned_literal_label(" macos-latest-large "),
            Err(
                "floating runner label `macos-latest-large`; pin it (ubuntu-24.04, macos-15)"
                    .into()
            )
        );
        assert_eq!(
            pinned_literal_label("${{ vars.RUNNER }}"),
            Err("`${{ vars.RUNNER }}` is an expression, not a literal label".into())
        );
        assert_eq!(
            pinned_literal_label("ubuntu-${{ x }}"),
            Err("`ubuntu-${{ x }}` is an expression, not a literal label".into())
        );
    }

    #[test]
    fn matrix_ref_is_exactly_one_matrix_name() {
        assert_eq!(matrix_ref("${{ matrix.os }}"), Some("os"));
        assert_eq!(matrix_ref("  ${{matrix.runner_2-x}}  "), Some("runner_2-x"));
        assert_eq!(matrix_ref("${{ matrix. }}"), None);
        assert_eq!(matrix_ref("${{ matrix.os.x }}"), None);
        assert_eq!(matrix_ref("${{ matrix.os && 'a' || 'b' }}"), None);
        assert_eq!(matrix_ref("${{ matrix['os'] }}"), None);
        assert_eq!(matrix_ref("${{ inputs.runner }}"), None);
        assert_eq!(matrix_ref("x ${{ matrix.os }}"), None);
        assert_eq!(matrix_ref("${{ matrix.os }} x"), None);
        assert_eq!(matrix_ref("matrix.os"), None);
        assert_eq!(matrix_ref("${{ matrix.os "), None);
    }

    #[test]
    fn runs_on_accepts_literals_lists_and_literal_matrices() {
        assert_eq!(runs_on_of(&job_with("ubuntu-24.04", "")), None);
        assert_eq!(runs_on_of(&job_with("[ubuntu-24.04, x64]", "")), None);
        let m = "    strategy:\n      matrix:\n        os: [ubuntu-24.04, macos-15]\n";
        assert_eq!(runs_on_of(&job_with("${{ matrix.os }}", m)), None);
        let inc = "    strategy:\n      matrix:\n        include:\n          - arch: a\n            runner: ubuntu-24.04\n          - arch: b\n            runner: ubuntu-24.04-arm\n";
        assert_eq!(runs_on_of(&job_with("${{ matrix.runner }}", inc)), None);
        // base list and include together
        let both = "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n        include:\n          - os: macos-15\n";
        assert_eq!(runs_on_of(&job_with("${{ matrix.os }}", both)), None);
        // the group form is `wf-self-hosted`'s to refuse
        assert_eq!(
            runs_on_of("jobs:\n  a:\n    runs-on:\n      group: g\n      labels: x\n"),
            None
        );
    }

    #[test]
    fn runs_on_refuses_floating_expressions_and_odd_forms() {
        let form = |got: &str| {
            Some(format!(
                "`runs-on` must be a literal label, a list of literal labels, or exactly `${{{{ matrix.<name> }}}}` over literal labels (got {got})"
            ))
        };
        let floating = |l: &str| {
            Some(format!(
                "floating runner label `{l}`; pin it (ubuntu-24.04, macos-15)"
            ))
        };
        let expr = |l: &str| Some(format!("`{l}` is an expression, not a literal label"));
        assert_eq!(
            runs_on_of(&job_with("ubuntu-latest", "")),
            floating("ubuntu-latest")
        );
        assert_eq!(
            runs_on_of(&job_with("[ubuntu-24.04, macos-latest-large]", "")),
            floating("macos-latest-large")
        );
        assert_eq!(
            runs_on_of(&job_with("${{ vars.RUNNER }}", "")),
            expr("${{ vars.RUNNER }}")
        );
        assert_eq!(
            runs_on_of(&job_with("${{ inputs.runner }}", "")),
            expr("${{ inputs.runner }}")
        );
        let cond = "${{ cond && 'ubuntu-latest' || 'x' }}";
        assert_eq!(
            runs_on_of(&job_with(&format!("\"{cond}\""), "")),
            expr(cond)
        );
        assert_eq!(
            runs_on_of(&job_with("${{ fromJSON(needs.a.outputs.r) }}", "")),
            expr("${{ fromJSON(needs.a.outputs.r) }}")
        );
        assert_eq!(
            runs_on_of(&job_with("[\"${{ matrix.os }}\"]", "")),
            expr("${{ matrix.os }}")
        );
        assert_eq!(runs_on_of(&job_with("[]", "")), form("an empty list"));
        assert_eq!(
            runs_on_of(&job_with("[1]", "")),
            Some("`runs-on` list entries must be literal labels".into())
        );
        assert_eq!(
            runs_on_of("jobs:\n  a:\n    runs-on:\n      labels: x\n"),
            form("a mapping")
        );
        assert_eq!(
            runs_on_of(&job_with("24", "")),
            form("a value that is not a string or list")
        );
        assert_eq!(runs_on_of("jobs:\n  a:\n    name: x\n"), form("nothing"));
    }

    #[test]
    fn runs_on_matrix_must_be_literal_pinned_labels_in_the_same_job() {
        let r = "${{ matrix.os }}";
        let pre = "`runs-on: ${{ matrix.os }}`: ";
        let check = |strategy: &str, want: Option<&str>| {
            assert_eq!(
                runs_on_of(&job_with(r, strategy)),
                want.map(|w| format!("{pre}{w}")),
                "{strategy}"
            );
        };
        check("", Some("the job has no strategy.matrix"));
        check(
            "    strategy: ${{ fromJSON(needs.a.outputs.s) }}\n",
            Some("the job has no strategy.matrix"),
        );
        check(
            "    strategy:\n      matrix: ${{ fromJSON(needs.a.outputs.m) }}\n",
            Some("strategy.matrix must be a literal mapping, not an expression"),
        );
        check(
            "    strategy:\n      matrix:\n        os: ${{ fromJSON(needs.a.outputs.o) }}\n",
            Some("strategy.matrix.os must be a list of labels"),
        );
        check(
            "    strategy:\n      matrix:\n        other: [ubuntu-24.04]\n",
            Some("strategy.matrix has no value for `os`"),
        );
        check(
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04, macos-latest]\n",
            Some("floating runner label `macos-latest`; pin it (ubuntu-24.04, macos-15)"),
        );
        check(
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04, '${{ vars.R }}']\n",
            Some("`${{ vars.R }}` is an expression, not a literal label"),
        );
        check(
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04, 3]\n",
            Some("strategy.matrix.os holds a value that is not a string label"),
        );
        check(
            "    strategy:\n      matrix:\n        include:\n          - os: ubuntu-latest-xl\n",
            Some("floating runner label `ubuntu-latest-xl`; pin it (ubuntu-24.04, macos-15)"),
        );
        check(
            "    strategy:\n      matrix:\n        include: ${{ fromJSON(needs.a.outputs.i) }}\n        os: [ubuntu-24.04]\n",
            Some("strategy.matrix.include must be a literal list"),
        );
        check(
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n        include: [x]\n",
            Some("strategy.matrix.include must hold mappings"),
        );
        // an include entry that does not set the key is fine
        check(
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n        include:\n          - extra: y\n",
            None,
        );
    }

    #[test]
    fn the_gate_refuses_runs_on_expressions_and_latest_variants() {
        for r in [
            "${{ vars.RUNNER }}",
            "macos-latest-large",
            "[ubuntu-latest-xl]",
            "ubuntu-slim",
        ] {
            let t = job("").replace("runs-on: ubuntu-24.04", &format!("runs-on: {r}"));
            assert!(
                has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"),
                "{r}"
            );
        }
        // a reusable-workflow call has no runs-on and needs none
        let t = format!(
            "name: t\non:\n  push:\npermissions: {{}}\njobs:\n  a:\n    uses: o/r/.github/workflows/w.yml@{SHA}\n"
        );
        assert!(!has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
        // but a plain job without runs-on is refused
        let t = job("").replace("    runs-on: ubuntu-24.04\n", "");
        assert!(has(&lint_workflow("x.yml", &t, None), "wf-runner-pinned"));
    }

    #[test]
    fn self_hosted_forms_refused() {
        for r in [
            "runs-on: self-hosted",
            "runs-on: [Self-Hosted, x64]",
            "runs-on:\n      group: big\n      labels: x",
        ] {
            let t = job("").replace("runs-on: ubuntu-24.04", r);
            assert!(
                !lint_workflow("x.yml", &t, None).is_empty(),
                "not refused: {r}"
            );
        }
        let t = job("    strategy:\n      matrix:\n        r: [self-hosted]\n")
            .replace("runs-on: ubuntu-24.04", "runs-on: ${{ matrix.r }}");
        assert!(has(&lint_workflow("x.yml", &t, None), "self-hosted"));
    }

    /// D-111: flynn-lives.yml's `watch` job only, never another job there
    /// and never a `watch` job elsewhere.
    #[test]
    fn continue_on_error_for_the_flynn_lives_watch_job_only() {
        let step = job("").replace(
            "- run: echo hi",
            "- run: echo hi\n        continue-on-error: true",
        );
        let watch = step.replace("  a:\n", "  watch:\n");
        assert!(!has(
            &lint_workflow("flynn-lives.yml", &watch, None),
            "continue-on-error"
        ));
        assert!(has(
            &lint_workflow("flynn-lives.yml", &step, None),
            "continue-on-error"
        ));
        let publish = step.replace("  a:\n", "  publish-ledger:\n");
        assert!(has(
            &lint_workflow("flynn-lives.yml", &publish, None),
            "continue-on-error"
        ));
        for other in ["x.yml", "judge-selftest.yml", "toolbox.yml"] {
            assert!(
                has(&lint_workflow(other, &watch, None), "continue-on-error"),
                "{other}"
            );
        }
        let top = job("").replace("defaults:\n", "continue-on-error: true\ndefaults:\n");
        let top = top.replace("  a:\n", "  watch:\n");
        assert!(has(
            &lint_workflow("flynn-lives.yml", &top, None),
            "top-level `continue-on-error`"
        ));
    }

    #[test]
    fn continue_on_error_only_for_allow_listed_job() {
        let t = job("    continue-on-error: true\n");
        assert!(has(&lint_workflow("x.yml", &t, None), "continue-on-error"));
        assert!(has(
            &lint_workflow("judge-selftest.yml", &t, None),
            "continue-on-error"
        ));
        let t = String::from(
            "name: t\non:\n  push:\npermissions: {}\njobs:\n  rectifier-unconfigured:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    continue-on-error: true\n    steps:\n      - run: echo hi\n        continue-on-error: true\n",
        );
        assert!(!has(
            &lint_workflow("judge-selftest.yml", &t, None),
            "continue-on-error"
        ));
        let step = job("").replace(
            "- run: echo hi",
            "- run: echo hi\n        continue-on-error: true",
        );
        assert!(has(
            &lint_workflow("x.yml", &step, None),
            "continue-on-error"
        ));
        let off = job("    continue-on-error: false\n");
        assert!(!has(
            &lint_workflow("x.yml", &off, None),
            "continue-on-error"
        ));
    }

    #[test]
    fn whole_context_expressions() {
        for e in [
            "github",
            " toJSON( github ) ",
            "secrets",
            "toJSON(secrets)",
            "fromJSON(toJSON(needs))",
        ] {
            assert!(whole_context_expression(&e.to_ascii_lowercase()), "{e}");
        }
        for e in [
            "github.sha",
            "secrets.X",
            "runner.os",
            "toJSON(github.sha)",
            "format('{0}', github.sha)",
        ] {
            assert!(!whole_context_expression(e), "{e}");
        }
    }

    #[test]
    fn github_env_only_refused_on_gate_path() {
        let t = job("").replace("echo hi", "echo A=1 >> \\\"$GITHUB_ENV\\\"");
        assert!(has(&lint_workflow("merge.yml", &t, None), "GITHUB_ENV"));
        assert!(has(
            &lint_workflow(NIGHTLY_WORKFLOW, &t, None),
            "GITHUB_ENV"
        ));
        assert!(!has(&lint_workflow("exp-e3.yml", &t, None), "GITHUB_ENV"));
        let t = job("").replace("echo hi", "echo /x >> \\\"$GITHUB_PATH\\\"");
        assert!(has(&lint_workflow("derezz.yml", &t, None), "GITHUB_PATH"));
    }

    #[test]
    fn id_token_only_in_attest() {
        let t = job("    permissions:\n      id-token: write\n");
        assert!(has(&lint_workflow("merge.yml", &t, None), "id-token"));
        assert!(!has(&lint_workflow("attest.yml", &t, None), "id-token"));
        let top = job("").replace("permissions: {}", "permissions:\n  id-token: write");
        assert!(has(&lint_workflow("merge.yml", &top, None), "id-token"));
        // toolbox.yml: only the job named `attest`, never top-level or another job.
        assert!(has(&lint_workflow("toolbox.yml", &t, None), "id-token"));
        assert!(has(&lint_workflow("toolbox.yml", &top, None), "id-token"));
        let tb = t.replace("  a:\n", "  attest:\n");
        assert!(!has(&lint_workflow("toolbox.yml", &tb, None), "id-token"));
        assert!(has(&lint_workflow("other.yml", &tb, None), "id-token"));
        // D-110: flynn-lives.yml, only the job `publish-ledger`.
        let fl = t.replace("  a:\n", "  publish-ledger:\n");
        assert!(!has(
            &lint_workflow("flynn-lives.yml", &fl, None),
            "id-token"
        ));
        assert!(has(&lint_workflow("flynn-lives.yml", &t, None), "id-token"));
        let watch = t.replace("  a:\n", "  watch:\n");
        assert!(has(
            &lint_workflow("flynn-lives.yml", &watch, None),
            "id-token"
        ));
        assert!(has(
            &lint_workflow("flynn-lives.yml", &top, None),
            "id-token"
        ));
        assert!(has(&lint_workflow("toolbox.yml", &fl, None), "id-token"));
        assert!(has(&lint_workflow("other.yml", &fl, None), "id-token"));
    }

    #[test]
    fn secrets_inherit_and_container_options() {
        let t = format!(
            "name: t\non:\n  push:\npermissions: {{}}\njobs:\n  a:\n    uses: o/r/.github/workflows/w.yml@{SHA}\n    secrets: inherit\n"
        );
        assert!(has(&lint_workflow("x.yml", &t, None), "secrets: inherit"));
        for o in [
            "--privileged",
            "--cap-add=SYS_ADMIN",
            "--network=host",
            "--pid=host",
        ] {
            let t = job(&format!(
                "    container:\n      image: x@sha256:{}\n      options: {o}\n",
                "0".repeat(64)
            ));
            assert!(has(&lint_workflow("x.yml", &t, None), "sandbox"), "{o}");
        }
        let t = job(&format!(
            "    container:\n      image: x@sha256:{}\n      volumes:\n        - /var/run/docker.sock:/var/run/docker.sock\n",
            "0".repeat(64)
        ));
        assert!(has(&lint_workflow("x.yml", &t, None), "docker.sock"));
    }

    #[test]
    fn local_uses_must_be_under_github() {
        for u in ["./scripts/x", "./head/.github/actions/x", "./.githubx/a"] {
            let t = job("").replace("- run: echo hi", &format!("- uses: {u}"));
            assert!(
                has(
                    &lint_workflow("x.yml", &t, None),
                    "must live under .github/"
                ),
                "{u}"
            );
        }
        let ok = job("").replace("- run: echo hi", "- uses: ./.github/actions/x");
        assert!(!has(&lint_workflow("x.yml", &ok, None), "must live under"));
        let rin = job("").replace(
            "- run: echo hi",
            "- uses: ./head/.github/actions/install-cargo-mutants",
        );
        assert!(!has(
            &lint_workflow("rinzler.yml", &rin, None),
            "must live under"
        ));
        assert!(has(
            &lint_workflow("other.yml", &rin, None),
            "must live under"
        ));
        // rinzler-pr.yml: only main's checkout, only that action.
        let pr = |u: &str| {
            let t = job("").replace("- run: echo hi", &format!("- uses: {u}"));
            has(
                &lint_workflow("rinzler-pr.yml", &t, None),
                "must live under",
            )
        };
        assert!(!pr("./main/.github/actions/install-cargo-mutants"));
        assert!(pr("./head/.github/actions/install-cargo-mutants"));
        assert!(pr("./pr/.github/actions/install-cargo-mutants"));
        assert!(pr("./main/scripts/x"));
        // Review F10: the allow-list is exact, and `..`, `.` or empty
        // segments are refused everywhere.
        let pr_errs = |u: &str| {
            let t = job("").replace("- run: echo hi", &format!("- uses: {u}"));
            lint_workflow("rinzler-pr.yml", &t, None)
        };
        assert!(has(
            &pr_errs("./main/.github/actions/install-cargo-mutants/../../../../x"),
            "path segment"
        ));
        assert!(pr("./main/.github/actions/install-cargo-mutants/sub"));
        let any = |u: &str| {
            let t = job("").replace("- run: echo hi", &format!("- uses: {u}"));
            lint_workflow("x.yml", &t, None)
        };
        for bad in [
            "./.github/../x",
            "./.github/./actions/x",
            "./.github//actions/x",
            "./.github/actions/x/",
        ] {
            assert!(has(&any(bad), "path segment"), "{bad}");
        }
        assert!(any("./.github/actions/x").is_empty());
    }

    #[test]
    fn composite_actions_hardened() {
        let a = "name: a\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo A=1 >> \"$GITHUB_ENV\"\n    - shell: bash\n      run: echo '${{ toJSON(github) }}'\n    - uses: ./scripts/x\n    - shell: bash\n      run: echo hi\n      continue-on-error: true\n";
        let e = lint_action("actions/a/action.yml", a, None);
        for n in [
            "GITHUB_ENV",
            "whole-context",
            "must live under",
            "continue-on-error",
        ] {
            assert!(has(&e, n), "{n}: {e:?}");
        }
        let dl = format!(
            "name: a\nruns:\n  using: composite\n  steps:\n    - uses: actions/download-artifact@{SHA}\n      continue-on-error: true\n"
        );
        assert!(!has(
            &lint_action("actions/a/action.yml", &dl, None),
            "continue-on-error"
        ));
    }
}

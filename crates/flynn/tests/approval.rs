//! `grid-approval/1` (D-067): the envelope, the one verifier, the D-045 code
//! phrase, the D-043/D-044 recovery key and rotate hold, and the mapping of
//! today's guard card. Every refusal path has a test; the property tests at
//! the end stand in for the Kani harnesses (Kani is not in this repo yet).

use flynn::MAX_SKEW;
use flynn::approval::answer;
use flynn::approval::card::{
    self as acard, AcceptedCard, ENVELOPE_FENCE, SIG_FENCE, approval_text, check_envelope_card,
    check_legacy_card, from_manifest, guard_draft, looks_like_card, parse_comment, render_comment,
    to_manifest, want_for_guard,
};
use flynn::approval::enrol::{RECOVERY_LABEL, enrolment_steps, recovery_line, rotate_notice};
use flynn::approval::phrase::{self, WORD_COUNT, WORDS, WORDS_SHA256, code_phrase, indexes, word};
use flynn::approval::verify::{PinnedKey, PinnedKeys, Refusal, Want, check_time, verify};
use flynn::approval::{
    Door, Draft, Envelope, FIRST_SEEN_SKEW, FORMAT, Kind, NAMESPACE, POLICY_NAMES, ROTATE_HOLD,
    Role, SOFTWARE_SCOPE, TEXT_MAX, Weakening, What, Who, is_printable, is_repo, validate_files,
};
use flynn::manifest::{Approval, Computed, FileEntry, MAX_TTL, Manifest};
use flynn::signers::AllowedSigners;
use flynn_testkit::{TestKey, git, tempdir};
use std::collections::BTreeMap;

const T0: i64 = 1_796_119_200; // 2026-12-01T10:00:00Z
const N1: &str = "0123456789abcdef0123456789abcdef";
const N2: &str = "fedcba9876543210fedcba9876543210";
const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";

fn joshua() -> TestKey {
    TestKey::sk(1)
}
fn recovery() -> TestKey {
    TestKey::sk(2)
}
fn reviewer() -> TestKey {
    TestKey::plain(3)
}
fn stranger() -> TestKey {
    TestKey::sk(4)
}
fn builder() -> TestKey {
    TestKey::plain(5)
}

fn fp(k: &TestKey) -> String {
    sshsig::PublicKey::from_openssh(&k.pub_line(""))
        .unwrap()
        .fingerprint()
}

fn pk(k: &TestKey) -> sshsig::PublicKey {
    sshsig::PublicKey::from_openssh(&k.pub_line("")).unwrap()
}

/// `<type> <base64>` with no comment.
fn key_line(k: &TestKey) -> String {
    k.pub_line("").trim_end().to_string()
}

fn allowed_text() -> String {
    format!(
        "# the migration set (MIGRATION.md): one line per key\njoshua namespaces=\"grid-approval,grid-guard,grid-miracle\" {}\nrecovery namespaces=\"grid-approval\" {}\nreviewer namespaces=\"grid-approval\" {}\n",
        joshua().pub_line(""),
        recovery().pub_line(""),
        reviewer().pub_line("")
    )
}

fn allowed() -> AllowedSigners {
    AllowedSigners::parse(&allowed_text()).unwrap()
}

fn pinned() -> PinnedKeys {
    PinnedKeys::from_allowed_signers(&allowed(), &fp(&joshua())).unwrap()
}

fn file(path: &str, c: char) -> FileEntry {
    FileEntry {
        path: path.into(),
        mode: "100644".into(),
        new: format!("sha256:{}", c.to_string().repeat(64)),
    }
}

fn computed(weakening: bool) -> Computed {
    Computed {
        base: BASE.into(),
        head: HEAD.into(),
        approval: Approval::Guard,
        policy: format!("sha256:{}", "c".repeat(64)),
        weakening,
        weakening_reasons: if weakening {
            vec![".github/workflows/a.yml: edited".into()]
        } else {
            vec![]
        },
        files: vec![
            file(".github/workflows/a.yml", 'a'),
            file("locks/x.lock", 'b'),
        ],
    }
}

fn guard_env(created: i64, nonce: &str) -> Envelope {
    Envelope::new(
        guard_draft(&computed(false), &fp(&joshua())),
        created,
        3600,
        nonce.into(),
    )
    .unwrap()
}

fn rotate_draft(role: Role, signer: &TestKey) -> Draft {
    Draft {
        kind: Kind::Rotate,
        what: What::rotate(&fp(&joshua()), &key_line(&stranger())),
        scope: SOFTWARE_SCOPE.into(),
        who: Who {
            signer: fp(signer),
            role,
        },
        policy: BTreeMap::new(),
        weakening: Weakening::default(),
    }
}

fn merge_draft(author: &str) -> Draft {
    Draft {
        kind: Kind::MergeRequest,
        what: What::merge_request(SOFTWARE_SCOPE, 9, HEAD, author),
        scope: SOFTWARE_SCOPE.into(),
        who: Who {
            signer: fp(&reviewer()),
            role: Role::Reviewer,
        },
        policy: BTreeMap::new(),
        weakening: Weakening::default(),
    }
}

fn want_of(e: &Envelope) -> Want {
    Want {
        kind: e.kind,
        scope: e.scope.clone(),
        policy: e.policy.clone(),
        what: e.what.clone(),
        weakening: Some(e.weakening.clone()),
        // A rotate is posted (and first recorded) when it is made.
        first_seen: (e.kind == Kind::Rotate).then(|| e.created_unix()),
    }
}

/// Sign with UP set (sk keys) the way the Secure Enclave does (0x21).
fn sig(k: &TestKey, text: &str) -> String {
    k.sign(text.as_bytes(), NAMESPACE, 0x21, 3)
}

fn never(_: &str) -> bool {
    false
}

fn run(
    text: &str,
    sig: &str,
    want: &Want,
    now: i64,
) -> Result<flynn::approval::verify::Approved, Refusal> {
    verify(text.as_bytes(), sig, &pinned(), want, now, &never)
}

// ---------------------------------------------------------------- format

#[test]
fn canonical_round_trip_and_field_order() {
    let e = guard_env(T0, N1);
    let t = e.to_canonical();
    assert_eq!(Envelope::parse(&t).unwrap(), e);
    assert!(t.ends_with("}\n") && !t.ends_with("\n\n"));
    let order = [
        "\"format\"",
        "\"kind\"",
        "\"what\"",
        "\"base\"",
        "\"head\"",
        "\"files\"",
        "\"digest\"",
        "\"scope\"",
        "\"who\"",
        "\"signer\"",
        "\"role\"",
        "\"policy\"",
        "\"protected-paths\"",
        "\"weakening\"",
        "\"flag\"",
        "\"reasons\"",
        "\"door\"",
        "\"created\"",
        "\"expires\"",
        "\"nonce\"",
    ];
    let pos: Vec<usize> = order.iter().map(|k| t.find(k).unwrap()).collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{t}");
    assert!(!t.contains("not_before"));
    assert!(t.contains("\"format\": \"grid-approval/1\""));
    assert!(t.contains("\"kind\": \"guard\""));
    assert!(t.contains("\"door\": \"two-way\""));
    assert!(t.contains("\"created\": \"2026-12-01T10:00:00Z\""));
    assert!(t.contains("\"expires\": \"2026-12-01T11:00:00Z\""));
    assert_eq!(e.format, FORMAT);
    assert_eq!(e.created_unix(), T0);
    assert_eq!(e.expires_unix(), T0 + 3600);
    assert_eq!(e.not_before_unix(), T0);
}

#[test]
fn non_canonical_bytes_are_refused() {
    let t = guard_env(T0, N1).to_canonical();
    let bad = [
        t.trim_end().to_string(),
        format!("{t}\n"),
        format!(" {t}"),
        t.replace("\n", "\r\n"),
        t.replace("  \"kind\"", "    \"kind\""),
        t.replace("\": \"guard\"", "\":\"guard\""),
        t.replace("\"guard\"", "\"\\u0067uard\""),
        // fields reordered
        t.replace(
            "  \"format\": \"grid-approval/1\",\n  \"kind\": \"guard\",",
            "  \"kind\": \"guard\",\n  \"format\": \"grid-approval/1\",",
        ),
        // explicit null for the absent not_before
        t.replace("  \"expires\"", "  \"not_before\": null,\n  \"expires\""),
    ];
    for b in &bad {
        assert!(Envelope::parse(b).is_err(), "{b}");
    }
    let e = Envelope::parse(&bad[8]).unwrap_err();
    assert!(e.contains("canonical"), "{e}");
}

#[test]
fn unknown_fields_kinds_roles_and_duplicates_are_refused() {
    let t = guard_env(T0, N1).to_canonical();
    let cases = [
        // unknown fields at every level
        t.replace("  \"door\"", "  \"extra\": 1,\n  \"door\""),
        t.replace("    \"digest\"", "    \"note\": \"x\",\n    \"digest\""),
        t.replace("    \"role\"", "    \"name\": \"x\",\n    \"role\""),
        t.replace("    \"reasons\"", "    \"why\": [],\n    \"reasons\""),
        // unknown kind (runtime is reserved for App Safety), role, door
        t.replace("\"kind\": \"guard\"", "\"kind\": \"runtime\""),
        t.replace("\"role\": \"joshua\"", "\"role\": \"admin\""),
        t.replace("\"door\": \"two-way\"", "\"door\": \"revolving\""),
        t.replace("grid-approval/1", "grid-approval/2"),
        // duplicate keys: a struct field, and inside the policy map
        t.replace("  \"kind\": \"guard\",", "  \"kind\": \"guard\",\n  \"kind\": \"guard\","),
        t.replace(
            "    \"protected-paths\"",
            "    \"protected-paths\": \"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\n    \"protected-paths\"",
        ),
        // a policy name nobody knows
        t.replace("\"protected-paths\"", "\"protected-pathz\""),
    ];
    for c in &cases {
        assert!(Envelope::parse(c).is_err(), "{c}");
    }
    assert!(
        Envelope::parse(&cases[8])
            .unwrap_err()
            .contains("duplicate")
    );
    assert!(
        Envelope::parse(&cases[0])
            .unwrap_err()
            .contains("unknown field")
    );
    assert!(
        Envelope::parse(&cases[10])
            .unwrap_err()
            .contains("unknown policy name")
    );
}

#[test]
fn kind_role_door_tables() {
    let kinds = [
        (Kind::Guard, "guard"),
        (Kind::Miracle, "miracle"),
        (Kind::Answer, "answer"),
        (Kind::Override, "override"),
        (Kind::Install, "install"),
        (Kind::Rotate, "rotate"),
        (Kind::Redact, "redact"),
        (Kind::MergeRequest, "merge-request"),
    ];
    for (k, s) in kinds {
        assert_eq!(k.as_str(), s);
        assert_eq!(serde_json::to_string(&k).unwrap(), format!("\"{s}\""));
        let roles = k.allowed_roles();
        match k {
            Kind::Rotate => assert_eq!(roles, [Role::Joshua, Role::Recovery]),
            Kind::MergeRequest => assert_eq!(roles, [Role::Reviewer]),
            _ => assert_eq!(roles, [Role::Joshua]),
        }
        let door = match k {
            Kind::Miracle | Kind::Rotate | Kind::Redact => Door::OneWay,
            _ => Door::TwoWay,
        };
        assert_eq!(Door::for_kind(k), door, "{s}");
        let fields = k.what_fields();
        match k {
            Kind::Guard | Kind::Miracle => assert_eq!(fields, Some(&["base", "head", "files"][..])),
            Kind::MergeRequest => {
                assert_eq!(fields, Some(&["repo", "pr", "head", "author"][..]))
            }
            Kind::Rotate => assert_eq!(fields, Some(&["replaces", "new_key"][..])),
            Kind::Answer => assert_eq!(fields, Some(&["answers", "approves"][..])),
            _ => assert_eq!(fields, None, "{s}"),
        }
    }
    for (r, s) in [
        (Role::Joshua, "joshua"),
        (Role::Recovery, "recovery"),
        (Role::Reviewer, "reviewer"),
    ] {
        assert_eq!(r.as_str(), s);
        assert_eq!(Role::from_principal(s), Some(r));
    }
    for p in ["flynn", "Joshua", "joshua ", "", "admin"] {
        assert_eq!(Role::from_principal(p), None, "{p:?}");
    }
    assert_eq!(serde_json::to_string(&Door::OneWay).unwrap(), "\"one-way\"");
    assert_eq!(POLICY_NAMES, ["protected-paths", "rules"]);
}

#[test]
fn what_digest_binds_every_field_and_the_kind() {
    let w = What::change(BASE, HEAD, computed(false).files, Kind::Guard);
    assert_eq!(w.present(), ["base", "head", "files"]);
    // Pinned (checked independently with Python json.dumps(separators=(",", ":"))
    // + hashlib): the digest is part of the format, both sides must agree.
    assert_eq!(
        w.digest,
        "sha256:7e1f296f7a332911e9c78e1ae259633fe554a2174d5cbe3dcdf96d97d2d4ee2b"
    );
    let m = What::change(BASE, HEAD, computed(false).files, Kind::Miracle);
    assert_ne!(w.digest, m.digest);
    let mut files = computed(false).files;
    files[1].new = format!("sha256:{}", "d".repeat(64));
    assert_ne!(
        What::change(BASE, HEAD, files, Kind::Guard).digest,
        w.digest
    );
    assert_ne!(
        What::change(HEAD, HEAD, computed(false).files, Kind::Guard).digest,
        w.digest
    );
    let mr = What::merge_request(SOFTWARE_SCOPE, 9, HEAD, &fp(&builder()));
    assert_eq!(mr.present(), ["repo", "pr", "head", "author"]);
    assert_eq!(mr.digest, mr.compute_digest(Kind::MergeRequest));
    for other in [
        What::merge_request(SOFTWARE_SCOPE, 10, HEAD, &fp(&builder())),
        What::merge_request("o/r", 9, HEAD, &fp(&builder())),
        What::merge_request(SOFTWARE_SCOPE, 9, BASE, &fp(&builder())),
        What::merge_request(SOFTWARE_SCOPE, 9, HEAD, &fp(&reviewer())),
    ] {
        assert_ne!(other.digest, mr.digest);
    }
    let r = What::rotate(&fp(&joshua()), &key_line(&stranger()));
    assert_eq!(r.present(), ["replaces", "new_key"]);
    assert_ne!(
        What::rotate(&fp(&recovery()), &key_line(&stranger())).digest,
        r.digest
    );
    assert_ne!(
        What::rotate(&fp(&joshua()), &key_line(&recovery())).digest,
        r.digest
    );
    assert_eq!(What::default().present(), Vec::<&str>::new());
}

/// Every structural refusal, one field at a time, from a valid envelope.
#[test]
fn structure_refusals() {
    let g = guard_env(T0, N1);
    let check = |e: &Envelope, want: &str| {
        let err = e.validate().unwrap_err();
        assert!(err.contains(want), "want {want:?}, got {err:?}");
        // The same refusal through parse (serialized as given).
        let mut t = serde_json::to_string_pretty(e).unwrap();
        t.push('\n');
        assert!(Envelope::parse(&t).is_err());
    };
    let mut e = g.clone();
    e.format = "flynn-guard/1".into();
    check(&e, "format must be grid-approval/1");
    // what: reserved kinds, wrong field sets, bad values, digest. (`answer`
    // is built since S5; its field set is checked just below.)
    for k in [Kind::Override, Kind::Install, Kind::Redact] {
        let mut e = g.clone();
        e.kind = k;
        check(&e, "is reserved, not built yet");
    }
    let mut e = g.clone();
    e.kind = Kind::MergeRequest;
    check(
        &e,
        "must have exactly the fields repo, pr, head, author then digest",
    );
    let mut e = g.clone();
    e.kind = Kind::Answer;
    check(
        &e,
        "must have exactly the fields answers, approves then digest",
    );
    let mut e = g.clone();
    e.what.pr = Some(1);
    check(&e, "exactly the fields base, head, files");
    let mut e = g.clone();
    e.what.base = Some("1111".into());
    e.what = e.what.sealed(Kind::Guard);
    check(&e, "full 40-hex commit ids");
    let mut e = g.clone();
    e.what.head = Some("A".repeat(40));
    e.what = e.what.sealed(Kind::Guard);
    check(&e, "full 40-hex commit ids");
    let mut e = g.clone();
    e.what.files = Some(vec![]);
    e.what = e.what.sealed(Kind::Guard);
    check(&e, "lists no files");
    let mut e = g.clone();
    e.what.digest = format!("sha256:{}", "0".repeat(64));
    check(&e, "what.digest does not match");
    let mr = Envelope::new(merge_draft(&fp(&builder())), T0, 60, N1.into()).unwrap();
    let mut e = mr.clone();
    e.what.repo = Some("no-slash".into());
    e.what = e.what.sealed(Kind::MergeRequest);
    check(&e, "what.repo must be OWNER/NAME");
    let mut e = mr.clone();
    e.what.pr = Some(0);
    e.what = e.what.sealed(Kind::MergeRequest);
    check(&e, "positive PR number");
    let mut e = mr.clone();
    e.what.author = Some("builder-agent".into());
    e.what = e.what.sealed(Kind::MergeRequest);
    check(&e, "key fingerprints");
    let rot = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    let mut e = rot.clone();
    e.what.replaces = Some("SHA256:short".into());
    e.what = e.what.sealed(Kind::Rotate);
    check(&e, "key fingerprints");
    for (line, want) in [
        ("garbage".to_string(), "what.new_key:"),
        (
            key_line(&reviewer()),
            "security-key P-256 key line with no comment",
        ),
        (
            format!("{} comment", key_line(&stranger())),
            "with no comment",
        ),
        (format!("{}\t", key_line(&stranger())), "with no comment"),
        (key_line(&joshua()), "is the key it replaces"),
    ] {
        let mut e = rot.clone();
        e.what.new_key = Some(line);
        e.what = e.what.sealed(Kind::Rotate);
        check(&e, want);
    }
    // scope
    for s in ["", "a b", "o/r/x", "a\u{1b}b", &"s".repeat(TEXT_MAX + 1)] {
        let mut e = g.clone();
        e.scope = s.into();
        check(&e, "scope must be");
    }
    let longest = "s".repeat(TEXT_MAX);
    for s in ["arcade", "o/r", "Plot.Node_x-1/so-ft.w_are", &longest] {
        let mut e = g.clone();
        e.scope = s.into();
        assert!(e.validate().is_ok(), "{s}");
    }
    // who
    let mut e = g.clone();
    e.who.signer = "joshua".into();
    check(&e, "who.signer must be");
    // policy
    let mut e = g.clone();
    e.policy.insert("rules".into(), "sha256:xyz".into());
    check(&e, "policy rules must be sha256:<hex>");
    let mut e = g.clone();
    e.policy
        .insert("rules".into(), format!("sha256:{}", "e".repeat(64)));
    assert!(e.validate().is_ok());
    let mut e = g.clone();
    e.policy.clear();
    check(&e, "must name policy protected-paths");
    let mut e = g.clone();
    e.kind = Kind::Miracle;
    e.what = e.what.sealed(Kind::Miracle);
    e.policy.clear();
    check(&e, "must name policy protected-paths");
    assert!(mr.policy.is_empty() && mr.validate().is_ok());
    // weakening
    let mut e = g.clone();
    e.weakening.flag = true;
    check(&e, "weakening flag disagrees");
    let mut e = g.clone();
    e.weakening.reasons = vec!["x".into()];
    check(&e, "weakening flag disagrees");
    let mut e = mr.clone();
    e.weakening = Weakening {
        flag: true,
        reasons: vec!["x".into()],
    };
    check(&e, "only guard and miracle envelopes carry weakening");
    for r in ["", "a\u{7}b", "caf\u{e9}", &"r".repeat(TEXT_MAX + 1)] {
        let mut e = g.clone();
        e.weakening = Weakening {
            flag: true,
            reasons: vec![r.into()],
        };
        check(&e, "weakening reasons must be printable");
    }
    let mut e = g.clone();
    e.weakening = Weakening {
        flag: true,
        reasons: vec!["r".repeat(TEXT_MAX)],
    };
    assert!(e.validate().is_ok());
    // nonce
    for n in ["", "0123", &N1.to_uppercase(), &format!("{N1}0")] {
        let mut e = g.clone();
        e.nonce = n.into();
        check(&e, "nonce must be 32 lowercase hex");
    }
    // time
    let mut e = g.clone();
    e.expires = e.created.clone();
    check(&e, "expires must be after created");
    let mut e = g.clone();
    e.expires = flynn::util::format_utc(T0 + MAX_TTL + 1);
    check(&e, "at most 7 days later");
    let mut e = g.clone();
    e.expires = flynn::util::format_utc(T0 + MAX_TTL);
    assert!(e.validate().is_ok());
    let mut e = g.clone();
    e.created = "2026-12-01 10:00:00".into();
    check(&e, "bad timestamp");
    // not_before: rotate only, at least 24 h after created, before expires.
    let mut e = rot.clone();
    e.not_before = None;
    check(&e, "a rotate envelope needs not_before");
    let mut e = g.clone();
    e.not_before = Some(flynn::util::format_utc(T0 + ROTATE_HOLD));
    check(&e, "not_before is only for rotate");
    let mut e = rot.clone();
    e.not_before = Some(flynn::util::format_utc(T0 + ROTATE_HOLD - 1));
    check(&e, "at least 24 h after created");
    let mut e = rot.clone();
    e.not_before = Some(flynn::util::format_utc(T0 + ROTATE_HOLD));
    assert!(e.validate().is_ok());
    let mut e = rot.clone();
    e.not_before = Some(e.expires.clone());
    check(&e, "not_before must be before expires");
    let mut e = rot.clone();
    e.not_before = Some("soon".into());
    check(&e, "bad timestamp");
}

#[test]
fn files_repo_and_printable_rules() {
    let ok = computed(false).files;
    assert!(validate_files(&ok).is_ok());
    let mut dup = ok.clone();
    dup[1] = dup[0].clone();
    assert!(validate_files(&dup).unwrap_err().contains("sorted"));
    let mut rev = ok.clone();
    rev.reverse();
    assert!(validate_files(&rev).unwrap_err().contains("sorted"));
    let del = FileEntry {
        path: "locks/gone.lock".into(),
        mode: "000000".into(),
        new: "deleted".into(),
    };
    assert!(validate_files(std::slice::from_ref(&del)).is_ok());
    for bad in [
        FileEntry {
            mode: "100644".into(),
            ..del.clone()
        },
        FileEntry {
            new: "sha256:abc".into(),
            ..ok[0].clone()
        },
        FileEntry {
            mode: "040000".into(),
            ..ok[0].clone()
        },
        FileEntry {
            path: String::new(),
            ..ok[0].clone()
        },
        FileEntry {
            path: "a\u{202e}b".into(),
            ..ok[0].clone()
        },
        FileEntry {
            path: "a\tb".into(),
            ..ok[0].clone()
        },
    ] {
        assert!(
            validate_files(&[bad])
                .unwrap_err()
                .contains("bad file entry")
        );
    }
    for m in ["100755", "120000"] {
        let f = FileEntry {
            mode: m.into(),
            ..ok[0].clone()
        };
        assert!(validate_files(&[f]).is_ok(), "{m}");
    }
    assert!(is_repo("PlotNode-Field-Robotics/software") && is_repo("a/b") && is_repo("a.b/c_d"));
    for r in [
        "",
        "a",
        "/b",
        "a/",
        "a/b/c",
        "a b/c",
        &format!("{}/b", "o".repeat(101)),
    ] {
        assert!(!is_repo(r), "{r:?}");
    }
    assert!(is_repo(&format!("{}/b", "o".repeat(100))));
    assert!(is_printable(" ~") && is_printable(""));
    assert!(!is_printable("\u{7f}") && !is_printable("\u{1f}") && !is_printable("é"));
}

#[test]
fn envelope_new_bounds_and_rotate_hold() {
    let d = guard_draft(&computed(false), &fp(&joshua()));
    assert!(Envelope::new(d.clone(), T0, 0, N1.into()).is_err());
    assert!(Envelope::new(d.clone(), T0, -1, N1.into()).is_err());
    assert!(Envelope::new(d.clone(), T0, MAX_TTL + 1, N1.into()).is_err());
    assert!(Envelope::new(d.clone(), T0, MAX_TTL, N1.into()).is_ok());
    assert!(Envelope::new(d.clone(), T0, 1, N1.into()).is_ok());
    assert!(Envelope::new(d, T0, 60, "bad".into()).is_err());
    // D-044: rotate gets not_before = created + 24 h, so it needs ttl > 24 h.
    let r = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    assert_eq!(r.not_before.as_deref(), Some("2026-12-02T10:00:00Z"));
    assert_eq!(r.not_before_unix(), T0 + ROTATE_HOLD);
    assert_eq!(r.door, Door::OneWay);
    assert!(
        Envelope::new(
            rotate_draft(Role::Recovery, &recovery()),
            T0,
            ROTATE_HOLD,
            N1.into()
        )
        .unwrap_err()
        .contains("before expires")
    );
    // Fallbacks for times that never validated (fail closed).
    let mut bad = guard_env(T0, N1);
    bad.created = "x".into();
    bad.expires = "y".into();
    assert_eq!(bad.created_unix(), i64::MAX);
    assert_eq!(bad.expires_unix(), i64::MIN);
    assert_eq!(bad.not_before_unix(), i64::MAX);
    bad.not_before = Some("z".into());
    assert_eq!(bad.not_before_unix(), i64::MAX);
}

// ---------------------------------------------------------------- phrase

#[test]
fn the_word_list_is_the_published_bip39_list() {
    assert_eq!(flynn::util::sha256_hex(WORDS.as_bytes()), WORDS_SHA256);
    let words: Vec<&str> = WORDS.lines().collect();
    assert_eq!(words.len(), WORD_COUNT);
    assert!(words.windows(2).all(|w| w[0] < w[1]));
    assert!(
        words
            .iter()
            .all(|w| (3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()))
    );
    assert_eq!(word(0), "abandon");
    assert_eq!(word(1), "ability");
    assert_eq!(word(2047), "zoo");
    assert_eq!(word(2048), "?");
}

#[test]
fn code_phrase_vectors() {
    // Computed independently (Python hashlib), see the module docs.
    assert_eq!(indexes(b""), [1245, 1847, 715]);
    assert_eq!(code_phrase(b""), "option tragic floor");
    assert_eq!(indexes(b"abc"), [1058, 349, 942]);
    assert_eq!(code_phrase(b"abc"), "lounge close into");
    assert_eq!(code_phrase(b"{}\n"), "fatigue exist blanket");
    assert_eq!(phrase::DOMAIN, b"grid-approval/code");
    let e = guard_env(T0, N1);
    assert_eq!(e.code_phrase(), code_phrase(e.to_canonical().as_bytes()));
    assert_ne!(e.code_phrase(), guard_env(T0, N2).code_phrase());
}

// ---------------------------------------------------------------- pinned keys

#[test]
fn pinned_keys_rules() {
    let pin = fp(&joshua());
    let k = |role, t: &TestKey| PinnedKey { role, key: pk(t) };
    let ok = PinnedKeys::new(
        vec![
            k(Role::Joshua, &joshua()),
            k(Role::Recovery, &recovery()),
            k(Role::Reviewer, &reviewer()),
            k(Role::Reviewer, &builder()),
        ],
        &pin,
    )
    .unwrap();
    assert_eq!(ok.keys().len(), 4);
    assert_eq!(ok.of(Role::Recovery).unwrap().key, pk(&recovery()));
    assert_eq!(ok.of(Role::Reviewer).unwrap().key, pk(&reviewer()));
    assert_eq!(ok.find(&pk(&builder()).blob).unwrap().role, Role::Reviewer);
    assert!(ok.find(&pk(&stranger()).blob).is_none());
    let only = PinnedKeys::new(vec![k(Role::Joshua, &joshua())], &pin).unwrap();
    assert!(only.of(Role::Recovery).is_none());
    let err = |keys: Vec<PinnedKey>, pin: &str| PinnedKeys::new(keys, pin).unwrap_err();
    assert!(err(vec![k(Role::Joshua, &joshua())], "").contains("FLYNN_KEY_FP is not set"));
    assert!(err(vec![], &pin).contains("exactly one joshua key (found 0)"));
    assert!(
        err(
            vec![k(Role::Joshua, &joshua()), k(Role::Joshua, &stranger())],
            &pin
        )
        .contains("found 2")
    );
    assert!(
        err(
            vec![
                k(Role::Joshua, &joshua()),
                k(Role::Recovery, &recovery()),
                k(Role::Recovery, &stranger())
            ],
            &pin
        )
        .contains("at most one recovery key")
    );
    let plain_joshua = TestKey::plain(1);
    assert!(
        err(vec![k(Role::Joshua, &plain_joshua)], &fp(&plain_joshua))
            .contains("wrong type (want security-key P-256)")
    );
    assert!(
        err(
            vec![
                k(Role::Joshua, &joshua()),
                k(Role::Recovery, &TestKey::plain(2))
            ],
            &pin
        )
        .contains("recovery key")
    );
    assert!(
        err(
            vec![k(Role::Joshua, &joshua()), k(Role::Reviewer, &stranger())],
            &pin
        )
        .contains("want plain P-256 ecdsa")
    );
    assert!(
        err(
            vec![k(Role::Joshua, &joshua()), k(Role::Recovery, &joshua())],
            &pin
        )
        .contains("pinned twice")
    );
    assert!(
        err(
            vec![
                k(Role::Joshua, &joshua()),
                k(Role::Reviewer, &reviewer()),
                k(Role::Reviewer, &reviewer())
            ],
            &pin
        )
        .contains("pinned twice")
    );
    assert!(
        err(vec![k(Role::Joshua, &joshua())], &fp(&stranger()))
            .contains("but the pinned FLYNN KEY is")
    );
}

#[test]
fn pinned_keys_from_allowed_signers() {
    let p = pinned();
    assert_eq!(p.keys().len(), 3);
    assert_eq!(p.of(Role::Joshua).unwrap().key, pk(&joshua()));
    // Legacy-only lines are not envelope keys: no joshua key, fail closed.
    let legacy = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
        joshua().pub_line("")
    ))
    .unwrap();
    let e = PinnedKeys::from_allowed_signers(&legacy, &fp(&joshua())).unwrap_err();
    assert!(e.contains("exactly one joshua key (found 0)"), "{e}");
    // The migration line (all three namespaces) counts, by principal.
    let mig = AllowedSigners::parse(&format!(
        "joshua namespaces=\"grid-approval,grid-guard,grid-miracle\" {}\n",
        joshua().pub_line("")
    ))
    .unwrap();
    assert!(PinnedKeys::from_allowed_signers(&mig, &fp(&joshua())).is_ok());
    // On a grid-approval line, only a role may be the principal (I10).
    let bad = AllowedSigners::parse(&format!(
        "joshua namespaces=\"grid-approval\" {}\nflynn namespaces=\"grid-approval\" {}\n",
        joshua().pub_line(""),
        recovery().pub_line("")
    ))
    .unwrap();
    let e = PinnedKeys::from_allowed_signers(&bad, &fp(&joshua())).unwrap_err();
    assert!(
        e.contains("principal joshua, recovery or reviewer, not \"flynn\""),
        "{e}"
    );
}

#[test]
fn allowed_signers_accepts_the_migration_namespace_sets_only() {
    let line = joshua().pub_line("");
    for ns in [
        "grid-guard,grid-miracle",
        "grid-approval,grid-guard,grid-miracle",
        "grid-miracle,grid-approval,grid-guard",
        "grid-approval,grid-miracle",
        "grid-approval",
    ] {
        assert!(
            AllowedSigners::parse(&format!("joshua namespaces=\"{ns}\" {line}")).is_ok(),
            "{ns}"
        );
    }
    for ns in [
        "grid-approval,grid-guard",
        "grid-guard",
        "grid-miracle",
        "grid-approval,git",
        "grid-approval,grid-approval",
        "",
    ] {
        let e = AllowedSigners::parse(&format!("joshua namespaces=\"{ns}\" {line}")).unwrap_err();
        assert!(e.contains("namespaces must be exactly"), "{ns}: {e}");
    }
    // A grid-approval-only key never verifies a legacy guard card or MIRACLE.
    let a =
        AllowedSigners::parse(&format!("recovery namespaces=\"grid-approval\" {line}")).unwrap();
    let s = joshua().sign(b"m", "grid-guard", 0x21, 1);
    assert!(
        a.verify(b"m", &s, "grid-guard")
            .unwrap_err()
            .contains("not allowed")
    );
    let s = joshua().sign(b"m", NAMESPACE, 0x21, 1);
    assert!(a.verify(b"m", &s, NAMESPACE).is_ok());
}

/// Approval report residual 8: a key listed twice with different namespace
/// sets is refused (parse, and verify for a hand-built list), so no line can
/// widen what another allows. The same set twice stays as before.
#[test]
fn a_key_listed_with_two_namespace_sets_fails_closed() {
    let line = joshua().pub_line("");
    let two = format!(
        "joshua namespaces=\"grid-approval\" {line}\nflynn namespaces=\"grid-guard,grid-miracle\" {line}\n"
    );
    let e = AllowedSigners::parse(&two).unwrap_err();
    assert!(
        e.contains("line 2") && e.contains("already listed with namespaces \"grid-approval\""),
        "{e}"
    );
    let mut a =
        AllowedSigners::parse(&format!("joshua namespaces=\"grid-approval\" {line}")).unwrap();
    let b = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {line}"
    ))
    .unwrap();
    a.signers.extend(b.signers);
    for ns in ["grid-guard", NAMESPACE] {
        let s = joshua().sign(b"m", ns, 0x21, 1);
        let e = a.verify(b"m", &s, ns).unwrap_err();
        assert!(e.contains("different namespace sets"), "{ns}: {e}");
    }
    // The same set on two lines: parsed, and the first line answers.
    let same = format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {line}\nother namespaces=\"grid-miracle,grid-guard\" {line}\n"
    );
    let a = AllowedSigners::parse(&same).unwrap();
    let s = joshua().sign(b"m", "grid-guard", 0x21, 1);
    assert_eq!(
        a.verify(b"m", &s, "grid-guard").unwrap().principals,
        "flynn"
    );
    let s = joshua().sign(b"m", NAMESPACE, 0x21, 1);
    assert!(
        a.verify(b"m", &s, NAMESPACE)
            .unwrap_err()
            .contains("not allowed")
    );
    // The pinned files in this repo parse.
    for f in [
        "../../locks/allowed_signers",
        "tests/fixtures/selftest/locks/allowed_signers",
    ] {
        let t = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f))
            .unwrap();
        assert!(AllowedSigners::parse(&t).is_ok(), "{f}");
    }
}

// ---------------------------------------------------------------- verify

#[test]
fn a_valid_guard_envelope_is_approved() {
    let e = guard_env(T0, N1);
    let t = e.to_canonical();
    let ok = run(&t, &sig(&joshua(), &t), &want_of(&e), T0 + 10).unwrap();
    assert_eq!(ok.envelope, e);
    assert_eq!(ok.role, Role::Joshua);
    assert_eq!(ok.fingerprint, fp(&joshua()));
    assert_eq!(ok.flags, 0x21);
    assert_eq!(ok.counter, 3);
    assert_eq!(ok.code_phrase, e.code_phrase());
    // The judge's want, computed from git, is exactly this envelope's.
    assert_eq!(want_for_guard(&computed(false)), want_of(&e));
}

#[test]
fn every_refusal() {
    let e = guard_env(T0, N1);
    let t = e.to_canonical();
    let want = want_of(&e);
    let good = sig(&joshua(), &t);
    let id = |r: Result<flynn::approval::verify::Approved, Refusal>| r.unwrap_err().id();
    // 1. bytes
    assert_eq!(
        verify(b"\xff\xfe", &good, &pinned(), &want, T0, &never).unwrap_err(),
        Refusal::NotUtf8
    );
    assert_eq!(id(run(&format!("{t}\n"), &good, &want, T0)), "malformed");
    // 2. signature, namespace, pinned key
    assert_eq!(
        id(run(&t, "not a signature", &want, T0)),
        "signature-format"
    );
    let r = run(
        &t,
        &joshua().sign(t.as_bytes(), "grid-guard", 0x21, 1),
        &want,
        T0,
    );
    assert_eq!(r.unwrap_err(), Refusal::Namespace("grid-guard".into()));
    let r = run(&t, &sig(&stranger(), &t), &want, T0);
    assert_eq!(r.unwrap_err(), Refusal::UnknownKey(fp(&stranger())));
    // 3. who names exactly the key and its pinned role; role limits.
    let mut other = e.clone();
    other.who.signer = fp(&recovery());
    let ot = other.to_canonical();
    assert_eq!(
        run(&ot, &sig(&joshua(), &ot), &want, T0).unwrap_err(),
        Refusal::SignerMismatch {
            envelope: fp(&recovery()),
            key: fp(&joshua())
        }
    );
    let mut other = e.clone();
    other.who.role = Role::Recovery;
    let ot = other.to_canonical();
    assert_eq!(
        run(&ot, &sig(&joshua(), &ot), &want, T0).unwrap_err(),
        Refusal::RoleMismatch {
            envelope: Role::Recovery,
            pinned: Role::Joshua
        }
    );
    // The recovery key may sign only rotate: a guard envelope it signs is refused.
    let mut other = e.clone();
    other.who = Who {
        signer: fp(&recovery()),
        role: Role::Recovery,
    };
    let ot = other.to_canonical();
    assert_eq!(
        run(&ot, &sig(&recovery(), &ot), &want, T0).unwrap_err(),
        Refusal::RoleLimit {
            role: Role::Recovery,
            kind: Kind::Guard
        }
    );
    // The reviewer key may sign only merge-request.
    other.who = Who {
        signer: fp(&reviewer()),
        role: Role::Reviewer,
    };
    let ot = other.to_canonical();
    assert_eq!(
        id(run(
            &ot,
            &reviewer().sign(ot.as_bytes(), NAMESPACE, 0, 0),
            &want,
            T0
        )),
        "role-limit"
    );
    // 4. signature over other bytes; UP missing on a Secure Enclave key.
    let t2 = guard_env(T0, N2).to_canonical();
    assert_eq!(
        id(run(&t, &sig(&joshua(), &t2), &want, T0)),
        "bad-signature"
    );
    let no_up = joshua().sign(t.as_bytes(), NAMESPACE, 0x04, 1);
    assert_eq!(run(&t, &no_up, &want, T0).unwrap_err(), Refusal::UpRequired);
    // 5. binding
    let mut w = want.clone();
    w.kind = Kind::Miracle;
    assert_eq!(
        run(&t, &good, &w, T0).unwrap_err(),
        Refusal::KindMismatch {
            envelope: Kind::Guard,
            want: Kind::Miracle
        }
    );
    let mut w = want.clone();
    w.scope = "arcade".into();
    assert_eq!(run(&t, &good, &w, T0).unwrap_err(), Refusal::ScopeMismatch);
    let mut w = want.clone();
    w.policy.insert(
        "protected-paths".into(),
        format!("sha256:{}", "9".repeat(64)),
    );
    assert_eq!(run(&t, &good, &w, T0).unwrap_err(), Refusal::PolicyMismatch);
    let mut w = want.clone();
    w.policy
        .insert("rules".into(), format!("sha256:{}", "9".repeat(64)));
    assert_eq!(run(&t, &good, &w, T0).unwrap_err(), Refusal::PolicyMismatch);
    let mut w = want.clone();
    w.what = What::change(BASE, BASE, computed(false).files, Kind::Guard);
    assert_eq!(run(&t, &good, &w, T0).unwrap_err(), Refusal::WhatMismatch);
    let w = want_for_guard(&computed(true));
    assert_eq!(
        run(&t, &good, &w, T0).unwrap_err(),
        Refusal::WeakeningMismatch
    );
    let mut w = want.clone();
    w.weakening = None;
    assert!(run(&t, &good, &w, T0).is_ok());
    // 6. time
    assert_eq!(
        id(run(&t, &good, &want, T0 - MAX_SKEW - 1)),
        "created-in-future"
    );
    assert!(run(&t, &good, &want, T0 - MAX_SKEW).is_ok());
    assert_eq!(id(run(&t, &good, &want, T0 + 3600)), "expired");
    assert!(run(&t, &good, &want, T0 + 3599).is_ok());
    // 7. nonce
    let r = verify(t.as_bytes(), &good, &pinned(), &want, T0, &|n| n == N1);
    assert_eq!(r.unwrap_err(), Refusal::NonceReused);
    let r = verify(t.as_bytes(), &good, &pinned(), &want, T0, &|n| n == N2);
    assert!(r.is_ok());
}

#[test]
fn merge_request_envelopes() {
    let e = Envelope::new(merge_draft(&fp(&builder())), T0, 600, N1.into()).unwrap();
    let t = e.to_canonical();
    // Reviewer keys are plain ecdsa: no flags, no UP needed.
    let s = reviewer().sign(t.as_bytes(), NAMESPACE, 0, 0);
    let ok = run(&t, &s, &want_of(&e), T0).unwrap();
    assert_eq!((ok.role, ok.flags, ok.counter), (Role::Reviewer, 0, 0));
    // D-048: a builder can't request a merge of its own work.
    let own = Envelope::new(merge_draft(&fp(&reviewer())), T0, 600, N1.into()).unwrap();
    let ot = own.to_canonical();
    let s = reviewer().sign(ot.as_bytes(), NAMESPACE, 0, 0);
    assert_eq!(
        run(&ot, &s, &want_of(&own), T0).unwrap_err(),
        Refusal::AuthorIsSigner
    );
    // The FLYNN KEY cannot sign a merge request (reviewer only).
    let mut j = e.clone();
    j.who = Who {
        signer: fp(&joshua()),
        role: Role::Joshua,
    };
    let jt = j.to_canonical();
    assert_eq!(
        id_of(run(&jt, &sig(&joshua(), &jt), &want_of(&j), T0)),
        "role-limit"
    );
}

fn id_of(r: Result<flynn::approval::verify::Approved, Refusal>) -> &'static str {
    r.unwrap_err().id()
}

/// D-043/D-044: the recovery key may only rotate, and a rotate waits 24 h.
#[test]
fn rotate_needs_the_24h_hold() {
    let e = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    let t = e.to_canonical();
    let s = sig(&recovery(), &t);
    let w = want_of(&e);
    assert_eq!(run(&t, &s, &w, T0).unwrap_err(), Refusal::NotYetValid);
    assert_eq!(
        run(&t, &s, &w, T0 + ROTATE_HOLD - 1).unwrap_err(),
        Refusal::NotYetValid
    );
    let ok = run(&t, &s, &w, T0 + ROTATE_HOLD).unwrap();
    assert_eq!(ok.role, Role::Recovery);
    assert_eq!(id_of(run(&t, &s, &w, T0 + 2 * 86_400)), "expired");
    // The FLYNN KEY may rotate too, with the same hold.
    let e = Envelope::new(
        rotate_draft(Role::Joshua, &joshua()),
        T0,
        2 * 86_400,
        N2.into(),
    )
    .unwrap();
    let t = e.to_canonical();
    let s = sig(&joshua(), &t);
    assert_eq!(id_of(run(&t, &s, &want_of(&e), T0 + 60)), "not-yet-valid");
    assert!(run(&t, &s, &want_of(&e), T0 + ROTATE_HOLD).is_ok());
    // A rotate that tries to skip the hold does not even parse.
    let mut short = e.clone();
    short.not_before = Some(flynn::util::format_utc(T0 + 60));
    let st = short.to_canonical();
    assert_eq!(
        id_of(run(&st, &sig(&joshua(), &st), &want_of(&short), T0 + 120)),
        "malformed"
    );
    // The recovery key needs UP like the FLYNN KEY.
    let e = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    let t = e.to_canonical();
    let s = recovery().sign(t.as_bytes(), NAMESPACE, 0x00, 1);
    assert_eq!(
        run(&t, &s, &want_of(&e), T0 + ROTATE_HOLD).unwrap_err(),
        Refusal::UpRequired
    );
}

/// R7 (review-final F5): the D-044 hold does not trust `created`. A stolen
/// recovery key signs a rotate backdated by a day; it is first seen now.
#[test]
fn a_backdated_rotate_does_not_skip_the_hold() {
    let now = T0 + 10 * 86_400;
    let created = now - ROTATE_HOLD - 60;
    let e = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        created,
        7 * 86_400,
        N1.into(),
    )
    .unwrap();
    assert_eq!(e.not_before_unix(), now - 60, "the review's PoC envelope");
    let t = e.to_canonical();
    let s = sig(&recovery(), &t);
    let mut w = want_of(&e);
    // Before: valid at once (created was the only clock).
    w.first_seen = Some(now);
    assert_eq!(
        run(&t, &s, &w, now).unwrap_err(),
        Refusal::NotCreatedWhenSeen
    );
    assert_eq!(
        run(&t, &s, &w, now + ROTATE_HOLD).unwrap_err(),
        Refusal::NotCreatedWhenSeen
    );
    w.first_seen = None;
    assert_eq!(run(&t, &s, &w, now).unwrap_err(), Refusal::FirstSeenMissing);
    // An honest rotate posted a few minutes after it was made: held for
    // 24 h from when it was first seen, not from `created`.
    let seen = T0 + FIRST_SEEN_SKEW - 1;
    let e = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N2.into(),
    )
    .unwrap();
    let t = e.to_canonical();
    let s = sig(&recovery(), &t);
    let mut w = want_of(&e);
    w.first_seen = Some(seen);
    assert_eq!(
        run(&t, &s, &w, T0 + ROTATE_HOLD).unwrap_err(),
        Refusal::NotYetValid
    );
    assert_eq!(
        run(&t, &s, &w, seen + ROTATE_HOLD - 1).unwrap_err(),
        Refusal::NotYetValid
    );
    assert!(run(&t, &s, &w, seen + ROTATE_HOLD).is_ok());
    // Judge round 1 (mutants): `created` may lie up to MAX_SKEW after the
    // first-seen time, not one second more.
    let c = e.created_unix();
    let late = c + ROTATE_HOLD + 3600;
    assert_eq!(check_time(&e, late, Some(c - MAX_SKEW)), Ok(()));
    assert_eq!(
        check_time(&e, late, Some(c - MAX_SKEW - 1)),
        Err(Refusal::NotCreatedWhenSeen)
    );
    // Other kinds do not need a first-seen time.
    let e = Envelope::new(merge_draft(&fp(&builder())), T0, 3600, N1.into()).unwrap();
    let t = e.to_canonical();
    let mut w = want_of(&e);
    w.first_seen = None;
    assert!(
        run(
            &t,
            &reviewer().sign(t.as_bytes(), NAMESPACE, 0, 1),
            &w,
            T0 + 1
        )
        .is_ok()
    );
}

#[test]
fn refusal_ids_are_distinct_and_messages_say_why() {
    let all = [
        (Refusal::NotUtf8, "not UTF-8"),
        (Refusal::Malformed("m".into()), "envelope refused: m"),
        (Refusal::Signature("s".into()), "does not parse: s"),
        (
            Refusal::Namespace("ns".into()),
            "namespace is \"ns\", want \"grid-approval\"",
        ),
        (
            Refusal::UnknownKey("SHA256:k".into()),
            "SHA256:k is not a pinned key",
        ),
        (
            Refusal::SignerMismatch {
                envelope: "A".into(),
                key: "B".into(),
            },
            "who.signer is A, but the signature was made by B",
        ),
        (
            Refusal::RoleMismatch {
                envelope: Role::Recovery,
                pinned: Role::Joshua,
            },
            "who.role is recovery, but the key is pinned as joshua",
        ),
        (
            Refusal::RoleLimit {
                role: Role::Reviewer,
                kind: Kind::Guard,
            },
            "role reviewer may not sign kind guard",
        ),
        (Refusal::BadSignature("b".into()), "signature: b"),
        (Refusal::UpRequired, "UP (user present)"),
        (
            Refusal::KindMismatch {
                envelope: Kind::Guard,
                want: Kind::Rotate,
            },
            "kind is guard, want rotate",
        ),
        (Refusal::ScopeMismatch, "scope differs"),
        (Refusal::PolicyMismatch, "policy (which rules) differs"),
        (Refusal::WhatMismatch, "what differs"),
        (Refusal::WeakeningMismatch, "weakening differs"),
        (Refusal::AuthorIsSigner, "its own author (D-048)"),
        (Refusal::Future, "created in the future"),
        (Refusal::Expired, "expired"),
        (Refusal::NotYetValid, "not valid yet (not_before, D-044)"),
        (Refusal::NonceReused, "nonce already used"),
        (Refusal::FirstSeenMissing, "first seen"),
        (Refusal::NotCreatedWhenSeen, "backdated rotate"),
    ];
    let ids: std::collections::BTreeSet<&str> = all.iter().map(|(r, _)| r.id()).collect();
    assert_eq!(ids.len(), all.len());
    for (r, msg) in &all {
        assert!(r.to_string().contains(msg), "{r:?}: {r}");
    }
    let want_ids = [
        "not-utf8",
        "malformed",
        "signature-format",
        "namespace",
        "unknown-key",
        "signer-mismatch",
        "role-mismatch",
        "role-limit",
        "bad-signature",
        "up-required",
        "kind-mismatch",
        "scope-mismatch",
        "policy-mismatch",
        "what-mismatch",
        "weakening-mismatch",
        "author-is-signer",
        "created-in-future",
        "expired",
        "not-yet-valid",
        "nonce-reused",
        "first-seen-missing",
        "created-not-when-seen",
    ];
    let got: Vec<&str> = all.iter().map(|(r, _)| r.id()).collect();
    assert_eq!(got, want_ids);
    // Control characters in reflected text are escaped.
    let r = Refusal::Malformed("a\u{1b}[2Jb".into());
    assert!(!r.to_string().contains('\u{1b}'), "{r}");
}

// ---------------------------------------------------------------- guard cards

#[test]
fn legacy_manifest_maps_onto_the_envelope_and_back() {
    let c = computed(true);
    let m = Manifest::new(c.clone(), T0, 72 * 3600, N1.into()).unwrap();
    let e = from_manifest(&m, &fp(&joshua())).unwrap();
    assert_eq!(e.kind, Kind::Guard);
    assert_eq!(e.what.base.as_deref(), Some(BASE));
    assert_eq!(e.what.head.as_deref(), Some(HEAD));
    assert_eq!(e.what.files.as_ref(), Some(&c.files));
    assert_eq!(e.policy["protected-paths"], c.policy);
    assert_eq!(
        (e.created.as_str(), e.expires.as_str(), e.nonce.as_str()),
        (m.created.as_str(), m.expires.as_str(), m.nonce.as_str())
    );
    assert_eq!(e.weakening.reasons, c.weakening_reasons);
    assert!(e.weakening.flag);
    assert_eq!(e.scope, SOFTWARE_SCOPE);
    assert_eq!(e.who.role, Role::Joshua);
    assert_eq!(to_manifest(&e).unwrap(), m);
    // A trust-root change maps to kind miracle and back.
    let mut mc = computed(true);
    mc.approval = Approval::Miracle;
    mc.files = vec![file("locks/allowed_signers", 'a')];
    let mm = Manifest::new(mc, T0, 3600, N1.into()).unwrap();
    let me = from_manifest(&mm, &fp(&joshua())).unwrap();
    assert_eq!((me.kind, me.door), (Kind::Miracle, Door::OneWay));
    assert_eq!(to_manifest(&me).unwrap(), mm);
    // Other kinds have no card view.
    let r = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    assert!(to_manifest(&r).is_none());
    let mut np = e.clone();
    np.policy.clear();
    assert!(to_manifest(&np).is_none());
    assert_eq!(acard::kind_of(Approval::Guard), Kind::Guard);
    assert_eq!(acard::kind_of(Approval::Miracle), Kind::Miracle);
}

#[test]
fn approval_text_for_both_formats() {
    let c = computed(false);
    let (t, m, ns) = approval_text(c.clone(), None, T0, 3600, N1.into()).unwrap();
    assert_eq!(ns, "grid-guard");
    assert_eq!(Manifest::parse(&t).unwrap(), m);
    let (t, m, ns) = approval_text(c.clone(), Some(&fp(&joshua())), T0, 3600, N1.into()).unwrap();
    assert_eq!(ns, NAMESPACE);
    let e = Envelope::parse(&t).unwrap();
    assert_eq!(to_manifest(&e).unwrap(), m);
    assert_eq!(e, guard_env(T0, N1));
    assert!(approval_text(c.clone(), Some("nope"), T0, 3600, N1.into()).is_err());
    assert!(approval_text(c, None, T0, 0, N1.into()).is_err());
}

#[test]
fn envelope_comment_fences() {
    let e = guard_env(T0, N1);
    let t = e.to_canonical();
    let s = sig(&joshua(), &t);
    let body = render_comment(&t, &s);
    assert!(body.starts_with(&format!("{ENVELOPE_FENCE}\n{{")));
    assert!(body.contains(&format!("\n```\n\n{SIG_FENCE}\n-----BEGIN")));
    assert_eq!(parse_comment(&body).unwrap(), (t.clone(), s.clone()));
    assert_eq!(parse_comment(&body.replace('\n', "\r\n")).unwrap(), (t, s));
    assert!(looks_like_card(&body) && looks_like_card(&body.replace('\n', "\r\n")));
    assert!(!flynn::comment::looks_like_card(&body));
    let legacy = flynn::comment::render("{}\n", "SIG\n");
    assert!(!looks_like_card(&legacy));
    assert!(!looks_like_card("see ```grid-approval-signature only"));
    assert!(!looks_like_card("text ```grid-approval inline"));
    assert!(parse_comment(&legacy).is_err());
    assert!(parse_comment(&format!("hi\n{body}")).is_err());
    assert!(parse_comment(&format!("{body}\nthanks")).is_err());
}

fn card_body(e: &Envelope, k: &TestKey) -> String {
    let t = e.to_canonical();
    render_comment(&t, &sig(k, &t))
}

#[test]
fn the_judge_accepts_both_formats_with_the_same_outcome() {
    let c = computed(false);
    let pin = fp(&joshua());
    // Envelope card.
    let e = guard_env(T0, N1);
    let a =
        check_envelope_card(&card_body(&e, &joshua()), &allowed(), &pin, &c, T0, &never).unwrap();
    assert_eq!(
        a,
        AcceptedCard {
            format: "grid-approval/1",
            approval: Approval::Guard,
            weakening: false,
            files: 2,
            nonce: N1.into(),
            created_unix: T0,
            signer: format!("joshua {pin}"),
            code_phrase: e.code_phrase(),
        }
    );
    // Legacy card for the same change.
    let m = Manifest::new(c.clone(), T0, 3600, N2.into()).unwrap();
    let mt = m.to_canonical();
    let body = flynn::comment::render(&mt, &joshua().sign(mt.as_bytes(), "grid-guard", 0x21, 1));
    let l = check_legacy_card(&body, &allowed(), &pin, &c, T0).unwrap();
    assert_eq!(
        l,
        AcceptedCard {
            format: "flynn-guard/1",
            approval: Approval::Guard,
            weakening: false,
            files: 2,
            nonce: N2.into(),
            created_unix: T0,
            signer: format!("joshua {pin}"),
            code_phrase: code_phrase(mt.as_bytes()),
        }
    );
    // Failures carry the reason (and for envelopes the stable id).
    let e1 = check_envelope_card(&card_body(&e, &joshua()), &allowed(), &pin, &c, T0, &|_| {
        true
    })
    .unwrap_err();
    assert_eq!(
        e1,
        vec!["grid-approval/1 [nonce-reused]: nonce already used".to_string()]
    );
    let e2 = check_envelope_card("```grid-approval\n{}\n", &allowed(), &pin, &c, T0, &never)
        .unwrap_err();
    assert!(e2[0].contains("unterminated"), "{e2:?}");
    let legacy_only = AllowedSigners::parse(&format!(
        "flynn namespaces=\"grid-guard,grid-miracle\" {}\n",
        joshua().pub_line("")
    ))
    .unwrap();
    let e3 = check_envelope_card(
        &card_body(&e, &joshua()),
        &legacy_only,
        &pin,
        &c,
        T0,
        &never,
    )
    .unwrap_err();
    assert!(e3[0].contains("exactly one joshua key"), "{e3:?}");
    // The other change: what differs.
    let e4 = check_envelope_card(
        &card_body(&e, &joshua()),
        &allowed(),
        &pin,
        &computed(true),
        T0,
        &never,
    )
    .unwrap_err();
    assert!(
        e4[0].contains("[weakening-mismatch]") || e4[0].contains("[what-mismatch]"),
        "{e4:?}"
    );
    let e5 = check_legacy_card("no card", &allowed(), &pin, &c, T0).unwrap_err();
    assert!(
        e5[0].contains("expected a ```flynn-manifest block"),
        "{e5:?}"
    );
    let e6 = check_legacy_card(&body, &allowed(), &pin, &c, T0 + 3600).unwrap_err();
    assert!(e6.join(" ").contains("expired"), "{e6:?}");
}

// ---------------------------------------------------------------- card display

#[test]
fn the_card_shows_the_code_phrase_before_the_verdict() {
    let dir = tempdir("approval-card");
    git(&dir, &["init", "-q"]);
    let w = |p: &str, s: &str| {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, s).unwrap();
    };
    w("locks/protected-paths.txt", "locks/\n");
    w("locks/actions.lock", "a@1 v1\n");
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let base = git(&dir, &["rev-parse", "HEAD"]);
    w("locks/actions.lock", "a@1 v1\nb@1 v1\n");
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "head"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    let g = flynn::git::Git::work_tree(dir.to_str().unwrap());
    let c = flynn::manifest::compute(&g, &base, &head).unwrap();
    let (t, m, _) = approval_text(c, Some(&fp(&joshua())), T0, 3600, N1.into()).unwrap();
    let p = code_phrase(t.as_bytes());
    let card = flynn::card::render_with(&m, &g, Some(7), Some(&p));
    let at = card
        .find(&format!("  code phrase  {p}\n"))
        .expect("phrase line");
    assert!(
        card[at..].contains("(D-045: approve on the phone only if guard-approve shows the same)")
    );
    assert!(at > card.find("SUMMARY").unwrap());
    assert!(card.trim_end().ends_with(flynn::card::VERDICT_OK), "{card}");
    let plain = flynn::card::render(&m, &g, Some(7));
    assert!(!plain.contains("code phrase"));
    assert_eq!(plain, flynn::card::render_with(&m, &g, Some(7), None));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- enrolment

#[test]
fn recovery_enrolment_text_and_line() {
    let s = enrolment_steps();
    assert!(s.starts_with("RECOVERY KEY ENROLMENT (D-043)"));
    assert!(s.contains(&format!(
        "sc_auth create-ctk-identity -l {RECOVERY_LABEL} -k p-256-ne -t bio"
    )));
    assert!(s.contains("-w /usr/lib/ssh-keychain.dylib -K -N"));
    assert!(s.contains("flynn recovery-enrolment --pub grid-recovery-key.pub"));
    assert!(s.contains("namespace grid-approval only, role `recovery`"));
    assert!(s.ends_with("guard card.\n"));
    // No host, address or account in the public text.
    assert!(!s.contains('@') && !s.contains(".local") && !s.contains("192."));
    let (line, f) = recovery_line(&recovery().pub_line("some comment")).unwrap();
    assert_eq!(
        line,
        format!(
            "recovery namespaces=\"grid-approval\" {}",
            key_line(&recovery())
        )
    );
    assert_eq!(f, fp(&recovery()));
    let parsed = AllowedSigners::parse(&line).unwrap();
    assert_eq!(parsed.signers[0].principals, "recovery");
    let e = recovery_line(&reviewer().pub_line("")).unwrap_err();
    assert!(e.contains("plain ecdsa"), "{e}");
    assert!(recovery_line("ssh-ed25519 AAAA").is_err());
}

#[test]
fn rotate_phone_notice() {
    let e = Envelope::new(
        rotate_draft(Role::Recovery, &recovery()),
        T0,
        2 * 86_400,
        N1.into(),
    )
    .unwrap();
    let n = rotate_notice(&e).unwrap();
    assert!(n.contains(&format!(
        "requested by the recovery key {}",
        fp(&recovery())
    )));
    assert!(n.contains(&format!(
        "It replaces {} with {}.",
        fp(&joshua()),
        fp(&stranger())
    )));
    assert!(n.contains("no earlier than 2026-12-02T10:00:00Z (24 h hold, D-044)"));
    assert!(n.contains(&format!("Code phrase: {}.", e.code_phrase())));
    assert!(
        rotate_notice(&guard_env(T0, N1))
            .unwrap_err()
            .contains("not a rotate")
    );
}

// ---------------------------------------------------------------- properties
//
// Property tests in place of Kani harnesses (Kani is not used in this repo
// yet, see MIGRATION.md): a fixed-seed xorshift generator, so a failure is
// reproducible.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn hex(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| char::from(b"0123456789abcdef"[self.below(16) as usize]))
            .collect()
    }
}

fn random_envelope(r: &mut Rng) -> Envelope {
    let created = T0 + r.below(10 * 365 * 86_400) as i64;
    let nonce = r.hex(32);
    match r.below(3) {
        0 => {
            let n = 1 + r.below(4) as usize;
            let mut paths: Vec<String> = (0..n).map(|i| format!("p{i}/{}", r.hex(6))).collect();
            paths.sort();
            let files = paths
                .into_iter()
                .map(|p| FileEntry {
                    path: p,
                    mode: "100644".into(),
                    new: format!("sha256:{}", r.hex(64)),
                })
                .collect();
            let weakening = r.below(2) == 0;
            let c = Computed {
                base: r.hex(40),
                head: r.hex(40),
                approval: if r.below(2) == 0 {
                    Approval::Guard
                } else {
                    Approval::Miracle
                },
                policy: format!("sha256:{}", r.hex(64)),
                weakening,
                weakening_reasons: if weakening { vec![r.hex(8)] } else { vec![] },
                files,
            };
            let ttl = 1 + r.below(MAX_TTL as u64) as i64;
            Envelope::new(guard_draft(&c, &fp(&joshua())), created, ttl, nonce).unwrap()
        }
        1 => {
            let ttl = 1 + r.below(MAX_TTL as u64) as i64;
            let d = Draft {
                what: What::merge_request(
                    SOFTWARE_SCOPE,
                    1 + r.below(9999),
                    &r.hex(40),
                    &fp(&builder()),
                ),
                ..merge_draft(&fp(&builder()))
            };
            Envelope::new(d, created, ttl, nonce).unwrap()
        }
        _ => {
            let ttl = ROTATE_HOLD + 1 + r.below((MAX_TTL - ROTATE_HOLD - 1) as u64) as i64;
            Envelope::new(
                rotate_draft(Role::Recovery, &recovery()),
                created,
                ttl,
                nonce,
            )
            .unwrap()
        }
    }
}

/// parse(render(e)) == e, and the phrase is a function of the bytes.
#[test]
fn prop_canonical_round_trip() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..300 {
        let e = random_envelope(&mut r);
        let t = e.to_canonical();
        assert_eq!(Envelope::parse(&t).unwrap(), e, "{t}");
        assert_eq!(e.code_phrase(), code_phrase(t.as_bytes()));
        assert_eq!(e.what.digest, e.what.compute_digest(e.kind));
    }
}

/// No single-byte change of a canonical text parses as the same envelope:
/// either it is refused, or it is a different envelope whose own canonical
/// text is exactly the changed bytes.
#[test]
fn prop_non_canonical_bytes_never_pass_as_the_original() {
    let mut r = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..40 {
        let e = random_envelope(&mut r);
        let t = e.to_canonical().into_bytes();
        for _ in 0..60 {
            let mut b = t.clone();
            let i = r.below(b.len() as u64) as usize;
            match r.below(3) {
                0 => b[i] = b" \n\"{}[],:0aZ\\\t"[r.below(14) as usize],
                1 => {
                    b.remove(i);
                }
                _ => b.insert(i, b" \n,0"[r.below(4) as usize]),
            }
            if b == t {
                continue;
            }
            let Ok(s) = String::from_utf8(b) else {
                continue;
            };
            if let Ok(e2) = Envelope::parse(&s) {
                assert_ne!(e2, e);
                assert_eq!(e2.to_canonical(), s);
            }
        }
    }
}

/// The time checks equal their specification over random inputs and at
/// every boundary.
#[test]
fn prop_time_boundaries() {
    let mut r = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..200 {
        let e = random_envelope(&mut r);
        let (c, x, nb) = (e.created_unix(), e.expires_unix(), e.not_before_unix());
        let mut nows: Vec<i64> = vec![
            c - MAX_SKEW - 1,
            c - MAX_SKEW,
            c,
            nb - 1,
            nb,
            x - 1,
            x,
            x + 1,
        ];
        nows.push(c - MAX_SKEW + r.below((x - c + 2 * MAX_SKEW) as u64) as i64);
        for now in nows {
            // First seen when made (the honest flow).
            let want = if c > now + MAX_SKEW {
                Err(Refusal::Future)
            } else if now >= x {
                Err(Refusal::Expired)
            } else if e.kind == Kind::Rotate && (now < nb || now < c + ROTATE_HOLD) {
                Err(Refusal::NotYetValid)
            } else {
                Ok(())
            };
            assert_eq!(
                check_time(&e, now, Some(c)),
                want,
                "{} now={now}",
                e.kind.as_str()
            );
            // Review-final F5: a rotate is held from the first-seen time,
            // whatever `created` says, and needs one.
            if e.kind == Kind::Rotate && want.is_ok() {
                assert_eq!(check_time(&e, now, None), Err(Refusal::FirstSeenMissing));
                let late = c + FIRST_SEEN_SKEW;
                let w = if now < late + ROTATE_HOLD {
                    Err(Refusal::NotYetValid)
                } else {
                    Ok(())
                };
                assert_eq!(check_time(&e, now, Some(late)), w, "now={now}");
                assert_eq!(
                    check_time(&e, now, Some(late + 1)),
                    Err(Refusal::NotCreatedWhenSeen)
                );
            }
        }
    }
}

/// Role limits, over every role and kind, through the verifier.
#[test]
fn prop_role_limits() {
    for kind in [
        Kind::Guard,
        Kind::Miracle,
        Kind::Answer,
        Kind::Override,
        Kind::Install,
        Kind::Rotate,
        Kind::Redact,
        Kind::MergeRequest,
    ] {
        for (role, key) in [
            (Role::Joshua, joshua()),
            (Role::Recovery, recovery()),
            (Role::Reviewer, reviewer()),
        ] {
            let allowed = match kind {
                Kind::Rotate => role != Role::Reviewer,
                Kind::MergeRequest => role == Role::Reviewer,
                _ => role == Role::Joshua,
            };
            assert_eq!(kind.allowed_roles().contains(&role), allowed);
            let Some(_) = kind.what_fields() else {
                continue;
            };
            let mut d = match kind {
                Kind::Rotate => rotate_draft(role, &key),
                Kind::MergeRequest => merge_draft(&fp(&builder())),
                Kind::Answer => answer_draft(vec![answer("Q-1", 'a', "yes")], vec![]),
                _ => {
                    let mut c = computed(false);
                    if kind == Kind::Miracle {
                        c.approval = Approval::Miracle;
                    }
                    guard_draft(&c, &fp(&key))
                }
            };
            d.who = Who {
                signer: fp(&key),
                role,
            };
            let e = Envelope::new(d, T0, 2 * 86_400, N1.into()).unwrap();
            let t = e.to_canonical();
            let s = key.sign(t.as_bytes(), NAMESPACE, if key.sk { 0x21 } else { 0 }, 1);
            let res = run(&t, &s, &want_of(&e), T0 + ROTATE_HOLD);
            match res {
                Ok(_) => assert!(allowed, "{} signed {}", role.as_str(), kind.as_str()),
                Err(Refusal::RoleLimit { .. }) => assert!(!allowed),
                Err(other) => panic!("{} {}: {other}", role.as_str(), kind.as_str()),
            }
        }
    }
}

/// The 33-bit split equals a bit-by-bit reading of the hash.
#[test]
fn prop_phrase_bits() {
    use sha2::{Digest, Sha256};
    let mut r = Rng(42);
    for n in 0..500 {
        let msg: Vec<u8> = (0..n % 97).map(|_| r.below(256) as u8).collect();
        let mut h = Sha256::new();
        h.update(b"grid-approval/code");
        h.update(&msg);
        let d = h.finalize();
        let bit = |i: usize| ((d[i / 8] >> (7 - i % 8)) & 1) as usize;
        let want: Vec<usize> = (0..3)
            .map(|w| (0..11).fold(0, |acc, j| (acc << 1) | bit(w * 11 + j)))
            .collect();
        assert_eq!(indexes(&msg).to_vec(), want);
        let p = code_phrase(&msg);
        assert_eq!(p.split(' ').count(), 3);
        assert!(!p.contains('?'));
    }
}

// ---------------------------------------------------------------- CLI

fn flynn(args: &[&str], dir: &std::path::Path) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_flynn"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn cli_phrase_comment_verify_for_envelopes() {
    let d = tempdir("approval-cli");
    let e = guard_env(T0, N1);
    let t = e.to_canonical();
    std::fs::write(d.join("env.json"), &t).unwrap();
    std::fs::write(d.join("env.json.sig"), sig(&joshua(), &t)).unwrap();
    std::fs::write(d.join("allowed"), allowed_text()).unwrap();
    let m = Manifest::new(computed(false), T0, 3600, N2.into()).unwrap();
    let mt = m.to_canonical();
    std::fs::write(d.join("m.json"), &mt).unwrap();
    std::fs::write(
        d.join("m.json.sig"),
        joshua().sign(mt.as_bytes(), "grid-guard", 0x21, 1),
    )
    .unwrap();
    std::fs::write(d.join("junk"), "hello\n").unwrap();
    // phrase
    assert_eq!(
        flynn(&["phrase", "env.json"], &d),
        (0, format!("{}\n", e.code_phrase()), String::new())
    );
    let (c, out, _) = flynn(&["phrase", "m.json"], &d);
    assert_eq!((c, out), (0, format!("{}\n", code_phrase(mt.as_bytes()))));
    let (c, _, err) = flynn(&["phrase", "junk"], &d);
    assert_eq!(c, 1);
    assert!(
        err.contains("neither a grid-approval/1 envelope nor a guard manifest"),
        "{err}"
    );
    assert_eq!(flynn(&["phrase"], &d).0, 2);
    // comment: envelope fences for an envelope, the old ones for a manifest.
    let (c, out, _) = flynn(&["comment", "env.json", "env.json.sig"], &d);
    assert_eq!(c, 0);
    assert_eq!(out, render_comment(&t, &sig(&joshua(), &t)));
    let (c, out, _) = flynn(&["comment", "m.json", "m.json.sig"], &d);
    assert_eq!(c, 0);
    assert!(out.starts_with("```flynn-manifest\n"), "{out}");
    assert_eq!(flynn(&["comment", "junk", "m.json.sig"], &d).0, 1);
    // verify: the envelope in namespace grid-approval, with its phrase.
    let (c, out, err) = flynn(
        &[
            "verify",
            "--allowed-signers",
            "allowed",
            "env.json",
            "env.json.sig",
        ],
        &d,
    );
    assert_eq!(c, 0, "{err}");
    assert!(out.contains("good signature by joshua"), "{out}");
    assert!(
        out.contains(&format!(
            "grid-approval/1 envelope: kind guard, role joshua, expires 2026-12-01T11:00:00Z\n  code phrase: {}",
            e.code_phrase()
        )),
        "{out}"
    );
    let (c, out, _) = flynn(
        &[
            "verify",
            "--allowed-signers",
            "allowed",
            "m.json",
            "m.json.sig",
        ],
        &d,
    );
    assert_eq!(c, 0);
    assert!(
        out.contains("good signature by joshua") && !out.contains("envelope"),
        "{out}"
    );
    // A legacy signature over the envelope bytes is in the wrong namespace.
    std::fs::write(
        d.join("bad.sig"),
        joshua().sign(t.as_bytes(), "grid-guard", 0x21, 1),
    )
    .unwrap();
    let (c, _, err) = flynn(
        &[
            "verify",
            "--allowed-signers",
            "allowed",
            "env.json",
            "bad.sig",
        ],
        &d,
    );
    assert_eq!(c, 1);
    assert!(err.contains("want \"grid-approval\""), "{err}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn cli_recovery_enrolment_and_approve_format() {
    let d = tempdir("approval-cli2");
    let (c, out, _) = flynn(&["recovery-enrolment"], &d);
    assert_eq!((c, out), (0, enrolment_steps()));
    std::fs::write(d.join("r.pub"), recovery().pub_line("second mac")).unwrap();
    std::fs::write(d.join("v.pub"), reviewer().pub_line("")).unwrap();
    let (c, out, _) = flynn(&["recovery-enrolment", "--pub", "r.pub"], &d);
    assert_eq!(c, 0);
    assert_eq!(
        out,
        format!(
            "recovery key fingerprint: {}\nlocks/allowed_signers line (lands only with a FLYNN KEY guard card):\nrecovery namespaces=\"grid-approval\" {}\n",
            fp(&recovery()),
            key_line(&recovery())
        )
    );
    let (c, _, err) = flynn(&["recovery-enrolment", "--pub", "v.pub"], &d);
    assert_eq!(c, 1);
    assert!(err.contains("plain ecdsa"), "{err}");
    assert_eq!(
        flynn(&["recovery-enrolment", "--pub", "missing.pub"], &d).0,
        1
    );
    assert_eq!(flynn(&["recovery-enrolment", "extra"], &d).0, 2);
    // approve --format: the envelope needs --key; unknown formats are usage errors.
    let (c, _, err) = flynn(&["approve", "7", "--format", "grid-approval/1"], &d);
    assert_eq!(c, 2);
    assert!(
        err.contains("--format grid-approval/1 needs --key"),
        "{err}"
    );
    let (c, _, err) = flynn(&["approve", "7", "--format", "flynn-guard/2"], &d);
    assert_eq!(c, 2);
    assert!(
        err.contains("--format must be flynn-guard/1 or grid-approval/1, not \"flynn-guard/2\""),
        "{err}"
    );
    // Accepted formats go on to the remote check (here: a fetch from nowhere).
    let nowhere = d.join("no-such-remote");
    for f in ["flynn-guard/1", "grid-approval/1"] {
        let mut args = vec![
            "approve",
            "7",
            "--format",
            f,
            "--remote",
            nowhere.to_str().unwrap(),
        ];
        if f == "grid-approval/1" {
            args.extend(["--key", "r.pub"]);
        }
        let (c, _, err) = flynn(&args, &d);
        if f == "grid-approval/1" {
            // --key with a non-official remote is refused before any fetch.
            assert_eq!(c, 2, "{err}");
            assert!(err.contains("--key is refused with --remote"), "{err}");
        } else {
            assert_eq!(c, 1, "{err}");
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

// ------------------------------------------------- kind answer (S5, D-166 #1)

const PH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn answer(card: &str, c: char, choice: &str) -> answer::Answer {
    answer::Answer {
        card: card.into(),
        situation: format!("sha256:{}", c.to_string().repeat(64)),
        choice: choice.into(),
        note_sha256: None,
    }
}

fn approvals() -> Vec<String> {
    vec![
        format!("IDEA-TS-0001:reject:1:{PH_A}"),
        format!("REQ-TOWER-0007:accept:2:{PH_B}"),
    ]
}

fn answer_draft(answers: Vec<answer::Answer>, approves: Vec<String>) -> Draft {
    Draft {
        kind: Kind::Answer,
        what: What::answer(answers, approves),
        scope: SOFTWARE_SCOPE.into(),
        who: Who {
            signer: fp(&joshua()),
            role: Role::Joshua,
        },
        policy: BTreeMap::new(),
        weakening: Weakening::default(),
    }
}

/// A round: two answers and two RAM approvals, valid for one hour from T0.
fn answer_env(nonce: &str) -> Envelope {
    let answers = vec![answer("Q-1", 'a', "yes"), answer("Q-2", 'b', "no")];
    Envelope::new(answer_draft(answers, approvals()), T0, 3600, nonce.into()).unwrap()
}

fn ram(text: &str, s: &str, approves: &[String], now: Option<i64>) -> Result<String, Refusal> {
    answer::verify_ram_card(text.as_bytes(), s, &pinned(), approves, now, &never)
        .map(|a| a.code_phrase)
}

#[test]
fn answer_envelope_canonical_round_trip() {
    let e = answer_env(N1);
    let t = e.to_canonical();
    assert_eq!(Envelope::parse(&t).unwrap(), e);
    assert_eq!(Envelope::parse(&t).unwrap().to_canonical(), t);
    // The what block, in its fixed order, then the digest.
    let what = &t[t.find("\"what\"").unwrap()..t.find("\"scope\"").unwrap()];
    let (a, p, d) = (
        what.find("\"answers\"").unwrap(),
        what.find("\"approves\"").unwrap(),
        what.find("\"digest\"").unwrap(),
    );
    assert!(a < p && p < d, "{what}");
    for k in ["\"card\": \"Q-1\"", "\"choice\": \"yes\"", "\"situation\""] {
        assert!(what.contains(k), "{what}");
    }
    assert_eq!(e.door, Door::TwoWay);
    assert!(e.policy.is_empty() && e.not_before.is_none());
    // The digest covers the kind and both lists.
    // Golden: sha256 of the compact subject JSON, computed independently.
    assert_eq!(
        e.what.digest,
        "sha256:c584f312345e5c4c5611b2d4b3e9c2f6af6b514d7d555bfd7e791f40065d5d32"
    );
    let other = What::answer(vec![answer("Q-1", 'a', "yes")], approvals());
    assert_ne!(other.digest, e.what.digest);
    assert_eq!(
        What::answer(e.what.answers.clone().unwrap(), approvals()).digest,
        e.what.digest
    );
}

#[test]
fn answer_envelope_non_canonical_is_refused() {
    let t = answer_env(N1).to_canonical();
    let cases = [
        t.replace("\n}\n", "\n}"),
        t.replace("\n}\n", "\n}\n\n"),
        t.replace("\"choice\": \"yes\"", "\"choice\":  \"yes\""),
        t.replace("\"yes\"", "\"y\\u0065s\""),
        // reordered lists: sorted order is part of the canonical form
        t.replace("Q-1", "Q-3"),
        // an unknown field inside one answer
        t.replace(
            "\"choice\": \"no\"",
            "\"choice\": \"no\",\n        \"why\": \"x\"",
        ),
        // an approval in the wrong shape
        t.replace(":reject:1:", ":reject:01:"),
    ];
    for c in &cases {
        assert_ne!(c, &t);
        assert!(Envelope::parse(c).is_err(), "{c}");
    }
    assert!(
        Envelope::parse(&cases[0])
            .unwrap_err()
            .contains("canonical")
    );
    assert!(
        Envelope::parse(&cases[3])
            .unwrap_err()
            .contains("canonical")
    );
    assert!(
        Envelope::parse(&cases[5])
            .unwrap_err()
            .contains("unknown field")
    );
}

#[test]
fn answer_what_rules() {
    let ok = |a: Vec<answer::Answer>, p: Vec<String>| answer::validate(&a, &p);
    assert_eq!(ok(vec![answer("Q-1", 'a', "yes")], vec![]), Ok(()));
    assert_eq!(ok(vec![], approvals()), Ok(()));
    let err = |a: Vec<answer::Answer>, p: Vec<String>, want: &str| {
        let e = answer::validate(&a, &p).unwrap_err();
        assert!(e.contains(want), "want {want:?}, got {e:?}");
        // The same refusal through the envelope.
        let d = answer_draft(a, p);
        assert!(Envelope::new(d, T0, 60, N1.into()).is_err());
    };
    err(vec![], vec![], "must carry an answer or an approval");
    let many: Vec<answer::Answer> = (0..=answer::ANSWERS_MAX)
        .map(|i| answer(&format!("Q-{i:03}"), 'a', "yes"))
        .collect();
    err(many.clone(), vec![], "at most 64 answers and 256 approvals");
    assert_eq!(ok(many[..answer::ANSWERS_MAX].to_vec(), vec![]), Ok(()));
    let lots: Vec<String> = (0..=answer::APPROVES_MAX)
        .map(|i| format!("REQ-TS-{:04}:accept:1:{PH_A}", i + 1))
        .collect();
    err(vec![], lots.clone(), "at most 64 answers and 256 approvals");
    assert_eq!(ok(vec![], lots[..answer::APPROVES_MAX].to_vec()), Ok(()));
    err(
        vec![answer("Q-2", 'a', "yes"), answer("Q-1", 'a', "yes")],
        vec![],
        "sorted by card with no duplicates",
    );
    err(
        vec![answer("Q-1", 'a', "yes"), answer("Q-1", 'b', "no")],
        vec![],
        "sorted by card with no duplicates",
    );
    err(
        vec![answer("Q 1", 'a', "yes")],
        vec![],
        "bad answer for card",
    );
    err(vec![answer("Q-1", 'a', "")], vec![], "bad answer for card");
    err(
        vec![answer("Q-1", 'a', "yes!")],
        vec![],
        "bad answer for card",
    );
    let mut bad = answer("Q-1", 'a', "yes");
    bad.situation = "sha256:short".into();
    err(vec![bad], vec![], "bad answer for card");
    let mut rev = approvals();
    rev.reverse();
    err(vec![], rev, "sorted with no duplicates");
    let dup = vec![approvals()[0].clone(), approvals()[0].clone()];
    err(vec![], dup, "sorted with no duplicates");
    err(
        vec![],
        vec![format!("REQ-TS-0001:accept:1:{}", "A".repeat(64))],
        "is not ID:op:rev:phash",
    );
}

#[test]
fn ram_approval_and_token_shapes() {
    for good in [
        format!("REQ-TOWER-0007:accept:2:{PH_A}"),
        format!("A:x:1:{PH_A}"),
        format!("{}:{}:{}:{PH_A}", "A".repeat(40), "a".repeat(16), u32::MAX),
    ] {
        assert!(answer::is_ram_approval(&good), "{good}");
    }
    for bad in [
        format!("REQ-TOWER-0007:accept:2:{PH_A}:x"),
        format!("REQ-TOWER-0007:accept:{PH_A}"),
        format!(":accept:2:{PH_A}"),
        format!("{}:accept:2:{PH_A}", "A".repeat(41)),
        format!("req-tower-0007:accept:2:{PH_A}"),
        format!("REQ_TOWER:accept:2:{PH_A}"),
        format!("REQ-TOWER-0007::2:{PH_A}"),
        format!("REQ-TOWER-0007:{}:2:{PH_A}", "a".repeat(17)),
        format!("REQ-TOWER-0007:Accept:2:{PH_A}"),
        format!("REQ-TOWER-0007:accept:0:{PH_A}"),
        format!("REQ-TOWER-0007:accept:02:{PH_A}"),
        format!("REQ-TOWER-0007:accept::{PH_A}"),
        format!("REQ-TOWER-0007:accept:{}:{PH_A}", u64::from(u32::MAX) + 1),
        format!("REQ-TOWER-0007:accept:2x:{PH_A}"),
        "REQ-TOWER-0007:accept:2:abc".to_string(),
    ] {
        assert!(!answer::is_ram_approval(&bad), "{bad}");
    }
    assert!(answer::is_token("a.b_c-D9", 8));
    assert!(answer::is_token(&"x".repeat(64), answer::TOKEN_MAX));
    assert!(!answer::is_token(&"x".repeat(65), answer::TOKEN_MAX));
    assert!(!answer::is_token("", 8));
    assert!(!answer::is_token("a b", 8));
    assert!(!answer::is_token("a/b", 8));
}

#[test]
fn envelope_digest_and_store_name() {
    // SHA-256("abc"), FIPS 180-2.
    assert_eq!(
        answer::envelope_digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(answer::store_name("ab12"), "ab12.approval");
    assert_eq!(answer::STORE_DIR, "approvals");
}

#[test]
fn ram_card_verifies_and_shows_the_same_phrase() {
    let e = answer_env(N1);
    let t = e.to_canonical();
    let s = sig(&joshua(), &t);
    assert_eq!(
        ram(&t, &s, &approvals(), Some(T0 + 60)),
        Ok(e.code_phrase())
    );
    // A record already in the base: checked as of its own created time.
    assert_eq!(ram(&t, &s, &approvals(), None), Ok(e.code_phrase()));
}

#[test]
fn ram_card_expiry() {
    let t = answer_env(N1).to_canonical();
    let s = sig(&joshua(), &t);
    assert!(ram(&t, &s, &approvals(), Some(T0 + 3599)).is_ok());
    assert_eq!(
        ram(&t, &s, &approvals(), Some(T0 + 3600)),
        Err(Refusal::Expired)
    );
    assert_eq!(
        ram(&t, &s, &approvals(), Some(T0 - MAX_SKEW - 1)),
        Err(Refusal::Future)
    );
    assert!(ram(&t, &s, &approvals(), Some(T0 - MAX_SKEW)).is_ok());
    // Long after expiry, a base record still replays (time was checked once).
    assert!(ram(&t, &s, &approvals(), None).is_ok());
}

#[test]
fn ram_card_nonce_is_single_use() {
    let t = answer_env(N1).to_canonical();
    let s = sig(&joshua(), &t);
    let used = |n: &str| n == N1;
    let r = answer::verify_ram_card(t.as_bytes(), &s, &pinned(), &approvals(), Some(T0), &used);
    assert_eq!(r.unwrap_err(), Refusal::NonceReused);
    let other = |n: &str| n == N2;
    let r = answer::verify_ram_card(t.as_bytes(), &s, &pinned(), &approvals(), Some(T0), &other);
    assert!(r.is_ok());
}

#[test]
fn ram_card_role_limits() {
    // Only the FLYNN KEY signs answers (D-066): recovery and reviewer keys
    // are refused even when the envelope names them honestly.
    for (role, key) in [(Role::Recovery, recovery()), (Role::Reviewer, reviewer())] {
        let mut d = answer_draft(vec![answer("Q-1", 'a', "yes")], vec![]);
        d.who = Who {
            signer: fp(&key),
            role,
        };
        let t = Envelope::new(d, T0, 60, N1.into()).unwrap().to_canonical();
        let s = key.sign(t.as_bytes(), NAMESPACE, if key.sk { 0x21 } else { 0 }, 1);
        assert_eq!(
            ram(&t, &s, &[], Some(T0)),
            Err(Refusal::RoleLimit {
                role,
                kind: Kind::Answer
            })
        );
    }
    // A key nobody pinned.
    let mut d = answer_draft(vec![answer("Q-1", 'a', "yes")], vec![]);
    d.who.signer = fp(&stranger());
    let t = Envelope::new(d, T0, 60, N1.into()).unwrap().to_canonical();
    let r = ram(&t, &sig(&stranger(), &t), &[], Some(T0));
    assert_eq!(r.unwrap_err().id(), "unknown-key");
}

/// Cross-server rule (D-165 review): a signature made for another
/// namespace or another scope is never an approval here.
#[test]
fn ram_card_wrong_namespace_or_scope_is_refused() {
    let t = answer_env(N1).to_canonical();
    for ns in [
        "grid-guard",
        "grid-miracle",
        "other-approval",
        "grid-approval/1",
    ] {
        let s = joshua().sign(t.as_bytes(), ns, 0x21, 3);
        assert_eq!(
            ram(&t, &s, &approvals(), Some(T0)),
            Err(Refusal::Namespace(ns.into())),
            "{ns}"
        );
    }
    for scope in [
        "arcade",
        "other-org/other-app",
        "PlotNode-Field-Robotics/firmware",
    ] {
        let mut d = answer_draft(vec![], approvals());
        d.scope = scope.into();
        let t = Envelope::new(d, T0, 60, N1.into()).unwrap().to_canonical();
        assert_eq!(
            ram(&t, &sig(&joshua(), &t), &approvals(), Some(T0)),
            Err(Refusal::ScopeMismatch),
            "{scope}"
        );
    }
}

#[test]
fn ram_card_binds_the_exact_list() {
    let t = answer_env(N1).to_canonical();
    let s = sig(&joshua(), &t);
    // An approval whose phash differs, one missing, one extra: all refused.
    let mut other = approvals();
    other[1] = format!("REQ-TOWER-0007:accept:2:{PH_A}");
    let missing = approvals()[..1].to_vec();
    let mut extra = approvals();
    extra.push(format!("TEST-TS-0001:accept:1:{PH_A}"));
    for list in [other, missing, extra, vec![]] {
        assert_eq!(
            ram(&t, &s, &list, Some(T0)),
            Err(Refusal::WhatMismatch),
            "{list:?}"
        );
    }
    // A guard card is not an answer card.
    let g = guard_env(T0, N1).to_canonical();
    assert_eq!(
        ram(&g, &sig(&joshua(), &g), &approvals(), Some(T0)),
        Err(Refusal::KindMismatch {
            envelope: Kind::Guard,
            want: Kind::Answer
        })
    );
    // Bytes that are not an envelope.
    assert_eq!(
        answer::verify_ram_card(&[0xff], &s, &pinned(), &[], Some(T0), &never),
        Err(Refusal::NotUtf8)
    );
    let r = ram("{}\n", &s, &[], Some(T0)).unwrap_err();
    assert_eq!(r.id(), "malformed");
    // One changed byte breaks the signature.
    let tampered = t.replace("\"no\"", "\"on\"");
    assert_eq!(
        ram(&tampered, &s, &approvals(), Some(T0)).unwrap_err().id(),
        "malformed" // the digest no longer matches
    );
}

#[test]
fn answer_card_text_is_drawn_from_the_envelope() {
    let e = answer_env(N1);
    let text = answer::render(&e).unwrap();
    let want = format!(
        "GRID APPROVAL: answers (grid-approval/1, kind answer)
scope        PlotNode-Field-Robotics/software
signer       joshua {signer}
policy       none
created      2026-12-01T10:00:00Z
expires      2026-12-01T11:00:00Z
nonce        {N1}
ANSWERS      2
  Q-1: yes  (situation sha256:{a})
  Q-2: no  (situation sha256:{b})
APPROVES     2 (accepted as one list)
  IDEA-TS-0001 reject rev 1  content {PH_A}
  REQ-TOWER-0007 accept rev 2  content {PH_B}
digest       {digest}
CODE PHRASE  {phrase}
",
        signer = fp(&joshua()),
        a = "a".repeat(64),
        b = "b".repeat(64),
        digest = e.what.digest,
        phrase = code_phrase(e.to_canonical().as_bytes()),
    );
    assert_eq!(text, want);
    // Deterministic: the same envelope, parsed back, shows the same text.
    let again = Envelope::parse(&e.to_canonical()).unwrap();
    assert_eq!(answer::render(&again).unwrap(), text);
    // Other kinds and invalid envelopes are not drawn.
    let g = guard_env(T0, N1);
    assert_eq!(
        answer::render(&g).unwrap_err(),
        "not an answer envelope (kind guard)"
    );
    let mut bad = e.clone();
    bad.nonce = "XYZ".into();
    assert!(answer::render(&bad).unwrap_err().contains("nonce"));
}

const NOTE: &str = "Only when the new one is smaller.";
/// A note salt: 32 bytes, 64 hex.
const SALT: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const SALT2: &str = "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";

/// A round whose second answer is "neither" with a typed line.
fn noted_env() -> Envelope {
    let mut q2 = answer("Q-2", 'b', "neither");
    q2.note_sha256 = Some(answer::note_sha256(N1, "Q-2", SALT, NOTE));
    let answers = vec![answer("Q-1", 'a', "yes"), q2];
    Envelope::new(answer_draft(answers, approvals()), T0, 3600, N1.into()).unwrap()
}

#[test]
fn answer_note_field_is_salted_canonical_and_optional() {
    // Golden: sha256 of `quorra-note/2 LF nonce LF card LF salt LF line LF`,
    // computed independently.
    let note = "sha256:0a01c2fa3af3b426509435a973aaaf4fec048861e465b1c9399a7596a1e5d741";
    assert_eq!(answer::note_sha256(N1, "Q-2", SALT, NOTE), note);
    // Salted: another nonce, card or line gives another hash.
    assert_ne!(answer::note_sha256(N2, "Q-2", SALT, NOTE), note);
    assert_ne!(answer::note_sha256(N1, "Q-1", SALT, NOTE), note);
    assert_ne!(answer::note_sha256(N1, "Q-2", SALT, "Only when"), note);
    // The secret salt is part of the hash: the public nonce, card and line
    // alone do not give it.
    assert_ne!(answer::note_sha256(N1, "Q-2", SALT2, NOTE), note);
    assert_eq!(answer::NOTE_FORMAT, "quorra-note/2");
    let e = noted_env();
    let t = e.to_canonical();
    assert!(
        t.contains(&format!(
            "\"choice\": \"neither\",\n        \"note-sha256\": \"{note}\"\n      }}"
        )),
        "{t}"
    );
    assert_eq!(t.matches("note-sha256").count(), 1);
    assert_eq!(Envelope::parse(&t).unwrap(), e);
    // Golden digest of the subject with the note, computed independently.
    assert_eq!(
        e.what.digest,
        "sha256:7df213d9fe6ad822e2b1c7932dabd35dfce2ab75afe7f3eedf0ad309d905f0cd"
    );
    // An envelope without notes is byte for byte what it was.
    let old = answer_env(N1).to_canonical();
    assert!(!old.contains("note"), "{old}");
    assert_eq!(
        answer_env(N1).what.digest,
        "sha256:c584f312345e5c4c5611b2d4b3e9c2f6af6b514d7d555bfd7e791f40065d5d32"
    );
    // `null` for an absent note is not canonical.
    let null = old.replace(
        "\"choice\": \"no\"\n",
        "\"choice\": \"no\",\n        \"note-sha256\": null\n",
    );
    assert_ne!(null, old);
    assert_eq!(
        Envelope::parse(&null).unwrap_err(),
        "envelope is not in canonical form"
    );
    // The line matches only its own card and envelope.
    assert!(answer::note_matches(&e, "Q-2", SALT, NOTE));
    assert!(!answer::note_matches(
        &e,
        "Q-2",
        SALT,
        "Only when the new one is bigger."
    ));
    assert!(!answer::note_matches(&e, "Q-1", SALT, NOTE));
    assert!(!answer::note_matches(&e, "Q-9", SALT, NOTE));
    assert!(!answer::note_matches(&answer_env(N1), "Q-2", SALT, NOTE));
    // The right line with the wrong salt, or a malformed one, does not match.
    assert!(!answer::note_matches(&e, "Q-2", SALT2, NOTE));
    assert!(!answer::note_matches(&e, "Q-2", "", NOTE));
    assert!(!answer::note_matches(&e, "Q-2", &SALT[..63], NOTE));
    // Salts are 64 lowercase hex.
    assert!(answer::is_salt(SALT));
    assert!(!answer::is_salt(&SALT[..63]));
    assert!(!answer::is_salt(&format!("{SALT}0")));
    assert!(!answer::is_salt(&SALT.to_uppercase()));
    assert!(!answer::is_salt(&format!("g{}", &SALT[1..])));
}

#[test]
fn answer_note_only_on_neither_and_only_a_hash() {
    let mut yes = answer("Q-1", 'a', "yes");
    yes.note_sha256 = Some(answer::note_sha256(N1, "Q-1", SALT, NOTE));
    assert_eq!(
        answer::validate(&[yes], &approvals()).unwrap_err(),
        "bad answer for card \"Q-1\""
    );
    let mut raw = answer("Q-1", 'a', "neither");
    raw.note_sha256 = Some(NOTE.into());
    assert_eq!(
        answer::validate(&[raw.clone()], &approvals()).unwrap_err(),
        "bad answer for card \"Q-1\""
    );
    raw.note_sha256 = Some(answer::note_sha256(N1, "Q-1", SALT, NOTE));
    assert_eq!(answer::validate(&[raw], &approvals()), Ok(()));
    assert_eq!(answer::NOTE_CHOICE, "neither");
    // A note line: 1 to 200 printable ASCII characters, not blank.
    assert!(answer::is_note("x"));
    assert!(answer::is_note(&"x".repeat(answer::NOTE_MAX)));
    assert!(!answer::is_note(&"x".repeat(answer::NOTE_MAX + 1)));
    for bad in ["", "   ", "a\tb", "a\x1b[2Jb", "two\nlines", "caf\u{e9}"] {
        assert!(!answer::is_note(bad), "{bad:?}");
    }
}

#[test]
fn answer_card_text_shows_the_note_hash_under_its_answer() {
    let e = noted_env();
    let text = answer::render(&e).unwrap();
    let want = format!(
        "  Q-1: yes  (situation sha256:{a})\n  Q-2: neither  (situation sha256:{b})\n    note {note}  (your line is kept on this Mac)\nAPPROVES     2",
        a = "a".repeat(64),
        b = "b".repeat(64),
        note = answer::note_sha256(N1, "Q-2", SALT, NOTE),
    );
    assert!(text.contains(&want), "{text}");
    assert_eq!(text.matches("note ").count(), 1);
    assert!(text.ends_with(&format!(
        "CODE PHRASE  {}\n",
        code_phrase(e.to_canonical().as_bytes())
    )));
    // No note, no line.
    assert!(!answer::render(&answer_env(N1)).unwrap().contains("note"));
}

/// Every override card already on main (all `flynn-guard/1`, signed with the
/// FLYNN KEY in `locks/allowed_signers`) still verifies: the S5 change keeps
/// the old format working for existing cards (bootstrap, MIGRATION.md).
#[test]
fn existing_cards_replay_under_the_new_verifier() {
    let allowed = AllowedSigners::parse(include_str!("../../../locks/allowed_signers")).unwrap();
    let pin = allowed.signers[0].key.fingerprint();
    for (name, body) in [
        (
            "pr6",
            include_str!("../../../locks/overrides/pr6-a769a07.card"),
        ),
        (
            "pr7",
            include_str!("../../../locks/overrides/pr7-33822e9.card"),
        ),
        (
            "pr8",
            include_str!("../../../locks/overrides/pr8-4781d7a.card"),
        ),
        (
            "pr13",
            include_str!("../../../locks/overrides/pr13-1f178d2.card"),
        ),
    ] {
        let (text, _) = flynn::comment::parse(body).unwrap();
        let m = Manifest::parse(&text).unwrap();
        let ok = check_legacy_card(body, &allowed, &pin, &m.computed(), m.created_unix())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(ok.format, "flynn-guard/1", "{name}");
        assert_eq!(ok.nonce, m.nonce, "{name}");
        assert_eq!(ok.code_phrase, code_phrase(text.as_bytes()), "{name}");
        // Its legacy bytes are never an envelope, and it maps to one.
        assert!(Envelope::parse(&text).is_err(), "{name}");
        let e = from_manifest(&m, &pin).unwrap();
        assert_eq!(to_manifest(&e).unwrap(), m, "{name}");
        // A card for another change is refused.
        let mut c = m.computed();
        c.head = BASE.into();
        assert!(
            check_legacy_card(body, &allowed, &pin, &c, m.created_unix()).is_err(),
            "{name}"
        );
    }
}

#[test]
fn ram_card_signer_mismatch_and_up_required() {
    // who names another key than the one that signed.
    let mut d = answer_draft(vec![answer("Q-1", 'a', "yes")], vec![]);
    d.who.signer = fp(&recovery());
    let t = Envelope::new(d, T0, 60, N1.into()).unwrap().to_canonical();
    assert_eq!(
        ram(&t, &sig(&joshua(), &t), &[], Some(T0))
            .unwrap_err()
            .id(),
        "signer-mismatch"
    );
    // The FLYNN KEY signed without the user-present flag.
    let t = answer_env(N1).to_canonical();
    let s = joshua().sign(t.as_bytes(), NAMESPACE, 0x00, 3);
    assert_eq!(
        ram(&t, &s, &approvals(), Some(T0)),
        Err(Refusal::UpRequired)
    );
}

#[test]
fn answer_envelope_with_a_policy_is_refused() {
    let mut d = answer_draft(vec![answer("Q-1", 'a', "yes")], vec![]);
    d.policy = BTreeMap::from([("rules".to_string(), format!("sha256:{}", "c".repeat(64)))]);
    let err = Envelope::new(d, T0, 60, N1.into()).unwrap_err();
    assert_eq!(
        err,
        "an answer envelope names no rule set (policy must be empty)"
    );
    // Other kinds may still name rule sets.
    let mut m = merge_draft(&fp(&builder()));
    m.policy = BTreeMap::from([("rules".to_string(), format!("sha256:{}", "c".repeat(64)))]);
    assert!(Envelope::new(m, T0, 60, N1.into()).is_ok());
}

#[test]
fn signature_ok_is_only_namespace_key_and_signature() {
    use flynn::approval::verify::signature_ok;
    let t = answer_env(N1).to_canonical();
    let keys = pinned();
    assert!(signature_ok(t.as_bytes(), &sig(&joshua(), &t), &keys));
    // Any pinned role counts here (it is not an approval check).
    assert!(signature_ok(t.as_bytes(), &sig(&recovery(), &t), &keys));
    assert!(!signature_ok(t.as_bytes(), "not armor", &keys));
    let other_ns = joshua().sign(t.as_bytes(), "grid-guard", 0x21, 3);
    assert!(!signature_ok(t.as_bytes(), &other_ns, &keys));
    assert!(!signature_ok(t.as_bytes(), &sig(&stranger(), &t), &keys));
    assert!(!signature_ok(b"other bytes", &sig(&joshua(), &t), &keys));
}

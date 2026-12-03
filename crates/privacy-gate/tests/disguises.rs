//! Disguised values: each case hides an invented value (test card prefix, synthetic VIN,
//! non-routable address, `.io` placeholder mail host) and must still be flagged, plus
//! negatives that must stay clean. Every value is assembled at runtime so this file never
//! stores one whole.

use privacy_gate::allow::Config;
use privacy_gate::ids;
use privacy_gate::matchers::Matchers;
use privacy_gate::rules::vin_check_digit;
use privacy_gate::scan::Scanner;

fn rules_of(body: &str) -> Vec<&'static str> {
    let mut s = Scanner::new(Config::default(), Matchers::from_parts(vec![], &[]));
    s.scan_text("t", body, false, true);
    let mut r: Vec<&'static str> = s.finish(false).0.iter().map(|f| f.rule).collect();
    r.sort_unstable();
    r.dedup();
    r
}

/// A synthetic VIN (WMI `9ZZ`, serial `000001`) with its check digit computed.
fn vin() -> String {
    let mut b = ["9ZZAA11A", "0", "1A000001"].concat().into_bytes();
    b[8] = vin_check_digit(&b).expect("valid chars") as u8;
    String::from_utf8(b).expect("ascii")
}

fn card_groups() -> [&'static str; 4] {
    ["4111", "1111", "1111", "1111"]
}

fn card(sep: &str) -> String {
    card_groups().join(sep)
}

fn ip(o: [u8; 4]) -> String {
    o.map(|x| x.to_string()).join(".")
}

/// Fill the placeholders `%u`, `%d`, `%t` (user, domain, tld) of a template.
fn mail_form(t: &str, tld: &str) -> String {
    t.replace("%u", "someone")
        .replace("%d", "corp")
        .replace("%t", tld)
}

fn email() -> String {
    ["someone", "@", "corp", ".", "io"].concat()
}

#[test]
fn controls_are_flagged_plain() {
    assert_eq!(rules_of(&format!("vin {}", vin())), vec![ids::VIN]);
    assert_eq!(rules_of(&format!("card {}", card(" "))), vec![ids::CARD]);
    assert_eq!(rules_of(&format!("mail {}", email())), vec![ids::EMAIL]);
    assert_eq!(
        rules_of(&format!("host {}", ip([10, 20, 30, 40]))),
        vec![ids::IPV4_PRIVATE]
    );
}

// lookalike letters fold for every class, not only canaries and private ids.
#[test]
fn lookalike_letters_inside_a_vin() {
    for (from, to) in [('A', '\u{0410}'), ('A', '\u{0391}'), ('Z', '\u{0396}')] {
        let v = vin().replacen(from, &to.to_string(), 1);
        assert_ne!(v, vin());
        assert_eq!(rules_of(&format!("vin {v}")), vec![ids::VIN], "{to:?}");
    }
}

#[test]
fn lookalike_letters_in_other_classes() {
    // A MAC with Cyrillic a/c/e, a user path with a Cyrillic o, a hostname with Cyrillic e.
    let mac = ["\u{0430}4", "83", "\u{0435}7", "1\u{0441}", "22", "9f"].join(":");
    assert_eq!(rules_of(&format!("hw {mac}")), vec![ids::MAC]);
    let host = ["octopi-2", "local"].join(".").replace('o', "\u{043E}");
    assert_eq!(rules_of(&format!("ssh {host}")), vec![ids::HOST_LOCAL]);
}

#[test]
fn real_non_latin_text_is_not_invented_into_hits() {
    for ok in [
        "\u{041F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442} \u{043C}\u{0438}\u{0440}, \u{043E}\u{0447}\u{0435}\u{043D}\u{044C} \u{0434}\u{043B}\u{0438}\u{043D}\u{043D}\u{043E}\u{0435} \u{0441}\u{043B}\u{043E}\u{0432}\u{043E}",
        "\u{0391}\u{03B8}\u{03AE}\u{03BD}\u{03B1} \u{0395}\u{03BB}\u{03BB}\u{03AC}\u{03B4}\u{03B1} 2024",
    ] {
        assert!(rules_of(ok).is_empty(), "{ok}");
    }
}

// a card number broken over two lines.
#[test]
fn card_split_over_two_lines() {
    let g = card_groups();
    for body in [
        format!("card {} {}\n{} {}\n", g[0], g[1], g[2], g[3]),
        format!("card {}\n{}\n", g[..2].join(" "), g[2..].join(" ")),
        format!("// {}-{}-\n// {}-{}\n", g[0], g[1], g[2], g[3]),
        format!("{}{}{}\n{}\n", g[0], g[1], g[2], g[3]),
    ] {
        assert!(rules_of(&body).contains(&ids::CARD), "{body:?}");
    }
    // Two unrelated numbers on adjacent lines are not a card.
    assert!(rules_of("count 1234 5678\n9012 3456\n").is_empty());
}

// middle dots and similar separators between card groups.
#[test]
fn card_with_middle_dots_and_lookalike_separators() {
    for sep in [
        "\u{00B7}",
        "\u{2027}",
        "\u{30FB}",
        "\u{2219}",
        "\u{22C5}",
        " \u{00B7} ",
        "\u{2011}",
        "\u{2013}",
    ] {
        assert_eq!(
            rules_of(&format!("card {}", card(sep))),
            vec![ids::CARD],
            "{sep:?}"
        );
    }
    // Negatives: plain ASCII dots are decimals and versions, and a failed Luhn is no card.
    assert!(rules_of("pi 3.14159265358979").is_empty());
    assert!(rules_of("v1.2.3-rc1 2024-12-01 build 20241201").is_empty());
    assert!(rules_of("x 4111\u{00B7}1111\u{00B7}1111\u{00B7}1112").is_empty());
}

// a hyphen inside a VIN.
#[test]
fn vin_with_a_hyphen_inside() {
    let v = vin();
    for at in [3, 8, 9, 11] {
        let h = format!("{}-{}", &v[..at], &v[at..]);
        assert_eq!(rules_of(&format!("vin {h}")), vec![ids::VIN], "{h}");
    }
    let two = format!("{}-{}-{}", &v[..3], &v[3..9], &v[9..]);
    assert_eq!(rules_of(&format!("vin: {two}")), vec![ids::VIN], "{two}");
    // A prefix glued by a hyphen does not hide it.
    assert_eq!(rules_of(&format!("vin-{v}")), vec![ids::VIN]);
    // Negatives: ordinary hyphenated words, identifiers and version strings.
    for ok in [
        "state-of-the-art-reference-implementation-notes",
        "release-2024-12-01-candidate-build-17",
        "550e8400-e29b-41d4-a716-446655440000",
        "v1.2.3-beta-4-linux-x86-64-musl",
        "cargo-mutants-privacy-gate-s2-pgfix",
    ] {
        assert!(rules_of(ok).is_empty(), "{ok}");
    }
}

// Cheap disguises that are handled, and the ones left as documented limits.
#[test]
fn string_pieces_joined_in_code_form_an_address() {
    // Templates: `a` and `b` are replaced by the pieces of one invented private address.
    for t in [
        r#"let h = "a." + "b";"#,
        r#"$h = "a." . "b";"#,
        r#"h = "a." .. "b""#,
        r#"h = 'a.' & 'b'"#,
        r#"h := "10." + "20." + "b""#,
    ] {
        let line = t.replace('a', "10.20").replace('b', "30.40");
        assert!(rules_of(&line).contains(&ids::IPV4_PRIVATE), "{line}");
    }
    // Across a wrapped line too.
    let wrapped = "x = \"10.20.\" +\n    \"30.40\"\n";
    assert!(rules_of(wrapped).contains(&ids::IPV4_PRIVATE));
    // Negatives: bare adjacency (shell/C/Python), a list of separate strings, prose.
    assert!(rules_of(r#"h = '10.20.' '30.40'"#).is_empty());
    assert!(rules_of(r#"let v = ["10", "20", "30"];"#).is_empty());
    assert!(rules_of(r#"say("hello" + "world")"#).is_empty());
}

#[test]
fn bracketed_at_and_dot_words_form_an_email() {
    for t in [
        "%u [at] %d [dot] %t",
        "%u[at]%d[dot]%t",
        "%u (at) %d (dot) %t",
        "%u {AT} %d {DOT} %t",
        "%u [ at ] %d.%t",
    ] {
        let line = mail_form(t, "io");
        assert_eq!(rules_of(&line), vec![ids::EMAIL], "{line}");
    }
    // Negatives: the allowed placeholder domain, prose, and unbracketed words.
    assert!(rules_of("someone [at] example [dot] com").is_empty());
    assert!(rules_of("meet me at the cafe (at noon) [dot] points").is_empty());
    assert!(rules_of(&mail_form("%u at %d dot %t", "io")).is_empty());
}

// IPv4 as one decimal number and with a letter in front: flagged only in narrow contexts.
#[test]
fn decimal_and_letter_prefixed_addresses_are_flagged_in_their_contexts() {
    let n = (10u32 << 24) | (20 << 16) | (30 << 8) | 40;
    assert_eq!(rules_of(&format!("host {n}")), vec![ids::IPV4_PRIVATE]);
    assert_eq!(
        rules_of(&format!("see http://{n}/x")),
        vec![ids::IPV4_PRIVATE]
    );
    let p = ip([198, 18, 200, 1]);
    assert_eq!(rules_of(&format!("tag v{p}")), vec![ids::IPV4]);
}

// Known limits, pinned so a change is deliberate (documented in README).
#[test]
fn documented_limits_stay_unflagged() {
    // a decimal number outside an address context.
    let n = (10u32 << 24) | (20 << 16) | (30 << 8) | 40;
    assert!(rules_of(&format!("count {n}")).is_empty());
    // a longer prefix, or a letter before a first part below 100 (it looks like a version).
    assert!(rules_of(&format!("hostx{}", ip([10, 20, 30, 40]))).is_empty());
    assert!(rules_of(&format!("v{}", ip([8, 8, 4, 4]))).is_empty());
}

// ---- secret-token rule: fake values built at runtime from short pieces ----

fn rep(c: char, n: usize) -> String {
    std::iter::repeat_n(c, n).collect()
}

#[test]
fn well_known_token_shapes_are_flagged() {
    let body36 = format!("{}{}", rep('a', 18), rep('7', 18));
    let cases: Vec<String> = vec![
        ["gh", "p_", &body36].concat(),
        ["gh", "o_", &body36].concat(),
        ["gh", "s_", &body36].concat(),
        ["gh", "u_", &body36].concat(),
        ["github", "_pat_", &rep('B', 11), &rep('3', 30)].concat(),
        ["AK", "IA", &rep('Q', 12), "2345"].concat(),
        ["AS", "IA", &rep('Q', 12), "2345"].concat(),
        ["xo", "xb-", &rep('1', 12), "-", &rep('z', 12)].concat(),
        ["xo", "xp-", &rep('1', 12), "-", &rep('z', 12)].concat(),
        ["s", "k-", &rep('a', 24), &rep('4', 24)].concat(),
        ["s", "k-ant-api03-", &rep('c', 40), &rep('5', 10)].concat(),
        ["s", "k-proj-", &rep('d', 40), &rep('6', 10)].concat(),
        ["-----", "BEGIN ", "RSA ", "PRIVATE KEY", "-----"].concat(),
        ["-----", "BEGIN ", "OPENSSH ", "PRIVATE KEY", "-----"].concat(),
        ["-----", "BEGIN ", "PRIVATE KEY", "-----"].concat(),
        // Review-final F9: every key family, the OpenPGP secret key block,
        // SSH2 and PuTTY headers.
        ["-----", "BEGIN ", "EC ", "PRIVATE KEY", "-----"].concat(),
        ["-----", "BEGIN ", "DSA ", "PRIVATE KEY", "-----"].concat(),
        ["-----", "BEGIN ", "ENCRYPTED ", "PRIVATE KEY", "-----"].concat(),
        ["-----", "BEGIN ", "PGP ", "PRIVATE KEY", " BLOCK", "-----"].concat(),
        ["---- ", "BEGIN SSH2 ", "ENCRYPTED ", "PRIVATE KEY", " ----"].concat(),
        ["Pu", "TTY-User-Key-File-", "3: ssh-ed25519"].concat(),
    ];
    for t in cases {
        for line in [format!("token = {t}"), format!("\"{t}\""), t.clone()] {
            assert_eq!(rules_of(&line), vec![ids::SECRET_TOKEN], "{}", line.len());
        }
    }
}

#[test]
fn token_shapes_hide_no_better_when_disguised() {
    let t = ["gh", "p_", &rep('a', 18), &rep('7', 18)].concat();
    // A zero-width character, full-width letters, and base64.
    assert_eq!(
        rules_of(&format!("x {}\u{200B}{}", &t[..10], &t[10..])),
        vec![ids::SECRET_TOKEN]
    );
    let b64: String = {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in t.as_bytes().chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, &x)| a | (u32::from(x) << (16 - 8 * i)));
            for i in 0..4 {
                s.push(if i <= c.len() {
                    char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        s
    };
    assert_eq!(rules_of(&format!("blob {b64}")), vec![ids::SECRET_TOKEN]);
}

#[test]
fn token_lookalikes_are_not_flagged() {
    let short = ["gh", "p_", &rep('a', 20)].concat();
    let kebab = [
        "s",
        "k-",
        "this-is-a-long-kebab-case-identifier-without-digits",
    ]
    .concat();
    let aws_doc = ["AK", "IAIOSFODNN7", "EXAMPLE"].concat();
    let too_short_aws = ["AK", "IA", "SHORT"].concat();
    let embedded = ["task", "-", &rep('a', 20), &rep('9', 20)].concat();
    for ok in [
        short.as_str(),
        kebab.as_str(),
        aws_doc.as_str(),
        too_short_aws.as_str(),
        embedded.as_str(),
        "the ghp_ prefix and the github_pat_ prefix",
        "-----BEGIN CERTIFICATE-----",
        "-----BEGIN PUBLIC KEY-----",
        "sk-ecdsa-sha2-nistp256-cert-v01 and sk-ssh-ed25519-cert-v01",
        "xoxb tokens look like a bot token",
    ] {
        assert!(rules_of(ok).is_empty(), "{ok}");
    }
    // Not excepted by allow.toml either.
    assert!(!privacy_gate::ids::ALLOWABLE.contains(&ids::SECRET_TOKEN));
}

// ---- list-based matching (private ids, canaries): heavier encodings ----

const ID: &str = "zorblatt orchard lane";
const CAN: &str = "canary-test-gamma-4321";

fn list_rules(body: &str) -> Vec<&'static str> {
    let m = Matchers::from_parts(vec![("chan".into(), CAN.into())], &[ID, "Zork"]);
    let mut s = Scanner::new(Config::default(), m);
    s.scan_text("t", body, false, true);
    let mut r: Vec<&'static str> = s.finish(false).0.iter().map(|f| f.rule).collect();
    r.sort_unstable();
    r.dedup();
    r
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, &x)| a | (u32::from(x) << (16 - 8 * i)));
        for i in 0..4 {
            s.push(if i <= c.len() {
                char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    s
}

fn b32(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut acc, mut bits, mut s) = (0u32, 0u32, String::new());
    for &x in b {
        acc = (acc << 8) | u32::from(x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            s.push(char::from(A[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        s.push(char::from(A[((acc << (5 - bits)) & 31) as usize]));
    }
    while s.len() % 8 != 0 {
        s.push('=');
    }
    s
}

#[test]
fn private_id_in_heavier_encodings_is_flagged() {
    let id = ID.as_bytes();
    let octal: String = id.iter().map(|b| format!("\\{b:03o}")).collect();
    let spaced: String = id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let colon: String = id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let nested3 = b64(b64(b64(id).as_bytes()).as_bytes());
    let (h1, h2) = id.split_at(9);
    let halves = format!("let a = \"{}\"; let b = \"{}\";", b64(h1), b64(h2));
    let reversed: String = ID.chars().rev().collect();
    let rot: String = ID
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                char::from((c as u8 - b'a' + 13) % 26 + b'a')
            } else {
                c
            }
        })
        .collect();
    for (name, line) in [
        ("octal", format!("s = \"{octal}\"")),
        ("spaced hex", format!("xxd: {spaced}")),
        ("colon hex", format!("dump {colon}")),
        ("base64 x3", format!("blob {nested3}")),
        ("base32", format!("v {}", b32(id))),
        ("lowercase base32", format!("v {}", b32(id).to_lowercase())),
        ("halves", halves),
        ("reversed", format!("r {reversed}")),
        ("rot13", format!("r {rot}")),
    ] {
        assert_eq!(list_rules(&line), vec![ids::PRIVATE_ID], "{name}");
    }
}

#[test]
fn canary_in_heavier_encodings_is_flagged() {
    let c = CAN.as_bytes();
    let rev: String = CAN.chars().rev().collect();
    for (name, line) in [
        ("base32", format!("v {}", b32(c))),
        (
            "base64 x3",
            format!("v {}", b64(b64(b64(c).as_bytes()).as_bytes())),
        ),
        ("reversed", rev),
        (
            "spaced hex",
            c.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
        ),
    ] {
        assert_eq!(list_rules(&line), vec![ids::CANARY], "{name}");
    }
}

#[test]
fn heavier_transforms_stay_quiet_on_ordinary_text() {
    for ok in [
        "the quick brown fox jumps over the lazy dog",
        "fn main() { println!(\"hello world\"); }",
        "MFRGGZDFMZTWQ2LOMFRGGZDFMZTWQ2LO",
        "de ad be ef de ad be ef de ad be ef",
        "\\101\\102\\103\\104",
    ] {
        assert!(list_rules(ok).is_empty(), "{ok}");
    }
    // The short id ("Zork", 4 characters) is not matched inside reversed or rot13 text.
    let short_rev: String = "Zork".chars().rev().collect();
    assert!(list_rules(&format!("x {short_rev} y")).is_empty());
    let short_rot13 = "Mbex";
    assert!(list_rules(&format!("x {short_rot13} y")).is_empty());
}

#[test]
fn decoding_is_bounded_in_depth_and_line_length() {
    let id = ID.as_bytes();
    let mut s = String::from_utf8(id.to_vec()).expect("ascii");
    for _ in 0..7 {
        s = b64(s.as_bytes());
    }
    assert!(list_rules(&s).is_empty(), "seven layers is past the bound");
    let long = format!(
        "{} {}",
        "x".repeat(privacy_gate::text::LIST_MAX_LINE),
        b64(b64(id).as_bytes())
    );
    // A single huge line skips the heavy decodings (the plain pass still runs).
    assert!(privacy_gate::text::list_views(&long).is_empty());
    // And the number of views kept is capped.
    let many = (0..1000)
        .map(|i| format!("\"{}\"", b64(format!("filler text {i:04}").as_bytes())))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(privacy_gate::text::list_views(&many).len() <= privacy_gate::text::LIST_MAX_VIEWS);
}

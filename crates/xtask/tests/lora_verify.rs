//! `xtask lora-verify` through the real binary: exit codes (0 clean, 1
//! findings, 2 usage, 3 only undisposed utterances) and the annotations.
//! Certificates are synthetic and signed with the test-only software key.

use flynn_testkit::TestKey;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn xtask(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .env_remove("GRID_TEST_SEED")
        .output()
        .unwrap();
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xtask-lora-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn put(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_string()
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn leaf(i: u8) -> [u8; 32] {
    sha(&[b"cli-fixture", &[i]])
}

/// RFC 6962 root, written again here on purpose.
fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha(&[]),
        1 => sha(&[&[0], &leaves[0]]),
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            sha(&[&[1], &root(&leaves[..k]), &root(&leaves[k..])])
        }
    }
}

/// Body with `leaves.len()` leaves; leaf 0 is covered by IDEA-TOWER-0001,
/// leaves 1.. are disposed as chatter, except the last `open` ones.
fn body(leaves: &[[u8; 32]], open: usize) -> String {
    let disposed = leaves.len() - 1 - open;
    let mut s = String::from("lora-cert/1\n");
    s += &format!(
        "root {}\nleaves {}\ncovered 1\n",
        hex(&root(leaves)),
        leaves.len()
    );
    s += &format!("disposed chatter={disposed} context=0 question=0 superseded-by=0\n");
    s += &format!("undisposed {open}\n");
    for l in leaves {
        s += &format!("leaf {}\n", hex(l));
    }
    for l in &leaves[1..=disposed] {
        s += &format!("disp {} chatter\n", hex(l));
    }
    s += &format!("idea IDEA-TOWER-0001 {}\n", hex(&leaves[0]));
    s
}

fn sign(body: &str, key: &TestKey) -> Vec<u8> {
    let mut m = b"lora-cert/1\0".to_vec();
    m.extend_from_slice(body.as_bytes());
    let armored = key.sign(&m, "lora-cert/1", 0, 0);
    format!("{body}signer test\nsig {}\n", hex(armored.as_bytes())).into_bytes()
}

fn idea_record(source: &str) -> Vec<u8> {
    let z = "0".repeat(64);
    format!(
        "v: 1\nseq: 0\nkind: 1\nsv: 1\nsver: 1\nprev: {z}\nphash: {z}\n\nid: IDEA-TOWER-0001\nop: propose\nrev: 1\nsource: {source}\ntext-sha256: {z}\n\nwords\n"
    )
    .into_bytes()
}

struct Case {
    dir: PathBuf,
    pin: String,
    ram: String,
}

fn case(tag: &str, cites: &[u8]) -> Case {
    let dir = temp(tag);
    let pin = put(
        &dir,
        "lora.pub",
        format!("# slot\n{}\n", TestKey::plain(7).pub_line("lora-test")).as_bytes(),
    );
    put(
        &dir,
        "ram/000000-IDEA-TOWER-0001.ram",
        &idea_record(&format!("D-164 U-{}", hex(&leaf(cites[0])))),
    );
    let ram = dir.join("ram").to_str().unwrap().to_string();
    Case { dir, pin, ram }
}

fn verify(c: &Case, cert: &str, prev: &[&str]) -> Out {
    let mut a = vec![
        "lora-verify",
        "--cert",
        cert,
        "--pubkey-pin",
        &c.pin,
        "--ram-dir",
        &c.ram,
    ];
    a.extend(prev);
    xtask(&a)
}

#[test]
fn clean_certificate_exits_zero() {
    let c = case("clean", &[0]);
    let leaves: Vec<_> = (0..5).map(leaf).collect();
    let cert = put(&c.dir, "cert", &sign(&body(&leaves, 0), &TestKey::plain(7)));
    let o = verify(&c, &cert, &["--prev-cert", "none", "--genesis"]);
    assert_eq!(o.code, Some(0), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout
            .contains("lora-verify: ok (5 utterances, 1 ideas, 0 suggestions, signer test)"),
        "{}",
        o.stdout
    );
    // The same certificate against true earlier certificates.
    for n in [1usize, 3, 5] {
        let prev = put(
            &c.dir,
            &format!("prev{n}"),
            &sign(&body(&leaves[..n], 0), &TestKey::plain(7)),
        );
        let o = verify(&c, &cert, &["--prev-cert", &prev]);
        assert_eq!(o.code, Some(0), "n={n}: {}{}", o.stdout, o.stderr);
    }
}

#[test]
fn undisposed_utterances_exit_three_with_warnings() {
    let c = case("open", &[0]);
    let leaves: Vec<_> = (0..5).map(leaf).collect();
    let cert = put(&c.dir, "cert", &sign(&body(&leaves, 2), &TestKey::plain(7)));
    let o = verify(&c, &cert, &["--prev-cert", "none", "--genesis"]);
    assert_eq!(o.code, Some(3), "{}{}", o.stdout, o.stderr);
    assert!(
        o.stdout.contains(
            "::warning title=xtask lora-verify::lora-undisposed: 2 of 5 utterances are neither covered by an IDEA nor disposed"
        ),
        "{}",
        o.stdout
    );
    assert_eq!(o.stdout.matches("::warning").count(), 3, "{}", o.stdout);
    assert!(!o.stdout.contains("::error"), "{}", o.stdout);
}

#[test]
fn refused_certificates_exit_one() {
    let c = case("refused", &[0]);
    let leaves: Vec<_> = (0..5).map(leaf).collect();
    let b = body(&leaves, 0);
    let good = sign(&b, &TestKey::plain(7));
    let err = |o: &Out, rule: &str| {
        assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
        assert!(
            o.stdout
                .contains(&format!("::error title=xtask lora-verify::{rule}: ")),
            "{rule}: {}",
            o.stdout
        );
    };
    let none = ["--prev-cert", "none", "--genesis"];
    // Tampered after signing.
    let mut t = good.clone();
    t[20] = if t[20] == b'0' { b'1' } else { b'0' };
    err(&verify(&c, &put(&c.dir, "t", &t), &none), "lora-signature");
    // Unsigned.
    err(
        &verify(&c, &put(&c.dir, "u", b.as_bytes()), &none),
        "lora-unsigned",
    );
    // Wrong key.
    err(
        &verify(&c, &put(&c.dir, "w", &sign(&b, &TestKey::plain(8))), &none),
        "lora-signature",
    );
    // Shrunk against a longer earlier certificate, and a rewritten history.
    let cert = put(&c.dir, "cert", &good);
    let seven: Vec<_> = (0..7).map(leaf).collect();
    let prev = put(&c.dir, "seven", &sign(&body(&seven, 0), &TestKey::plain(7)));
    err(&verify(&c, &cert, &["--prev-cert", &prev]), "lora-shrunk");
    let rewritten = [leaf(9), leaf(1), leaf(2)];
    let prev = put(
        &c.dir,
        "rw",
        &sign(&body(&rewritten, 0), &TestKey::plain(7)),
    );
    err(
        &verify(&c, &cert, &["--prev-cert", &prev]),
        "lora-not-append-only",
    );
    // A previous certificate that is unsigned, or by another key.
    let prev = put(&c.dir, "unsigned", body(&leaves[..3], 0).as_bytes());
    err(&verify(&c, &cert, &["--prev-cert", &prev]), "lora-prev");
    let prev = put(
        &c.dir,
        "other",
        &sign(&body(&leaves[..3], 0), &TestKey::plain(8)),
    );
    err(&verify(&c, &cert, &["--prev-cert", &prev]), "lora-prev");
    // A RAM IDEA citing an utterance that the root does not hold.
    put(
        &c.dir,
        "ram/000000-IDEA-TOWER-0001.ram",
        &idea_record(&format!("U-{}", hex(&leaf(40)))),
    );
    err(&verify(&c, &cert, &none), "lora-idea-root");
    // Findings win over undisposed utterances.
    let open = put(&c.dir, "open", &sign(&body(&leaves, 2), &TestKey::plain(8)));
    err(&verify(&c, &open, &none), "lora-signature");
    // No key pinned yet: the slot holds comments only.
    let slot = put(&c.dir, "slot.pub", b"# no key yet\n");
    let o = xtask(&[
        "lora-verify",
        "--cert",
        &cert,
        "--pubkey-pin",
        &slot,
        "--ram-dir",
        &c.ram,
        "--prev-cert",
        "none",
        "--genesis",
    ]);
    err(&o, "lora-pin");
    // Hostile bytes are refused, not crashed on.
    let junk = put(&c.dir, "junk", &[0xff; 4096]);
    err(&verify(&c, &junk, &none), "lora-parse");
}

#[test]
fn bad_arguments_exit_two_and_missing_files_exit_one() {
    let c = case("usage", &[0]);
    let leaves: Vec<_> = (0..2).map(leaf).collect();
    let cert = put(&c.dir, "cert", &sign(&body(&leaves, 0), &TestKey::plain(7)));
    let base = [
        "lora-verify",
        "--cert",
        &cert,
        "--pubkey-pin",
        &c.pin,
        "--ram-dir",
        &c.ram,
    ];
    let with = |extra: &[&str]| {
        let mut a = base.to_vec();
        a.extend(extra);
        xtask(&a)
    };
    for extra in [
        vec![],
        vec!["--prev-cert", "none"],
        vec!["--prev-cert", &cert, "--genesis"],
        vec!["--genesis"],
        vec!["--prev-cert", "none", "--genesis", "--bogus", "1"],
    ] {
        let o = with(&extra);
        assert_eq!(o.code, Some(2), "{extra:?}: {}{}", o.stdout, o.stderr);
    }
    for missing in ["--cert", "--pubkey-pin", "--ram-dir"] {
        let mut a = vec!["lora-verify", "--prev-cert", "none", "--genesis"];
        for (k, v) in [
            ("--cert", &cert),
            ("--pubkey-pin", &c.pin),
            ("--ram-dir", &c.ram),
        ] {
            if k != missing {
                a.extend([k, v.as_str()]);
            }
        }
        let o = xtask(&a);
        assert_eq!(o.code, Some(2), "{missing}: {}{}", o.stdout, o.stderr);
    }
    let o = xtask(&[
        "lora-verify",
        "--cert",
        "/nonexistent/cert",
        "--pubkey-pin",
        &c.pin,
        "--ram-dir",
        &c.ram,
        "--prev-cert",
        "none",
        "--genesis",
    ]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);

    // A previous certificate file that is not there is a failure, not usage.
    let o = with(&["--prev-cert", "/nonexistent/prev"]);
    assert_eq!(o.code, Some(1), "{}{}", o.stdout, o.stderr);
}

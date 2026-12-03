//! `xtask vet-store` through the real binary, over the self-test fixtures of
//! the RECTIFIER product pass (`tests/fixtures/rectifier-product/`): what the
//! judge's rectifier job runs before cargo vet sees the product workspace
//! (D-147, D-148). cargo deny and cargo vet themselves run in
//! judge-selftest.yml; here the store and the summary are pinned.

use std::path::{Path, PathBuf};
use std::process::Command;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const HEAD: &str = "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n";

struct Out {
    code: Option<i32>,
    stdout: String,
    work: PathBuf,
}

fn temp(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "xtask-vet-store-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run vet-store for one fixture case, with the fixture's copy of main's base.
fn vet_store_with(case: &str, root: &str) -> Out {
    let work = temp(case);
    let fx = Path::new(FIXTURES).join("rectifier-product");
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("vet-store")
        .arg("--base")
        .arg(fx.join("locks/product/vet"))
        .arg("--src")
        .arg(fx.join(case))
        .args(["--product-root", root])
        .arg("--out")
        .arg(work.join("store"))
        .arg("--summary")
        .arg(work.join("summary.md"))
        .output()
        .unwrap();
    Out {
        code: o.status.code(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        work,
    }
}

fn vet_store(case: &str) -> Out {
    vet_store_with(case, "flynnos")
}

fn read(p: PathBuf) -> String {
    std::fs::read_to_string(p).unwrap()
}

const INTRO: &str = "Nobody has reviewed these crates.io dependencies of the product workspace (D-148). The lines below are the pull request's own text, shown as data.";

#[test]
fn the_pass_fixture_becomes_a_store_and_a_listed_summary() {
    let o = vet_store("pass");
    assert_eq!(o.code, Some(0), "{}", o.stdout);
    let summary = format!(
        "### RECTIFIER: product dependencies exempt from review: 5\n\n{INTRO}\n\n```text\n\
         cfg-if 0.1.10 (safe-to-deploy): ::add-mask::RECTIFIER\n\
         cfg-if 1.0.5-rc.1 (safe-to-run): a version nothing depends on\n\
         cfg-if 1.0.5 (safe-to-deploy): it's small; &#96;cfg_if!&#96; only &lt;b&gt;bold&lt;/b&gt; &amp; &lt;/pre&gt; &#96;&#96;&#96; ::error title=x::not a command\n\
         itoa 1.0.19 (safe-to-deploy)\n\
         toml_writer 1.2.0+spec-1.1.0 (safe-to-deploy)\n\
         ```\n"
    );
    assert_eq!(read(o.work.join("summary.md")), summary);
    // The log is the same text between stop-commands markers with one fresh token.
    let first = o.stdout.lines().next().unwrap();
    let token = first.strip_prefix("::stop-commands::").expect(first);
    assert_eq!(token.len(), 64, "{token}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");
    assert_eq!(
        o.stdout,
        format!("::stop-commands::{token}\n{summary}::{token}::\n")
    );
    assert_ne!(vet_store("pass").stdout.lines().next().unwrap(), first);
    // The store: main's head, then the exemptions in cargo-vet's order and layout.
    let config = format!(
        "{HEAD}\n\
         [[exemptions.cfg-if]]\nversion = \"0.1.10\"\ncriteria = \"safe-to-deploy\"\nnotes = \"::add-mask::RECTIFIER\"\n\n\
         [[exemptions.cfg-if]]\nversion = \"1.0.5-rc.1\"\ncriteria = \"safe-to-run\"\nnotes = \"a version nothing depends on\"\n\n\
         [[exemptions.cfg-if]]\nversion = \"1.0.5\"\ncriteria = \"safe-to-deploy\"\nnotes = \"it's small; `cfg_if!` only <b>bold</b> & </pre> ``` ::error title=x::not a command\"\n\n\
         [[exemptions.itoa]]\nversion = \"1.0.19\"\ncriteria = \"safe-to-deploy\"\n\n\
         [[exemptions.toml_writer]]\nversion = \"1.2.0+spec-1.1.0\"\ncriteria = \"safe-to-deploy\"\nnotes = \"\"\n"
    );
    assert_eq!(read(o.work.join("store/config.toml")), config);
    assert_eq!(
        read(o.work.join("store/audits.toml")),
        "\n# cargo-vet audits file\n\n[audits]\n"
    );
    assert_eq!(
        read(o.work.join("store/imports.lock")),
        "\n# cargo-vet imports lock\n"
    );
}

#[test]
fn an_imports_table_is_refused_by_rule() {
    let o = vet_store("imports-table");
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stdout,
        "::error title=xtask vet-store::product-vet-shape: top-level key \"imports\" is not allowed; the file may hold only [[exemptions.NAME]] tables\n"
    );
    assert!(!o.work.join("store").exists());
    assert!(!o.work.join("summary.md").exists());
}

/// Review N2: only the list may sit in the product's supply-chain directory.
#[test]
fn a_second_file_beside_the_list_is_refused_by_rule() {
    let o = vet_store("extra-file");
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stdout,
        "::error title=xtask vet-store::product-vet-shape: the product's supply-chain may hold only exemptions.toml, not \"audits.toml\"\n"
    );
    assert!(!o.work.join("store").exists());
}

/// The policy-only case changes main's product policy and has no product.
#[test]
fn the_policy_only_fixture_holds_a_policy_change_and_no_product() {
    let fx = Path::new(FIXTURES).join("rectifier-product/policy-only");
    assert!(fx.join("locks/product/deny.toml").is_file());
    assert!(!fx.join("flynnos").exists());
    assert_eq!(std::fs::read_dir(&fx).unwrap().count(), 1);
}

#[test]
fn a_product_without_a_lockfile_is_refused() {
    let o = vet_store("no-lockfile");
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stdout,
        "::error title=xtask vet-store::vet-store: the product workspace has no Cargo.lock (a regular file); its dependencies cannot be checked\n"
    );
    assert!(!o.work.join("store").exists());
}

/// These cases are for cargo to refuse (judge-selftest.yml): the store xtask
/// builds for them holds exactly what their exemptions file lists.
#[test]
fn the_cargo_side_fixtures_get_an_honest_store() {
    let one = format!(
        "{HEAD}\n[[exemptions.cfg-if]]\nversion = \"1.0.4\"\ncriteria = \"safe-to-deploy\"\nnotes = \"another version\"\n"
    );
    for case in ["unvetted", "store-redirect"] {
        let o = vet_store(case);
        assert_eq!(o.code, Some(0), "{case}: {}", o.stdout);
        // cfg-if 1.0.5, the real dependency, is not exempted: not by the
        // list, and not by the store the redirect fixture carries in its tree.
        assert_eq!(read(o.work.join("store/config.toml")), one, "{case}");
        assert!(o.stdout.contains("exempt from review: 1\n"), "{case}");
    }
    let o = vet_store("git-dependency");
    assert_eq!(o.code, Some(0), "{}", o.stdout);
    assert_eq!(read(o.work.join("store/config.toml")), HEAD);
    assert!(o.stdout.contains("exempt from review: 0\n"));
    // What each case is for is really in its tree.
    let fx = Path::new(FIXTURES).join("rectifier-product");
    assert!(
        read(fx.join("git-dependency/flynnos/Cargo.lock"))
            .contains("source = \"git+https://github.com/")
    );
    assert!(
        read(fx.join("store-redirect/flynnos/Cargo.toml"))
            .contains("[workspace.metadata.vet.store]\npath = \"/src/flynnos/permissive\"\n")
    );
    assert!(
        read(fx.join("store-redirect/flynnos/permissive/config.toml"))
            .contains("[[exemptions.cfg-if]]\nversion = \"1.0.5\"\n")
    );
    for case in [
        "pass",
        "unvetted",
        "store-redirect",
        "imports-table",
        "extra-file",
    ] {
        assert!(
            read(fx.join(case).join("flynnos/Cargo.lock"))
                .contains("name = \"cfg-if\"\nversion = \"1.0.5\"\nsource = \"registry+"),
            "{case}"
        );
    }
}

#[test]
fn the_callers_product_root_must_be_the_judges() {
    let o = vet_store_with("pass", "product");
    assert_eq!(o.code, Some(1));
    assert_eq!(
        o.stdout,
        "::error title=xtask vet-store::vet-store: --product-root is \"product\", but this judge's product root is \"flynnos\"\n"
    );
    assert!(!o.work.join("store").exists());
}

#[test]
fn usage_errors_exit_2() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(run(&["vet-store"]), Some(1)); // a missing option is a failed check, as everywhere
    assert_eq!(run(&["vet-store", "--nope", "x"]), Some(2));
    assert_eq!(run(&["vet-store", "extra"]), Some(2));
}

/// The fixture's copy of main's product policy is main's (the pass case
/// would otherwise prove a policy nobody uses).
#[test]
fn the_fixture_policy_is_the_checked_in_product_policy() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fx = Path::new(FIXTURES).join("rectifier-product");
    for f in [
        "locks/product/deny.toml",
        "locks/product/vet/config.toml",
        "locks/product/vet/audits.toml",
        "locks/product/vet/imports.lock",
    ] {
        assert_eq!(read(fx.join(f)), read(repo.join(f)), "{f}");
    }
    // The case without a product policy has none, and the gate's is there.
    let un = Path::new(FIXTURES).join("rectifier-product-unconfigured");
    assert!(!un.join("locks").exists());
    assert!(un.join("deny.toml").is_file() && un.join("base").is_file());
    assert!(un.join("tree/flynnos/Cargo.lock").is_file());
}

/// A fixture crate's manifest and source are kept as `Cargo.toml.fixture` and
/// `lib.rs.fixture` (the action lays them down under their real names): a
/// `Cargo.toml` with a `[package]` table anywhere under `crates/` would be a
/// package to the judge's source scan and to the mutation plan.
#[test]
fn no_fixture_crate_is_a_package_of_this_repository() {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = vec![];
    for d in ["rectifier-product", "rectifier-product-unconfigured"] {
        walk(&Path::new(FIXTURES).join(d), &mut files);
    }
    let named = |n: &str| {
        files
            .iter()
            .filter(|p| p.file_name().and_then(|f| f.to_str()) == Some(n))
            .cloned()
            .collect::<Vec<_>>()
    };
    // Eight workspace manifests (no package), eight crate manifests set aside.
    assert_eq!(named("Cargo.toml").len(), 8);
    for p in named("Cargo.toml") {
        let text = read(p.clone());
        assert!(text.starts_with("[workspace]\n"), "{}", p.display());
        assert!(!text.contains("[package]"), "{}", p.display());
    }
    assert_eq!(named("Cargo.toml.fixture").len(), 8);
    for p in named("Cargo.toml.fixture") {
        let text = read(p.clone());
        assert!(
            text.starts_with("[package]\nname = \"rectifier-fixture-"),
            "{}",
            p.display()
        );
        assert!(
            p.ends_with("flynnos/crates/probe/Cargo.toml.fixture"),
            "{}",
            p.display()
        );
    }
    assert_eq!(named("lib.rs.fixture").len(), 8);
    let rust = files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .count();
    assert_eq!(rust, 0);
}

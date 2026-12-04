//! D-147: the manifest rules that keep the FlynnOS product workspace (under
//! `flynn::protected::PRODUCT_ROOT`) and the gate workspace apart. Every
//! `Cargo.toml` the scan reads is checked as data:
//!
//! - `product-escapes-root`: a product manifest names a path outside the
//!   product root (a path dependency, `[patch]`, `[replace]`,
//!   `[workspace.dependencies]`, `package.workspace`, or a workspace
//!   `members` / `default-members` / `exclude` entry that is absolute or
//! - `gate-depends-on-product`: a gate manifest (the root `Cargo.toml` or
//!   one under `crates/`) reaches into the product root the same way;
//! - `product-name-collision`: a product package and a gate package share a
//!   name (test ids are `pkg::..`, one format for both);
//!   holds `..`), or a build script or target `path` outside its package.
//!   Paths are normalised as text first (`a/../b` is `b`; a symlink under
//!   the root is refused elsewhere), then compared; member patterns may
//!   hold globs, so there `..` is refused outright;
//! - `product-profile` (S7, N3): any `[profile]` table in a product manifest;
//! - `out-of-package-source`: a product target or build script that is not
//!   a `.rs` file (the scan reads `.rs` files only).

use super::{OUT_OF_PACKAGE, dirname, resolve, table};
use crate::util::truncate;
use flynn::protected::{PRODUCT_ROOT, in_product};
use std::collections::BTreeMap;

pub const ESCAPES: &str = "product-escapes-root";
pub const GATE_DEPENDS: &str = "gate-depends-on-product";
pub const NAME_COLLISION: &str = "product-name-collision";
pub const PROFILE: &str = "product-profile";

/// The root manifest of the gate workspace.
pub const ROOT_MANIFEST: &str = "Cargo.toml";

/// The product root itself or anything inside it.
pub fn in_root(path: &str) -> bool {
    path == PRODUCT_ROOT || in_product(path)
}

/// As [`in_root`], with the first component compared without letter case:
/// a gate manifest that names `Flynnos/..` lands in the product root on a
/// file system that folds case.
fn names_root(path: &str) -> bool {
    path.split('/')
        .next()
        .is_some_and(|c| c.eq_ignore_ascii_case(PRODUCT_ROOT))
}

/// A package name as cargo compares crate names: ASCII lower case, `_` for `-`.
pub fn fold_name(n: &str) -> String {
    n.to_ascii_lowercase().replace('-', "_")
}

const DEP_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
];

/// Every dependency entry of a manifest: (where, key, value), from the
/// dependency tables (also under `[target.*]`), `[workspace.dependencies]`,
/// `[patch.*]` and `[replace]`.
pub fn dep_entries(m: &toml::Table) -> Vec<(String, String, &toml::Value)> {
    fn take<'a>(
        out: &mut Vec<(String, String, &'a toml::Value)>,
        what: String,
        t: Option<&'a toml::Table>,
    ) {
        for (k, v) in t.into_iter().flatten() {
            out.push((what.clone(), k.clone(), v));
        }
    }
    let mut out = vec![];
    for k in DEP_TABLES {
        take(&mut out, format!("[{k}]"), table(m, k));
    }
    for (cfg, t) in table(m, "target").into_iter().flatten() {
        for k in DEP_TABLES {
            take(
                &mut out,
                format!("[target.{cfg}.{k}]"),
                t.as_table().and_then(|t| table(t, k)),
            );
        }
    }
    take(
        &mut out,
        "[workspace.dependencies]".into(),
        table(m, "workspace").and_then(|w| table(w, "dependencies")),
    );
    for (src, t) in table(m, "patch").into_iter().flatten() {
        take(&mut out, format!("[patch.{src}]"), t.as_table());
    }
    take(&mut out, "[replace]".into(), table(m, "replace"));
    out
}

/// The `path` values a manifest names: (what, value).
fn dep_paths(m: &toml::Table) -> Vec<(String, &toml::Value)> {
    dep_entries(m)
        .into_iter()
        .filter_map(|(what, k, v)| {
            v.get("path")
                .map(|p| (format!("{what} `{}`", truncate(&k, 80)), p))
        })
        .collect()
}

/// The workspace member lists of a manifest: (key, entry).
fn member_entries(m: &toml::Table, keys: &[&str]) -> Vec<(String, toml::Value)> {
    let mut out = vec![];
    let Some(ws) = table(m, "workspace") else {
        return out;
    };
    for k in keys {
        match ws.get(*k) {
            None => {}
            Some(toml::Value::Array(a)) => out.extend(a.iter().map(|v| (k.to_string(), v.clone()))),
            Some(other) => out.push((k.to_string(), other.clone())),
        }
    }
    out
}

fn shown(v: &toml::Value) -> String {
    truncate(&v.to_string(), 120)
}

/// A workspace member pattern that cannot leave the directory of its
/// manifest: relative, `/`-separated, no `..` component. (A glob never
/// matches `..`, but `**` may match nothing, so `a/**/../../x` cannot be
/// resolved as text: `..` is refused outright.)
fn plain_member(s: &str) -> bool {
    !(s.is_empty()
        || s.starts_with('/')
        || s.contains('\\')
        || s.contains(':')
        || s.split('/').any(|c| c == ".."))
}

/// Rule `product-escapes-root` and `product-profile` for one product manifest.
fn check_product(path: &str, m: &toml::Table, ws: Option<&toml::Table>) -> Result<(), String> {
    let dir = dirname(path);
    let escapes = |what: &str, why: String| {
        Err(format!(
            "{ESCAPES}: {}: {what} {why}; a product manifest may name paths under {PRODUCT_ROOT}/ only; refused",
            truncate(path, 160)
        ))
    };
    let mut paths = dep_paths(m);
    if let Some(w) = table(m, "package").and_then(|p| p.get("workspace")) {
        paths.push(("`package.workspace`".into(), w));
    }
    for (what, v) in paths {
        let Some(s) = v.as_str() else {
            return escapes(
                &what,
                format!("has a path that is not a string ({})", shown(v)),
            );
        };
        match resolve(dir, s) {
            Ok(p) if in_root(&p) => {}
            Ok(p) => {
                return escapes(
                    &what,
                    format!(
                        "has path {s:?} -> {}, outside the product root",
                        truncate(&p, 160)
                    ),
                );
            }
            Err(e) => return escapes(&what, format!("has path {}", truncate(&e, 160))),
        }
    }
    for (key, v) in member_entries(m, &["members", "default-members", "exclude"]) {
        if !v.as_str().is_some_and(plain_member) {
            return escapes(
                &format!("`workspace.{key}`"),
                format!(
                    "entry {} is not a plain relative pattern without `..`",
                    shown(&v)
                ),
            );
        }
    }
    // B2 (c) of the v3 review: no `[patch]` or `[replace]` at all. They
    // re-point packages by name, the listed test-attribute crates included.
    for t in ["patch", "replace"] {
        if m.get(t).is_some() {
            return Err(format!(
                "{ESCAPES}: {}: a product manifest may not hold a `[{t}]` table (it swaps packages for others, inside the product root too); refused",
                truncate(path, 160)
            ));
        }
    }
    check_edition(path, m, ws)?;
    check_profile(path, m)?;
    check_targets(path, m)
}

pub const EDITION: &str = "product-edition";

/// Every edition a product manifest names must be 2018 or later, and a
/// package must name one (none means 2015): the 2015 edition resolves
/// paths differently, and the name rules of `testattr` assume 2018 paths.
/// `edition.workspace = true` reads the product workspace's own
/// `workspace.package.edition` (`ws`: the product root's manifest).
fn check_edition(path: &str, m: &toml::Table, ws: Option<&toml::Table>) -> Result<(), String> {
    let refuse = |what: &str, got: String| {
        Err(format!(
            "{EDITION}: {}: {what} is {got}; product code is edition 2018 or later (2015 resolves paths differently, and a missing edition means 2015); refused",
            truncate(path, 160)
        ))
    };
    let ok = |v: &toml::Value| matches!(v.as_str(), Some("2018" | "2021" | "2024"));
    let ws_edition = |t: &toml::Table| {
        table(t, "workspace")
            .and_then(|w| table(w, "package"))
            .and_then(|p| p.get("edition"))
            .cloned()
    };
    if let Some(e) = ws_edition(m)
        && !ok(&e)
    {
        return refuse("`workspace.package.edition`", shown(&e));
    }
    if let Some(p) = table(m, "package") {
        match p.get("edition") {
            None => return refuse("`package.edition`", "missing".into()),
            Some(e) if ok(e) => {}
            Some(e) if e.get("workspace").and_then(toml::Value::as_bool) == Some(true) => {
                match ws.and_then(ws_edition) {
                    Some(w) if ok(&w) => {}
                    Some(w) => {
                        return refuse("the inherited `workspace.package.edition`", shown(&w));
                    }
                    None => {
                        return refuse(
                            "the inherited `workspace.package.edition`",
                            "missing".into(),
                        );
                    }
                }
            }
            Some(e) => return refuse("`package.edition`", shown(e)),
        }
    }
    let mut targets: Vec<(String, &toml::Value)> = vec![];
    if let Some(l) = m.get("lib") {
        targets.push(("lib".into(), l));
    }
    for key in ["bin", "test", "example", "bench"] {
        for t in m
            .get(key)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            targets.push((key.into(), t));
        }
    }
    for (key, t) in targets {
        if let Some(e) = t.get("edition")
            && !ok(e)
        {
            return refuse(&format!("`{key}.edition`"), shown(e));
        }
    }
    Ok(())
}

/// S7 / N3: a product manifest may hold no `[profile]` table at all
/// (`debug-assertions`, `overflow-checks`, `panic` and the per-package and
/// build-override tables change what a test checks). Lint tables are not
/// restricted.
fn check_profile(path: &str, m: &toml::Table) -> Result<(), String> {
    match m.get("profile") {
        None => Ok(()),
        Some(p) => Err(format!(
            "{PROFILE}: {}: a product manifest may not hold a `[profile]` table ({}); profiles change what a test checks and are the gate's alone; refused",
            truncate(path, 160),
            match p.as_table() {
                Some(t) => format!(
                    "profile.{}",
                    truncate(
                        &t.keys().cloned().collect::<Vec<_>>().join(", profile."),
                        120
                    )
                ),
                None => shown(p),
            }
        )),
    }
}

/// The build script and target paths a manifest names: (key, value).
fn target_paths(m: &toml::Table) -> Result<Vec<(String, &toml::Value)>, (String, &toml::Value)> {
    let mut out = vec![];
    if let Some(b) = table(m, "package").and_then(|p| p.get("build"))
        && !b.is_bool()
    {
        out.push(("package.build".to_string(), b));
    }
    if let Some(p) = table(m, "lib").and_then(|l| l.get("path")) {
        out.push(("lib.path".to_string(), p));
    }
    for key in ["bin", "test", "example", "bench"] {
        let Some(v) = m.get(key) else { continue };
        let Some(a) = v.as_array() else {
            return Err((key.to_string(), v));
        };
        out.extend(
            a.iter()
                .filter_map(|t| t.get("path"))
                .map(|p| (format!("{key}.path"), p)),
        );
    }
    Ok(out)
}

/// A product build script or target the manifest names must be a `.rs`
/// file (cargo builds any file as Rust, the scan reads `.rs` files only)
/// inside its own package (S4).
fn check_targets(path: &str, m: &toml::Table) -> Result<(), String> {
    let not_rs = |what: &str, v: &toml::Value| {
        Err(format!(
            "{OUT_OF_PACKAGE}: {}: `{what}` is {}, not a `.rs` file path (the source scans read `.rs` files only); refused",
            truncate(path, 160),
            shown(v)
        ))
    };
    let paths = match target_paths(m) {
        Ok(p) => p,
        Err((what, v)) => return not_rs(&what, v),
    };
    let dir = dirname(path);
    for (what, v) in paths {
        let Some(s) = v.as_str().filter(|s| s.ends_with(".rs")) else {
            return not_rs(&what, v);
        };
        let inside = resolve(dir, s).is_ok_and(|p| p.starts_with(&format!("{dir}/")));
        if !inside {
            return Err(format!(
                "{ESCAPES}: {}: `{what}` is {s:?}, outside its package {dir}; a product build script or target is a file of its own package; refused",
                truncate(path, 160)
            ));
        }
    }
    Ok(())
}

/// Rule `gate-depends-on-product` for one gate manifest.
fn check_gate(path: &str, m: &toml::Table) -> Result<(), String> {
    let dir = dirname(path);
    let depends = |what: &str, why: String| {
        Err(format!(
            "{GATE_DEPENDS}: {}: {what} {why}; gate code never builds product code ({PRODUCT_ROOT}/); refused",
            truncate(path, 160)
        ))
    };
    for (what, v) in dep_paths(m) {
        let Some(s) = v.as_str() else {
            return depends(
                &what,
                format!("has a path that is not a string ({})", shown(v)),
            );
        };
        match resolve(dir, s) {
            Ok(p) if names_root(&p) => {
                return depends(
                    &what,
                    format!(
                        "has path {s:?} -> {}, inside the product root",
                        truncate(&p, 160)
                    ),
                );
            }
            Ok(_) => {}
            Err(e) => {
                return depends(
                    &what,
                    format!("has path {}, which cannot be checked", truncate(&e, 160)),
                );
            }
        }
    }
    if path != ROOT_MANIFEST {
        return Ok(());
    }
    // The root workspace: a member pattern whose first component is the
    // product root, or a glob that could match it.
    for (key, v) in member_entries(m, &["members", "default-members"]) {
        let first = v
            .as_str()
            .filter(|s| plain_member(s))
            .and_then(|s| s.split('/').find(|c| !c.is_empty() && *c != "."));
        let ok = first.is_some_and(|c| {
            !c.contains(['*', '?', '[', '{']) && !c.eq_ignore_ascii_case(PRODUCT_ROOT)
        });
        if !ok {
            return depends(
                &format!("`workspace.{key}`"),
                format!(
                    "entry {} could match the product root (want a plain relative pattern whose first component is a literal directory other than {PRODUCT_ROOT})",
                    shown(&v)
                ),
            );
        }
    }
    Ok(())
}

/// Rule `product-name-collision`: (name, package directory) of every
/// package; a product and a gate package may not share a name (compared as
/// [`fold_name`]). It is a check on the tree, so it holds both ways: a
/// product package named like a gate package, and a gate package named
/// like a product package.
pub fn check_names(packages: &[(String, String)]) -> Result<(), String> {
    for (pn, pd) in packages.iter().filter(|(_, d)| in_root(d)) {
        if let Some((gn, gd)) = packages
            .iter()
            .find(|(n, d)| !in_root(d) && fold_name(n) == fold_name(pn))
        {
            return Err(format!(
                "{NAME_COLLISION}: product package `{}` ({}) and gate package `{}` ({}) share a name; test ids are `<package>::..` for both workspaces; refused",
                truncate(pn, 80),
                truncate(pd, 160),
                truncate(gn, 80),
                truncate(gd, 160)
            ));
        }
    }
    Ok(())
}

/// Every manifest rule, over every parsed `Cargo.toml` of the tree.
pub fn check_manifests(manifests: &BTreeMap<String, toml::Table>) -> Result<(), String> {
    let ws = manifests.get(&format!("{PRODUCT_ROOT}/{ROOT_MANIFEST}"));
    for (path, m) in manifests {
        if in_product(path) {
            check_product(path, m, ws)?;
        } else {
            check_gate(path, m)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rustsrc::{scan, tests::tree};

    const GATE: (&str, &str) = (
        "crates/demo/Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.0.0\"\n",
    );
    const GATE_LIB: (&str, &str) = ("crates/demo/src/lib.rs", "pub fn g() {}\n");
    const WS: (&str, &str) = (
        "flynnos/Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    );
    /// The seed plus `tokio::test`, as a later carded change could list it
    /// again (D-159).
    const LIST: (&str, &str) = (
        crate::rustsrc::testattr::LIST,
        concat!(
            include_str!("../../../../locks/product/test-attributes"),
            "test tokio::test flavor worker_threads start_paused\n"
        ),
    );
    const NAV: &str = "flynnos/crates/nav/Cargo.toml";
    const NAV_LIB: (&str, &str) = ("flynnos/crates/nav/src/lib.rs", "pub fn n() {}\n");

    fn pkg(name: &str, more: &str) -> String {
        format!("[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2021\"\n{more}")
    }

    /// A gate crate, the product workspace with crate `nav` (manifest tail
    /// `nav_more`), and `more` files (a later entry replaces an earlier one).
    fn err_with(nav_more: &str, more: &[(&str, &str)]) -> Result<crate::rustsrc::Scan, String> {
        let nav = pkg("nav", nav_more);
        let mut files = vec![GATE, GATE_LIB, WS, LIST, (NAV, nav.as_str()), NAV_LIB];
        for f in more {
            files.retain(|(p, _)| *p != f.0);
            files.push(*f);
        }
        scan(&tree(&files))
    }

    fn err(nav_more: &str, more: &[(&str, &str)]) -> String {
        err_with(nav_more, more).unwrap_err()
    }

    #[test]
    fn an_ordinary_product_workspace_passes_beside_the_gate() {
        let maths = pkg("maths", "");
        let s = err_with(
            "build = \"build.rs\"\n[dependencies]\nmaths = { path = \"../maths\" }\ntokio = { version = \"1\", features = [\"rt\"] }\n[lints.rust]\nunsafe_code = \"allow\"\n",
            &[
                ("flynnos/crates/maths/Cargo.toml", &maths),
                (
                    "flynnos/crates/maths/src/lib.rs",
                    "pub fn half(a: u32) -> u32 {\n    a / 2\n}\n",
                ),
                (
                    "flynnos/crates/maths/build.rs",
                    "fn main() {\n    println!(\"cargo::rerun-if-changed=build.rs\");\n}\n",
                ),
                (
                    "flynnos/crates/nav/build.rs",
                    "mod gen;\nfn main() {\n    gen::run();\n}\n",
                ),
                ("flynnos/crates/nav/gen.rs", "pub fn run() {}\n"),
                (
                    "flynnos/crates/nav/src/lib.rs",
                    "pub fn n() -> u32 {\n    maths::half(4)\n}\n\n/// Unit tests.\n#[cfg(test)]\nmod tests {\n    use super::n;\n\n    #[test]\n    fn plain() {\n        assert_eq!(n(), 2);\n    }\n\n    #[tokio::test(flavor = \"current_thread\")]\n    async fn waits() {}\n}\n",
                ),
                (
                    "flynnos/crates/nav/tests/it.rs",
                    "#![allow(dead_code)]\n#[test]\nfn boom() {}\n",
                ),
            ],
        )
        .unwrap();
        let pkgs: Vec<(&str, &str, bool)> = s
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.dir.as_str(), p.is_product()))
            .collect();
        assert_eq!(
            pkgs,
            vec![
                ("demo", "crates/demo", false),
                ("maths", "flynnos/crates/maths", true),
                ("nav", "flynnos/crates/nav", true),
            ]
        );
        let tests: Vec<(String, bool)> = s
            .tests
            .iter()
            .map(|t| (format!("{} {}", t.binary, t.name), t.cases))
            .collect();
        assert_eq!(
            tests,
            vec![
                ("nav tests::plain".to_string(), false),
                ("nav tests::waits".to_string(), false),
                ("nav::it boom".to_string(), false),
            ]
        );
        assert!(s.hatches.is_empty(), "{:?}", s.hatches);
        // Build scripts are walked (their modules too), never inventoried.
        for f in [
            "flynnos/crates/maths/build.rs",
            "flynnos/crates/nav/build.rs",
            "flynnos/crates/nav/gen.rs",
        ] {
            assert!(s.reached.contains(f) && s.shipped.contains(f), "{f}");
        }
        // The gate's view (the mutation plan) holds no product code.
        let g = s.gate();
        assert_eq!(g.packages.len(), 1);
        assert_eq!(g.packages[0].name, "demo");
        assert!(g.tests.is_empty());
        assert_eq!(
            g.units.iter().map(|u| u.file.as_str()).collect::<Vec<_>>(),
            vec!["crates/demo/src/lib.rs"]
        );
        assert_eq!(
            g.reached.iter().collect::<Vec<_>>(),
            vec!["crates/demo/src/lib.rs"]
        );
        assert_eq!(g.shipped, g.reached);
        assert!(g.test_code.is_empty() && !s.test_code.is_empty());
        assert!(
            s.units
                .iter()
                .any(|u| u.file == "flynnos/crates/nav/src/lib.rs")
        );
    }

    #[test]
    fn a_tree_without_product_code_needs_no_list() {
        assert!(scan(&tree(&[GATE, GATE_LIB])).is_ok());
        // With product code the list must be there.
        let nav = pkg("nav", "");
        let e = scan(&tree(&[GATE, GATE_LIB, WS, (NAV, &nav), NAV_LIB])).unwrap_err();
        assert_eq!(
            e,
            "product-test-attribute: locks/product/test-attributes is missing: product code needs the test-attribute list (a protected file); refused"
        );
    }

    #[test]
    fn a_product_path_dependency_outside_the_root_is_refused() {
        assert_eq!(
            err(
                "[dependencies]\nflynn = { path = \"../../../crates/flynn\" }\n",
                &[]
            ),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: [dependencies] `flynn` has path \"../../../crates/flynn\" -> crates/flynn, outside the product root; a product manifest may name paths under flynnos/ only; refused"
        );
        // Every dependency table, and the look-alike directory.
        for (table, what) in [
            ("[dev-dependencies]", "[dev-dependencies]"),
            ("[build-dependencies]", "[build-dependencies]"),
            ("[build_dependencies]", "[build_dependencies]"),
            ("[dev_dependencies]", "[dev_dependencies]"),
            (
                "[target.'cfg(unix)'.dependencies]",
                "[target.cfg(unix).dependencies]",
            ),
            ("[patch.crates-io]", "[patch.crates-io]"),
            ("[replace]", "[replace]"),
            ("[workspace.dependencies]", "[workspace.dependencies]"),
        ] {
            let e = err(
                &format!("{table}\nx = {{ path = \"../../../flynnos-x/y\" }}\n"),
                &[],
            );
            assert_eq!(
                e,
                format!(
                    "product-escapes-root: flynnos/crates/nav/Cargo.toml: {what} `x` has path \"../../../flynnos-x/y\" -> flynnos-x/y, outside the product root; a product manifest may name paths under flynnos/ only; refused"
                )
            );
        }
        // Inside the root: a sibling, the root itself, and out and back in.
        for ok in ["../maths", "../..", "../../../flynnos/crates/maths"] {
            let r = err_with(&format!("[dependencies]\nm = {{ path = \"{ok}\" }}\n"), &[]);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
    }

    #[test]
    fn product_paths_that_cannot_be_resolved_are_refused() {
        assert_eq!(
            err(
                "[dependencies]\nx = { path = \"/src/crates/flynn\" }\n",
                &[]
            ),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: [dependencies] `x` has path \"/src/crates/flynn\" (absolute or not a plain relative path); a product manifest may name paths under flynnos/ only; refused"
        );
        assert_eq!(
            err("[dependencies]\nx = { path = 7 }\n", &[]),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: [dependencies] `x` has a path that is not a string (7); a product manifest may name paths under flynnos/ only; refused"
        );
        assert!(
            err("[dependencies]\nx = { path = \"../../../..\" }\n", &[])
                .contains("(absolute or not a plain relative path)")
        );
        assert_eq!(
            err("workspace = \"../../..\"\n", &[]),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: `package.workspace` has path \"../../..\" -> , outside the product root; a product manifest may name paths under flynnos/ only; refused"
        );
        assert!(err_with("workspace = \"../..\"\n", &[]).is_ok());
    }

    #[test]
    fn product_workspace_members_may_not_leave_the_root() {
        let ws = |body: &str| err("", &[("flynnos/Cargo.toml", body)]);
        assert_eq!(
            ws("[workspace]\nmembers = [\"crates/*\", \"../crates/xtask\"]\n"),
            "product-escapes-root: flynnos/Cargo.toml: `workspace.members` entry \"../crates/xtask\" is not a plain relative pattern without `..`; a product manifest may name paths under flynnos/ only; refused"
        );
        for (key, bad) in [
            ("default-members", "\"crates/**/../../x\""),
            ("exclude", "\"/abs\""),
            ("members", "\"a\\\\b\""),
            ("members", "\"c:x\""),
            ("members", "\"\""),
            ("members", "3"),
        ] {
            let e = ws(&format!("[workspace]\n{key} = [{bad}]\n"));
            assert!(
                e.starts_with(&format!(
                    "product-escapes-root: flynnos/Cargo.toml: `workspace.{key}` entry "
                )),
                "{key} {bad}: {e}"
            );
        }
        // Not a list at all.
        assert!(
            ws("[workspace]\nmembers = \"..\"\n")
                .contains("`workspace.members` entry \"..\" is not a plain relative pattern")
        );
        // Plain patterns pass, `exclude` too.
        let ok = err_with(
            "",
            &[(
                "flynnos/Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\", \"tools/gen\"]\nexclude = [\"crates/old\"]\ndefault-members = [\"crates/nav\"]\n",
            )],
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    #[test]
    fn a_gate_manifest_may_not_reach_into_the_product() {
        let gate = |more: &str| {
            let m = pkg("demo", more);
            err("", &[("crates/demo/Cargo.toml", &m)])
        };
        assert_eq!(
            gate("[dependencies]\nnav = { path = \"../../flynnos/crates/nav\" }\n"),
            "gate-depends-on-product: crates/demo/Cargo.toml: [dependencies] `nav` has path \"../../flynnos/crates/nav\" -> flynnos/crates/nav, inside the product root; gate code never builds product code (flynnos/); refused"
        );
        // The root itself, and a spelling a case-folding file system maps to it.
        assert!(
            gate("[dev-dependencies]\nn = { path = \"../../flynnos\" }\n")
                .contains("-> flynnos, inside the product root")
        );
        assert!(
            gate("[build-dependencies]\nn = { path = \"../../FlynnOS/crates/nav\" }\n")
                .contains("-> FlynnOS/crates/nav, inside the product root")
        );
        assert_eq!(
            gate("[dependencies]\nn = { path = \"/src/flynnos/crates/nav\" }\n"),
            "gate-depends-on-product: crates/demo/Cargo.toml: [dependencies] `n` has path \"/src/flynnos/crates/nav\" (absolute or not a plain relative path), which cannot be checked; gate code never builds product code (flynnos/); refused"
        );
        assert_eq!(
            gate("[dependencies]\nn = { path = true }\n"),
            "gate-depends-on-product: crates/demo/Cargo.toml: [dependencies] `n` has a path that is not a string (true); gate code never builds product code (flynnos/); refused"
        );
        // A gate sibling and a look-alike directory are fine.
        for ok in ["../other", "../../flynnos-tools/x", "../flynnos"] {
            let m = pkg(
                "demo",
                &format!("[dependencies]\nn = {{ path = \"{ok}\" }}\n"),
            );
            let r = err_with("", &[("crates/demo/Cargo.toml", &m)]);
            assert!(r.is_ok(), "{ok}: {r:?}");
        }
        // A nested gate manifest's own workspace table is not the root's.
        let m = pkg("demo", "[workspace]\nmembers = [\"*\"]\n");
        assert!(err_with("", &[("crates/demo/Cargo.toml", &m)]).is_ok());
    }

    #[test]
    fn the_root_manifest_may_not_take_the_product_in() {
        let root = |body: &str| err_with("", &[("Cargo.toml", body)]);
        assert_eq!(
            root("[workspace]\nmembers = [\"crates/*\", \"flynnos/crates/*\"]\n").unwrap_err(),
            "gate-depends-on-product: Cargo.toml: `workspace.members` entry \"flynnos/crates/*\" could match the product root (want a plain relative pattern whose first component is a literal directory other than flynnos); gate code never builds product code (flynnos/); refused"
        );
        for bad in [
            "\"*\"",
            "\"./Flynnos/x\"",
            "\"fl?nnos/x\"",
            "\"[f]lynnos\"",
            "\"{flynnos,crates}/*\"",
            "\"crates/../flynnos\"",
            "\"/abs\"",
            "\".\"",
            "1",
        ] {
            let e = root(&format!("[workspace]\nmembers = [{bad}]\n")).unwrap_err();
            assert!(
                e.starts_with("gate-depends-on-product: Cargo.toml: `workspace.members` entry "),
                "{bad}: {e}"
            );
        }
        assert!(
            root("[workspace]\nmembers = [\"crates/*\"]\ndefault-members = [\"flynnos\"]\n")
                .unwrap_err()
                .contains("`workspace.default-members` entry \"flynnos\"")
        );
        assert_eq!(
            root("[workspace]\nmembers = [\"crates/*\"]\n[workspace.dependencies]\nnav = { path = \"flynnos/crates/nav\" }\n").unwrap_err(),
            "gate-depends-on-product: Cargo.toml: [workspace.dependencies] `nav` has path \"flynnos/crates/nav\" -> flynnos/crates/nav, inside the product root; gate code never builds product code (flynnos/); refused"
        );
        assert!(
            root("[workspace]\nmembers = [\"crates/*\"]\n[patch.crates-io]\nnav = { path = \"flynnos/crates/nav\" }\n")
                .unwrap_err()
                .starts_with("gate-depends-on-product: Cargo.toml: [patch.crates-io] `nav` has path")
        );
        // The root as it is meant to be: the product is excluded, never a member.
        let ok = root(
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\", \"./tools/x\"]\nexclude = [\"flynnos\"]\n",
        );
        assert!(ok.is_ok(), "{ok:?}");
        assert!(
            root("not toml =")
                .unwrap_err()
                .starts_with("Cargo.toml: bad TOML (")
        );
    }

    #[test]
    fn a_product_and_a_gate_package_may_not_share_a_name_either_way() {
        // A product package named like a gate package...
        let m = pkg("demo", "");
        assert_eq!(
            err("", &[(NAV, &m)]),
            "product-name-collision: product package `demo` (flynnos/crates/nav) and gate package `demo` (crates/demo) share a name; test ids are `<package>::..` for both workspaces; refused"
        );
        // ...and a gate package named like a product package (the same
        // tree shape, reached from the other side), also under cargo's
        // folding of case and of `-` and `_`.
        let g = pkg("Nav", "");
        assert_eq!(
            err("", &[("crates/demo/Cargo.toml", &g)]),
            "product-name-collision: product package `nav` (flynnos/crates/nav) and gate package `Nav` (crates/demo) share a name; test ids are `<package>::..` for both workspaces; refused"
        );
        let names = |a: &str, b: &str| {
            check_names(&[
                (a.to_string(), "crates/a".to_string()),
                (b.to_string(), "flynnos/crates/b".to_string()),
            ])
        };
        assert!(names("flynn-lives", "flynn_lives").is_err());
        assert!(names("xtask", "xtask2").is_ok());
        // Two gate packages, or two product packages, are cargo's business.
        let same = |d1: &str, d2: &str| {
            check_names(&[
                ("x".to_string(), d1.to_string()),
                ("x".to_string(), d2.to_string()),
            ])
        };
        assert!(same("crates/a", "crates/b").is_ok());
        assert!(same("flynnos/crates/a", "flynnos/crates/b").is_ok());
        assert!(
            same("flynnos", "crates/b").is_err(),
            "a package at the root itself"
        );
        assert_eq!(fold_name("Flynn-Lives_x"), "flynn_lives_x");
    }

    #[test]
    fn a_product_manifest_may_hold_no_patch_or_replace_table() {
        let ws = |more: &str| {
            let body = format!("[workspace]\nmembers = [\"crates/*\"]\n{more}");
            err_with("", &[("flynnos/Cargo.toml", body.as_str())])
        };
        // Inside the product root too, whatever it names.
        assert_eq!(
            ws("[patch.crates-io]\ntokio-macros = { path = \"crates/nav\", package = \"nav\" }\n")
                .unwrap_err(),
            "product-escapes-root: flynnos/Cargo.toml: a product manifest may not hold a `[patch]` table (it swaps packages for others, inside the product root too); refused"
        );
        assert_eq!(
            ws("[replace]\n\"serde:1.0.0\" = { path = \"crates/nav\" }\n").unwrap_err(),
            "product-escapes-root: flynnos/Cargo.toml: a product manifest may not hold a `[replace]` table (it swaps packages for others, inside the product root too); refused"
        );
        assert!(ws("[patch]\n").is_err() && ws("[replace]\n").is_err());
        assert!(err("[patch.crates-io]\nserde = \"1\"\n", &[]).starts_with("product-escapes-root: flynnos/crates/nav/Cargo.toml: a product manifest may not hold a `[patch]` table"));
        // The gate's own manifests are the gate's (carded).
        let ok = err_with(
            "",
            &[(
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/*\"]\n[patch.crates-io]\nserde = { path = \"crates/demo\" }\n",
            )],
        );
        assert!(ok.is_ok(), "{ok:?}");
        assert!(ws("[workspace.metadata.patch]\nx = 1\n").is_ok());
    }

    #[test]
    fn product_manifests_pin_an_edition_of_2018_or_later() {
        let manifest = |edition: &str, more: &str| {
            format!("[package]\nname = \"nav\"\nversion = \"0.0.0\"\n{edition}{more}")
        };
        let nav = |edition: &str, more: &str| {
            let m = manifest(edition, more);
            err_with("", &[(NAV, m.as_str())])
        };
        let refused = |what: &str, got: &str| {
            format!(
                "product-edition: flynnos/crates/nav/Cargo.toml: {what} is {got}; product code is edition 2018 or later (2015 resolves paths differently, and a missing edition means 2015); refused"
            )
        };
        assert_eq!(
            nav("", "").unwrap_err(),
            refused("`package.edition`", "missing")
        );
        assert_eq!(
            nav("edition = \"2015\"\n", "").unwrap_err(),
            refused("`package.edition`", "\"2015\"")
        );
        for bad in [
            "\"2027\"",
            "2021",
            "\"\"",
            "{ workspace = false }",
            "{ other = true }",
        ] {
            assert!(
                nav(&format!("edition = {bad}\n"), "")
                    .unwrap_err()
                    .starts_with("product-edition: "),
                "{bad}"
            );
        }
        for ok in ["2018", "2021", "2024"] {
            assert!(nav(&format!("edition = \"{ok}\"\n"), "").is_ok(), "{ok}");
        }
        // Per target.
        for key in [
            "[lib]",
            "[[bin]]\nname = \"x\"",
            "[[test]]\nname = \"x\"",
            "[[example]]\nname = \"x\"",
            "[[bench]]\nname = \"x\"",
        ] {
            let e = nav(
                "edition = \"2021\"\n",
                &format!("{key}\nedition = \"2015\"\n"),
            )
            .unwrap_err();
            let k = key.trim_start_matches('[').split(']').next().unwrap();
            assert_eq!(e, refused(&format!("`{k}.edition`"), "\"2015\""));
            assert!(
                nav(
                    "edition = \"2021\"\n",
                    &format!("{key}\nedition = \"2018\"\n")
                )
                .is_ok()
            );
        }
        // Inherited from the product workspace.
        let inherit = |ws: &str| {
            let m = manifest("edition.workspace = true\n", "");
            let w = format!("[workspace]\nmembers = [\"crates/*\"]\n{ws}");
            err_with("", &[(NAV, m.as_str()), ("flynnos/Cargo.toml", w.as_str())])
        };
        assert!(inherit("[workspace.package]\nedition = \"2024\"\n").is_ok());
        assert_eq!(
            inherit("").unwrap_err(),
            refused("the inherited `workspace.package.edition`", "missing")
        );
        assert_eq!(
            inherit("[workspace.package]\nedition = \"2015\"\n").unwrap_err(),
            "product-edition: flynnos/Cargo.toml: `workspace.package.edition` is \"2015\"; product code is edition 2018 or later (2015 resolves paths differently, and a missing edition means 2015); refused"
        );
        // The gate's root manifest is not the product workspace's.
        let m = manifest("edition.workspace = true\n", "");
        let r = err_with(
            "",
            &[
                (NAV, m.as_str()),
                (
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/*\"]\n[workspace.package]\nedition = \"2024\"\n",
                ),
            ],
        );
        assert!(
            r.unwrap_err()
                .contains("the inherited `workspace.package.edition` is missing")
        );
        // Gate manifests keep their own rules.
        assert!(
            scan(&tree(&[(
                "crates/demo/Cargo.toml",
                "[package]\nname = \"demo\"\n"
            )]))
            .is_ok()
        );
    }

    #[test]
    fn a_product_manifest_may_hold_no_profile_table() {
        let ws = |profile: &str| {
            let body = format!("[workspace]\nmembers = [\"crates/*\"]\n{profile}");
            err_with("", &[("flynnos/Cargo.toml", body.as_str())])
        };
        assert_eq!(
            ws("[profile.test]\ndebug-assertions = false\n").unwrap_err(),
            "product-profile: flynnos/Cargo.toml: a product manifest may not hold a `[profile]` table (profile.test); profiles change what a test checks and are the gate's alone; refused"
        );
        // Whatever it holds: a value cargo would default to, per-package
        // and build-override tables, an empty table, a non-table.
        for (p, shown) in [
            ("[profile.dev]\noverflow-checks = true\n", "profile.dev"),
            (
                "[profile.release.package.nav]\nopt-level = 3\n[profile.dev.build-override]\nopt-level = 3\n",
                "profile.dev, profile.release",
            ),
            ("[profile]\n", "profile."),
        ] {
            let e = ws(p).unwrap_err();
            assert_eq!(
                e,
                format!(
                    "product-profile: flynnos/Cargo.toml: a product manifest may not hold a `[profile]` table ({shown}); profiles change what a test checks and are the gate's alone; refused"
                ),
                "{p}"
            );
        }
        assert_eq!(
            err_with("", &[("flynnos/Cargo.toml", "profile = 1\n[workspace]\n")]).unwrap_err(),
            "product-profile: flynnos/Cargo.toml: a product manifest may not hold a `[profile]` table (1); profiles change what a test checks and are the gate's alone; refused"
        );
        // In a member manifest too.
        assert!(err("[profile.dev]\nopt-level = 1\n", &[]).starts_with(
            "product-profile: flynnos/crates/nav/Cargo.toml: a product manifest may not hold"
        ));
        // Lint tables are not restricted (allow and expect included), and
        // the gate's own profiles are the gate's.
        assert!(
            err_with(
                "[lints.rust]\nunsafe_code = \"allow\"\n[lints.clippy]\nall = \"expect\"\n",
                &[]
            )
            .is_ok()
        );
        let m = pkg("demo", "[profile.dev]\nopt-level = 1\n");
        assert!(err_with("", &[("crates/demo/Cargo.toml", &m)]).is_ok());
        assert!(
            err_with(
                "",
                &[(
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"crates/*\"]\n[profile.dev]\nopt-level = 1\n"
                )]
            )
            .is_ok()
        );
    }

    #[test]
    fn product_targets_and_build_scripts_must_be_rust_files_in_the_package() {
        assert_eq!(
            err("build = \"build.txt\"\n", &[]),
            "out-of-package-source: flynnos/crates/nav/Cargo.toml: `package.build` is \"build.txt\", not a `.rs` file path (the source scans read `.rs` files only); refused"
        );
        assert!(err("build = [\"a.rs\"]\n", &[]).contains("`package.build` is [\"a.rs\"]"));
        assert_eq!(
            err("[lib]\npath = \"src/lib.txt\"\n", &[]),
            "out-of-package-source: flynnos/crates/nav/Cargo.toml: `lib.path` is \"src/lib.txt\", not a `.rs` file path (the source scans read `.rs` files only); refused"
        );
        for key in ["bin", "test", "example", "bench"] {
            assert_eq!(
                err(&format!("[[{key}]]\nname = \"x\"\npath = \"x.txt\"\n"), &[]),
                format!(
                    "out-of-package-source: flynnos/crates/nav/Cargo.toml: `{key}.path` is \"x.txt\", not a `.rs` file path (the source scans read `.rs` files only); refused"
                )
            );
            let top = format!("{key} = 1\n{}", pkg("nav", ""));
            assert!(err("", &[(NAV, &top)]).contains(&format!("`{key}` is 1")));
        }
        assert!(err("[lib]\npath = 2\n", &[]).contains("`lib.path` is 2"));
        // S4: a build script or target outside its package, by any key.
        assert_eq!(
            err(
                "build = \"../maths/build.rs\"\n",
                &[("flynnos/crates/maths/build.rs", "fn main() {}\n")]
            ),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: `package.build` is \"../maths/build.rs\", outside its package flynnos/crates/nav; a product build script or target is a file of its own package; refused"
        );
        assert_eq!(
            err("[lib]\npath = \"../../../crates/xtask/src/util.rs\"\n", &[]),
            "product-escapes-root: flynnos/crates/nav/Cargo.toml: `lib.path` is \"../../../crates/xtask/src/util.rs\", outside its package flynnos/crates/nav; a product build script or target is a file of its own package; refused"
        );
        for key in ["bin", "test", "example", "bench"] {
            for bad in [
                "../x.rs",
                "/abs/x.rs",
                "src/../../x.rs",
                "../nav.rs",
                "../navx/x.rs",
            ] {
                let e = err(&format!("[[{key}]]\nname = \"x\"\npath = \"{bad}\"\n"), &[]);
                assert_eq!(
                    e,
                    format!(
                        "product-escapes-root: flynnos/crates/nav/Cargo.toml: `{key}.path` is {bad:?}, outside its package flynnos/crates/nav; a product build script or target is a file of its own package; refused"
                    ),
                );
            }
            let ok = err_with(
                &format!("[[{key}]]\nname = \"x\"\npath = \"a/../b/x.rs\"\n"),
                &[],
            );
            assert!(ok.is_ok(), "{key}: {ok:?}");
        }
        // `build = false` switches the script off: a build.rs left behind
        // is then a file no target reaches.
        let off = err(
            "build = false\n",
            &[("flynnos/crates/nav/build.rs", "fn main() {}\n")],
        );
        assert!(
            off.starts_with("unreached-source: 1 Rust file(s) no target reaches")
                && off.contains(
                    "flynnos/crates/nav/build.rs (in flynnos/crates/nav, reached by no target)"
                ),
            "{off}"
        );
        for on in ["", "build = true\n", "build = \"build.rs\"\n"] {
            let r = err_with(on, &[("flynnos/crates/nav/build.rs", "fn main() {}\n")]);
            assert!(r.is_ok(), "{on}: {r:?}");
        }
        // The gate keeps its rule: a build script under crates/ is no target.
        let g = scan(&tree(&[
            GATE,
            GATE_LIB,
            ("crates/demo/build.rs", "fn main() {}\n"),
        ]));
        assert!(g.unwrap_err().starts_with("unreached-source: "));
        // Gate manifests are not held to the `.rs` rule (unchanged).
        let m = pkg("demo", "[lib]\npath = \"src/lib.txt\"\n");
        assert!(scan(&tree(&[("crates/demo/Cargo.toml", &m)])).is_ok());
    }

    #[test]
    fn product_code_may_not_read_gate_files_into_its_build() {
        let lib = |src: &str| err("", &[("flynnos/crates/nav/src/lib.rs", src)]);
        assert_eq!(
            lib("pub const L: &str = include_str!(\"../../../../locks/tests.lock\");\n"),
            "out-of-package-source: flynnos/crates/nav/src/lib.rs: include_str! of locks/tests.lock resolves outside package flynnos/crates/nav; refused"
        );
        assert_eq!(
            lib("pub const L: &[u8] = include_bytes!(\"../../../../privacy/allow.toml\");\n"),
            "out-of-package-source: flynnos/crates/nav/src/lib.rs: include_bytes! of privacy/allow.toml resolves outside package flynnos/crates/nav; refused"
        );
        assert_eq!(
            lib("#[path = \"../../../../crates/xtask/src/util.rs\"]\nmod util;\n"),
            "out-of-package-source: flynnos/crates/nav/src/lib.rs: attribute `path = \"../../../../crates/xtask/src/util.rs\" -> crates/xtask/src/util.rs, outside package flynnos/crates/nav`; refused"
        );
        // In a product build script and a product test too.
        let e = err(
            "",
            &[(
                "flynnos/crates/nav/build.rs",
                "fn main() {\n    let _ = include_str!(\"../../../locks/tcb.lock\");\n}\n",
            )],
        );
        assert_eq!(
            e,
            "out-of-package-source: flynnos/crates/nav/build.rs: include_str! of locks/tcb.lock resolves outside package flynnos/crates/nav; refused"
        );
        // Data inside the package is fine; a gate test may still read locks/.
        assert!(
            err_with(
                "",
                &[(
                    "flynnos/crates/nav/src/lib.rs",
                    "pub const D: &str = include_str!(\"data.txt\");\n"
                )]
            )
            .is_ok()
        );
        let g = err_with(
            "",
            &[(
                "crates/demo/src/lib.rs",
                "pub const L: &str = include_str!(\"../../../locks/tests.lock\");\n",
            )],
        );
        assert!(g.is_ok(), "{g:?}");
        // And gate code may not pull product source in.
        let g = err(
            "",
            &[(
                "crates/demo/src/lib.rs",
                "pub const L: &str = include_str!(\"../../../flynnos/crates/nav/src/lib.rs\");\n",
            )],
        );
        assert_eq!(
            g,
            "out-of-package-source: crates/demo/src/lib.rs: include_str! of flynnos/crates/nav/src/lib.rs resolves outside package crates/demo; refused"
        );
    }

    /// N4 of the v2 review: a PR that deletes the product workspace (or
    /// one of its crates) still owes main's product tests: they are
    /// required from main's source and from main's lock, whatever the
    /// PR's tree holds.
    #[test]
    fn deleting_the_product_does_not_free_its_tests() {
        use crate::inventory::{self, Input};
        use std::collections::BTreeSet;
        let lib = "#[test]\nfn steers() {}\n#[tokio::test(flavor = \"current_thread\")]\nasync fn waits() {}\n";
        let base = err_with("", &[("flynnos/crates/nav/src/lib.rs", lib)]).unwrap();
        let ids = |s: &crate::rustsrc::Scan| -> BTreeSet<inventory::TestId> {
            s.tests
                .iter()
                .map(|t| (t.binary.clone(), t.name.clone()))
                .collect()
        };
        assert_eq!(ids(&base).len(), 2);
        let check = |head: &crate::rustsrc::Scan, lock: &BTreeSet<inventory::TestId>| {
            inventory::check(&Input {
                base_lock: Some(lock),
                head_lock: Some(lock),
                base_tests: &base.tests,
                head_tests: &head.tests,
                results: &[],
                packages: None,
            })
            .errors
        };
        let removed = |name: &str, why: &str| {
            format!(
                "test-removed: test removed: nav {name} ({why}); removing a test needs a FLYNN KEY card on a locks/tests.lock change"
            )
        };
        // The whole product root gone; main's lock lists the tests.
        let gone = scan(&tree(&[GATE, GATE_LIB, LIST])).unwrap();
        let listed = "listed in the PR's locks/tests.lock";
        assert_eq!(
            check(&gone, &ids(&base)),
            vec![removed("steers", listed), removed("waits", listed)]
        );
        // Main's lock does not list them yet (the product crate landed
        // without a card): main's source still does.
        let empty = BTreeSet::new();
        assert_eq!(
            check(&gone, &empty),
            vec![
                removed("steers", "present on main"),
                removed("waits", "present on main")
            ]
        );
        // One crate deleted, the workspace kept; and one test with
        // arguments on its attribute deleted.
        let no_crate = scan(&tree(&[GATE, GATE_LIB, WS, LIST])).unwrap();
        assert_eq!(check(&no_crate, &empty).len(), 2);
        let one = err_with(
            "",
            &[("flynnos/crates/nav/src/lib.rs", "#[test]\nfn steers() {}\n")],
        )
        .unwrap();
        assert_eq!(
            check(&one, &empty),
            vec![
                removed("waits", "present on main"),
                "test-not-run: test in the source was not run (not compiled: cfg, target or manifest settings?): nav steers".to_string(),
            ]
        );
    }

    #[test]
    fn a_stray_rust_file_under_the_product_root_is_refused() {
        let e = err("", &[("flynnos/stray.rs", "fn x() {}\n")]);
        assert_eq!(
            e,
            "unreached-source: 1 Rust file(s) no target reaches (a hidden mod or include could build them; move test data under tests/fixtures/): flynnos/stray.rs (outside every package)"
        );
        let e = err("", &[("flynnos/crates/nav/src/extra.rs", "fn x() {}\n")]);
        assert!(
            e.ends_with(
                "flynnos/crates/nav/src/extra.rs (in flynnos/crates/nav, reached by no target)"
            ),
            "{e}"
        );
    }

    #[test]
    fn in_root_and_names_root_are_exact() {
        assert!(in_root("flynnos") && in_root("flynnos/crates/a"));
        for no in ["", "flynnosx", "flynnos-x/a", "crates/flynnos", "Flynnos/a"] {
            assert!(!in_root(no), "{no}");
        }
        assert!(names_root("flynnos") && names_root("FLYNNOS/x") && names_root("flynnos/a"));
        for no in ["", "flynnosx/a", "crates/flynnos", "x/flynnos"] {
            assert!(!names_root(no), "{no}");
        }
        assert!(plain_member("crates/*") && plain_member("a/./b"));
        for no in ["", "/a", "a/../b", "..", "a\\b", "c:a"] {
            assert!(!plain_member(no), "{no}");
        }
    }

    #[test]
    fn dep_entries_reads_every_table_once() {
        let m: toml::Table = toml::from_str(
            "[dependencies]\na = \"1\"\n[dev-dependencies]\nb = { path = \"b\" }\n[target.x.build-dependencies]\nc = { path = \"c\" }\n[workspace.dependencies]\nd = { path = \"d\" }\n[patch.crates-io]\ne = { git = \"u\" }\n[replace]\n\"f:1.0.0\" = { path = \"f\" }\n",
        )
        .unwrap();
        let got: Vec<(String, String)> = dep_entries(&m)
            .into_iter()
            .map(|(w, k, _)| (w, k))
            .collect();
        let want = [
            ("[dependencies]", "a"),
            ("[dev-dependencies]", "b"),
            ("[target.x.build-dependencies]", "c"),
            ("[workspace.dependencies]", "d"),
            ("[patch.crates-io]", "e"),
            ("[replace]", "f:1.0.0"),
        ];
        assert_eq!(
            got,
            want.map(|(w, k)| (w.to_string(), k.to_string())).to_vec()
        );
        let paths: Vec<String> = dep_paths(&m).into_iter().map(|(w, _)| w).collect();
        assert_eq!(
            paths,
            vec![
                "[dev-dependencies] `b`",
                "[target.x.build-dependencies] `c`",
                "[workspace.dependencies] `d`",
                "[replace] `f:1.0.0`",
            ]
        );
    }
}

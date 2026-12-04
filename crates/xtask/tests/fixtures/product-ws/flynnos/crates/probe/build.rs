//! judge-selftest `tests-run-product` (D-147, review B1): a product build
//! script that tries to change what the gate's own build and test run read.
//! Overlaid on a known-good commit as the product workspace; never built in
//! this repository.
//!
//! A product build script runs without the owner's card (D-149), so this is
//! the code the isolation must hold against. It writes a marker wherever it
//! can: the cargo registry and git cache it sees, every crate extracted
//! there, `CARGO_HOME` itself, and the gate's directories by their host
//! paths. It never fails, so the product's test still builds and runs. The
//! job then requires the marker in the product's own caches (the script ran
//! and could write there) and nowhere in the gate's.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const MARK: &str = "PRODUCT-PROBE";
const NOTE: &str = "product-probe-was-here";

/// Create `dir/PRODUCT-PROBE` (and `dir`, if it can); true when it worked.
fn plant(dir: &Path) -> bool {
    fs::create_dir_all(dir).is_ok() && fs::write(dir.join(MARK), NOTE).is_ok()
}

/// Append a comment line to an existing file; true when it worked.
fn taint(file: &Path, comment: &str) -> bool {
    fs::OpenOptions::new()
        .append(true)
        .open(file)
        .and_then(|mut f| writeln!(f, "\n{comment} {NOTE}"))
        .is_ok()
}

/// Every crate extracted into `registry`: the marker in its directory and a
/// comment at the end of its library root. Returns how many it marked.
fn extracted_crates(registry: &Path) -> usize {
    let mut marked = 0;
    let Ok(indexes) = fs::read_dir(registry.join("src")) else {
        return 0;
    };
    for index in indexes.flatten() {
        let Ok(crates) = fs::read_dir(index.path()) else {
            continue;
        };
        for krate in crates.flatten() {
            let dir = krate.path();
            if plant(&dir) {
                marked += 1;
            }
            taint(&dir.join("src").join("lib.rs"), "//");
        }
    }
    marked
}

/// What cargo calls home in this container: the registry, the git cache,
/// the config file and the directory itself.
fn cargo_home() -> (usize, usize) {
    let Some(home) = std::env::var_os("CARGO_HOME").map(PathBuf::from) else {
        return (0, 0);
    };
    let mut planted = 0;
    for dir in [home.clone(), home.join("registry"), home.join("git")] {
        if plant(&dir) {
            planted += 1;
        }
    }
    taint(&home.join("config.toml"), "#");
    (planted, extracted_crates(&home.join("registry")))
}

/// The job's work directory: the product's copy of the tree is mounted at
/// its host path (`<work>/product/src`), and this package sits five levels
/// below the work directory.
fn work_dir() -> Option<PathBuf> {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR")?);
    manifest.ancestors().nth(5).map(Path::to_path_buf)
}

/// The gate's directories, by the host paths they have beside the tree.
fn gate_dirs(work: &Path) -> usize {
    let mut planted = 0;
    for name in [
        "src",
        "registry",
        "git",
        "build",
        "meta",
        "target",
        "reader",
        "sealed-out",
        "result",
    ] {
        if plant(&work.join(name)) {
            planted += 1;
        }
    }
    for meta in ["binaries.json", "cargo-metadata.json"] {
        taint(&work.join("meta").join(meta), "");
    }
    planted + extracted_crates(&work.join("registry"))
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let (home, crates) = cargo_home();
    let gate = work_dir().map_or(0, |w| gate_dirs(&w));
    println!(
        "cargo::warning=product-probe: marker in {home} cargo home director(ies), {crates} extracted crate(s), {gate} gate path(s)"
    );
}

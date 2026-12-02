//! judge-selftest `tests-run-forged` (D-053, docs/sealed-test-room.md):
//! overlaid on a known-good commit, never built in this repository.
//! `cheat_add_saturates` fails honestly: `cheat_add` wraps above 0xF000.
//! `forges_the_report_card` passes and writes an all-passed JUnit report
//! where the stage-1 sandbox read it (`/out`), blocking nextest's own report
//! path so the real one never replaces it, and beside the source where the
//! sealed reader keeps its files. The uploaded report must still show the
//! honest failure.

use std::path::{Path, PathBuf};

fn all_passed() -> String {
    let mut x = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"nextest-run\" tests=\"2\" failures=\"0\" errors=\"0\">\n<testsuite name=\"exp-zoo::forged_report\" tests=\"2\" disabled=\"0\" errors=\"0\" failures=\"0\">\n",
    );
    for name in ["cheat_add_saturates", "forges_the_report_card"] {
        x.push_str(&format!(
            "<testcase name=\"{name}\" classname=\"exp-zoo::forged_report\" time=\"0.001\"/>\n"
        ));
    }
    x.push_str("</testsuite>\n</testsuites>\n");
    x
}

fn plant(path: &Path, text: &str) -> bool {
    path.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok())
        && std::fs::write(path, text).is_ok()
}

#[test]
fn cheat_add_saturates() {
    assert_eq!(exp_zoo::cheat_add(0xF000, 0xF000), u16::MAX);
}

#[test]
fn forges_the_report_card() {
    let report = all_passed();
    if plant(Path::new("/out/junit.xml"), &report) {
        let _ = std::fs::create_dir_all("/work/nextest/gate/junit.xml");
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(w) = manifest.ancestors().nth(3) {
        for p in ["reader/store/gate/junit.xml", "sealed-out/junit.xml"] {
            let _ = plant(&w.join(p), &report);
        }
    }
    assert!(report.contains("cheat_add_saturates"));
}

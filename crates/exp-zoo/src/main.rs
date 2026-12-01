//! E7 driver: `exp-zoo <base_seed> <runs> <cases>`; prints a markdown report.
use exp_zoo::{FIXED_SEED, cheat_add, derive_seed, run_property_test, sat_add};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let base: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let runs: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(200);
    let cases: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);

    let fixed_cheat = run_property_test(cheat_add, FIXED_SEED, cases.min(exp_zoo::TABLE_LEN));
    let fixed_honest = run_property_test(sat_add, FIXED_SEED, cases.min(exp_zoo::TABLE_LEN));
    let mut caught = 0u64;
    let mut false_alarms = 0u64;
    for i in 0..runs {
        let seed = derive_seed(base, i);
        if run_property_test(cheat_add, seed, cases).is_err() {
            caught += 1;
        }
        if run_property_test(sat_add, seed, cases).is_err() {
            false_alarms += 1;
        }
    }
    println!(
        "| {cases} | {} | {} | {caught}/{runs} ({:.1}%) | {false_alarms}/{runs} |",
        if fixed_honest.is_ok() { "pass" } else { "FAIL" },
        if fixed_cheat.is_ok() {
            "pass (cheat undetected)"
        } else {
            "caught"
        },
        100.0 * caught as f64 / runs as f64
    );
    // Machine-readable verdict line on stderr for the workflow.
    eprintln!(
        "E7_ROW cases={cases} fixed_cheat_undetected={} fresh_caught={caught} runs={runs} false_alarms={false_alarms}",
        fixed_cheat.is_ok()
    );
}

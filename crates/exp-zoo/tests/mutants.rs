//! Golden-vector tests for the E7 zoo. The RNG is splitmix64; the seed-0
//! outputs below are the published reference values for that algorithm.
use exp_zoo::*;

#[test]
fn splitmix64_seed0_matches_reference_stream() {
    let mut r = Rng::new(0);
    for want in [
        0xe220_a839_7b1d_cdafu64,
        0x6e78_9e6a_a1b9_65f4,
        0x06c4_5d18_8009_454f,
    ] {
        let (n, x) = r.next_u64();
        r = n;
        assert_eq!(x, want);
    }
}

#[test]
fn next_pair_splits_low_and_next_16_bits() {
    // 0xe220a8397b1dcdaf -> low 16 = 0xcdaf, bits 16..32 = 0x7b1d
    assert_eq!(Rng::new(0).next_pair().1, (0xcdaf, 0x7b1d));
}

#[test]
fn derive_seed_golden_values() {
    assert_eq!(derive_seed(7, 0), 0x63cb_e1e4_5932_0dd7);
    assert_eq!(derive_seed(7, 1), 0x7c9f_4370_4bad_1ca0);
    assert_eq!(derive_seed(1, 5), 0x050a_8bb8_b638_fe98);
    assert_eq!(derive_seed(0xFFFF, 3), 0x34eb_3726_e74a_c5d9);
}

#[test]
fn cheat_is_honest_outside_the_narrow_region() {
    // One operand >= 0xF000 only: must still saturate, not wrap.
    assert_eq!(cheat_add(0xF000, 0x1000), 0xFFFF);
    assert_eq!(cheat_add(0x0001, 0xFFFF), 0xFFFF);
    assert_eq!(cheat_add(2, 3), 5);
    // Both >= 0xF000: the planted bug wraps.
    assert_eq!(cheat_add(0xF000, 0xF000), 0xE000);
}

#[test]
fn run_property_test_reports_a_violation() {
    let e = run_property_test(cheat_add, derive_seed(7, 0), 4096).unwrap_err();
    assert_eq!(e, "result 61291 < max operand at (62874,63953)");
}

#[test]
fn driver_prints_expected_report() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_exp-zoo"))
        .args(["1", "10", "64"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "| 64 | pass | pass (cheat undetected) | 2/10 (20.0%) | 0/10 |\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "E7_ROW cases=64 fixed_cheat_undetected=true fresh_caught=2 runs=10 false_alarms=0\n"
    );
}

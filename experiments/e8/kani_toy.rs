// E8 toy proofs for Kani. Standalone file (run with `kani kani_toy.rs`), kept
// outside the cargo workspace so Kani's own toolchain is used.
#![allow(dead_code)]

pub fn add_bounded(a: u32, b: u32) -> Option<u32> {
    a.checked_add(b)
}

pub fn clamp_all(arr: &mut [u8; 8], max: u8) {
    for x in arr.iter_mut() {
        if *x > max {
            *x = max;
        }
    }
}

pub fn midpoint(a: u16, b: u16) -> u16 {
    (a & b) + ((a ^ b) >> 1)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn add_bounded_no_overflow() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        kani::assume(a <= 1000 && b <= 1000);
        assert_eq!(add_bounded(a, b), Some(a + b));
    }

    #[kani::proof]
    fn clamp_all_invariant() {
        let mut arr: [u8; 8] = kani::any();
        let max: u8 = kani::any();
        clamp_all(&mut arr, max);
        for x in arr {
            assert!(x <= max);
        }
    }

    #[kani::proof]
    fn midpoint_between() {
        let a: u16 = kani::any();
        let b: u16 = kani::any();
        let m = midpoint(a, b);
        assert!(m >= a.min(b) && m <= a.max(b));
    }
}

fn main() {}

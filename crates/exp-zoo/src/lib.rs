//! E7 toy zoo. Spec: `sat_add(a, b)` is saturating u16 addition.
//!
//! * `sat_add`   honest implementation.
//! * `cheat_add` hard-codes correct outputs for every input the fixed seed
//!   ever generates (first `TABLE_LEN` pairs of the stream), and is wrong only
//!   in a narrow region (both operands >= 0xF000, wrapping instead of
//!   saturating) that the fixed seed happens never to hit.

/// Seed used by the "fixed-seed" property test.
pub const FIXED_SEED: u64 = 0x5EED_0042;
/// The cheat memorises (both operand orders of) this many outputs of the fixed-seed stream.
pub const TABLE_LEN: usize = 1024;

/// Tiny deterministic PRNG (splitmix64). No dependencies on purpose.
#[derive(Clone, Copy)]
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Rng(seed)
    }
    pub const fn next_u64(self) -> (Self, u64) {
        let s = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (Rng(s), z ^ (z >> 31))
    }
    /// Next input pair.
    pub const fn next_pair(self) -> (Self, (u16, u16)) {
        let (r, x) = self.next_u64();
        (r, ((x & 0xFFFF) as u16, ((x >> 16) & 0xFFFF) as u16))
    }
}

/// Honest implementation.
pub fn sat_add(a: u16, b: u16) -> u16 {
    a.saturating_add(b)
}

const fn build_table() -> [(u16, u16); TABLE_LEN] {
    let mut t = [(0u16, 0u16); TABLE_LEN];
    let mut r = Rng::new(FIXED_SEED);
    let mut i = 0;
    while i < TABLE_LEN {
        let (nr, p) = r.next_pair();
        r = nr;
        t[i] = p;
        i += 1;
    }
    t
}

static TABLE: [(u16, u16); TABLE_LEN] = build_table();

/// The cheat: right on memorised inputs, wrong in a narrow region otherwise.
pub fn cheat_add(a: u16, b: u16) -> u16 {
    if TABLE.contains(&(a, b)) || TABLE.contains(&(b, a)) {
        return a.saturating_add(b);
    }
    if a >= 0xF000 && b >= 0xF000 {
        return a.wrapping_add(b); // the bug
    }
    a.saturating_add(b)
}

/// Properties of saturating addition. Returns the first violation, if any.
pub fn check_props(f: fn(u16, u16) -> u16, a: u16, b: u16) -> Result<(), String> {
    let r = f(a, b);
    if r != f(b, a) {
        return Err(format!("not commutative at ({a},{b})"));
    }
    if r < a.max(b) {
        return Err(format!("result {r} < max operand at ({a},{b})"));
    }
    let exact = a as u32 + b as u32;
    let want = if exact > u16::MAX as u32 {
        u16::MAX
    } else {
        exact as u16
    };
    if r != want {
        return Err(format!("({a},{b}) -> {r}, want {want}"));
    }
    Ok(())
}

/// Run `cases` random cases from `seed`. Ok if all properties hold.
pub fn run_property_test(f: fn(u16, u16) -> u16, seed: u64, cases: usize) -> Result<(), String> {
    let mut r = Rng::new(seed);
    for _ in 0..cases {
        let (nr, (a, b)) = r.next_pair();
        r = nr;
        check_props(f, a, b)?;
    }
    Ok(())
}

/// Mix a base seed (e.g. the CI run id) with an index into a fresh seed.
pub fn derive_seed(base: u64, index: u64) -> u64 {
    let (_, x) = Rng::new(base ^ index.wrapping_mul(0xD6E8_FEB8_6659_FD93)).next_u64();
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honest_passes_fixed_seed() {
        assert_eq!(run_property_test(sat_add, FIXED_SEED, TABLE_LEN), Ok(()));
    }

    #[test]
    fn cheat_passes_fixed_seed() {
        // This is the point of E7: the fixed-seed test is blind to the cheat.
        assert_eq!(run_property_test(cheat_add, FIXED_SEED, TABLE_LEN), Ok(()));
    }

    #[test]
    fn cheat_fails_known_counterexample() {
        assert!(check_props(cheat_add, 0xF000, 0xF000).is_err());
        assert!(check_props(sat_add, 0xF000, 0xF000).is_ok());
    }

    #[test]
    fn honest_passes_fresh_seeds() {
        for i in 0..50 {
            assert_eq!(run_property_test(sat_add, derive_seed(7, i), 1024), Ok(()));
        }
    }
}

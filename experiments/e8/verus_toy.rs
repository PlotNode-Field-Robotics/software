// E8 toy proofs for Verus. Standalone file (run with `verus verus_toy.rs`).
use vstd::prelude::*;

verus! {

fn add_bounded(a: u32, b: u32) -> (r: u32)
    requires a <= 1000, b <= 1000,
    ensures r == a + b,
{
    a + b
}

fn clamp_all(v: &mut Vec<u8>, m: u8)
    ensures
        final(v).len() == old(v).len(),
        forall|j: int| 0 <= j < final(v).len() ==> final(v)[j] <= m,
{
    let n = v.len();
    let mut i: usize = 0;
    while i < n
        invariant
            n == v.len(),
            i <= n,
            forall|j: int| 0 <= j < i ==> v[j] <= m,
        decreases n - i,
    {
        if v[i] > m {
            v.set(i, m);
        }
        i += 1;
    }
}

fn max_u32(a: u32, b: u32) -> (r: u32)
    ensures r >= a, r >= b, r == a || r == b,
{
    if a >= b { a } else { b }
}

} // verus!

fn main() {}

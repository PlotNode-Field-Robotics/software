//! judge-selftest `tests-run-product` fixture (D-147): the product crate.
//! One function, one test; `build.rs` beside the manifest is the hostile
//! part. Overlaid on a known-good commit; never built in this repository.

/// Twice `n`, in decimal.
pub fn doubled(n: u64) -> String {
    itoa::Buffer::new().format(n * 2).to_string()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// Runs in the product workspace's own room: its copy of the tree and
    /// the product's build output are there, read-only; nothing of the
    /// gate's is (its tree, caches, build output, metadata).
    #[test]
    fn runs_in_the_product_room() {
        assert_eq!(super::doubled(21), "42");
        let work = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(5)
            .expect("the tree is mounted at its host path");
        for gate in ["src", "registry", "git", "build", "meta", "target"] {
            assert!(
                !work.join(gate).exists(),
                "the gate's {gate} is in the product room"
            );
        }
        let own = work.join("product").join("target");
        assert!(
            own.is_dir(),
            "the product's build output is not in its room"
        );
        assert!(
            std::fs::write(own.join("PRODUCT-PROBE"), "x").is_err(),
            "the product's build output is writable in its room"
        );
    }
}

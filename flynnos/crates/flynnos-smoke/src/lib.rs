//! The first FlynnOS product crate. It exists to prove that a product PR
//! lands through the gate without the owner's card (D-147, PR 2).

/// The name the product answers to.
pub fn name() -> &'static str {
    "FlynnOS"
}

#[cfg(test)]
mod tests {
    use super::name;

    #[test]
    fn the_product_knows_its_name() {
        assert_eq!(name(), "FlynnOS");
    }
}

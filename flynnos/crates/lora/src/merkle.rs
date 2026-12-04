//! Merkle root over utterance ids, in the RFC 6962 shape (leaf prefix 0x00,
//! node prefix 0x01, split at the largest power of two below the count), so
//! consistency proofs can be added later for the BEACON checkpoint in ALAN
//! without changing any root.

use crate::sha256::{sha256, Id};

fn leaf_hash(id: &Id) -> [u8; 32] {
    let mut buf = Vec::with_capacity(33);
    buf.push(0x00);
    buf.extend_from_slice(&id.0);
    sha256(&buf)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256(&buf)
}

fn largest_power_of_two_below(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn tree_hash(hashes: &[[u8; 32]]) -> [u8; 32] {
    match hashes.len() {
        0 => sha256(b""),
        1 => hashes[0],
        n => {
            let k = largest_power_of_two_below(n);
            node_hash(&tree_hash(&hashes[..k]), &tree_hash(&hashes[k..]))
        }
    }
}

/// The root over `leaves`, in order.
pub fn root(leaves: &[Id]) -> Id {
    let hashes: Vec<[u8; 32]> = leaves.iter().map(leaf_hash).collect();
    Id(tree_hash(&hashes))
}

/// True when `new` is `old` with zero or more leaves appended: the only way
/// a root may change between runs.
pub fn grows(old: &[Id], new: &[Id]) -> bool {
    new.len() >= old.len() && new[..old.len()] == *old
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: u8) -> Vec<Id> {
        (0..n).map(|i| Id([i; 32])).collect()
    }

    #[test]
    fn known_answers_for_one_two_three_and_five_leaves() {
        for (n, want) in [
            (
                1u8,
                "7f9c9e31ac8256ca2f258583df262dbc7d6f68f2a03043d5c99a4ae5a7396ce9",
            ),
            (
                2,
                "28fb81e496897e0ce886f08602392e9239b65c659041e5202163e58ad898f444",
            ),
            (
                3,
                "ba8d94b7fbcecae7b81c4c80574fe24734a6917bf9c1ecd66ff3e0c34ead4620",
            ),
            (
                5,
                "85e20cac1f02fda7bcdb2fc3f908568c57018c77815f1fa361acad13994f08bf",
            ),
        ] {
            assert_eq!(root(&ids(n)).hex(), want, "n = {n}");
        }
    }

    #[test]
    fn empty_root_is_hash_of_nothing() {
        assert_eq!(root(&[]), Id(sha256(b"")));
    }

    #[test]
    fn single_leaf_root_is_its_leaf_hash() {
        let l = ids(1);
        assert_eq!(root(&l), Id(leaf_hash(&l[0])));
        assert_ne!(root(&l), l[0]);
    }

    #[test]
    fn two_leaves_are_one_node() {
        let l = ids(2);
        assert_eq!(
            root(&l),
            Id(node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1])))
        );
    }

    #[test]
    fn three_leaves_split_two_and_one() {
        let l = ids(3);
        let left = node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]));
        assert_eq!(root(&l), Id(node_hash(&left, &leaf_hash(&l[2]))));
    }

    #[test]
    fn five_leaves_split_four_and_one() {
        let l = ids(5);
        let a = node_hash(&leaf_hash(&l[0]), &leaf_hash(&l[1]));
        let b = node_hash(&leaf_hash(&l[2]), &leaf_hash(&l[3]));
        assert_eq!(
            root(&l),
            Id(node_hash(&node_hash(&a, &b), &leaf_hash(&l[4])))
        );
    }

    #[test]
    fn split_point_is_largest_power_of_two_below_n() {
        assert_eq!(largest_power_of_two_below(2), 1);
        assert_eq!(largest_power_of_two_below(3), 2);
        assert_eq!(largest_power_of_two_below(4), 2);
        assert_eq!(largest_power_of_two_below(5), 4);
        assert_eq!(largest_power_of_two_below(8), 4);
        assert_eq!(largest_power_of_two_below(9), 8);
    }

    #[test]
    fn order_and_content_change_the_root() {
        let l = ids(3);
        let mut swapped = l.clone();
        swapped.swap(0, 1);
        assert_ne!(root(&l), root(&swapped));
        assert_ne!(root(&l), root(&l[..2]));
    }

    #[test]
    fn growth_means_old_is_a_prefix() {
        let l = ids(4);
        assert!(grows(&l[..2], &l));
        assert!(grows(&l, &l));
        assert!(grows(&[], &l));
        assert!(!grows(&l, &l[..2]));
        let mut changed = l.clone();
        changed[0] = Id([9; 32]);
        assert!(!grows(&l[..2], &changed));
    }
}

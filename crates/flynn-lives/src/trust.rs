//! W-6: the FLYNN KEY pin comes from the judge's trust root, not from a
//! repository variable alone.
//!
//! The judge trusts the FLYNN KEY named in the signed MIRACLE
//! (`locks/miracle.toml`, `[flynn] public_key`). FLYNN LIVES takes the same
//! key's fingerprint from there, and requires `vars.FLYNN_KEY_FP` to equal
//! it: changing the pin then needs a carded change to the trust root (D-044
//! rotation), not only a settings click.

/// The FLYNN KEY fingerprint a MIRACLE names.
pub fn fp_from_miracle(text: &str) -> Result<String, String> {
    let m = flynn::miracle::parse(text)?;
    let key = m
        .get("flynn.public_key")
        .ok_or("trust root: no [flynn] public_key")?;
    flynn::miracle::flynn_fingerprint(key).map_err(|e| format!("trust root: {e}"))
}

/// The pin to use: the trust root's fingerprint, which the variable must
/// equal.
pub fn pinned(trust_root: &str, var: &str) -> Result<String, String> {
    let fp = fp_from_miracle(trust_root)?;
    if var != fp {
        return Err(format!(
            "FLYNN_KEY_FP {:?} is not the FLYNN KEY in the trust root ({fp}); a key change goes through the trust root (D-044)",
            flynn::util::clean(var, 80)
        ));
    }
    Ok(fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_repositorys_trust_root_names_a_flynn_key() {
        let text = include_str!("../../../locks/miracle.toml");
        let fp = fp_from_miracle(text).unwrap();
        assert!(flynn::is_fingerprint(&fp), "{fp}");
        assert_eq!(pinned(text, &fp).unwrap(), fp);
        let e = pinned(text, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap_err();
        assert!(e.contains("is not the FLYNN KEY in the trust root"), "{e}");
    }

    #[test]
    fn a_trust_root_without_a_usable_key_is_an_error() {
        assert!(
            fp_from_miracle("[flynn]\n")
                .unwrap_err()
                .contains("no [flynn] public_key")
        );
        assert!(
            fp_from_miracle("[flynn]\npublic_key = \"ssh-ed25519 AAAA\"\n")
                .unwrap_err()
                .starts_with("trust root:")
        );
        assert!(fp_from_miracle("[bad section!]\n").is_err());
        let k = flynn_testkit::TestKey::sk(5);
        let t = format!("[flynn]\npublic_key = \"{}\"\n", k.pub_line(""));
        let fp = fp_from_miracle(&t).unwrap();
        assert_eq!(pinned(&t, &fp).unwrap(), fp);
    }
}

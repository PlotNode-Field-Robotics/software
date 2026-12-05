//! The text-free certificate and its signing seam.
//!
//! Canonical body (`lora-cert/1`), one field per line, no source text, no
//! file names:
//!
//! ```text
//! lora-cert/1
//! root <hex>            Merkle root over the leaves (RFC 6962 shape)
//! leaves <n>            number of utterances
//! covered <n>           utterances an IDEA quotes exactly
//! disposed chatter=<n> context=<n> question=<n> superseded-by=<n>
//! undisposed <n>
//! leaf <hex>            every utterance id, in append order
//! disp <hex> <kind> [<hex>]
//! idea <name> <hex>...  utterances the IDEA quotes exactly
//! suggest <name>        IDEA with no quote (agent suggestion)
//! ```
//!
//! IDEA names are chosen by agents and printed as they are: they must be RAM
//! ids and must never carry the owner's words. Only plain names pass
//! [`crate::ideas::valid_name`]; any other name makes `encode` fail, so the
//! counts and the lines can never disagree.
//!
//! A signed certificate is the body, then `signer <name>` and `sig <hex>`
//! lines. The signature covers `lora-cert/1\0` followed by the body bytes.

use std::collections::BTreeSet;

use crate::coverage::{Coverage, DispKind};
use crate::error::Error;
use crate::ideas::{valid_name, QuoteReport};
use crate::merkle;
use crate::sha256::{hmac_sha256, to_hex, Id};

const SIGN_TAG: &[u8] = b"lora-cert/1\0";

/// The certificate content, before encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub root: Id,
    pub leaves: Vec<Id>,
    pub coverage: Coverage,
    pub quotes: QuoteReport,
}

/// Build the certificate from the state's leaves and the two reports.
pub fn build(leaves: &[Id], coverage: &Coverage, quotes: &QuoteReport) -> Certificate {
    Certificate {
        root: merkle::root(leaves),
        leaves: leaves.to_vec(),
        coverage: coverage.clone(),
        quotes: quotes.clone(),
    }
}

impl Certificate {
    /// Refuse what cannot be written faithfully: an IDEA name that is not a
    /// plain RAM name (it would have to be dropped, and the counts would then
    /// disagree with the lines), or a leaf id that appears twice.
    pub fn validate(&self) -> Result<(), Error> {
        let mut seen = BTreeSet::new();
        for id in &self.leaves {
            if !seen.insert(*id) {
                return Err(Error::BadInput(format!("duplicate leaf id {}", id.hex())));
            }
        }
        let names = self
            .quotes
            .links
            .keys()
            .chain(self.quotes.agent_suggestions.iter());
        for name in names {
            if !valid_name(name) {
                return Err(Error::BadInput(
                    "IDEA name is not a plain RAM name".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// The canonical body, or an error from [`Certificate::validate`].
    pub fn encode(&self) -> Result<String, Error> {
        self.validate()?;
        let mut counts = [0usize; 4];
        for kind in self.coverage.disposed.values() {
            let slot = match kind {
                DispKind::Chatter => 0,
                DispKind::Context => 1,
                DispKind::Question => 2,
                DispKind::SupersededBy(_) => 3,
            };
            counts[slot] += 1;
        }
        let mut out = String::from("lora-cert/1\n");
        out.push_str(&format!("root {}\n", self.root.hex()));
        out.push_str(&format!("leaves {}\n", self.leaves.len()));
        out.push_str(&format!("covered {}\n", self.coverage.covered.len()));
        out.push_str(&format!(
            "disposed chatter={} context={} question={} superseded-by={}\n",
            counts[0], counts[1], counts[2], counts[3]
        ));
        out.push_str(&format!("undisposed {}\n", self.coverage.undisposed.len()));
        for id in &self.leaves {
            out.push_str(&format!("leaf {}\n", id.hex()));
        }
        for (id, kind) in &self.coverage.disposed {
            match kind {
                DispKind::SupersededBy(by) => {
                    out.push_str(&format!("disp {} {} {}\n", id.hex(), kind.name(), by.hex()))
                }
                _ => out.push_str(&format!("disp {} {}\n", id.hex(), kind.name())),
            }
        }
        for (idea, ids) in &self.quotes.links {
            let hexes: Vec<String> = ids.iter().map(Id::hex).collect();
            out.push_str(&format!("idea {} {}\n", idea, hexes.join(" ")));
        }
        let suggestions: BTreeSet<&String> = self.quotes.agent_suggestions.iter().collect();
        for idea in suggestions {
            out.push_str(&format!("suggest {idea}\n"));
        }
        Ok(out)
    }
}

/// Signs certificate bytes. The gate verifier's contract: `sign` returns
/// armored SSHSIG text bytes, namespace `lora-cert/1`, over `lora-cert/1\0`
/// followed by the body (see [`signing_input`]). The real key store is decided later; stage 5
/// moves LORA to aarch64-linux, so an implementation must not need a
/// Mac-only API outside the key store (D-164).
pub trait Signer {
    /// A short plain name for the key (`valid_name` characters).
    fn key_name(&self) -> String;
    /// Sign `message`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

/// A deterministic HMAC "signature" for tests and local dry runs. Not a
/// public-key signature: it proves nothing to a third party.
pub struct TestSigner {
    pub key: Vec<u8>,
}

impl Signer for TestSigner {
    fn key_name(&self) -> String {
        "test".to_string()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(hmac_sha256(&self.key, message).to_vec())
    }
}

/// The exact bytes a signer signs for `body`.
pub fn signing_input(body: &str) -> Vec<u8> {
    let mut msg = SIGN_TAG.to_vec();
    msg.extend_from_slice(body.as_bytes());
    msg
}

/// Body plus `signer` and `sig` lines.
pub fn sign(body: &str, signer: &dyn Signer) -> Result<String, Error> {
    let name = signer.key_name();
    if !valid_name(&name) {
        return Err(Error::Sign("key name is not plain".to_string()));
    }
    let sig = signer.sign(&signing_input(body))?;
    Ok(format!("{body}signer {name}\nsig {}\n", to_hex(&sig)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::compute;
    use crate::ideas::{check_quotes, Idea, Span};
    use crate::segment::segment_file;

    const KEY: &[u8] = b"synthetic-cert-key-0123456789";

    fn fixture() -> (Certificate, Vec<Id>) {
        let u = segment_file(
            KEY,
            "f.md",
            "> quokka alpha\n>\n> wombat beta\n>\n> numbat gamma\n",
        );
        let ideas = [
            Idea {
                id: "IDEA-1".into(),
                from: vec![Span {
                    utterance: u[0].id,
                    quote: "quokka alpha".into(),
                }],
            },
            Idea {
                id: "IDEA-2".into(),
                from: vec![],
            },
        ];
        let quotes = check_quotes(&ideas, &u);
        let disps = [crate::coverage::Disposition {
            utterance: u[1].id,
            kind: DispKind::SupersededBy(u[2].id),
        }];
        let cov = compute(&u, &quotes.links, &disps).unwrap();
        let leaves: Vec<Id> = u.iter().map(|x| x.id).collect();
        (build(&leaves, &cov, &quotes), leaves)
    }

    #[test]
    fn body_has_the_documented_shape() {
        let (cert, leaves) = fixture();
        let body = cert.encode().unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], "lora-cert/1");
        assert_eq!(lines[1], format!("root {}", merkle::root(&leaves).hex()));
        assert_eq!(lines[2], "leaves 3");
        assert_eq!(lines[3], "covered 1");
        assert_eq!(
            lines[4],
            "disposed chatter=0 context=0 question=0 superseded-by=1"
        );
        assert_eq!(lines[5], "undisposed 1");
        for (i, id) in leaves.iter().enumerate() {
            assert_eq!(lines[6 + i], format!("leaf {}", id.hex()));
        }
        assert_eq!(
            lines[9],
            format!("disp {} superseded-by {}", leaves[1].hex(), leaves[2].hex())
        );
        assert_eq!(lines[10], format!("idea IDEA-1 {}", leaves[0].hex()));
        assert_eq!(lines[11], "suggest IDEA-2");
        assert_eq!(lines.len(), 12);
    }

    fn is_hex64(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn is_count(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    fn matches_a_documented_shape(line: &str) -> bool {
        let t: Vec<&str> = line.split(' ').collect();
        match t.as_slice() {
            ["lora-cert/1"] => true,
            ["root", h] | ["leaf", h] => is_hex64(h),
            ["leaves", n] | ["covered", n] | ["undisposed", n] => is_count(n),
            ["disposed", a, b, c, d] => [
                (a, "chatter="),
                (b, "context="),
                (c, "question="),
                (d, "superseded-by="),
            ]
            .iter()
            .all(|(tok, key)| tok.strip_prefix(key).is_some_and(is_count)),
            ["disp", h, "chatter" | "context" | "question"] => is_hex64(h),
            ["disp", h, "superseded-by", by] => is_hex64(h) && is_hex64(by),
            ["idea", name, rest @ ..] => {
                valid_name(name) && !rest.is_empty() && rest.iter().all(|x| is_hex64(x))
            }
            ["suggest", name] => valid_name(name),
            _ => false,
        }
    }

    #[test]
    fn every_body_line_has_a_documented_shape() {
        let (mut cert, leaves) = fixture();
        cert.coverage.disposed.insert(leaves[0], DispKind::Chatter);
        cert.coverage.disposed.insert(leaves[2], DispKind::Question);
        let body = cert.encode().unwrap();
        assert!(body.lines().count() > 10);
        for line in body.lines() {
            assert!(
                matches_a_documented_shape(line),
                "unexpected line shape: {line}"
            );
        }
        assert!(!matches_a_documented_shape("note some words"));
        assert!(!matches_a_documented_shape("leaf nothex"));
        assert!(!matches_a_documented_shape("suggest two words"));
    }

    #[test]
    fn certificate_holds_no_source_text() {
        let (cert, _) = fixture();
        let body = cert.encode().unwrap();
        for word in [
            "quokka", "alpha", "wombat", "beta", "numbat", "gamma", "f.md",
        ] {
            assert!(!body.contains(word), "{word} leaked");
        }
    }

    #[test]
    fn encoding_is_deterministic() {
        let first = fixture().0.encode().unwrap();
        let second = fixture().0.encode().unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn counts_each_disposition_kind() {
        let (mut cert, leaves) = fixture();
        cert.coverage.disposed.clear();
        cert.coverage.disposed.insert(leaves[0], DispKind::Chatter);
        cert.coverage.disposed.insert(leaves[1], DispKind::Context);
        cert.coverage.disposed.insert(leaves[2], DispKind::Question);
        let body = cert.encode().unwrap();
        assert!(body.contains("disposed chatter=1 context=1 question=1 superseded-by=0\n"));
        assert!(body.contains(&format!("disp {} chatter\n", leaves[0].hex())));
        assert!(body.contains(&format!("disp {} context\n", leaves[1].hex())));
        assert!(body.contains(&format!("disp {} question\n", leaves[2].hex())));
    }

    #[test]
    fn root_changes_when_a_leaf_is_appended() {
        let (cert, leaves) = fixture();
        let mut more = leaves.clone();
        more.push(Id([3; 32]));
        let longer = build(&more, &cert.coverage, &cert.quotes);
        assert_ne!(longer.root, cert.root);
        assert!(merkle::grows(&leaves, &longer.leaves));
    }

    #[test]
    fn names_that_are_not_plain_make_encode_fail() {
        let (mut cert, _) = fixture();
        assert!(cert.encode().is_ok());
        let mut bad_suggest = cert.clone();
        bad_suggest
            .quotes
            .agent_suggestions
            .push("has space and words".into());
        assert!(matches!(bad_suggest.encode(), Err(Error::BadInput(_))));
        cert.quotes
            .links
            .insert("also bad".into(), BTreeSet::from([Id([1; 32])]));
        assert!(matches!(cert.encode(), Err(Error::BadInput(_))));
    }

    #[test]
    fn duplicate_leaf_ids_make_encode_fail() {
        let (mut cert, leaves) = fixture();
        cert.leaves.push(leaves[0]);
        assert!(matches!(
            cert.encode(),
            Err(Error::BadInput(m)) if m.contains("duplicate leaf")
        ));
    }

    #[test]
    fn signed_form_appends_signer_and_signature_over_the_tagged_body() {
        let (cert, _) = fixture();
        let body = cert.encode().unwrap();
        let signer = TestSigner {
            key: b"synthetic-signing-key".to_vec(),
        };
        let signed = sign(&body, &signer).unwrap();
        let want = to_hex(&hmac_sha256(
            b"synthetic-signing-key",
            &signing_input(&body),
        ));
        assert_eq!(signed, format!("{body}signer test\nsig {want}\n"));
        assert!(signing_input(&body).starts_with(b"lora-cert/1\0lora-cert/1\n"));
    }

    #[test]
    fn a_different_key_gives_a_different_signature() {
        let body = fixture().0.encode().unwrap();
        let a = sign(
            &body,
            &TestSigner {
                key: b"key-one-key-one-key".to_vec(),
            },
        )
        .unwrap();
        let b = sign(
            &body,
            &TestSigner {
                key: b"key-two-key-two-key".to_vec(),
            },
        )
        .unwrap();
        assert_ne!(a, b);
    }

    struct BadName;
    impl Signer for BadName {
        fn key_name(&self) -> String {
            "no good".to_string()
        }
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(vec![1])
        }
    }

    struct Refuses;
    impl Signer for Refuses {
        fn key_name(&self) -> String {
            "refuser".to_string()
        }
        fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
            Err(Error::Sign("no".to_string()))
        }
    }

    #[test]
    fn signer_failures_and_bad_key_names_are_errors() {
        assert!(matches!(sign("x\n", &BadName), Err(Error::Sign(_))));
        assert_eq!(sign("x\n", &Refuses), Err(Error::Sign("no".to_string())));
    }
}

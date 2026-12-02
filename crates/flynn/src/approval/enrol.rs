//! D-043 recovery key and D-044 key replacement, the parts that need no Mac:
//! the enrolment steps `flynn recovery-enrolment` prints, the pinned-key
//! line for a recovery key, and the D-044 phone notice for a `rotate`.
//!
//! The recovery key is a second Secure Enclave key (Touch ID) on a second
//! Mac. Its only power is a `rotate` envelope that replaces the FLYNN KEY,
//! usable no earlier than 24 h after it is made (`not_before`, D-044), with
//! a phone notice when it is made, so Joshua can stop it.

use super::{Envelope, Kind, NAMESPACE};

/// Keychain label of the recovery key on the second Mac.
pub const RECOVERY_LABEL: &str = "grid-recovery-key";

/// The enrolment steps for the second Mac (no host names or accounts: the
/// lead fills those in privately).
pub fn enrolment_steps() -> String {
    let p = crate::sign::PROVIDER;
    let k = crate::sign::SSH_KEYGEN;
    let l = RECOVERY_LABEL;
    [
        "RECOVERY KEY ENROLMENT (D-043): the second Mac".to_string(),
        "================================================".into(),
        "Its only power: sign a `rotate` envelope that replaces the FLYNN KEY.".into(),
        "A rotate waits 24 h after it is made, with a phone notice (D-044).".into(),
        String::new(),
        "1. On the second Mac, signed in at the console (Touch ID must be able to".into(),
        "   prompt), with only Joshua's fingerprint enrolled in Touch ID.".into(),
        format!("2. Check: {p} exists and `sc_auth help` lists create-ctk-identity."),
        "3. Install flynn from the attested main build (tools/flynn/README.md,".into(),
        "   \"Installing flynn\"): /opt/grid/bin/flynn, root-owned.".into(),
        "4. Create the key (non-exportable P-256, Touch ID on every use):".into(),
        format!("     sc_auth create-ctk-identity -l {l} -k p-256-ne -t bio"),
        "5. In a new empty folder, surface it to ssh (empty PIN):".into(),
        format!("     cd \"$(mktemp -d)\" && {k} -w {p} -K -N \"\""),
        format!("   Keep the stub whose .pub is the new key; name them {l} and {l}.pub."),
        "6. Print the pinned-key line:".into(),
        format!("     /opt/grid/bin/flynn recovery-enrolment --pub {l}.pub"),
        "   It checks the key type and prints its fingerprint and the line for".into(),
        "   locks/allowed_signers.".into(),
        "7. That line lands only through a guard card signed with the FLYNN KEY,".into(),
        "   batched with the MIRACLE re-sign (one press). Compare the fingerprint".into(),
        "   on the second Mac with the one on the card before you sign.".into(),
        String::new(),
        "Rules for the recovery key:".into(),
        "- Never load it into ssh-agent; never use it for SSH logins or git signing.".into(),
        format!("- It is pinned for namespace {NAMESPACE} only, role `recovery`:"),
        "  the verifier refuses it for every kind except `rotate`.".into(),
        "- If the second Mac is lost, replace the recovery key with a guard card.".into(),
    ]
    .join("\n")
        + "\n"
}

/// The `locks/allowed_signers` line for a recovery key, from its `.pub`
/// line. Refuses anything but a security-key P-256 key.
pub fn recovery_line(pub_line: &str) -> Result<(String, String), String> {
    let k = sshsig::PublicKey::from_openssh(pub_line.trim()).map_err(|e| e.to_string())?;
    if k.alg != sshsig::ALG_SK {
        return Err(
            "the recovery key must be a Secure Enclave (security-key P-256) key; this is plain ecdsa"
                .into(),
        );
    }
    let mut it = pub_line.split_whitespace();
    let (ty, b64) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
    Ok((
        format!("recovery namespaces=\"{NAMESPACE}\" {ty} {b64}"),
        k.fingerprint(),
    ))
}

/// D-044 phone notice text (sent through ntfy, D-089) for a `rotate`
/// envelope, when it is made.
pub fn rotate_notice(e: &Envelope) -> Result<String, String> {
    if e.kind != Kind::Rotate {
        return Err("not a rotate envelope".into());
    }
    let nb = e.not_before.as_deref().unwrap_or("?");
    Ok(format!(
        "FLYNN KEY replacement requested by the {} key {}. It replaces {} with {}. It takes effect no earlier than {nb} (24 h hold, D-044). Code phrase: {}. If this was not you, stop it now.",
        e.who.role.as_str(),
        e.who.signer,
        e.what.replaces.as_deref().unwrap_or("?"),
        e.what
            .new_key
            .as_deref()
            .and_then(|k| sshsig::PublicKey::from_openssh(k).ok())
            .map_or("?".to_string(), |k| k.fingerprint()),
        e.code_phrase()
    ))
}

//! The real signer: `ssh-keygen -Y sign` (OpenSSH SSHSIG), D-167.
//!
//! LORA signs with its own ecdsa-sha2-nistp256 key, kept in a private folder
//! on the owner's machine. This module never reads the key: it only hands the
//! key file's path to `ssh-keygen`, which exists on macOS and on aarch64
//! linux. Only std is used.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::cert::Signer;
use crate::error::Error;

/// The SSHSIG namespace of a LORA certificate (the gate verifier's contract).
pub const NAMESPACE: &str = "lora-cert/1";

const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const ARMOR_END: &str = "-----END SSH SIGNATURE-----";

/// Signs by running `ssh-keygen -Y sign -n lora-cert/1 -f <key file>`.
pub struct SshKeygenSigner {
    pub key_file: PathBuf,
}

impl SshKeygenSigner {
    pub fn new(key_file: PathBuf) -> Self {
        SshKeygenSigner { key_file }
    }
}

/// True when `bytes` is one armored SSHSIG block and nothing else.
pub fn is_armored_sshsig(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let text = text.trim_end_matches('\n');
    text.starts_with(ARMOR_BEGIN)
        && text.ends_with(ARMOR_END)
        && text.matches(ARMOR_BEGIN).count() == 1
}

impl Signer for SshKeygenSigner {
    fn key_name(&self) -> String {
        "lora".to_string()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.key_file.is_file() {
            return Err(Error::Sign("signing key file not found".to_string()));
        }
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
            .arg(&self.key_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| Error::Sign(format!("cannot run ssh-keygen: {}", e.kind())))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::Sign("no stdin for ssh-keygen".to_string()))?;
        // Write on a thread so a large message cannot deadlock against the
        // child's output pipe.
        let data = message.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let out = child
            .wait_with_output()
            .map_err(|e| Error::Sign(format!("ssh-keygen did not finish: {}", e.kind())))?;
        let wrote = writer.join();
        if !out.status.success() {
            return Err(Error::Sign("ssh-keygen refused to sign".to_string()));
        }
        if !matches!(wrote, Ok(Ok(()))) {
            return Err(Error::Sign("could not send the message".to_string()));
        }
        if !is_armored_sshsig(&out.stdout) {
            return Err(Error::Sign(
                "ssh-keygen output is not an SSHSIG".to_string(),
            ));
        }
        Ok(out.stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{sign, signing_input};
    use std::path::Path;

    fn have_ssh_keygen() -> bool {
        Command::new("ssh-keygen")
            .arg("-?")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "lora-ssh-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_key(dir: &Path, name: &str) -> PathBuf {
        let key = dir.join(name);
        let status = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ecdsa",
                "-b",
                "256",
                "-N",
                "",
                "-C",
                "synthetic",
                "-f",
            ])
            .arg(&key)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        key
    }

    /// `ssh-keygen -Y verify` against the public half of `key`.
    fn verify(dir: &Path, key: &Path, namespace: &str, message: &[u8], sig: &[u8]) -> bool {
        let pubkey = std::fs::read_to_string(format!("{}.pub", key.display())).unwrap();
        let mut parts = pubkey.split_whitespace();
        let (kind, blob) = (parts.next().unwrap(), parts.next().unwrap());
        assert_eq!(kind, "ecdsa-sha2-nistp256");
        let allowed = dir.join("allowed");
        std::fs::write(
            &allowed,
            format!("lora-test namespaces=\"{NAMESPACE}\" {kind} {blob}\n"),
        )
        .unwrap();
        let sig_file = dir.join("msg.sig");
        std::fs::write(&sig_file, sig).unwrap();
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "lora-test", "-n", namespace, "-f"])
            .arg(&allowed)
            .arg("-s")
            .arg(&sig_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(message).unwrap();
        child.wait().unwrap().success()
    }

    #[test]
    fn armor_check_accepts_one_block_only() {
        let good = format!("{ARMOR_BEGIN}\nAAAA\n{ARMOR_END}\n");
        assert!(is_armored_sshsig(good.as_bytes()));
        assert!(is_armored_sshsig(good.trim_end().as_bytes()));
        assert!(!is_armored_sshsig(b""));
        assert!(!is_armored_sshsig(b"hello"));
        assert!(!is_armored_sshsig(&[0xff, 0xfe]));
        assert!(!is_armored_sshsig(
            format!("{ARMOR_BEGIN}\nAAAA\n").as_bytes()
        ));
        assert!(!is_armored_sshsig(
            format!("AAAA\n{ARMOR_END}\n").as_bytes()
        ));
        assert!(!is_armored_sshsig(format!("x\n{good}").as_bytes()));
        let two = format!("{good}{good}");
        assert!(!is_armored_sshsig(two.as_bytes()));
    }

    #[test]
    fn signer_name_is_plain_and_namespace_is_the_contract() {
        let s = SshKeygenSigner::new(PathBuf::from("k"));
        assert_eq!(s.key_name(), "lora");
        assert!(crate::ideas::valid_name(&s.key_name()));
        assert_eq!(NAMESPACE, "lora-cert/1");
    }

    #[test]
    fn missing_key_file_is_a_sign_error_that_does_not_leak_the_path() {
        let s = SshKeygenSigner::new(PathBuf::from("/nonexistent-dir-for-lora/sshkey"));
        match s.sign(b"m") {
            Err(Error::Sign(m)) => assert!(!m.contains("nonexistent")),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn signature_round_trips_through_ssh_keygen_verify() {
        if !have_ssh_keygen() {
            return;
        }
        let dir = temp_dir("roundtrip");
        let key = make_key(&dir, "k");
        let signer = SshKeygenSigner::new(key.clone());
        let body = "lora-cert/1\nroot 00\n";
        let msg = signing_input(body);
        let sig = signer.sign(&msg).unwrap();
        assert!(is_armored_sshsig(&sig));
        assert!(verify(&dir, &key, NAMESPACE, &msg, &sig));
        // Wrong message, wrong namespace and a different key all fail.
        assert!(!verify(
            &dir,
            &key,
            NAMESPACE,
            &signing_input("lora-cert/1\nroot 01\n"),
            &sig
        ));
        assert!(!verify(&dir, &key, "other/1", &msg, &sig));
        let other = make_key(&dir, "k2");
        assert!(!verify(&dir, &other, NAMESPACE, &msg, &sig));
        // The signed certificate carries the hex of the armored text.
        let signed = sign(body, &signer).unwrap();
        assert!(signed.starts_with(body));
        assert!(signed.contains("signer lora\n"));
        let hex_line = signed.lines().last().unwrap().strip_prefix("sig ").unwrap();
        let bytes: Vec<u8> = (0..hex_line.len() / 2)
            .map(|i| u8::from_str_radix(&hex_line[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert!(is_armored_sshsig(&bytes));
        assert!(verify(&dir, &key, NAMESPACE, &msg, &bytes));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_key_makes_ssh_keygen_refuse() {
        if !have_ssh_keygen() {
            return;
        }
        let dir = temp_dir("notakey");
        let bogus = dir.join("bogus");
        std::fs::write(&bogus, "not a key\n").unwrap();
        let s = SshKeygenSigner::new(bogus);
        assert!(matches!(s.sign(b"m"), Err(Error::Sign(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

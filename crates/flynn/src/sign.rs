//! Signing: drive Apple's `/usr/bin/ssh-keygen` with the Secure Enclave
//! provider, like `tools/flynn/e5.sh`. This prompts Touch ID.
//!
//! No time-of-check gap: ssh-keygen signs the exact bytes flynn holds in
//! memory (the text the card was drawn from), fed on stdin (`-` as the
//! file; the signature comes back on stdout). A `.sig` is written only after
//! it verifies against those same bytes ([`keep_if_verified`]); a stale one
//! is deleted first, so a failure never leaves a signature behind.

use std::path::{Path, PathBuf};

pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
pub const PROVIDER: &str = "/usr/lib/ssh-keychain.dylib";

/// The command to run: (program, args, extra environment).
#[derive(Debug, PartialEq, Eq)]
pub struct SignCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// The key file actually passed to `-f`.
    pub key_file: PathBuf,
}

/// Pick the key file: given `key.pub`, use the key stub `key` next to it if
/// it exists (what `ssh-keygen -K` writes; the stub is not secret, the key
/// stays in the Secure Enclave). Otherwise pass the `.pub` as given, and
/// ssh-keygen looks for the key in ssh-agent.
pub fn key_file(key: &Path) -> PathBuf {
    if let Some(stub) = key
        .to_str()
        .and_then(|s| s.strip_suffix(".pub"))
        .map(PathBuf::from)
        && stub.is_file()
    {
        return stub;
    }
    key.to_path_buf()
}

/// `ssh-keygen -Y sign` over stdin (`-`): the signature goes to stdout.
pub fn command(key: &Path, namespace: &str) -> SignCommand {
    let key_file = key_file(key);
    SignCommand {
        program: SSH_KEYGEN.into(),
        args: vec![
            "-w".into(),
            PROVIDER.into(),
            "-Y".into(),
            "sign".into(),
            "-n".into(),
            namespace.into(),
            "-f".into(),
            key_file.to_string_lossy().into_owned(),
            "-".into(),
        ],
        env: vec![("SSH_SK_PROVIDER".into(), PROVIDER.into())],
        key_file,
    }
}

/// Write `sig` to `out` only if `verify` accepts it over exactly `text`.
/// Any old `out` is removed first and the new file is created fresh (never
/// through an existing file or link), so on any error no `.sig` is left.
pub fn keep_if_verified<V>(
    text: &[u8],
    sig: &str,
    out: &Path,
    verify: impl FnOnce(&[u8], &str) -> Result<V, String>,
) -> Result<V, String> {
    use std::io::Write;
    match std::fs::remove_file(out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", out.display())),
    }
    let v = verify(text, sig).map_err(|e| format!("signature does not verify; not kept: {e}"))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    f.write_all(sig.as_bytes())
        .map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(v)
}

/// `<file>.sig`
pub fn sig_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_matches_e5() {
        let d = std::env::temp_dir().join(format!("flynn-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pubf = d.join("k.pub");
        std::fs::write(&pubf, "x").unwrap();
        let c = command(&pubf, "grid-guard");
        assert_eq!(c.program, "/usr/bin/ssh-keygen");
        assert_eq!(
            &c.args[..6],
            &["-w", PROVIDER, "-Y", "sign", "-n", "grid-guard"]
        );
        assert_eq!(c.args[7], pubf.to_string_lossy());
        // Signs stdin, never a path someone else could swap.
        assert_eq!(c.args[8], "-");
        assert_eq!(c.args.len(), 9);
        assert_eq!(
            c.env,
            vec![("SSH_SK_PROVIDER".to_string(), PROVIDER.to_string())]
        );
        std::fs::write(d.join("k"), "stub").unwrap();
        assert_eq!(command(&pubf, "n").key_file, d.join("k"));
        assert_eq!(
            sig_path(Path::new("a/m.json")),
            PathBuf::from("a/m.json.sig")
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

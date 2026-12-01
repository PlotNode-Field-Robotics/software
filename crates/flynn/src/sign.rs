//! `flynn sign`: drive Apple's `/usr/bin/ssh-keygen` with the Secure Enclave
//! provider, exactly like `tools/flynn/e5.sh`. This prompts Touch ID.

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

pub fn command(file: &Path, key: &Path, namespace: &str) -> SignCommand {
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
            file.to_string_lossy().into_owned(),
        ],
        env: vec![("SSH_SK_PROVIDER".into(), PROVIDER.into())],
        key_file,
    }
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
        let c = command(Path::new("m.json"), &pubf, "grid-guard");
        assert_eq!(c.program, "/usr/bin/ssh-keygen");
        assert_eq!(
            &c.args[..6],
            &["-w", PROVIDER, "-Y", "sign", "-n", "grid-guard"]
        );
        assert_eq!(c.args[7], pubf.to_string_lossy());
        assert_eq!(c.args[8], "m.json");
        assert_eq!(
            c.env,
            vec![("SSH_SK_PROVIDER".to_string(), PROVIDER.to_string())]
        );
        std::fs::write(d.join("k"), "stub").unwrap();
        assert_eq!(command(Path::new("m"), &pubf, "n").key_file, d.join("k"));
        assert_eq!(
            sig_path(Path::new("a/m.json")),
            PathBuf::from("a/m.json.sig")
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

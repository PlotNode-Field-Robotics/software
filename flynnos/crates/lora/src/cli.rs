//! Command-line parsing for the `lora` binary, kept in the library so it is
//! tested. Files only; no network.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::cert::{sign, Signer};
use crate::error::Error;
use crate::ssh::SshKeygenSigner;

/// Every `--flag` that `lora run` accepts.
pub const FLAGS: [&str; 8] = [
    "source-dir",
    "ideas",
    "dispositions",
    "state",
    "key-file",
    "out",
    "signer",
    "sign-key-file",
];

/// `run` then `--flag value` pairs; None for anything else (unknown flag,
/// missing value, repeated flag, wrong command).
pub fn parse_args(args: &[String]) -> Option<BTreeMap<String, String>> {
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("run") {
        return None;
    }
    let mut opts = BTreeMap::new();
    while let Some(flag) = it.next() {
        let name = flag.strip_prefix("--").filter(|n| FLAGS.contains(n))?;
        if opts.insert(name.to_string(), it.next()?.clone()).is_some() {
            return None;
        }
    }
    Some(opts)
}

/// The signer the options ask for. None means an unsigned body (a dry run).
/// `--signer ssh-keygen` needs `--sign-key-file`; the key file is the LORA
/// signing key, not the hex utterance key of `--key-file`.
pub fn build_signer(opts: &BTreeMap<String, String>) -> Result<Option<Box<dyn Signer>>, Error> {
    match (
        opts.get("signer").map(String::as_str),
        opts.get("sign-key-file"),
    ) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(Error::BadInput(
            "--sign-key-file needs --signer".to_string(),
        )),
        (Some("ssh-keygen"), Some(path)) => {
            Ok(Some(Box::new(SshKeygenSigner::new(PathBuf::from(path)))))
        }
        (Some("ssh-keygen"), None) => Err(Error::BadInput(
            "--signer ssh-keygen needs --sign-key-file".to_string(),
        )),
        (Some(_), _) => Err(Error::BadInput(
            "unknown --signer (use ssh-keygen)".to_string(),
        )),
    }
}

/// The text to write: the signed certificate, or the bare body without a signer.
pub fn finish(body: &str, signer: Option<&dyn Signer>) -> Result<String, Error> {
    match signer {
        Some(s) => sign(body, s),
        None => Ok(body.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::TestSigner;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn opts(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_run_with_flags() {
        let o = parse_args(&args(&["run", "--out", "a", "--signer", "ssh-keygen"])).unwrap();
        assert_eq!(o.get("out").map(String::as_str), Some("a"));
        assert_eq!(o.get("signer").map(String::as_str), Some("ssh-keygen"));
        assert_eq!(o.len(), 2);
        assert!(parse_args(&args(&["run"])).unwrap().is_empty());
        let o = parse_args(&args(&["run", "--sign-key-file", "k"])).unwrap();
        assert_eq!(o.get("sign-key-file").map(String::as_str), Some("k"));
    }

    #[test]
    fn refuses_bad_command_lines() {
        assert!(parse_args(&args(&[])).is_none());
        assert!(parse_args(&args(&["go"])).is_none());
        assert!(parse_args(&args(&["run", "--nope", "x"])).is_none());
        assert!(parse_args(&args(&["run", "out", "x"])).is_none());
        assert!(parse_args(&args(&["run", "--out"])).is_none());
        assert!(parse_args(&args(&["run", "--out", "a", "--out", "b"])).is_none());
    }

    #[test]
    fn signer_options_are_checked() {
        assert!(build_signer(&opts(&[])).unwrap().is_none());
        let s = build_signer(&opts(&[("signer", "ssh-keygen"), ("sign-key-file", "k")]))
            .unwrap()
            .unwrap();
        assert_eq!(s.key_name(), "lora");
        for bad in [
            opts(&[("sign-key-file", "k")]),
            opts(&[("signer", "ssh-keygen")]),
            opts(&[("signer", "gpg"), ("sign-key-file", "k")]),
            opts(&[("signer", "gpg")]),
        ] {
            assert!(matches!(build_signer(&bad), Err(Error::BadInput(_))));
        }
    }

    #[test]
    fn finish_signs_only_when_there_is_a_signer() {
        let body = "lora-cert/1\n";
        assert_eq!(finish(body, None).unwrap(), body);
        let t = TestSigner {
            key: b"synthetic-cli-key-0123456789".to_vec(),
        };
        let signed = finish(body, Some(&t)).unwrap();
        assert!(signed.starts_with(body));
        assert!(signed.contains("signer test\nsig "));
    }
}

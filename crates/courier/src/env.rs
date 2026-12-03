//! The process environment the courier runs under.
//!
//! The privacy gate's library runs `git` by name, inheriting this process's
//! environment. So `main` re-executes the courier with exactly [`clean_env`]
//! before doing anything else: `git` resolves to `/usr/bin/git` (macOS:
//! Apple's), no `GIT_*` variable, user or system git config, `GH_TOKEN`,
//! proxy or locale setting can steer what is read or published.

use std::ffi::OsString;
use std::path::Path;

/// argv[1] the courier passes to itself when it re-executes with the clean
/// environment. It only stops a re-exec loop: with it, an environment that is
/// still not clean is an error, never a reason to skip the check.
pub const REEXEC_MARK: &str = "--courier-clean-env";

/// The only `PATH` the courier and its children see.
pub const PATH: &str = "/usr/bin:/bin";

/// The environment every child process gets (git, gh), `HOME` aside.
pub const CHILD_ENV: [(&str, &str); 6] = [
    ("PATH", PATH),
    ("LC_ALL", "C"),
    ("TZ", "UTC"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// The complete environment for the courier process: `HOME` and [`CHILD_ENV`].
pub fn clean_env(home: &Path) -> Vec<(OsString, OsString)> {
    let mut v = vec![(OsString::from("HOME"), home.as_os_str().to_os_string())];
    v.extend(
        CHILD_ENV
            .iter()
            .map(|(k, val)| (OsString::from(k), OsString::from(val))),
    );
    v
}

/// Is `vars` exactly [`clean_env`] (same keys, same values, nothing else)?
pub fn is_clean(vars: &[(OsString, OsString)], home: &Path) -> bool {
    let mut want = clean_env(home);
    let mut have = vars.to_vec();
    want.sort();
    have.sort();
    want == have
}

/// `$HOME` as the courier accepts it: set, absolute, an existing directory.
pub fn home_from(value: Option<OsString>) -> Result<std::path::PathBuf, String> {
    let v = value.ok_or("HOME is not set")?;
    let p = std::path::PathBuf::from(v);
    if !p.is_absolute() {
        return Err("HOME is not an absolute path".into());
    }
    if !p.is_dir() {
        return Err("HOME is not a directory".into());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_env_is_exactly_the_safe_set() {
        let home = Path::new("/home/test");
        let e = clean_env(home);
        let keys: Vec<String> = e
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            keys,
            [
                "HOME",
                "PATH",
                "LC_ALL",
                "TZ",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                "GIT_TERMINAL_PROMPT"
            ]
        );
        let get = |k: &str| {
            e.iter()
                .find(|(x, _)| x == k)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        assert_eq!(get("PATH").as_deref(), Some("/usr/bin:/bin"));
        assert_eq!(get("HOME").as_deref(), Some("/home/test"));
        assert_eq!(get("GIT_CONFIG_GLOBAL").as_deref(), Some("/dev/null"));
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("TZ").as_deref(), Some("UTC"));
        assert_eq!(get("LC_ALL").as_deref(), Some("C"));
        assert_eq!(get("GIT_TERMINAL_PROMPT").as_deref(), Some("0"));
    }

    #[test]
    fn is_clean_rejects_any_extra_missing_or_changed_variable() {
        let home = Path::new("/home/test");
        let base = clean_env(home);
        assert!(is_clean(&base, home));
        let mut rev = base.clone();
        rev.reverse();
        assert!(is_clean(&rev, home), "order does not matter");
        let mut extra = base.clone();
        extra.push(("GH_TOKEN".into(), "x".into()));
        assert!(!is_clean(&extra, home));
        let mut missing = base.clone();
        missing.pop();
        assert!(!is_clean(&missing, home));
        let changed: Vec<_> = base
            .iter()
            .map(|(k, v)| {
                if k == "PATH" {
                    (k.clone(), OsString::from("/tmp/evil:/usr/bin"))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        assert!(!is_clean(&changed, home));
        assert!(!is_clean(&base, Path::new("/home/other")));
    }

    #[test]
    fn home_must_be_an_absolute_existing_directory() {
        assert!(home_from(None).is_err());
        assert!(home_from(Some("relative/dir".into())).is_err());
        let f = std::env::temp_dir().join(format!("courier-home-file-{}", std::process::id()));
        std::fs::write(&f, b"x").unwrap();
        assert!(home_from(Some(f.clone().into_os_string())).is_err());
        std::fs::remove_file(&f).unwrap();
        let d = std::env::temp_dir();
        assert_eq!(home_from(Some(d.clone().into_os_string())).unwrap(), d);
    }
}

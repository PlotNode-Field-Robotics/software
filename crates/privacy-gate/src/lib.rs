//! R1 privacy gate for a public repository.
//!
//! The one invariant that matters: a finding never carries the matched value.
//! `Finding` has no field that could hold it, so no formatter can print it.

pub mod allow;
pub mod cli;
pub mod git;
pub mod image;
pub mod matchers;
pub mod report;
pub mod rules;
pub mod scan;
pub mod text;

/// Rule identifiers (stable; used in allow.toml and JSON output).
pub mod ids {
    pub const VIN: &str = "vin";
    pub const CARD: &str = "card";
    pub const COORDS: &str = "coords";
    pub const PHONE: &str = "phone";
    pub const EMAIL: &str = "email";
    pub const IPV4: &str = "ipv4";
    pub const IPV4_PRIVATE: &str = "ipv4-private";
    pub const IPV6: &str = "ipv6";
    pub const MAC: &str = "mac";
    pub const HOST_LOCAL: &str = "hostname-local";
    pub const USER_PATH: &str = "user-path";
    /// A well-known credential shape (provider token prefixes, PEM private key header).
    /// Never excepted: a real credential has no place in a public tree, and a fake one is
    /// built at runtime.
    pub const SECRET_TOKEN: &str = "secret-token";
    pub const CANARY: &str = "canary";
    pub const PRIVATE_ID: &str = "private-id";
    pub const IMAGE_NOT_ALLOWED: &str = "image-not-allowed";
    pub const IMAGE_GPS: &str = "image-gps";
    pub const IMAGE_MAKERNOTE: &str = "image-makernote";
    pub const IMAGE_UNPARSEABLE: &str = "image-unparseable";
    /// A blob that is not UTF-8/16/32 text and not a pinned image (fail closed).
    pub const BINARY_NOT_ALLOWED: &str = "binary-not-allowed";
    /// A gitlink (submodule commit pointer, mode 160000): its content lives elsewhere and
    /// cannot be scanned, so it is denied.
    pub const GITLINK: &str = "gitlink";
    /// A NUL byte in a `.rs` file (hides the file from diffs; J-03).
    pub const NUL_IN_SOURCE: &str = "nul-in-source";
    /// Review-final F8: one file's (or object's) decode work ran over its
    /// budget; the rest was not decoded, so the scan fails closed.
    pub const SCAN_BUDGET: &str = "scan-budget";
    /// A commit time-zone offset other than +0000 (a location hint; PG-12).
    pub const META_TIMEZONE: &str = "meta-timezone";
    pub const META_AUTHOR: &str = "meta-author";
    pub const META_COMMITTER: &str = "meta-committer";
    pub const ALLOW_UNUSED: &str = "allow-unused";
    pub const IMAGES_UNUSED: &str = "images-unused";
    pub const COMMIT_EXCEPTION_UNUSED: &str = "commit-exception-unused";

    /// Rules that allow.toml may except. Canary, private-id, binary and NUL hits can never be
    /// excepted (images are pinned by hash in images.txt instead).
    pub const ALLOWABLE: [&str; 11] = [
        VIN,
        CARD,
        COORDS,
        PHONE,
        EMAIL,
        IPV4,
        IPV4_PRIVATE,
        IPV6,
        MAC,
        HOST_LOCAL,
        USER_PATH,
    ];
}

/// One finding. Location and rule only; the matched text is never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    /// 1-based line, or 0 when the finding is about the whole file or object.
    pub line: usize,
    pub rule: &'static str,
    /// Canary channel tag (public by design).
    pub channel: Option<String>,
    /// Fixed explanatory text that never derives from scanned content.
    pub detail: Option<String>,
    /// sha256 (hex) of the trimmed line the finding is on, for allow entries bound to a
    /// line. Never printed: on a short line it could be brute-forced back to the value.
    pub line_hash: Option<String>,
    /// sha256 (hex) of each matched value (emails, lowercased), for allow entries bound
    /// to values. Never printed, like `line_hash`.
    pub value_hashes: Vec<String>,
}

impl Finding {
    pub fn new(path: impl Into<String>, line: usize, rule: &'static str) -> Self {
        Finding {
            path: path.into(),
            line,
            rule,
            channel: None,
            detail: None,
            line_hash: None,
            value_hashes: Vec::new(),
        }
    }
}

/// sha256 hex of a line as allow.toml binds it: surrounding whitespace trimmed.
pub fn line_sha256(line: &str) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(line.trim().as_bytes()))
}

/// sha256 hex of raw bytes (image pins in images.txt).
pub fn bytes_sha256(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(b))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

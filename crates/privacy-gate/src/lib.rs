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

/// Rule identifiers (stable; used in allow.toml and JSON output).
pub mod ids {
    pub const VIN: &str = "vin";
    pub const CARD: &str = "card";
    pub const COORDS: &str = "coords";
    pub const PHONE: &str = "phone";
    pub const EMAIL: &str = "email";
    pub const IPV4: &str = "ipv4";
    pub const CANARY: &str = "canary";
    pub const PRIVATE_ID: &str = "private-id";
    pub const IMAGE_NOT_ALLOWED: &str = "image-not-allowed";
    pub const IMAGE_GPS: &str = "image-gps";
    pub const IMAGE_MAKERNOTE: &str = "image-makernote";
    pub const IMAGE_UNPARSEABLE: &str = "image-unparseable";
    pub const META_AUTHOR: &str = "meta-author";
    pub const META_COMMITTER: &str = "meta-committer";
    pub const ALLOW_UNUSED: &str = "allow-unused";
    pub const IMAGES_UNUSED: &str = "images-unused";
    pub const COMMIT_EXCEPTION_UNUSED: &str = "commit-exception-unused";

    /// Rules that allow.toml may except. Canary and private-id hits can never be excepted.
    pub const ALLOWABLE: [&str; 6] = [VIN, CARD, COORDS, PHONE, EMAIL, IPV4];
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
}

impl Finding {
    pub fn new(path: impl Into<String>, line: usize, rule: &'static str) -> Self {
        Finding {
            path: path.into(),
            line,
            rule,
            channel: None,
            detail: None,
        }
    }
}

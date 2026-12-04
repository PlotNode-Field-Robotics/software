//! One error type for the whole crate.

use std::fmt;

/// Everything that can make a LORA step refuse. No variant carries source
/// text: only file names, ids and line numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A source file recorded by an earlier run is gone.
    SourceRemoved(String),
    /// A source file recorded by an earlier run was changed (not appended to).
    SourceEdited(String),
    /// New words were appended straight onto the last recorded utterance of a
    /// source file (no blank or unquoted line between), which changes its id.
    SourceMerged(String),
    /// The state file is malformed; the string says where.
    BadState(String),
    /// An IDEA or disposition line is malformed; the string says where.
    BadInput(String),
    /// A named utterance id is not in the segmented sources.
    UnknownUtterance(String),
    /// Two dispositions name the same utterance.
    DuplicateDisposition(String),
    /// A key is unusable.
    BadKey(String),
    /// A signer refused or failed.
    Sign(String),
    /// A file could not be read or written.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::SourceRemoved(n) => write!(f, "source file removed since last run: {n}"),
            Error::SourceEdited(n) => {
                write!(f, "source file edited since last run (append-only): {n}")
            }
            Error::SourceMerged(n) => write!(f, "new words merged onto the last recorded utterance (start them after a blank line): {n}"),
            Error::BadState(m) => write!(f, "bad state file: {m}"),
            Error::BadInput(m) => write!(f, "bad input: {m}"),
            Error::UnknownUtterance(i) => write!(f, "unknown utterance id: {i}"),
            Error::DuplicateDisposition(i) => write!(f, "two dispositions for utterance: {i}"),
            Error::BadKey(m) => write!(f, "bad key: {m}"),
            Error::Sign(m) => write!(f, "signing failed: {m}"),
            Error::Io(m) => write!(f, "i/o: {m}"),
        }
    }
}

impl std::error::Error for Error {}

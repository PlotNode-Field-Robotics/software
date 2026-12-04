//! The one key-store interface (D-164). Everything else in the crate is
//! portable; a Mac keychain, a file or an aarch64-linux store plugs in here.

use std::path::PathBuf;

use crate::error::Error;
use crate::sha256::from_hex;

/// Where the utterance-keying secret comes from.
pub trait KeyStore {
    /// The secret for keyed utterance ids. At least 16 bytes.
    fn utterance_key(&self) -> Result<Vec<u8>, Error>;
}

/// Parse a key given as hex (whitespace around it ignored), at least 16 bytes.
pub fn parse_key_hex(text: &str) -> Result<Vec<u8>, Error> {
    let bytes = from_hex(text.trim()).ok_or_else(|| Error::BadKey("not hex".to_string()))?;
    if bytes.len() < 16 {
        return Err(Error::BadKey("shorter than 16 bytes".to_string()));
    }
    Ok(bytes)
}

/// A key kept as hex in a file the operator controls. Portable; the real
/// store is decided later.
pub struct FileKeyStore {
    pub path: PathBuf,
}

impl KeyStore for FileKeyStore {
    fn utterance_key(&self) -> Result<Vec<u8>, Error> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|_| Error::Io("cannot read the key file".to_string()))?;
        parse_key_hex(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_key_of_16_bytes_or_more_is_accepted() {
        let k = "00112233445566778899aabbccddeeff";
        assert_eq!(parse_key_hex(k).unwrap().len(), 16);
        assert_eq!(parse_key_hex(&format!("  {k}\n")).unwrap().len(), 16);
    }

    #[test]
    fn short_or_non_hex_keys_are_refused() {
        assert!(matches!(parse_key_hex("00112233"), Err(Error::BadKey(_))));
        assert!(matches!(
            parse_key_hex("not hex at all"),
            Err(Error::BadKey(_))
        ));
        assert!(matches!(parse_key_hex(""), Err(Error::BadKey(_))));
        assert!(parse_key_hex(&"ab".repeat(15)).is_err());
        assert!(parse_key_hex(&"ab".repeat(16)).is_ok());
    }

    #[test]
    fn missing_key_file_error_does_not_leak_the_path() {
        let store = FileKeyStore {
            path: PathBuf::from("/nonexistent-dir-for-lora/key"),
        };
        match store.utterance_key() {
            Err(Error::Io(m)) => assert!(!m.contains("nonexistent")),
            other => panic!("unexpected: {other:?}"),
        }
    }
}

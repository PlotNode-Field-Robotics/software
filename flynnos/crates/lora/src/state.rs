//! Append-only source check and the state file.
//!
//! The state file is what the previous run saw: per source file its byte
//! length, a keyed MAC of its bytes and its utterance ids, plus the global
//! leaf order. It holds no source text. A later run may only append: an
//! already-recorded file must start with exactly the recorded bytes and keep
//! exactly the recorded utterance ids, and no recorded file may vanish.
//! New utterances are appended after all old leaves, so the Merkle root only
//! ever grows (see [`crate::merkle::grows`]).
//!
//! Appending to a file whose last line is quoted would merge into that last
//! utterance and change its id, so new words must start after a blank or
//! unquoted line; such a merge is refused with its own error
//! ([`Error::SourceMerged`]).
//!
//! The file carries a key-check value, so a wrong key is a distinct
//! [`Error::BadKey`] and not a flood of "edited" errors, and a final `mac`
//! line, a keyed MAC over everything before it, so a tampered state file is
//! refused.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::segment::{segment_all, SourceFile, Utterance};
use crate::sha256::{hmac_sha256, Id};

const FILE_TAG: &[u8] = b"lora/file/v1\0";
const KEYCHECK_TAG: &[u8] = b"lora/keycheck/v1\0";
const STATE_TAG: &[u8] = b"lora/state/v1\0";
const HEADER: &str = "lora-state/1";

/// What the last run recorded about one source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRecord {
    pub len: usize,
    pub mac: Id,
    pub ids: Vec<Id>,
}

/// The whole recorded state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub files: BTreeMap<String, FileRecord>,
    pub leaves: Vec<Id>,
}

fn content_mac(key: &[u8], bytes: &[u8]) -> Id {
    let mut msg = FILE_TAG.to_vec();
    msg.extend_from_slice(bytes);
    Id(hmac_sha256(key, &msg))
}

/// Check `sources` against `old` and return the new state plus every
/// utterance in canonical order (file name, then position).
pub fn advance(
    key: &[u8],
    old: &State,
    sources: &[SourceFile],
) -> Result<(State, Vec<Utterance>), Error> {
    if let Some(f) = sources.iter().find(|f| f.name.contains(['\n', '\r'])) {
        return Err(Error::BadInput(format!(
            "file name has a line break: {:?}",
            f.name
        )));
    }
    let by_name: BTreeMap<&str, &SourceFile> =
        sources.iter().map(|f| (f.name.as_str(), f)).collect();
    for name in old.files.keys() {
        if !by_name.contains_key(name.as_str()) {
            return Err(Error::SourceRemoved(name.clone()));
        }
    }
    let utterances = segment_all(key, sources);
    let mut ids_by_file: BTreeMap<&str, Vec<Id>> = BTreeMap::new();
    for u in &utterances {
        ids_by_file.entry(u.file.as_str()).or_default().push(u.id);
    }
    let mut next = State {
        files: BTreeMap::new(),
        leaves: old.leaves.clone(),
    };
    let known: BTreeSet<Id> = old.leaves.iter().copied().collect();
    for (name, file) in &by_name {
        let bytes = file.content.as_bytes();
        let ids = ids_by_file.get(name).cloned().unwrap_or_default();
        if let Some(rec) = old.files.get(*name) {
            let bytes_intact =
                bytes.len() >= rec.len && content_mac(key, &bytes[..rec.len]) == rec.mac;
            if !bytes_intact {
                return Err(Error::SourceEdited((*name).to_string()));
            }
            if !(ids.len() >= rec.ids.len() && ids[..rec.ids.len()] == rec.ids[..]) {
                return Err(Error::SourceMerged((*name).to_string()));
            }
        }
        for id in &ids {
            if !known.contains(id) {
                next.leaves.push(*id);
            }
        }
        next.files.insert(
            (*name).to_string(),
            FileRecord {
                len: bytes.len(),
                mac: content_mac(key, bytes),
                ids,
            },
        );
    }
    Ok((next, utterances))
}

fn keycheck(key: &[u8]) -> Id {
    Id(hmac_sha256(key, KEYCHECK_TAG))
}

fn seal(key: &[u8], body: &str) -> String {
    let mut msg = STATE_TAG.to_vec();
    msg.extend_from_slice(body.as_bytes());
    format!("{body}mac {}\n", Id(hmac_sha256(key, &msg)).hex())
}

impl State {
    /// Canonical text form: header, key-check line, per file a
    /// `file <len> <mac> <name>` line followed by its `u <id>` lines, then
    /// `leaf <id>` lines in order, then a closing `mac` line. File names
    /// never hold a line break ([`advance`] refuses them).
    pub fn encode(&self, key: &[u8]) -> String {
        let mut out = format!("{HEADER}\nkeycheck {}\n", keycheck(key).hex());
        for (name, rec) in &self.files {
            out.push_str(&format!("file {} {} {}\n", rec.len, rec.mac.hex(), name));
            for id in &rec.ids {
                out.push_str(&format!("u {}\n", id.hex()));
            }
        }
        for id in &self.leaves {
            out.push_str(&format!("leaf {}\n", id.hex()));
        }
        seal(key, &out)
    }

    /// Parse the canonical form under `key`. A key that does not match the
    /// key-check line is `BadKey`; any other deviation, including a wrong
    /// closing MAC, is `BadState`.
    pub fn decode(key: &[u8], text: &str) -> Result<State, Error> {
        let bad = |n: usize, why: &str| Error::BadState(format!("line {n}: {why}"));
        let trimmed = text
            .strip_suffix('\n')
            .ok_or_else(|| bad(1, "no final line break"))?;
        let (body, _last) = trimmed
            .rsplit_once('\n')
            .ok_or_else(|| bad(1, "too short"))?;
        let body = format!("{body}\n");
        let mut lines = body.lines().enumerate();
        match lines.next() {
            Some((_, HEADER)) => {}
            _ => return Err(bad(1, "missing header")),
        }
        match lines.next() {
            Some((_, l)) if l.starts_with("keycheck ") => {
                if Id::from_hex(&l["keycheck ".len()..]) != Some(keycheck(key)) {
                    return Err(Error::BadKey("does not match the state file".to_string()));
                }
            }
            _ => return Err(bad(2, "missing key check")),
        }
        if seal(key, &body) != text {
            return Err(Error::BadState("mac mismatch".to_string()));
        }
        let mut state = State::default();
        let mut current: Option<String> = None;
        for (i, line) in lines {
            let n = i + 1;
            let (word, rest) = line.split_once(' ').ok_or_else(|| bad(n, "no field"))?;
            match word {
                "file" => {
                    let mut parts = rest.splitn(3, ' ');
                    let len = parts.next().and_then(|s| s.parse::<usize>().ok());
                    let mac = parts.next().and_then(Id::from_hex);
                    let name = parts.next().filter(|s| !s.is_empty());
                    let (Some(len), Some(mac), Some(name)) = (len, mac, name) else {
                        return Err(bad(n, "bad file line"));
                    };
                    if state.files.contains_key(name) {
                        return Err(bad(n, "duplicate file"));
                    }
                    state.files.insert(
                        name.to_string(),
                        FileRecord {
                            len,
                            mac,
                            ids: Vec::new(),
                        },
                    );
                    current = Some(name.to_string());
                }
                "u" => {
                    let id = Id::from_hex(rest).ok_or_else(|| bad(n, "bad id"))?;
                    let name = current.as_ref().ok_or_else(|| bad(n, "id before file"))?;
                    if let Some(rec) = state.files.get_mut(name) {
                        rec.ids.push(id);
                    }
                }
                "leaf" => {
                    let id = Id::from_hex(rest).ok_or_else(|| bad(n, "bad id"))?;
                    state.leaves.push(id);
                }
                _ => return Err(bad(n, "unknown field")),
            }
        }
        let from_files: BTreeSet<Id> = state
            .files
            .values()
            .flat_map(|r| r.ids.iter().copied())
            .collect();
        let leaf_set: BTreeSet<Id> = state.leaves.iter().copied().collect();
        let file_total: usize = state.files.values().map(|r| r.ids.len()).sum();
        if from_files != leaf_set || file_total != state.leaves.len() {
            return Err(Error::BadState("leaves do not match file ids".to_string()));
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"synthetic-state-key-0123456789";

    fn file(name: &str, content: &str) -> SourceFile {
        SourceFile {
            name: name.to_string(),
            content: content.to_string(),
        }
    }

    fn first_run() -> (State, Vec<Utterance>) {
        advance(KEY, &State::default(), &[file("a.md", "> one\n>\n> two\n")]).unwrap()
    }

    #[test]
    fn first_run_records_every_utterance_as_a_leaf() {
        let (state, utts) = first_run();
        assert_eq!(utts.len(), 2);
        assert_eq!(state.leaves, utts.iter().map(|u| u.id).collect::<Vec<_>>());
        let rec = &state.files["a.md"];
        assert_eq!(rec.len, "> one\n>\n> two\n".len());
        assert_eq!(rec.ids, state.leaves);
    }

    #[test]
    fn rerun_on_same_sources_changes_nothing() {
        let (state, _) = first_run();
        let (again, _) = advance(KEY, &state, &[file("a.md", "> one\n>\n> two\n")]).unwrap();
        assert_eq!(again, state);
    }

    #[test]
    fn appending_after_a_blank_line_is_allowed_and_grows_the_leaves() {
        let (state, _) = first_run();
        let grown = file("a.md", "> one\n>\n> two\n\n> three\n");
        let (next, utts) = advance(KEY, &state, &[grown]).unwrap();
        assert_eq!(utts.len(), 3);
        assert_eq!(next.leaves.len(), 3);
        assert_eq!(&next.leaves[..2], &state.leaves[..]);
        assert!(crate::merkle::grows(&state.leaves, &next.leaves));
    }

    #[test]
    fn editing_an_old_file_in_place_is_refused() {
        let (state, _) = first_run();
        let edited = file("a.md", "> one\n>\n> twp\n");
        assert_eq!(
            advance(KEY, &state, &[edited]),
            Err(Error::SourceEdited("a.md".to_string()))
        );
    }

    #[test]
    fn editing_an_unquoted_line_of_an_old_file_is_refused_too() {
        let (state, _) = advance(KEY, &State::default(), &[file("a.md", "note\n> one\n")]).unwrap();
        let edited = file("a.md", "NOTE\n> one\n");
        assert_eq!(
            advance(KEY, &state, &[edited]),
            Err(Error::SourceEdited("a.md".to_string()))
        );
    }

    #[test]
    fn truncating_an_old_file_is_refused() {
        let (state, _) = first_run();
        let cut = file("a.md", "> one\n");
        assert_eq!(
            advance(KEY, &state, &[cut]),
            Err(Error::SourceEdited("a.md".to_string()))
        );
    }

    #[test]
    fn appending_straight_onto_the_last_utterance_is_refused_as_a_merge() {
        let (state, _) = first_run();
        let merged = file("a.md", "> one\n>\n> two\n> more\n");
        assert_eq!(
            advance(KEY, &state, &[merged]),
            Err(Error::SourceMerged("a.md".to_string()))
        );
    }

    #[test]
    fn removing_an_old_file_is_refused() {
        let (state, _) = first_run();
        assert_eq!(
            advance(KEY, &state, &[]),
            Err(Error::SourceRemoved("a.md".to_string()))
        );
    }

    #[test]
    fn a_new_file_appends_after_all_old_leaves_even_if_it_sorts_first() {
        let (state, _) = first_run();
        let sources = [file("0.md", "> zero\n"), file("a.md", "> one\n>\n> two\n")];
        let (next, _) = advance(KEY, &state, &sources).unwrap();
        assert_eq!(next.leaves.len(), 3);
        assert_eq!(&next.leaves[..2], &state.leaves[..]);
        assert_eq!(next.files.len(), 2);
    }

    #[test]
    fn a_different_key_sees_the_old_file_as_edited() {
        let (state, _) = first_run();
        let other = b"another-synthetic-key-abcdefghij";
        assert_eq!(
            advance(other, &state, &[file("a.md", "> one\n>\n> two\n")]),
            Err(Error::SourceEdited("a.md".to_string()))
        );
    }

    #[test]
    fn file_names_with_line_breaks_are_refused() {
        for name in ["a\nb.md", "a\rb.md"] {
            assert!(matches!(
                advance(KEY, &State::default(), &[file(name, "> x\n")]),
                Err(Error::BadInput(_))
            ));
        }
    }

    #[test]
    fn state_round_trips_and_holds_no_source_text() {
        let (state, _) = advance(
            KEY,
            &State::default(),
            &[file("a.md", "> quokka\n"), file("b.md", "> wombat\n")],
        )
        .unwrap();
        let text = state.encode(KEY);
        assert!(!text.contains("quokka") && !text.contains("wombat"));
        assert_eq!(State::decode(KEY, &text), Ok(state));
        let empty = State::default().encode(KEY);
        assert!(empty.starts_with("lora-state/1\nkeycheck "));
        assert_eq!(State::decode(KEY, &empty), Ok(State::default()));
    }

    #[test]
    fn a_wrong_key_is_a_bad_key_error() {
        let (state, _) = first_run();
        let text = state.encode(KEY);
        let other = b"another-synthetic-key-abcdefghij";
        assert!(matches!(State::decode(other, &text), Err(Error::BadKey(_))));
    }

    #[test]
    fn a_tampered_state_file_is_refused_by_its_mac() {
        let (state, _) = first_run();
        let text = state.encode(KEY);
        let flipped = text.replacen("file ", "file 9", 1);
        assert_eq!(
            State::decode(KEY, &flipped),
            Err(Error::BadState("mac mismatch".to_string()))
        );
        let no_mac: String = text
            .lines()
            .filter(|l| !l.starts_with("mac "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(matches!(
            State::decode(KEY, &no_mac),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(KEY, text.trim_end()),
            Err(Error::BadState(_))
        ));
    }

    fn resealed(body: &str) -> String {
        let head = format!("lora-state/1\nkeycheck {}\n", keycheck(KEY).hex());
        seal(KEY, &format!("{head}{body}"))
    }

    #[test]
    fn decode_refuses_malformed_state_even_when_sealed() {
        let (state, _) = first_run();
        let good = state.encode(KEY);
        let good_body: String = good
            .lines()
            .skip(2)
            .filter(|l| !l.starts_with("mac "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(State::decode(KEY, &resealed(&good_body)), Ok(state));
        let z = "00".repeat(32);
        let bodies = [
            format!("{good_body}junk 1\n"),
            format!("{good_body}noseparator\n"),
            format!("{good_body}leaf zz\n"),
            format!("{good_body}leaf {z}\n"),
            format!("u {z}\n"),
            format!("file 1 {z} \n"),
            format!("file x {z} f\n"),
            format!("file 1 {z} f\nfile 1 {z} f\n"),
            good_body
                .lines()
                .filter(|l| !l.starts_with("leaf"))
                .map(|l| format!("{l}\n"))
                .collect(),
        ];
        for body in bodies {
            assert!(
                matches!(
                    State::decode(KEY, &resealed(&body)),
                    Err(Error::BadState(_))
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn decode_refuses_missing_header_or_key_check() {
        assert!(matches!(State::decode(KEY, ""), Err(Error::BadState(_))));
        assert!(matches!(
            State::decode(KEY, "lora-state/1\n"),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(KEY, &seal(KEY, "other/1\nkeycheck 00\n")),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(KEY, &seal(KEY, "lora-state/1\nleaf 00\n")),
            Err(Error::BadState(_))
        ));
    }
}

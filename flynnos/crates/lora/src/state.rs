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
//! unquoted line; such a merge is refused as an edit.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::segment::{segment_all, SourceFile, Utterance};
use crate::sha256::{hmac_sha256, Id};

const FILE_TAG: &[u8] = b"lora/file/v1\0";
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
            let intact = bytes.len() >= rec.len
                && content_mac(key, &bytes[..rec.len]) == rec.mac
                && ids.len() >= rec.ids.len()
                && ids[..rec.ids.len()] == rec.ids[..];
            if !intact {
                return Err(Error::SourceEdited((*name).to_string()));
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

impl State {
    /// Canonical text form: header, then per file a `file <len> <mac> <name>`
    /// line followed by its `u <id>` lines, then `leaf <id>` lines in order.
    pub fn encode(&self) -> String {
        let mut out = String::from(HEADER);
        out.push('\n');
        for (name, rec) in &self.files {
            out.push_str(&format!("file {} {} {}\n", rec.len, rec.mac.hex(), name));
            for id in &rec.ids {
                out.push_str(&format!("u {}\n", id.hex()));
            }
        }
        for id in &self.leaves {
            out.push_str(&format!("leaf {}\n", id.hex()));
        }
        out
    }

    /// Parse the canonical form. Strict: any deviation is `BadState`.
    pub fn decode(text: &str) -> Result<State, Error> {
        let bad = |n: usize, why: &str| Error::BadState(format!("line {n}: {why}"));
        let mut lines = text.lines().enumerate();
        match lines.next() {
            Some((_, HEADER)) => {}
            _ => return Err(bad(1, "missing header")),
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
    fn appending_straight_onto_the_last_utterance_is_refused_as_an_edit() {
        let (state, _) = first_run();
        let merged = file("a.md", "> one\n>\n> two\n> more\n");
        assert_eq!(
            advance(KEY, &state, &[merged]),
            Err(Error::SourceEdited("a.md".to_string()))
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
    fn state_round_trips_and_holds_no_source_text() {
        let (state, _) = advance(
            KEY,
            &State::default(),
            &[file("a.md", "> quokka\n"), file("b.md", "> wombat\n")],
        )
        .unwrap();
        let text = state.encode();
        assert!(!text.contains("quokka") && !text.contains("wombat"));
        assert_eq!(State::decode(&text), Ok(state));
        assert_eq!(State::default().encode(), "lora-state/1\n");
        assert_eq!(State::decode("lora-state/1\n"), Ok(State::default()));
    }

    #[test]
    fn decode_refuses_malformed_state() {
        let (state, _) = first_run();
        let good = state.encode();
        assert!(matches!(State::decode(""), Err(Error::BadState(_))));
        assert!(matches!(
            State::decode("other/1\n"),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("{good}junk 1\n")),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("{good}noseparator\n")),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("{good}leaf zz\n")),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("{good}leaf {}\n", "00".repeat(32))),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("lora-state/1\nu {}\n", "00".repeat(32))),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("lora-state/1\nfile 1 {} \n", "00".repeat(32))),
            Err(Error::BadState(_))
        ));
        assert!(matches!(
            State::decode(&format!("lora-state/1\nfile x {} f\n", "00".repeat(32))),
            Err(Error::BadState(_))
        ));
        let dup = format!(
            "lora-state/1\nfile 1 {m} f\nfile 1 {m} f\n",
            m = "00".repeat(32)
        );
        assert!(matches!(State::decode(&dup), Err(Error::BadState(_))));
        let missing_leaf = good
            .lines()
            .filter(|l| !l.starts_with("leaf"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert!(matches!(
            State::decode(&missing_leaf),
            Err(Error::BadState(_))
        ));
    }
}

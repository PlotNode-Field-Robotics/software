//! Segmenter: source markdown to utterances with keyed ids.
//!
//! Only quoted lines (`> ...`) are the owner's words. An utterance is a run
//! of consecutive quoted lines; a blank quote line (`>`) or any unquoted
//! line ends it. Its id is HMAC-SHA-256 under the injected key over a
//! domain tag, the file name, the utterance's ordinal in the file and its
//! text, so ids are stable across runs, change with the key, and an edited
//! utterance gets a new id.

use crate::sha256::{hmac_sha256, Id};

/// One source file: name (no directories) and full content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    pub name: String,
    pub content: String,
}

/// One utterance. `text` stays on the private side; it never goes into a
/// certificate or the state file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utterance {
    pub file: String,
    pub ordinal: usize,
    pub text: String,
    pub id: Id,
}

const UTTERANCE_TAG: &[u8] = b"lora/utterance/v1\0";

/// The keyed id of one utterance.
pub fn utterance_id(key: &[u8], file: &str, ordinal: usize, text: &str) -> Id {
    let mut msg = Vec::new();
    msg.extend_from_slice(UTTERANCE_TAG);
    msg.extend_from_slice(file.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&(ordinal as u64).to_be_bytes());
    msg.extend_from_slice(text.as_bytes());
    Id(hmac_sha256(key, &msg))
}

/// The text of a quoted line, or `None` if the line is not quoted.
/// Strips the `>` and one following space.
fn quoted(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('>')?;
    Some(rest.strip_prefix(' ').unwrap_or(rest))
}

fn flush(key: &[u8], file: &str, current: &mut Vec<&str>, out: &mut Vec<Utterance>) {
    if current.is_empty() {
        return;
    }
    let text = current.join("\n");
    let ordinal = out.len();
    let id = utterance_id(key, file, ordinal, &text);
    out.push(Utterance {
        file: file.to_string(),
        ordinal,
        text,
        id,
    });
    current.clear();
}

/// Split one file into utterances, in file order.
pub fn segment_file(key: &[u8], file: &str, content: &str) -> Vec<Utterance> {
    let mut out: Vec<Utterance> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in content.lines() {
        match quoted(line) {
            Some(text) if !text.trim().is_empty() => current.push(text),
            _ => flush(key, file, &mut current, &mut out),
        }
    }
    flush(key, file, &mut current, &mut out);
    out
}

/// Split every file; files are taken in name order so output does not depend
/// on the order the caller listed them.
pub fn segment_all(key: &[u8], files: &[SourceFile]) -> Vec<Utterance> {
    let mut sorted: Vec<&SourceFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    sorted
        .into_iter()
        .flat_map(|f| segment_file(key, &f.name, &f.content))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &[u8] = b"synthetic-key-a-0123456789";
    const KEY_B: &[u8] = b"synthetic-key-b-0123456789";

    fn sample() -> String {
        "# heading\n> alpha one\n> alpha two\n>\n> beta\nagent reply\n> gamma\n".to_string()
    }

    #[test]
    fn splits_on_blank_quote_and_unquoted_lines() {
        let u = segment_file(KEY_A, "f.md", &sample());
        let texts: Vec<&str> = u.iter().map(|x| x.text.as_str()).collect();
        assert_eq!(texts, vec!["alpha one\nalpha two", "beta", "gamma"]);
        let ordinals: Vec<usize> = u.iter().map(|x| x.ordinal).collect();
        assert_eq!(ordinals, vec![0, 1, 2]);
        assert!(u.iter().all(|x| x.file == "f.md"));
    }

    #[test]
    fn unquoted_text_is_ignored_and_empty_file_has_none() {
        assert!(segment_file(KEY_A, "f.md", "no quotes here\n").is_empty());
        assert!(segment_file(KEY_A, "f.md", "").is_empty());
        assert!(segment_file(KEY_A, "f.md", ">\n>   \n").is_empty());
    }

    #[test]
    fn quote_marker_strip_is_one_space_only() {
        let u = segment_file(KEY_A, "f.md", ">tight\n>  wide\n");
        assert_eq!(u[0].text, "tight\n wide");
    }

    #[test]
    fn ids_are_stable_across_runs() {
        let a = segment_file(KEY_A, "f.md", &sample());
        let b = segment_file(KEY_A, "f.md", &sample());
        assert_eq!(a, b);
    }

    #[test]
    fn ids_change_with_the_key() {
        let a = segment_file(KEY_A, "f.md", &sample());
        let b = segment_file(KEY_B, "f.md", &sample());
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_ne!(x.id, y.id);
            assert_eq!(x.text, y.text);
        }
    }

    #[test]
    fn ids_depend_on_file_ordinal_and_text() {
        let base = utterance_id(KEY_A, "f.md", 0, "text");
        assert_ne!(base, utterance_id(KEY_A, "g.md", 0, "text"));
        assert_ne!(base, utterance_id(KEY_A, "f.md", 1, "text"));
        assert_ne!(base, utterance_id(KEY_A, "f.md", 0, "text2"));
        assert_eq!(base, utterance_id(KEY_A, "f.md", 0, "text"));
    }

    #[test]
    fn ids_within_a_file_are_distinct_even_for_equal_text() {
        let u = segment_file(KEY_A, "f.md", "> same\n>\n> same\n");
        assert_eq!(u.len(), 2);
        assert_ne!(u[0].id, u[1].id);
    }

    #[test]
    fn crlf_lines_segment_like_lf() {
        let lf = segment_file(KEY_A, "f.md", "> a\n>\n> b\n");
        let crlf = segment_file(KEY_A, "f.md", "> a\r\n>\r\n> b\r\n");
        assert_eq!(lf, crlf);
    }

    #[test]
    fn segment_all_is_order_independent_and_sorted_by_name() {
        let f1 = SourceFile {
            name: "b.md".into(),
            content: "> two\n".into(),
        };
        let f2 = SourceFile {
            name: "a.md".into(),
            content: "> one\n".into(),
        };
        let x = segment_all(KEY_A, &[f1.clone(), f2.clone()]);
        let y = segment_all(KEY_A, &[f2, f1]);
        assert_eq!(x, y);
        assert_eq!(x[0].file, "a.md");
        assert_eq!(x[1].file, "b.md");
    }
}

//! Characters that hide text: zero-width, bidi, format, tag and variation
//! characters (the gate's `invisible` set) and raw control characters.
//!
//! The gate folds these away before matching, so a split identifier is still
//! caught. The courier goes further and refuses them outright in everything it
//! publishes: they can also carry data on their own (bits encoded as
//! zero-width or variation characters never look like an identifier), and
//! no text in this repository needs them (the tree has none today).

/// Rule id for a hidden character (not exceptable).
pub const HIDDEN_CHAR: &str = "hidden-char";

/// Is `c` a character the courier refuses? Tab, line feed, carriage return
/// and form feed are the only control characters allowed.
pub fn refused(c: char) -> bool {
    if matches!(c, '\t' | '\n' | '\r' | '\u{0c}') {
        return false;
    }
    c.is_control() || privacy_gate::text::invisible(c)
}

/// One hidden character: 1-based line and the code point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub line: usize,
    pub code: u32,
}

/// Every refused character in `text`, at most one hit per line (the first),
/// so a long run does not flood the report. A byte-order mark at the very
/// start is allowed (the gate strips it too).
pub fn scan(text: &str) -> Vec<Hit> {
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = Vec::new();
    for (i, line) in body.split('\n').enumerate() {
        if let Some(c) = line.chars().find(|&c| refused(c)) {
            out.push(Hit {
                line: i + 1,
                code: c as u32,
            });
        }
    }
    out
}

/// `U+200B`.
pub fn code_label(code: u32) -> String {
    format!("U+{code:04X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_whitespace_and_ordinary_unicode() {
        assert!(scan("a\tb\r\n\u{0c}c\n").is_empty());
        assert!(scan("caf\u{e9} \u{2014} \u{1F916} na\u{ef}ve").is_empty());
        assert!(scan("\u{feff}leading bom only").is_empty());
    }

    #[test]
    fn hidden_characters_are_found_with_their_line() {
        for c in [
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{2060}',
            '\u{fe0f}',
            '\u{e0041}',
            '\u{e0100}',
            '\u{ad}',
            '\u{0}',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{feff}',
        ] {
            let t = format!("ok\nab{c}cd\n");
            assert_eq!(
                scan(&t),
                vec![Hit {
                    line: 2,
                    code: c as u32
                }],
                "{:x}",
                c as u32
            );
        }
    }

    #[test]
    fn one_hit_per_line_and_several_lines() {
        let t = "x\u{200b}\u{200b}\u{200c}\ny\nz\u{202e}";
        assert_eq!(
            scan(t),
            vec![
                Hit {
                    line: 1,
                    code: 0x200b
                },
                Hit {
                    line: 3,
                    code: 0x202e
                }
            ]
        );
    }

    #[test]
    fn refused_set_edges() {
        assert!(!refused('\t'));
        assert!(!refused('\n'));
        assert!(!refused('\r'));
        assert!(!refused('\u{0c}'));
        assert!(refused('\u{0b}'));
        assert!(refused('\u{08}'));
        assert!(!refused(' '));
        assert!(!refused('a'));
        assert_eq!(code_label(0x200b), "U+200B");
        assert_eq!(code_label(0xe0041), "U+E0041");
        assert_eq!(code_label(0x1b), "U+001B");
    }
}

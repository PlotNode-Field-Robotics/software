//! The PR comment that carries a signed guard card. Its body is exactly:
//!
//! ````text
//! ```flynn-manifest
//! <canonical manifest JSON>
//! ```
//!
//! ```flynn-signature
//! -----BEGIN SSH SIGNATURE-----
//! ...
//! -----END SSH SIGNATURE-----
//! ```
//! ````
//!
//! Nothing else is allowed except surrounding whitespace (`\r\n` line ends,
//! as the web editor sends them, are normalized to `\n`).

pub const MANIFEST_FENCE: &str = "```flynn-manifest";
pub const SIG_FENCE: &str = "```flynn-signature";

pub fn render(manifest: &str, sig: &str) -> String {
    render_with(MANIFEST_FENCE, SIG_FENCE, manifest, sig)
}

/// [`render`] with other fences (the `grid-approval/1` envelope card).
pub fn render_with(doc_fence: &str, sig_fence: &str, doc: &str, sig: &str) -> String {
    format!(
        "{doc_fence}\n{}\n```\n\n{sig_fence}\n{}\n```\n",
        doc.trim_end_matches('\n'),
        sig.trim().trim_end_matches('\n')
    )
}

/// Does this body look like an attempt at a card (worth reporting why it failed)?
pub fn looks_like_card(body: &str) -> bool {
    body.contains(MANIFEST_FENCE)
}

/// Split a comment body into (manifest text with final newline, armored sig).
pub fn parse(body: &str) -> Result<(String, String), String> {
    parse_with(MANIFEST_FENCE, SIG_FENCE, body)
}

/// [`parse`] with other fences (the `grid-approval/1` envelope card).
pub fn parse_with(
    doc_fence: &str,
    sig_fence: &str,
    body: &str,
) -> Result<(String, String), String> {
    let norm = body.replace("\r\n", "\n");
    let lines: Vec<&str> = norm.trim().split('\n').collect();
    let mut i = 0;
    let mut block = |fence: &str| -> Result<Vec<&str>, String> {
        while i < lines.len() && lines[i].trim().is_empty() {
            i += 1;
        }
        if lines.get(i).map(|l| l.trim_end()) != Some(fence) {
            return Err(format!("expected a {fence} block"));
        }
        i += 1;
        let start = i;
        while i < lines.len() && lines[i].trim_end() != "```" {
            i += 1;
        }
        if i == lines.len() {
            return Err(format!("unterminated {fence} block"));
        }
        let b = lines[start..i].to_vec();
        i += 1;
        Ok(b)
    };
    let m = block(doc_fence)?;
    let s = block(sig_fence)?;
    if lines[i..].iter().any(|l| !l.trim().is_empty()) {
        return Err("text after the signature block".into());
    }
    let mut manifest = m.join("\n");
    manifest.push('\n');
    let mut sig = s.join("\n");
    sig.push('\n');
    Ok((manifest, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_crlf() {
        let body = render(
            "{\n  \"a\": 1\n}\n",
            "-----BEGIN SSH SIGNATURE-----\nQQ==\n-----END SSH SIGNATURE-----\n",
        );
        let (m, s) = parse(&body).unwrap();
        assert_eq!(m, "{\n  \"a\": 1\n}\n");
        assert!(s.starts_with("-----BEGIN") && s.ends_with("-----\n"));
        assert_eq!(parse(&body.replace('\n', "\r\n")).unwrap(), (m, s));
    }

    #[test]
    fn rejects_extra_or_missing() {
        let body = render("{}\n", "SIG\n");
        assert!(parse(&format!("hello\n{body}")).is_err());
        assert!(parse(&format!("{body}\nthanks")).is_err());
        assert!(parse("```flynn-manifest\n{}\n```\n").is_err());
        assert!(parse("```flynn-manifest\n{}\n").is_err());
        assert!(looks_like_card(&body));
        assert!(!looks_like_card("merge-request: abc"));
    }
}

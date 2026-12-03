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
//!
//! **Packed form (D-113).** A GitHub comment holds at most 65,536 characters.
//! When the plain body would be longer than [`SAFE_CHARS`], `flynn comment`
//! writes the manifest block as ```` ```flynn-manifest-packed ```` instead:
//! the exact manifest bytes, gzip-compressed (one member, the fixed header
//! [`GZIP_HEADER`], CRC-32 and length checked), in standard padded base64 at
//! [`B64_LINE`] characters a line. The signature block is unchanged: it
//! signs the manifest bytes, never the packing, so [`parse`] returns the same
//! `(manifest, signature)` for both forms. Reading a packed block fails
//! closed: more than [`MAX_PACKED_CHARS`] of base64, more than
//! [`MAX_UNPACKED`] bytes once inflated, base64 that is not exactly what the
//! packer writes, a different gzip header, bad deflate data, a wrong CRC or
//! length, bytes after the gzip member, or text that is not UTF-8 with `\n`
//! line ends.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

pub const MANIFEST_FENCE: &str = "```flynn-manifest";
pub const SIG_FENCE: &str = "```flynn-signature";
/// A packed block's fence is its plain fence plus this suffix.
pub const PACKED_SUFFIX: &str = "-packed";
/// `flynn comment` packs a body longer than this many characters, and
/// refuses one still longer once packed (GitHub's limit is 65,536).
pub const SAFE_CHARS: usize = 60_000;
/// Cap on a packed block's base64 text, newlines included.
pub const MAX_PACKED_CHARS: usize = 65_536;
/// Cap on the inflated manifest (decompression bombs fail closed).
pub const MAX_UNPACKED: usize = 1 << 20;
/// Base64 line width of a packed block.
pub const B64_LINE: usize = 76;
/// The only gzip header accepted: deflate, no flags (so no name, comment,
/// extra field or header CRC), mtime 0, XFL 0, OS unknown.
pub const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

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

/// The fence of the packed form of a `doc_fence` block.
pub fn packed_fence(doc_fence: &str) -> String {
    format!("{doc_fence}{PACKED_SUFFIX}")
}

/// [`render_with`] in the packed form: the same manifest bytes that the plain
/// form carries (`doc` with exactly one final newline), packed.
pub fn render_packed_with(doc_fence: &str, sig_fence: &str, doc: &str, sig: &str) -> String {
    let text = format!("{}\n", doc.trim_end_matches('\n'));
    render_with(
        &packed_fence(doc_fence),
        sig_fence,
        &pack(text.as_bytes()),
        sig,
    )
}

/// The body `flynn comment` prints: plain when it fits in [`SAFE_CHARS`],
/// else packed; an error when even the packed form is too long.
pub fn render_fit_with(
    doc_fence: &str,
    sig_fence: &str,
    doc: &str,
    sig: &str,
) -> Result<String, String> {
    let plain = render_with(doc_fence, sig_fence, doc, sig);
    if fits(&plain) {
        return Ok(plain);
    }
    let packed = render_packed_with(doc_fence, sig_fence, doc, sig);
    if !fits(&packed) {
        return Err(format!(
            "the card is {} characters even packed, over the {SAFE_CHARS} that fit safely in a GitHub comment",
            packed.chars().count()
        ));
    }
    Ok(packed)
}

/// Does a body fit in [`SAFE_CHARS`] characters (not bytes)?
pub fn fits(body: &str) -> bool {
    body.chars().count() <= SAFE_CHARS
}

/// gzip (fixed header) + base64, wrapped at [`B64_LINE`].
fn pack(data: &[u8]) -> String {
    let mut gz = GZIP_HEADER.to_vec();
    gz.extend(miniz_oxide::deflate::compress_to_vec(data, 9));
    gz.extend(crc32(data).to_le_bytes());
    gz.extend((data.len() as u32).to_le_bytes());
    wrap(&STANDARD.encode(gz))
}

fn wrap(b64: &str) -> String {
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(B64_LINE)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect();
    lines.join("\n")
}

/// CRC-32 (IEEE, reflected), as gzip's trailer carries it.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}

/// The manifest text of a packed block's lines (see the module docs).
fn unpack(lines: &[&str]) -> Result<String, String> {
    let text = lines.join("\n");
    if text.len() > MAX_PACKED_CHARS {
        return Err(format!(
            "packed block is {} characters, over the {MAX_PACKED_CHARS} cap",
            text.len()
        ));
    }
    let gz = STANDARD
        .decode(lines.concat())
        .map_err(|_| "packed block is not standard padded base64".to_string())?;
    if wrap(&STANDARD.encode(&gz)) != text {
        return Err(format!(
            "packed block is not canonical base64 ({B64_LINE}-character lines, nothing else)"
        ));
    }
    let out = gunzip(&gz)?;
    let text = String::from_utf8(out).map_err(|_| "packed manifest is not UTF-8".to_string())?;
    if text.contains('\r') || !text.ends_with('\n') {
        return Err("packed manifest must use \\n line ends and end with one".into());
    }
    Ok(text)
}

fn gunzip(gz: &[u8]) -> Result<Vec<u8>, String> {
    let body = gz
        .strip_prefix(&GZIP_HEADER[..])
        .ok_or("packed block is not gzip with the fixed header flynn writes")?;
    let mut out = vec![0u8; MAX_UNPACKED];
    let mut d = Box::<DecompressorOxide>::default();
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, used, n) = decompress(&mut d, body, &mut out, 0, flags);
    match status {
        TINFLStatus::Done => {}
        TINFLStatus::HasMoreOutput => {
            return Err(format!(
                "packed manifest inflates past the {MAX_UNPACKED}-byte cap"
            ));
        }
        _ => return Err("packed block holds bad deflate data".into()),
    }
    out.truncate(n);
    let trailer = &body[used..];
    if trailer.len() < 8 {
        return Err("packed block's gzip trailer is cut short".into());
    }
    if trailer.len() > 8 {
        return Err("bytes after the packed block's gzip stream".into());
    }
    let (crc, len) = trailer.split_at(4);
    if crc != crc32(&out).to_le_bytes() || len != (n as u32).to_le_bytes() {
        return Err("packed block's gzip CRC or length does not match".into());
    }
    Ok(out)
}

/// Does `body` contain `needle`, as text or inside any packed block? The
/// nonce replay check must see through packing.
pub fn mentions(body: &str, needle: &str) -> bool {
    if body.contains(needle) {
        return true;
    }
    let norm = body.replace("\r\n", "\n");
    let mut lines = norm.split('\n');
    while let Some(l) = lines.next() {
        let l = l.trim();
        if l.starts_with("```") && l.ends_with(PACKED_SUFFIX) {
            let block: Vec<&str> = lines
                .by_ref()
                .take_while(|l| l.trim_end() != "```")
                .collect();
            if unpack(&block).is_ok_and(|t| t.contains(needle)) {
                return true;
            }
        }
    }
    false
}

/// Does this body look like an attempt at a card (worth reporting why it failed)?
pub fn looks_like_card(body: &str) -> bool {
    body.contains(MANIFEST_FENCE)
}

/// Split a comment body into (manifest text with final newline, armored sig).
/// Reads the plain and the packed form alike.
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
    let packed = packed_fence(doc_fence);
    // One pass over the lines (no index arithmetic, so no mutant can loop).
    let mut lines = norm.trim().split('\n');
    let mut block = |fence: &str, alt: &str| -> Result<(bool, Vec<&str>), String> {
        let first = lines.by_ref().find(|l| !l.trim().is_empty());
        let is_alt = first.map(str::trim_end) == Some(alt);
        if first.map(str::trim_end) != Some(fence) && !is_alt {
            return Err(format!("expected a {fence} block"));
        }
        let mut b = Vec::new();
        for l in lines.by_ref() {
            if l.trim_end() == "```" {
                return Ok((is_alt, b));
            }
            b.push(l);
        }
        Err(format!("unterminated {fence} block"))
    };
    let (is_packed, m) = block(doc_fence, &packed)?;
    let (_, s) = block(sig_fence, sig_fence)?;
    if lines.any(|l| !l.trim().is_empty()) {
        return Err("text after the signature block".into());
    }
    let manifest = if is_packed {
        unpack(&m)?
    } else {
        let mut t = m.join("\n");
        t.push('\n');
        t
    };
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

    // ---- packed form (D-113)

    const PR6: &str = include_str!("../../../locks/overrides/pr6-a769a07.card");
    const SIG: &str = "-----BEGIN SSH SIGNATURE-----\nQQ==\n-----END SSH SIGNATURE-----\n";

    fn packed_body(b64_lines: &str) -> String {
        format!("```flynn-manifest-packed\n{b64_lines}\n```\n\n```flynn-signature\nSIG\n```\n")
    }

    /// A body whose packed block is `gz` (any bytes), base64'd canonically.
    fn gz_body(gz: &[u8]) -> String {
        packed_body(&wrap(&STANDARD.encode(gz)))
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        STANDARD.decode(pack(data).replace('\n', "")).unwrap()
    }

    fn err(body: &str) -> String {
        parse(body).unwrap_err()
    }

    #[test]
    fn packed_pr6_card_round_trips_to_the_signed_bytes() {
        let (m, s) = parse(PR6).unwrap();
        // The exact bytes Joshua signed (pr6-a769a07.json).
        assert_eq!(
            crate::util::sha256_tag(m.as_bytes()),
            "sha256:5ab748939925237d3de946572805b991b7ab57a9f72d0a5b0eb9a3dbfcfa0a7c"
        );
        assert!(!fits(PR6));
        assert_eq!(render(&m, &s), PR6);
        let packed = render_fit_with(MANIFEST_FENCE, SIG_FENCE, &m, &s).unwrap();
        assert_eq!(
            packed,
            render_packed_with(MANIFEST_FENCE, SIG_FENCE, &m, &s)
        );
        assert!(
            packed.starts_with("```flynn-manifest-packed\n"),
            "{}",
            &packed[..40]
        );
        assert!(fits(&packed) && packed.len() < 45_000, "{}", packed.len());
        assert!(packed.lines().all(|l| l.len() <= B64_LINE));
        assert!(looks_like_card(&packed));
        assert_eq!(parse(&packed).unwrap(), (m.clone(), s.clone()));
        assert_eq!(parse(&packed.replace('\n', "\r\n")).unwrap(), (m, s));
    }

    #[test]
    fn fit_keeps_plain_up_to_the_limit_in_characters() {
        let over = render_with("F", "S", "", "x").len();
        // Two-byte characters: the limit counts characters, not bytes.
        let doc = "\u{e9}".repeat(SAFE_CHARS - over);
        let plain = render_fit_with("F", "S", &doc, "x").unwrap();
        assert_eq!(plain, render_with("F", "S", &doc, "x"));
        assert!(plain.len() > SAFE_CHARS && fits(&plain));
        let one_more = format!("{doc}\u{e9}");
        let packed = render_fit_with("F", "S", &one_more, "x").unwrap();
        assert!(packed.starts_with("F-packed\n"), "{}", &packed[..20]);
        assert_eq!(
            parse_with("F", "S", &packed).unwrap().0,
            format!("{one_more}\n")
        );
        // Small cards stay exactly as before.
        let small = render_fit_with(MANIFEST_FENCE, SIG_FENCE, "{}\n", SIG).unwrap();
        assert_eq!(small, render("{}\n", SIG));
    }

    #[test]
    fn fit_refuses_a_card_too_big_even_packed() {
        // Incompressible text: a xorshift stream as hex.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let doc: String = (0..40_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                format!("{:02x}", x as u8)
            })
            .collect();
        let e = render_fit_with(MANIFEST_FENCE, SIG_FENCE, &doc, SIG).unwrap_err();
        assert!(e.contains("characters even packed"), "{e}");
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
    }

    #[test]
    fn packed_caps_fail_closed() {
        // Decompression bomb: a few KB that inflate past the cap.
        let bomb = vec![b'\n'; MAX_UNPACKED + 1];
        let body = packed_body(&pack(&bomb));
        assert!(body.len() < 4_000, "{}", body.len());
        assert!(err(&body).contains("cap"), "{}", err(&body));
        // Exactly at the cap is fine.
        let full = vec![b'\n'; MAX_UNPACKED];
        assert_eq!(
            parse(&packed_body(&pack(&full))).unwrap().0.len(),
            MAX_UNPACKED
        );
        // Encoded size: one char over the cap is refused before decoding;
        // at the cap it gets as far as the canonical check.
        let at = "A".repeat(MAX_PACKED_CHARS);
        assert!(err(&packed_body(&at)).contains("not canonical"));
        let e = err(&packed_body(&format!("{at}A")));
        assert!(e.contains("over the 65536 cap"), "{e}");
    }

    #[test]
    fn packed_rejects_non_canonical_base64() {
        let good = pack(b"{}\n");
        assert_eq!(parse(&packed_body(&good)).unwrap().0, "{}\n");
        // A payload whose base64 ends in one '=' (so it has spare bits).
        let one_line = (200..)
            .map(|n| STANDARD.encode(gz(&vec![b'x'; n])))
            .find(|t| t.ends_with('=') && !t.ends_with("=="))
            .unwrap();
        let long = STANDARD.encode(gz(
            b"{\"some\": \"text that is long enough to wrap the base64 line\"}\n",
        ));
        assert!(long.len() > B64_LINE);
        // Wrapped at another width.
        let w64: Vec<&str> = long
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        assert!(err(&packed_body(&w64.join("\n"))).contains("not canonical"));
        // Not wrapped at all.
        assert!(err(&packed_body(&long)).contains("not canonical"));
        // A blank line inside the block.
        assert!(err(&packed_body(&format!("{}\n", wrap(&long)))).contains("not canonical"));
        // Padding removed.
        let unpadded = one_line.trim_end_matches('=');
        assert_ne!(unpadded, one_line);
        assert!(err(&packed_body(&wrap(unpadded))).contains("not standard padded base64"));
        // Non-zero trailing bits (same bytes, different text).
        let mut t = one_line.clone().into_bytes();
        let i = t.iter().position(|&b| b == b'=').unwrap() - 1;
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let pos = alpha.iter().position(|&b| b == t[i]).unwrap();
        assert_eq!(pos % 4, 0);
        t[i] = alpha[pos + 1];
        let e = err(&packed_body(&wrap(std::str::from_utf8(&t).unwrap())));
        assert!(e.contains("not standard padded base64"), "{e}");
        // URL-safe alphabet (the fixed header always encodes a '/').
        let url = good.replace('+', "-").replace('/', "_");
        assert_ne!(url, good);
        assert!(err(&packed_body(&url)).contains("not standard padded base64"));
        // A stray space.
        assert!(err(&packed_body(&format!("{good} "))).contains("not standard padded base64"));
    }

    #[test]
    fn packed_rejects_bad_gzip() {
        let data = b"{\"a\": 1}\n".as_slice();
        let g = gz(data);
        assert_eq!(parse(&gz_body(&g)).unwrap().0, "{\"a\": 1}\n");
        // Trailing garbage, and a second gzip member.
        let e = err(&gz_body(&[g.as_slice(), b"junk"].concat()));
        assert!(e.contains("bytes after"), "{e}");
        let e = err(&gz_body(&[g.as_slice(), g.as_slice()].concat()));
        assert!(e.contains("bytes after"), "{e}");
        let e = err(&gz_body(&[g.as_slice(), &[0]].concat()));
        assert!(e.contains("bytes after"), "{e}");
        // Trailer cut short.
        let e = err(&gz_body(&g[..g.len() - 1]));
        assert!(e.contains("cut short"), "{e}");
        // Deflate data cut short or corrupt.
        let e = err(&gz_body(&g[..GZIP_HEADER.len() + 2]));
        assert!(e.contains("bad deflate"), "{e}");
        let mut bad = g.clone();
        bad[GZIP_HEADER.len()] = 0xff;
        assert!(err(&gz_body(&bad)).contains("bad deflate"));
        // CRC, then length, each wrong on its own.
        for at in [g.len() - 8, g.len() - 1] {
            let mut b = g.clone();
            b[at] ^= 1;
            let e = err(&gz_body(&b));
            assert!(e.contains("CRC or length"), "{e}");
        }
        // Any other header: a file name (FNAME), another OS byte, not gzip.
        for (i, v) in [(3, 8u8), (9, 3), (0, 0x1e), (2, 7), (4, 1)] {
            let mut b = g.clone();
            b[i] = v;
            let e = err(&gz_body(&b));
            assert!(e.contains("fixed header"), "{i}: {e}");
        }
        assert!(err(&packed_body("")).contains("fixed header"));
    }

    #[test]
    fn packed_manifest_must_be_utf8_text_with_lf_ends() {
        let e = err(&packed_body(&pack(&[0xff, b'\n'])));
        assert!(e.contains("not UTF-8"), "{e}");
        let e = err(&packed_body(&pack(b"{}\r\n")));
        assert!(e.contains("line ends"), "{e}");
        let e = err(&packed_body(&pack(b"{}")));
        assert!(e.contains("line ends"), "{e}");
    }

    #[test]
    fn one_manifest_block_only_plain_or_packed() {
        let plain = "```flynn-manifest\n{}\n```\n";
        let packed = format!("```flynn-manifest-packed\n{}\n```\n", pack(b"{}\n"));
        let sig = "```flynn-signature\nSIG\n```\n";
        assert!(parse(&format!("{plain}\n{sig}")).is_ok());
        assert!(parse(&format!("{packed}\n{sig}")).is_ok());
        for (a, b) in [
            (plain, packed.as_str()),
            (&packed, plain),
            (plain, plain),
            (&packed, &packed),
        ] {
            let e = err(&format!("{a}\n{b}\n{sig}"));
            assert_eq!(e, "expected a ```flynn-signature block");
            let e = err(&format!("{a}\n{sig}\n{b}"));
            assert_eq!(e, "text after the signature block");
        }
        // The packed fence of one block type is not another's.
        assert!(
            err(&format!(
                "```grid-approval-packed\n{}\n```\n\n{sig}",
                pack(b"{}\n")
            ))
            .contains("expected a")
        );
        assert_eq!(
            err(&format!("```flynn-manifest-packed\n{}\n", pack(b"{}\n"))),
            "unterminated ```flynn-manifest block"
        );
    }

    #[test]
    fn packed_envelope_cards_read_the_same() {
        use crate::approval::card::{
            ENVELOPE_FENCE, SIG_FENCE as ESIG, looks_like_card as env_card, parse_comment,
        };
        let body = render_packed_with(ENVELOPE_FENCE, ESIG, "{\"e\": 1}\n\n", SIG);
        assert!(body.starts_with("```grid-approval-packed\n"));
        assert!(env_card(&body) && env_card(&body.replace('\n', "\r\n")));
        assert!(!env_card("```grid-approval-packedx\n"));
        assert_eq!(
            parse_comment(&body).unwrap(),
            ("{\"e\": 1}\n".into(), SIG.into())
        );
    }

    #[test]
    fn mentions_sees_through_packing() {
        let n = "0123456789abcdef0123456789abcdef";
        let text = format!("{{\"nonce\": \"{n}\"}}\n");
        let body = render_packed_with(MANIFEST_FENCE, SIG_FENCE, &text, SIG);
        assert!(!body.contains(n));
        assert!(mentions(&body, n));
        assert!(mentions(&body.replace('\n', "\r\n"), n));
        assert!(mentions(&format!("chatter\n{body}\nmore"), n));
        assert!(!mentions(&body, "fedcba9876543210fedcba9876543210"));
        let env = render_packed_with("```grid-approval", "```grid-approval-signature", &text, SIG);
        assert!(mentions(&env, n));
        // Plain text still counts; a broken packed block does not.
        assert!(mentions(&format!("x {n} y"), n));
        assert!(!mentions(
            &body.replacen("```flynn-manifest-packed", "```flynn-manifest", 1),
            n
        ));
        let broken = body.replacen("\n```\n", "=\n```\n", 1);
        assert!(!mentions(&broken, n));
    }
}

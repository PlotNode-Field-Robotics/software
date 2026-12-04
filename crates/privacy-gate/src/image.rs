//! Image gate. Hand-written container walkers (JPEG, PNG, WebP, TIFF, HEIC) that look for
//! EXIF GPS and MakerNote, plus an XMP text check. Hand-written to keep dependencies at zero for this
//! and because the gate must fail closed: any structure we cannot walk is reported, not skipped.

use crate::ids;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Jpeg,
    Png,
    Tiff,
    WebP,
    Heic,
    /// GIF, BMP, ICO, AVIF-like containers and mislabelled files: allowlist-only, no metadata walker.
    Other,
}

const IMAGE_EXTS: [&str; 13] = [
    "png", "jpg", "jpeg", "jpe", "tif", "tiff", "heic", "heif", "webp", "gif", "bmp", "ico", "avif",
];

fn ext_is_image(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, e)| IMAGE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Identify an image by magic bytes, falling back to the file extension.
pub fn sniff(b: &[u8], path: &str) -> Option<Kind> {
    let brand = if b.len() >= 12 && &b[4..8] == b"ftyp" {
        Some(&b[8..12])
    } else {
        None
    };
    if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Kind::Jpeg)
    } else if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Kind::Png)
    } else if b.starts_with(b"II*\0") || b.starts_with(b"MM\0*") {
        Some(Kind::Tiff)
    } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some(Kind::WebP)
    } else if brand.is_some_and(|x| {
        matches!(
            x,
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"mif1" | b"msf1"
        )
    }) {
        Some(Kind::Heic)
    } else if b.starts_with(b"GIF8")
        || brand.is_some_and(|x| x == b"avif" || x == b"avis")
        || ext_is_image(path)
    {
        Some(Kind::Other)
    } else {
        None
    }
}

#[derive(Default)]
struct Flags {
    gps: bool,
    maker: bool,
    bad: bool,
}

/// Rule ids for an image that is on the allowlist. Empty means clean.
pub fn check(b: &[u8], kind: Kind) -> Vec<&'static str> {
    let mut f = Flags::default();
    walk(b, kind, 0, &mut f);
    if raw_find(b, b"exif:GPS") || raw_find(b, b"GPSLatitude") || raw_find(b, b"GPSLongitude") {
        f.gps = true;
    }
    let mut out = Vec::new();
    if f.gps {
        out.push(ids::IMAGE_GPS);
    }
    if f.maker {
        out.push(ids::IMAGE_MAKERNOTE);
    }
    if f.bad {
        out.push(ids::IMAGE_UNPARSEABLE);
    }
    out
}

/// Printable ASCII runs of at least 4 bytes (what `strings` shows).
fn ascii_runs(b: &[u8], out: &mut Vec<String>) {
    for run in b.split(|c| !(0x20..0x7F).contains(c) && *c != b'\t') {
        if run.len() >= 4 {
            out.push(String::from_utf8_lossy(run).into_owned());
        }
    }
}

/// Text an image carries in its metadata, for the full text scan even when the
/// image is pinned: PNG tEXt/iTXt (keyword, language, text) and JPEG COM plus the
/// printable strings of every APPn segment (EXIF ASCII fields, XMP). `None` when a
/// text chunk is compressed (zTXt, compressed iTXt): it cannot be read, so it fails
/// closed. Other formats return nothing here (their bytes still get the literal scan).
pub fn metadata_text(b: &[u8], kind: Kind) -> Option<Vec<String>> {
    let mut out = Vec::new();
    match kind {
        Kind::Png => {
            let mut p = 8;
            while let (Some(len), Some(ty)) = (be32(b, p), b.get(p + 4..p + 8)) {
                let data = len
                    .checked_add(8)
                    .and_then(|l| p.checked_add(l))
                    .and_then(|e| b.get(p + 8..e))?;
                match ty {
                    b"tEXt" => out.extend(
                        data.split(|&c| c == 0)
                            .map(|x| x.iter().map(|&c| char::from(c)).collect()),
                    ),
                    b"iTXt" => {
                        let key_end = data.iter().position(|&x| x == 0)?;
                        if data.get(key_end + 1) != Some(&0) {
                            return None; // compressed iTXt
                        }
                        let rest = data.get(key_end + 3..)?;
                        out.push(String::from_utf8_lossy(&data[..key_end]).into_owned());
                        out.extend(
                            rest.split(|&c| c == 0)
                                .map(|x| String::from_utf8_lossy(x).into_owned()),
                        );
                    }
                    b"zTXt" => return None,
                    b"IEND" => break,
                    _ => {}
                }
                p = 12usize.checked_add(len)?.checked_add(p)?;
            }
        }
        Kind::Jpeg => {
            let mut p = 2;
            while let (Some(&ff), Some(&m)) = (b.get(p), b.get(p + 1)) {
                if ff != 0xFF {
                    return None;
                }
                if m == 0xFF {
                    p += 1;
                    continue;
                }
                p += 2;
                match m {
                    0xD9 | 0xDA => break,
                    0x01 | 0xD0..=0xD8 => continue,
                    _ => {}
                }
                let len = be16(b, p)?;
                let seg = b.get(p + 2..p + len.max(2))?;
                if m == 0xFE {
                    out.push(String::from_utf8_lossy(seg).into_owned());
                } else if (0xE0..=0xEF).contains(&m) {
                    ascii_runs(seg, &mut out);
                }
                p += len.max(2);
            }
        }
        _ => {}
    }
    Some(out)
}

fn raw_find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn walk(b: &[u8], kind: Kind, depth: u8, f: &mut Flags) {
    let ok = match kind {
        Kind::Jpeg => jpeg(b, depth, f),
        Kind::Png => png(b, depth, f),
        Kind::Tiff => tiff(b, depth, f),
        Kind::WebP => webp(b, depth, f),
        Kind::Heic => heic(b, depth, f),
        Kind::Other => None, // cannot verify a format we do not walk
    };
    if ok.is_none() {
        f.bad = true;
    }
}

fn be16(b: &[u8], o: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(
        b.get(o..o + 2)?.try_into().ok()?,
    )))
}

fn be32(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

fn le32(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

fn jpeg(b: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    if !b.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut p = 2;
    loop {
        while *b.get(p)? == 0xFF && *b.get(p + 1)? == 0xFF {
            p += 1;
        }
        if *b.get(p)? != 0xFF {
            return None;
        }
        let m = *b.get(p + 1)?;
        p += 2;
        match m {
            0xD9 | 0xDA => return Some(()), // EOI / start of scan: metadata is behind us
            0x01 | 0xD0..=0xD8 => continue,
            _ => {}
        }
        let len = be16(b, p)?;
        if len < 2 {
            return None;
        }
        let seg = b.get(p + 2..p + len)?;
        if m == 0xE1 && seg.starts_with(b"Exif\0\0") {
            exif_tiff(&seg[6..], depth, f)?;
        }
        p += len;
    }
}

fn png(b: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    let mut p = 8;
    loop {
        let len = be32(b, p)?;
        let ty = b.get(p + 4..p + 8)?;
        let data = b.get(p + 8..p + 8usize.checked_add(len)?)?;
        match ty {
            b"eXIf" => exif_tiff(data, depth, f)?,
            b"iTXt" | b"tEXt" | b"zTXt" => {
                let key_end = data.iter().position(|&x| x == 0)?;
                let key = &data[..key_end];
                let lower = key.to_ascii_lowercase();
                // Raw-profile and compressed text chunks hide EXIF/XMP from a byte walk: fail closed.
                if raw_find(&lower, b"raw profile") || (ty == b"zTXt" && raw_find(&lower, b"xml")) {
                    return None;
                }
                if ty == b"iTXt" && key == b"XML:com.adobe.xmp" && data.get(key_end + 1) != Some(&0)
                {
                    return None;
                }
            }
            b"IEND" => return Some(()),
            _ => {}
        }
        p += 12usize.checked_add(len)?;
    }
}

fn webp(b: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    let mut p = 12;
    while p < b.len() {
        let len = le32(b, p + 4)?;
        let data = b.get(p + 8..p + 8usize.checked_add(len)?)?;
        if b.get(p..p + 4)? == b"EXIF" {
            exif_tiff(data.strip_prefix(b"Exif\0\0").unwrap_or(data), depth, f)?;
        }
        p += 8usize.checked_add(len)?.checked_add(len & 1)?;
    }
    Some(())
}

fn heic(b: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    // Full item-table parsing is out of scope. EXIF items are `Exif\0\0` + TIFF header; find those.
    // If the container mentions an Exif item but we cannot find a TIFF payload, fail closed.
    let mut found = false;
    let mut i = 0;
    while i + 10 <= b.len() {
        if &b[i..i + 6] == b"Exif\0\0" && matches!(&b[i + 6..i + 10], b"MM\0*" | b"II*\0") {
            found = true;
            exif_tiff(&b[i + 6..], depth, f)?;
            i += 10;
        } else {
            i += 1;
        }
    }
    (found || !raw_find(b, b"Exif")).then_some(())
}

fn tiff(b: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    exif_tiff(b, depth, f)
}

struct T<'a> {
    d: &'a [u8],
    le: bool,
}

impl T<'_> {
    fn u16(&self, o: usize) -> Option<usize> {
        let a: [u8; 2] = self.d.get(o..o + 2)?.try_into().ok()?;
        Some(usize::from(if self.le {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }))
    }
    fn u32(&self, o: usize) -> Option<usize> {
        let a: [u8; 4] = self.d.get(o..o + 4)?.try_into().ok()?;
        Some(
            (if self.le {
                u32::from_le_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }) as usize,
        )
    }
}

/// Walk a TIFF/EXIF structure. None means the structure is malformed or out of bounds.
fn exif_tiff(d: &[u8], depth: u8, f: &mut Flags) -> Option<()> {
    let le = match d.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let t = T { d, le };
    let mut seen = HashSet::new();
    ifd(&t, t.u32(4)?, depth, &mut seen, f)
}

fn ifd(t: &T, mut off: usize, depth: u8, seen: &mut HashSet<usize>, f: &mut Flags) -> Option<()> {
    while off != 0 {
        if !seen.insert(off) || seen.len() > 64 {
            return None;
        }
        let n = t.u16(off)?;
        let (mut thumb_off, mut thumb_len) = (None, None);
        for i in 0..n {
            let e = off + 2 + 12 * i;
            let (tag, ty, count, val) = (t.u16(e)?, t.u16(e + 2)?, t.u32(e + 4)?, t.u32(e + 8)?);
            match tag {
                0x8825 => f.gps = true,
                0x927C => f.maker = true,
                0x8769 => ifd(t, val, depth, seen, f)?,
                0x014A => {
                    // SubIFDs: `count` LONG offsets, inline when count == 1.
                    if ty != 4 || count > 16 {
                        return None;
                    }
                    for k in 0..count {
                        let o = if count == 1 {
                            val
                        } else {
                            t.u32(val.checked_add(4 * k)?)?
                        };
                        ifd(t, o, depth, seen, f)?;
                    }
                }
                0x0201 => thumb_off = Some(val),
                0x0202 => thumb_len = Some(val),
                _ => {}
            }
        }
        if let (Some(o), Some(l)) = (thumb_off, thumb_len) {
            let thumb = t.d.get(o..o.checked_add(l)?)?;
            if depth >= 2 {
                return None;
            }
            walk(thumb, Kind::Jpeg, depth + 1, f);
        }
        off = t.u32(off + 2 + 12 * n)?;
    }
    Some(())
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Builders for synthetic images; used by unit and integration tests.
    fn ifd_bytes(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let mut v = (entries.len() as u16).to_le_bytes().to_vec();
        for &(tag, ty, count, val) in entries {
            v.extend(tag.to_le_bytes());
            v.extend(ty.to_le_bytes());
            v.extend(count.to_le_bytes());
            v.extend(val.to_le_bytes());
        }
        v.extend(next.to_le_bytes());
        v
    }

    pub fn tiff_bytes(gps: bool, maker: bool) -> Vec<u8> {
        let n0 = 1 + usize::from(gps) + usize::from(maker);
        let ifd0_len = 2 + 12 * n0 + 4;
        let exif_off = 8 + ifd0_len;
        let exif_len = 2 + 12 * usize::from(maker) + 4;
        let gps_off = exif_off + exif_len;
        let mut e0 = vec![(0x0112, 3, 1, 1)];
        if gps {
            e0.push((0x8825, 4, 1, gps_off as u32));
        }
        if maker {
            e0.push((0x8769, 4, 1, exif_off as u32));
        }
        let mut v = b"II*\0".to_vec();
        v.extend(8u32.to_le_bytes());
        v.extend(ifd_bytes(&e0, 0));
        let me: Vec<_> = if maker {
            vec![(0x927C, 7, 4, 0x01020304)]
        } else {
            vec![]
        };
        v.extend(ifd_bytes(&me, 0));
        v.extend(ifd_bytes(&[], 0));
        v
    }

    pub fn jpeg_with(app1: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, 0xD8, 0xFF, 0xE1];
        v.extend(((app1.len() + 2) as u16).to_be_bytes());
        v.extend(app1);
        v.extend([0xFF, 0xD9]);
        v
    }

    pub fn jpeg_exif(gps: bool, maker: bool) -> Vec<u8> {
        jpeg_with(&[b"Exif\0\0".as_slice(), &tiff_bytes(gps, maker)].concat())
    }

    pub fn png_with(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut all: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"IHDR", vec![0; 13])];
        all.extend(chunks.iter().map(|(t, d)| (*t, d.clone())));
        all.push((b"IEND", vec![]));
        for (t, d) in all {
            v.extend((d.len() as u32).to_be_bytes());
            v.extend(t);
            v.extend(&d);
            v.extend([0u8; 4]);
        }
        v
    }

    pub fn webp_with(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        for (t, d) in chunks {
            body.extend(*t);
            body.extend((d.len() as u32).to_le_bytes());
            body.extend(d);
            if d.len() % 2 == 1 {
                body.push(0);
            }
        }
        let mut v = b"RIFF".to_vec();
        v.extend((body.len() as u32).to_le_bytes());
        v.extend(body);
        v
    }

    pub fn heic_with(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0, 0, 0, 16];
        v.extend(b"ftypheic");
        v.extend([0, 0, 0, 0]);
        v.extend(payload);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn rules(b: &[u8]) -> Vec<&'static str> {
        check(b, sniff(b, "x").expect("image"))
    }

    #[test]
    fn jpeg_clean_gps_and_makernote() {
        assert!(rules(&jpeg_exif(false, false)).is_empty());
        assert_eq!(rules(&jpeg_exif(true, false)), vec![ids::IMAGE_GPS]);
        assert_eq!(rules(&jpeg_exif(false, true)), vec![ids::IMAGE_MAKERNOTE]);
        assert_eq!(
            rules(&jpeg_exif(true, true)),
            vec![ids::IMAGE_GPS, ids::IMAGE_MAKERNOTE]
        );
    }

    #[test]
    fn jpeg_xmp_gps_is_caught() {
        let mut app1 = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        app1.extend(b"<x:xmpmeta><exif:GPSLatitude>1</exif:GPSLatitude></x:xmpmeta>");
        assert_eq!(rules(&jpeg_with(&app1)), vec![ids::IMAGE_GPS]);
        let clean = [
            b"http://ns.adobe.com/xap/1.0/\0".as_slice(),
            b"<x:xmpmeta/>",
        ]
        .concat();
        assert!(rules(&jpeg_with(&clean)).is_empty());
    }

    #[test]
    fn truncated_or_odd_files_fail_closed() {
        let mut j = jpeg_exif(false, false);
        j.truncate(10);
        assert_eq!(rules(&j), vec![ids::IMAGE_UNPARSEABLE]);
        assert_eq!(
            check(b"not really a png", Kind::Other),
            vec![ids::IMAGE_UNPARSEABLE]
        );
        assert_eq!(sniff(b"text", "a.png"), Some(Kind::Other));
        assert_eq!(sniff(b"text", "a.rs"), None);
    }

    #[test]
    fn tiff_png_webp_heic() {
        crate::bounded::run(|| {
            assert!(rules(&tiff_bytes(false, false)).is_empty());
            assert_eq!(rules(&tiff_bytes(true, false)), vec![ids::IMAGE_GPS]);
            assert!(rules(&png_with(&[])).is_empty());
            assert_eq!(
                rules(&png_with(&[(b"eXIf", tiff_bytes(true, false))])),
                vec![ids::IMAGE_GPS]
            );
            assert_eq!(
                rules(&png_with(&[(
                    b"tEXt",
                    b"Raw profile type exif\0aa".to_vec()
                )])),
                vec![ids::IMAGE_UNPARSEABLE]
            );
            assert!(rules(&webp_with(&[(b"VP8 ", vec![0; 3])])).is_empty());
            let ex = [b"Exif\0\0".as_slice(), &tiff_bytes(false, true)].concat();
            assert_eq!(
                rules(&webp_with(&[(b"EXIF", ex)])),
                vec![ids::IMAGE_MAKERNOTE]
            );
            assert!(rules(&heic_with(b"mdat")).is_empty());
            let ex = [b"\0\0\0\x06Exif\0\0".as_slice(), &tiff_bytes(true, false)].concat();
            assert_eq!(rules(&heic_with(&ex)), vec![ids::IMAGE_GPS]);
            assert_eq!(
                rules(&heic_with(b"infe Exif item")),
                vec![ids::IMAGE_UNPARSEABLE]
            );
        });
    }

    #[test]
    fn corrupt_ifd_loops_are_rejected() {
        crate::bounded::run(|| {
            let mut t = b"II*\0".to_vec();
            t.extend(8u32.to_le_bytes());
            t.extend(0u16.to_le_bytes());
            t.extend(8u32.to_le_bytes()); // next IFD points back at itself
            assert_eq!(
                rules(&jpeg_with(&[b"Exif\0\0".as_slice(), &t].concat())),
                vec![ids::IMAGE_UNPARSEABLE]
            );
        });
    }

    #[test]
    fn metadata_text_reads_png_text_chunks_and_jpeg_com_and_app() {
        let t = metadata_text(
            &png_with(&[
                (b"tEXt", b"Author\0Jo Example".to_vec()),
                (b"iTXt", b"Comment\0\0\0en\0\0caf\xC3\xA9 note".to_vec()),
            ]),
            Kind::Png,
        )
        .unwrap();
        assert!(t.contains(&"Jo Example".to_string()) && t.contains(&"caf\u{e9} note".to_string()));
        assert!(metadata_text(&png_with(&[(b"zTXt", b"k\0\0x".to_vec())]), Kind::Png).is_none());
        assert!(
            metadata_text(
                &png_with(&[(b"iTXt", b"k\0\x01\0\0\0z".to_vec())]),
                Kind::Png
            )
            .is_none()
        );
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xFE, 0, 11];
        j.extend(b"a comment");
        j.extend(jpeg_with(b"Exif\0\0Serial 12345\0")[2..].to_vec());
        let t = metadata_text(&j, Kind::Jpeg).unwrap();
        assert!(t.contains(&"a comment".to_string()), "{t:?}");
        assert!(t.iter().any(|x| x.contains("Serial 12345")), "{t:?}");
        assert!(metadata_text(b"\xFF\xD8\x00\x00", Kind::Jpeg).is_none());
        assert!(metadata_text(b"II*\0", Kind::Tiff).unwrap().is_empty());
    }

    // ---- mutation-hardening tests: exact container walking, every branch observable ----

    fn put16(v: &mut Vec<u8>, le: bool, x: u16) {
        v.extend(if le { x.to_le_bytes() } else { x.to_be_bytes() });
    }

    fn put32(v: &mut Vec<u8>, le: bool, x: u32) {
        v.extend(if le { x.to_le_bytes() } else { x.to_be_bytes() });
    }

    /// One IFD: entry count, 12-byte entries (tag, type, count, value), next-IFD offset.
    fn ifd_raw(le: bool, entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
        let mut v = Vec::new();
        put16(&mut v, le, entries.len() as u16);
        for &(tag, ty, count, val) in entries {
            put16(&mut v, le, tag);
            put16(&mut v, le, ty);
            put32(&mut v, le, count);
            put32(&mut v, le, val);
        }
        put32(&mut v, le, next);
        v
    }

    /// TIFF header (first IFD at offset 8) followed by the given parts back to back.
    fn tiff_raw(le: bool, parts: &[Vec<u8>]) -> Vec<u8> {
        let mut v = if le {
            b"II*\0".to_vec()
        } else {
            b"MM\0*".to_vec()
        };
        put32(&mut v, le, 8);
        for p in parts {
            v.extend(p);
        }
        v
    }

    fn jseg(marker: u8, data: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, marker];
        v.extend(((data.len() + 2) as u16).to_be_bytes());
        v.extend(data);
        v
    }

    fn exif_seg(tiff: &[u8]) -> Vec<u8> {
        jseg(0xE1, &[b"Exif\0\0".as_slice(), tiff].concat())
    }

    fn jpeg_of(tiff: &[u8]) -> Vec<u8> {
        jpeg_with(&[b"Exif\0\0".as_slice(), tiff].concat())
    }

    const GPS_ENTRY: (u16, u16, u32, u32) = (0x8825, 4, 1, 0);
    const MAKER_ENTRY: (u16, u16, u32, u32) = (0x927C, 7, 4, 0);

    #[test]
    fn sniff_identifies_every_container() {
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0], "x"), Some(Kind::Jpeg));
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest", "x"), Some(Kind::Png));
        assert_eq!(sniff(b"II*\0rest", "x"), Some(Kind::Tiff));
        assert_eq!(sniff(b"MM\0*rest", "x"), Some(Kind::Tiff));
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 ", "x"), Some(Kind::WebP));
        assert_eq!(sniff(b"RIFF\0\0\0\0WAVEfmt ", "x"), None);
        assert_eq!(sniff(b"RIFX\0\0\0\0WEBPVP8 ", "x"), None);
        assert_eq!(sniff(b"RIFF\0\0\0\0WEB", "x"), None);
        for brand in [
            "heic", "heix", "hevc", "hevx", "heim", "heis", "mif1", "msf1",
        ] {
            let b = [b"\0\0\0\x10ftyp".as_slice(), brand.as_bytes(), b"\0\0\0\0"].concat();
            assert_eq!(sniff(&b, "x"), Some(Kind::Heic), "{brand}");
        }
        for brand in ["avif", "avis"] {
            let b = [b"\0\0\0\x10ftyp".as_slice(), brand.as_bytes(), b"\0\0\0\0"].concat();
            assert_eq!(sniff(&b, "x"), Some(Kind::Other), "{brand}");
        }
        assert_eq!(sniff(b"\0\0\0\x10ftypisom\0\0\0\0", "x"), None);
        assert_eq!(sniff(b"\0\0\0\x10ftxpheic\0\0\0\0", "x"), None);
        assert_eq!(sniff(b"\0\0\0\x10ftyphei", "x"), None);
        assert_eq!(sniff(b"GIF89a", "x"), Some(Kind::Other));
        assert_eq!(sniff(b"nothing", "x"), None);
        assert_eq!(sniff(b"nothing", "pic.JPEG"), Some(Kind::Other));
    }

    #[test]
    fn gps_markers_are_each_sufficient() {
        for needle in [
            b"<rdf exif:GPSVersionID/>".as_slice(),
            b"<x:GPSLatitude>1</x:GPSLatitude>".as_slice(),
            b"<x:GPSLongitude>1</x:GPSLongitude>".as_slice(),
        ] {
            assert_eq!(rules(&jpeg_with(needle)), vec![ids::IMAGE_GPS]);
        }
    }

    #[test]
    fn big_endian_tiff_is_walked() {
        let t = tiff_raw(false, &[ifd_raw(false, &[GPS_ENTRY, MAKER_ENTRY], 0)]);
        assert_eq!(rules(&t), vec![ids::IMAGE_GPS, ids::IMAGE_MAKERNOTE]);
        let j = jpeg_of(&t);
        assert_eq!(rules(&j), vec![ids::IMAGE_GPS, ids::IMAGE_MAKERNOTE]);
    }

    #[test]
    fn tiff_entry_index_and_next_ifd_are_honoured() {
        for le in [true, false] {
            let filler = [(0x0100, 4, 1, 5), (0x0101, 4, 1, 5)];
            let third_gps = [filler[0], filler[1], GPS_ENTRY];
            let third_maker = [filler[0], filler[1], MAKER_ENTRY];
            let t = tiff_raw(le, &[ifd_raw(le, &third_gps, 0)]);
            assert_eq!(rules(&t), vec![ids::IMAGE_GPS]);
            let t = tiff_raw(le, &[ifd_raw(le, &third_maker, 0)]);
            assert_eq!(rules(&t), vec![ids::IMAGE_MAKERNOTE]);
            // IFD0 has two entries (30 bytes), so IFD1 starts at 38.
            let t = tiff_raw(
                le,
                &[ifd_raw(le, &filler, 38), ifd_raw(le, &[GPS_ENTRY], 0)],
            );
            assert_eq!(rules(&t), vec![ids::IMAGE_GPS]);
            // Same chain with one filler entry: IFD1 at 26.
            let t = tiff_raw(
                le,
                &[
                    ifd_raw(le, &filler[..1], 26),
                    ifd_raw(le, &[MAKER_ENTRY], 0),
                ],
            );
            assert_eq!(rules(&t), vec![ids::IMAGE_MAKERNOTE]);
        }
    }

    #[test]
    fn exif_ifd_pointer_is_followed() {
        // IFD0 (1 entry, 18 bytes) -> ExifIFD at 26 holding a MakerNote tag.
        let t = tiff_raw(
            true,
            &[
                ifd_raw(true, &[(0x8769, 4, 1, 26)], 0),
                ifd_raw(true, &[MAKER_ENTRY], 0),
            ],
        );
        assert_eq!(rules(&t), vec![ids::IMAGE_MAKERNOTE]);
    }

    #[test]
    fn sub_ifd_inline_and_array() {
        for le in [true, false] {
            // Inline: count 1, the value is the offset (IFD0 ends at 26).
            let t = tiff_raw(
                le,
                &[
                    ifd_raw(le, &[(0x014A, 4, 1, 26)], 0),
                    ifd_raw(le, &[GPS_ENTRY], 0),
                ],
            );
            assert_eq!(rules(&t), vec![ids::IMAGE_GPS]);
            // Array of three offsets at 26..38; sub IFDs at 38 (empty), 44 (maker), 62 (gps).
            let mut arr = Vec::new();
            for o in [38u32, 44, 62] {
                put32(&mut arr, le, o);
            }
            let t = tiff_raw(
                le,
                &[
                    ifd_raw(le, &[(0x014A, 4, 3, 26)], 0),
                    arr,
                    ifd_raw(le, &[], 0),
                    ifd_raw(le, &[MAKER_ENTRY], 0),
                    ifd_raw(le, &[GPS_ENTRY], 0),
                ],
            );
            assert_eq!(rules(&t), vec![ids::IMAGE_GPS, ids::IMAGE_MAKERNOTE]);
        }
    }

    #[test]
    fn sub_ifd_type_and_count_limits() {
        // Wrong field type (SHORT) is refused even though the offset is fine.
        let t = tiff_raw(
            true,
            &[
                ifd_raw(true, &[(0x014A, 3, 1, 26)], 0),
                ifd_raw(true, &[GPS_ENTRY], 0),
            ],
        );
        assert_eq!(rules(&t), vec![ids::IMAGE_UNPARSEABLE]);
        // 16 offsets are fine, 17 are refused (all offsets zero: empty chains).
        for (count, want) in [(16u32, vec![]), (17, vec![ids::IMAGE_UNPARSEABLE])] {
            let t = tiff_raw(
                true,
                &[
                    ifd_raw(true, &[(0x014A, 4, count, 26)], 0),
                    vec![0; 4 * count as usize],
                ],
            );
            assert_eq!(rules(&t), want, "count {count}");
        }
    }

    #[test]
    fn ifd_chain_length_limit_is_sixty_four() {
        // `n` empty IFDs, each 6 bytes, each pointing at the next; the last ends the chain.
        let chain = |n: u32| {
            let parts: Vec<Vec<u8>> = (0..n)
                .map(|i| ifd_raw(true, &[], if i + 1 == n { 0 } else { 8 + 6 * (i + 1) }))
                .collect();
            tiff_raw(true, &parts)
        };
        assert!(rules(&chain(64)).is_empty());
        assert_eq!(rules(&chain(65)), vec![ids::IMAGE_UNPARSEABLE]);
    }

    /// TIFF whose IFD0 optionally carries GPS and an embedded JPEG thumbnail.
    fn thumb_tiff(gps: bool, thumb: Option<&[u8]>) -> Vec<u8> {
        let mut e = vec![(0x0112, 3, 1, 1)];
        if gps {
            e.push(GPS_ENTRY);
        }
        let ifd_len = 2 + 12 * (e.len() + 2 * usize::from(thumb.is_some())) + 4;
        let off = (8 + ifd_len) as u32;
        if let Some(t) = thumb {
            e.push((0x0201, 4, 1, off));
            e.push((0x0202, 4, 1, t.len() as u32));
        }
        let mut parts = vec![ifd_raw(true, &e, 0)];
        if let Some(t) = thumb {
            parts.push(t.to_vec());
        }
        tiff_raw(true, &parts)
    }

    #[test]
    fn thumbnails_are_walked_two_levels_deep() {
        let inner = jpeg_of(&thumb_tiff(true, None));
        // depth 0 -> thumbnail at depth 1.
        let one = jpeg_of(&thumb_tiff(false, Some(&inner)));
        assert_eq!(rules(&one), vec![ids::IMAGE_GPS]);
        // depth 0 -> 1 -> 2: the innermost EXIF is still read.
        let mid = jpeg_of(&thumb_tiff(false, Some(&inner)));
        let two = jpeg_of(&thumb_tiff(false, Some(&mid)));
        assert_eq!(rules(&two), vec![ids::IMAGE_GPS]);
        // A thumbnail inside the depth-2 EXIF is refused.
        let plain = jpeg_with(b"x");
        let deep = jpeg_of(&thumb_tiff(false, Some(&plain)));
        let deeper = jpeg_of(&thumb_tiff(false, Some(&deep)));
        let deepest = jpeg_of(&thumb_tiff(false, Some(&deeper)));
        assert_eq!(rules(&deepest), vec![ids::IMAGE_UNPARSEABLE]);
        assert!(rules(&deeper).is_empty());
    }

    #[test]
    fn thumbnail_out_of_bounds_fails_closed() {
        let mut t = thumb_tiff(false, Some(&jpeg_with(b"x")));
        t.truncate(t.len() - 3);
        assert_eq!(rules(&t), vec![ids::IMAGE_UNPARSEABLE]);
    }

    #[test]
    fn jpeg_segment_walking() {
        crate::bounded::run(|| {
            // Two segments: the second marker and length only line up if the first was skipped exactly.
            let mut j = vec![0xFF, 0xD8];
            j.extend(jseg(0xE0, b"JFIF\0\x01\x01"));
            j.extend(exif_seg(&tiff_bytes(true, false)));
            j.extend([0xFF, 0xD9]);
            assert_eq!(rules(&j), vec![ids::IMAGE_GPS]);
            // Standalone markers (TEM, RSTn) carry no length.
            for m in [0x01u8, 0xD0, 0xD7] {
                let mut j = vec![0xFF, 0xD8, 0xFF, m];
                j.extend(exif_seg(&tiff_bytes(true, false)));
                j.extend([0xFF, 0xD9]);
                assert_eq!(rules(&j), vec![ids::IMAGE_GPS], "marker {m:#x}");
            }
            // Fill bytes before a marker.
            let mut j = vec![0xFF, 0xD8, 0xFF, 0xFF, 0xFF];
            j.extend(&exif_seg(&tiff_bytes(false, true))[1..]);
            j.extend([0xFF, 0xD9]);
            assert_eq!(rules(&j), vec![ids::IMAGE_MAKERNOTE]);
            // A segment with length 2 is empty but legal.
            let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02];
            j.extend(exif_seg(&tiff_bytes(true, false)));
            j.extend([0xFF, 0xD9]);
            assert_eq!(rules(&j), vec![ids::IMAGE_GPS]);
            // Start of scan ends the walk, EOI too; anything after is not parsed.
            let mut j = vec![0xFF, 0xD8, 0xFF, 0xDA];
            j.extend(exif_seg(&tiff_bytes(true, false)));
            assert!(rules(&j).is_empty());
            // A byte that is not a marker prefix, or a length below 2, fails closed.
            assert_eq!(
                check(&[0xFF, 0xD8, 0x00, 0x00], Kind::Jpeg),
                vec![ids::IMAGE_UNPARSEABLE]
            );
            assert_eq!(
                check(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0x00], Kind::Jpeg),
                vec![ids::IMAGE_UNPARSEABLE]
            );
        });
    }

    #[test]
    fn png_text_chunk_rules() {
        let xmp = |flag: u8| [b"XML:com.adobe.xmp\0".as_slice(), &[flag], b"\0\0<x/>"].concat();
        // Compressed-text chunk naming XML hides XMP: refused. The same key in tEXt is fine.
        assert_eq!(
            rules(&png_with(&[(b"zTXt", b"xml\0\0zz".to_vec())])),
            vec![ids::IMAGE_UNPARSEABLE]
        );
        assert!(rules(&png_with(&[(b"tEXt", b"xml\0value".to_vec())])).is_empty());
        assert!(rules(&png_with(&[(b"zTXt", b"Comment\0\0zz".to_vec())])).is_empty());
        // Compressed XMP in iTXt is refused; uncompressed is fine.
        assert!(rules(&png_with(&[(b"iTXt", xmp(0))])).is_empty());
        assert_eq!(
            rules(&png_with(&[(b"iTXt", xmp(1))])),
            vec![ids::IMAGE_UNPARSEABLE]
        );
        // The compression flag only matters for the XMP key in iTXt.
        assert!(rules(&png_with(&[(b"iTXt", b"Comment\0\x01\0\0hi".to_vec())])).is_empty());
        assert!(rules(&png_with(&[(b"tEXt", xmp(1))])).is_empty());
        // Raw-profile keywords hide EXIF in any text chunk type.
        assert_eq!(
            rules(&png_with(&[(
                b"iTXt",
                b"Raw profile type xmp\0\0\0\0\0".to_vec()
            )])),
            vec![ids::IMAGE_UNPARSEABLE]
        );
        // A text chunk without a keyword terminator cannot be walked.
        assert_eq!(
            rules(&png_with(&[(b"tEXt", b"nokeyterminator".to_vec())])),
            vec![ids::IMAGE_UNPARSEABLE]
        );
        // Chunks after a text chunk are still reached.
        assert_eq!(
            rules(&png_with(&[
                (b"tEXt", b"a\0b".to_vec()),
                (b"eXIf", tiff_bytes(false, true)),
            ])),
            vec![ids::IMAGE_MAKERNOTE]
        );
    }

    #[test]
    fn webp_chunk_padding_is_exact() {
        let ex = [b"Exif\0\0".as_slice(), &tiff_bytes(true, false)].concat();
        for pad_len in [3usize, 4] {
            let w = webp_with(&[(b"VP8 ", vec![0; pad_len]), (b"EXIF", ex.clone())]);
            assert_eq!(
                rules(&w),
                vec![ids::IMAGE_GPS],
                "first chunk {pad_len} bytes"
            );
        }
        // EXIF payload without the Exif prefix is accepted too.
        let w = webp_with(&[(b"EXIF", tiff_bytes(false, true))]);
        assert_eq!(rules(&w), vec![ids::IMAGE_MAKERNOTE]);
        // A chunk running past the end fails closed.
        let mut w = webp_with(&[(b"VP8 ", vec![0; 8])]);
        w.truncate(w.len() - 2);
        assert_eq!(rules(&w), vec![ids::IMAGE_UNPARSEABLE]);
    }

    #[test]
    fn heic_scans_every_exif_item() {
        crate::bounded::run(|| {
            let item = |t: Vec<u8>| [b"\0\0\0\x06Exif\0\0".as_slice(), &t].concat();
            let both = [
                item(tiff_bytes(false, false)),
                item(tiff_bytes(true, false)),
            ]
            .concat();
            assert_eq!(rules(&heic_with(&both)), vec![ids::IMAGE_GPS]);
            // A TIFF header without the Exif prefix is not an Exif item.
            let bare = [b"junkjk".as_slice(), &tiff_bytes(true, false)].concat();
            assert!(rules(&heic_with(&bare)).is_empty());
        });
    }

    #[test]
    fn metadata_text_walks_jpeg_markers_exactly() {
        crate::bounded::run(|| {
            let strings = |t: Option<Vec<String>>| t.expect("walkable");
            let mut j = vec![0xFF, 0xD8];
            j.extend(jseg(0xFE, b"first comment"));
            j.extend([0xFF, 0xFF, 0xFF, 0xD0]); // fill bytes, then a restart marker (no length)
            j.extend([0xFF, 0x01]); // TEM: no length either
            j.extend([0xFF, 0xD8]); // another standalone marker in the 0xD0..=0xD8 range
            // Printable runs of 4+ bytes split at control bytes; a tab stays inside a run.
            j.extend(jseg(0xE0, b"JFIF\0ab\x01wxyz\0\tp q r\0"));
            j.extend(jseg(0xE2, b"\x02run one\x03twos\x7Fthree"));
            j.extend(jseg(0xDB, b"not shown here")); // not COM, not APPn
            j.extend(jseg(0xFE, b"second"));
            j.extend([0xFF, 0xD9]); // EOI
            j.extend(jseg(0xFE, b"after end"));
            assert_eq!(
                strings(metadata_text(&j, Kind::Jpeg)),
                vec![
                    "first comment",
                    "JFIF",
                    "wxyz",
                    "\tp q r",
                    "run one",
                    "twos",
                    "three",
                    "second"
                ]
            );
            // Scan data ends the walk the same way; what follows is not parsed (and not an error).
            let mut j = vec![0xFF, 0xD8];
            j.extend(jseg(0xFE, b"kept"));
            j.extend([0xFF, 0xDA, 0xFF, 0xFE, 0xFF, 0xFF]);
            assert_eq!(strings(metadata_text(&j, Kind::Jpeg)), vec!["kept"]);
            // Restart markers sit between segments: the next segment must still be read.
            for m in [0x01u8, 0xD0, 0xD4, 0xD8] {
                let mut j = vec![0xFF, 0xD8, 0xFF, m];
                j.extend(jseg(0xFE, b"after marker"));
                assert_eq!(
                    strings(metadata_text(&j, Kind::Jpeg)),
                    vec!["after marker"],
                    "marker {m:#x}"
                );
            }
            // A length of 0 or 1 reads as an empty segment (len.max(2)) and the walk goes on.
            let mut j = vec![0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x01];
            j.extend(jseg(0xFE, b"next"));
            assert_eq!(strings(metadata_text(&j, Kind::Jpeg)), vec!["", "next"]);
            // A segment that runs past the end of the file cannot be read.
            let mut j = vec![0xFF, 0xD8];
            j.extend(jseg(0xFE, b"cut short"));
            j.truncate(j.len() - 1);
            assert!(metadata_text(&j, Kind::Jpeg).is_none());
            // A byte that is not a marker prefix.
            assert!(metadata_text(&[0xFF, 0xD8, 0x41, 0x00, 0x00], Kind::Jpeg).is_none());
        });
    }

    #[test]
    fn metadata_text_stops_at_png_iend() {
        let mut p = png_with(&[(b"tEXt", b"Title\0shown".to_vec())]);
        let want = vec!["Title".to_string(), "shown".to_string()];
        assert_eq!(metadata_text(&p, Kind::Png).unwrap(), want);
        // A truncated chunk after IEND is never looked at.
        let mut tail = p.clone();
        tail.extend([0, 0, 0, 0xFF]);
        tail.extend(b"tEXt");
        assert_eq!(metadata_text(&tail, Kind::Png).unwrap(), want);
        // Nor is a well-formed text chunk after it.
        let late = [
            0u8, 0, 0, 7, b't', b'E', b'X', b't', b'a', 0, b'l', b'a', b't', b'e', b'!', 0, 0, 0, 0,
        ];
        p.extend(late);
        assert_eq!(metadata_text(&p, Kind::Png).unwrap(), want);
        // Chunks before IEND keep their order and every part: keyword and text of tEXt, and
        // keyword, language tag and text of iTXt.
        let t = metadata_text(
            &png_with(&[
                (b"tEXt", b"k1\0v1".to_vec()),
                (b"iTXt", b"k2\0\0\0en\0tr\0v2".to_vec()),
                (b"tEXt", b"k3\0v3".to_vec()),
            ]),
            Kind::Png,
        )
        .unwrap();
        assert_eq!(t, vec!["k1", "v1", "k2", "en", "tr", "v2", "k3", "v3"]);
        // Other chunk types are skipped by their exact length.
        let t = metadata_text(
            &png_with(&[
                (b"sRGB", vec![0, 1, 2]),
                (b"tEXt", b"k\0v".to_vec()),
                (b"pHYs", vec![9; 9]),
            ]),
            Kind::Png,
        )
        .unwrap();
        assert_eq!(t, vec!["k", "v"]);
    }
}

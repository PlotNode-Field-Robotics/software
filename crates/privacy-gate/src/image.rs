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
                        let o = if count == 1 { val } else { t.u32(val + 4 * k)? };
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
    }

    #[test]
    fn corrupt_ifd_loops_are_rejected() {
        let mut t = b"II*\0".to_vec();
        t.extend(8u32.to_le_bytes());
        t.extend(0u16.to_le_bytes());
        t.extend(8u32.to_le_bytes()); // next IFD points back at itself
        assert_eq!(
            rules(&jpeg_with(&[b"Exif\0\0".as_slice(), &t].concat())),
            vec![ids::IMAGE_UNPARSEABLE]
        );
    }
}

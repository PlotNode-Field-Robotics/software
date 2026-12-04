//! D-156: the built product test programs are read, never run, before the
//! product's sealed room starts. A product dependency, build script or proc
//! macro needs no card (D-149), and each of them can make a test program exit
//! 0 before or instead of libtest: a constructor in `.init_array`, a static
//! library linked whole-archive, a `main` of its own under `#![no_main]`, an
//! allocator of its own. The test's exit status is then the report card. So
//! every product test program is compared with a baseline: the test program
//! of a fixed probe crate of main's, built by the same toolchain in the same
//! job, never derived from the PR (design note v4, B3 e), plus what a carded
//! `locks/product/startup-allow` names (D-158). A program is refused when:
//!
//! - it cannot be read as one: not ELF64 little-endian, not an executable,
//!   static (no `PT_DYNAMIC`), with text relocations, or stripped (no
//!   symbol table to name its start-up code by);
//! - its entry point is not libtest's: the ELF entry is not the baseline's
//!   C runtime start symbol, `main` is not defined exactly once with the
//!   size of the baseline's generated `main`, libtest's `test_main_static`
//!   is absent, or the program defines `__libc_start_main` itself;
//! - it has start-up code beyond the baseline's: the functions in
//!   `DT_PREINIT_ARRAY` and `DT_INIT_ARRAY` (resolved through the dynamic
//!   relocations, by symbol name, as a multiset), `DT_INIT`, and the
//!   resolvers of `IRELATIVE` relocations;
//! - `__rust_alloc` does not jump straight to where the baseline's does (the
//!   default allocator): a `#[global_allocator]`, from a dependency or not;
//! - it names a shared library (`DT_NEEDED`), an `RPATH` or `RUNPATH`, or an
//!   interpreter the baseline does not.
//!
//! Only additions count: a program without one of the baseline's
//! constructors or libraries is not refused for that. Everything the loader
//! acts on is read from `PT_DYNAMIC` and the loaded segments; only the symbol
//! table (for names) comes from a section. ELF64 little-endian, parsed here
//! by hand (no new dependency); every read is bounds-checked, the file is
//! untrusted data.
//!
//! What it cannot see (docs/gate.md): exit-time code (`DT_FINI`,
//! `DT_FINI_ARRAY`) and a symbol a dependency defines that std or libtest
//! then calls in place of the real one (left to the D-157 tripwire: either
//! would still have to print libtest's success line), a panic hook, a test
//! that ends the process itself, a `main` replaced by different code of
//! exactly the same size, and anything a program does when it runs.

use std::collections::{BTreeMap, BTreeSet};

/// Rule id of every refusal (`check-tests`: `product-binary: ...`).
pub const RULE: &str = "product-binary";
/// D-158: the carded additions to the baseline.
pub const ALLOW_FILE: &str = "locks/product/startup-allow";
/// Largest program read (bytes).
pub const MAX_PROGRAM: u64 = 2 << 30;
/// Most entries of any one table followed (program headers, dynamic tags,
/// relocations, symbols, constructors).
const MAX_ENTRIES: u64 = 1 << 24;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHT_SYMTAB: u32 = 2;
const STT_FUNC: u8 = 2;
const STB_GLOBAL: u8 = 1;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_INIT: u64 = 12;
const DT_RPATH: u64 = 15;
const DT_REL: u64 = 17;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_INIT_ARRAY: u64 = 25;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS: u64 = 30;
const DF_TEXTREL: u64 = 0x4;
const DT_PREINIT_ARRAY: u64 = 32;
const DT_PREINIT_ARRAYSZ: u64 = 33;
const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;

/// What start-up and linking facts a test program has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    pub machine: u16,
    /// Symbol at the ELF entry point.
    pub entry: String,
    pub interp: Option<String>,
    pub needed: BTreeSet<String>,
    /// `RPATH` and `RUNPATH` values.
    pub search: BTreeSet<String>,
    /// Start-up code, each `init:`, `preinit:` or `irelative:` plus the
    /// function name (`?0x..` when no symbol is there, `reloc:..` when a
    /// constructor slot is filled by a symbol relocation). Sorted.
    pub ctors: Vec<String>,
    /// Symbol `DT_INIT` points at.
    pub init: Option<String>,
    /// Sizes of every defined global function named `main`.
    pub main: Vec<u64>,
    /// A defined function whose name holds `test_main_static` (libtest).
    pub libtest: bool,
    /// The program defines `__libc_start_main` itself.
    pub own_libc_start: bool,
    /// Where `__rust_alloc` jumps (`None`: no `__rust_alloc`; `?..`: it is
    /// not a single jump).
    pub alloc: Option<String>,
}

/// The PT_LOAD segments: (virtual address, file offset, file size).
struct Loads(Vec<(u64, u64, u64)>);

impl Loads {
    /// File offset of virtual address `a`, through the PT_LOAD segments.
    fn off(&self, a: u64) -> Result<u64, String> {
        self.0
            .iter()
            .find(|(v, _, n)| a >= *v && a - v < *n)
            .map(|(v, o, _)| o + (a - v))
            .ok_or(format!("address {a:#x} is in no loaded segment"))
    }
}

fn rd<const N: usize>(b: &[u8], off: u64) -> Result<[u8; N], String> {
    let o = usize::try_from(off).map_err(|_| "offset out of range".to_string())?;
    b.get(o..o.checked_add(N).ok_or("offset overflow")?)
        .and_then(|s| s.try_into().ok())
        .ok_or(format!("truncated at offset {off:#x}"))
}

fn u16_at(b: &[u8], off: u64) -> Result<u16, String> {
    rd::<2>(b, off).map(u16::from_le_bytes)
}

fn u32_at(b: &[u8], off: u64) -> Result<u32, String> {
    rd::<4>(b, off).map(u32::from_le_bytes)
}

fn u64_at(b: &[u8], off: u64) -> Result<u64, String> {
    rd::<8>(b, off).map(u64::from_le_bytes)
}

/// `count` entries of `size` bytes from `off`, as offsets; capped.
fn table(off: u64, size: u64, count: u64) -> Result<impl Iterator<Item = u64>, String> {
    if count > MAX_ENTRIES || size == 0 {
        return Err(format!("table of {count} entries of {size} bytes refused"));
    }
    Ok((0..count).map(move |i| off + i * size))
}

/// A NUL-terminated string at `off`, at most `max` bytes long.
fn cstr(b: &[u8], off: u64, max: u64) -> Result<String, String> {
    let o = usize::try_from(off).map_err(|_| "string offset out of range")?;
    let tail = b
        .get(o..)
        .ok_or(format!("string at {off:#x} out of the file"))?;
    let lim = tail.len().min(usize::try_from(max).unwrap_or(usize::MAX));
    let n = tail[..lim]
        .iter()
        .position(|&c| c == 0)
        .ok_or(format!("unterminated string at {off:#x}"))?;
    Ok(String::from_utf8_lossy(&tail[..n]).into_owned())
}

/// Defined functions by address, and the facts read off the symbol table.
struct Symbols {
    at: BTreeMap<u64, BTreeSet<String>>,
    main: Vec<u64>,
    libtest: bool,
    own_libc_start: bool,
    rust_alloc: Option<(u64, u64)>,
}

impl Symbols {
    /// The name of the function at `a` (the first in order when several).
    fn name(&self, a: u64) -> String {
        self.at
            .get(&a)
            .and_then(|n| n.iter().next().cloned())
            .unwrap_or(format!("?{a:#x}"))
    }
}

/// The `.symtab` section; none means the program is stripped.
fn symbols(b: &[u8]) -> Result<Symbols, String> {
    let (shoff, shentsize, shnum) = (u64_at(b, 40)?, u16_at(b, 58)?, u16_at(b, 60)?);
    if shnum != 0 && shentsize != 64 {
        return Err("unexpected section header size".into());
    }
    let mut secs = vec![];
    for sh in table(shoff, 64, u64::from(shnum))? {
        secs.push((
            u32_at(b, sh + 4)?,
            u64_at(b, sh + 24)?,
            u64_at(b, sh + 32)?,
            u32_at(b, sh + 40)?,
        ));
    }
    let &(_, off, size, link) = secs
        .iter()
        .find(|s| s.0 == SHT_SYMTAB)
        .ok_or("stripped (no symbol table): its start-up code cannot be named")?;
    let &(_, so, ss, _) = secs
        .get(usize::try_from(link).map_err(|_| "bad symbol table link")?)
        .ok_or("symbol table without strings")?;
    let mut s = Symbols {
        at: BTreeMap::new(),
        main: vec![],
        libtest: false,
        own_libc_start: false,
        rust_alloc: None,
    };
    for e in table(off, 24, size / 24)? {
        let name = cstr(b, so + u64::from(u32_at(b, e)?), ss)?;
        let info = rd::<1>(b, e + 4)?[0];
        let shndx = u16_at(b, e + 6)?;
        let (value, fsize) = (u64_at(b, e + 8)?, u64_at(b, e + 16)?);
        if shndx == 0 || info & 0xf != STT_FUNC {
            continue;
        }
        if name == "main" && info >> 4 == STB_GLOBAL {
            s.main.push(fsize);
        }
        s.libtest |= name.contains("test_main_static");
        s.own_libc_start |= name == "__libc_start_main";
        if name == "__rust_alloc" || name.ends_with("___rust_alloc") {
            s.rust_alloc = Some((value, fsize));
        }
        s.at.entry(value).or_default().insert(name);
    }
    Ok(s)
}

/// Where the function at `a` (of `size` bytes) jumps, when it is exactly one
/// direct jump: `jmp rel32` (x86_64), `b imm26` (aarch64).
fn single_jump(b: &[u8], loads: &Loads, machine: u16, a: u64, size: u64) -> Option<u64> {
    let off = loads.off(a).ok()?;
    match (machine, size) {
        (62, 5) if rd::<1>(b, off).ok()? == [0xe9] => {
            let rel = i32::from_le_bytes(rd::<4>(b, off + 1).ok()?);
            Some(a.wrapping_add(5).wrapping_add_signed(i64::from(rel)))
        }
        (183, 4) => {
            let w = u32_at(b, off).ok()?;
            (w >> 26 == 0b00_0101).then(|| {
                let imm = ((w & 0x03ff_ffff) << 6) as i32 >> 4;
                a.wrapping_add_signed(i64::from(imm))
            })
        }
        _ => None,
    }
}

/// Read the facts of one ELF64 little-endian program.
pub fn read(b: &[u8]) -> Result<Program, String> {
    if b.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err("not an ELF file".into());
    }
    if b.get(4) != Some(&2) || b.get(5) != Some(&1) {
        return Err("not ELF64 little-endian".into());
    }
    // ET_EXEC or ET_DYN (a PIE); an object file or core dump is no program.
    if !matches!(u16_at(b, 16)?, 2 | 3) {
        return Err("not an executable ELF file".into());
    }
    let machine = u16_at(b, 18)?;
    // (RELATIVE, IRELATIVE) relocation types.
    let (relative, irelative): (u32, u32) = match machine {
        62 => (8, 37),
        183 => (1027, 1032),
        m => return Err(format!("machine {m} is not x86_64 or aarch64")),
    };
    let entry_addr = u64_at(b, 24)?;
    let (phoff, phentsize, phnum) = (u64_at(b, 32)?, u16_at(b, 54)?, u16_at(b, 56)?);
    if phentsize != 56 {
        return Err("unexpected program header size".into());
    }
    let mut p = Program {
        machine,
        ..Program::default()
    };
    let mut loads = vec![];
    let mut dynamic = None;
    for ph in table(phoff, 56, u64::from(phnum))? {
        let (ty, off) = (u32_at(b, ph)?, u64_at(b, ph + 8)?);
        let (vaddr, filesz) = (u64_at(b, ph + 16)?, u64_at(b, ph + 32)?);
        match ty {
            PT_LOAD => loads.push((vaddr, off, filesz)),
            PT_DYNAMIC => dynamic = Some((off, filesz)),
            PT_INTERP => p.interp = Some(cstr(b, off, filesz)?),
            _ => {}
        }
    }
    let loads = Loads(loads);
    let (doff, dsize) = dynamic.ok_or("static (no PT_DYNAMIC): not what the toolchain builds")?;
    let mut tags: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for d in table(doff, 16, dsize / 16)? {
        let tag = u64_at(b, d)?;
        if tag == DT_NULL {
            break;
        }
        tags.entry(tag).or_default().push(u64_at(b, d + 8)?);
    }
    let one = |t: u64| tags.get(&t).and_then(|v| v.first().copied());
    if tags.contains_key(&DT_TEXTREL) || one(DT_FLAGS).is_some_and(|f| f & DF_TEXTREL != 0) {
        return Err("text relocations (DT_TEXTREL)".into());
    }
    if tags.contains_key(&DT_REL) {
        return Err("REL relocations (DT_REL) are not used on this target".into());
    }
    let syms = symbols(b)?;
    p.entry = syms.name(entry_addr);
    p.main = syms.main.clone();
    p.libtest = syms.libtest;
    p.own_libc_start = syms.own_libc_start;
    p.alloc = syms.rust_alloc.map(|(a, size)| {
        single_jump(b, &loads, machine, a, size)
            .map_or("?not a single jump".to_string(), |t| syms.name(t))
    });

    let strtab = loads.off(one(DT_STRTAB).ok_or("no DT_STRTAB")?)?;
    let strsz = one(DT_STRSZ).ok_or("no DT_STRSZ")?;
    let dstr = |v: u64| cstr(b, strtab + v, strsz.saturating_sub(v));
    for v in tags.get(&DT_NEEDED).map(Vec::as_slice).unwrap_or(&[]) {
        p.needed.insert(dstr(*v)?);
    }
    for t in [DT_RPATH, DT_RUNPATH] {
        for v in tags.get(&t).map(Vec::as_slice).unwrap_or(&[]) {
            p.search.insert(dstr(*v)?);
        }
    }
    p.init = one(DT_INIT).map(|a| syms.name(a));

    // Relocations that fill pointer slots: RELA (with the PLT's) and RELR.
    let mut ctors = vec![];
    let mut slot: BTreeMap<u64, Result<u64, u32>> = BTreeMap::new();
    if one(DT_RELA).is_some() && one(DT_RELAENT).is_some_and(|e| e != 24) {
        return Err("unexpected DT_RELAENT".into());
    }
    for (a, sz) in [(DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)] {
        let (Some(addr), Some(size)) = (one(a), one(sz)) else {
            continue;
        };
        for r in table(loads.off(addr)?, 24, size / 24)? {
            let (o, info, add) = (u64_at(b, r)?, u64_at(b, r + 8)?, u64_at(b, r + 16)?);
            let ty = (info & 0xffff_ffff) as u32;
            if ty == irelative {
                ctors.push(format!("irelative:{}", syms.name(add)));
            }
            slot.insert(o, if ty == relative { Ok(add) } else { Err(ty) });
        }
    }
    if let (Some(addr), Some(size)) = (one(DT_RELR), one(DT_RELRSZ)) {
        if one(DT_RELRENT).is_some_and(|e| e != 8) {
            return Err("unexpected DT_RELRENT".into());
        }
        let mut next = 0u64;
        for e in table(loads.off(addr)?, 8, size / 8)? {
            let w = u64_at(b, e)?;
            if w & 1 == 0 {
                slot.insert(w, Ok(u64_at(b, loads.off(w)?)?));
                next = w.wrapping_add(8);
            } else {
                for i in 1..64u64 {
                    if w >> i & 1 == 1 {
                        let a = next.wrapping_add((i - 1) * 8);
                        slot.insert(a, Ok(u64_at(b, loads.off(a)?)?));
                    }
                }
                next = next.wrapping_add(63 * 8);
            }
        }
    }
    for (kind, a, s) in [
        ("preinit", DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        ("init", DT_INIT_ARRAY, DT_INIT_ARRAYSZ),
    ] {
        let Some(addr) = one(a) else {
            continue;
        };
        let base = loads.off(addr)?;
        for (i, f) in table(base, 8, one(s).unwrap_or(0) / 8)?.enumerate() {
            let at = addr + 8 * i as u64;
            let name = match slot.get(&at) {
                Some(Ok(v)) => syms.name(*v),
                Some(Err(ty)) => format!("reloc:{ty}"),
                None => syms.name(u64_at(b, f)?),
            };
            ctors.push(format!("{kind}:{name}"));
        }
    }
    ctors.sort();
    p.ctors = ctors;
    Ok(p)
}

/// D-158, [`ALLOW_FILE`]: one entry per line, `<library> <entry>`, where the
/// entry is `init:NAME`, `preinit:NAME`, `irelative:NAME` (start-up code
/// that library adds) or `needed:SONAME` (a shared library it links). The
/// library name says whom the card is for. `#` comments and blank lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allow {
    pub entries: Vec<String>,
    pub needed: BTreeSet<String>,
}

pub fn parse_allow(text: &str) -> Result<Allow, String> {
    let mut a = Allow::default();
    for (n, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let bad = || {
            format!(
                "{RULE}: {ALLOW_FILE}:{}: want `<library> <init|preinit|irelative|needed>:<name>`",
                n + 1
            )
        };
        let (lib, entry) = l.split_once(char::is_whitespace).ok_or_else(bad)?;
        let entry = entry.trim();
        let (kind, name) = entry.split_once(':').ok_or_else(bad)?;
        if lib.is_empty() || name.is_empty() || name.contains(char::is_whitespace) {
            return Err(bad());
        }
        match kind {
            "init" | "preinit" | "irelative" => a.entries.push(entry.to_string()),
            "needed" => {
                a.needed.insert(name.to_string());
            }
            _ => return Err(bad()),
        }
    }
    a.entries.sort();
    Ok(a)
}

/// [`ALLOW_FILE`] of a tree; absent is the empty list.
pub fn read_allow(tree: &std::path::Path) -> Result<Allow, String> {
    let f = tree.join(ALLOW_FILE);
    match std::fs::symlink_metadata(&f) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Allow::default()),
        Ok(m) if m.file_type().is_file() && m.len() <= 1 << 20 => parse_allow(
            &std::fs::read_to_string(&f).map_err(|e| format!("{RULE}: {}: {e}", f.display()))?,
        ),
        _ => Err(format!(
            "{RULE}: {} is not a regular file under 1 MiB",
            f.display()
        )),
    }
}

/// `a` without one copy of each entry of `b` (multisets).
fn minus<'a>(a: &'a [String], b: &[String]) -> Vec<&'a String> {
    let mut left: Vec<&String> = b.iter().collect();
    a.iter()
        .filter(|x| match left.iter().position(|y| y == x) {
            Some(i) => {
                left.remove(i);
                false
            }
            None => true,
        })
        .collect()
}

/// Why `p` is refused against the baseline `base` plus the carded `allow`
/// list (empty: accepted).
pub fn compare(base: &Program, allow: &Allow, p: &Program) -> Vec<String> {
    let mut why = vec![];
    if p.machine != base.machine {
        why.push(format!(
            "machine {} is not the baseline's {}",
            p.machine, base.machine
        ));
    }
    let mut entry = vec![];
    if p.entry != base.entry {
        entry.push(format!(
            "the ELF entry is {:?}, not {:?}",
            p.entry, base.entry
        ));
    }
    if p.main != base.main {
        entry.push(format!(
            "`main` has sizes {:?}, not the generated {:?}",
            p.main, base.main
        ));
    }
    if p.libtest != base.libtest {
        entry.push("libtest's test_main_static is missing".into());
    }
    if p.own_libc_start != base.own_libc_start {
        entry.push("it defines __libc_start_main itself".into());
    }
    if !entry.is_empty() {
        why.push(format!(
            "entry point is not libtest's main: {}",
            entry.join("; ")
        ));
    }
    let mut allowed = base.ctors.clone();
    allowed.extend(allow.entries.iter().cloned());
    let extra = minus(&p.ctors, &allowed);
    if !extra.is_empty() {
        why.push(format!(
            "start-up code beyond the baseline: {extra:?} (a library that needs it needs a card naming it in {ALLOW_FILE}, D-158)"
        ));
    }
    if p.init != base.init {
        why.push(format!(
            "start-up code beyond the baseline: DT_INIT is {:?}, not {:?}",
            p.init, base.init
        ));
    }
    if p.alloc != base.alloc {
        why.push(format!(
            "__rust_alloc does not resolve to the default allocator: it jumps to {:?}, not {:?} (a #[global_allocator])",
            p.alloc, base.alloc
        ));
    }
    let needed: Vec<&String> = p
        .needed
        .iter()
        .filter(|n| !base.needed.contains(*n) && !allow.needed.contains(*n))
        .collect();
    if !needed.is_empty() {
        why.push(format!("unexpected DT_NEEDED {needed:?}"));
    }
    let search: Vec<&String> = p.search.difference(&base.search).collect();
    if !search.is_empty() {
        why.push(format!("unexpected RPATH/RUNPATH {search:?}"));
    }
    if p.interp != base.interp {
        why.push(format!(
            "interpreter {:?} is not the baseline's {:?}",
            p.interp, base.interp
        ));
    }
    why
}

/// The bytes of a program file: a regular file (no symlink) under the cap.
fn load(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.file_type().is_file() || m.len() > MAX_PROGRAM {
        return Err(format!(
            "{} is not a regular file under {MAX_PROGRAM} bytes",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Read a program file's facts.
pub fn read_file(path: &std::path::Path) -> Result<Program, String> {
    read(&load(path)?)
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// One inspected program in the report.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inspected {
    pub binary_id: String,
    /// sha256 of the bytes inspected (empty when the file could not be read).
    pub sha256: String,
    pub refusals: Vec<String>,
}

/// `inspect.json`, written by `sealed-run --product` beside the reports.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub programs: Vec<Inspected>,
    pub millis: u64,
}

impl Report {
    pub fn refused(&self) -> bool {
        self.programs.iter().any(|p| !p.refusals.is_empty())
    }
}

/// The programs are still the bytes the report inspected: each file's
/// sha256 again, just before any of them runs.
pub fn verify_unchanged(report: &Report, programs: &[(String, String)]) -> Result<(), Vec<String>> {
    let want: BTreeMap<&str, &str> = report
        .programs
        .iter()
        .map(|p| (p.binary_id.as_str(), p.sha256.as_str()))
        .collect();
    let mut errs = vec![];
    for (id, path) in programs {
        let got = load(std::path::Path::new(path)).map(|b| sha256_hex(&b));
        match (want.get(id.as_str()), got) {
            (Some(w), Ok(g)) if *w == g => {}
            (None, _) => errs.push(format!("{RULE}: {id}: not inspected; it does not run")),
            (Some(_), _) => errs.push(format!(
                "{RULE}: {id}: changed since it was inspected; it does not run"
            )),
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Inspect every `(binary id, path)` against the baseline program at
/// `baseline` plus `allow`. A program that cannot be read is refused with
/// the reason.
pub fn inspect(
    baseline: &std::path::Path,
    allow: &Allow,
    programs: &[(String, String)],
) -> Result<Report, String> {
    let t0 = std::time::Instant::now();
    let base = read_file(baseline).map_err(|e| format!("{RULE}: baseline program: {e}"))?;
    let programs = programs
        .iter()
        .map(|(id, path)| {
            let b = load(std::path::Path::new(path));
            let sha256 = b.as_deref().map(sha256_hex).unwrap_or_default();
            Inspected {
                binary_id: id.clone(),
                sha256,
                refusals: match b.and_then(|b| read(&b)) {
                    Ok(p) => compare(&base, allow, &p),
                    Err(e) => vec![format!("cannot be read as a test program: {e}")],
                },
            }
        })
        .collect();
    Ok(Report {
        programs,
        millis: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a constructor slot is filled.
    #[derive(Clone, Copy)]
    enum Slot {
        /// The address is in the file; no relocation.
        Raw(u64),
        /// A RELATIVE relocation with this addend (the file holds 0).
        Relative(u64),
        /// A RELR relocation (the file holds the address).
        Relr(u64),
        /// A symbol relocation of this type (the file holds 0).
        Symbol(u32),
    }

    /// A synthetic ELF64 LE program; addresses equal file offsets.
    #[derive(Clone)]
    struct Spec {
        machine: u16,
        etype: u16,
        entry: u64,
        /// (name, address, size, global, defined)
        funcs: Vec<(&'static str, u64, u64, bool, bool)>,
        needed: Vec<&'static str>,
        rpath: Option<&'static str>,
        runpath: Option<&'static str>,
        interp: Option<&'static str>,
        init: Option<u64>,
        init_array: Vec<Slot>,
        preinit: Vec<Slot>,
        /// IRELATIVE relocations: their resolvers.
        irel: Vec<u64>,
        /// Code bytes at an address.
        code: Vec<(u64, Vec<u8>)>,
        ctors: Option<Vec<u64>>,
        dt_rel: bool,
        textrel: bool,
        flags_textrel: bool,
        dynamic: bool,
        symtab: bool,
    }

    const START: u64 = 0x3000;
    const MAIN: u64 = 0x3100;
    const LIBTEST: u64 = 0x3200;
    const FRAME: u64 = 0x3300;
    const STD_INIT: u64 = 0x3400;
    const INIT: u64 = 0x3500;
    const EVIL: u64 = 0x3600;
    const ALLOC: u64 = 0x3700;
    const RDL: u64 = 0x3800;
    const IFUNC: u64 = 0x3900;

    fn base() -> Spec {
        Spec {
            machine: 62,
            etype: 3,
            entry: START,
            funcs: vec![
                ("_start", START, 38, true, true),
                ("main", MAIN, 32, true, true),
                ("_ZN4test16test_main_static17h0E", LIBTEST, 90, true, true),
                ("frame_dummy", FRAME, 0, false, true),
                ("std_args_init", STD_INIT, 18, true, true),
                ("_init", INIT, 0, true, true),
                ("evil", EVIL, 9, false, true),
                ("__libc_start_main", 0, 0, true, false),
            ],
            needed: vec!["libgcc_s.so.1", "libc.so.6"],
            rpath: None,
            runpath: None,
            interp: Some("/lib64/ld-linux-x86-64.so.2"),
            init: Some(INIT),
            init_array: vec![Slot::Relative(STD_INIT), Slot::Relative(FRAME)],
            preinit: vec![],
            irel: vec![],
            code: vec![],
            ctors: None,
            dt_rel: false,
            textrel: false,
            flags_textrel: false,
            dynamic: true,
            symtab: true,
        }
    }

    /// `jmp rel32` from `at` to `to`.
    fn jmp(at: u64, to: u64) -> (u64, Vec<u8>) {
        let mut c = vec![0xe9];
        c.extend(((to as i64 - (at as i64 + 5)) as i32).to_le_bytes());
        (at, c)
    }

    /// The baseline with the default allocator shim: `__rust_alloc` jumps to
    /// `__rdl_alloc`.
    fn with_alloc(mut s: Spec, to: u64, size: u64) -> Spec {
        s.funcs
            .push(("_RNvCs0_7___rustc12___rust_alloc", ALLOC, size, true, true));
        s.funcs
            .push(("_RNvCs0_7___rustc11___rdl_alloc", RDL, 9, true, true));
        s.funcs.push(("__rg_alloc", EVIL + 0x40, 9, true, true));
        s.code.push(jmp(ALLOC, to));
        s
    }

    fn put(b: &mut [u8], off: usize, v: &[u8]) {
        b[off..off + v.len()].copy_from_slice(v);
    }

    fn p16(b: &mut [u8], off: usize, v: u16) {
        put(b, off, &v.to_le_bytes());
    }

    fn p32(b: &mut [u8], off: usize, v: u32) {
        put(b, off, &v.to_le_bytes());
    }

    fn p64(b: &mut [u8], off: usize, v: u64) {
        put(b, off, &v.to_le_bytes());
    }

    /// A string table: (bytes, offset of each string).
    fn strtab(names: &[&str]) -> (Vec<u8>, Vec<u32>) {
        let mut t = vec![0u8];
        let mut offs = vec![];
        for n in names {
            offs.push(t.len() as u32);
            t.extend_from_slice(n.as_bytes());
            t.push(0);
        }
        (t, offs)
    }

    fn build(s: &Spec) -> Vec<u8> {
        let mut b = vec![0u8; 0x4000];
        put(&mut b, 0, b"\x7fELF\x02\x01\x01");
        p16(&mut b, 16, s.etype);
        p16(&mut b, 18, s.machine);
        p64(&mut b, 24, s.entry);
        p64(&mut b, 32, 64);
        p16(&mut b, 54, 56);
        // Program headers: LOAD (whole file), DYNAMIC, INTERP.
        let mut ph = vec![(PT_LOAD, 0u64, 0x4000u64)];
        if s.dynamic {
            ph.push((PT_DYNAMIC, 0x400, 0x200));
        }
        if let Some(i) = s.interp {
            put(&mut b, 0x100, i.as_bytes());
            ph.push((PT_INTERP, 0x100, i.len() as u64 + 1));
        }
        p16(&mut b, 56, ph.len() as u16);
        for (i, (ty, off, size)) in ph.iter().enumerate() {
            let o = 64 + 56 * i;
            p32(&mut b, o, *ty);
            p64(&mut b, o + 8, *off);
            p64(&mut b, o + 16, *off);
            p64(&mut b, o + 32, *size);
        }
        // Dynamic strings.
        let mut dnames: Vec<&str> = s.needed.clone();
        dnames.extend(s.rpath);
        dnames.extend(s.runpath);
        let (dstr, doffs) = strtab(&dnames);
        put(&mut b, 0x200, &dstr);
        // Constructor arrays and relocations.
        let mut rela: Vec<(u64, u32, u64)> = vec![];
        let mut relr: Vec<u64> = vec![];
        let (relative, irelative) = if s.machine == 183 {
            (1027, 1032)
        } else {
            (8, 37)
        };
        let mut fill = |b: &mut Vec<u8>, at: u64, slots: &[Slot]| {
            for (i, sl) in slots.iter().enumerate() {
                let a = at + 8 * i as u64;
                match *sl {
                    Slot::Raw(v) => p64(b, a as usize, v),
                    Slot::Relative(v) => rela.push((a, relative, v)),
                    Slot::Relr(v) => {
                        p64(b, a as usize, v);
                        relr.push(a);
                    }
                    Slot::Symbol(t) => rela.push((a, t, 0)),
                }
            }
        };
        fill(&mut b, 0x600, &s.init_array);
        fill(&mut b, 0x700, &s.preinit);
        for (i, r) in s.irel.iter().enumerate() {
            rela.push((0x780 + 8 * i as u64, irelative, *r));
        }
        for (at, c) in &s.code {
            put(&mut b, *at as usize, c);
        }
        for (i, (o, t, add)) in rela.iter().enumerate() {
            let at = 0x800 + 24 * i;
            p64(&mut b, at, *o);
            p64(&mut b, at + 8, u64::from(*t) | 3 << 32);
            p64(&mut b, at + 16, *add);
        }
        // RELR: one address entry, then a bitmap for the rest.
        let mut relr_words = vec![];
        if let Some((&first, rest)) = relr.split_first() {
            relr_words.push(first);
            if !rest.is_empty() {
                let mut map = 1u64;
                for a in rest {
                    map |= 1 << ((a - (first + 8)) / 8 + 1);
                }
                relr_words.push(map);
            }
        }
        for (i, w) in relr_words.iter().enumerate() {
            p64(&mut b, 0xa00 + 8 * i, *w);
        }
        let mut dynv: Vec<(u64, u64)> = vec![(DT_STRTAB, 0x200), (DT_STRSZ, dstr.len() as u64)];
        for (i, _) in s.needed.iter().enumerate() {
            dynv.push((DT_NEEDED, u64::from(doffs[i])));
        }
        let mut k = s.needed.len();
        if s.rpath.is_some() {
            dynv.push((DT_RPATH, u64::from(doffs[k])));
            k += 1;
        }
        if s.runpath.is_some() {
            dynv.push((DT_RUNPATH, u64::from(doffs[k])));
        }
        if let Some(i) = s.init {
            dynv.push((DT_INIT, i));
        }
        if !s.init_array.is_empty() {
            dynv.push((DT_INIT_ARRAY, 0x600));
            dynv.push((DT_INIT_ARRAYSZ, 8 * s.init_array.len() as u64));
        }
        if !s.preinit.is_empty() {
            dynv.push((DT_PREINIT_ARRAY, 0x700));
            dynv.push((DT_PREINIT_ARRAYSZ, 8 * s.preinit.len() as u64));
        }
        if !rela.is_empty() {
            dynv.extend([
                (DT_RELA, 0x800),
                (DT_RELASZ, 24 * rela.len() as u64),
                (DT_RELAENT, 24),
            ]);
        }
        if !relr_words.is_empty() {
            dynv.extend([
                (DT_RELR, 0xa00),
                (DT_RELRSZ, 8 * relr_words.len() as u64),
                (DT_RELRENT, 8),
            ]);
        }
        if s.dt_rel {
            dynv.push((DT_REL, 0x800));
        }
        if s.textrel {
            dynv.push((DT_TEXTREL, 0));
        }
        if s.flags_textrel {
            dynv.push((DT_FLAGS, DF_TEXTREL | 0x8));
        }
        for (i, (t, v)) in dynv.iter().enumerate() {
            p64(&mut b, 0x400 + 16 * i, *t);
            p64(&mut b, 0x400 + 16 * i + 8, *v);
        }
        // Symbols.
        let names: Vec<&str> = s.funcs.iter().map(|f| f.0).collect();
        let (st, soffs) = strtab(&names);
        put(&mut b, 0x2000, &st);
        for (i, (_, addr, size, global, defined)) in s.funcs.iter().enumerate() {
            let o = 0x1000 + 24 * (i + 1);
            p32(&mut b, o, soffs[i]);
            b[o + 4] = (if *global { 1 } else { 0 }) << 4 | STT_FUNC;
            p16(&mut b, o + 6, if *defined { 1 } else { 0 });
            p64(&mut b, o + 8, *addr);
            p64(&mut b, o + 16, *size);
        }
        let nsym = s.funcs.len() as u64 + 1;
        // .ctors data.
        if let Some(c) = &s.ctors {
            for (i, v) in c.iter().enumerate() {
                p64(&mut b, 0xc00 + 8 * i, *v);
            }
        }
        // Sections: null, .shstrtab, .symtab, .strtab, .ctors.
        let (sh, shoffs) = strtab(&[".shstrtab", ".symtab", ".strtab", ".ctors"]);
        put(&mut b, 0x2800, &sh);
        let mut secs: Vec<(u32, u32, u64, u64, u32)> = vec![
            (0, 0, 0, 0, 0),
            (shoffs[0], 3, 0x2800, sh.len() as u64, 0),
            (shoffs[1], SHT_SYMTAB, 0x1000, 24 * nsym, 3),
            (shoffs[2], 3, 0x2000, st.len() as u64, 0),
        ];
        if !s.symtab {
            secs[2].1 = 3;
        }
        if let Some(c) = &s.ctors {
            secs.push((shoffs[3], 1, 0xc00, 8 * c.len() as u64, 0));
        }
        p64(&mut b, 40, 0x3800);
        p16(&mut b, 58, 64);
        p16(&mut b, 60, secs.len() as u16);
        p16(&mut b, 62, 1);
        for (i, (name, ty, off, size, link)) in secs.iter().enumerate() {
            let o = 0x3800 + 64 * i;
            p32(&mut b, o, *name);
            p32(&mut b, o + 4, *ty);
            p64(&mut b, o + 24, *off);
            p64(&mut b, o + 32, *size);
            p32(&mut b, o + 40, *link);
        }
        b
    }

    fn facts(s: &Spec) -> Program {
        read(&build(s)).unwrap()
    }

    fn why(s: &Spec) -> Vec<String> {
        compare(&facts(&base()), &Allow::default(), &facts(s))
    }

    #[test]
    fn the_baseline_reads_back_exactly() {
        let p = facts(&base());
        assert_eq!(
            p,
            Program {
                machine: 62,
                entry: "_start".into(),
                interp: Some("/lib64/ld-linux-x86-64.so.2".into()),
                needed: ["libc.so.6", "libgcc_s.so.1"].map(String::from).into(),
                search: BTreeSet::new(),
                ctors: vec!["init:frame_dummy".into(), "init:std_args_init".into()],
                init: Some("_init".into()),
                main: vec![32],
                libtest: true,
                own_libc_start: false,
                alloc: None,
            }
        );
        assert!(compare(&p, &Allow::default(), &p).is_empty());
    }

    #[test]
    fn extra_start_up_code_is_refused() {
        let added = |slot: Slot| {
            let mut s = base();
            s.init_array.push(slot);
            why(&s)
        };
        let msg = |x: &str| {
            vec![format!(
                "start-up code beyond the baseline: [\"{x}\"] (a library that needs it needs a card naming it in locks/product/startup-allow, D-158)"
            )]
        };
        assert_eq!(added(Slot::Relative(EVIL)), msg("init:evil"));
        assert_eq!(added(Slot::Raw(EVIL)), msg("init:evil"));
        assert_eq!(added(Slot::Relr(EVIL)), msg("init:evil"));
        assert_eq!(added(Slot::Relative(0x3999)), msg("init:?0x3999"));
        assert_eq!(added(Slot::Symbol(1)), msg("init:reloc:1"));
        // A second copy of a baseline constructor is still one too many.
        assert_eq!(added(Slot::Relative(FRAME)), msg("init:frame_dummy"));
        // Several RELR entries (the bitmap form) resolve too.
        let mut s = base();
        s.init_array = vec![Slot::Relr(STD_INIT), Slot::Relr(FRAME), Slot::Relr(EVIL)];
        assert_eq!(why(&s), msg("init:evil"));
        // Preinit entries and IRELATIVE resolvers count.
        let mut s = base();
        s.preinit = vec![Slot::Relative(EVIL)];
        assert_eq!(why(&s), msg("preinit:evil"));
        let mut s = base();
        s.funcs.push(("resolver", IFUNC, 9, false, true));
        s.irel = vec![IFUNC];
        assert_eq!(why(&s), msg("irelative:resolver"));
        // Against a baseline with that resolver, once: a second is refused.
        let b = facts(&s);
        assert!(compare(&b, &Allow::default(), &facts(&s)).is_empty());
        let mut two = s.clone();
        two.irel = vec![IFUNC, IFUNC];
        assert_eq!(
            compare(&b, &Allow::default(), &facts(&two)),
            msg("irelative:resolver")
        );
        // .ctors is not read: the loader does not run it (only PT_DYNAMIC counts).
        let mut s = base();
        s.ctors = Some(vec![u64::MAX, EVIL, 0]);
        assert!(why(&s).is_empty());
        // Fewer constructors than the baseline: accepted.
        let mut s = base();
        s.init_array.pop();
        assert!(why(&s).is_empty());
        let mut s = base();
        s.init = Some(EVIL);
        assert_eq!(
            why(&s),
            ["start-up code beyond the baseline: DT_INIT is Some(\"evil\"), not Some(\"_init\")"]
        );
    }

    /// D-158: the carded list adds named entries to the baseline.
    #[test]
    fn the_carded_allow_list_adds_to_the_baseline() {
        let a = parse_allow(
            "# carded\n\nring init:ring_init\nring init:ring_init\nopenssl needed:libssl.so.3\nx irelative:resolver\n",
        )
        .unwrap();
        assert_eq!(
            a,
            Allow {
                entries: vec![
                    "init:ring_init".into(),
                    "init:ring_init".into(),
                    "irelative:resolver".into()
                ],
                needed: ["libssl.so.3".to_string()].into(),
            }
        );
        let base_p = facts(&base());
        let mut s = base();
        s.funcs.push(("ring_init", EVIL + 8, 9, false, true));
        s.init_array.push(Slot::Relative(EVIL + 8));
        s.needed.push("libssl.so.3");
        assert!(compare(&base_p, &a, &facts(&s)).is_empty());
        // Two allowed, three present: one is refused.
        s.init_array
            .extend([Slot::Relative(EVIL + 8), Slot::Relative(EVIL + 8)]);
        assert_eq!(
            compare(&base_p, &a, &facts(&s)),
            [
                "start-up code beyond the baseline: [\"init:ring_init\"] (a library that needs it needs a card naming it in locks/product/startup-allow, D-158)"
            ]
        );
        // Without the list the library is refused.
        let mut s = base();
        s.needed.push("libssl.so.3");
        assert_eq!(why(&s), ["unexpected DT_NEEDED [\"libssl.so.3\"]"]);
        let bad = "product-binary: locks/product/startup-allow:2: want `<library> <init|preinit|irelative|needed>:<name>`";
        for t in [
            "x init:a\nlonely\n",
            "x init:a\nlib fini:x\n",
            "x init:a\nlib init:\n",
            "x init:a\nlib noprefix\n",
        ] {
            assert_eq!(parse_allow(t).unwrap_err(), bad, "{t:?}");
        }
        assert_eq!(parse_allow(""), Ok(Allow::default()));
        // From a tree: absent is empty; present is parsed; a symlink is refused.
        let d = flynn_testkit::tempdir("xt-allow");
        assert_eq!(read_allow(&d), Ok(Allow::default()));
        std::fs::create_dir_all(d.join("locks/product")).unwrap();
        std::fs::write(d.join(ALLOW_FILE), "lib needed:libz.so.1\n").unwrap();
        assert_eq!(
            read_allow(&d).unwrap().needed,
            ["libz.so.1".to_string()].into()
        );
        std::fs::remove_file(d.join(ALLOW_FILE)).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", d.join(ALLOW_FILE)).unwrap();
        assert_eq!(
            read_allow(&d).unwrap_err(),
            format!(
                "product-binary: {} is not a regular file under 1 MiB",
                d.join(ALLOW_FILE).display()
            )
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_global_allocator_is_refused() {
        let b = facts(&with_alloc(base(), RDL, 5));
        assert_eq!(b.alloc.as_deref(), Some("_RNvCs0_7___rustc11___rdl_alloc"));
        let cmp = |s: Spec| compare(&b, &Allow::default(), &facts(&s));
        assert!(cmp(with_alloc(base(), RDL, 5)).is_empty());
        assert_eq!(
            cmp(with_alloc(base(), EVIL + 0x40, 5)),
            [
                "__rust_alloc does not resolve to the default allocator: it jumps to Some(\"__rg_alloc\"), not Some(\"_RNvCs0_7___rustc11___rdl_alloc\") (a #[global_allocator])"
            ]
        );
        // A longer body (the shim calling an allocator) is no single jump.
        assert_eq!(
            cmp(with_alloc(base(), RDL, 46)),
            [
                "__rust_alloc does not resolve to the default allocator: it jumps to Some(\"?not a single jump\"), not Some(\"_RNvCs0_7___rustc11___rdl_alloc\") (a #[global_allocator])"
            ]
        );
        let mut s = with_alloc(base(), RDL, 5);
        s.code = vec![(ALLOC, vec![0x90, 0, 0, 0, 0])];
        assert_eq!(facts(&s).alloc.as_deref(), Some("?not a single jump"));
        // aarch64: `b` to the default allocator.
        let mut s = with_alloc(base(), RDL, 4);
        s.machine = 183;
        let imm = ((RDL - ALLOC) / 4) as u32;
        s.code = vec![(ALLOC, (0x1400_0000 | imm).to_le_bytes().to_vec())];
        assert_eq!(
            facts(&s).alloc.as_deref(),
            Some("_RNvCs0_7___rustc11___rdl_alloc")
        );
        // A backwards branch.
        let mut s = with_alloc(base(), RDL, 4);
        s.machine = 183;
        let back = (0x0400_0000 - (ALLOC - START) / 4) as u32;
        s.code = vec![(ALLOC, (0x1400_0000 | back).to_le_bytes().to_vec())];
        assert_eq!(facts(&s).alloc.as_deref(), Some("_start"));
        assert_eq!(single_jump(&[], &Loads(vec![]), 62, 0, 5), None);
    }

    #[test]
    fn an_entry_point_other_than_libtests_main_is_refused() {
        let pre = "entry point is not libtest's main: ";
        let mut s = base();
        s.entry = EVIL;
        assert_eq!(
            why(&s),
            [format!("{pre}the ELF entry is \"evil\", not \"_start\"")]
        );
        let mut s = base();
        s.funcs[1].2 = 12;
        assert_eq!(
            why(&s),
            [format!(
                "{pre}`main` has sizes [12], not the generated [32]"
            )]
        );
        let mut s = base();
        s.funcs[1].3 = false;
        assert_eq!(
            why(&s),
            [format!("{pre}`main` has sizes [], not the generated [32]")]
        );
        let mut s = base();
        s.funcs.push(("main", EVIL, 32, true, true));
        assert_eq!(
            why(&s),
            [format!(
                "{pre}`main` has sizes [32, 32], not the generated [32]"
            )]
        );
        let mut s = base();
        s.funcs[2].4 = false;
        assert_eq!(
            why(&s),
            [format!("{pre}libtest's test_main_static is missing")]
        );
        let mut s = base();
        s.funcs[7] = ("__libc_start_main", EVIL, 9, true, true);
        assert_eq!(
            why(&s),
            [format!("{pre}it defines __libc_start_main itself")]
        );
        // All reasons in one line.
        let mut s = base();
        s.entry = EVIL;
        s.funcs[2].4 = false;
        assert_eq!(
            why(&s),
            [format!(
                "{pre}the ELF entry is \"evil\", not \"_start\"; libtest's test_main_static is missing"
            )]
        );
    }

    #[test]
    fn libraries_search_paths_interpreter_and_machine_are_compared() {
        let mut s = base();
        s.needed.push("libevil.so");
        assert_eq!(why(&s), ["unexpected DT_NEEDED [\"libevil.so\"]"]);
        // Fewer libraries than the baseline is fine.
        let mut s = base();
        s.needed.pop();
        assert!(why(&s).is_empty());
        let mut s = base();
        s.rpath = Some("/tmp/x");
        assert_eq!(why(&s), ["unexpected RPATH/RUNPATH [\"/tmp/x\"]"]);
        let mut s = base();
        s.runpath = Some("$ORIGIN");
        assert_eq!(why(&s), ["unexpected RPATH/RUNPATH [\"$ORIGIN\"]"]);
        let mut s = base();
        s.interp = Some("/tmp/ld.so");
        assert_eq!(
            why(&s),
            [
                "interpreter Some(\"/tmp/ld.so\") is not the baseline's Some(\"/lib64/ld-linux-x86-64.so.2\")"
            ]
        );
        let mut s = base();
        s.interp = None;
        assert_eq!(
            why(&s),
            ["interpreter None is not the baseline's Some(\"/lib64/ld-linux-x86-64.so.2\")"]
        );
        let mut s = base();
        s.machine = 183;
        assert_eq!(why(&s), ["machine 183 is not the baseline's 62"]);
        // Accepted as aarch64 against an aarch64 baseline.
        let mut b = base();
        b.machine = 183;
        assert!(compare(&facts(&b), &Allow::default(), &facts(&s)).is_empty());
    }

    #[test]
    fn files_that_are_not_such_programs_are_refused() {
        let err = |s: &Spec| read(&build(s)).unwrap_err();
        assert_eq!(read(b"#!/bin/sh\n").unwrap_err(), "not an ELF file");
        let mut b = build(&base());
        b[4] = 1;
        assert_eq!(read(&b).unwrap_err(), "not ELF64 little-endian");
        b[4] = 2;
        b[5] = 2;
        assert_eq!(read(&b).unwrap_err(), "not ELF64 little-endian");
        let mut s = base();
        s.etype = 1;
        assert_eq!(err(&s), "not an executable ELF file");
        let mut s = base();
        s.etype = 2;
        assert!(read(&build(&s)).is_ok());
        let mut s = base();
        s.machine = 3;
        assert_eq!(err(&s), "machine 3 is not x86_64 or aarch64");
        let mut s = base();
        s.dynamic = false;
        assert_eq!(
            err(&s),
            "static (no PT_DYNAMIC): not what the toolchain builds"
        );
        let mut s = base();
        s.symtab = false;
        assert_eq!(
            err(&s),
            "stripped (no symbol table): its start-up code cannot be named"
        );
        let mut s = base();
        s.textrel = true;
        assert_eq!(err(&s), "text relocations (DT_TEXTREL)");
        let mut s = base();
        s.flags_textrel = true;
        assert_eq!(err(&s), "text relocations (DT_TEXTREL)");
        let mut s = base();
        s.dt_rel = true;
        assert_eq!(
            err(&s),
            "REL relocations (DT_REL) are not used on this target"
        );
        let b = build(&base());
        assert_eq!(
            read(&b[..0x3000]).unwrap_err(),
            "truncated at offset 0x3804"
        );
        let mut b = build(&base());
        p16(&mut b, 54, 32);
        assert_eq!(read(&b).unwrap_err(), "unexpected program header size");
        let mut b = build(&base());
        p16(&mut b, 58, 40);
        assert_eq!(read(&b).unwrap_err(), "unexpected section header size");
        // DT_INIT_ARRAY outside every loaded segment.
        let mut s = base();
        s.init_array = vec![Slot::Raw(FRAME)];
        let mut b = build(&s);
        let at = (0..32)
            .find(|i| u64_at(&b, 0x400 + 16 * i).unwrap() == DT_INIT_ARRAY)
            .unwrap();
        p64(&mut b, (0x400 + 16 * at + 8) as usize, 0x9_0000);
        assert_eq!(
            read(&b).unwrap_err(),
            "address 0x90000 is in no loaded segment"
        );
        assert_eq!(
            cstr(b"abc", 0, 3).unwrap_err(),
            "unterminated string at 0x0"
        );
        assert_eq!(
            cstr(b"ab\0", 9, 3).unwrap_err(),
            "string at 0x9 out of the file"
        );
        assert_eq!(cstr(b"ab\0", 0, 3), Ok("ab".to_string()));
        assert!(table(0, 8, MAX_ENTRIES + 1).is_err());
        assert!(table(0, 0, 1).is_err());
        assert_eq!(table(16, 8, 3).unwrap().collect::<Vec<_>>(), [16, 24, 32]);
    }

    #[test]
    fn minus_takes_one_copy_per_entry() {
        let v = |xs: &[&str]| -> Vec<String> { xs.iter().map(|s| s.to_string()).collect() };
        let (a, b) = (v(&["a", "a", "b"]), v(&["a", "c"]));
        assert_eq!(minus(&a, &b), ["a", "b"]);
        assert_eq!(minus(&b, &a), ["c"]);
        assert!(minus(&a, &a).is_empty());
    }

    /// The real thing: this test program, built by the toolchain under test,
    /// read back. It is libtest's, it matches itself, and a copy with one
    /// more constructor slot does not.
    #[test]
    fn this_test_program_is_a_libtest_program() {
        let exe = std::env::current_exe().unwrap();
        let p = read_file(&exe).unwrap();
        assert!(p.libtest, "{p:?}");
        assert_eq!(p.main.len(), 1, "{p:?}");
        assert!(p.ctors.iter().any(|c| c.starts_with("init:")), "{p:?}");
        assert!(p.interp.is_some() && !p.needed.is_empty(), "{p:?}");
        assert!(compare(&p, &Allow::default(), &p).is_empty());
        let r = inspect(
            &exe,
            &Allow::default(),
            &[("self".into(), exe.to_str().unwrap().into())],
        )
        .unwrap();
        assert_eq!(
            r.programs,
            [Inspected {
                binary_id: "self".into(),
                sha256: sha256_hex(&std::fs::read(&exe).unwrap()),
                refusals: vec![]
            }]
        );
        assert!(!r.refused());
    }

    #[test]
    fn inspect_reports_each_program_and_needs_a_baseline() {
        let d = flynn_testkit::tempdir("xt-progcheck");
        let f = |n: &str, b: &[u8]| {
            let p = d.join(n);
            std::fs::write(&p, b).unwrap();
            p.to_str().unwrap().to_string()
        };
        let base_p = f("base", &build(&base()));
        let mut s = base();
        s.needed.push("libevil.so");
        let bad = f("bad", &build(&s));
        let good = f("good", &build(&base()));
        let text = f("text", b"not a program");
        let progs: Vec<(String, String)> = vec![
            ("good".into(), good.clone()),
            ("bad".into(), bad.clone()),
            ("text".into(), text.clone()),
        ];
        let r = inspect(std::path::Path::new(&base_p), &Allow::default(), &progs).unwrap();
        let sha = |p: &str| sha256_hex(&std::fs::read(p).unwrap());
        assert_eq!(
            r.programs,
            [
                Inspected {
                    binary_id: "good".into(),
                    sha256: sha(&good),
                    refusals: vec![]
                },
                Inspected {
                    binary_id: "bad".into(),
                    sha256: sha(&bad),
                    refusals: vec!["unexpected DT_NEEDED [\"libevil.so\"]".into()]
                },
                Inspected {
                    binary_id: "text".into(),
                    sha256: sha(&text),
                    refusals: vec!["cannot be read as a test program: not an ELF file".into()]
                },
            ]
        );
        assert!(r.refused());
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Unchanged since: accepted. Changed, gone or never inspected: refused.
        assert_eq!(verify_unchanged(&r, &progs), Ok(()));
        std::fs::write(&good, b"swapped").unwrap();
        let other = f("other", b"x");
        let missing = d.join("gone").to_str().unwrap().to_string();
        assert_eq!(
            verify_unchanged(
                &r,
                &[
                    ("good".into(), good),
                    ("bad".into(), bad),
                    ("text".into(), missing),
                    ("other".into(), other),
                ]
            ),
            Err(vec![
                "product-binary: good: changed since it was inspected; it does not run".to_string(),
                "product-binary: text: changed since it was inspected; it does not run".to_string(),
                "product-binary: other: not inspected; it does not run".to_string(),
            ])
        );
        // Round trip through inspect.json.
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), r);
        // A baseline that is no program, a symlink, a missing file.
        assert_eq!(
            inspect(std::path::Path::new(&text), &Allow::default(), &[]).unwrap_err(),
            "product-binary: baseline program: not an ELF file"
        );
        let link = d.join("link");
        std::os::unix::fs::symlink(&base_p, &link).unwrap();
        assert_eq!(
            read_file(&link).unwrap_err(),
            format!(
                "{} is not a regular file under {MAX_PROGRAM} bytes",
                link.display()
            )
        );
        assert!(
            read_file(&d.join("none"))
                .unwrap_err()
                .contains("No such file")
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

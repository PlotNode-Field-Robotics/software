//! `xtask vet-store`: the cargo-vet store for the product workspace (D-147,
//! D-148; design note S5, S6).
//!
//! The product's vet policy is main's: `locks/product/vet/` (config, audits,
//! `imports.lock`), carded like every file under `locks/`. One thing comes
//! from the pull request, without a card: the list of exemptions,
//! `<product root>/supply-chain/exemptions.toml`. An exemption says "nobody
//! reviewed this dependency", so the judge lists every one in its summary.
//!
//! The PR's file is read as data and never copied. It may hold only
//! `[[exemptions.NAME]]` tables with `version`, `criteria` and `notes`;
//! anything else is refused (rule `product-vet-shape`). The accepted entries
//! are written out again by this module, in cargo-vet's own layout, after
//! main's `config.toml`. So a crafted file cannot add an import, an audit, a
//! policy or a criteria: no text of it reaches the store except crate names,
//! versions, known criteria names and one-line notes from a small alphabet.
//! Every exemption must carry the exact name of a crates.io package in the
//! product's `Cargo.lock` (cargo-vet matches by exact name), and nothing else
//! may sit in the product's `supply-chain/` directory.
//!
//! Why the layout matters: `cargo vet --locked` (0.10.3) refuses a store file
//! that differs from its own serialisation (`Store::validate` with
//! `check_file_formatting`, src/storage.rs). The layout here is the one the
//! gate's own `supply-chain/config.toml` has; a test renders that file again
//! byte for byte. Strings are limited to what cargo-vet writes as a plain
//! `"..."` string (toml_write 0.1.1, `TomlStringBuilder::as_default`): no
//! double quote, backslash, control character or newline.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::Path;

/// Rule id: the PR's exemptions file holds something it may not.
pub const RULE: &str = "product-vet-shape";
const STORE_DIR: &str = "supply-chain";
const EXEMPTIONS_FILE: &str = "exemptions.toml";
const CONFIG: &str = "config.toml";
const AUDITS: &str = "audits.toml";
const IMPORTS: &str = "imports.lock";
const MANIFEST: &str = "Cargo.toml";
const LOCKFILE: &str = "Cargo.lock";
/// The one source cargo-vet treats as third party (see `lock_packages`).
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// cargo-vet's built-in criteria (src/format.rs, `SAFE_TO_DEPLOY`, `SAFE_TO_RUN`).
const BUILTIN: [&str; 2] = ["safe-to-deploy", "safe-to-run"];
/// Bounds that keep the judge summary under GitHub's limit of 1 MiB a step.
pub const MAX_FILE: u64 = 262_144;
pub const MAX_ENTRIES: usize = 1000;
pub const MAX_NOTES: usize = 500;
const MAX_NAME: usize = 64;
const MAX_VERSION: usize = 64;
const MAX_POLICY_FILE: u64 = 4_194_304;

/// A full semver version, kept as written (the text is its own canonical
/// form: no leading zeros, so cargo-vet prints the same bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: String,
    build: String,
    text: String,
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn all_digits(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
}

/// A numeric identifier as semver writes it: digits, no leading zero.
fn numeric_ok(s: &str) -> bool {
    !s.is_empty() && all_digits(s) && (s == "0" || !s.starts_with('0'))
}

impl Version {
    /// `MAJOR.MINOR.PATCH[-pre][+build]`, exactly as the semver crate
    /// (1.0.26, src/parse.rs) accepts it. No git revision (`@git:..`).
    pub fn parse(s: &str) -> Option<Version> {
        if s.len() > MAX_VERSION {
            return None;
        }
        let (rest, build) = match s.split_once('+') {
            Some((r, b)) => (r, Some(b)),
            None => (s, None),
        };
        let (core, pre) = match rest.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (rest, None),
        };
        let nums: Vec<&str> = core.split('.').collect();
        if nums.len() != 3 || !nums.iter().all(|n| numeric_ok(n)) {
            return None;
        }
        if let Some(p) = pre
            && !p
                .split('.')
                .all(|i| ident_ok(i) && (!all_digits(i) || numeric_ok(i)))
        {
            return None;
        }
        if let Some(b) = build
            && !b.split('.').all(ident_ok)
        {
            return None;
        }
        Some(Version {
            major: nums[0].parse().ok()?,
            minor: nums[1].parse().ok()?,
            patch: nums[2].parse().ok()?,
            pre: pre.unwrap_or_default().to_string(),
            build: build.unwrap_or_default().to_string(),
            text: s.to_string(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The order cargo-vet sorts a crate's exemptions in: the semver crate's
    /// `Ord` for `Version` (major, minor, patch, pre-release, build).
    pub fn order(&self, other: &Version) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| cmp_pre(&self.pre, &other.pre))
            .then_with(|| cmp_build(&self.build, &other.build))
    }
}

/// semver 1.0.26, `impl Ord for Prerelease` (src/impls.rs).
fn cmp_pre(a: &str, b: &str) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        // A release is greater than any of its pre-releases.
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    let mut rhs = b.split('.');
    for l in a.split('.') {
        let Some(r) = rhs.next() else {
            return Ordering::Greater;
        };
        let o = match (all_digits(l), all_digits(r)) {
            (true, true) => l.len().cmp(&r.len()).then_with(|| l.cmp(r)),
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => l.cmp(r),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    if rhs.next().is_none() {
        Ordering::Equal
    } else {
        Ordering::Less
    }
}

/// semver 1.0.26, `impl Ord for BuildMetadata` (src/impls.rs).
fn cmp_build(a: &str, b: &str) -> Ordering {
    let mut rhs = b.split('.');
    for l in a.split('.') {
        let Some(r) = rhs.next() else {
            return Ordering::Greater;
        };
        let o = match (all_digits(l), all_digits(r)) {
            (true, true) => {
                // 0 < 00 < 1 < 01 < 001 < 2 < 02 < 002 < 10
                let (lv, rv) = (l.trim_start_matches('0'), r.trim_start_matches('0'));
                lv.len()
                    .cmp(&rv.len())
                    .then_with(|| lv.cmp(rv))
                    .then_with(|| l.len().cmp(&r.len()))
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => l.cmp(r),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    if rhs.next().is_none() {
        Ordering::Equal
    } else {
        Ordering::Less
    }
}

/// One accepted `[[exemptions.NAME]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exemption {
    pub name: String,
    pub version: Version,
    pub criteria: String,
    pub notes: Option<String>,
}

/// Untrusted text for an error message: a short run of harmless ASCII.
fn show(s: &str) -> String {
    let mut t: String = s
        .chars()
        .take(60)
        .map(|c| {
            if c.is_ascii_alphanumeric() || " ._+-:/=,()[]'".contains(c) {
                c
            } else {
                '?'
            }
        })
        .collect();
    if s.chars().count() > 60 {
        t.push_str("...");
    }
    t
}

fn refuse<T>(why: String) -> Result<T, String> {
    Err(format!("{RULE}: {why}"))
}

/// A crates.io package name: ASCII letters, digits, `-`, `_`, a letter first.
fn name_ok(s: &str) -> bool {
    s.len() <= MAX_NAME
        && s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Text cargo-vet writes back as a plain `"..."` string: printable ASCII on
/// one line, no double quote and no backslash.
fn notes_ok(s: &str) -> bool {
    s.len() <= MAX_NOTES
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The criteria names an exemption may use: cargo-vet's two built-in ones
/// and those main's `audits.toml` defines in its `[criteria]` table.
pub fn known_criteria(audits_toml: &str) -> Result<BTreeSet<String>, String> {
    let t: toml::Table = toml::from_str(audits_toml).map_err(|e| {
        format!(
            "main's product {AUDITS} is not valid TOML ({})",
            show(&e.to_string())
        )
    })?;
    let mut set: BTreeSet<String> = BUILTIN.iter().map(|s| s.to_string()).collect();
    match t.get("criteria") {
        None => {}
        Some(toml::Value::Table(c)) => set.extend(c.keys().cloned()),
        Some(_) => return Err(format!("main's product {AUDITS}: criteria is not a table")),
    }
    Ok(set)
}

/// Main's `config.toml` is the store's head; the exemptions follow it. It
/// may hold none of its own: cargo-vet sorts all exemptions into one list,
/// and this module writes that list from the PR's file alone.
pub fn check_base_config(config_toml: &str) -> Result<(), String> {
    let t: toml::Table = toml::from_str(config_toml).map_err(|e| {
        format!(
            "main's product {CONFIG} is not valid TOML ({})",
            show(&e.to_string())
        )
    })?;
    // `unaudited` is cargo-vet's older name for the same table (serde alias).
    for k in ["exemptions", "unaudited"] {
        if t.contains_key(k) {
            return Err(format!(
                "main's product {CONFIG} holds a table `{k}`; product exemptions live in the product's own {EXEMPTIONS_FILE}"
            ));
        }
    }
    if !matches!(t.get("cargo-vet"), Some(toml::Value::Table(v)) if matches!(v.get("version"), Some(toml::Value::String(_))))
    {
        return Err(format!(
            "main's product {CONFIG} has no [cargo-vet] version"
        ));
    }
    Ok(())
}

/// The PR's exemptions file as a checked list, in cargo-vet's order (crate
/// name by bytes, then version). Every refusal is rule `product-vet-shape`.
pub fn parse_exemptions(text: &str, criteria: &BTreeSet<String>) -> Result<Vec<Exemption>, String> {
    let t: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            return refuse(format!(
                "the exemptions file is not valid TOML ({})",
                show(&e.to_string())
            ));
        }
    };
    if let Some(k) = t.keys().find(|k| k.as_str() != "exemptions") {
        return refuse(format!(
            "top-level key \"{}\" is not allowed; the file may hold only [[exemptions.NAME]] tables",
            show(k)
        ));
    }
    let crates = match t.get("exemptions") {
        None => return Ok(vec![]),
        Some(toml::Value::Table(c)) => c,
        Some(_) => {
            return refuse("\"exemptions\" must be a table of [[exemptions.NAME]] tables".into());
        }
    };
    let mut out: Vec<Exemption> = vec![];
    for (name, entries) in crates {
        if !name_ok(name) {
            return refuse(format!(
                "exemption name \"{}\" is not a crate name (ASCII letters, digits, - and _, a letter first, at most {MAX_NAME})",
                show(name)
            ));
        }
        let list = match entries {
            toml::Value::Array(a) if !a.is_empty() => a,
            _ => {
                return refuse(format!(
                    "exemptions.{name} must be written as [[exemptions.{name}]] tables"
                ));
            }
        };
        for e in list {
            out.push(entry(name, e, criteria)?);
            if out.len() > MAX_ENTRIES {
                return refuse(format!("more than {MAX_ENTRIES} exemptions"));
            }
        }
    }
    out.sort_by(|a, b| {
        a.name
            .as_bytes()
            .cmp(b.name.as_bytes())
            .then_with(|| a.version.order(&b.version))
    });
    if let Some(w) = out
        .windows(2)
        .find(|w| w[0].name == w[1].name && w[0].version.order(&w[1].version) == Ordering::Equal)
    {
        return refuse(format!(
            "exemptions.{} {} is listed twice",
            w[0].name,
            w[0].version.as_str()
        ));
    }
    Ok(out)
}

fn entry(name: &str, e: &toml::Value, criteria: &BTreeSet<String>) -> Result<Exemption, String> {
    let toml::Value::Table(e) = e else {
        return refuse(format!(
            "exemptions.{name} must be written as [[exemptions.{name}]] tables"
        ));
    };
    if let Some(k) = e
        .keys()
        .find(|k| !["version", "criteria", "notes"].contains(&k.as_str()))
    {
        return refuse(format!(
            "exemptions.{name}: key \"{}\" is not allowed (only version, criteria, notes)",
            show(k)
        ));
    }
    let Some(toml::Value::String(v)) = e.get("version") else {
        return refuse(format!("exemptions.{name}: version must be a string"));
    };
    let Some(version) = Version::parse(v) else {
        return refuse(format!(
            "exemptions.{name}: version \"{}\" is not a full version (MAJOR.MINOR.PATCH, optional -pre and +build, no git revision)",
            show(v)
        ));
    };
    let Some(toml::Value::String(c)) = e.get("criteria") else {
        return refuse(format!(
            "exemptions.{name} {v}: criteria must be one string"
        ));
    };
    if !criteria.contains(c) {
        return refuse(format!(
            "exemptions.{name} {v}: unknown criteria \"{}\" (known: {})",
            show(c),
            criteria.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let notes = match e.get("notes") {
        None => None,
        Some(toml::Value::String(n)) if notes_ok(n) => Some(n.clone()),
        Some(toml::Value::String(_)) => {
            return refuse(format!(
                "exemptions.{name} {v}: notes may hold only printable ASCII on one line, without double quotes or backslashes, at most {MAX_NOTES} characters"
            ));
        }
        Some(_) => return refuse(format!("exemptions.{name} {v}: notes must be a string")),
    };
    Ok(Exemption {
        name: name.to_string(),
        version,
        criteria: c.clone(),
        notes,
    })
}

/// The exemption tables as cargo-vet 0.10.3 writes them (the layout of the
/// gate's own `supply-chain/config.toml`).
pub fn render_exemptions(list: &[Exemption]) -> String {
    let mut s = String::new();
    for e in list {
        s.push_str(&format!(
            "\n[[exemptions.{}]]\nversion = \"{}\"\ncriteria = \"{}\"\n",
            e.name,
            e.version.as_str(),
            e.criteria
        ));
        if let Some(n) = &e.notes {
            s.push_str(&format!("notes = \"{n}\"\n"));
        }
    }
    s
}

/// The store's `config.toml`: main's file, then the PR's exemptions.
pub fn store_config(base: &str, list: &[Exemption]) -> String {
    if list.is_empty() {
        return base.to_string();
    }
    format!("{}\n{}", base.trim_end(), render_exemptions(list))
}

/// PR-written text for the summary: nothing that markdown, HTML or a
/// terminal could act on. The shape check lets none of the `?` cases
/// through; this is the second lock.
fn escape(s: &str) -> String {
    let mut t = String::new();
    for c in s.chars() {
        match c {
            '&' => t.push_str("&amp;"),
            '<' => t.push_str("&lt;"),
            '>' => t.push_str("&gt;"),
            '`' => t.push_str("&#96;"),
            ' '..='~' => t.push(c),
            _ => t.push('?'),
        }
    }
    t
}

/// The judge summary: a count, then one escaped line per exemption inside a
/// code fence (no backtick survives `escape`, so nothing can close it).
pub fn summary(list: &[Exemption]) -> String {
    let mut s = format!(
        "### RECTIFIER: product dependencies exempt from review: {}\n\n",
        list.len()
    );
    if list.is_empty() {
        s.push_str("The product workspace exempts no dependency from review.\n");
        return s;
    }
    s.push_str(
        "Nobody has reviewed these crates.io dependencies of the product workspace (D-148). The lines below are the pull request's own text, shown as data.\n\n```text\n",
    );
    for e in list {
        s.push_str(&format!(
            "{} {} ({})",
            escape(&e.name),
            escape(e.version.as_str()),
            escape(&e.criteria)
        ));
        if let Some(n) = e.notes.as_deref().filter(|n| !n.is_empty()) {
            s.push_str(&format!(": {}", escape(n)));
        }
        s.push('\n');
    }
    s.push_str("```\n");
    s
}

/// `body` for the job log, between `::stop-commands::` and its end marker:
/// the runner reads no workflow command from a line in between. The token
/// must be one nobody could have written into the body.
pub fn log_block(token: &str, body: &str) -> Result<String, String> {
    let hex = token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !hex {
        return Err("the stop-commands token must be 64 lowercase hex characters".into());
    }
    if body.contains(token) {
        return Err("the stop-commands token occurs in the text it guards".into());
    }
    let nl = if body.ends_with('\n') { "" } else { "\n" };
    Ok(format!("::stop-commands::{token}\n{body}{nl}::{token}::\n"))
}

/// 32 bytes from the kernel, as hex: the stop-commands token of one run.
pub fn random_token() -> Result<String, String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("cannot read random bytes: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn kind(path: &Path) -> Option<std::fs::FileType> {
    std::fs::symlink_metadata(path).ok().map(|m| m.file_type())
}

/// A regular file (never a symlink) of at most `max` bytes, as text.
fn read_regular(path: &Path, max: u64) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("cannot read ({e})"))?;
    if !meta.file_type().is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > max {
        return Err(format!("larger than {max} bytes"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("cannot read ({e})"))
}

/// The PR's exemptions text. No `supply-chain` directory or no file in it
/// means no exemptions; a symlink or anything else in their place, and any
/// other entry in that directory, is refused.
pub fn read_exemptions(product: &Path) -> Result<String, String> {
    let dir = product.join(STORE_DIR);
    match kind(&dir) {
        None => return Ok(String::new()),
        Some(t) if t.is_dir() => {}
        Some(_) => return refuse(format!("the product's {STORE_DIR} is not a directory")),
    }
    // Nothing else may sit beside the list (review N2): cargo-vet's own file
    // names there would read as a store the judge never uses.
    let entries = std::fs::read_dir(&dir)
        .and_then(|d| d.collect::<Result<Vec<_>, _>>())
        .or_else(|e| refuse(format!("the product's {STORE_DIR} cannot be listed ({e})")))?;
    let mut names: Vec<String> = entries
        .iter()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != EXEMPTIONS_FILE)
        .collect();
    names.sort();
    if let Some(n) = names.first() {
        return refuse(format!(
            "the product's {STORE_DIR} may hold only {EXEMPTIONS_FILE}, not \"{}\"",
            show(n)
        ));
    }
    let file = dir.join(EXEMPTIONS_FILE);
    if kind(&file).is_none() {
        return Ok(String::new());
    }
    read_regular(&file, MAX_FILE).or_else(|e| refuse(format!("the exemptions file: {e}")))
}

/// The names of the crates.io packages in the product's `Cargo.lock`: the
/// packages cargo-vet audits (cargo_metadata 0.20.0, `Source::is_crates_io`:
/// exactly this source string). Git and path packages are not among them.
pub fn lock_packages(lock_toml: &str) -> Result<BTreeSet<String>, String> {
    let t: toml::Table = match toml::from_str(lock_toml) {
        Ok(t) => t,
        Err(e) => {
            return refuse(format!(
                "the product's {LOCKFILE} is not valid TOML ({})",
                show(&e.to_string())
            ));
        }
    };
    let mut set = BTreeSet::new();
    let packages = match t.get("package") {
        None => return Ok(set),
        Some(toml::Value::Array(a)) => a,
        Some(_) => return refuse(format!("the product's {LOCKFILE}: package is not a list")),
    };
    for p in packages {
        let (Some(toml::Value::String(name)), source) = (p.get("name"), p.get("source")) else {
            return refuse(format!(
                "the product's {LOCKFILE}: a package without a name"
            ));
        };
        if matches!(source, Some(toml::Value::String(s)) if s == CRATES_IO) {
            set.insert(name.clone());
        }
    }
    Ok(set)
}

/// crates.io treats names that differ only in case or in `-` / `_` as one.
fn fold(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// cargo-vet matches an exemption to a package by the exact name. So every
/// exemption must carry the exact name of a crates.io package the product
/// locks: a differently-cased or `-`/`_` spelling, or a name the product
/// does not depend on, would sit in the summary and cover nothing.
pub fn bind_names(list: &[Exemption], locked: &BTreeSet<String>) -> Result<(), String> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for e in list {
        if !seen.insert(&e.name) {
            continue;
        }
        if locked.contains(&e.name) {
            continue;
        }
        return match locked.iter().find(|l| fold(l) == fold(&e.name)) {
            Some(l) => refuse(format!(
                "exemptions.{} is not a package name; the product's {LOCKFILE} spells it {l}",
                e.name
            )),
            None => refuse(format!(
                "exemptions.{} is not a crates.io package in the product's {LOCKFILE}",
                e.name
            )),
        };
    }
    let names: Vec<&str> = seen.into_iter().collect();
    for (i, a) in names.iter().enumerate() {
        if let Some(b) = names[i + 1..].iter().find(|b| fold(b) == fold(a)) {
            return refuse(format!(
                "exemptions.{a} and exemptions.{b} are the same crates.io name"
            ));
        }
    }
    Ok(())
}

/// The product workspace as the dependency checks need it: a real directory
/// with its manifest and its lockfile as regular files.
pub fn check_layout(product: &Path) -> Result<(), String> {
    if !kind(product).is_some_and(|t| t.is_dir()) {
        return Err("the product root is not a directory in the target".into());
    }
    for f in [MANIFEST, LOCKFILE] {
        if !kind(&product.join(f)).is_some_and(|t| t.is_file()) {
            return Err(format!(
                "the product workspace has no {f} (a regular file); its dependencies cannot be checked"
            ));
        }
    }
    Ok(())
}

pub struct Opts<'a> {
    /// Main's `locks/product/vet/` (a copy the PR cannot reach).
    pub base: &'a Path,
    /// The PR's tree, as files.
    pub src: &'a Path,
    /// The caller's word for the product root; must be this build's.
    pub product_root: &'a str,
    /// The store to create (must not exist).
    pub out: &'a Path,
    /// Where the summary text goes.
    pub summary: &'a Path,
}

/// Build the store and the summary. Returns the text for the job log.
pub fn run(o: &Opts, token: &str) -> Result<String, String> {
    let root = flynn::protected::PRODUCT_ROOT;
    if o.product_root != root {
        return Err(format!(
            "--product-root is {:?}, but this judge's product root is {root:?}",
            show(o.product_root)
        ));
    }
    let base = |f: &str| {
        read_regular(&o.base.join(f), MAX_POLICY_FILE)
            .map_err(|e| format!("main's product {f}: {e}"))
    };
    let (config, audits, imports) = (base(CONFIG)?, base(AUDITS)?, base(IMPORTS)?);
    check_base_config(&config)?;
    let criteria = known_criteria(&audits)?;
    let product = o.src.join(root);
    check_layout(&product)?;
    let list = parse_exemptions(&read_exemptions(&product)?, &criteria)?;
    let lock = read_regular(&product.join(LOCKFILE), MAX_POLICY_FILE)
        .or_else(|e| refuse(format!("the product's {LOCKFILE}: {e}")))?;
    bind_names(&list, &lock_packages(&lock)?)?;
    let text = summary(&list);
    let log = log_block(token, &text)?;
    std::fs::create_dir(o.out).map_err(|e| format!("cannot create the store directory: {e}"))?;
    for (f, body) in [
        (CONFIG, store_config(&config, &list)),
        (AUDITS, audits),
        (IMPORTS, imports),
    ] {
        std::fs::write(o.out.join(f), body)
            .map_err(|e| format!("cannot write the store's {f}: {e}"))?;
    }
    std::fs::write(o.summary, &text).map_err(|e| format!("cannot write the summary: {e}"))?;
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flynn_testkit::tempdir;

    fn repo(rel: &str) -> String {
        std::fs::read_to_string(format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn builtin() -> BTreeSet<String> {
        known_criteria("").unwrap()
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s} must parse"))
    }

    fn ex(name: &str, version: &str, criteria: &str, notes: Option<&str>) -> Exemption {
        Exemption {
            name: name.into(),
            version: v(version),
            criteria: criteria.into(),
            notes: notes.map(str::to_string),
        }
    }

    fn shape(text: &str) -> String {
        parse_exemptions(text, &builtin()).unwrap_err()
    }

    const ONE: &str = "[[exemptions.cfg-if]]\nversion = \"1.0.5\"\ncriteria = \"safe-to-deploy\"\nnotes = \"small\"\n";

    #[test]
    fn version_accepts_what_semver_accepts() {
        for s in [
            "0.0.0",
            "1.0.0",
            "10.20.30",
            "1.0.0-alpha.1",
            "1.0.0-0",
            "1.0.0-0a",
            "1.0.0-x-y",
            "1.2.3+spec-1.1.0",
            "1.0.0-rc.1+build.5",
            "1.0.0+001",
            "18446744073709551615.0.0",
        ] {
            assert_eq!(
                Version::parse(s).map(|x| x.as_str().to_string()),
                Some(s.to_string())
            );
        }
        let x = v("1.2.3-rc.1+b.7");
        assert_eq!((x.major, x.minor, x.patch), (1, 2, 3));
        assert_eq!((x.pre.as_str(), x.build.as_str()), ("rc.1", "b.7"));
        let plain = v("4.5.6");
        assert_eq!((plain.pre.as_str(), plain.build.as_str()), ("", ""));
        // The length bound is 64 bytes, inclusive.
        let long = |n: usize| format!("1.0.0+{}", "a".repeat(n));
        assert_eq!(long(58).len(), 64);
        assert!(Version::parse(&long(58)).is_some());
        assert!(Version::parse(&long(59)).is_none());
    }

    #[test]
    fn version_refuses_everything_else() {
        for s in [
            "",
            "1",
            "1.0",
            "1..0",
            "01.0.0",
            "1.00.0",
            "1.0.00",
            "1.0.x",
            "v1.0.0",
            "-1.0.0",
            " 1.0.0",
            "1.0.0 ",
            "1.0.0-",
            "1.0.0-01",
            "1.0.0-a..b",
            "1.0.0-a_b",
            "1.0.0+",
            "1.0.0+a..b",
            "1.0.0+a_b",
            "1.0.0-a+",
            "18446744073709551616.0.0",
            "0.18446744073709551616.0",
            "0.0.18446744073709551616",
            "1.0.0@git:0123456789abcdef0123456789abcdef01234567",
        ] {
            assert_eq!(Version::parse(s), None, "{s:?}");
        }
        // Four numbers are one too many.
        assert_eq!(Version::parse(&["1", "0", "0", "0"].join(".")), None);
    }

    /// Each list is strictly ascending in the semver crate's order.
    #[test]
    fn version_order_is_the_semver_crates() {
        let chains: [&[&str]; 4] = [
            // The semver crate's own example, plus numeric steps.
            &[
                "0.9.9",
                "1.0.0-1",
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0-alpha.beta",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.3",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0",
                "1.0.1",
                "1.0.10",
                "1.1.0",
                "1.10.0",
                "2.0.0",
                "10.0.0",
            ],
            // Build metadata: `0 < 00 < 1 < 01 < 001 < 2 < 02 < 002 < 10`.
            &[
                "1.0.0",
                "1.0.0+0",
                "1.0.0+00",
                "1.0.0+1",
                "1.0.0+01",
                "1.0.0+001",
                "1.0.0+2",
                "1.0.0+02",
                "1.0.0+002",
                "1.0.0+10",
                "1.0.0+a",
                "1.0.0+a.1",
                "1.0.0+a.b",
                "1.0.0+b",
            ],
            // A pre-release sorts before the build metadata is looked at.
            &["1.0.0-a+z", "1.0.0-b+a", "1.0.0+a"],
            &["1.0.0-2", "1.0.0-10", "1.0.0-a", "1.0.0-a.1"],
        ];
        for chain in chains {
            for (i, a) in chain.iter().enumerate() {
                for (j, b) in chain.iter().enumerate() {
                    assert_eq!(v(a).order(&v(b)), i.cmp(&j), "{a} vs {b}");
                }
            }
        }
    }

    #[test]
    fn names_and_notes_have_a_small_alphabet() {
        for ok in ["a", "A1", "serde_json", "aho-corasick", &"a".repeat(64)] {
            assert!(name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "1abc",
            "-a",
            "_a",
            "a.b",
            "a b",
            "a/b",
            "\u{e9}",
            &"a".repeat(65),
        ] {
            assert!(!name_ok(bad), "{bad}");
        }
        for ok in [
            "",
            " ",
            "~",
            "it's (fine); ok: `x` <b> & 100% #1",
            &"n".repeat(500),
        ] {
            assert!(notes_ok(ok), "{ok}");
        }
        for bad in [
            "say \"hi\"",
            "back\\slash",
            "two\nlines",
            "tab\there",
            "cr\r",
            "\u{1f}",
            "\u{7f}",
            "caf\u{e9}",
            &"n".repeat(501),
        ] {
            assert!(!notes_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn show_keeps_harmless_ascii_only() {
        assert_eq!(show("imports"), "imports");
        assert_eq!(show("A z0 ._+-:/=,()[]'"), "A z0 ._+-:/=,()[]'");
        assert_eq!(show("a\"b\\c\nd%e`f<g>h\u{e9}"), "a?b?c?d?e?f?g?h?");
        assert_eq!(show(&"x".repeat(60)), "x".repeat(60));
        assert_eq!(show(&"x".repeat(61)), format!("{}...", "x".repeat(60)));
    }

    #[test]
    fn criteria_are_the_builtin_two_plus_mains() {
        let two: Vec<String> = vec!["safe-to-deploy".into(), "safe-to-run".into()];
        assert_eq!(builtin().into_iter().collect::<Vec<_>>(), two);
        assert_eq!(
            known_criteria("[audits]\n")
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            two
        );
        let own = known_criteria("[criteria.crypto-reviewed]\ndescription = \"x\"\n\n[audits]\n")
            .unwrap();
        assert_eq!(
            own.into_iter().collect::<Vec<_>>(),
            ["crypto-reviewed", "safe-to-deploy", "safe-to-run"]
        );
        assert_eq!(
            known_criteria("criteria = 1\n").unwrap_err(),
            "main's product audits.toml: criteria is not a table"
        );
        assert!(
            known_criteria("[audits\n")
                .unwrap_err()
                .starts_with("main's product audits.toml is not valid TOML (")
        );
    }

    #[test]
    fn base_config_needs_a_version_and_no_exemptions() {
        const HEAD: &str = "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n";
        assert_eq!(check_base_config(HEAD), Ok(()));
        let imports = format!("{HEAD}\n[imports.x]\nurl = \"https://example.invalid/a.toml\"\n");
        assert_eq!(check_base_config(&imports), Ok(()));
        for k in ["exemptions", "unaudited"] {
            let t = format!("{HEAD}\n[[{k}.a]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\n");
            assert_eq!(
                check_base_config(&t).unwrap_err(),
                format!(
                    "main's product config.toml holds a table `{k}`; product exemptions live in the product's own exemptions.toml"
                )
            );
        }
        for t in [
            "",
            "[cargo-vet]\n",
            "[cargo-vet]\nversion = 10\n",
            "cargo-vet = \"0.10\"\n",
        ] {
            assert_eq!(
                check_base_config(t).unwrap_err(),
                "main's product config.toml has no [cargo-vet] version",
                "{t:?}"
            );
        }
        assert!(
            check_base_config("[cargo-vet\n")
                .unwrap_err()
                .starts_with("main's product config.toml is not valid TOML (")
        );
    }

    #[test]
    fn exemptions_parse_and_sort_like_cargo_vet() {
        assert_eq!(parse_exemptions("", &builtin()), Ok(vec![]));
        assert_eq!(parse_exemptions("# nothing yet\n", &builtin()), Ok(vec![]));
        assert_eq!(parse_exemptions("[exemptions]\n", &builtin()), Ok(vec![]));
        assert_eq!(
            parse_exemptions(ONE, &builtin()),
            Ok(vec![ex("cfg-if", "1.0.5", "safe-to-deploy", Some("small"))])
        );
        // Written out of order; an inline table is the same data.
        let text = "[[exemptions.zmij]]\nversion = \"1.0.23\"\ncriteria = \"safe-to-run\"\n\n\
            [[exemptions.syn]]\nversion = \"2.0.10\"\ncriteria = \"safe-to-deploy\"\nnotes = \"\"\n\n\
            [[exemptions.syn]]\nversion = \"1.0.109\"\ncriteria = \"safe-to-deploy\"\n\n\
            [[exemptions.Zeta]]\nversion = \"0.1.0\"\ncriteria = \"safe-to-deploy\"\n";
        let want = vec![
            ex("Zeta", "0.1.0", "safe-to-deploy", None),
            ex("syn", "1.0.109", "safe-to-deploy", None),
            ex("syn", "2.0.10", "safe-to-deploy", Some("")),
            ex("zmij", "1.0.23", "safe-to-run", None),
        ];
        assert_eq!(parse_exemptions(text, &builtin()), Ok(want));
        let inline = "exemptions = { a = [{ version = \"1.0.0\", criteria = \"safe-to-run\" }] }\n";
        assert_eq!(
            parse_exemptions(inline, &builtin()),
            Ok(vec![ex("a", "1.0.0", "safe-to-run", None)])
        );
        // A criteria main defines is known; one it does not define is not.
        let own = known_criteria("[criteria.fuzzed]\ndescription = \"x\"\n").unwrap();
        let fuzzed = ONE.replace("safe-to-deploy", "fuzzed");
        assert_eq!(
            parse_exemptions(&fuzzed, &own),
            Ok(vec![ex("cfg-if", "1.0.5", "fuzzed", Some("small"))])
        );
        assert_eq!(
            shape(&fuzzed),
            "product-vet-shape: exemptions.cfg-if 1.0.5: unknown criteria \"fuzzed\" (known: safe-to-deploy, safe-to-run)"
        );
    }

    #[test]
    fn other_tables_and_keys_are_refused() {
        const ONLY: &str = "is not allowed; the file may hold only [[exemptions.NAME]] tables";
        for (text, key) in [
            (
                "[imports.evil]\nurl = \"https://example.invalid/audits.toml\"\n",
                "imports",
            ),
            (
                "[[audits.cfg-if]]\nwho = \"x\"\ncriteria = \"safe-to-deploy\"\nversion = \"1.0.5\"\n",
                "audits",
            ),
            ("[policy.cfg-if]\ncriteria = \"safe-to-run\"\n", "policy"),
            ("[criteria.anything]\ndescription = \"x\"\n", "criteria"),
            ("[cargo-vet]\nversion = \"0.1\"\n", "cargo-vet"),
            ("default-criteria = \"safe-to-run\"\n", "default-criteria"),
            (
                "[[unaudited.cfg-if]]\nversion = \"1.0.5\"\ncriteria = \"safe-to-deploy\"\n",
                "unaudited",
            ),
            (
                "[[trusted.cfg-if]]\ncriteria = \"safe-to-deploy\"\n",
                "trusted",
            ),
            (
                "[[wildcard-audits.cfg-if]]\ncriteria = \"safe-to-deploy\"\n",
                "wildcard-audits",
            ),
        ] {
            let want = format!("product-vet-shape: top-level key \"{key}\" {ONLY}");
            assert_eq!(shape(text), want);
            // A valid exemption beside it does not make it welcome.
            assert_eq!(shape(&format!("{text}\n{ONE}")), want);
        }
        assert_eq!(
            shape("\"::error::x\\ny\" = 1\n"),
            format!("product-vet-shape: top-level key \"::error::x?y\" {ONLY}")
        );
        assert!(
            shape("[exemptions\n")
                .starts_with("product-vet-shape: the exemptions file is not valid TOML (")
        );
        assert_eq!(
            shape("exemptions = 1\n"),
            "product-vet-shape: \"exemptions\" must be a table of [[exemptions.NAME]] tables"
        );
        assert_eq!(
            shape("[[exemptions]]\nversion = \"1.0.0\"\n"),
            "product-vet-shape: \"exemptions\" must be a table of [[exemptions.NAME]] tables"
        );
    }

    #[test]
    fn entries_are_checked_field_by_field() {
        let tables = "must be written as [[exemptions.a]] tables";
        assert_eq!(
            shape("[exemptions.a]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\n"),
            format!("product-vet-shape: exemptions.a {tables}")
        );
        assert_eq!(
            shape("[exemptions]\na = []\n"),
            format!("product-vet-shape: exemptions.a {tables}")
        );
        assert_eq!(
            shape("[exemptions]\na = [1]\n"),
            format!("product-vet-shape: exemptions.a {tables}")
        );
        assert_eq!(
            shape("[[exemptions.\"a.b\"]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\n"),
            "product-vet-shape: exemption name \"a.b\" is not a crate name (ASCII letters, digits, - and _, a letter first, at most 64)"
        );
        for key in ["suggest", "who", "url", "Version"] {
            let t = format!("{ONE}{key} = false\n");
            assert_eq!(
                shape(&t),
                format!(
                    "product-vet-shape: exemptions.cfg-if: key \"{key}\" is not allowed (only version, criteria, notes)"
                )
            );
        }
        for t in [
            "[[exemptions.a]]\ncriteria = \"safe-to-run\"\n",
            "[[exemptions.a]]\nversion = 1\ncriteria = \"safe-to-run\"\n",
        ] {
            assert_eq!(
                shape(t),
                "product-vet-shape: exemptions.a: version must be a string"
            );
        }
        assert_eq!(
            shape("[[exemptions.a]]\nversion = \"1.0\"\ncriteria = \"safe-to-run\"\n"),
            "product-vet-shape: exemptions.a: version \"1.0\" is not a full version (MAJOR.MINOR.PATCH, optional -pre and +build, no git revision)"
        );
        for t in [
            "[[exemptions.a]]\nversion = \"1.0.0\"\n",
            "[[exemptions.a]]\nversion = \"1.0.0\"\ncriteria = [\"safe-to-run\", \"safe-to-deploy\"]\n",
        ] {
            assert_eq!(
                shape(t),
                "product-vet-shape: exemptions.a 1.0.0: criteria must be one string"
            );
        }
        assert_eq!(
            shape("[[exemptions.a]]\nversion = \"1.0.0\"\ncriteria = \"Safe-To-Run\"\n"),
            "product-vet-shape: exemptions.a 1.0.0: unknown criteria \"Safe-To-Run\" (known: safe-to-deploy, safe-to-run)"
        );
        assert_eq!(
            shape("[[exemptions.a]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\nnotes = 7\n"),
            "product-vet-shape: exemptions.a 1.0.0: notes must be a string"
        );
        assert_eq!(
            shape(
                "[[exemptions.a]]\nversion = \"1.0.0\"\ncriteria = \"safe-to-run\"\nnotes = \"a\\nb\"\n"
            ),
            "product-vet-shape: exemptions.a 1.0.0: notes may hold only printable ASCII on one line, without double quotes or backslashes, at most 500 characters"
        );
    }

    #[test]
    fn duplicates_and_floods_are_refused() {
        let twice = format!("{ONE}\n{ONE}");
        assert_eq!(
            shape(&twice),
            "product-vet-shape: exemptions.cfg-if 1.0.5 is listed twice"
        );
        // Same version under another criteria or note is still the same entry.
        let other = ONE
            .replace("safe-to-deploy", "safe-to-run")
            .replace("small", "x");
        assert_eq!(
            shape(&format!("{other}\n{ONE}")),
            "product-vet-shape: exemptions.cfg-if 1.0.5 is listed twice"
        );
        // Another version, or the same version of another crate, is not.
        let next = ONE.replace("1.0.5", "1.0.6");
        assert_eq!(
            parse_exemptions(&format!("{ONE}\n{next}"), &builtin())
                .unwrap()
                .len(),
            2
        );
        let sibling = ONE.replace("cfg-if", "cfg-iff");
        assert_eq!(
            parse_exemptions(&format!("{ONE}\n{sibling}"), &builtin())
                .unwrap()
                .len(),
            2
        );
        let many = |n: usize| {
            (0..n)
                .map(|i| {
                    format!("[[exemptions.a]]\nversion = \"0.0.{i}\"\ncriteria = \"safe-to-run\"\n")
                })
                .collect::<String>()
        };
        assert_eq!(
            parse_exemptions(&many(MAX_ENTRIES), &builtin())
                .unwrap()
                .len(),
            1000
        );
        assert_eq!(
            shape(&many(MAX_ENTRIES + 1)),
            "product-vet-shape: more than 1000 exemptions"
        );
    }

    #[test]
    fn the_store_is_written_in_cargo_vets_layout() {
        let list = [
            ex("cfg-if", "1.0.5", "safe-to-deploy", Some("it's small")),
            ex("toml", "1.2.3+spec-1.1.0", "safe-to-run", None),
        ];
        let tables = "\n[[exemptions.cfg-if]]\nversion = \"1.0.5\"\ncriteria = \"safe-to-deploy\"\nnotes = \"it's small\"\n\n[[exemptions.toml]]\nversion = \"1.2.3+spec-1.1.0\"\ncriteria = \"safe-to-run\"\n";
        assert_eq!(render_exemptions(&list), tables);
        assert_eq!(render_exemptions(&[]), "");
        let base = "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n";
        assert_eq!(store_config(base, &[]), base);
        assert_eq!(store_config(base, &list), format!("{base}{tables}"));
        // Trailing blank lines of main's file do not pile up.
        assert_eq!(
            store_config(&format!("{base}\n\n"), &list),
            format!("{base}{tables}")
        );
    }

    /// The gate's own store passes `cargo vet --locked` on main. Its
    /// exemptions, read by this module and written out again after its head,
    /// are the same bytes: the layout here is cargo-vet's.
    #[test]
    fn the_gates_own_store_is_rendered_byte_for_byte() {
        let gate = repo("supply-chain/config.toml");
        let at = gate
            .find("\n[[exemptions.")
            .expect("the gate store has exemptions");
        let (head, tables) = gate.split_at(at + 1);
        let list = parse_exemptions(tables, &builtin()).unwrap();
        assert!(list.len() >= 50, "{}", list.len());
        assert_eq!(store_config(head, &list), gate);
    }

    /// Main's product policy as checked in: a store with no imports and no
    /// exemptions of its own (design note S5), in cargo-vet's layout.
    #[test]
    fn the_checked_in_product_base_has_no_imports() {
        let config = repo("locks/product/vet/config.toml");
        assert_eq!(
            config,
            "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n"
        );
        assert_eq!(check_base_config(&config), Ok(()));
        assert_eq!(
            repo("locks/product/vet/audits.toml"),
            "\n# cargo-vet audits file\n\n[audits]\n"
        );
        assert_eq!(
            repo("locks/product/vet/imports.lock"),
            "\n# cargo-vet imports lock\n"
        );
        assert_eq!(
            known_criteria(&repo("locks/product/vet/audits.toml")).unwrap(),
            builtin()
        );
    }

    #[test]
    fn summary_text_is_escaped() {
        assert_eq!(
            escape("plain text, (ok): 1+1=2 'q' #x ~"),
            "plain text, (ok): 1+1=2 'q' #x ~"
        );
        assert_eq!(
            escape("<img src=x> & `code` ``` </details>"),
            "&lt;img src=x&gt; &amp; &#96;code&#96; &#96;&#96;&#96; &lt;/details&gt;"
        );
        assert_eq!(
            escape("a\nb\tc\u{1b}[31m\u{7f}\u{e9}\u{202e}"),
            "a?b?c?[31m???"
        );
        assert_eq!(escape(" "), " ");
    }

    #[test]
    fn summary_counts_and_fences_every_exemption() {
        assert_eq!(
            summary(&[]),
            "### RECTIFIER: product dependencies exempt from review: 0\n\nThe product workspace exempts no dependency from review.\n"
        );
        let list = [
            ex(
                "cfg-if",
                "1.0.5",
                "safe-to-deploy",
                Some("```\n::error::x </pre><b>"),
            ),
            ex("toml", "1.2.3+spec-1.1.0", "safe-to-run", None),
            ex("zmij", "1.0.23", "safe-to-run", Some("")),
        ];
        assert_eq!(
            summary(&list),
            "### RECTIFIER: product dependencies exempt from review: 3\n\n\
             Nobody has reviewed these crates.io dependencies of the product workspace (D-148). The lines below are the pull request's own text, shown as data.\n\n\
             ```text\n\
             cfg-if 1.0.5 (safe-to-deploy): &#96;&#96;&#96;?::error::x &lt;/pre&gt;&lt;b&gt;\n\
             toml 1.2.3+spec-1.1.0 (safe-to-run)\n\
             zmij 1.0.23 (safe-to-run)\n\
             ```\n"
        );
        // Whatever the notes say, the fence opens once and closes once.
        assert_eq!(summary(&list).matches("```").count(), 2);
    }

    #[test]
    fn log_block_stops_workflow_commands() {
        let t = "0123456789abcdef".repeat(4);
        assert_eq!(
            log_block(&t, "a\n::error::b\n"),
            Ok(format!("::stop-commands::{t}\na\n::error::b\n::{t}::\n"))
        );
        // A body without a final newline still gets the end marker on its own line.
        assert_eq!(
            log_block(&t, "a"),
            Ok(format!("::stop-commands::{t}\na\n::{t}::\n"))
        );
        assert_eq!(
            log_block(&t, &format!("x\n::{t}::\n::error::y\n")).unwrap_err(),
            "the stop-commands token occurs in the text it guards"
        );
        let bad = "the stop-commands token must be 64 lowercase hex characters";
        for token in [
            "",
            "pause",
            &t[..63],
            &format!("{t}0"),
            &t.to_uppercase(),
            &format!("{}g", &t[..63]),
            &format!("{}:", &t[..63]),
        ] {
            assert_eq!(log_block(token, "a\n").unwrap_err(), bad, "{token:?}");
        }
    }

    #[test]
    fn random_token_is_fresh_hex() {
        let (a, b) = (random_token().unwrap(), random_token().unwrap());
        assert_ne!(a, b);
        for t in [&a, &b] {
            assert_eq!(
                log_block(t, "x\n"),
                Ok(format!("::stop-commands::{t}\nx\n::{t}::\n"))
            );
        }
    }

    fn put(dir: &Path, rel: &str, text: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn files_are_read_only_when_regular_and_small() {
        let d = tempdir("vet-store-read");
        put(&d, "f", "abc");
        assert_eq!(read_regular(&d.join("f"), 3), Ok("abc".into()));
        assert_eq!(
            read_regular(&d.join("f"), 2).unwrap_err(),
            "larger than 2 bytes"
        );
        assert_eq!(read_regular(&d, 100).unwrap_err(), "not a regular file");
        std::os::unix::fs::symlink(d.join("f"), d.join("link")).unwrap();
        assert_eq!(
            read_regular(&d.join("link"), 100).unwrap_err(),
            "not a regular file"
        );
        assert!(
            read_regular(&d.join("none"), 100)
                .unwrap_err()
                .starts_with("cannot read (")
        );
        std::fs::write(d.join("bin"), [0xff, 0xfe]).unwrap();
        assert!(
            read_regular(&d.join("bin"), 100)
                .unwrap_err()
                .starts_with("cannot read (")
        );
    }

    #[test]
    fn exemptions_file_may_be_absent_but_never_a_link() {
        let d = tempdir("vet-store-exemptions");
        assert_eq!(read_exemptions(&d), Ok(String::new()));
        std::fs::create_dir(d.join("supply-chain")).unwrap();
        assert_eq!(read_exemptions(&d), Ok(String::new()));
        put(&d, "supply-chain/exemptions.toml", ONE);
        assert_eq!(read_exemptions(&d), Ok(ONE.to_string()));

        // A symlinked file (to a valid list elsewhere) is refused.
        let l = tempdir("vet-store-exemptions-link");
        put(&l, "real.toml", ONE);
        std::fs::create_dir(l.join("supply-chain")).unwrap();
        std::os::unix::fs::symlink(l.join("real.toml"), l.join("supply-chain/exemptions.toml"))
            .unwrap();
        assert_eq!(
            read_exemptions(&l).unwrap_err(),
            "product-vet-shape: the exemptions file: not a regular file"
        );
        // So is a symlinked or non-directory `supply-chain`.
        let s = tempdir("vet-store-exemptions-dirlink");
        std::os::unix::fs::symlink(d.join("supply-chain"), s.join("supply-chain")).unwrap();
        assert_eq!(
            read_exemptions(&s).unwrap_err(),
            "product-vet-shape: the product's supply-chain is not a directory"
        );
        let f = tempdir("vet-store-exemptions-file");
        put(&f, "supply-chain", "x");
        assert_eq!(
            read_exemptions(&f).unwrap_err(),
            "product-vet-shape: the product's supply-chain is not a directory"
        );
        // Nothing else may sit in the directory: a file, a directory or a link,
        // with or without the list beside it. The first name in byte order is shown.
        let only = |d: &Path, name: &str| {
            assert_eq!(
                read_exemptions(d).unwrap_err(),
                format!(
                    "product-vet-shape: the product's supply-chain may hold only exemptions.toml, not \"{name}\""
                )
            );
        };
        let x = tempdir("vet-store-exemptions-extra");
        put(&x, "supply-chain/exemptions.toml", ONE);
        put(
            &x,
            "supply-chain/config.toml",
            "[imports.x]\nurl = \"https://example.invalid/a\"\n",
        );
        only(&x, "config.toml");
        put(&x, "supply-chain/audits.toml", "");
        only(&x, "audits.toml");
        let y = tempdir("vet-store-exemptions-extra-dir");
        std::fs::create_dir_all(y.join("supply-chain/exemptions.toml.d")).unwrap();
        only(&y, "exemptions.toml.d");
        let z = tempdir("vet-store-exemptions-extra-link");
        std::fs::create_dir(z.join("supply-chain")).unwrap();
        std::os::unix::fs::symlink(
            d.join("supply-chain/exemptions.toml"),
            z.join("supply-chain/Exemptions.toml"),
        )
        .unwrap();
        only(&z, "Exemptions.toml");
        // Too large.
        let big = tempdir("vet-store-exemptions-big");
        put(&big, "supply-chain/exemptions.toml", &"#".repeat(262_145));
        assert_eq!(
            read_exemptions(&big).unwrap_err(),
            "product-vet-shape: the exemptions file: larger than 262144 bytes"
        );
        put(&big, "supply-chain/exemptions.toml", &"#".repeat(262_144));
        assert_eq!(read_exemptions(&big).map(|t| t.len()), Ok(262_144));
    }

    #[test]
    fn layout_needs_manifest_and_lockfile() {
        let d = tempdir("vet-store-layout");
        let p = d.join("flynnos");
        assert_eq!(
            check_layout(&p).unwrap_err(),
            "the product root is not a directory in the target"
        );
        std::fs::create_dir(&p).unwrap();
        let none = |f: &str| {
            format!(
                "the product workspace has no {f} (a regular file); its dependencies cannot be checked"
            )
        };
        assert_eq!(check_layout(&p).unwrap_err(), none("Cargo.toml"));
        put(&p, "Cargo.toml", "[workspace]\n");
        assert_eq!(check_layout(&p).unwrap_err(), none("Cargo.lock"));
        put(&p, "Cargo.lock", "version = 4\n");
        assert_eq!(check_layout(&p), Ok(()));
        // A symlink in place of the lockfile, the manifest or the root is not enough.
        std::fs::remove_file(p.join("Cargo.lock")).unwrap();
        std::os::unix::fs::symlink(p.join("Cargo.toml"), p.join("Cargo.lock")).unwrap();
        assert_eq!(check_layout(&p).unwrap_err(), none("Cargo.lock"));
        let q = d.join("q");
        std::fs::create_dir(&q).unwrap();
        put(&q, "Cargo.lock", "version = 4\n");
        std::os::unix::fs::symlink(p.join("Cargo.toml"), q.join("Cargo.toml")).unwrap();
        assert_eq!(check_layout(&q).unwrap_err(), none("Cargo.toml"));
        std::os::unix::fs::symlink(&q, d.join("linked")).unwrap();
        assert_eq!(
            check_layout(&d.join("linked")).unwrap_err(),
            "the product root is not a directory in the target"
        );
    }

    const TOKEN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const HEAD: &str = "\n# cargo-vet config file\n\n[cargo-vet]\nversion = \"0.10\"\n";
    const AUDITS_TEXT: &str = "\n# cargo-vet audits file\n\n[audits]\n";
    const IMPORTS_TEXT: &str = "\n# cargo-vet imports lock\n";

    const REG: &str = "registry+https://github.com/rust-lang/crates.io-index";
    /// A product lockfile: cfg-if from crates.io, one git package, one member.
    const LOCK: &str = "version = 4\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.5\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"00\"\n\n[[package]]\nname = \"from-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/x?rev=1#1\"\n\n[[package]]\nname = \"member\"\nversion = \"0.0.0\"\ndependencies = [\n \"cfg-if\",\n]\n";

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn lock_packages_are_the_crates_io_ones_only() {
        assert_eq!(lock_packages(LOCK), Ok(set(&["cfg-if"])));
        assert_eq!(lock_packages("version = 4\n"), Ok(set(&[])));
        // Another registry, or a look-alike of the crates.io source, does not count.
        for source in [
            "registry+https://example.invalid/index",
            "sparse+https://index.crates.io/",
            "registry+https://github.com/rust-lang/crates.io-index/",
            "git+https://github.com/rust-lang/crates.io-index",
        ] {
            let t =
                format!("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n");
            assert_eq!(lock_packages(&t), Ok(set(&[])), "{source}");
        }
        let two = format!(
            "[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"{REG}\"\n\n[[package]]\nname = \"a\"\nversion = \"2.0.0\"\nsource = \"{REG}\"\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{REG}\"\n"
        );
        assert_eq!(lock_packages(&two), Ok(set(&["a", "b"])));
        assert!(
            lock_packages("[[package\n")
                .unwrap_err()
                .starts_with("product-vet-shape: the product's Cargo.lock is not valid TOML (")
        );
        assert_eq!(
            lock_packages("package = 1\n").unwrap_err(),
            "product-vet-shape: the product's Cargo.lock: package is not a list"
        );
        for t in [
            "[[package]]\nversion = \"1.0.0\"\n",
            "[[package]]\nname = 1\n",
            "package = [1]\n",
        ] {
            assert_eq!(
                lock_packages(t).unwrap_err(),
                "product-vet-shape: the product's Cargo.lock: a package without a name",
                "{t}"
            );
        }
    }

    #[test]
    fn exemption_names_are_bound_to_locked_crates_io_packages() {
        let locked = set(&["cfg-if", "serde_json", "Inflector"]);
        let e = |n: &str, v: &str| ex(n, v, "safe-to-deploy", None);
        assert_eq!(bind_names(&[], &locked), Ok(()));
        assert_eq!(bind_names(&[], &set(&[])), Ok(()));
        // Exact names pass, any version, several versions of one name too.
        assert_eq!(
            bind_names(
                &[
                    e("Inflector", "0.11.4"),
                    e("cfg-if", "0.1.10"),
                    e("cfg-if", "1.0.5"),
                    e("serde_json", "1.0.0")
                ],
                &locked
            ),
            Ok(())
        );
        // Not a dependency at all (or only a git or path one).
        assert_eq!(
            bind_names(&[e("cfg-if", "1.0.5"), e("left-pad", "1.0.0")], &locked).unwrap_err(),
            "product-vet-shape: exemptions.left-pad is not a crates.io package in the product's Cargo.lock"
        );
        assert_eq!(
            bind_names(&[e("cfg-if", "1.0.5")], &set(&[])).unwrap_err(),
            "product-vet-shape: exemptions.cfg-if is not a crates.io package in the product's Cargo.lock"
        );
        // Another case, or `_` for `-`: cargo-vet would not match it.
        for (wrong, right) in [
            ("Cfg-If", "cfg-if"),
            ("cfg_if", "cfg-if"),
            ("serde-json", "serde_json"),
            ("inflector", "Inflector"),
        ] {
            assert_eq!(
                bind_names(&[e(wrong, "1.0.0")], &locked).unwrap_err(),
                format!(
                    "product-vet-shape: exemptions.{wrong} is not a package name; the product's Cargo.lock spells it {right}"
                )
            );
        }
        // Two spellings of one crates.io name, even if a lockfile held both.
        let both = set(&["cfg-if", "cfg_if", "other"]);
        assert_eq!(
            bind_names(
                &[
                    e("cfg-if", "1.0.5"),
                    e("cfg_if", "1.0.5"),
                    e("other", "1.0.0")
                ],
                &both
            )
            .unwrap_err(),
            "product-vet-shape: exemptions.cfg-if and exemptions.cfg_if are the same crates.io name"
        );
        let cased = set(&["Other", "aa", "other"]);
        assert_eq!(
            bind_names(
                &[e("Other", "1.0.0"), e("aa", "1.0.0"), e("other", "1.0.0")],
                &cased
            )
            .unwrap_err(),
            "product-vet-shape: exemptions.Other and exemptions.other are the same crates.io name"
        );
        assert_eq!(
            bind_names(&[e("aa", "1.0.0"), e("other", "1.0.0")], &cased),
            Ok(())
        );
        assert_eq!(fold("Serde_JSON-x"), "serde-json-x");
    }

    /// A work directory with main's base and a product tree in the target.
    fn world(tag: &str, exemptions: Option<&str>) -> std::path::PathBuf {
        let d = tempdir(tag);
        put(&d, "base/config.toml", HEAD);
        put(&d, "base/audits.toml", AUDITS_TEXT);
        put(&d, "base/imports.lock", IMPORTS_TEXT);
        put(&d, "src/flynnos/Cargo.toml", "[workspace]\n");
        put(&d, "src/flynnos/Cargo.lock", LOCK);
        if let Some(t) = exemptions {
            put(&d, "src/flynnos/supply-chain/exemptions.toml", t);
        }
        d
    }

    fn go(d: &Path, root: &str) -> Result<String, String> {
        run(
            &Opts {
                base: &d.join("base"),
                src: &d.join("src"),
                product_root: root,
                out: &d.join("store"),
                summary: &d.join("summary.md"),
            },
            TOKEN,
        )
    }

    fn file(d: &Path, rel: &str) -> String {
        std::fs::read_to_string(d.join(rel)).unwrap()
    }

    #[test]
    fn run_builds_the_store_from_mains_base_and_the_prs_list() {
        let d = world("vet-store-run", Some(ONE));
        let text = "### RECTIFIER: product dependencies exempt from review: 1\n\n\
            Nobody has reviewed these crates.io dependencies of the product workspace (D-148). The lines below are the pull request's own text, shown as data.\n\n\
            ```text\ncfg-if 1.0.5 (safe-to-deploy): small\n```\n";
        assert_eq!(
            go(&d, "flynnos"),
            Ok(format!("::stop-commands::{TOKEN}\n{text}::{TOKEN}::\n"))
        );
        assert_eq!(
            file(&d, "store/config.toml"),
            format!(
                "{HEAD}\n[[exemptions.cfg-if]]\nversion = \"1.0.5\"\ncriteria = \"safe-to-deploy\"\nnotes = \"small\"\n"
            )
        );
        assert_eq!(file(&d, "store/audits.toml"), AUDITS_TEXT);
        assert_eq!(file(&d, "store/imports.lock"), IMPORTS_TEXT);
        assert_eq!(file(&d, "summary.md"), text);
        let mut names: Vec<_> = std::fs::read_dir(d.join("store"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["audits.toml", "config.toml", "imports.lock"]);
        // The store is made once: a directory already there is not reused.
        assert!(
            go(&d, "flynnos")
                .unwrap_err()
                .starts_with("cannot create the store directory: ")
        );
    }

    #[test]
    fn run_without_exemptions_is_mains_store_unchanged() {
        let d = world("vet-store-run-none", None);
        let log = go(&d, "flynnos").unwrap();
        assert!(log.contains("exempt from review: 0\n"), "{log}");
        assert_eq!(file(&d, "store/config.toml"), HEAD);
        // Main's audits and imports lock are copied as they are, own criteria included.
        let c = world(
            "vet-store-run-criteria",
            Some(&ONE.replace("safe-to-deploy", "fuzzed")),
        );
        let audits =
            "\n# cargo-vet audits file\n\n[criteria.fuzzed]\ndescription = \"x\"\n\n[audits]\n";
        put(&c, "base/audits.toml", audits);
        assert!(go(&c, "flynnos").is_ok());
        assert_eq!(file(&c, "store/audits.toml"), audits);
        assert!(
            file(&c, "store/config.toml").ends_with("criteria = \"fuzzed\"\nnotes = \"small\"\n")
        );
    }

    #[test]
    fn run_refuses_and_writes_nothing() {
        let nothing = |d: &Path| {
            assert!(!d.join("store").exists());
            assert!(!d.join("summary.md").exists());
        };
        // The PR's file tries to add an import.
        let d = world(
            "vet-store-run-imports",
            Some(&format!(
                "{ONE}\n[imports.evil]\nurl = \"https://example.invalid/a.toml\"\n"
            )),
        );
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "product-vet-shape: top-level key \"imports\" is not allowed; the file may hold only [[exemptions.NAME]] tables"
        );
        nothing(&d);
        // An exemption for something the product does not lock from crates.io.
        let d = world(
            "vet-store-run-unbound",
            Some(&ONE.replace("cfg-if", "from-git")),
        );
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "product-vet-shape: exemptions.from-git is not a crates.io package in the product's Cargo.lock"
        );
        nothing(&d);
        let d = world(
            "vet-store-run-cased",
            Some(&ONE.replace("cfg-if", "Cfg_If")),
        );
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "product-vet-shape: exemptions.Cfg_If is not a package name; the product's Cargo.lock spells it cfg-if"
        );
        nothing(&d);
        // A second file beside the list.
        let d = world("vet-store-run-extra", Some(ONE));
        put(&d, "src/flynnos/supply-chain/imports.lock", "");
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "product-vet-shape: the product's supply-chain may hold only exemptions.toml, not \"imports.lock\""
        );
        nothing(&d);
        // A lockfile that is not TOML.
        let d = world("vet-store-run-badlock", Some(ONE));
        put(&d, "src/flynnos/Cargo.lock", "[[package\n");
        assert!(
            go(&d, "flynnos")
                .unwrap_err()
                .starts_with("product-vet-shape: the product's Cargo.lock is not valid TOML (")
        );
        nothing(&d);
        // The caller's product root is not this build's.
        let d = world("vet-store-run-root", Some(ONE));
        assert_eq!(
            go(&d, "product").unwrap_err(),
            "--product-root is \"product\", but this judge's product root is \"flynnos\""
        );
        nothing(&d);
        // No lockfile in the product workspace.
        let d = world("vet-store-run-lock", Some(ONE));
        std::fs::remove_file(d.join("src/flynnos/Cargo.lock")).unwrap();
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "the product workspace has no Cargo.lock (a regular file); its dependencies cannot be checked"
        );
        nothing(&d);
        // Main's base is incomplete, or holds exemptions of its own.
        for f in ["config.toml", "audits.toml", "imports.lock"] {
            let d = world("vet-store-run-base", Some(ONE));
            std::fs::remove_file(d.join("base").join(f)).unwrap();
            let e = go(&d, "flynnos").unwrap_err();
            assert!(
                e.starts_with(&format!("main's product {f}: cannot read (")),
                "{e}"
            );
            nothing(&d);
        }
        let d = world("vet-store-run-base-ex", Some(ONE));
        put(&d, "base/config.toml", &format!("{HEAD}\n{ONE}"));
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "main's product config.toml holds a table `exemptions`; product exemptions live in the product's own exemptions.toml"
        );
        nothing(&d);
        let d = world("vet-store-run-base-audits", Some(ONE));
        put(&d, "base/audits.toml", "criteria = 1\n");
        assert_eq!(
            go(&d, "flynnos").unwrap_err(),
            "main's product audits.toml: criteria is not a table"
        );
        nothing(&d);
    }
}

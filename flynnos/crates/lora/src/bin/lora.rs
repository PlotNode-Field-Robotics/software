//! `lora run`: the command-line face of the library. Files only; no network.
//!
//! ```text
//! lora run --source-dir DIR --ideas FILE --dispositions FILE \
//!          --state FILE --key-file FILE --out FILE
//! ```
//!
//! Reads every `*.md` file in DIR, checks it against the state file (absent
//! means a first run), writes the new state and the unsigned certificate body,
//! and prints ids and counts. Exit 0 when clean, 1 when quotes are wrong or
//! utterances are undisposed, 2 on a refusal or a usage error. Signing goes
//! through the library's `Signer` once a real key store exists.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use lora::keys::{FileKeyStore, KeyStore};
use lora::pipeline;
use lora::segment::SourceFile;
use lora::state::State;
use lora::Error;

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path)
        .map_err(|e| Error::Io(format!("read {}: {}", path.display(), e.kind())))
}

fn load_sources(dir: &Path) -> Result<Vec<SourceFile>, Error> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| Error::Io(format!("read dir {}: {}", dir.display(), e.kind())))?;
    let mut files = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| Error::Io(format!("dir entry: {}", e.kind())))?
            .path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .ok_or_else(|| Error::Io(format!("file name is not UTF-8 in {}", dir.display())))?;
        if name.ends_with(".md") && path.is_file() {
            files.push(SourceFile {
                name,
                content: read(&path)?,
            });
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

/// Write through a temporary file in the same directory, then rename, so a
/// crash never leaves half a file.
fn write_atomic(path: &Path, text: &str) -> Result<(), Error> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, text)
        .map_err(|e| Error::Io(format!("write {}: {}", tmp.display(), e.kind())))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| Error::Io(format!("rename to {}: {}", path.display(), e.kind())))
}

fn execute(opts: &BTreeMap<String, String>) -> Result<bool, Error> {
    let get = |k: &str| {
        opts.get(k)
            .map(Path::new)
            .ok_or_else(|| Error::BadInput(format!("missing --{k}")))
    };
    let key = FileKeyStore {
        path: get("key-file")?.to_path_buf(),
    }
    .utterance_key()?;
    let state_path = get("state")?;
    let old = if state_path.exists() {
        State::decode(&key, &read(state_path)?)?
    } else {
        State::default()
    };
    let sources = load_sources(get("source-dir")?)?;
    let outcome = pipeline::run(
        &key,
        &old,
        &sources,
        &read(get("ideas")?)?,
        &read(get("dispositions")?)?,
    )?;
    // Certificate first, then state: a crash between them leaves the old
    // state, so the next run redoes the work instead of skipping it.
    write_atomic(get("out")?, &outcome.certificate.encode()?)?;
    write_atomic(state_path, &outcome.state.encode(&key))?;
    print!("{}", outcome.report());
    Ok(outcome.clean())
}

const FLAGS: [&str; 6] = [
    "source-dir",
    "ideas",
    "dispositions",
    "state",
    "key-file",
    "out",
];

fn parse_args(args: &[String]) -> Option<BTreeMap<String, String>> {
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("run") {
        return None;
    }
    let mut opts = BTreeMap::new();
    while let Some(flag) = it.next() {
        let name = flag.strip_prefix("--").filter(|n| FLAGS.contains(n))?;
        if opts.insert(name.to_string(), it.next()?.clone()).is_some() {
            return None;
        }
    }
    Some(opts)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(opts) = parse_args(&args) else {
        eprintln!("usage: lora run --source-dir DIR --ideas FILE --dispositions FILE --state FILE --key-file FILE --out FILE");
        return ExitCode::from(2);
    };
    match execute(&opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("lora: {e}");
            ExitCode::from(2)
        }
    }
}

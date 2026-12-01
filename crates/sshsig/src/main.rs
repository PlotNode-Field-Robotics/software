use sshsig::{PublicKey, SshSig};
use std::process::ExitCode;

const USAGE: &str = "usage:\n  sshsig inspect <sig>\n  sshsig verify --pubkey <pub> --msg <file> <sig> [--require-uv] [--require-up]";

fn run(args: &[String]) -> Result<(), String> {
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    match args.first().map(String::as_str) {
        Some("inspect") if args.len() == 2 => {
            let text = String::from_utf8(read(&args[1])?).map_err(|_| "signature is not text")?;
            let sig = SshSig::from_armored(&text).map_err(|e| e.to_string())?;
            println!("key_type:    {}", sig.public_key.alg);
            println!("fingerprint: {}", sig.public_key.fingerprint());
            println!("namespace:   {}", sig.namespace);
            println!("hash:        {}", sig.hash_alg);
            match (sig.flags, sig.counter) {
                (Some(f), Some(c)) => {
                    println!("flags:       0x{f:02x}");
                    println!("UP (0x01):   {}", sig.user_present() == Some(true));
                    println!("UV (0x04):   {}", sig.user_verified() == Some(true));
                    println!("counter:     {c}");
                }
                _ => println!("flags:       none (plain ecdsa signature, no UP/UV info)"),
            }
            Ok(())
        }
        Some("verify") => {
            let (mut pubkey, mut msg, mut sigp) = (None, None, None);
            let (mut uv, mut up) = (false, false);
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--pubkey" => pubkey = it.next().cloned(),
                    "--msg" => msg = it.next().cloned(),
                    "--require-uv" => uv = true,
                    "--require-up" => up = true,
                    s if !s.starts_with("--") && sigp.is_none() => sigp = Some(s.to_string()),
                    _ => return Err(USAGE.into()),
                }
            }
            let (Some(pubkey), Some(msg), Some(sigp)) = (pubkey, msg, sigp) else {
                return Err(USAGE.into());
            };
            let key = PublicKey::from_openssh(
                &String::from_utf8(read(&pubkey)?).map_err(|_| "pubkey is not text")?,
            )
            .map_err(|e| e.to_string())?;
            let sig = SshSig::from_armored(
                &String::from_utf8(read(&sigp)?).map_err(|_| "signature is not text")?,
            )
            .map_err(|e| e.to_string())?;
            sig.verify_with_policy(&key, &read(&msg)?, uv, up)
                .map_err(|e| e.to_string())?;
            println!("OK");
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

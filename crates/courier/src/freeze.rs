//! The freeze (C-1, C-4) and the alert hook.
//!
//! A freeze is a file, `FROZEN`, in the courier's private folder. While it
//! exists every run stops before it reads the inbox. Only a human clears it
//! (after checking why: the reason lines in the file, and `alerts.log`). The
//! courier freezes when:
//! - a request in the batch hits the private identifier list (a second try
//!   would turn the blocked report into a membership oracle). The freeze
//!   line names no request; the courier-owned copies of the whole batch and
//!   the findings go to `held/<UTC>/` for Joshua (N-1, N-8);
//! - `published.log` or its anchor could not be written after something was
//!   published, or GitHub's newest anchor does not match the log.
//!
//! Reasons and alerts are fixed phrases plus request ids, never request or
//! list content.
//!
//! [`alert`] is the one place an alert leaves the courier. Today it appends
//! to `alerts.log` and prints (both courier-private); ntfy plugs in here
//! later (D-089). Nothing is written where the agents can read it.
//!
//! A freeze that cannot be written stops the run with an error (N-7): the
//! courier never carries on as if it were not frozen.

use crate::layout::{Layout, check_private_if_present};
use crate::util::{clean, utc_rfc3339};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

/// Ok if not frozen; else the error that stops the run.
pub fn check(layout: &Layout, uid: u32) -> Result<(), String> {
    let p = layout.frozen();
    if fs::symlink_metadata(&p).is_err() {
        return Ok(());
    }
    check_private_if_present(&p, uid, "freeze file")?;
    Err(format!(
        "the courier is FROZEN: {} exists. A human must read it and alerts.log, deal with the cause, then delete it",
        p.display()
    ))
}

fn append_private(p: &std::path::Path, line: &str) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(crate::layout::O_NOFOLLOW)
        .open(p)
        .map_err(|e| format!("cannot open {}: {e}", p.display()))?;
    f.write_all(line.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", p.display()))
}

/// Freeze the courier: add a reason line to `FROZEN` (creating it 0600).
pub fn freeze(layout: &Layout, now: u64, reason: &str) -> Result<(), String> {
    append_private(
        &layout.frozen(),
        &format!("{} {}\n", utc_rfc3339(now), clean(reason, 300)),
    )
}

/// The alert hook: one line to `alerts.log` (0600) and to `out`. A failure
/// to record it is printed too; it never hides the alert.
pub fn alert(layout: &Layout, now: u64, msg: &str, out: &mut dyn Write) {
    let msg = clean(msg, 300);
    // D-089: send `msg` to ntfy here.
    let _ = writeln!(out, "ALERT: {msg}");
    if let Err(e) = append_private(&layout.alerts(), &format!("{} {msg}\n", utc_rfc3339(now))) {
        let _ = writeln!(out, "ALERT: and the alert could not be recorded: {e}");
    }
}

/// Freeze and alert together. Err when the freeze file could not be
/// written: the caller must stop the run (N-7).
pub fn freeze_and_alert(
    layout: &Layout,
    now: u64,
    reason: &str,
    out: &mut dyn Write,
) -> Result<(), String> {
    match freeze(layout, now, reason) {
        Ok(()) => {
            alert(layout, now, &format!("courier frozen: {reason}"), out);
            Ok(())
        }
        Err(e) => {
            alert(
                layout,
                now,
                &format!("courier must freeze ({reason}) but cannot: {e}"),
                out,
            );
            Err(format!("cannot write the freeze file: {e}; stopping"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn freeze_alert_and_check() {
        let home = std::env::temp_dir().join(format!("courier-freeze-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let l = Layout::under_home(&home);
        l.ensure().unwrap();
        let uid = crate::layout::current_uid(&l.root).unwrap();
        assert!(check(&l, uid).is_ok());
        let mut out = Vec::new();
        freeze_and_alert(&l, 0, "a reason\u{200b}here", &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(out, "ALERT: courier frozen: a reason?here\n");
        assert_eq!(
            fs::read_to_string(l.frozen()).unwrap(),
            "1970-01-01T00:00:00Z a reason?here\n"
        );
        assert_eq!(
            fs::read_to_string(l.alerts()).unwrap(),
            "1970-01-01T00:00:00Z courier frozen: a reason?here\n"
        );
        for p in [l.frozen(), l.alerts()] {
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let e = check(&l, uid).unwrap_err();
        assert!(e.contains("FROZEN") && e.contains("delete it"), "{e}");
        freeze(&l, 60, "second").unwrap();
        assert_eq!(fs::read_to_string(l.frozen()).unwrap().lines().count(), 2);
        // A freeze file someone else can read is still a freeze, and an error.
        fs::set_permissions(l.frozen(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check(&l, uid).unwrap_err().contains("chmod 600"));
        fs::remove_file(l.frozen()).unwrap();
        assert!(check(&l, uid).is_ok());
        // Cannot record the freeze: an error (the run stops), still alerted.
        fs::remove_dir_all(&l.root).unwrap();
        let mut out = Vec::new();
        let e = freeze_and_alert(&l, 0, "r", &mut out).unwrap_err();
        assert!(e.starts_with("cannot write the freeze file"), "{e}");
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.starts_with("ALERT: courier must freeze (r) but cannot"),
            "{out}"
        );
        assert!(
            out.contains("ALERT: and the alert could not be recorded"),
            "{out}"
        );
        fs::remove_dir_all(&home).unwrap();
    }
}

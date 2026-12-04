//! `approve::open_tty` and `approve::confirm` against a real pseudo-terminal.
//!
//! The answer to "type the PR number" must come from a terminal, and only
//! the exact PR number may pass. A pty is made with the POSIX calls std
//! already links (no new dependency, no real key, no network). The test
//! re-runs itself as a child that has the pty as its controlling terminal
//! (`/dev/tty`), the way Joshua's terminal is for `flynn approve`.

use flynn::approve::{confirm, open_tty};
use std::io::{Read, Write};
use std::os::raw::c_char;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn posix_openpt(flags: i32) -> i32;
    fn grantpt(fd: i32) -> i32;
    fn unlockpt(fd: i32) -> i32;
    fn ptsname(fd: i32) -> *const c_char;
    fn setsid() -> i32;
    fn open(path: *const c_char, flags: i32, ...) -> i32;
}

const O_RDWR: i32 = 2;
#[cfg(target_os = "linux")]
const O_NOCTTY: i32 = 0o400;
#[cfg(not(target_os = "linux"))]
const O_NOCTTY: i32 = 0x20000;

const CHILD: &str = "FLYNN_TTY_TEST_CHILD";
const PR: u64 = 7;
/// The end of the prompt `confirm` writes to the terminal.
const PROMPT_END: &str = "anything else cancels: ";
/// Longest the parent waits for the child, so a stuck child fails the test
/// with what the terminal showed instead of hanging the job.
const LIMIT: Duration = Duration::from_secs(60);

/// Type `answer` at a fresh pty; run the child with it as `/dev/tty`.
/// Returns what the child printed.
fn run_child(answer: &str) -> String {
    // SAFETY: plain POSIX pty calls on a descriptor this function owns; the
    // slave name is copied before any other call can reuse its buffer.
    let (master, slave_path) = unsafe {
        let m = posix_openpt(O_RDWR | O_NOCTTY);
        assert!(m >= 0, "posix_openpt: {}", std::io::Error::last_os_error());
        assert_eq!(grantpt(m), 0);
        assert_eq!(unlockpt(m), 0);
        let name = ptsname(m);
        assert!(!name.is_null());
        let path = std::ffi::CStr::from_ptr(name).to_owned();
        (std::fs::File::from_raw_fd(m), path)
    };
    // Hold the slave open (without taking it as our terminal) so the pty
    // does not hang up before the child opens it.
    let _keeper = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(O_NOCTTY)
        .open(slave_path.to_str().unwrap())
        .unwrap();
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "confirmation_comes_only_from_the_terminal",
        "--nocapture",
    ])
    .env(CHILD, "1")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let slave = slave_path.clone();
    // SAFETY: only async-signal-safe calls (setsid, open) run between fork
    // and exec; the path was built before the fork.
    unsafe {
        cmd.pre_exec(move || {
            if setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // A session leader without a terminal gets the first tty it opens.
            if open(slave.as_ptr(), O_RDWR) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // Drain the terminal on a thread. The answer is typed only after the
    // prompt has appeared, the way a person does it: input written to a
    // pty before the reader is ready can be dropped (seen on macOS, where
    // the child then waited for it forever).
    let mut reader = master.try_clone().unwrap();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + LIMIT;
    let mut shown = String::new();
    let mut typed = false;
    let status = loop {
        while let Ok(chunk) = rx.try_recv() {
            shown.push_str(&String::from_utf8_lossy(&chunk));
        }
        if !typed && shown.contains(PROMPT_END) {
            let mut m = &master;
            m.write_all(answer.as_bytes()).unwrap();
            m.flush().unwrap();
            typed = true;
        }
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child stuck (answer typed: {typed}); the terminal showed {shown:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (mut out, mut err) = (String::new(), String::new());
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(status.success(), "child failed: {out}\n{err}");
    out
}

#[test]
fn confirmation_comes_only_from_the_terminal() {
    if std::env::var_os(CHILD).is_some() {
        // The child: `/dev/tty` is the pty. Report what the code under test did.
        match open_tty() {
            Err(e) => println!("TTY-OPEN err {e}"),
            Ok(tty) => {
                println!("TTY-OPEN ok");
                match confirm(tty, PR) {
                    Ok(()) => println!("TTY-CONFIRM ok"),
                    Err(e) => println!("TTY-CONFIRM err {e}"),
                }
            }
        }
        // The child runs only this test (`--exact`): returning ends it.
        return;
    }
    let lines = |answer: &str| -> Vec<String> {
        run_child(answer)
            .lines()
            .filter(|l| l.starts_with("TTY-"))
            .map(str::to_string)
            .collect()
    };
    // The exact PR number typed at the terminal signs.
    assert_eq!(lines("7\n"), ["TTY-OPEN ok", "TTY-CONFIRM ok"]);
    // Anything else cancels, including a near miss and an empty answer.
    for wrong in ["8\n", "77\n", "07\n", "\n", "yes\n"] {
        assert_eq!(
            lines(wrong),
            ["TTY-OPEN ok", "TTY-CONFIRM err cancelled; nothing signed"],
            "{wrong:?}"
        );
    }
}

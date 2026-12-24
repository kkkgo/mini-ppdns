// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Startup readiness channel between a `-d` parent and its forked child.
//!
//! The child does its real work — parsing the config, binding every listen
//! address — only after the fork, with stdio already sent to /dev/null, so the
//! parent has nothing to report and exits 0 whatever happens. The parent keeps
//! the read end of a pipe and waits on it: the child writes [`OK`] once it is
//! serving, or the fatal error text, and the parent turns that into its own
//! exit code and message.

use std::fs::File;
use std::io::Write;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::{Mutex, OnceLock};

/// Environment variable carrying the write end's descriptor number to the
/// child. Removed as soon as it is read, so nothing the child spawns later
/// (hook commands) inherits it.
pub const READY_FD_VAR: &str = "MINI_PPDNS_READY_FD";
/// What a child that reached "serving" writes.
pub const OK: &[u8] = b"ok";

static PIPE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// Adopt the readiness pipe this process was forked with, if any. Call once,
/// before anything that could fail fatally.
pub fn adopt_from_env() {
    let Ok(raw) = std::env::var(READY_FD_VAR) else {
        return;
    };
    std::env::remove_var(READY_FD_VAR);
    let Ok(fd) = raw.parse::<i32>() else {
        return;
    };
    if fd < 0 {
        return;
    }
    // SAFETY: the parent passed this descriptor number for exactly this
    // purpose and does not use it again in the child.
    let file = unsafe { own(fd) };
    let _ = PIPE.set(Mutex::new(Some(file)));
}

/// Take `fd` over, and keep it from everything this process will spawn. It
/// crossed one exec to get here, so it is inheritable, and the parent reads to
/// EOF: a hook command holding a copy would keep it waiting.
///
/// # Safety
/// `fd` must be a descriptor nothing else in this process owns.
unsafe fn own(fd: RawFd) -> File {
    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    File::from_raw_fd(fd)
}

/// Report that the process is serving.
pub fn serving() {
    report(OK);
}

/// Report a fatal startup error, which the parent prints as its own.
pub fn failed(msg: &str) {
    report(msg.as_bytes());
}

/// Write once and close: the parent reads to EOF, and a second report would
/// only confuse it. Later calls are no-ops.
fn report(bytes: &[u8]) {
    let Some(slot) = PIPE.get() else {
        return;
    };
    let Ok(mut slot) = slot.lock() else {
        return;
    };
    if let Some(mut file) = slot.take() {
        let _ = file.write_all(bytes);
        let _ = file.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// A hook command may outlive startup, so it must not hold the pipe open.
    #[test]
    fn the_pipe_is_not_handed_on_to_spawned_commands() {
        let mut ends = [0; 2];
        // SAFETY: `pipe` fills in two fresh descriptors, and each gets one
        // owner here.
        let flags = unsafe {
            assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
            let (_read, write) = (File::from_raw_fd(ends[0]), own(ends[1]));
            libc::fcntl(write.as_raw_fd(), libc::F_GETFD)
        };
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "commands would inherit it");
    }
}

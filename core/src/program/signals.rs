// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What is asked of the process from outside.

use tokio::signal::unix::{signal, Signal, SignalKind};

pub enum Request {
    Stop,
    Reload,
    /// Say in the log how things are going.
    Status,
}

/// The signals this process acts on. One that cannot be caught keeps its
/// default effect.
pub struct Signals {
    interrupt: Option<Signal>,
    terminate: Option<Signal>,
    hangup: Option<Signal>,
    status: Option<Signal>,
    /// Whether losing the terminal ends the process, as it does by default.
    attached: bool,
}

impl Signals {
    /// `reloadable`: whether there is a config file for SIGHUP to reload.
    pub fn new(reloadable: bool) -> Signals {
        // Asked before the signal is caught, which would hide the answer.
        // SIGHUP is ignored to begin with in a process started by `nohup`.
        let attached = has_terminal() && on_hangup() != Some(libc::SIG_IGN);
        let on = |kind| signal(kind).ok();
        Signals {
            interrupt: on(SignalKind::interrupt()),
            terminate: on(SignalKind::terminate()),
            hangup: reloadable.then(|| on(SignalKind::hangup())).flatten(),
            status: on(SignalKind::user_defined1()),
            attached,
        }
    }

    pub async fn next(&mut self) -> Request {
        tokio::select! {
            _ = caught(&mut self.interrupt) => Request::Stop,
            _ = caught(&mut self.terminate) => Request::Stop,
            // A terminal that closes sends SIGHUP as well, and is gone by then.
            _ = caught(&mut self.hangup) => match self.attached && !has_terminal() {
                true => Request::Stop,
                false => Request::Reload,
            },
            _ = caught(&mut self.status) => Request::Status,
        }
    }
}

async fn caught(signal: &mut Option<Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Whether the process has a controlling terminal.
fn has_terminal() -> bool {
    std::fs::File::open("/dev/tty").is_ok()
}

/// What SIGHUP does to the process at present.
pub fn on_hangup() -> Option<libc::sighandler_t> {
    // SAFETY: without a new action to install, `sigaction` only writes the
    // current one into the struct it is handed.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        (libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut now) == 0).then_some(now.sa_sigaction)
    }
}

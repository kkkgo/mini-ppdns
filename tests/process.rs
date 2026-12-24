//! How the process behaves toward what started it: its log and its exit.

use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};

mod common;
use common::{eventually, free_port, resolve, upstream, PORTS};

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// One started on `port`, logging every query to `log`.
struct Process(Child);

impl Process {
    fn start(port: u16, log: Stdio) -> Process {
        let dns = upstream(ANSWER).to_string();
        let listen = format!("127.0.0.1:{port}");
        let _alone = PORTS.lock().unwrap();
        Process(
            Command::new(env!("CARGO_BIN_EXE_mini-ppdns"))
                .args(["-dns", &dns, "-fall", &dns, "-listen", &listen, "-debug"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .unwrap(),
        )
    }

    fn assert_serves(&mut self, port: u16) {
        eventually("an answer", || {
            if let Some(status) = self.0.try_wait().unwrap() {
                panic!("it ended: {status}");
            }
            resolve(port) == Some(ANSWER)
        });
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The disk a log is on fills up, and the program reading one goes away.
/// Neither is a reason to stop answering queries.
#[test]
fn a_log_that_cannot_be_written_does_not_stop_dns() {
    let port = free_port();
    let full = std::fs::File::options().write(true).open("/dev/full");
    let mut p = Process::start(port, full.unwrap().into());
    for _ in 0..3 {
        p.assert_serves(port);
    }

    let port = free_port();
    let mut p = Process::start(port, Stdio::piped());
    p.assert_serves(port);
    drop(p.0.stderr.take());
    for _ in 0..3 {
        p.assert_serves(port);
    }
}

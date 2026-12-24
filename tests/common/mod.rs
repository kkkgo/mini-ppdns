//! What the end-to-end tests share: a DNS upstream, a client, and a port for
//! the real binary to listen on. Nothing here comes from `src`.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Long enough for anything that is going to happen on a busy machine.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// A DNS server that has the same address for every name.
pub fn upstream(answer: Ipv4Addr) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let end = 12 + buf[12..n].iter().position(|b| *b == 0).unwrap() + 5;
            let mut r = buf[..end].to_vec();
            r[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&answer.octets());
            let _ = sock.send_to(&r, from);
        }
    });
    addr
}

fn question(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// Ask the server on `port` for a name nobody has asked for before.
pub fn resolve(port: u16) -> Option<Ipv4Addr> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let fresh = NEXT.fetch_add(1, Ordering::Relaxed);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.send(&question(&format!("name-{fresh}.example")))
        .ok()?;
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).ok()?;
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(&buf[n - 4..n]).unwrap()))
}

pub fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let until = Instant::now() + PATIENCE;
    while !holds() {
        assert!(Instant::now() < until, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Held while a port is tried out and while a process is started. A process
/// has copies of this one's sockets until it runs its own program, and would
/// keep the port from the device it is meant for.
pub static PORTS: Mutex<()> = Mutex::new(());

/// A port free for both protocols. It comes from below the range the kernel
/// hands out by itself, so that no other socket opened by the time a device
/// binds it can have been given the same one, and from a stretch of its own
/// for each process running these tests.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let _alone = PORTS.lock().unwrap();
    loop {
        let n = std::process::id() * 50 + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20_000 + (n % 12_000) as u16;
        let tcp = TcpListener::bind(("127.0.0.1", port));
        if tcp.is_ok() && UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

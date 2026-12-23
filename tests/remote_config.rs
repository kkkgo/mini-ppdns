//! Remote control end to end: the real binary, a DNS upstream, and a pplog
//! server written from the protocol document alone
//! (<https://github.com/kkkgo/pplog_spec>) — nothing here comes from `src`.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use sha2::{Digest, Sha256};

const UUID: &str = "8c5a1f0e-3b7d-4c52-9e61-7a2f4d90b3c8";

const STATUS: u8 = 30;
const COMMAND: u8 = 31;
const REPLY: u8 = 32;

const ACK: u8 = 0;
const OUTLINE: u8 = 1;
const READ: u8 = 2;
const FIND: u8 = 3;
const PUT: u8 = 4;
const APPLY: u8 = 5;

const OK: u8 = 0;

const IDLE: u8 = 0;
const APPLYING: u8 = 1;
const TRIAL: u8 = 2;
const SAVED: u8 = 3;
const REJECTED: u8 = 4;
const REVERTED: u8 = 5;

/// Long enough for anything that is going to happen on a busy machine.
const PATIENCE: Duration = Duration::from_secs(20);

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn rev(bytes: &[u8]) -> [u8; 8] {
    sha(&[bytes])[..8].try_into().unwrap()
}

/// Takes a payload apart from the front.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
    fn u8(&mut self) -> u8 {
        self.bytes(1)[0]
    }
    fn u16(&mut self) -> usize {
        u16::from_be_bytes(self.bytes(2).try_into().unwrap()).into()
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.bytes(4).try_into().unwrap())
    }
    fn rev(&mut self) -> [u8; 8] {
        self.bytes(8).try_into().unwrap()
    }
    fn text(&mut self, n: usize) -> String {
        String::from_utf8(self.bytes(n).to_vec()).unwrap()
    }
    fn short(&mut self) -> String {
        let n = self.u8();
        self.text(n.into())
    }
}

#[derive(Clone, Debug)]
struct Txn {
    id: u32,
    state: u8,
    rev: [u8; 8],
    message: String,
}

fn txn(f: &mut Fields) -> Txn {
    Txn {
        id: f.u32(),
        state: f.u8(),
        rev: f.rev(),
        message: {
            let n = f.u16();
            f.text(n)
        },
    }
}

#[derive(Clone, Debug)]
struct Status {
    from: SocketAddr,
    session: [u8; 8],
    device: [u8; 8],
    flags: u8,
    file: [u8; 8],
    running: [u8; 8],
    txn: Txn,
    host: String,
    program: String,
    options: String,
}

/// A packet with the one frame a device puts in it.
struct Packet {
    from: SocketAddr,
    session: [u8; 8],
    kind: u8,
    body: Vec<u8>,
}

/// The key for one direction, and the start of it, which is sent along.
#[derive(Clone)]
struct Key {
    cipher: ChaCha20Poly1305,
    hint: [u8; 4],
}

impl Key {
    fn new(label: &[u8]) -> Key {
        let uuid = u128::from_str_radix(&UUID.replace('-', ""), 16).unwrap();
        let key = sha(&[label, &uuid.to_be_bytes()]);
        Key {
            cipher: ChaCha20Poly1305::new(&key.into()),
            hint: key[..4].try_into().unwrap(),
        }
    }
}

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

/// The frame that asks `to` for something.
fn command(to: &Status, req: u32, op: u8, args: &[u8]) -> Vec<u8> {
    let body = [&to.session[..], &req.to_be_bytes(), &[op], args].concat();
    frame(COMMAND, &body)
}

/// The pplog server.
struct Server {
    sock: UdpSocket,
    up: Key,
    down: Key,
    own: [u8; 8],
    seq: u32,
    req: u32,
    /// Whether STATUS packets get the answer they are due.
    answering: bool,
    status: Option<Status>,
}

impl Server {
    fn new() -> Server {
        Server {
            sock: UdpSocket::bind("127.0.0.1:0").unwrap(),
            up: Key::new(b""),
            down: Key::new(b"pplog-down"),
            own: *b"a server",
            seq: 0,
            req: 0,
            answering: true,
            status: None,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.sock.local_addr().unwrap()
    }

    /// The next packet, if one comes in time. A STATUS is answered here.
    fn next(&mut self, until: Instant) -> Option<Packet> {
        let mut buf = [0u8; 2048];
        let left = until.checked_duration_since(Instant::now())?;
        let left = left.max(Duration::from_millis(1));
        self.sock.set_read_timeout(Some(left)).unwrap();
        let (n, from) = self.sock.recv_from(&mut buf).ok()?;
        let (header, sealed) = buf[..n].split_at(18);
        assert_eq!(&header[..2], b"PL");
        assert_eq!(header[2..6], self.up.hint);
        let nonce: [u8; 12] = header[6..].try_into().unwrap();
        let sealed = Payload {
            msg: sealed,
            aad: header,
        };
        let plain = self.up.cipher.decrypt(&Nonce::from(nonce), sealed);
        let plain = plain.expect("sealed by a device");
        let mut f = Fields(&plain);
        assert_eq!(f.bytes(4), &header[14..18], "sequence number");
        let (kind, len) = (f.u8(), f.u16());
        assert_eq!(f.0.len(), len, "one frame");
        assert!(n <= if kind < 6 { 1400 } else { 1232 }, "{n} bytes");
        let packet = Packet {
            from,
            session: header[6..14].try_into().unwrap(),
            kind,
            body: f.0.to_vec(),
        };
        if kind == STATUS {
            let status = parse_status(&packet);
            // Whoever reports a trial is the configuration on trial.
            assert!(status.txn.state != TRIAL || status.running == status.txn.rev);
            if self.answering {
                self.send(&status, 0, ACK, &[0, 0]);
            }
            self.status = Some(status);
        }
        Some(packet)
    }

    fn packet(&mut self, key: &Key, frames: &[u8]) -> Vec<u8> {
        self.seq += 1;
        let seq = self.seq.to_be_bytes();
        let nonce = [&self.own[..], &seq].concat();
        let header = [b"PL", &key.hint[..], &nonce].concat();
        let plain = [&seq[..], frames].concat();
        let plain = Payload {
            msg: &plain,
            aad: &header,
        };
        let nonce: [u8; 12] = nonce.try_into().unwrap();
        let sealed = key.cipher.encrypt(&Nonce::from(nonce), plain).unwrap();
        [&header[..], &sealed].concat()
    }

    fn send(&mut self, to: &Status, req: u32, op: u8, args: &[u8]) {
        let packet = self.packet(&self.down.clone(), &command(to, req, op, args));
        assert!(packet.len() <= 1232);
        self.sock.send_to(&packet, to.from).unwrap();
    }

    /// Wait for a STATUS that is `wanted`.
    fn status(&mut self, what: &str, wanted: impl Fn(&Status) -> bool) -> Status {
        let until = Instant::now() + PATIENCE;
        while let Some(p) = self.next(until) {
            if p.kind == STATUS {
                let status = self.status.clone().unwrap();
                if wanted(&status) {
                    return status;
                }
            }
        }
        panic!("no STATUS: {what}; the last one was {:?}", self.status);
    }

    /// Put a request to the device that reported last, again until answered.
    fn ask(&mut self, op: u8, body: &[u8]) -> (u8, Vec<u8>) {
        let device = self.status.clone().expect("a device");
        self.req += 1;
        let req = self.req;
        for _ in 0..40 {
            self.send(&device, req, op, body);
            let until = Instant::now() + Duration::from_millis(500);
            while let Some(p) = self.next(until) {
                if p.kind != REPLY {
                    continue;
                }
                let mut f = Fields(&p.body);
                if f.u32() == req {
                    assert_eq!(p.session, device.session);
                    assert_eq!(f.u8(), op);
                    return (f.u8(), f.0.to_vec());
                }
            }
        }
        panic!("operation {op} went unanswered");
    }

    fn done(&mut self, op: u8, body: &[u8]) -> Vec<u8> {
        let (code, answer) = self.ask(op, body);
        let words = String::from_utf8_lossy(&answer);
        assert_eq!(code, OK, "operation {op}: {words}");
        answer
    }

    /// Fetch the whole config file.
    fn file(&mut self) -> String {
        let outline = self.done(OUTLINE, &[0, 0]);
        let mut f = Fields(&outline);
        let (rev, size) = (f.rev(), f.u32() as usize);
        let mut text = Vec::new();
        while text.len() < size {
            let at = (text.len() as u32).to_be_bytes();
            let part = self.done(READ, &[&rev[..], &at, &[0xff; 4]].concat());
            let mut f = Fields(&part);
            assert_eq!(f.bytes(4), at);
            text.extend_from_slice(f.0);
        }
        String::from_utf8(text).unwrap()
    }

    /// Upload `edits` as the next transaction and apply it to the file.
    fn apply(&mut self, edits: &[(&str, &str)], trial: u16) -> Txn {
        let text = self.file();
        let mut script = Vec::new();
        for (from, to) in edits {
            assert_eq!(text.matches(from).count(), 1, "{from:?} in {text:?}");
            let at = text.find(from).unwrap();
            for n in [at, from.len(), to.len()] {
                script.extend_from_slice(&(n as u32).to_be_bytes());
            }
            script.extend_from_slice(to.as_bytes());
        }
        let id = (self.status.as_ref().unwrap().txn.id + 1).to_be_bytes();
        for (i, piece) in script.chunks(1000).enumerate() {
            let at = (i as u32 * 1000).to_be_bytes();
            let answer = self.done(PUT, &[&id[..], &at, piece].concat());
            let have = (i as u32 * 1000 + piece.len() as u32).to_be_bytes();
            assert_eq!(answer, [id, have].concat());
        }
        let size = (script.len() as u32).to_be_bytes();
        let body = [
            &id[..],
            &rev(text.as_bytes()),
            &size,
            &rev(&script),
            &trial.to_be_bytes(),
        ];
        let answer = self.done(APPLY, &body.concat());
        let mut f = Fields(&answer);
        let txn = txn(&mut f);
        assert_eq!(txn.id.to_be_bytes(), id);
        txn
    }
}

fn parse_status(p: &Packet) -> Status {
    let mut f = Fields(&p.body);
    assert_eq!(f.u8(), 1, "protocol version");
    let (device, flags) = (f.rev(), f.u8());
    let _uptime = f.u32();
    let (file, running, txn) = (f.rev(), f.rev(), txn(&mut f));
    let (host, program) = (f.short(), f.short());
    let _version = f.short();
    let options = f.short();
    assert!(f.0.is_empty());
    Status {
        from: p.from,
        session: p.session,
        device,
        flags,
        file,
        running,
        txn,
        host,
        program,
        options,
    }
}

/// A DNS server that has the same address for every name.
fn upstream(answer: Ipv4Addr) -> SocketAddr {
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
fn resolve(port: u16) -> Option<Ipv4Addr> {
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

fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let until = Instant::now() + PATIENCE;
    while !holds() {
        assert!(Instant::now() < until, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Held while a port is tried out and while a process is started. A process
/// has copies of this one's sockets until it runs its own program, and would
/// keep the port from the device it is meant for.
static PORTS: Mutex<()> = Mutex::new(());

/// A port free for both protocols. It comes from below the range the kernel
/// hands out by itself, so that no other socket opened by the time a device
/// binds it can have been given the same one, and from a stretch of its own
/// for each process running these tests.
fn free_port() -> u16 {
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

/// A running mini-ppdns with a directory of its own.
struct Device {
    child: Child,
    dir: PathBuf,
    config: PathBuf,
    port: u16,
}

const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NEW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// The edit that makes `dns` the main upstream of a config file, whose text
/// is `text`.
fn redirect(text: &str, dns: SocketAddr) -> (String, String) {
    let old = text.lines().nth(2).unwrap();
    (format!("[dns]\n{old}\n"), format!("[dns]\n{dns}\n"))
}

impl Device {
    /// Start one that forwards to an upstream answering [`OLD`], with `pplog`
    /// added to its `[pplog]` section.
    fn start(server: &Server, pplog: &str) -> Device {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mini-ppdns-remote-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("mini-ppdns.ini");
        let port = free_port();
        let (dns, log) = (upstream(OLD), server.addr());
        let text = format!(
            "# 注释 stays\n[dns]\n{dns}\n[fall]\n{dns}\n[listen]\n127.0.0.1:{port}\n\
             [adv]\nqtime=1000\n[pplog]\nuuid={UUID}\nserver={log}\n{pplog}\n\
             [hosts]\n10.9.9.9 static.example\n[hook]\nexec=true\n"
        );
        std::fs::write(&config, text).unwrap();
        let child = Device::launch(&dir, &config);
        let mut device = Device {
            child,
            dir,
            config,
            port,
        };
        eventually("the first answer", || {
            assert!(
                device.child.try_wait().unwrap().is_none(),
                "{}",
                device.log()
            );
            resolve(port) == Some(OLD)
        });
        device
    }

    fn launch(dir: &Path, config: &Path) -> Child {
        let log = std::fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("log"))
            .unwrap();
        let _alone = PORTS.lock().unwrap();
        Command::new(env!("CARGO_BIN_EXE_mini-ppdns"))
            .args(["-config", config.to_str().unwrap(), "-lite=yes"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap()
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.config).unwrap()
    }

    fn signal(&self, signal: i32) {
        // SAFETY: the pid is that of a child not waited for yet.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- log of the device ---\n{}", self.log());
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn nothing_is_said_unless_the_config_file_allows_it() {
    for off in ["", "remote_config=no", "remote_config=maybe"] {
        let mut server = Server::new();
        let _device = Device::start(&server, off);
        let heard = server.next(Instant::now() + Duration::from_millis(700));
        assert!(heard.is_none(), "{off:?}");
    }
}

#[test]
fn a_device_introduces_itself_and_shows_its_config_file() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=yes\nlevel=2");
    let status = server.status("the first", |_| true);
    let text = device.text();
    assert_eq!(status.flags, 0, "may not change everything");
    assert_eq!(status.program, "mini-ppdns");
    assert_eq!(status.options, "lite", "set on the command line");
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    assert_eq!(status.host, host.trim());
    assert_eq!((status.txn.id, status.txn.state), (0, IDLE));
    assert_eq!(status.file, rev(text.as_bytes()));
    assert_eq!(status.running, status.file);

    // Its query logs come under the same session, and so can be told from
    // those of another device.
    resolve(device.port);
    let until = Instant::now() + PATIENCE;
    let log = loop {
        let p = server.next(until).expect("a query log");
        if p.kind == 2 {
            break p;
        }
    };
    assert_eq!(log.session, status.session);

    assert_eq!(server.file(), text);
    let outline = server.done(OUTLINE, &[0, 0]);
    let mut f = Fields(&outline);
    let base = f.rev();
    assert_eq!((f.u32() as usize, f.u16(), f.u16()), (text.len(), 8, 0));
    let mut names = Vec::new();
    while !f.0.is_empty() {
        let (at, size) = (f.u32() as usize, f.u32() as usize);
        let lines = f.u32() as usize;
        let block = &text[at..at + size];
        assert_eq!(block.lines().count(), lines);
        assert_eq!(f.rev(), rev(block.as_bytes()));
        names.push(f.short());
    }
    assert_eq!(
        names,
        ["", "dns", "fall", "listen", "adv", "pplog", "hosts", "hook"]
    );

    let find = [&base[..], &[0; 4], &[0xff; 4], b"STATIC"].concat();
    let found = server.done(FIND, &find);
    let mut f = Fields(&found);
    assert!(
        f.u32() as usize >= text.len(),
        "the whole file was searched"
    );
    let line = "10.9.9.9 static.example";
    assert_eq!(f.u32() as usize, text.find(line).unwrap());
    assert_eq!(f.u32() as usize, line.len());
    assert_eq!(f.0, line.as_bytes());
}

#[test]
fn a_change_is_saved_once_the_device_is_heard_from_under_it() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=yes");
    let before = server.status("the first", |_| true);
    let (from, to) = redirect(&device.text(), upstream(NEW));
    let want = device.text().replace(&from, &to);

    let hosts = "[hosts]\n".to_string() + &"10.1.1.1 many.example\n".repeat(200);
    let want = want.replace("[hosts]\n", &hosts);
    let edits = [(&from[..], &to[..]), ("[hosts]\n", &hosts)];
    let txn = server.apply(&edits, 60);
    assert_eq!((txn.state, &txn.message[..]), (APPLYING, ""));
    assert_eq!(txn.rev, rev(want.as_bytes()));

    let trial = server.status("from the new one", |s| s.session != before.session);
    assert_eq!(trial.txn.state, TRIAL, "is on record before it speaks");
    let after = server.status("saved", |s| s.txn.state == SAVED);
    assert_eq!(after.session, trial.session);
    assert_eq!(after.device, before.device);
    assert_eq!((after.file, after.running), (txn.rev, txn.rev));
    assert_eq!(device.text(), want);
    assert_eq!(resolve(device.port), Some(NEW));
    let names: Vec<_> = std::fs::read_dir(&device.dir).unwrap().collect();
    assert_eq!(
        names.len(),
        2,
        "only the config file and the log: {names:?}"
    );
}

#[test]
fn a_change_that_cuts_the_server_off_is_taken_back() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=yes");
    let first = server.status("the first", |_| true);
    let text = device.text();
    let port = free_port();
    let (from, to) = redirect(&device.text(), upstream(NEW));
    let listen = format!("127.0.0.1:{}", device.port);
    let moved = format!("127.0.0.1:{port}");
    let txn = server.apply(&[(&from, &to), (&listen, &moved)], 5);
    assert_eq!(txn.state, APPLYING);

    // The new configuration runs, but its reports get no answer.
    server.answering = false;
    let trial = server.status("on trial", |s| s.txn.state == TRIAL);
    assert_ne!(trial.session, first.session);
    assert_eq!(trial.running, txn.rev);
    assert_eq!(trial.file, first.file, "not saved yet");
    assert_eq!(resolve(port), Some(NEW));
    assert_eq!(device.text(), text);
    let taken = TcpListener::bind(("127.0.0.1", device.port));
    assert!(taken.is_err(), "the old address is kept for going back");
    // An answer meant for the session before does not count.
    server.send(&first, 1, ACK, &[0, 0]);

    let back = server.status("reverted", |s| s.txn.state == REVERTED);
    assert_eq!(back.txn.id, txn.id);
    assert!(!back.txn.message.is_empty());
    assert_ne!(back.session, trial.session);
    assert_eq!((back.file, back.running), (first.file, first.file));
    assert_eq!(device.text(), text);
    assert_eq!(resolve(device.port), Some(OLD));
    eventually("the tried address is let go of", || {
        TcpListener::bind(("127.0.0.1", port)).is_ok()
    });
    let names: Vec<_> = std::fs::read_dir(&device.dir).unwrap().collect();
    assert_eq!(
        names.len(),
        2,
        "only the config file and the log: {names:?}"
    );

    // Nothing is stuck: the next change goes through.
    server.answering = true;
    server.status("answered", |_| true);
    assert_eq!(server.apply(&[(&from, &to)], 0).state, APPLYING);
    server.status("saved", |s| s.txn.state == SAVED);
    assert_eq!(resolve(device.port), Some(NEW));
}

#[test]
fn a_change_the_device_cannot_run_or_does_not_allow_is_refused() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=yes");
    let first = server.status("the first", |_| true);
    let text = device.text();
    let holder = TcpListener::bind("127.0.0.1:0").unwrap();
    let held = holder.local_addr().unwrap().to_string();
    let listen = format!("127.0.0.1:{}", device.port);

    for (from, to, state, why) in [
        ("exec=true", "exec=reboot", REJECTED, "[hook]"),
        (
            "remote_config=yes",
            "remote_config=full",
            REJECTED,
            "[pplog]",
        ),
        ("qtime=1000", "qtime=0", REJECTED, "qtime"),
        // Only known once it is tried.
        (&listen, &held, APPLYING, &held),
    ] {
        let txn = server.apply(&[(from, to)], 0);
        assert_eq!(txn.state, state, "{to:?}");
        let status = server.status("refused", |s| s.txn.id == txn.id && s.txn.state == REJECTED);
        assert!(status.txn.message.contains(why), "{status:?}");
        assert_eq!(status.session, first.session, "nothing was restarted");
    }
    assert_eq!(device.text(), text);
    assert_eq!(resolve(device.port), Some(OLD));
}

#[test]
fn whoever_edits_the_file_on_the_device_wins() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=yes");
    server.status("the first", |_| true);
    let (from, to) = redirect(&device.text(), upstream(NEW));
    server.answering = false;
    assert_eq!(server.apply(&[(&from, &to)], 60).state, APPLYING);
    server.status("on trial", |s| s.txn.state == TRIAL);
    let local = device.text() + "# edited here\n";
    std::fs::write(&device.config, &local).unwrap();

    server.answering = true;
    let status = server.status("reverted", |s| s.txn.state == REVERTED);
    assert!(status.txn.message.contains("changed on the device"));
    assert_eq!(status.file, rev(local.as_bytes()));
    assert_ne!(status.running, status.file, "edited, but not loaded");
    assert_eq!(device.text(), local);
    assert_eq!(resolve(device.port), Some(OLD));

    // Loading it takes no edit.
    std::fs::write(&device.config, local.replace(&from, &to)).unwrap();
    assert_eq!(server.apply(&[], 0).state, APPLYING);
    let status = server.status("loaded", |s| s.txn.state == SAVED);
    assert_eq!(status.running, status.file);
    assert_eq!(resolve(device.port), Some(NEW));
}

#[test]
fn only_a_command_for_this_very_session_is_obeyed() {
    let mut server = Server::new();
    let _device = Device::start(&server, "remote_config=full");
    let status = server.status("the first", |_| true);
    assert_eq!(status.flags, 1, "may change everything");

    let silent = |server: &mut Server, what: &str| {
        let until = Instant::now() + Duration::from_millis(600);
        while let Some(p) = server.next(until) {
            assert_ne!(p.kind, REPLY, "{what}");
        }
    };
    let mut stale = status.clone();
    stale.session[0] ^= 1;
    server.send(&stale, 1, OUTLINE, &[0, 0]);
    silent(&mut server, "a session of the past");

    let genuine = command(&status, 2, OUTLINE, &[0, 0]);
    let mut reflected = server.packet(&server.up.clone(), &genuine);
    server.sock.send_to(&reflected, status.from).unwrap();
    reflected[2..6].copy_from_slice(&server.down.hint);
    server.sock.send_to(&reflected, status.from).unwrap();
    silent(&mut server, "sealed with the key of the other direction");

    let mut forged = server.packet(&server.down.clone(), &genuine);
    *forged.last_mut().unwrap() ^= 1;
    server.sock.send_to(&forged, status.from).unwrap();
    server.sock.send_to(b"PL", status.from).unwrap();
    silent(&mut server, "forged");

    let elsewhere = UdpSocket::bind("127.0.0.1:0").unwrap();
    let packet = server.packet(&server.down.clone(), &genuine);
    elsewhere.send_to(&packet, status.from).unwrap();
    silent(&mut server, "from another address");

    // Frames nobody has heard of yet are passed over, and any number of those
    // it knows may share a packet.
    let several = [
        frame(200, b"from the future"),
        command(&status, 0, ACK, &[0, 9]),
        genuine,
        command(&status, 3, OUTLINE, &[0, 1]),
    ];
    let packet = server.packet(&server.down.clone(), &several.concat());
    server.sock.send_to(&packet, status.from).unwrap();
    let mut answered = Vec::new();
    while answered.len() < 2 {
        let p = server.next(Instant::now() + PATIENCE).expect("a reply");
        if p.kind == REPLY {
            answered.push(p.body[3]);
        }
    }
    assert_eq!(answered, [2, 3]);
}

/// The settings only a device itself may change can be opened to the server.
#[test]
fn full_access_can_hand_the_device_to_another_server() {
    let mut server = Server::new();
    let device = Device::start(&server, "remote_config=full");
    server.status("the first", |_| true);
    let mut heir = Server::new();
    let line = |s: &Server| format!("server={}", s.addr());
    let txn = server.apply(&[(&line(&server), &line(&heir))], 60);
    assert_eq!(txn.state, APPLYING);
    let status = heir.status("saved", |s| s.txn.state == SAVED);
    assert_eq!(status.file, txn.rev);
    assert!(device.text().contains(&line(&heir)));

    // Switching remote control off leaves nobody to wait for.
    let txn = heir.apply(&[("remote_config=full", "remote_config=no")], 60);
    assert_eq!(txn.state, APPLYING);
    eventually("saved", || rev(device.text().as_bytes()) == txn.rev);
    while heir.next(Instant::now() + Duration::from_secs(2)).is_some() {}
    assert_eq!(resolve(device.port), Some(OLD));
}

#[test]
fn a_trial_does_not_outlive_the_process() {
    let mut server = Server::new();
    let mut device = Device::start(&server, "remote_config=yes");
    server.status("the first", |_| true);
    let text = device.text();
    let (from, to) = redirect(&device.text(), upstream(NEW));
    server.answering = false;
    server.apply(&[(&from, &to)], 60);
    server.status("on trial", |s| s.txn.state == TRIAL);
    assert_eq!(resolve(device.port), Some(NEW));

    device.signal(libc::SIGTERM);
    assert!(device.child.wait().unwrap().success());
    assert_eq!(device.text(), text);
    let names: Vec<_> = std::fs::read_dir(&device.dir).unwrap().collect();
    assert_eq!(
        names.len(),
        2,
        "only the config file and the log: {names:?}"
    );
    device.child = Device::launch(&device.dir, &device.config);
    eventually("the old upstream", || resolve(device.port) == Some(OLD));
    let status = server.status("after the restart", |s| s.txn.state == IDLE);
    assert_eq!(status.txn.id, 0);
}

#[test]
fn a_hangup_reloads_the_file_and_keeps_serving_if_it_is_broken() {
    let mut server = Server::new();
    let mut device = Device::start(&server, "remote_config=yes");
    let first = server.status("the first", |_| true);
    let text = device.text();
    // A connection of the old configuration, kept open.
    let conn = TcpStream::connect(("127.0.0.1", device.port)).unwrap();

    std::fs::write(&device.config, "[dns]\nnonsense\n").unwrap();
    device.signal(libc::SIGHUP);
    eventually("a complaint", || device.log().contains("still running"));
    assert_eq!(resolve(device.port), Some(OLD));

    let (from, to) = redirect(&text, upstream(NEW));
    let port = free_port();
    let also = format!("127.0.0.1:{}\n", device.port);
    let edited = text.replace(&from, &to);
    let edited = edited.replace(&also, &format!("{also}127.0.0.1:{port}\n"));
    std::fs::write(&device.config, &edited).unwrap();
    device.signal(libc::SIGHUP);
    let status = server.status("reloaded", |s| s.session != first.session);
    assert_eq!(status.running, rev(edited.as_bytes()));
    assert_eq!(status.txn.state, IDLE, "nobody's transaction");
    assert_eq!(resolve(device.port), Some(NEW));
    assert_eq!(resolve(port), Some(NEW), "the added address");
    assert!(device.child.try_wait().unwrap().is_none(), "same process");
    // Closed long before it would have been for being idle.
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(std::io::Read::read(&mut &conn, &mut [0; 1]).unwrap(), 0);

    // While a change is on trial, a reload here ends the trial.
    let (from, to) = redirect(&edited, upstream(OLD));
    server.answering = false;
    server.apply(&[(&from, &to)], 60);
    server.status("on trial", |s| s.txn.state == TRIAL);
    device.signal(libc::SIGHUP);
    let status = server.status("superseded", |s| s.txn.state == REVERTED);
    assert_eq!(status.running, rev(edited.as_bytes()));
    assert!(status.txn.message.contains("reloaded on the device"));
    assert_eq!(resolve(device.port), Some(NEW));
}

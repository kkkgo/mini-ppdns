// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Encrypted UDP telemetry, and the packets the control channel (see `remote`)
//! shares with it. <https://github.com/kkkgo/pplog_spec> defines the protocol.
//!
//! Packet = `Magic "PL"(2) ++ KeyHint(4) ++ Nonce(12)` (the 18-byte cleartext
//! header, also used as AEAD associated data) followed by
//! `ChaCha20-Poly1305( SeqNum(4) ++ Frame... )`, a frame being
//! `Type(1) ++ Len(2) ++ Body`. KeyHint is the start of the key (see [`Peer`]
//! for the keys) and Nonce = `SessionID(8) ++ SeqNum(4 BE)`. What is sent here
//! is one frame per packet; the type of a query entry is its level.

use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use domain::base::iana::Rtype;
use domain::base::rdata::ComposeRecordData;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::dns::OwnedRecord;
use crate::sync::Mutex;
use crate::{rng, zone};

const MAGIC0: u8 = 0x50; // 'P'
const MAGIC1: u8 = 0x4C; // 'L'
const HEADER_SIZE: usize = 18;
const AEAD_OVERHEAD: usize = 16;
/// SeqNum, and Type and Len of the one frame.
const INNER_HEADER_SIZE: usize = 7;
const MAX_PACKET_SIZE: usize = 1400;
const MAX_INNER_PAYLOAD: usize = room_in(MAX_PACKET_SIZE);
const FLAG_IPV6: u8 = 1;
/// Queued packets before telemetry starts dropping. Each is up to
/// `MAX_PACKET_SIZE`, so this also bounds what a stalled collector can pin.
const CHANNEL_SIZE: usize = 512;
const WRITE_TIMEOUT: Duration = Duration::from_millis(100);
/// Least spacing between attempts to reach a collector that cannot be reached:
/// each may cost a name lookup, and entries keep arriving meanwhile.
const RECONNECT_GAP: Duration = Duration::from_secs(10);
/// How long to go on with a socket nothing is wrong with. The lookup that comes
/// with a new one may be answered by this very process, and so be in the logs.
const RENEW_EVERY: Duration = Duration::from_secs(300);
pub const SEVERITY_INFO: u8 = 1;
pub const SEVERITY_WARN: u8 = 2;

// Route bytes.
pub const ROUTE_CACHE: u8 = 0;
pub const ROUTE_LOCAL: u8 = 1;
pub const ROUTE_FALL: u8 = 2;
pub const ROUTE_HOSTS: u8 = 3;
pub const ROUTE_FORCE_FALL: u8 = 4;
pub const ROUTE_HOOK_FALL: u8 = 5;
// Custom rcode bytes (outside the standard 0-23 range).
pub const RCODE_TIMEOUT: u8 = 0xFE;
pub const RCODE_NODATA: u8 = 0xFF;

/// Room for the body of the one frame of a packet of `size` bytes.
pub const fn room_in(size: usize) -> usize {
    size - HEADER_SIZE - AEAD_OVERHEAD - INNER_HEADER_SIZE
}

/// Parse a UUID string (hyphens optional) into 16 bytes.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    // len() counts bytes and the loop below slices by byte index, so non-ASCII
    // input of the right byte length would slice mid-character and panic.
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// A query telemetry entry (levels 1-4).
pub struct QueryEntry<'a> {
    pub client: IpAddr,
    pub qtype: u16,
    pub rcode: u8,
    pub route: u8,
    pub duration_ms: u16,
    /// The question name in wire form; the payload carries it in
    /// presentation form (see `encode::write_name`).
    pub qname_wire: &'a [u8],
    pub upstream: &'a str,
    pub answers: &'a [OwnedRecord],
    pub additional: &'a [OwnedRecord],
}

/// Clamp a duration to the `u16` millisecond field.
pub fn dur_to_ms(d: Duration) -> u16 {
    d.as_millis().min(0xFFFF) as u16
}

/// A payload queued for the sender task: what to seal, and at which level.
struct Outgoing {
    level: u8,
    payload: Vec<u8>,
}

/// The pplog server as one running configuration knows it: where it is, the
/// keys its UUID stands for, and a session of our own. Whatever is sent under
/// one configuration, by whichever task, belongs to that session, which is how
/// the server can tell the device a query log comes from.
pub struct Peer {
    pub server: String,
    pub uuid: [u8; 16],
    /// Seals what this device sends.
    up: Key,
    /// Opens what the server sends. A key of its own, so that a packet of ours
    /// sent back to us never passes for one from the server.
    down: Key,
    /// Session id, and number of the latest packet in it. Both together are a
    /// packet's nonce, so no pair may be used twice.
    latest: Mutex<Option<([u8; 8], u32)>>,
}

#[derive(Clone)]
struct Key {
    cipher: ChaCha20Poly1305,
    /// Its first bytes, which tell the receiver of a packet what key to use.
    hint: [u8; 4],
}

impl Key {
    /// The key for one direction, which `label` names.
    fn derive(label: &[u8], uuid: &[u8; 16]) -> Key {
        let key = Sha256::new()
            .chain_update(label)
            .chain_update(uuid)
            .finalize();
        Key {
            cipher: ChaCha20Poly1305::new(&key),
            hint: [key[0], key[1], key[2], key[3]],
        }
    }
}

/// The frames of a packet, as type and body. One that claims to be longer than
/// what is left ends the packet.
pub struct Frames<'a>(&'a [u8]);

impl<'a> Iterator for Frames<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let (&[kind, hi, lo], rest) = self.0.split_first_chunk::<3>()?;
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let (body, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some((kind, body))
    }
}

impl Peer {
    pub fn new(server: &str, uuid: [u8; 16]) -> Peer {
        Peer {
            server: server.to_string(),
            uuid,
            up: Key::derive(b"", &uuid),
            down: Key::derive(b"pplog-down", &uuid),
            latest: Mutex::new(None),
        }
    }

    /// The session id packets are sent under, from the first one on.
    pub fn session(&self) -> Option<[u8; 8]> {
        self.latest.lock().map(|(session, _)| session)
    }

    fn next_number(&self) -> Option<([u8; 8], u32)> {
        let mut latest = self.latest.lock();
        let next = latest.and_then(|(session, number)| Some((session, number.checked_add(1)?)));
        // The first one, or out of numbers: a fresh session id keeps the nonce
        // unique, but only if it is a random one.
        *latest = next.or_else(|| Some((rng::secure()?, 1)));
        *latest
    }

    /// Seal one frame into `packet`, in place of what it held. `None` if that
    /// is not possible, as before there are [random numbers](rng::secure).
    pub fn seal(&self, kind: u8, body: &[u8], packet: &mut Vec<u8>) -> Option<()> {
        let (session, seq) = self.next_number()?;
        packet.clear();
        packet.extend_from_slice(&[MAGIC0, MAGIC1]);
        packet.extend_from_slice(&self.up.hint);
        packet.extend_from_slice(&session);
        packet.extend_from_slice(&seq.to_be_bytes());
        // The header ends here; the rest is encrypted.
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.push(kind);
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(body);
        let (header, inner) = packet.split_at_mut(HEADER_SIZE);
        let nonce: [u8; 12] = header[6..].try_into().ok()?;
        // The header is the associated data, as the collector expects.
        let tag = self
            .up
            .cipher
            .encrypt_inout_detached(&Nonce::from(nonce), header, inner.into())
            .ok()?;
        packet.extend_from_slice(&tag);
        Some(())
    }

    /// Open a packet the server sealed, using `plain` for its content. `None`
    /// for anything else, whatever it is.
    pub fn open<'a>(&self, packet: &[u8], plain: &'a mut Vec<u8>) -> Option<Frames<'a>> {
        let (header, sealed) = packet.split_at_checked(HEADER_SIZE)?;
        if header[..2] != [MAGIC0, MAGIC1] || header[2..6] != self.down.hint {
            return None;
        }
        let nonce: [u8; 12] = header[6..].try_into().ok()?;
        plain.clear();
        plain.extend_from_slice(sealed);
        self.down
            .cipher
            .decrypt_in_place(&Nonce::from(nonce), header, plain)
            .ok()?;
        // The sequence number was authenticated with the header already.
        Some(Frames(plain.get(4..)?))
    }

    /// Connect a socket to the server. A name standing for several addresses
    /// is tried from its `nth` on, so a caller that hears nothing back can
    /// move past one that accepts packets and drops them.
    pub async fn connect(&self, nth: usize) -> io::Result<UdpSocket> {
        let mut addrs = zone::lookup(&self.server).await?;
        if !addrs.is_empty() {
            let first = nth % addrs.len();
            addrs.rotate_left(first);
        }
        let mut failed = io::Error::from(io::ErrorKind::NotFound);
        for addr in addrs {
            let any = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let connected = match UdpSocket::bind(any).await {
                Ok(sock) => sock.connect(addr).await.map(|()| sock),
                Err(e) => Err(e),
            };
            match connected {
                Ok(sock) => return Ok(sock),
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    /// This device as the server sees it, for tests that play the server.
    #[cfg(test)]
    pub fn other_end(&self) -> Peer {
        Peer {
            server: String::new(),
            uuid: self.uuid,
            up: self.down.clone(),
            down: self.up.clone(),
            latest: Mutex::new(None),
        }
    }
}

/// The sender task's socket. It is opened when there is something to send, not
/// at startup: the network may come up after this process does. And it is
/// replaced from time to time. A redialed uplink strands a socket on an address
/// the host no longer has, and the server's name may stand for another address
/// by now, without anything being said against the one it had.
struct Link {
    peer: Arc<Peer>,
    sock: Option<UdpSocket>,
    /// The attempt to get another socket, while there is one.
    dial: Option<JoinHandle<io::Result<UdpSocket>>>,
    /// When the last attempt ended.
    dialed: Option<Instant>,
    /// Whether nobody was listening at the other end of `sock`.
    refused: bool,
    /// Whether the log says that the server cannot be reached.
    warned: bool,
}

impl Link {
    fn new(peer: Arc<Peer>) -> Link {
        Link {
            peer,
            sock: None,
            dial: None,
            dialed: None,
            refused: false,
            warned: false,
        }
    }

    async fn socket(&mut self) -> Option<&UdpSocket> {
        let good = self.sock.is_some() && !self.refused;
        let gap = if good { RENEW_EVERY } else { RECONNECT_GAP };
        if self.dial.is_none() && self.dialed.is_none_or(|at| at.elapsed() >= gap) {
            let peer = self.peer.clone();
            self.dial = Some(tokio::spawn(async move { peer.connect(0).await }));
        }
        // Looking up a name can take many seconds, in which the queue would
        // fill up. So that is only waited for if there is no socket at all.
        let none = self.sock.is_none();
        if let Some(dial) = self.dial.take_if(|dial| none || dial.is_finished()) {
            match dial.await.unwrap_or_else(|e| Err(e.into())) {
                Ok(sock) => {
                    self.sock = Some(sock);
                    self.refused = false;
                    self.warned = false;
                }
                Err(e) if none && !self.warned => {
                    crate::log::warn(&format!(
                        "pplog: cannot reach {}, will keep trying: {e}",
                        self.peer.server
                    ));
                    self.warned = true;
                }
                Err(_) => {}
            }
            self.dialed = Some(Instant::now());
        }
        self.sock.as_ref()
    }

    async fn send(&mut self, packet: &[u8]) {
        let Some(sock) = self.socket().await else {
            return;
        };
        let sent = tokio::time::timeout(WRITE_TIMEOUT, sock.send(packet)).await;
        match sent {
            // The collector's answer to an earlier packet: it is down, or
            // somewhere else. Until that is clear this socket will do.
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => self.refused = true,
            Ok(Err(_)) => self.sock = None,
            _ => {}
        }
    }
}

/// Best-effort encrypted UDP reporter.
///
/// The query path only encodes a payload and queues it. Framing and sealing
/// (see [`Peer::seal`]) cost far more than everything else a report does, and
/// run in the sender task, off the receive loop that answers clients.
pub struct Reporter {
    level: u8,
    tx: mpsc::Sender<Outgoing>,
    // Unix time (seconds) of the last report; u32 for 32-bit MIPS (no 64-bit
    // atomics). Second granularity is fine for the heartbeat's liveness check.
    last_report: AtomicU32,
    heartbeat_secs: i64,
}

impl Reporter {
    /// Build a reporter for `peer` at `level` (1-5) and start its sender and
    /// heartbeat tasks. Both end once the reporter is dropped, after sending
    /// what is already queued.
    pub fn new(peer: Arc<Peer>, level: u8, heartbeat_secs: i64) -> Arc<Reporter> {
        let (tx, mut rx) = mpsc::channel::<Outgoing>(CHANNEL_SIZE);
        let mut link = Link::new(peer);
        tokio::spawn(async move {
            // One buffer for every packet, so sending one allocates nothing.
            let mut packet = Vec::with_capacity(MAX_PACKET_SIZE);
            while let Some(msg) = rx.recv().await {
                if link
                    .peer
                    .seal(msg.level, &msg.payload, &mut packet)
                    .is_some()
                {
                    link.send(&packet).await;
                }
            }
        });

        let reporter = Arc::new(Reporter {
            level,
            tx,
            last_report: AtomicU32::new(0),
            heartbeat_secs: heartbeat_secs.max(0),
        });

        if reporter.heartbeat_secs > 0 && reporter.level >= 2 {
            let interval = Duration::from_secs(reporter.heartbeat_secs as u64);
            tokio::spawn(heartbeat_loop(Arc::downgrade(&reporter), interval));
        }
        reporter
    }

    pub fn level(&self) -> u8 {
        self.level
    }

    /// Report a query entry (non-blocking; dropped if the channel is full).
    pub fn report(&self, entry: &QueryEntry) {
        let ts = now_secs();
        // Only written when the second actually turns over: every query on every
        // core touches this, and a store takes the cache line exclusively where
        // a load can share it.
        if self.last_report.load(Ordering::Relaxed) != ts {
            self.last_report.store(ts, Ordering::Relaxed);
        }
        // The queue slot is claimed before encoding: with the sender behind,
        // every entry would otherwise be encoded on the query path only to be
        // thrown away.
        let Ok(slot) = self.tx.try_reserve() else {
            return;
        };
        // Query entries max out at level 4 even when configured level is 5.
        let level = self.level.min(4);
        let (level, payload) = if level >= 3 {
            encode::fit_payload(entry, level, ts)
        } else {
            (level, encode::encode_query(entry, level, ts))
        };
        slot.send(Outgoing { level, payload });
    }

    /// Report a level-5 event (heartbeat, hook transitions, …). Sent only when
    /// the configured level is >= 2. Dropped when the queue is full, like a
    /// query entry: telemetry never stalls anything.
    pub fn report_event(&self, severity: u8, msg: &str) {
        if self.level < 2 {
            return;
        }
        let Ok(slot) = self.tx.try_reserve() else {
            return;
        };
        let payload = encode::encode_event(severity, msg, now_secs());
        slot.send(Outgoing { level: 5, payload });
    }

    fn heartbeat(&self) {
        // Skip if a real report already proved liveness this interval.
        let last = self.last_report.load(Ordering::Relaxed);
        let now = now_secs();
        if last > 0 && now >= last && (now - last) < self.heartbeat_secs as u32 {
            return;
        }
        let msg = format!("[pplog] heart_beat={}", self.heartbeat_secs);
        self.report_event(SEVERITY_INFO, &msg);
    }
}

/// Holds the reporter only while it beats, so that it can go away.
async fn heartbeat_loop(reporter: Weak<Reporter>, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Some(reporter) = reporter.upgrade() else {
            return;
        };
        reporter.heartbeat();
    }
}

fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

mod encode {
    use super::*;

    /// Encode a query entry at the given level.
    pub fn encode_query(e: &QueryEntry, level: u8, ts: u32) -> Vec<u8> {
        let ans: Vec<&OwnedRecord> = e.answers.iter().collect();
        let add: Vec<&OwnedRecord> = e.additional.iter().collect();
        encode_query_with(e, &ans, &add, level, ts)
    }

    #[cfg(test)]
    thread_local! {
        pub static ENCODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn encode_query_with(
        e: &QueryEntry,
        answers: &[&OwnedRecord],
        additional: &[&OwnedRecord],
        level: u8,
        ts: u32,
    ) -> Vec<u8> {
        #[cfg(test)]
        ENCODED.with(|n| n.set(n.get() + 1));
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&ts.to_be_bytes());

        // flags + client IP (4 or 16 bytes)
        let v6 = match e.client {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(_) => None,
                None => Some(v6),
            },
        };
        b.push(if v6.is_some() { FLAG_IPV6 } else { 0 });
        match (e.client, v6) {
            (_, Some(v6)) => b.extend_from_slice(&v6.octets()),
            (IpAddr::V4(v4), _) => b.extend_from_slice(&v4.octets()),
            (IpAddr::V6(mapped), _) => {
                b.extend_from_slice(&mapped.to_ipv4_mapped().expect("mapped").octets())
            }
        }

        b.extend_from_slice(&e.qtype.to_be_bytes());
        b.push(e.rcode);
        b.push(e.route);
        b.extend_from_slice(&e.duration_ms.to_be_bytes());

        // name in presentation form (no root dot), capped at 255 bytes
        let at = b.len();
        b.push(0);
        write_name(&mut b, e.qname_wire);
        let n = (b.len() - at - 1).min(255);
        b.truncate(at + 1 + n);
        b[at] = n as u8;

        if level < 2 {
            return b;
        }
        let ub = e.upstream.as_bytes();
        let un = ub.len().min(255);
        b.push(un as u8);
        b.extend_from_slice(&ub[..un]);

        if level < 3 {
            return b;
        }
        encode_rr_section(&mut b, answers);
        if level < 4 {
            return b;
        }
        encode_rr_section(&mut b, additional);
        b
    }

    /// Append a wire-form name in presentation form, without the root dot.
    /// Escaping matches the `domain` crate's `Display`: space, dot and
    /// backslash take a backslash, and anything outside printable ASCII
    /// becomes a three-digit `\\DDD` escape. The root name renders empty.
    pub fn write_name(b: &mut Vec<u8>, wire: &[u8]) {
        let mut i = 0;
        let mut first = true;
        while let Some(&len) = wire.get(i) {
            let len = usize::from(len);
            if len == 0 {
                break;
            }
            let Some(label) = wire.get(i + 1..i + 1 + len) else {
                break;
            };
            if !first {
                b.push(b'.');
            }
            first = false;
            for &c in label {
                match c {
                    b' ' | b'.' | b'\\' => b.extend_from_slice(&[b'\\', c]),
                    0x20..=0x7E => b.push(c),
                    _ => b.extend_from_slice(&[
                        b'\\',
                        b'0' + c / 100,
                        b'0' + (c / 10) % 10,
                        b'0' + c % 10,
                    ]),
                }
            }
            i += 1 + len;
        }
    }
    /// count(1) + per-RR: type(2) + ttl(4) + rdlen(2) + rdata. OPT is skipped.
    fn encode_rr_section(b: &mut Vec<u8>, records: &[&OwnedRecord]) {
        let count_idx = b.len();
        b.push(0);
        let mut written: u8 = 0;
        for r in records.iter() {
            if written == 255 {
                break;
            }
            if r.rtype() == Rtype::OPT {
                continue;
            }
            let mut rdata = Vec::new();
            if r.data().compose_rdata(&mut rdata).is_err() || rdata.len() > 0xFFFF {
                continue;
            }
            b.extend_from_slice(&r.rtype().to_int().to_be_bytes());
            b.extend_from_slice(&r.ttl().as_secs().to_be_bytes());
            b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            b.extend_from_slice(&rdata);
            written += 1;
        }
        b[count_idx] = written;
    }

    /// Re-encode with RR trimming so the payload fits `MAX_INNER_PAYLOAD`,
    /// using a priority order. Return the actual level with its payload so the
    /// packet header always describes the encoded RR sections.
    pub fn fit_payload(e: &QueryEntry, level: u8, ts: u32) -> (u8, Vec<u8>) {
        let full = encode_query(e, level, ts);
        if full.len() <= MAX_INNER_PAYLOAD || level < 3 {
            return (level, full);
        }
        let qtype = Rtype::from_int(e.qtype);
        let same: Vec<&OwnedRecord> = e
            .answers
            .iter()
            .filter(|r| r.rtype() != Rtype::OPT && r.rtype() == qtype)
            .collect();
        let diff: Vec<&OwnedRecord> = e
            .answers
            .iter()
            .filter(|r| r.rtype() != Rtype::OPT && r.rtype() != qtype)
            .collect();
        let extras: Vec<&OwnedRecord> = e
            .additional
            .iter()
            .filter(|r| r.rtype() != Rtype::OPT)
            .collect();

        // 1) trim same-type answers to 20/10/5/1.
        for &limit in &[20usize, 10, 5, 1] {
            if same.len() > limit {
                let mut a = same[..limit].to_vec();
                a.extend_from_slice(&diff);
                let n = encode_query_with(e, &a, &extras, level, ts);
                if n.len() <= MAX_INNER_PAYLOAD {
                    return (level, n);
                }
            }
        }
        // 2) drop the additional section (level 3).
        if level >= 4 {
            let mut a = same.clone();
            a.extend_from_slice(&diff);
            let n = encode_query_with(e, &a, &[], 3, ts);
            if n.len() <= MAX_INNER_PAYLOAD {
                return (3, n);
            }
        }
        // 3) same-type answers only.
        let n = encode_query_with(e, &same, &[], 3, ts);
        if n.len() <= MAX_INNER_PAYLOAD {
            return (3, n);
        }
        // 4) a single same-type answer.
        if same.len() > 1 {
            let n = encode_query_with(e, &same[..1], &[], 3, ts);
            if n.len() <= MAX_INNER_PAYLOAD {
                return (3, n);
            }
        }
        // Fallback: level 2 (no RR sections at all).
        (2, encode_query(e, 2, ts))
    }

    /// Level-5 event: ts(4) + severity(1) + message (capped).
    pub fn encode_event(severity: u8, msg: &str, ts: u32) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + msg.len());
        b.extend_from_slice(&ts.to_be_bytes());
        b.push(severity);
        let mb = msg.as_bytes();
        let max = MAX_INNER_PAYLOAD - 5;
        let n = mb.len().min(max);
        b.extend_from_slice(&mb[..n]);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, Payload};
    use domain::base::iana::Class;
    use domain::base::{Name, Ttl};
    use domain::rdata::{AllRecordData, Txt, A};
    use std::str::FromStr;

    /// A reporter whose sender never drains its queue of `depth` slots.
    fn stalled_reporter(level: u8, depth: usize) -> (Reporter, mpsc::Receiver<Outgoing>) {
        let (tx, rx) = mpsc::channel(depth);
        let rep = Reporter {
            level,
            tx,
            last_report: AtomicU32::new(0),
            heartbeat_secs: 0,
        };
        (rep, rx)
    }

    /// With the queue full, an entry is dropped before it is encoded: the
    /// encoding — RR serialization and trimming, several passes for a large
    /// answer — runs on the query path, and doing it for an entry that cannot
    /// be queued is pure waste exactly when the reporter is already behind.
    #[test]
    fn a_full_queue_drops_entries_without_encoding_them() {
        let (rep, mut rx) = stalled_reporter(4, 1);
        let answers = vec![large_txt_record(), a_record()];
        let entry = QueryEntry {
            client: "10.0.0.2".parse().unwrap(),
            qtype: 16,
            rcode: 0,
            route: ROUTE_LOCAL,
            duration_ms: 3,
            qname_wire: b"\x07example\x03com\x00",
            upstream: "udp://10.0.0.1:53",
            answers: &answers,
            additional: &[],
        };
        let encoded = || encode::ENCODED.with(|n| n.get());

        rep.report(&entry);
        assert!(
            encoded() > 0,
            "the first entry fits the queue and is encoded"
        );
        let before = encoded();
        for _ in 0..100 {
            rep.report(&entry);
        }
        assert_eq!(
            encoded(),
            before,
            "entries that cannot be queued were encoded"
        );
        rep.report_event(SEVERITY_INFO, "dropped too");

        // Exactly the one that fit was queued: the query entry, not the event.
        let queued = rx.try_recv().expect("the first entry");
        assert!(queued.level < 5, "level {}", queued.level);
        assert!(rx.try_recv().is_err());

        // Room again: the next one goes through.
        rep.report(&entry);
        assert!(rx.try_recv().is_ok());
    }

    fn a_record() -> OwnedRecord {
        OwnedRecord::new(
            Name::<Vec<u8>>::from_str("example.com.").unwrap(),
            Class::IN,
            Ttl::from_secs(300),
            AllRecordData::A(A::from_octets(10, 0, 0, 1)),
        )
    }

    fn large_txt_record() -> OwnedRecord {
        let mut bytes = Vec::new();
        for _ in 0..6 {
            bytes.push(255);
            bytes.extend(std::iter::repeat_n(b'x', 255));
        }
        OwnedRecord::new(
            Name::<Vec<u8>>::from_str("example.com.").unwrap(),
            Class::IN,
            Ttl::from_secs(300),
            AllRecordData::Txt(Txt::from_octets(bytes).unwrap()),
        )
    }

    // Parse according to the advertised level, including every length field
    // and RR section. Missing section counts and trailing data both fail.
    fn query_section_counts(mut payload: &[u8], level: u8) -> [usize; 2] {
        fn take<'a>(payload: &mut &'a [u8], len: usize) -> &'a [u8] {
            let (head, tail) = payload.split_at_checked(len).expect("truncated payload");
            *payload = tail;
            head
        }

        take(&mut payload, 4); // timestamp
        let flags = take(&mut payload, 1)[0];
        take(&mut payload, if flags & FLAG_IPV6 != 0 { 16 } else { 4 });
        take(&mut payload, 6); // qtype, rcode, route, duration
        let name_len = usize::from(take(&mut payload, 1)[0]);
        take(&mut payload, name_len);
        if level >= 2 {
            let upstream_len = usize::from(take(&mut payload, 1)[0]);
            take(&mut payload, upstream_len);
        }
        let mut counts = [0; 2];
        for (i, count) in counts.iter_mut().enumerate() {
            if level >= 3 + i as u8 {
                *count = usize::from(take(&mut payload, 1)[0]);
                for _ in 0..*count {
                    let rr_header = take(&mut payload, 8);
                    let rdlen = usize::from(u16::from_be_bytes([rr_header[6], rr_header[7]]));
                    take(&mut payload, rdlen);
                }
            }
        }
        assert!(payload.is_empty(), "trailing payload bytes");
        counts
    }

    fn verify_reported_query(
        configured_level: u8,
        expected_level: u8,
        qtype: u16,
        answers: &[OwnedRecord],
        additional: &[OwnedRecord],
        expected_counts: [usize; 2],
    ) {
        let entry = QueryEntry {
            client: "127.0.0.1".parse().unwrap(),
            qtype,
            rcode: 0,
            route: ROUTE_LOCAL,
            duration_ms: 5,
            qname_wire: b"\x07example\x03com\x00",
            upstream: "127.0.0.1:53",
            answers,
            additional,
        };
        let (tx, mut rx) = mpsc::channel(1);
        let reporter = Reporter {
            level: configured_level,
            tx,
            last_report: AtomicU32::new(0),
            heartbeat_secs: 0,
        };
        reporter.report(&entry);
        let outgoing = rx.try_recv().expect("query queued");
        assert_eq!(reporter.level(), configured_level);
        let peer = Peer::new("", [0x12; 16]);
        let (mut packet, mut plain) = (Vec::new(), Vec::new());
        peer.seal(outgoing.level, &outgoing.payload, &mut packet)
            .unwrap();
        assert!(packet.len() <= MAX_PACKET_SIZE);
        let collector = peer.other_end();
        let mut frames = collector
            .open(&packet, &mut plain)
            .expect("collector decrypts query");
        let (level, payload) = frames.next().expect("a frame");
        assert!(frames.next().is_none(), "one frame per packet");
        assert_eq!(payload.len(), outgoing.payload.len());
        assert_eq!(level, expected_level, "advertised query level");
        assert_eq!(query_section_counts(payload, level), expected_counts);
    }

    #[test]
    fn reported_query_drops_additional_and_advertises_level3() {
        verify_reported_query(4, 3, 1, &[a_record()], &vec![a_record(); 120], [1, 0]);
    }

    #[test]
    fn reported_query_level3_falls_back_to_level2() {
        verify_reported_query(3, 2, 16, &[large_txt_record()], &[], [0, 0]);
    }

    #[test]
    fn reported_query_level4_falls_back_to_level2() {
        verify_reported_query(4, 2, 16, &[large_txt_record()], &[], [0, 0]);
    }

    #[test]
    fn reported_query_keeps_level_when_payload_fits() {
        for configured in 1..=5 {
            let counts = [usize::from(configured >= 3), usize::from(configured >= 4)];
            verify_reported_query(
                configured,
                configured.min(4),
                1,
                &[a_record()],
                &[a_record()],
                counts,
            );
        }
    }

    #[test]
    fn reported_query_trims_answers_before_downgrading_level() {
        verify_reported_query(4, 4, 1, &vec![a_record(); 120], &[a_record()], [20, 1]);
    }

    #[test]
    fn reported_query_drops_other_types_and_advertises_level3() {
        verify_reported_query(4, 3, 1, &[a_record(), large_txt_record()], &[], [1, 0]);
    }

    #[test]
    fn reported_query_keeps_single_answer_and_advertises_level3() {
        let mut answers = vec![a_record(); 120];
        answers.push(large_txt_record());
        verify_reported_query(4, 3, 1, &answers, &[], [1, 0]);
    }

    #[test]
    fn uuid_parsing() {
        assert_eq!(
            parse_uuid("00112233-4455-6677-8899-aabbccddeeff"),
            Some([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ])
        );
        assert!(parse_uuid("too-short").is_none());
        // 32 *bytes* of non-ASCII must be rejected, not sliced (would panic).
        assert!(parse_uuid("€€€€€€€€€€aa").is_none());
    }

    #[test]
    fn encode_query_level1_layout() {
        let e = QueryEntry {
            client: "1.2.3.4".parse().unwrap(),
            qtype: 1,
            rcode: 0,
            route: ROUTE_LOCAL,
            duration_ms: 5,
            qname_wire: b"\x07example\x03com\x00",
            upstream: "",
            answers: &[],
            additional: &[],
        };
        let out = encode::encode_query(&e, 1, 0x1122_3344);
        assert_eq!(&out[0..4], &[0x11, 0x22, 0x33, 0x44]); // ts
        assert_eq!(out[4], 0); // flags: IPv4
        assert_eq!(&out[5..9], &[1, 2, 3, 4]); // client
        assert_eq!(&out[9..11], &[0, 1]); // qtype
        assert_eq!(out[11], 0); // rcode
        assert_eq!(out[12], ROUTE_LOCAL); // route
        assert_eq!(&out[13..15], &[0, 5]); // duration
        assert_eq!(out[15], 11); // name len ("example.com", dot stripped)
        assert_eq!(&out[16..27], b"example.com");
        assert_eq!(out.len(), 27); // level 1 stops after the name
    }

    #[test]
    fn encode_query_ipv6_flag_and_upstream() {
        let e = QueryEntry {
            client: "2001:db8::1".parse().unwrap(),
            qtype: 28,
            rcode: RCODE_NODATA,
            route: ROUTE_FALL,
            duration_ms: 0,
            qname_wire: b"\x01x\x00",
            upstream: "1.1.1.1:53",
            answers: &[],
            additional: &[],
        };
        let out = encode::encode_query(&e, 2, 0);
        assert_eq!(out[4], FLAG_IPV6);
        // ts(4)+flags(1)+ip(16)+qtype(2)+rcode(1)+route(1)+dur(2)+namelen(1)+"x"(1)
        let up_len_idx = 4 + 1 + 16 + 2 + 1 + 1 + 2 + 1 + 1;
        assert_eq!(out[up_len_idx] as usize, "1.1.1.1:53".len());
    }

    /// Seal through production code and take the packet apart by hand, the way
    /// the specification describes it.
    #[test]
    fn a_sealed_packet_is_what_a_collector_decrypts() {
        let uuid = parse_uuid("00112233445566778899aabbccddeeff").unwrap();
        let hash = Sha256::digest(uuid);
        let cipher = ChaCha20Poly1305::new_from_slice(&hash).unwrap();
        let peer = Peer::new("", uuid);
        let mut seen_nonces = std::collections::HashSet::new();
        let mut pkt = Vec::new();
        for (i, payload) in [
            b"hello-telemetry".to_vec(),
            Vec::new(),
            vec![0xA5; MAX_INNER_PAYLOAD],
            b"third".to_vec(),
        ]
        .into_iter()
        .enumerate()
        {
            let level = (i as u8 % 5) + 1;
            peer.seal(level, &payload, &mut pkt).expect("sealed");
            assert!(
                pkt.len() <= MAX_PACKET_SIZE,
                "packet {i} overruns the datagram"
            );
            assert_eq!(&pkt[..2], &[MAGIC0, MAGIC1]);
            assert_eq!(&pkt[2..6], &hash[..4], "key hint");
            assert_eq!(pkt[6..14], peer.session().unwrap(), "session id");
            let header = &pkt[..HEADER_SIZE];
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&pkt[6..18]);
            assert!(seen_nonces.insert(nonce), "a nonce repeated");
            let pt = cipher
                .decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &pkt[HEADER_SIZE..],
                        aad: header,
                    },
                )
                .expect("collector decrypts with the header as AAD");
            let seq = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
            assert_eq!(seq, i as u32 + 1, "sequence numbers run in order");
            // The nonce carries the same sequence number as the sealed body.
            assert_eq!(&nonce[8..], &seq.to_be_bytes());
            assert_eq!(pt[4], level);
            assert_eq!(
                u16::from_be_bytes([pt[5], pt[6]]) as usize,
                payload.len(),
                "declared payload length"
            );
            assert_eq!(&pt[INNER_HEADER_SIZE..], &payload[..]);
        }
    }

    #[test]
    fn only_the_servers_packets_open() {
        let device = Peer::new("", [7; 16]);
        let server = device.other_end();
        let mut packet = Vec::new();
        let opens = |packet: &[u8]| {
            let mut plain = Vec::new();
            let frames = device.open(packet, &mut plain);
            frames.map(|f| {
                f.map(|(kind, body)| (kind, body.to_vec()))
                    .collect::<Vec<_>>()
            })
        };
        server.seal(31, b"command", &mut packet).unwrap();
        assert_eq!(opens(&packet), Some(vec![(31, b"command".to_vec())]));

        // Any bit of it changed, or any of it missing.
        for i in 0..packet.len() {
            let mut bad = packet.clone();
            bad[i] ^= 1;
            assert_eq!(opens(&bad), None, "byte {i} changed");
            assert_eq!(opens(&packet[..i]), None, "cut at {i}");
        }
        let mut long = packet.clone();
        long.push(0);
        assert_eq!(opens(&long), None);

        // Our own packet sent back to us, and a server of another UUID.
        device.seal(31, b"command", &mut packet).unwrap();
        assert_eq!(opens(&packet), None, "reflected");
        packet[2..6].copy_from_slice(&device.down.hint);
        assert_eq!(opens(&packet), None, "with a forged hint");
        let stranger = Peer::new("", [8; 16]).other_end();
        stranger.seal(31, b"command", &mut packet).unwrap();
        assert_eq!(opens(&packet), None, "another UUID");
    }

    /// The packets in the protocol document's appendix. They come from another
    /// implementation, so they check keys, framing and sealing alike.
    #[test]
    fn packets_are_the_ones_in_the_document() {
        let uuid = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let device = Peer::new("", uuid);
        let server = device.other_end();
        *device.latest.lock() = Some(([1, 2, 3, 4, 5, 6, 7, 8], 0));
        *server.latest.lock() = Some(([17, 18, 19, 20, 21, 22, 23, 24], 0));

        let event = encode::encode_event(SEVERITY_INFO, "hello", 1_700_000_000);
        let status = unhex(
            "01 a1a2a3a4a5a6a7a8 00 00000e10 7668561a909d4a1c 7668561a909d4a1c
             00000007 03 7668561a909d4a1c 0000 06 726f75746572
             0a 6d696e692d7070646e73 03 312e30 09 646e732c7174696d65",
        );
        let command = unhex("0102030405060708 00000009 02 7668561a909d4a1c 00000006 00000064");
        let reply = unhex("00000009 02 00 00000006 31302e302e302e380a");
        let mut packet = Vec::new();
        for (from, kind, body, want) in [
            (
                &device,
                5,
                &event,
                "504ca8faed6a010203040506070800000001b96263ae5c3e7078bcdfa8616a7993c813458134956b
                 a08a48b8a50394b12c2488",
            ),
            (
                &device,
                30,
                &status,
                "504ca8faed6a0102030405060708000000028e99676cd65f74991e6d21452eb0fe05b5edc9ab3103
                 9631ab0430db844b3c3ac1cabc188250e3ff30ca64db8bd10c7a2abcef3ed5cf8e99cd637d863b44
                 87844fec36d36d6821a8dd6b3a65460c5abd1dc96eb42a03bdcfa3939b87edd8cf3dcef61afb",
            ),
            (
                &server,
                31,
                &command,
                "504ce51924f6111213141516171800000001b65f71cfcde6b047b5cb14f01ff717c9eaf160318413
                 515a8bb332bc4cec9d174226e3d372398646241d9c0b56636bb2af968bcd",
            ),
            (
                &device,
                32,
                &reply,
                "504ca8faed6a0102030405060708000000034f61f63cd86dec66a707619496333227f86ec1cfcc34
                 e6e3ee19f2240c73cc0342a926746def29c8a50f",
            ),
        ] {
            from.seal(kind, body, &mut packet).unwrap();
            assert_eq!(packet, unhex(want), "type {kind}");
        }
    }

    fn unhex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        let byte = |two: &[u8]| u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16);
        digits.chunks(2).map(|two| byte(two).unwrap()).collect()
    }

    #[test]
    fn a_packet_is_read_frame_by_frame_until_one_does_not_fit() {
        let frames = |bytes: &[u8]| -> Vec<(u8, usize)> {
            Frames(bytes)
                .map(|(kind, body)| (kind, body.len()))
                .collect()
        };
        assert_eq!(frames(&[]), []);
        assert_eq!(
            frames(&[9, 0, 2, 1, 1, 8, 0, 0, 7, 0, 1, 5]),
            [(9, 2), (8, 0), (7, 1)]
        );
        assert_eq!(frames(&[9, 0, 1, 1, 8, 0, 2, 1]), [(9, 1)], "cut short");
        assert_eq!(
            frames(&[9, 0, 1, 1, 8, 0]),
            [(9, 1)],
            "no room for a header"
        );
        assert_eq!(frames(&[9, 0xff, 0xff, 1]), []);
    }

    /// A collector, and a peer that has it for a server.
    async fn collector() -> (UdpSocket, Arc<Peer>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        (sock, Arc::new(Peer::new(&addr, [9; 16])))
    }

    /// Whether anything has come in at `sock`, which is taken out of it.
    fn heard(sock: &UdpSocket) -> bool {
        let mut any = false;
        while sock.try_recv_from(&mut [0; 9]).is_ok() {
            any = true;
        }
        any
    }

    /// Send through `link` until `sock` hears of it; `false` if it never does.
    async fn reaches(link: &mut Link, sock: &UdpSocket) -> bool {
        for _ in 0..50 {
            link.send(b"packet").await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            if heard(sock) {
                return true;
            }
        }
        false
    }

    /// Another peer in the link stands in for a name that has come to stand for
    /// another address.
    #[tokio::test]
    async fn a_collector_that_has_moved_is_found_again() {
        let (first, peer) = collector().await;
        let (second, moved) = collector().await;
        let mut link = Link::new(peer);
        assert!(reaches(&mut link, &first).await);
        link.peer = moved.clone();
        assert!(!reaches(&mut link, &second).await, "looked up every time");
        assert!(heard(&first), "it is still the one to send to");
        *link.dialed.as_mut().unwrap() -= RENEW_EVERY;
        assert!(reaches(&mut link, &second).await);

        // Told that nobody is there, it does not wait that long.
        drop(second);
        let (third, moved) = collector().await;
        link.peer = moved;
        assert!(!reaches(&mut link, &third).await, "but not at once either");
        *link.dialed.as_mut().unwrap() -= RECONNECT_GAP;
        assert!(reaches(&mut link, &third).await);
    }

    #[tokio::test]
    async fn a_collector_is_kept_while_its_name_cannot_be_looked_up() {
        let (sock, peer) = collector().await;
        let mut link = Link::new(peer);
        assert!(reaches(&mut link, &sock).await);
        link.peer = Arc::new(Peer::new("no port", [9; 16]));
        for _ in 0..3 {
            *link.dialed.as_mut().unwrap() -= RENEW_EVERY;
            assert!(reaches(&mut link, &sock).await);
        }
        // Nor does anything wait for a lookup that does not come to an end.
        link.dial = Some(tokio::spawn(std::future::pending()));
        let sent = tokio::time::timeout(Duration::from_secs(5), reaches(&mut link, &sock));
        assert!(sent.await.expect("the lookup is in the way"));
    }

    #[tokio::test]
    async fn a_reporter_sends_once_the_collector_can_be_reached() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let peer = Arc::new(Peer::new(&addr, [9; 16]));
        let collector = peer.other_end();
        let reporter = Reporter::new(peer.clone(), 2, 0);
        reporter.report_event(SEVERITY_WARN, "first");
        reporter.report_event(SEVERITY_INFO, "second");
        // What is queued is sent even though nobody holds the reporter any more.
        drop(reporter);
        let (mut buf, mut plain) = ([0u8; 1500], Vec::new());
        for want in ["first", "second"] {
            let recv = server.recv_from(&mut buf);
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), recv)
                .await
                .expect("a packet")
                .unwrap();
            let mut frames = collector.open(&buf[..n], &mut plain).unwrap();
            let (kind, body) = frames.next().unwrap();
            assert_eq!((kind, &body[5..]), (5, want.as_bytes()));
        }
        // The sender task held the last other handle; it is gone with it.
        for _ in 0..500 {
            if Arc::strong_count(&peer) == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the sender task outlived its reporter");
    }

    #[test]
    fn an_over_long_name_is_capped_to_the_length_byte() {
        // Every byte escapes to four, so this renders far past 255 and the
        // payload's one-byte length must still describe what follows.
        let mut wire = Vec::new();
        for _ in 0..4 {
            wire.push(60u8);
            wire.extend(std::iter::repeat_n(0u8, 60));
        }
        wire.push(0);
        let e = QueryEntry {
            client: "1.2.3.4".parse().unwrap(),
            qtype: 1,
            rcode: 0,
            route: ROUTE_LOCAL,
            duration_ms: 0,
            qname_wire: &wire,
            upstream: "",
            answers: &[],
            additional: &[],
        };
        let out = encode::encode_query(&e, 1, 0);
        assert_eq!(out[15], 255, "length byte");
        assert_eq!(out.len(), 16 + 255, "name truncated to the declared length");
    }

    #[test]
    fn rendered_names_match_the_display_they_replaced() {
        use domain::base::Name;
        // Names built from the bytes that make rendering interesting: the
        // escaped characters, the printable range, and everything outside it.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut compared = 0;
        let mut escaped = 0;
        for round in 0..20_000u32 {
            let mut wire: Vec<u8> = Vec::new();
            if round > 0 {
                for _ in 0..1 + rng() % 4 {
                    let len = 1 + (rng() % 9) as usize;
                    if wire.len() + len + 2 > 255 {
                        break;
                    }
                    wire.push(len as u8);
                    for _ in 0..len {
                        wire.push(match rng() % 8 {
                            0 => b'.',
                            1 => b'\\',
                            2 => b' ',
                            3 => (rng() % 256) as u8,
                            4 => 0x7F,
                            _ => b"abzAZ09-_*"[(rng() % 10) as usize],
                        });
                    }
                }
            }
            wire.push(0); // root, and for round 0 the root name itself
            let Ok(name) = Name::from_octets(wire.clone()) else {
                continue;
            };
            // `Display` already omits the root dot, except for the root
            // name itself, which the payload carries as an empty name.
            let shown = name.to_string();
            let want = if name.is_root() { "" } else { shown.as_str() };
            let mut got = Vec::new();
            encode::write_name(&mut got, &wire);
            assert_eq!(String::from_utf8_lossy(&got), want, "wire={wire:?}");
            compared += 1;
            escaped += usize::from(got.contains(&b'\\'));
        }
        assert!(compared > 10_000, "only {compared} names compared");
        assert!(escaped > 1_000, "only {escaped} names exercised an escape");
    }

    #[test]
    fn a_wrapped_sequence_starts_a_new_session() {
        let peer = Peer::new("", [1; 16]);
        assert_eq!(peer.session(), None);
        let before = rng::secure().unwrap();
        *peer.latest.lock() = Some((before, u32::MAX - 1));
        let mut packet = Vec::new();
        peer.seal(1, b"x", &mut packet).expect("sealed");
        assert_eq!(packet[6..14], before);
        assert_eq!(packet[14..18], u32::MAX.to_be_bytes());
        // Reusing (session id, seq) would reuse a nonce, which breaks the AEAD.
        peer.seal(1, b"x", &mut packet).expect("sealed");
        assert_eq!(packet[14..18], 1u32.to_be_bytes(), "seq restarts at 1");
        assert_ne!(packet[6..14], before, "with a fresh session id");
        assert_eq!(packet[6..14], peer.session().unwrap());
    }
}

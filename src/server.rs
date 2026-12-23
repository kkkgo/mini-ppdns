// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Tokio UDP/TCP front-ends.
//!
//! Each listen address runs a UDP receive loop and a TCP accept loop. Handling
//! is bounded by a per-protocol semaphore (UDP and TCP have separate pools so
//! neither can starve the other) and stops cleanly when the shutdown watch
//! flips. UDP sheds load by *dropping* excess datagrams (never stalling
//! intake); TCP back-pressures only the offending connection.
//!
//! Sockets are borrowed, not owned: when another configuration takes over, its
//! loops are already receiving on the same ones when these stop.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

use crate::handler::{FastOutcome, Handler};
use crate::util::unmap_ip;

const UDP_RECV_BUF: usize = 4096;
/// The receive loop builds inline replies in one buffer it keeps across
/// datagrams. An answer built past this size (the uncompressed form of an
/// oversized answer is assembled before truncation) is not kept for the life
/// of the loop: the buffer is replaced once the reply is sent.
const UDP_REPLY_BUF_RETAIN: usize = 4 * UDP_RECV_BUF;
const TCP_IDLE: Duration = Duration::from_secs(3);
/// Cap on an accepted TCP query. Real queries are a few hundred bytes even
/// with EDNS + TSIG; honoring the full 64 KiB a length prefix can claim would
/// let a connection flood pin MAX_TCP_CONNS × 64 KiB (~128 MiB) of buffers.
const TCP_MAX_QUERY: usize = 4096;
/// Queries from one connection that may be in flight at once.
const TCP_PIPELINE: usize = 16;
/// The connection writer packs answers that are already waiting into one
/// write until the batch reaches this size; a single answer of any length
/// still goes out whole.
const TCP_WRITE_BATCH: usize = 16 * 1024;
/// A connection's frame buffer grown past this by a large answer is not kept
/// for the rest of the connection: up to `MAX_TCP_CONNS` writers hold one.
const TCP_FRAME_RETAIN: usize = 4096;
/// How long the accept loop pauses after an accept failed for want of a
/// resource. Such a failure leaves the connection queued and the listener
/// readable, so retrying at once spins on the same error, burning the CPU the
/// in-flight queries need to finish and release their descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

type Shutdown = watch::Receiver<bool>;

/// Whether an accept error is the process running out of descriptors or
/// memory, rather than one connection going wrong (`ECONNABORTED` and friends,
/// where the next accept makes progress).
fn accept_exhausted(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

fn is_shutdown(rx: &Shutdown) -> bool {
    *rx.borrow()
}

/// UDP receive loop: no-IO queries (static rewrite / cache hit) are answered
/// inline — profiling showed per-datagram `tokio::spawn` dominating CPU on the
/// hot path — and only queries needing upstream IO spawn a handler task.
pub async fn serve_udp(
    sock: Arc<UdpSocket>,
    handler: Arc<Handler>,
    sem: Arc<Semaphore>,
    mut shutdown: Shutdown,
) {
    let mut buf = vec![0u8; UDP_RECV_BUF];
    let mut reply = Vec::with_capacity(usize::from(crate::dns::MAX_UDP_RESPONSE));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if is_shutdown(&shutdown) { break; }
            }
            res = sock.recv_from(&mut buf) => {
                let (n, peer) = match res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let client = unmap_ip(peer.ip());
                // Synchronous, bounded (~µs) fast path: parse + static rewrite +
                // cache lookup. Running it inline avoids the per-task spawn and
                // wakeup cost, and keeps cache hits served even while the permit
                // pool is drained by a stalled upstream.
                match handler.process_fast(&buf[..n], client, true, &mut reply) {
                    FastOutcome::Reply => {
                        // try_send_to never blocks intake; a full socket send
                        // buffer (rare for UDP) drops the reply — client retries.
                        let _ = sock.try_send_to(&reply, peer);
                        if reply.capacity() > UDP_REPLY_BUF_RETAIN {
                            reply = Vec::with_capacity(usize::from(crate::dns::MAX_UDP_RESPONSE));
                        }
                    }
                    FastOutcome::Drop => {}
                    FastOutcome::Pending(p) => {
                        // Non-blocking permit: when the UDP pool is saturated we
                        // drop this datagram and immediately go back to receiving.
                        // This keeps intake responsive under overload (no global
                        // 2.5s stall while a slow upstream holds permits) and
                        // leans on client retry.
                        let Ok(permit) = sem.clone().try_acquire_owned() else { continue };
                        let handler = handler.clone();
                        let sock = sock.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(resp) = handler.process_slow(p, client).await {
                                let _ = sock.send_to(&resp, peer).await;
                            }
                        });
                    }
                }
            }
        }
    }
}

/// TCP accept loop: one connection → a task that serves length-prefixed
/// queries until idle or closed.
///
/// `conn_sem` caps the number of *concurrent connections* (distinct from the
/// per-query `sem`): on saturation the new connection is dropped rather than
/// spawning an unbounded task, so a connection flood — e.g. many sockets that
/// send a length prefix then stall — can't exhaust tasks/memory. This mirrors
/// the UDP shed.
pub async fn serve_tcp(
    listener: Arc<TcpListener>,
    handler: Arc<Handler>,
    sem: Arc<Semaphore>,
    conn_sem: Arc<Semaphore>,
    mut shutdown: Shutdown,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if is_shutdown(&shutdown) { break; }
            }
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        if accept_exhausted(&e) {
                            tokio::time::sleep(ACCEPT_BACKOFF).await;
                        }
                        continue;
                    }
                };
                // Drop the connection when the pool is full (client may retry).
                let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let handler = handler.clone();
                let sem = sem.clone();
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _conn_permit = conn_permit;
                    handle_tcp_conn(stream, unmap_ip(peer.ip()), handler, sem, shutdown).await;
                });
            }
        }
    }
}

/// Append `msg` to `frame` with its RFC 1035 §4.2.2 length prefix. Returns
/// false, appending nothing, for a message the 2-byte prefix cannot carry.
fn append_frame(frame: &mut Vec<u8>, msg: &[u8]) -> bool {
    let Ok(len) = u16::try_from(msg.len()) else {
        return false;
    };
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(msg);
    true
}

/// The single writer of one connection: pipelined queries finish out of order
/// — that is the point (RFC 7766 §6.2.1.1) — and two of them must never
/// interleave halves of a message on the wire.
///
/// Prefix and message leave in one write. Split, the prefix goes out alone
/// and Nagle holds the message back until the peer acknowledges it, which a
/// delayed-ACK peer does only after its timer fires. Answers already queued
/// join the same write, so a pipelined burst costs one send.
///
/// Ends after a message that cannot be framed, a failed or stalled write, or
/// once every sender has dropped its handle.
async fn write_responses<W>(mut wr: W, mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut frame = Vec::new();
    while let Some(first) = rx.recv().await {
        frame.clear();
        let mut framable = append_frame(&mut frame, &first);
        while framable && frame.len() < TCP_WRITE_BATCH {
            let Ok(next) = rx.try_recv() else { break };
            framable = append_frame(&mut frame, &next);
        }
        // Bound the write like the reads: a client that stops reading would
        // otherwise park this task — and its connection permit — forever once
        // the socket send buffer fills.
        let write = async {
            wr.write_all(&frame).await?;
            wr.flush().await
        };
        if !matches!(tokio::time::timeout(TCP_IDLE, write).await, Ok(Ok(()))) || !framable {
            break;
        }
        if frame.capacity() > TCP_FRAME_RETAIN {
            frame = Vec::new();
        }
    }
}

/// Serve one connection until it goes idle, closes, or `shutdown` flips. The
/// last matters for a client that never pauses: its connection would otherwise
/// go on being answered by a configuration that has been replaced.
async fn handle_tcp_conn(
    stream: TcpStream,
    client: std::net::IpAddr,
    handler: Arc<Handler>,
    sem: Arc<Semaphore>,
    mut shutdown: Shutdown,
) {
    // Answers that finish while an earlier one is still unacknowledged must
    // not wait for the peer's delayed ACK.
    let _ = stream.set_nodelay(true);
    let (mut rd, wr) = stream.into_split();
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(TCP_PIPELINE);
    let writer = tokio::spawn(write_responses(wr, rx));
    // Queries from this connection that may be in flight at once. Reading
    // pauses while this many are outstanding: pipelining must not let one
    // connection spawn tasks without limit.
    let inflight = Arc::new(Semaphore::new(TCP_PIPELINE));
    loop {
        let mut len_buf = [0u8; 2];
        // Idle timeout closes lingering connections.
        let read = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => break,
            read = tokio::time::timeout(TCP_IDLE, rd.read_exact(&mut len_buf)) => read,
        };
        match read {
            Ok(Ok(_)) => {}
            _ => break, // idle, EOF, or error
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > TCP_MAX_QUERY {
            break;
        }
        let mut req = vec![0u8; len];
        // Bound the body read too (not only the length read above): a client
        // that sends the 2-byte length then stalls must not park this task
        // forever (slow-loris). Reuse the idle timeout.
        match tokio::time::timeout(TCP_IDLE, rd.read_exact(&mut req)).await {
            Ok(Ok(_)) => {}
            _ => break, // timed out, EOF, or error
        }
        // No-IO answers (cache hit, static rewrite) are microseconds: they
        // cannot head-of-line block anything, and a task per query would cost
        // more than the work.
        let mut out = Vec::new();
        match handler.process_fast(&req, client, false, &mut out) {
            FastOutcome::Reply => {
                if tx.send(out).await.is_err() {
                    break;
                }
            }
            FastOutcome::Drop => {}
            FastOutcome::Pending(p) => {
                // Both waits back-pressure only this connection: the per-query
                // pool is TCP's own (UDP intake is unaffected), and the wait is
                // bounded by the handler's own deadlines.
                let Ok(slot) = inflight.clone().acquire_owned().await else {
                    break;
                };
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    break;
                };
                let handler = handler.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let _permit = permit;
                    if let Some(resp) = handler.process_slow(p, client).await {
                        let _ = tx.send(resp).await;
                    }
                });
            }
        }
    }
    // Stop reading, but answer what was already accepted (RFC 7766 §6.2.4):
    // the writer ends once every sender — this loop and each in-flight query —
    // has dropped its handle.
    drop(tx);
    let _ = writer.await;
}
#[cfg(test)]
mod tests {
    use super::*;

    /// `www.example.com.` in wire form.
    const NAME: &[u8] = b"\x03www\x07example\x03com\x00";

    fn query_bytes(id: u16, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(NAME);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    /// An upstream that answers every query with one A record, `delay` late.
    async fn slow_upstream(delay: Duration) -> String {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let listen = sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = listen.recv_from(&mut buf).await {
                let q = buf[..n].to_vec();
                let sock = listen.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut i = 12;
                    while q[i] != 0 {
                        i += 1 + usize::from(q[i]);
                    }
                    let qend = i + 5;
                    let mut r = Vec::new();
                    r.extend_from_slice(&q[..2]);
                    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    r.extend_from_slice(&q[12..qend]);
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                    r.extend_from_slice(&300u32.to_be_bytes());
                    r.extend_from_slice(&[0, 4, 10, 0, 0, 7]);
                    let _ = sock.send_to(&r, peer).await;
                });
            }
        });
        format!("udp://{addr}")
    }

    fn test_handler(main: Vec<String>) -> Arc<Handler> {
        let fwd = |addrs: Vec<String>, ms: u64| {
            crate::upstream::Forwarder::new(
                addrs
                    .iter()
                    .map(|u| Arc::new(crate::upstream::Upstream::parse(u).unwrap()))
                    .collect(),
                Duration::from_millis(ms),
            )
        };
        Arc::new(Handler {
            main: Arc::new(fwd(main, 2000)),
            // Past the upstream's own delay: these tests are about the TCP
            // front-end, not about hedging.
            hedge_after: Duration::from_millis(1500),
            fallback: fwd(vec!["udp://127.0.0.1:1".to_string()], 200),
            cache: Arc::new(crate::cache::Cache::new(64)),
            fall_cache: Arc::new(crate::cache::Cache::new(64)),
            force_fall: crate::forcefall::ForceFallMatcher::default(),
            aaaa_mode: crate::handler::AaaaMode::No,
            lite: true,
            boguspriv: true,
            block_svcb: true,
            trust_rcodes: std::collections::HashSet::new(),
            resolver: None,
            hook_failed: None,
            pplog: None,
        })
    }

    /// Start a TCP front-end on an ephemeral port; returns its address, and
    /// what stops it.
    async fn serve_until_told(
        handler: Arc<Handler>,
    ) -> (std::net::SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        tokio::spawn(serve_tcp(
            Arc::new(listener),
            handler,
            Arc::new(Semaphore::new(16)),
            Arc::new(Semaphore::new(16)),
            rx,
        ));
        (addr, tx)
    }

    /// [`serve_until_told`] for as long as the test runs.
    async fn serve_on(handler: Arc<Handler>) -> std::net::SocketAddr {
        let (addr, tx) = serve_until_told(handler).await;
        std::mem::forget(tx);
        addr
    }

    async fn send_query(s: &mut TcpStream, q: &[u8]) {
        s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        s.write_all(q).await.unwrap();
    }

    /// Read one length-prefixed message, or None if the peer closed first.
    async fn read_msg(s: &mut TcpStream) -> Option<Vec<u8>> {
        let mut len = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut len))
            .await
            .ok()?
            .ok()?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut body))
            .await
            .ok()?
            .ok()?;
        Some(body)
    }

    fn msg_id(m: &[u8]) -> u16 {
        u16::from_be_bytes([m[0], m[1]])
    }

    /// RFC 7766 §6.2.1.1: queries on one connection are handled concurrently,
    /// and an answer that is ready must not wait behind a slow one.
    #[tokio::test]
    async fn a_ready_answer_does_not_wait_behind_a_slow_one() {
        let up = slow_upstream(Duration::from_millis(400)).await;
        let addr = serve_on(test_handler(vec![up])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();

        // The A query needs the upstream; the AAAA query is blocked locally and
        // is ready immediately.
        send_query(&mut s, &query_bytes(0x1111, 1)).await;
        send_query(&mut s, &query_bytes(0x2222, 28)).await;

        let first = read_msg(&mut s).await.expect("first answer");
        let second = read_msg(&mut s).await.expect("second answer");
        assert_eq!(
            msg_id(&first),
            0x2222,
            "the ready answer must come back first"
        );
        assert_eq!(msg_id(&second), 0x1111, "and the slow one after it");
    }

    /// Told to stop, a front-end answers what it has taken in and closes the
    /// connection, instead of serving it for as long as the client keeps going.
    #[tokio::test]
    async fn a_connection_ends_with_its_front_end() {
        let up = slow_upstream(Duration::from_millis(400)).await;
        let (addr, stop) = serve_until_told(test_handler(vec![up])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        send_query(&mut s, &query_bytes(0x1111, 1)).await;
        send_query(&mut s, &query_bytes(0x2222, 28)).await;
        // The second one is answered locally, so the first is taken in by now.
        let ready = read_msg(&mut s).await.expect("the ready answer");
        assert_eq!(msg_id(&ready), 0x2222);

        let told = std::time::Instant::now();
        stop.send(true).unwrap();
        let answer = read_msg(&mut s).await.expect("the query under way");
        assert_eq!(msg_id(&answer), 0x1111);
        assert!(read_msg(&mut s).await.is_none(), "closed");
        assert!(told.elapsed() < TCP_IDLE, "closed only for being idle");
    }

    /// RFC 7766 §6.2.4: a client that half-closes after asking still gets its
    /// answers — the connection drains rather than dropping them.
    #[tokio::test]
    async fn a_query_is_still_answered_after_the_client_half_closes() {
        let up = slow_upstream(Duration::from_millis(200)).await;
        let addr = serve_on(test_handler(vec![up])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();

        send_query(&mut s, &query_bytes(0x3333, 1)).await;
        s.shutdown().await.unwrap(); // no more queries from this client
        let answer = read_msg(&mut s)
            .await
            .expect("the accepted query is answered");
        assert_eq!(msg_id(&answer), 0x3333);

        // And then it closes: draining has to end the connection, not hold it
        // — and its connection permit — open.
        let waited = std::time::Instant::now();
        assert!(read_msg(&mut s).await.is_none(), "nothing more to send");
        assert!(
            waited.elapsed() < Duration::from_secs(2),
            "the drained connection stayed open ({:?})",
            waited.elapsed()
        );
    }

    /// Framing survives concurrency: every pipelined query gets exactly one
    /// well-formed answer, whatever order they finish in.
    #[tokio::test]
    async fn every_pipelined_query_gets_exactly_one_answer() {
        let up = slow_upstream(Duration::from_millis(40)).await;
        let addr = serve_on(test_handler(vec![up])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();

        const COUNT: u16 = 40;
        for id in 0..COUNT {
            // Alternate between the two paths so fast and slow answers race.
            let qtype = if id % 2 == 0 { 1 } else { 28 };
            send_query(&mut s, &query_bytes(0x8000 + id, qtype)).await;
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..COUNT {
            let m = read_msg(&mut s).await.expect("an answer");
            assert!(m.len() >= 12, "a whole message");
            assert_eq!(m[2] & 0x80, 0x80, "QR set");
            assert!(seen.insert(msg_id(&m)), "an id came back twice");
        }
        assert_eq!(seen.len(), usize::from(COUNT));
        for id in 0..COUNT {
            assert!(seen.contains(&(0x8000 + id)), "id {id} never answered");
        }
    }

    /// One query as a single write, so the client side cannot stall the
    /// exchange on Nagle and hide what the server does.
    async fn send_query_whole(s: &mut TcpStream, q: &[u8]) {
        let mut frame = (q.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(q);
        s.write_all(&frame).await.unwrap();
    }

    /// Back-to-back exchanges on one connection must each take about a round
    /// trip. A length prefix written apart from its message leaves the message
    /// waiting for the client's delayed ACK of the prefix on every answer.
    #[tokio::test]
    async fn sequential_tcp_answers_do_not_wait_for_delayed_acks() {
        let addr = serve_on(test_handler(vec!["udp://127.0.0.1:1".to_string()])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.set_nodelay(true).unwrap();
        const ROUNDS: u16 = 40;
        let started = std::time::Instant::now();
        for id in 0..ROUNDS {
            // AAAA is blocked locally: answered on the fast path, no upstream.
            send_query_whole(&mut s, &query_bytes(0x4000 + id, 28)).await;
            let m = read_msg(&mut s).await.expect("an answer");
            assert_eq!(msg_id(&m), 0x4000 + id);
        }
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(400),
            "{ROUNDS} local answers took {took:?}: answers are waiting on delayed ACKs"
        );
    }

    /// An upstream that answers a query for a name starting `b` `gap` after
    /// one starting with any other letter, both `base` after asking.
    async fn staggered_upstream(base: Duration, gap: Duration) -> String {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let listen = sock.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = listen.recv_from(&mut buf).await {
                let q = buf[..n].to_vec();
                let sock = listen.clone();
                tokio::spawn(async move {
                    let delay = if q[13] == b'b' { base + gap } else { base };
                    tokio::time::sleep(delay).await;
                    let mut i = 12;
                    while q[i] != 0 {
                        i += 1 + usize::from(q[i]);
                    }
                    let mut r = q[..2].to_vec();
                    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    r.extend_from_slice(&q[12..i + 5]);
                    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 10, 0, 0, 7]);
                    let _ = sock.send_to(&r, peer).await;
                });
            }
        });
        format!("udp://{addr}")
    }

    fn named_query(id: u16, name: &[u8]) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(name);
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    /// An answer finished while the previous one on the connection is still
    /// unacknowledged goes out at once. With Nagle on, it waits for the
    /// client's delayed ACK of the first.
    #[tokio::test]
    async fn a_second_answer_does_not_wait_for_the_first_to_be_acknowledged() {
        let up = staggered_upstream(Duration::from_millis(60), Duration::from_millis(5)).await;
        let addr = serve_on(test_handler(vec![up])).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.set_nodelay(true).unwrap();
        // Leave the connection's initial quick-ACK phase behind.
        for id in 0..8u16 {
            send_query_whole(&mut s, &query_bytes(0x6000 + id, 28)).await;
            read_msg(&mut s).await.expect("warm-up answer");
        }
        let mut both = Vec::new();
        for (id, name) in [
            (0x7001u16, &b"\x01a\x03lan\x00"[..]),
            (0x7002, b"\x01b\x03lan\x00"),
        ] {
            let q = named_query(id, name);
            both.extend_from_slice(&(q.len() as u16).to_be_bytes());
            both.extend_from_slice(&q);
        }
        s.write_all(&both).await.unwrap();
        let first = read_msg(&mut s).await.expect("first answer");
        let at = std::time::Instant::now();
        let second = read_msg(&mut s).await.expect("second answer");
        let gap = at.elapsed();
        assert_eq!((msg_id(&first), msg_id(&second)), (0x7001, 0x7002));
        assert!(
            gap < Duration::from_millis(25),
            "the second answer trailed the first by {gap:?}: it waited for an ACK"
        );
    }

    /// Read every frame `wr`'s peer receives until EOF.
    async fn frames_until_eof(mut rd: tokio::io::DuplexStream) -> Vec<Vec<u8>> {
        let mut raw = Vec::new();
        rd.read_to_end(&mut raw).await.unwrap();
        let mut frames = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let len = usize::from(u16::from_be_bytes([raw[i], raw[i + 1]]));
            frames.push(raw[i + 2..i + 2 + len].to_vec());
            i += 2 + len;
        }
        assert_eq!(i, raw.len(), "the stream ends on a frame boundary");
        frames
    }

    /// Answers queued together share writes but keep their own frames, in
    /// order, whatever their sizes relative to the batch limit.
    #[tokio::test]
    async fn queued_answers_are_framed_whole_and_in_order() {
        let sizes = [12usize, 40, TCP_WRITE_BATCH + 100, 7, 65_535, 300, 1];
        let msgs: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(i, &n)| (0..n).map(|b| (b + i) as u8).collect())
            .collect();
        let (wr, rd) = tokio::io::duplex(1024);
        let (tx, rx) = tokio::sync::mpsc::channel(msgs.len());
        // Everything is queued before the writer first runs, so every batch
        // decision is exercised.
        for m in &msgs {
            tx.send(m.clone()).await.unwrap();
        }
        drop(tx);
        let writer = tokio::spawn(write_responses(wr, rx));
        let got = frames_until_eof(rd).await;
        writer.await.unwrap();
        assert_eq!(got, msgs);
    }

    /// A message the length prefix cannot carry ends the connection; what was
    /// queued before it is still delivered, nothing after it is.
    #[tokio::test]
    async fn an_unframable_answer_ends_the_connection_after_the_ones_before_it() {
        let (wr, rd) = tokio::io::duplex(1024);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(vec![1u8; 30]).await.unwrap();
        tx.send(vec![2u8; 65_536]).await.unwrap();
        tx.send(vec![3u8; 30]).await.unwrap();
        let writer = tokio::spawn(write_responses(wr, rx));
        // `tx` stays open, so only the writer giving up ends the stream.
        let got = tokio::time::timeout(Duration::from_secs(5), frames_until_eof(rd))
            .await
            .expect("the connection must end after an unframable answer");
        writer.await.unwrap();
        assert_eq!(got, vec![vec![1u8; 30]]);
        drop(tx);
    }

    #[test]
    fn only_resource_exhaustion_backs_the_accept_loop_off() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(
                accept_exhausted(&std::io::Error::from_raw_os_error(code)),
                "errno {code} leaves the listener readable with no descriptor to accept onto"
            );
        }
        // Per-connection failures: the next accept makes progress, so pausing
        // would only delay the connections behind the broken one.
        for code in [
            libc::ECONNABORTED,
            libc::EINTR,
            libc::EAGAIN,
            libc::EPROTO,
            libc::EINVAL,
        ] {
            assert!(
                !accept_exhausted(&std::io::Error::from_raw_os_error(code)),
                "errno {code} must not pause the accept loop"
            );
        }
    }
}

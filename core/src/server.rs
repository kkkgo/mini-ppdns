// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Tokio UDP/TCP front-ends.
//!
//! Each listen address runs a UDP receive loop and a TCP accept loop. Handling
//! is bounded by the [`Intake`] they share and stops cleanly when the shutdown
//! watch flips. UDP sheds load by *dropping* excess datagrams (never stalling
//! intake); TCP back-pressures only the offending connection.
//!
//! Sockets are borrowed, not owned: when another configuration takes over, its
//! loops are already receiving on the same ones when these stop.

use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};

use crate::cache::{Cache, Store};
use crate::counter::Counter;
use crate::handler::{FastOutcome, Handler, PendingQuery};
use crate::route::Origin;
use crate::util::unmap_ip;

const UDP_RECV_BUF: usize = 4096;
/// The receive loop builds inline replies in one buffer it keeps across
/// datagrams. An answer built past this size (the uncompressed form of an
/// oversized answer is assembled before truncation) is not kept for the life
/// of the loop: the buffer is replaced once the reply is sent.
const UDP_REPLY_BUF_RETAIN: usize = 4 * UDP_RECV_BUF;
const TCP_IDLE: Duration = Duration::from_secs(3);
/// How long a connection stays open for queries on their way when its
/// front-end stops.
const TCP_LAST_CALL: Duration = Duration::from_millis(100);
/// Cap on an accepted TCP query. Real queries are a few hundred bytes even
/// with EDNS + TSIG; honoring the full 64 KiB a length prefix can claim would
/// let a connection flood pin `Limits::tcp_conns` × 64 KiB of buffers.
const TCP_MAX_QUERY: usize = 4096;
/// Queries from one connection that may be in flight at once.
const TCP_PIPELINE: usize = 16;
/// The connection writer packs answers that are already waiting into one
/// write until the batch reaches this size; a single answer of any length
/// still goes out whole.
const TCP_WRITE_BATCH: usize = 16 * 1024;
/// A connection's frame buffer grown past this by a large answer is not kept
/// for the rest of the connection: up to `Limits::tcp_conns` writers hold one.
const TCP_FRAME_RETAIN: usize = 4096;
/// How long the accept loop pauses after an accept failed for want of a
/// resource. Such a failure leaves the connection queued and the listener
/// readable, so retrying at once spins on the same error, burning the CPU the
/// in-flight queries need to finish and release their descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

type Shutdown = watch::Receiver<bool>;

/// How much may be under way at once. The limits are per protocol so that a
/// flood of TCP connections cannot starve UDP queries, nor the other way
/// round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// UDP queries waiting for an upstream. Further ones are dropped.
    pub udp: usize,
    /// The same over TCP, where further ones wait on their connections.
    pub tcp: usize,
    /// TCP connections, whether or not there is a query on them. Further ones
    /// are closed as they come in, which bounds the tasks and the memory a
    /// flood of them can pin.
    pub tcp_conns: usize,
}

/// What the front ends of one configuration share: who answers, and the room
/// there is for queries under way.
pub struct Intake<C = Cache> {
    handler: Arc<Handler<C>>,
    limits: Limits,
    udp: Arc<Semaphore>,
    tcp: Arc<Semaphore>,
    tcp_conns: Arc<Semaphore>,
    /// UDP queries dropped, and TCP connections closed, for want of room.
    pub dropped: Counter,
    pub turned_away: Counter,
}

impl<C: Store> Intake<C> {
    pub fn new(handler: Arc<Handler<C>>, limits: Limits) -> Arc<Intake<C>> {
        Arc::new(Intake {
            handler,
            limits,
            udp: Arc::new(Semaphore::new(limits.udp)),
            tcp: Arc::new(Semaphore::new(limits.tcp)),
            tcp_conns: Arc::new(Semaphore::new(limits.tcp_conns)),
            dropped: Counter::default(),
            turned_away: Counter::default(),
        })
    }

    /// Wait until no query is under way. Only comes to an end once the front
    /// ends have stopped taking in new ones.
    pub async fn drained(&self) {
        // Having every permit of a pool means that no handler holds one.
        let _ = self.udp.acquire_many(self.limits.udp as u32).await;
        let _ = self.tcp.acquire_many(self.limits.tcp as u32).await;
    }

    /// Work off `query`, which nobody is waiting for, unless there is no `room`
    /// for it among those that somebody is waiting for.
    fn refresh(&self, query: Option<Box<PendingQuery<C>>>, client: IpAddr, room: &Arc<Semaphore>) {
        let Some(query) = query else {
            return;
        };
        if let Ok(permit) = room.clone().try_acquire_owned() {
            let handler = self.handler.clone();
            tokio::spawn(async move {
                let _permit = permit;
                handler.process_slow(query, client).await;
            });
        }
    }
}

/// Whether an accept error is the process running out of descriptors or
/// memory, rather than one connection going wrong (`ECONNABORTED` and friends,
/// where the next accept makes progress).
fn accept_exhausted(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// The outcome of `work`, which is about one query and touches nothing of the
/// loop it runs in but the reply buffer. If it panics, and the program is one
/// that outlives a panic, the query gets no answer: ending the loop instead
/// would leave a process that is up and deaf.
fn contained<C>(work: impl FnOnce() -> FastOutcome<C>) -> FastOutcome<C> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or(FastOutcome::Drop)
}

fn is_shutdown(rx: &Shutdown) -> bool {
    *rx.borrow()
}

/// UDP receive loop: no-IO queries (static rewrite / cache hit) are answered
/// inline — profiling showed per-datagram `tokio::spawn` dominating CPU on the
/// hot path — and only queries needing upstream IO spawn a handler task.
/// `listener` is the place of the address (see [`Origin`]).
pub async fn serve_udp<C: Store>(
    sock: Arc<UdpSocket>,
    listener: usize,
    intake: Arc<Intake<C>>,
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
                let from = Origin { client, listener };
                // Synchronous, bounded (~µs) fast path: parse + static rewrite +
                // cache lookup. Running it inline avoids the per-task spawn and
                // wakeup cost, and keeps cache hits served even while the permit
                // pool is drained by a stalled upstream.
                match contained(|| {
                    let query = &buf[..n];
                    intake.handler.process_fast(query, from, true, &mut reply)
                }) {
                    FastOutcome::Reply(refresh) => {
                        // try_send_to never blocks intake; a full socket send
                        // buffer (rare for UDP) drops the reply — client retries.
                        let _ = sock.try_send_to(&reply, peer);
                        intake.refresh(refresh, client, &intake.udp);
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
                        let Ok(permit) = intake.udp.clone().try_acquire_owned() else {
                            intake.dropped.add_one();
                            continue;
                        };
                        let handler = intake.handler.clone();
                        let sock = sock.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let resp = handler.process_slow(p, client).await;
                            let _ = sock.send_to(&resp, peer).await;
                        });
                    }
                }
            }
        }
    }
}

/// TCP accept loop: one connection → a task that serves length-prefixed
/// queries until idle or closed. `listener` is the place of the address (see
/// [`Origin`]).
pub async fn serve_tcp<C: Store>(
    sock: Arc<TcpListener>,
    listener: usize,
    intake: Arc<Intake<C>>,
    mut shutdown: Shutdown,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if is_shutdown(&shutdown) { break; }
            }
            res = sock.accept() => {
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
                let Ok(permit) = intake.tcp_conns.clone().try_acquire_owned() else {
                    intake.turned_away.add_one();
                    continue;
                };
                let intake = intake.clone();
                let shutdown = shutdown.clone();
                let client = unmap_ip(peer.ip());
                let from = Origin { client, listener };
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp_conn(stream, from, intake, shutdown).await;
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

/// Serve one connection until it goes idle, closes, or `shutdown` flips.
///
/// Told to stop, it still answers what the client has sent by then, and waits
/// for the first query if there has been none: most clients connect to ask a
/// single one, and closing on them loses it. A client that never pauses gets
/// [`TCP_PIPELINE`] more answers and no further, or its connection would go on
/// being served by a configuration that has been replaced.
async fn handle_tcp_conn<C: Store>(
    stream: TcpStream,
    from: Origin,
    intake: Arc<Intake<C>>,
    mut shutdown: Shutdown,
) {
    let client = from.client;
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
    let mut asked = false;
    // Queries taken in since the word to stop.
    let mut late = 0;
    loop {
        let mut len_buf = [0u8; 2];
        let stopped = async {
            let _ = shutdown.wait_for(|stop| *stop).await;
            if !asked {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(TCP_LAST_CALL).await;
        };
        let read = tokio::select! {
            biased;
            read = rd.read_exact(&mut len_buf) => read,
            // Idle timeout closes lingering connections.
            _ = tokio::time::timeout(TCP_IDLE, stopped) => break,
        };
        asked = true;
        late += usize::from(*shutdown.borrow());
        if read.is_err() || late > TCP_PIPELINE {
            break; // EOF, an error, or enough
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
        match intake.handler.process_fast(&req, from, false, &mut out) {
            FastOutcome::Reply(refresh) => {
                intake.refresh(refresh, client, &intake.tcp);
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
                let Ok(permit) = intake.tcp.clone().acquire_owned().await else {
                    break;
                };
                let handler = intake.handler.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let _permit = permit;
                    let resp = handler.process_slow(p, client).await;
                    let _ = tx.send(resp).await;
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
    use crate::cache::KeyView;
    use crate::handler::testing::{group, handler, step, Rig};
    use crate::recent::Recent;
    use crate::route::{Route, Router, Step};
    use domain::base::iana::Rtype;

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

    /// A handler that has all the time it takes `main` to answer: these tests
    /// are about the front ends, not about the fallback.
    fn test_handler(main: Vec<String>) -> Arc<Handler> {
        let nobody = vec!["udp://127.0.0.1:1".to_string()];
        Arc::new(Rig::new(main, nobody, [1500, 2000, 200], |_| ()).into_handler())
    }

    const ROOM: Limits = Limits {
        udp: 16,
        tcp: 16,
        tcp_conns: 16,
    };

    /// Start a TCP front-end on an ephemeral port; returns its address, and
    /// what stops it.
    async fn serve_until_told(
        handler: Arc<Handler>,
    ) -> (std::net::SocketAddr, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let intake = Intake::new(handler, ROOM);
        tokio::spawn(serve_tcp(Arc::new(listener), 0, intake, rx));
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

    /// The query of a client that has just connected is on its way when the
    /// front-end is told to stop. It is answered all the same.
    #[tokio::test]
    async fn a_connection_is_not_closed_before_its_first_query() {
        let nobody = vec!["udp://127.0.0.1:1".to_string()];
        let (addr, stop) = serve_until_told(test_handler(nobody)).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        let accepted = Duration::from_millis(50);
        tokio::time::sleep(accepted).await;
        stop.send(true).unwrap();
        tokio::time::sleep(accepted).await;

        send_query(&mut s, &query_bytes(0x4444, 28)).await;
        let answer = read_msg(&mut s).await.expect("the query was lost");
        assert_eq!(msg_id(&answer), 0x4444);
        let answered = std::time::Instant::now();
        assert!(read_msg(&mut s).await.is_none(), "closed");
        assert!(answered.elapsed() < TCP_IDLE, "closed only for being idle");
    }

    /// Queries that have arrived by the time the front-end is told to stop are
    /// answered, but a client that keeps them coming is not served forever.
    #[tokio::test]
    async fn a_stopped_connection_answers_only_so_many_more() {
        for (sent, answered) in [(3, 3), (10 * TCP_PIPELINE, TCP_PIPELINE)] {
            let nobody = vec!["udp://127.0.0.1:1".to_string()];
            let (addr, stop) = serve_until_told(test_handler(nobody)).await;
            let mut s = TcpStream::connect(addr).await.unwrap();
            send_query(&mut s, &query_bytes(0, 28)).await;
            read_msg(&mut s).await.expect("the answer before the stop");

            let mut burst = Vec::new();
            for id in 1..=sent as u16 {
                assert!(append_frame(&mut burst, &query_bytes(id, 28)));
            }
            // One runtime thread: the front-end sees both at once.
            stop.send(true).unwrap();
            assert_eq!(s.try_write(&burst).unwrap(), burst.len());
            let mut got = 0;
            while read_msg(&mut s).await.is_some() {
                got += 1;
            }
            assert_eq!(got, answered, "of {sent}");
        }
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

    /// Whatever is turned away for want of room is counted: to the clients it
    /// only looks like a slow network.
    #[tokio::test]
    async fn what_there_is_no_room_for_is_counted() {
        let up = slow_upstream(Duration::from_millis(300)).await;
        let one = Limits {
            udp: 1,
            tcp: 1,
            tcp_conns: 1,
        };
        let intake = Intake::new(test_handler(vec![up]), one);
        let (udp, tcp, _stop) = front_ends(&intake).await;
        for qtype in [1, 15, 16] {
            udp.send(&query_bytes(qtype, qtype)).await.unwrap();
        }
        assert_eq!(udp_reply(&udp).await.as_deref().map(msg_id), Some(1));
        assert_eq!(intake.dropped.get(), 2);
        intake.drained().await;

        let mut held = TcpStream::connect(tcp).await.unwrap();
        send_query(&mut held, &query_bytes(7, 28)).await;
        assert!(read_msg(&mut held).await.is_some(), "it has been taken in");
        let mut extra = TcpStream::connect(tcp).await.unwrap();
        assert!(read_msg(&mut extra).await.is_none(), "closed at once");
        assert_eq!(intake.turned_away.get(), 1);
    }

    /// Both front ends at work for `intake`; they stop when what comes with
    /// their addresses is dropped.
    async fn front_ends<C: Store>(
        intake: &Arc<Intake<C>>,
    ) -> (UdpSocket, std::net::SocketAddr, watch::Sender<bool>) {
        front_ends_at(0, intake).await
    }

    async fn front_ends_at<C: Store>(
        place: usize,
        intake: &Arc<Intake<C>>,
    ) -> (UdpSocket, std::net::SocketAddr, watch::Sender<bool>) {
        let (stop, stopped) = watch::channel(false);
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (udp, tcp) = (sock.local_addr().unwrap(), listener.local_addr().unwrap());
        tokio::spawn(serve_udp(sock, place, intake.clone(), stopped.clone()));
        tokio::spawn(serve_tcp(
            Arc::new(listener),
            place,
            intake.clone(),
            stopped,
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(udp).await.unwrap();
        (client, tcp, stop)
    }

    async fn udp_reply(client: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = [0u8; 512];
        let reply = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf));
        reply.await.ok().map(|n| buf[..n.unwrap()].to_vec())
    }

    /// Fails for one type of record.
    struct Touchy(Route);

    impl Router for Touchy {
        fn route(&self, _: &[u8], qtype: Rtype, _: Origin) -> &Route {
            assert_ne!(qtype, Rtype::TXT, "on purpose");
            &self.0
        }
    }

    /// One bug, one query without an answer.
    #[tokio::test]
    async fn a_panic_ends_no_front_end() {
        let up = slow_upstream(Duration::ZERO).await;
        let group = Arc::new(group(vec![up], Duration::from_secs(1), "cache"));
        let mut handler = handler([]);
        handler.router = Box::new(Touchy([step(&group, "test", 0, false)].into()));
        let intake = Intake::new(Arc::new(handler), ROOM);
        let (udp, tcp, _stop) = front_ends(&intake).await;

        udp.send(&query_bytes(1, 16)).await.unwrap();
        udp.send(&query_bytes(2, 1)).await.unwrap();
        assert_eq!(udp_reply(&udp).await.as_deref().map(msg_id), Some(2));

        let mut unlucky = TcpStream::connect(tcp).await.unwrap();
        send_query(&mut unlucky, &query_bytes(3, 16)).await;
        assert!(read_msg(&mut unlucky).await.is_none());
        let mut next = TcpStream::connect(tcp).await.unwrap();
        send_query(&mut next, &query_bytes(4, 1)).await;
        assert_eq!(read_msg(&mut next).await.as_deref().map(msg_id), Some(4));
        drop(next);
        intake.drained().await;
        let conns = intake.tcp_conns.acquire_many(ROOM.tcp_conns as u32);
        let released = tokio::time::timeout(Duration::from_secs(2), conns).await;
        assert!(released.is_ok(), "their places are free again");
    }

    /// A route for each of the addresses listened on.
    struct ByListener(Vec<Route>);

    impl Router for ByListener {
        fn route(&self, _: &[u8], _: Rtype, from: Origin) -> &Route {
            &self.0[from.listener]
        }
    }

    #[tokio::test]
    async fn a_route_can_depend_on_the_address_a_query_came_in_on() {
        let up = slow_upstream(Duration::ZERO).await;
        let new = |url| Arc::new(group(vec![url], Duration::from_secs(1), "cache"));
        let groups = [new(up.clone()), new(up)];
        let routes = groups
            .iter()
            .map(|g| [step(g, "test", 0, false)].into())
            .collect();
        let mut handler = handler([]);
        handler.router = Box::new(ByListener(routes));
        let intake = Intake::new(Arc::new(handler), ROOM);
        for (place, group) in groups.iter().enumerate() {
            let (udp, tcp, _stop) = front_ends_at(place, &intake).await;
            udp.send(&query_bytes(1, 1)).await.unwrap();
            assert!(udp_reply(&udp).await.is_some());
            assert_eq!(group.upstreams.counts.asked.get(), 1);
            let mut conn = TcpStream::connect(tcp).await.unwrap();
            send_query(&mut conn, &query_bytes(2, 15)).await;
            assert!(read_msg(&mut conn).await.is_some());
            assert_eq!(group.upstreams.counts.asked.get(), 2);
        }
    }

    /// What a reply leaves to do is done once it is out, if there is room.
    #[tokio::test]
    async fn a_refresh_keeps_no_client_waiting() {
        let key = crate::cache::KeyRef::new(NAME, 1, 1, crate::util::hash(NAME));
        let no_room = Limits {
            udp: 0,
            tcp: 0,
            ..ROOM
        };
        for (over_tcp, limits) in [
            (false, ROOM),
            (true, ROOM),
            (false, no_room),
            (true, no_room),
        ] {
            // The first group had nothing for the name, long ago.
            let mut long_ago = Recent::new(8, Duration::from_secs(600));
            long_ago.note(key.full_hash());
            long_ago.grow_old();
            let slow = slow_upstream(Duration::from_millis(100)).await;
            let first = Arc::new(group(vec![slow], Duration::from_secs(1), "first"));
            let quick = slow_upstream(Duration::ZERO).await;
            let second = Arc::new(group(vec![quick], Duration::from_secs(1), "second"));
            let fill = handler([step(&second, "test", 0, false)]);
            let ip = IpAddr::from([127, 0, 0, 1]);
            fill.process(query_bytes(1, 1), ip, true).await.unwrap();
            let route = [
                Step {
                    passed: Some(Arc::new(long_ago)),
                    ..step(&first, "test", 0, false)
                },
                step(&second, "test", 0, false),
            ];
            let intake = Intake::new(Arc::new(handler(route)), limits);
            let (udp, tcp, _stop) = front_ends(&intake).await;

            let started = std::time::Instant::now();
            if over_tcp {
                let mut conn = TcpStream::connect(tcp).await.unwrap();
                send_query(&mut conn, &query_bytes(5, 1)).await;
                assert_eq!(read_msg(&mut conn).await.as_deref().map(msg_id), Some(5));
            } else {
                udp.send(&query_bytes(5, 1)).await.unwrap();
                assert_eq!(udp_reply(&udp).await.as_deref().map(msg_id), Some(5));
            }
            assert!(started.elapsed() < Duration::from_millis(90));

            tokio::time::sleep(Duration::from_millis(200)).await;
            let refreshed = first.cache.hit(&key).is_some();
            assert_eq!(refreshed, limits == ROOM, "over TCP: {over_tcp}");
            assert_eq!(intake.dropped.get(), 0, "no client went without");
        }
    }
}

// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Plain DNS over UDP and TCP. A UDP upstream falls back to TCP when the answer
//! is truncated (RFC 1035).

use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout_at;

use super::pool::Pool;
use super::{is_complete, is_reply_to, reply_matches, Asking, Failure, Upstream};
use crate::dns::question_end;
use crate::zone::ZonedAddr;

const UDP_RECV_BUF: usize = 4096;
/// The truncation bit, in the third byte of a message.
const TC: u8 = 0x02;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Udp,
    Tcp,
}

/// A server spoken to in the clear. Connected sockets are pooled and reused
/// across queries (far fewer syscalls than dialing per query) while each query
/// still owns its socket for the recv, preserving fast failover on a dead peer.
pub struct Do53 {
    addr: ZonedAddr,
    kind: Kind,
    /// The normalized `scheme://host:port`.
    label: Arc<str>,
    /// Interface every socket to this upstream is bound to (`SO_BINDTODEVICE`),
    /// so its traffic leaves there whatever the routing table prefers.
    device: Option<Arc<str>>,
    idle_udp: Pool<UdpConn>,
    idle_tcp: Pool<TcpStream>,
}

/// A connected socket with its own receive buffer, so the hot path does not
/// allocate (and zero) a fresh `UDP_RECV_BUF` per query.
struct UdpConn {
    sock: UdpSocket,
    buf: Vec<u8>,
}

impl UdpConn {
    // One task uses a socket at a time. That allows for the poll functions,
    // which keep the waker in the socket: the futures of their async
    // counterparts have room for it in themselves, and an exchange is an
    // allocation of the size of its future.

    async fn send(&self, query: &[u8]) -> std::io::Result<()> {
        poll_fn(|cx| self.sock.poll_send(cx, query)).await?;
        Ok(())
    }

    /// The next datagram.
    async fn recv(&mut self) -> std::io::Result<&[u8]> {
        let mut buf = ReadBuf::new(&mut self.buf);
        poll_fn(|cx| self.sock.poll_recv(cx, &mut buf)).await?;
        let n = buf.filled().len();
        // Only this much is ever read, so bytes left over from an earlier,
        // longer datagram are never observable.
        Ok(&self.buf[..n])
    }
}

/// A socket one query is waiting on. Dropping it returns the socket to the
/// pool, which is what happens to a query given up because its answer came
/// from elsewhere: that says nothing against the socket. The reply still on
/// its way there is not taken for the next query's (see [`reply_matches`]).
struct Lease<'a> {
    pool: &'a Pool<UdpConn>,
    conn: Option<UdpConn>,
    opened: Instant,
}

impl Lease<'_> {
    /// Drop the socket instead of returning it.
    fn retire(mut self) {
        self.conn = None;
    }

    /// Wait for the reply to `query`. Anything else that arrives is skipped,
    /// with no limit on how much: a cap could drop a valid answer that trailed
    /// a few stale datagrams, and the caller's deadline bounds the wait.
    async fn reply_to(&mut self, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let qend = question_end(query);
        let conn = self.conn.as_mut().expect("held until dropped");
        loop {
            let reply = conn.recv().await?;
            // Accept only a reply that matches the transaction ID *and* echoes
            // the question (RFC 5452 defence-in-depth: rejects off-path spoofs
            // and stale duplicates from a prior query on this reused socket).
            //
            // A truncated one may end halfway through a record. Only its header
            // and question are validated here: it is asked for again over TCP
            // before anything reaches the caller.
            if reply_matches(reply, query, qend) && (is_truncated(reply) || is_complete(reply)) {
                return Ok(reply.to_vec());
            }
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.put(conn, self.opened);
        }
    }
}

/// Whether a reply received over UDP is only the start of one. A datagram that
/// exactly fills the receive buffer counts: the kernel drops the tail without
/// reporting an error, so the alternative is serving (and caching) a partial
/// RRset.
fn is_truncated(reply: &[u8]) -> bool {
    reply.get(2).is_some_and(|flags| flags & TC != 0) || reply.len() == UDP_RECV_BUF
}

impl Do53 {
    fn new(addr: ZonedAddr, kind: Kind, label: Arc<str>) -> Do53 {
        Do53 {
            addr,
            kind,
            label,
            device: None,
            idle_udp: Pool::default(),
            idle_tcp: Pool::default(),
        }
    }

    /// Parse a normalized `scheme://ip:port` URL (see
    /// [`format_upstream_addr`](crate::util::format_upstream_addr)).
    pub fn parse(url: &str) -> Result<Do53, String> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("missing scheme in upstream {url:?}"))?;
        let kind = match scheme {
            "" | "udp" => Kind::Udp,
            // Pipelining is a throughput optimization; behaviorally it is TCP.
            "tcp" | "tcp+pipeline" => Kind::Tcp,
            other => return Err(format!("unsupported upstream scheme {other:?}")),
        };
        let addr = ZonedAddr::parse(rest)
            .ok_or_else(|| format!("upstream address must be ip:port, got {rest:?}"))?;
        Ok(Do53::new(addr, kind, Arc::from(url)))
    }

    /// The server at `ip`, over UDP on port 53.
    pub fn udp53(ip: IpAddr) -> Do53 {
        let addr = SocketAddr::new(ip, 53);
        Do53::new(addr.into(), Kind::Udp, Arc::from(format!("udp://{addr}")))
    }

    /// Bind this upstream's sockets to `device`. Those of an upstream that is
    /// only reachable through one interface stay unbound, since they could not
    /// reach it from any other: a loopback address goes with `lo`, and one with
    /// a zone names the interface itself.
    pub fn bound_to(mut self, device: Option<&Arc<str>>) -> Do53 {
        if !self.addr.ip().is_loopback() && !self.addr.has_zone() {
            self.device = device.cloned();
        }
        self
    }

    pub fn device(&self) -> Option<&str> {
        self.device.as_deref()
    }

    /// Whether the two stand for the same server reached the same way,
    /// whatever they are called.
    pub fn same_endpoint(&self, other: &Do53) -> bool {
        self.addr == other.addr && self.kind == other.kind && self.device == other.device
    }

    async fn dial_udp(&self) -> std::io::Result<UdpSocket> {
        let addr = self.addr.resolve()?;
        let any: IpAddr = if addr.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let s = UdpSocket::bind(SocketAddr::new(any, 0)).await?;
        if let Some(dev) = &self.device {
            s.bind_device(Some(dev.as_bytes()))?;
        }
        s.connect(addr).await?;
        Ok(s)
    }

    async fn dial_tcp(&self) -> std::io::Result<TcpStream> {
        let addr = self.addr.resolve()?;
        let stream = match &self.device {
            None => TcpStream::connect(addr).await?,
            Some(dev) => {
                let s = if addr.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                s.bind_device(Some(dev.as_bytes()))?;
                s.connect(addr).await?
            }
        };
        // Each query is one complete write the upstream is waiting for:
        // nothing is gained by holding it back for an outstanding ACK.
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    async fn query(
        &self,
        query: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, Failure> {
        if self.kind == Kind::Udp {
            let reply = self.query_udp(query, deadline).await?;
            if !is_truncated(&reply) {
                return Ok(reply);
            }
            // The TCP retry gets whatever time the UDP leg left over.
        }
        timeout_at(deadline, self.query_tcp(query))
            .await
            .unwrap_or_else(|_| {
                self.idle_tcp.clear();
                Err(Failure::Timeout)
            })
    }

    async fn query_udp(
        &self,
        query: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<Vec<u8>, Failure> {
        let mut lease = timeout_at(deadline, self.send_udp(query))
            .await
            .map_err(|_| Failure::Timeout)??;
        match timeout_at(deadline, lease.reply_to(query)).await {
            Ok(Ok(reply)) => Ok(reply),
            // An error such as ECONNREFUSED from a dead peer ends the wait at
            // once, so the caller fails over without sitting out the deadline.
            Ok(Err(e)) => {
                lease.retire();
                Err(e.into())
            }
            Err(_) => {
                lease.retire();
                self.idle_udp.clear();
                Err(Failure::Timeout)
            }
        }
    }

    /// Send `query` over a pooled socket, or a fresh one.
    async fn send_udp(&self, query: &[u8]) -> std::io::Result<Lease<'_>> {
        let lease = |conn, opened| Lease {
            pool: &self.idle_udp,
            conn: Some(conn),
            opened,
        };
        if let Some((conn, opened)) = self.idle_udp.take() {
            // A pooled socket can outlive the path it was connected over: its
            // bound interface was re-created, its source address went away
            // with a PPP redial, or an ICMP error from an earlier exchange is
            // pending on it. Each of those fails the send at once and says
            // nothing about the upstream, so the query moves to a fresh socket.
            if conn.send(query).await.is_ok() {
                return Ok(lease(conn, opened));
            }
        }
        let conn = UdpConn {
            sock: self.dial_udp().await?,
            buf: vec![0u8; UDP_RECV_BUF],
        };
        conn.send(query).await?;
        Ok(lease(conn, Instant::now()))
    }

    async fn query_tcp(&self, query: &[u8]) -> Result<Vec<u8>, Failure> {
        // Try a pooled connection; on failure (peer may have closed an idle
        // conn) retry once with a fresh dial.
        if let Some((stream, _)) = self.idle_tcp.take() {
            if let Ok(reply) = self.tcp_exchange(stream, query).await {
                return Ok(reply);
            }
        }
        let stream = self.dial_tcp().await?;
        self.tcp_exchange(stream, query).await
    }

    async fn tcp_exchange(&self, mut stream: TcpStream, query: &[u8]) -> Result<Vec<u8>, Failure> {
        let len =
            u16::try_from(query.len()).map_err(|_| Failure::Unusable("query too large for TCP"))?;
        // Prefix and query in one write: written apart, the query waits for
        // the upstream's delayed ACK of the prefix on a connection with
        // Nagle on, and splitting buys nothing on one without it.
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(query);
        stream.write_all(&frame).await?;
        stream.flush().await?;

        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut reply).await?;
        // A protocol-violating peer can send a stale or malformed response on
        // a connected stream too. Validate it before returning the connection
        // to the pool (the caller can redial after a failed pooled exchange).
        if !is_reply_to(&reply, query) {
            return Err(Failure::Unusable("not a valid reply to the query"));
        }
        self.idle_tcp.put(stream, Instant::now());
        Ok(reply)
    }
}

impl Upstream for Do53 {
    fn label(&self) -> &Arc<str> {
        &self.label
    }

    fn ask<'a>(&'a self, query: &'a [u8], deadline: tokio::time::Instant) -> Asking<'a> {
        Box::pin(self.query(query, deadline))
    }
}

/// Append `extra` to `list`, skipping endpoints it already holds.
pub fn merge(list: &mut Vec<Do53>, extra: impl IntoIterator<Item = Do53>) {
    for u in extra {
        if !list.iter().any(|x| x.same_endpoint(&u)) {
            list.push(u);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::pool::MAX_AGE;
    use super::super::testing::*;
    use super::super::tests::questionless_edns_reply;
    use super::*;
    use domain::base::iana::{Class, Rcode, Rtype};
    use domain::base::name::ToName;
    use domain::base::{MessageBuilder, Ttl};
    use domain::rdata::A;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::TcpListener;

    /// Put `query` to `up`, for at most `limit`.
    async fn ask(up: &Do53, query: &[u8], limit: Duration) -> Result<Vec<u8>, Failure> {
        up.ask(query, tokio::time::Instant::now() + limit).await
    }

    #[test]
    fn parse_schemes() {
        assert_eq!(Do53::parse("udp://1.2.3.4:53").unwrap().kind, Kind::Udp);
        assert_eq!(Do53::parse("tcp://1.2.3.4:53").unwrap().kind, Kind::Tcp);
        assert_eq!(
            Do53::parse("tcp+pipeline://1.2.3.4:53").unwrap().kind,
            Kind::Tcp
        );
        assert!(Do53::parse("udp://[::1]:53").unwrap().addr.ip().is_ipv6());
        assert!(Do53::parse("udp://[fe80::1%br-lan]:53").is_ok());
        assert!(Do53::parse("udp://[fe80::1%br lan]:53").is_err());
        assert!(Do53::parse("1.2.3.4:53").is_err()); // no scheme
        assert!(Do53::parse("https://1.2.3.4:443").is_err()); // unsupported
    }

    /// A valid first A RR followed by one of three malformed records: a
    /// complete but wrongly sized A RDATA, a cut-off RDATA, or a CNAME whose
    /// target pointer leaves the message. A record-header-only scan would
    /// miss the first and third cases.
    fn malformed_records(query: &[u8], count_offset: usize) -> [Vec<u8>; 3] {
        [
            (1u16, 3u16, &[192, 0, 2][..]),
            (1, 3, &[192, 0][..]),
            (5, 2, &[0xc0, 0xff][..]),
        ]
        .map(|(rtype, rdlength, data)| {
            let mut reply = response(query);
            reply[count_offset + 1] = 2;
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&rtype.to_be_bytes());
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&rdlength.to_be_bytes());
            reply.extend_from_slice(data);
            reply
        })
    }

    async fn tcp_response_result(reply: Vec<u8>, query: &[u8]) -> (bool, usize) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = Do53::parse(&format!("tcp://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap() as usize;
            let mut request = vec![0; len];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        let result = ask(&up, query, Duration::from_secs(1)).await;
        server.await.unwrap();
        let pooled = up.idle_tcp.0.lock().len();
        (result.is_ok(), pooled)
    }

    /// The valid SERVFAIL arrives after the invalid NOERROR. Checking the
    /// returned rcode proves the first datagram was ignored, without relying
    /// on an absence-of-response timeout.
    async fn udp_ignores_invalid_reply(reply: Vec<u8>, query: &[u8]) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up = Do53::parse(&format!("udp://{}", socket.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&reply, peer).await.unwrap();
            let mut good = response(&buf[..n]);
            good[3] = 2;
            socket.send_to(&good, peer).await.unwrap();
        });
        let reply = ask(&up, query, Duration::from_secs(1)).await.unwrap();
        server.await.unwrap();
        assert_eq!(reply[3] & 0x0f, 2, "must skip the invalid NOERROR");
    }

    #[tokio::test]
    async fn response_validation_rejects_questionless_success_and_malformed_edns() {
        let q = query();
        let badvers = questionless_edns_reply(&q, 1);
        let mut replies = vec![questionless_edns_reply(&q, 0)];
        // No complete OPT exists at any truncation point.
        replies.extend((12..badvers.len()).map(|end| badvers[..end].to_vec()));
        let mut missing_opt = badvers.clone();
        missing_opt[11] = 0;
        replies.push(missing_opt);
        let mut short_option = badvers;
        short_option[22] = 5;
        short_option.extend_from_slice(&[0xfd, 0xe8, 0, 2, 42]);
        replies.push(short_option);
        for reply in replies {
            assert!(!reply_matches(&reply, &q, question_end(&q)));
            assert_eq!(tcp_response_result(reply.clone(), &q).await, (false, 0));
            udp_ignores_invalid_reply(reply, &q).await;
        }
    }

    #[tokio::test]
    async fn response_validation_tcp_rejects_wrong_question_without_pooling() {
        let q = query();
        let mut reply = response(&q);
        reply[13] = b'X';
        assert_eq!(tcp_response_result(reply, &q).await, (false, 0));
    }

    #[tokio::test]
    async fn response_validation_tcp_rejects_invalid_headers_without_pooling() {
        let q = query();
        for (offset, value) in [(2, q[2]), (2, 0x88), (5, 0), (5, 2)] {
            let mut reply = response(&q);
            reply[offset] = value;
            assert_eq!(
                tcp_response_result(reply, &q).await,
                (false, 0),
                "invalid header at byte {offset}: {value}"
            );
        }
    }

    #[tokio::test]
    async fn response_validation_udp_ignores_invalid_headers() {
        let q = query();
        for (offset, value) in [(2, q[2]), (2, 0x88), (5, 0), (5, 2)] {
            let mut reply = response(&q);
            reply[offset] = value;
            udp_ignores_invalid_reply(reply, &q).await;
        }
    }

    #[tokio::test]
    async fn response_validation_udp_ignores_malformed_record_in_every_section() {
        let q = query();
        for offset in [6, 8, 10] {
            for reply in malformed_records(&q, offset) {
                udp_ignores_invalid_reply(reply, &q).await;
            }
        }
    }

    #[tokio::test]
    async fn response_validation_tcp_rejects_malformed_record_in_every_section() {
        let q = query();
        for offset in [6, 8, 10] {
            for reply in malformed_records(&q, offset) {
                assert_eq!(
                    tcp_response_result(reply, &q).await,
                    (false, 0),
                    "malformed record in section with count at {offset}"
                );
            }
        }
    }

    #[tokio::test]
    async fn response_validation_accepts_unknown_records_and_questionless_errors() {
        let q = query();
        let mut unknown = response(&q);
        unknown[7] = 1;
        // Private-use TYPE65280 with opaque RDATA, including pointer-like bytes.
        unknown.extend_from_slice(&[0xc0, 0x0c, 0xff, 0, 0, 1, 0, 0, 0, 60, 0, 3, 0xc0, 0xff, 0]);
        let mut error = response(&q);
        error[3] = 2;
        error[5] = 0;
        error.truncate(12);
        for expected in [unknown, error, questionless_edns_reply(&q, 1)] {
            assert_eq!(tcp_response_result(expected.clone(), &q).await, (true, 1));
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let up = Do53::parse(&format!("udp://{}", socket.local_addr().unwrap())).unwrap();
            let reply = expected.clone();
            let server = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
                socket.send_to(&reply, peer).await.unwrap();
            });
            assert_eq!(
                ask(&up, &q, Duration::from_secs(1)).await.unwrap(),
                expected
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn response_validation_truncated_partial_record_retries_over_tcp() {
        let q = query();
        let (socket, listener) = same_port().await;
        let addr = socket.local_addr().unwrap();
        let up = Do53::parse(&format!("udp://{addr}")).unwrap();
        let udp = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let mut reply = response(&buf[..n]);
            reply[2] |= 0x02;
            reply[7] = 1;
            reply.push(0xc0); // RR cut in the middle of its owner pointer.
            socket.send_to(&reply, peer).await.unwrap();
        });
        let tcp = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let n = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; n];
            stream.read_exact(&mut query).await.unwrap();
            let reply = response(&query);
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        assert_eq!(
            ask(&up, &q, Duration::from_secs(1)).await.unwrap(),
            response(&q)
        );
        udp.await.unwrap();
        tcp.await.unwrap();
    }

    #[tokio::test]
    async fn a_tcp_reply_with_the_wrong_id_is_rejected() {
        let (url, _) = tcp_mock(|query| {
            let mut reply = response(query);
            reply[0] ^= 0xff;
            reply
        })
        .await;
        let up = Do53::parse(&url).unwrap();
        let got = ask(&up, &query(), Duration::from_millis(300)).await;
        assert!(matches!(got, Err(Failure::Unusable(_))), "{got:?}");
    }

    /// Off-path forgeries and answers to earlier queries may keep coming until
    /// the deadline; none of them is the reply.
    #[tokio::test]
    async fn a_udp_reply_to_another_question_is_no_reply() {
        let url = udp_mock(Duration::ZERO, |query, _| {
            let mut other = response(&query_for("evil.example.", Rtype::A));
            other[..2].copy_from_slice(&query[..2]);
            Some(other)
        })
        .await;
        let up = Do53::parse(&url).unwrap();
        let got = ask(&up, &query(), Duration::from_millis(250)).await;
        assert!(matches!(got, Err(Failure::Timeout)), "{got:?}");
    }

    /// An answer to `query` with so many A records.
    fn with_records(query: &[u8], count: u16) -> Vec<u8> {
        let msg = crate::dns::parse(query.to_vec()).unwrap();
        let name = msg.sole_question().unwrap().qname().to_vec();
        let mut b = MessageBuilder::new_vec()
            .start_answer(&msg, Rcode::NOERROR)
            .unwrap();
        for i in 0..count {
            let [high, low] = i.to_be_bytes();
            let addr = A::from_octets(10, 0, high, low);
            b.push((&name, Class::IN, Ttl::from_secs(60), addr))
                .unwrap();
        }
        b.finish()
    }

    /// The connected socket and its receive buffer are pooled together across
    /// queries. The second exchange must yield exactly the bytes the server
    /// sent for it — never the longer previous reply's tail left in the buffer.
    #[tokio::test]
    async fn a_pooled_receive_buffer_yields_the_exact_reply() {
        let mut count = 20;
        let url = udp_mock(Duration::ZERO, move |query, _| {
            Some(with_records(query, std::mem::replace(&mut count, 1)))
        })
        .await;
        let up = Do53::parse(&url).unwrap();
        let limit = Duration::from_millis(500);
        let q = query();
        for count in [20, 1] {
            let got = ask(&up, &q, limit).await.unwrap();
            assert_eq!(got, with_records(&q, count));
        }
        assert_eq!(up.idle_udp.0.lock().len(), 1, "on one socket");
    }

    /// Queries on a reused connection must each cost about a round trip. A
    /// length prefix written apart from its query leaves the query waiting for
    /// the upstream's delayed ACK of the prefix, every time.
    #[tokio::test]
    async fn pooled_tcp_queries_do_not_wait_for_delayed_acks() {
        let (url, _) = tcp_mock(response).await;
        let up = Do53::parse(&url).unwrap();
        const ROUNDS: u32 = 40;
        let started = Instant::now();
        for _ in 0..ROUNDS {
            ask(&up, &query(), Duration::from_secs(2)).await.unwrap();
        }
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(400),
            "{ROUNDS} pooled TCP queries took {took:?}: queries are waiting on delayed ACKs"
        );
    }

    #[tokio::test]
    async fn a_pooled_connection_past_its_idle_limit_is_not_reused() {
        let (url, conns) = tcp_mock(response).await;
        let up = Do53::parse(&url).unwrap();
        let limit = Duration::from_millis(500);
        for _ in 0..2 {
            ask(&up, &query(), limit).await.unwrap();
        }
        assert_eq!(conns.load(Ordering::Relaxed), 1, "pool must be reused");

        // Age it past the limit: such a connection may have been blackholed by
        // a NAT that will never answer, so it has to be dropped, not reused.
        {
            let mut idle = up.idle_tcp.0.lock();
            assert_eq!(idle.len(), 1, "one connection pooled");
            idle[0].1 -= MAX_AGE + Duration::from_secs(1);
        }
        ask(&up, &query(), limit).await.unwrap();
        assert_eq!(
            conns.load(Ordering::Relaxed),
            2,
            "an over-idle connection must be replaced, not reused"
        );
    }

    #[tokio::test]
    async fn a_datagram_that_fills_the_buffer_is_re_asked_over_tcp() {
        // ~300 A records: over the 4096-byte receive buffer, which the kernel
        // silently cuts short.
        let (sock, listener) = same_port().await;
        let up = Do53::parse(&format!("udp://{}", sock.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&with_records(&buf[..n], 300), peer).await;
            }
        });
        let conns = serve_tcp(listener, |query| with_records(query, 3));
        let q = query();
        let got = ask(&up, &q, Duration::from_millis(800)).await.unwrap();
        assert_eq!(conns.load(Ordering::Relaxed), 1, "asked again over TCP");
        // The TCP answer is the complete one.
        assert_eq!(got, with_records(&q, 3));
    }

    /// A connected UDP socket with an ECONNREFUSED pending on it, the way a
    /// pooled socket looks after its path went away underneath it.
    async fn poisoned_socket() -> UdpSocket {
        let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead = gone.local_addr().unwrap();
        drop(gone);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(dead).await.unwrap();
        sock.send(b"x").await.unwrap();
        // The port-unreachable comes back over loopback at once.
        tokio::time::sleep(Duration::from_millis(50)).await;
        sock
    }

    #[tokio::test]
    async fn a_pooled_socket_that_cannot_send_gives_way_to_a_fresh_one() {
        let up = Do53::parse(&mock(Rcode::NOERROR).await).unwrap();
        let stale = poisoned_socket().await;
        pool(&up, stale);
        let reply = ask(&up, &query(), Duration::from_millis(500)).await;
        assert!(
            reply.is_ok(),
            "a stale pooled socket says nothing about the upstream: {reply:?}"
        );
        assert_eq!(up.idle_udp.0.lock().len(), 1, "the fresh socket is pooled");
    }

    /// Put `sock` in the pool of `up`, as if the upstream was just heard on it.
    fn pool(up: &Do53, sock: UdpSocket) {
        let buf = vec![0u8; UDP_RECV_BUF];
        up.idle_udp.put(UdpConn { sock, buf }, Instant::now());
    }

    /// Whatever breaks the path under one pooled socket — another WAN takes
    /// over, a NAT forgets its mappings — breaks it under all of them, and
    /// nothing but silence tells. Finding that out may cost one deadline, not
    /// one for every socket in the pool.
    #[tokio::test]
    async fn one_timeout_is_enough_to_leave_a_dead_path() {
        let up = Do53::parse(&mock(Rcode::NOERROR).await).unwrap();
        let (silent, _) = mock_silent().await;
        for _ in 0..5 {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dead_end = silent.strip_prefix("udp://").unwrap();
            sock.connect(dead_end).await.unwrap();
            pool(&up, sock);
        }
        let limit = Duration::from_millis(100);
        assert!(matches!(
            ask(&up, &query(), limit).await,
            Err(Failure::Timeout)
        ));
        let next = ask(&up, &query(), limit).await;
        assert!(next.is_ok(), "still on a dead socket: {next:?}");
    }

    /// The same for connections: the path took them all down with it.
    #[tokio::test]
    async fn one_timeout_is_enough_to_leave_dead_connections() {
        let (url, _) = tcp_mock(response).await;
        let up = Do53::parse(&url).unwrap();
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for _ in 0..5 {
            let dead_end = silent.local_addr().unwrap();
            let stream = TcpStream::connect(dead_end).await.unwrap();
            up.idle_tcp.put(stream, Instant::now());
        }
        let limit = Duration::from_millis(100);
        assert!(matches!(
            ask(&up, &query(), limit).await,
            Err(Failure::Timeout)
        ));
        let next = ask(&up, &query(), limit).await;
        assert!(next.is_ok(), "still on a dead connection: {next:?}");
    }

    /// A socket nothing was heard on for a while is not used again, whether it
    /// was idle or its upstream has just stopped answering.
    #[tokio::test]
    async fn a_pooled_socket_past_its_idle_limit_is_not_reused() {
        let (url, ports) = mock_listing_ports(Duration::ZERO).await;
        let up = Do53::parse(&url).unwrap();
        let limit = Duration::from_millis(500);
        for _ in 0..2 {
            ask(&up, &query(), limit).await.unwrap();
        }
        assert_eq!(distinct(&ports), 1, "pool must be reused");
        up.idle_udp.0.lock()[0].1 -= MAX_AGE + Duration::from_secs(1);
        ask(&up, &query(), limit).await.unwrap();
        assert_eq!(distinct(&ports), 2, "an over-idle socket was reused");
        assert_eq!(up.idle_udp.0.lock().len(), 1, "and is gone");
    }

    /// However busy it is, or its port would be the same for hours.
    #[tokio::test]
    async fn a_pooled_socket_is_given_up_after_a_while() {
        let (url, ports) = mock_listing_ports(Duration::ZERO).await;
        let up = Do53::parse(&url).unwrap();
        for used in [1, 1, 1, 2] {
            ask(&up, &query(), Duration::from_millis(500))
                .await
                .unwrap();
            assert_eq!(distinct(&ports), used);
            up.idle_udp.0.lock()[0].1 -= MAX_AGE * 2 / 5;
        }
    }

    #[test]
    fn an_upstream_that_goes_with_one_interface_is_never_bound_to_another() {
        let dev: Arc<str> = Arc::from("eth0");
        for own in [
            "127.0.0.1:53",
            "[::1]:53",
            "[fe80::1%br-lan]:53",
            "[fe80::1%3]:53",
        ] {
            let up = Do53::parse(&format!("udp://{own}")).unwrap();
            assert_eq!(up.bound_to(Some(&dev)).device, None, "{own}");
        }
        let wan = Do53::udp53("192.0.2.1".parse().unwrap()).bound_to(Some(&dev));
        assert_eq!(wan.device.as_deref(), Some("eth0"));
        assert_eq!(&*wan.label, "udp://192.0.2.1:53");
        assert_eq!(
            &*Do53::udp53("2001:db8::1".parse().unwrap()).label,
            "udp://[2001:db8::1]:53"
        );
    }

    #[test]
    fn merging_skips_endpoints_already_listed() {
        let ip = "192.0.2.1".parse().unwrap();
        let mut list = vec![Do53::parse("udp://192.0.2.1:53").unwrap()];
        merge(
            &mut list,
            [
                Do53::udp53(ip),
                Do53::parse("tcp://192.0.2.1:53").unwrap(),
                Do53::udp53("192.0.2.2".parse().unwrap()),
                Do53::udp53("192.0.2.2".parse().unwrap()),
            ],
        );
        let labels: Vec<&str> = list.iter().map(|u| &*u.label).collect();
        assert_eq!(
            labels,
            [
                "udp://192.0.2.1:53",
                "tcp://192.0.2.1:53",
                "udp://192.0.2.2:53"
            ]
        );
    }
}

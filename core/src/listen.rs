// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Listen sockets, kept apart from the configurations that serve on them.
//!
//! While one configuration takes over from another both of them run, and an
//! address cannot be bound twice, so they share its sockets. That also means
//! no query is lost in between.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use socket2::SockRef;
use tokio::net::{TcpListener, TcpSocket, UdpSocket};

use crate::sysinfo::{has_address, private_addrs};
use crate::{log, zone};

/// Connections the kernel keeps until they are accepted, as many as for a
/// listener of the standard library.
const BACKLOG: u32 = 128;

/// The sockets of one address.
#[derive(Clone)]
pub struct Bound {
    pub tcp: Arc<TcpListener>,
    /// One per receive loop.
    pub udp: Vec<Arc<UdpSocket>>,
}

/// An address to serve on.
pub struct Front {
    /// Its place in the list that asked for it.
    pub listener: usize,
    pub addr: SocketAddr,
    pub sockets: Bound,
}

#[derive(Default)]
pub struct Sockets {
    bound: HashMap<SocketAddr, Bound>,
}

impl Sockets {
    /// The sockets of every address `listen` stands for, bound now unless they
    /// already are. Whatever gets bound stays so until [`Sockets::keep_only`],
    /// also when this fails.
    ///
    /// An address given as such must work. `0.0.0.0` and `[::]` stand for the
    /// [private addresses](private_addrs) of this host that no other entry has:
    /// a given address goes before a wildcard, and `0.0.0.0` before `[::]`.
    /// Nobody asked for each of them, and some may belong to another program,
    /// like the resolver of a bridge for virtual machines. So one that cannot
    /// be bound is only logged, unless it leaves the wildcard with nothing.
    pub async fn bind(&mut self, listen: &[String]) -> Result<Vec<Front>, String> {
        self.bind_as(listen, private_addrs).await
    }

    /// [`Sockets::bind`], with `private` for what a wildcard stands for.
    async fn bind_as(
        &mut self,
        listen: &[String],
        private: impl Fn(SocketAddr) -> Vec<SocketAddr>,
    ) -> Result<Vec<Front>, String> {
        let mut fronts: Vec<Front> = Vec::new();
        let mut wildcards: Vec<(usize, SocketAddr)> = Vec::new();
        for (listener, name) in listen.iter().enumerate() {
            let addrs = zone::lookup(name).await;
            let addrs = addrs.map_err(|e| format!("listen {name} err: {e}"))?;
            if let Some(any) = addrs.iter().find(|addr| addr.ip().is_unspecified()) {
                wildcards.push((listener, *any));
                continue;
            }
            // A name with several addresses gets the first that can be had.
            let mut got = Err(format!("listen {name} err: no address found"));
            for addr in addrs {
                let sockets = self.sockets_of(addr);
                got = sockets.map(|sockets| (addr, sockets));
                if got.is_ok() {
                    break;
                }
            }
            let (addr, sockets) = got?;
            if !serves(&fronts, addr) {
                fronts.push(Front {
                    listener,
                    addr,
                    sockets,
                });
            }
        }
        wildcards.sort_by_key(|(_, any)| any.is_ipv6());
        for (listener, any) in wildcards {
            let (before, mut failed) = (fronts.len(), false);
            for addr in private(any) {
                if serves(&fronts, addr) {
                    continue;
                }
                match self.sockets_of(addr) {
                    Ok(sockets) => fronts.push(Front {
                        listener,
                        addr,
                        sockets,
                    }),
                    Err(e) => {
                        log::error(&format!("{e}; going on without this address"));
                        failed = true;
                    }
                }
            }
            if failed && fronts.len() == before {
                let name = &listen[listener];
                return Err(format!("listen {name} err: none of its addresses works"));
            }
        }
        if fronts.is_empty() {
            return Err("no address to listen on".into());
        }
        Ok(fronts)
    }

    fn sockets_of(&mut self, addr: SocketAddr) -> Result<Bound, String> {
        if let Some(bound) = self.bound.get(&addr) {
            return Ok(bound.clone());
        }
        let failed = |proto, e| format!("listen {proto}://{} err: {e}", zone::show(addr));
        let early = may_be_tentative(addr);
        // TCP first, and without SO_REUSEPORT: this bind is what makes the
        // whole address exclusive. The UDP shards *do* set SO_REUSEPORT and
        // would otherwise happily share the port with a second instance,
        // leaving the kernel to split clients between two configurations.
        let tcp = Arc::new(bind_tcp(addr, early).map_err(|e| failed("tcp", e))?);
        let udp = bind_udp(addr, early).map_err(|e| failed("udp", e))?;
        let bound = Bound { tcp, udp };
        self.bound.insert(addr, bound.clone());
        Ok(bound)
    }

    /// Let go of every address not in `used`. Its sockets close once the loops
    /// still serving on them have ended.
    pub fn keep_only(&mut self, used: &[SocketAddr]) {
        self.bound.retain(|addr, _| used.contains(addr));
    }
}

fn serves(fronts: &[Front], addr: SocketAddr) -> bool {
    fronts.iter().any(|front| front.addr == addr)
}

/// Whether this host has `addr`, but perhaps cannot use it yet. An IPv6 address
/// is tentative until it is clear that nobody else on the link has it (RFC 4862,
/// section 5.4): for a second or more after it was assigned, and for as long as
/// the link is down.
fn may_be_tentative(addr: SocketAddr) -> bool {
    addr.is_ipv6() && !addr.ip().is_loopback() && has_address(addr)
}

/// Let `sock` be bound to a tentative address, which fails with EADDRNOTAVAIL
/// otherwise.
///
/// The option of this name works for sockets of both families, and in older
/// kernels than IPV6_FREEBIND. If the kernel has neither, it is `bind` that
/// fails.
fn allow_tentative(sock: SockRef<'_>) {
    let _ = sock.set_freebind_v4(true);
}

fn bind_tcp(addr: SocketAddr, early: bool) -> io::Result<TcpListener> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // Connections of the process before this one may still linger.
    sock.set_reuseaddr(true)?;
    if early {
        allow_tentative(SockRef::from(&sock));
    }
    sock.bind(addr)?;
    sock.listen(BACKLOG)
}

/// UDP receive-loop shards per listen address. The fast path (cache hit /
/// static rewrite) runs inline in the receive loop, so one loop caps
/// throughput at one core; SO_REUSEPORT shards let the kernel spread flows
/// across several loops. Capped at 4 — beyond that, upstream IO, not intake,
/// is the limit.
fn udp_shards() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(4)
}

/// Bind the shards of one address, or a single plain socket where
/// SO_REUSEPORT is not to be had.
fn bind_udp(addr: SocketAddr, early: bool) -> io::Result<Vec<Arc<UdpSocket>>> {
    let want = udp_shards();
    let mut shards = Vec::with_capacity(want);
    while want > 1 && shards.len() < want {
        match bind_udp_shard(addr, early, true) {
            Ok(sock) => shards.push(Arc::new(sock)),
            Err(_) if shards.is_empty() => break,
            Err(e) => {
                // Partial shard failure: keep what we have.
                log::warn(&format!("udp shard bind {addr} err: {e}"));
                break;
            }
        }
    }
    if shards.is_empty() {
        shards.push(Arc::new(bind_udp_shard(addr, early, false)?));
    }
    Ok(shards)
}

/// Bind a nonblocking UDP socket, optionally with SO_REUSEPORT (needed to
/// bind several shards to one address).
fn bind_udp_shard(addr: SocketAddr, early: bool, reuseport: bool) -> io::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if reuseport {
        sock.set_reuse_port(true)?;
    }
    if early {
        allow_tentative(SockRef::from(&sock));
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// An address free for both protocols. Its port comes from below the range
    /// the kernel hands out by itself, so that no other socket opened by the
    /// time it is bound can have been given the same one, and from a stretch of
    /// its own for each process running these tests.
    pub fn free() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let n = std::process::id() * 50 + NEXT.fetch_add(1, Ordering::Relaxed);
            let addr = format!("127.0.0.1:{}", 20_000 + n % 12_000);
            let tcp = std::net::TcpListener::bind(&addr);
            if tcp.is_ok() && std::net::UdpSocket::bind(&addr).is_ok() {
                return addr;
            }
        }
    }

    #[tokio::test]
    async fn an_address_stays_bound_from_one_configuration_to_the_next() {
        let mut sockets = Sockets::default();
        let (a, b) = (free(), free());
        let first = sockets.bind(&[a.clone(), a.clone()]).await.unwrap();
        assert_eq!(first.len(), 1, "an address given twice is served once");
        assert!(!first[0].sockets.udp.is_empty());

        let listen = [a.clone(), a.clone(), b.clone()];
        let second = sockets.bind(&listen).await.unwrap();
        let [old, new] = [&first[0].sockets, &second[0].sockets];
        assert!(Arc::ptr_eq(&old.tcp, &new.tcp));
        assert!(Arc::ptr_eq(&old.udp[0], &new.udp[0]));
        let places: Vec<usize> = second.iter().map(|front| front.listener).collect();
        assert_eq!(places, [0, 2], "each knows which entry it stands for");

        // `a` is let go of, and really closed once nobody serves on it.
        let addr = second[1].addr;
        sockets.keep_only(&[addr]);
        assert!(std::net::TcpListener::bind(&a).is_err(), "still in use");
        drop((first, second));
        std::net::TcpListener::bind(&a).unwrap();
        std::net::UdpSocket::bind(&a).unwrap();
        assert!(std::net::TcpListener::bind(&b).is_err());
    }

    /// A port that is free on this host.
    fn free_port() -> u16 {
        free().parse::<SocketAddr>().unwrap().port()
    }

    /// The addresses `127.0.0.<host>` with the port of `any`.
    fn hosts(any: SocketAddr, hosts: &[u8]) -> Vec<SocketAddr> {
        let addr = |host: &u8| ([127, 0, 0, *host], any.port()).into();
        hosts.iter().map(addr).collect()
    }

    /// The last number of each address served, with the entry it stands for.
    async fn served(
        sockets: &mut Sockets,
        listen: &[String],
        private: impl Fn(SocketAddr) -> Vec<SocketAddr>,
    ) -> Result<Vec<(u8, usize)>, String> {
        let fronts = sockets.bind_as(listen, private).await?;
        let place = |front: &Front| match front.addr {
            SocketAddr::V4(v4) => (v4.ip().octets()[3], front.listener),
            SocketAddr::V6(v6) => panic!("{v6}"),
        };
        Ok(fronts.iter().map(place).collect())
    }

    #[tokio::test]
    async fn an_address_goes_to_the_entry_that_names_it_best() {
        let port = free_port();
        let mut listen =
            ["[::]", "0.0.0.0", "127.0.0.3", "127.0.0.9"].map(|ip| format!("{ip}:{port}"));
        // An address can be on several interfaces.
        let private = |any: SocketAddr| match any {
            SocketAddr::V4(_) => hosts(any, &[1, 3, 1]),
            SocketAddr::V6(_) => hosts(any, &[1, 2, 3, 4]),
        };
        let mut sockets = Sockets::default();
        let got = served(&mut sockets, &listen, private).await;
        assert_eq!(got.unwrap(), [(3, 2), (9, 3), (1, 1), (2, 0), (4, 0)]);
        // It is fine for a wildcard to have nothing left.
        listen.swap(0, 3);
        let got = served(&mut sockets, &listen[..3], |any| hosts(any, &[3, 9])).await;
        assert_eq!(got.unwrap(), [(9, 0), (3, 2)]);
    }

    #[tokio::test]
    async fn an_address_that_was_asked_for_has_to_work() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held = held.local_addr().unwrap().to_string();
        let refused = Sockets::default().bind(&[free(), held.clone()]).await;
        let why = refused.err().unwrap();
        assert!(
            why.starts_with(&format!("listen tcp://{held} err: ")),
            "{why}"
        );
        // This host has no such address, so it is not one that is not usable
        // yet either.
        for ip in ["192.0.2.1", "[2001:db8::1]"] {
            let absent = format!("{ip}:{}", free_port());
            assert!(Sockets::default().bind(&[absent]).await.is_err(), "{ip}");
        }
    }

    #[test]
    fn an_address_that_may_be_tentative_is_one_of_ipv6_on_a_link() {
        let absent = "[2001:db8::1]:53".parse().unwrap();
        assert!(!may_be_tentative(absent));
        for addr in private_addrs("[::]:53".parse().unwrap()) {
            let on_a_link = !addr.ip().is_loopback();
            assert_eq!(
                may_be_tentative(addr),
                addr.is_ipv6() && on_a_link,
                "{addr}"
            );
        }
    }

    #[tokio::test]
    async fn a_wildcard_gets_along_without_some_of_its_addresses() {
        let port = free_port();
        let listen = [format!("0.0.0.0:{port}"), format!("127.0.0.5:{port}")];
        let private = |any| hosts(any, &[1, 2, 3]);
        // Another program has one of them, and of one only half.
        let tcp = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let udp = std::net::UdpSocket::bind(("127.0.0.2", port)).unwrap();
        let mut sockets = Sockets::default();
        let got = served(&mut sockets, &listen, private).await;
        assert_eq!(got.unwrap(), [(5, 1), (3, 0)]);
        let other_half = std::net::TcpListener::bind(("127.0.0.2", port));
        drop(other_half.expect("what is not served is not kept"));

        // Once they are free, the next configuration has them.
        drop((tcp, udp));
        let got = served(&mut sockets, &listen, private).await;
        assert_eq!(got.unwrap(), [(5, 1), (1, 0), (2, 0), (3, 0)]);

        // While `sockets` has them all, there is nothing for another process.
        let refused = served(&mut Sockets::default(), &listen[..1], private).await;
        assert!(refused.unwrap_err().contains(&listen[0]));
    }

    /// An absent address stands in for a tentative one: binding either fails the
    /// same way.
    #[tokio::test]
    async fn an_address_that_is_present_need_not_be_usable_yet() {
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let addr = SocketAddr::new(ip.parse().unwrap(), free_port());
            for err in [bind_tcp(addr, false).err(), bind_udp(addr, false).err()] {
                assert_eq!(err.unwrap().kind(), io::ErrorKind::AddrNotAvailable);
            }
            bind_tcp(addr, true).unwrap();
            assert!(!bind_udp(addr, true).unwrap().is_empty());
        }
    }
}

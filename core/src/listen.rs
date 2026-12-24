// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Listen sockets, kept apart from the configurations that serve on them.
//!
//! While one configuration takes over from another both of them run, and an
//! address cannot be bound twice, so they share its sockets. That also means
//! no query is lost in between.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, UdpSocket};

use crate::log;

/// The sockets of one address.
#[derive(Clone)]
pub struct Bound {
    pub tcp: Arc<TcpListener>,
    /// One per receive loop. Empty when only TCP could be bound.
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
    /// The sockets of every address in `listen`, bound now unless they already
    /// are. Whatever gets bound stays so until [`Sockets::keep_only`], also
    /// when this fails.
    ///
    /// An address the user asked for by name must work (`configured`); an
    /// auto-detected one may have gone away since detection (an interface came
    /// down), so it is only logged and skipped.
    pub async fn bind(
        &mut self,
        listen: &[String],
        configured: bool,
    ) -> Result<Vec<Front>, String> {
        let mut list: Vec<Front> = Vec::new();
        for (listener, name) in listen.iter().enumerate() {
            // TCP first, and without SO_REUSEPORT: this bind is what makes the
            // whole address exclusive. The UDP shards *do* set SO_REUSEPORT
            // and would otherwise happily share the port with a second
            // instance, leaving the kernel to split clients between two
            // configurations.
            let (addr, mut sockets) = match self.tcp(name).await {
                Ok(found) => found,
                Err(e) => {
                    let msg = format!("listen tcp://{name} err: {e}");
                    if configured {
                        return Err(msg);
                    }
                    log::error(&msg);
                    continue;
                }
            };
            if list.iter().any(|front| front.addr == addr) {
                continue;
            }
            if sockets.udp.is_empty() {
                match bind_udp(addr) {
                    Ok(shards) => sockets.udp = shards,
                    Err(e) => {
                        let msg = format!("listen udp://{name} err: {e}");
                        if configured {
                            return Err(msg);
                        }
                        log::error(&msg);
                    }
                }
            }
            self.bound.insert(addr, sockets.clone());
            list.push(Front {
                listener,
                addr,
                sockets,
            });
        }
        if list.is_empty() {
            return Err("failed to listen on any address".into());
        }
        Ok(list)
    }

    /// What is bound to the address `name` stands for, or its TCP listener
    /// alone if nothing is yet. A name with several addresses gets the first
    /// that can be had.
    async fn tcp(&self, name: &str) -> std::io::Result<(SocketAddr, Bound)> {
        let mut failed = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
        for addr in tokio::net::lookup_host(name).await? {
            if let Some(bound) = self.bound.get(&addr) {
                return Ok((addr, bound.clone()));
            }
            match TcpListener::bind(addr).await {
                Ok(tcp) => {
                    let (tcp, udp) = (Arc::new(tcp), Vec::new());
                    return Ok((addr, Bound { tcp, udp }));
                }
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    /// Let go of every address not in `used`. Its sockets close once the loops
    /// still serving on them have ended.
    pub fn keep_only(&mut self, used: &[SocketAddr]) {
        self.bound.retain(|addr, _| used.contains(addr));
    }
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
fn bind_udp(addr: SocketAddr) -> std::io::Result<Vec<Arc<UdpSocket>>> {
    let want = udp_shards();
    let mut shards = Vec::with_capacity(want);
    while want > 1 && shards.len() < want {
        match bind_udp_shard(addr, true) {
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
        shards.push(Arc::new(bind_udp_shard(addr, false)?));
    }
    Ok(shards)
}

/// Bind a nonblocking UDP socket, optionally with SO_REUSEPORT (needed to
/// bind several shards to one address).
fn bind_udp_shard(addr: SocketAddr, reuseport: bool) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if reuseport {
        sock.set_reuse_port(true)?;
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
        let first = sockets.bind(&[a.clone(), a.clone()], true).await.unwrap();
        assert_eq!(first.len(), 1, "an address given twice is served once");
        assert!(!first[0].sockets.udp.is_empty());

        let listen = [a.clone(), a.clone(), b.clone()];
        let second = sockets.bind(&listen, true).await.unwrap();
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

    #[tokio::test]
    async fn only_an_address_asked_for_by_name_has_to_work() {
        let mut sockets = Sockets::default();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = [held.local_addr().unwrap().to_string(), free()];
        assert!(sockets.bind(&listen, true).await.is_err());
        let found = sockets.bind(&listen, false).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].addr.to_string(), listen[1]);
        assert_eq!(found[0].listener, 1);
        assert!(
            sockets.bind(&listen[..1], false).await.is_err(),
            "none left"
        );
    }
}

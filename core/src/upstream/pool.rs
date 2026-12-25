// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Connections kept for the next query.

use std::time::{Duration, Instant};

use crate::sync::Mutex;

/// Cap on idle connections retained per pool (bounds fd usage under bursts).
const MAX_IDLE_CONNS: usize = 128;
/// For how long after the moment noted with it a connection may be reused.
/// Comfortably under the shortest NAT/conntrack idle timeouts a home router
/// runs with, so a reused connection is one the path still carries.
pub(super) const MAX_AGE: Duration = Duration::from_secs(10);

/// Idle connections to one upstream, each with the moment its age counts from:
///
/// * For a TCP connection it is when the upstream was last heard on it.
/// * For a UDP socket it is when it was opened, however busy it has been since.
///   Its port is half of what an off-path forger has to guess (RFC 5452), and
///   may not stay the same for as long as there are queries.
///
/// A connection that a NAT or firewall has forgotten, or that was opened over a
/// path since replaced, answers nothing and gives no sign of it, so a query on
/// it burns the whole deadline. Hence the limit, and a query that does run into
/// its deadline has to [`clear`](Pool::clear) the pool, or every connection in
/// it would cost one more.
pub struct Pool<T>(pub(super) Mutex<Vec<(T, Instant)>>);

impl<T> Default for Pool<T> {
    fn default() -> Self {
        Pool(Mutex::new(Vec::new()))
    }
}

impl<T> Pool<T> {
    /// The connection returned last, as the one most likely to be good.
    pub fn take(&self) -> Option<(T, Instant)> {
        let mut idle = self.0.lock();
        while let Some((conn, since)) = idle.pop() {
            if since.elapsed() <= MAX_AGE {
                return Some((conn, since));
            }
        }
        None
    }

    /// Keep `conn`, whose age counts from `since`.
    pub fn put(&self, conn: T, since: Instant) {
        let mut idle = self.0.lock();
        if idle.len() < MAX_IDLE_CONNS {
            idle.push((conn, since));
        }
    }

    /// Drop them all.
    pub fn clear(&self) {
        // Closing them takes time, and the lock is on the way of every query.
        let idle = std::mem::take(&mut *self.0.lock());
        drop(idle);
    }
}

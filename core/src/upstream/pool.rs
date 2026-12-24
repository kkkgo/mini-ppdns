// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Connections kept for the next query.

use std::time::{Duration, Instant};

use crate::sync::Mutex;

/// Cap on idle connections retained per pool (bounds fd usage under bursts).
const MAX_IDLE_CONNS: usize = 128;
/// How long after the upstream was last heard on a connection it may still be
/// reused. Comfortably under the shortest NAT/conntrack idle timeouts a home
/// router runs with, so a reused connection is one the path still carries. It
/// also keeps a quiet forwarder from asking out of one source port for hours,
/// which would leave an off-path forger only the ID to guess.
pub(super) const MAX_IDLE_AGE: Duration = Duration::from_secs(10);

/// Idle connections to one upstream, each with the moment the upstream was
/// last heard on it.
///
/// A connection that a NAT or firewall has forgotten, or that was opened over a
/// path since replaced, answers nothing and gives no sign of it, so a query on
/// it burns the whole deadline. Hence both rules: a connection is reused only
/// within `MAX_IDLE_AGE` of being heard, and a query that does run into its
/// deadline has to [`clear`](Pool::clear) the pool, or every connection in it
/// would cost one more.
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
        while let Some((conn, heard)) = idle.pop() {
            if heard.elapsed() <= MAX_IDLE_AGE {
                return Some((conn, heard));
            }
        }
        None
    }

    /// Keep `conn`, on which the upstream was last heard at `heard`.
    pub fn put(&self, conn: T, heard: Instant) {
        let mut idle = self.0.lock();
        if idle.len() < MAX_IDLE_CONNS {
            idle.push((conn, heard));
        }
    }

    /// Drop them all.
    pub fn clear(&self) {
        // Closing them takes time, and the lock is on the way of every query.
        let idle = std::mem::take(&mut *self.0.lock());
        drop(idle);
    }
}

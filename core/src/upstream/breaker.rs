// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Not asking what does not answer.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Consecutive hard failures (timeout / socket error / unusable reply) that
/// trip the breaker. Large enough that ordinary packet loss cannot trip it —
/// five independent losses in a row — small enough to react within a handful of
/// queries.
pub(super) const FAILS: u32 = 5;
/// How long a tripped upstream is skipped before one probe is let through.
/// One second, so recovery is noticed almost immediately — switching *back* has
/// to stay fast. Counted in deciseconds: whole seconds would round the deadline
/// down to the current second, cutting the cooldown to whatever is left of it.
/// `u32` deciseconds still spans 13 years, and the 32-bit MIPS targets have no
/// 64-bit atomics.
const COOLDOWN_DS: u32 = 10;
/// Upstream label reported when the breaker answered instead of the network.
pub(super) const CIRCUIT_OPEN: &str = "circuit-open";

/// Fail-fast breaker for upstreams that others can stand in for.
///
/// An upstream that refuses packets fails immediately, but one that has gone
/// silent (link down, firewall DROP, hung process) costs every query the full
/// wait before another is tried at all. After [`FAILS`] consecutive hard
/// failures this reports it as down without touching the network, so queries
/// move on with no added latency.
///
/// Switching *back* must stay fast, so the cooldown is one second and one query
/// per cooldown is let through to probe, whether or not the probe before it has
/// ended: a silent upstream holds each one for the whole deadline, and waiting
/// for that would make the deadline, not the cooldown, the pace at which
/// recovery is noticed. One success closes the breaker.
///
/// A parsed response counts as success even when it is SERVFAIL or NXDOMAIN:
/// the upstream is alive and the rcode-based failover handles the rest. Only
/// transport-level failures count against it.
pub(super) struct Breaker {
    base: Instant,
    /// Consecutive hard failures.
    fails: AtomicU32,
    /// When the next query may go through, deciseconds since `base`; 0 means
    /// "closed" (not tripped). `AtomicU32`, never `AtomicU64`: 32-bit MIPS
    /// release targets have no 64-bit atomics.
    open_until: AtomicU32,
    pub label: Arc<str>,
}

impl Breaker {
    pub fn new() -> Self {
        Breaker {
            base: Instant::now(),
            fails: AtomicU32::new(0),
            open_until: AtomicU32::new(0),
            label: Arc::from(CIRCUIT_OPEN),
        }
    }

    fn now_ds(&self) -> u32 {
        (self.base.elapsed().as_millis() / 100) as u32
    }

    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        self.open_until.load(Ordering::Relaxed) != 0
    }

    /// Whether a query may go to the network now.
    pub fn admit(&self) -> bool {
        let until = self.open_until.load(Ordering::Relaxed);
        if until == 0 {
            return true;
        }
        let now = self.now_ds();
        if now < until {
            return false;
        }
        // The cooldown is over. Whoever starts the next one is the probe, and
        // everybody else keeps failing fast.
        match self.open_until.compare_exchange(
            until,
            now + COOLDOWN_DS,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => true,
            Err(seen) => seen == 0,
        }
    }

    /// Take the outcome of one exchange into account. Returns whether this is
    /// the one that trips the breaker.
    pub fn record(&self, ok: bool) -> bool {
        if ok {
            // One success is enough: close immediately so the upstream is used
            // again on the very next query.
            self.fails.store(0, Ordering::Relaxed);
            self.open_until.store(0, Ordering::Relaxed);
            return false;
        }
        let fails = self.fails.fetch_add(1, Ordering::Relaxed) + 1;
        // Only a closed breaker trips. While it is open, failures keep coming
        // in from queries sent before it tripped and from its own probes, and
        // none of them may push the next probe back.
        fails >= FAILS
            && self
                .open_until
                .compare_exchange(
                    0,
                    self.now_ds() + COOLDOWN_DS,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_cooldown_does_not_end_early_in_the_second_it_trips() {
        let b = Breaker::new();
        // Trip as late in a whole second as possible: a deadline rounded down
        // to whole seconds would then expire within milliseconds.
        while b.now_ds() % 10 != 9 {
            std::thread::sleep(Duration::from_millis(10));
        }
        for i in 1..=FAILS {
            assert_eq!(b.record(false), i == FAILS, "failure {i}");
        }
        assert!(!b.admit(), "must be tripped");
        std::thread::sleep(Duration::from_millis(250));
        assert!(!b.admit(), "a probe was let through inside the cooldown");
        std::thread::sleep(Duration::from_millis(900));
        assert!(
            b.admit(),
            "the cooldown must end about a second after it trips"
        );
    }

    /// How soon a recovered upstream is noticed is set by the cooldown alone.
    /// A silent one holds a probe for the whole deadline, and the queries sent
    /// before it was given up on keep failing long after, so neither may put
    /// the next probe off.
    #[test]
    fn one_query_goes_through_per_cooldown_whatever_else_fails() {
        let b = Breaker::new();
        for _ in 0..FAILS {
            b.record(false);
        }
        let tripped = Instant::now();
        let mut probes = Vec::new();
        while tripped.elapsed() < Duration::from_millis(3300) {
            assert!(!b.record(false), "it is open already");
            if b.admit() {
                assert!(!b.admit(), "one probe per cooldown");
                probes.push(tripped.elapsed());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(probes.len(), 3, "probes at {probes:?}");
        // One that gets an answer ends it, for everybody.
        b.record(true);
        assert!(b.admit() && b.admit());
    }
}

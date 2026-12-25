// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! File descriptors. Every query put to an upstream holds a few, and running
//! out of them turns overload into errors for the clients, so how many the
//! process may have decides how much it takes on at once.

use std::sync::OnceLock;

use crate::server::Limits;

// Hard ceilings on what is under way, however many descriptors there are. The
// connections have one of their own, which bounds the tasks and the memory a
// flood of them can pin.
const MAX_UDP: usize = 4096;
const MAX_TCP: usize = 1024;
const MAX_TCP_CONNS: usize = 2048;
// Floors, so a tiny limit still leaves the program usable.
pub(crate) const MIN_UDP: usize = 64;
pub(crate) const MIN_TCP: usize = 16;
pub(crate) const MIN_TCP_CONNS: usize = 32;
/// Set aside for the listen sockets, the idle connections of the upstreams and
/// whatever else the process holds open.
const RESERVE: usize = 320;
/// The soft limit is raised toward the hard one, up to this: enough for every
/// ceiling above at the widest fan-out, without handing child processes a limit
/// in the millions.
const WANTED: u64 = 65_536;

/// The limit the process started with, when [`raise_limit`] changed it.
static ORIGINAL: OnceLock<libc::rlimit> = OnceLock::new();

fn read_limit() -> Option<libc::rlimit> {
    // SAFETY: `getrlimit` only writes into the `rlimit` we hand it, for which
    // all zeros is a value.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        (libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0).then_some(limit)
    }
}

/// Raise the soft limit toward the hard one, which is the administrator's
/// ceiling; the soft one is commonly left at 1024, too few for a program whose
/// every query holds several sockets. Returns the limit before and after when
/// it changed.
pub fn raise_limit() -> Option<(u64, u64)> {
    let mut limit = read_limit()?;
    // `rlim_t` is 32 bits wide on some of the targets released for.
    #[allow(clippy::unnecessary_cast)]
    let wide = |v: libc::rlim_t| match v == libc::RLIM_INFINITY {
        true => u64::MAX,
        false => v as u64,
    };
    let before = wide(limit.rlim_cur);
    let after = raised(before, wide(limit.rlim_max))?;
    let _ = ORIGINAL.set(limit);
    limit.rlim_cur = after as libc::rlim_t;
    // SAFETY: `setrlimit` only reads the `rlimit` it is given.
    let done = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } == 0;
    done.then_some((before, after))
}

/// The soft limit to raise `now` to under hard limit `max` (`u64::MAX` for
/// unlimited), or `None` to leave it alone.
fn raised(now: u64, max: u64) -> Option<u64> {
    let wanted = max.min(WANTED);
    (wanted > now).then_some(wanted)
}

/// Put the limit the process started with back, for a child about to exec. Some
/// programs walk every descriptor up to the soft limit closing each; the raised
/// limit is this process's need, not theirs.
///
/// Only calls `setrlimit`, which is async-signal-safe, so this may run between
/// fork and exec.
pub fn restore_for_child() {
    if let Some(limit) = ORIGINAL.get() {
        // SAFETY: `setrlimit` only reads the `rlimit` it is given.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) };
    }
}

/// The process's soft limit, or `None` if it is unlimited or unreadable.
pub fn limit() -> Option<usize> {
    let limit = read_limit()?.rlim_cur;
    (limit != libc::RLIM_INFINITY)
        .then(|| usize::try_from(limit).ok())
        .flatten()
}

/// How much to take on under `limit`, `None` meaning that there are plenty.
///
/// `per_query` is the most that a query can hold: with all the groups of a
/// route asked at once, a socket for each upstream they fan out to (see
/// [`Forwarder::sockets_per_query`]). `lingering` is what those hold that go on
/// without their client (see [`Handler::lingering`]), which no front end
/// accounts for. A connection costs one descriptor whether or not there is a
/// query on it.
///
/// [`Forwarder::sockets_per_query`]: crate::upstream::Forwarder::sockets_per_query
/// [`Handler::lingering`]: crate::handler::Handler::lingering
pub fn share_out(limit: Option<usize>, per_query: usize, lingering: usize) -> Limits {
    let Some(limit) = limit else {
        return Limits {
            udp: MAX_UDP,
            tcp: MAX_TCP,
            tcp_conns: MAX_TCP_CONNS,
        };
    };
    let budget = limit.saturating_sub(RESERVE + lingering);
    let per_query = per_query.max(1);
    Limits {
        udp: (budget / 2 / per_query).clamp(MIN_UDP, MAX_UDP),
        tcp_conns: (budget * 3 / 10).clamp(MIN_TCP_CONNS, MAX_TCP_CONNS),
        tcp: (budget / 5 / per_query).clamp(MIN_TCP, MAX_TCP),
    }
}

/// The most descriptors that can be in use at once under `limits`, in a process
/// that may have `limit` of them. The rest is as for [`share_out`].
fn most(limit: Option<usize>, limits: Limits, per_query: usize, lingering: usize) -> usize {
    let all = (limits.udp + limits.tcp) * per_query + limits.tcp_conns + lingering + RESERVE;
    all.min(limit.unwrap_or(usize::MAX))
}

/// Grow the kernel's descriptor table of this process to all that can be in use
/// at once under `limits`, the rest being as for [`share_out`]. Call it before
/// they apply. Costs a pointer for each descriptor, in kernel memory.
///
/// The table starts with an entry for each bit of a `long` and is replaced by a
/// larger one by the call that runs out of it. Where threads share it, that
/// call waits for an RCU grace period, which takes milliseconds, and every
/// other that needs a descriptor waits with it. Left to the first burst of
/// queries, this gets all workers stuck in `socket`: nobody reads what the
/// clients send, and the receive buffers overflow.
pub fn make_room(limits: Limits, per_query: usize, lingering: usize) {
    // `F_DUPFD` refuses to look for one beyond the process's limit.
    let last = most(limit(), limits, per_query, lingering).saturating_sub(1);
    let Ok(last) = libc::c_int::try_from(last) else {
        return;
    };
    // SAFETY: neither call takes a pointer, and the only descriptor closed is
    // the one just made. Without it, the table grows when it has to.
    unsafe {
        let fd = libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, last);
        if fd >= 0 {
            libc::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_plenty_of_descriptors_the_ceilings_apply() {
        let plenty = share_out(Some(1_048_576), 2, 64);
        assert_eq!(
            plenty,
            Limits {
                udp: MAX_UDP,
                tcp: MAX_TCP,
                tcp_conns: MAX_TCP_CONNS,
            }
        );
        // An unreadable or unlimited rlimit means "assume plenty", not "assume
        // nothing" — the floors would otherwise cripple a healthy machine.
        assert_eq!(share_out(None, 6, 192), plenty);
    }

    /// Everything at its limit at once still fits.
    #[test]
    fn the_shares_add_up_to_no_more_than_the_limit() {
        for limit in [1024usize, 4096, 16_384, 65_536] {
            let single = share_out(Some(limit), 2, 64);
            for per_query in 2..=6 {
                for lingering in [64, 128, 192] {
                    let c = share_out(Some(limit), per_query, lingering);
                    let peak = most(None, c, per_query, lingering);
                    let floors = MIN_UDP * per_query >= c.udp * per_query;
                    assert!(peak <= limit || floors, "{c:?} overruns {limit}");
                    assert!(
                        c.udp <= single.udp
                            && c.tcp <= single.tcp
                            && c.tcp_conns <= single.tcp_conns,
                        "asking more upstreams cannot raise a ceiling"
                    );
                }
            }
        }
        // A common default limit, with two groups of one upstream each.
        let c = share_out(Some(1024), 2, 64);
        assert!(most(None, c, 2, 64) <= 1024);
        assert!((MIN_UDP + 1..MAX_UDP).contains(&c.udp), "scaled down");
    }

    #[test]
    fn the_shares_never_fall_below_the_floors() {
        for limit in [0usize, 1, 64, RESERVE, RESERVE + 1] {
            let c = share_out(Some(limit), 6, 192);
            assert_eq!(c.udp, MIN_UDP, "limit={limit}");
            assert_eq!(c.tcp, MIN_TCP, "limit={limit}");
            assert_eq!(c.tcp_conns, MIN_TCP_CONNS, "limit={limit}");
        }
    }

    #[test]
    fn the_shares_grow_with_the_limit() {
        let mut prev = share_out(Some(0), 4, 128);
        for limit in (0..20_000).step_by(97) {
            let c = share_out(Some(limit), 4, 128);
            assert!(c.udp >= prev.udp && c.tcp >= prev.tcp && c.tcp_conns >= prev.tcp_conns);
            prev = c;
        }
    }

    /// No descriptor in use under the limits makes the kernel's table grow.
    #[test]
    fn there_is_room_for_everything_at_once() {
        raise_limit();
        let entries = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let size = status.lines().find_map(|l| l.strip_prefix("FDSize:"));
            size.unwrap().trim().parse::<usize>().unwrap()
        };
        let limits = share_out(limit().map(|all| all.min(4096)), 2, 64);
        let wanted = most(limit(), limits, 2, 64);
        make_room(limits, 2, 64);
        assert!(entries() >= wanted, "{} of {wanted}", entries());
        // SAFETY: only asks whether the descriptor is open.
        let left = unsafe { libc::fcntl(wanted as libc::c_int - 1, libc::F_GETFD) };
        assert_eq!(left, -1, "nothing stays open for it");
        // The floors may add up to more than the process can have.
        let few = share_out(Some(600), 2, 64);
        assert!(most(None, few, 2, 64) > 600);
        assert_eq!(most(Some(600), few, 2, 64), 600);
    }

    #[test]
    fn the_soft_limit_is_raised_within_the_hard_one() {
        let inf = u64::MAX;
        assert_eq!(raised(1024, 4096), Some(4096));
        assert_eq!(raised(1024, 1 << 20), Some(WANTED));
        assert_eq!(raised(1024, inf), Some(WANTED));
        // Never lowered, and left alone when there is no room to raise it.
        assert_eq!(raised(WANTED * 2, 1 << 20), None);
        assert_eq!(raised(4096, 4096), None);
        assert_eq!(raised(inf, inf), None);
    }
}

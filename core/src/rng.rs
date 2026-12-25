// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Random numbers of three kinds, none of which anything waits for:
//!
//! * [`unpredictable`]: from the kernel, for query IDs and hash seeds.
//! * [`secure`]: from the kernel too, for nonces. There may be none yet.
//! * [`next_u64`] and all others: a tiny, fast, per-thread non-cryptographic
//!   PRNG (wyrand). Used for upstream selection shuffling and cache eviction,
//!   never for anything security-sensitive. Thread-local state keeps it
//!   lock-free under high QPS.
//!
//! A kernel before 5.4 may need minutes after booting to collect the entropy
//! its generator is initialized with. Asked in the usual way it blocks until
//! then, and so does the `getrandom` crate. A router has to answer queries
//! before that, so nothing in here may use that crate, or `rand`, which does.

use std::cell::Cell;
use std::io;

/// Random bytes nobody else can guess. While the kernel's generator is not yet
/// initialized they are weaker than that, but the best there are.
pub fn unpredictable<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    if kernel::getrandom(&mut bytes).is_err() && kernel::urandom(&mut bytes).is_err() {
        bytes.fill_with(|| next_u64() as u8);
    }
    bytes
}

/// Random bytes good enough for nonces. `None` until the kernel's generator is
/// initialized.
pub fn secure<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    match kernel::getrandom(&mut bytes) {
        Ok(()) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
        Err(_) => (kernel::initialized() && kernel::urandom(&mut bytes).is_ok()).then_some(bytes),
    }
}

mod kernel {
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    /// getrandom(2). `WouldBlock` until the generator is initialized. Linux
    /// before 3.17 does not have the call, and some sandboxes forbid it.
    pub fn getrandom(bytes: &mut [u8]) -> io::Result<()> {
        let (start, len) = (bytes.as_mut_ptr(), bytes.len());
        // SAFETY: the kernel writes at most `len` bytes from `start` on.
        let got = unsafe { libc::syscall(libc::SYS_getrandom, start, len, libc::GRND_NONBLOCK) };
        match usize::try_from(got) {
            Ok(got) if got == len => Ok(()),
            // Never for up to 256 bytes.
            Ok(_) => Err(io::ErrorKind::UnexpectedEof.into()),
            Err(_) => Err(io::Error::last_os_error()),
        }
    }

    /// Never blocks, initialized or not.
    pub fn urandom(bytes: &mut [u8]) -> io::Result<()> {
        static FILE: OnceLock<File> = OnceLock::new();
        let mut file = match FILE.get() {
            Some(file) => file,
            None => {
                let file = File::open("/dev/urandom")?;
                FILE.get_or_init(|| file)
            }
        };
        file.read_exact(bytes)
    }

    /// Whether the generator is initialized, for kernels without getrandom(2).
    /// Those tell only whether there is entropy left to read from /dev/random,
    /// and use it up again. Once is enough.
    pub fn initialized() -> bool {
        static BEFORE: AtomicBool = AtomicBool::new(false);
        if BEFORE.load(Ordering::Relaxed) {
            return true;
        }
        let now = File::open("/dev/random").is_ok_and(|file| {
            let mut entry = libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `entry` is one valid entry for the time of the call.
            unsafe { libc::poll(&mut entry, 1, 0) == 1 && entry.revents == libc::POLLIN }
        });
        BEFORE.fetch_or(now, Ordering::Relaxed) || now
    }
}

thread_local! {
    static STATE: Cell<u64> = Cell::new(seed());
}

fn seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    // Mix wall-clock nanos with a per-thread-unique stack address so distinct
    // threads start from distinct streams even within the same nanosecond.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let local = &nanos as *const _ as u64;
    nanos ^ local.rotate_left(32) ^ 0xa0761d6478bd642f
}

#[inline]
pub fn next_u64() -> u64 {
    STATE.with(|s| {
        let mut x = s.get().wrapping_add(0xa0761d6478bd642f);
        s.set(x);
        let t = (x as u128).wrapping_mul((x ^ 0xe7037ed1a0b428db) as u128);
        x = ((t >> 64) ^ t) as u64;
        x
    })
}

/// Uniformly-distributed value in `0..n` (n must be > 0).
#[inline]
pub fn below(n: usize) -> usize {
    (next_u64() % n as u64) as usize
}

/// Partial Fisher-Yates: shuffle the first `k` positions of `idx` in place,
/// enough to pick `k` distinct random elements. `k` must be <= `idx.len()`.
pub fn partial_shuffle(idx: &mut [usize], k: usize) {
    let n = idx.len();
    for i in 0..k {
        let j = i + below(n - i);
        idx.swap(i, j);
    }
}

/// Full in-place Fisher-Yates shuffle.
pub fn shuffle<T>(slice: &mut [T]) {
    let n = slice.len();
    for i in (1..n).rev() {
        let j = below(i + 1);
        slice.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_two_are_alike() {
        assert_ne!(unpredictable::<16>(), unpredictable());
        assert_ne!(secure::<16>().unwrap(), secure().unwrap());
    }

    /// What kernels without getrandom(2) have to do with works on others, too.
    #[test]
    fn there_are_random_numbers_without_getrandom() {
        let (mut one, mut two) = ([0; 16], [0; 16]);
        assert!(kernel::urandom(&mut one).is_ok() && kernel::urandom(&mut two).is_ok());
        assert_ne!(one, two);
        assert!(kernel::initialized());
    }

    #[test]
    fn below_in_range() {
        for _ in 0..1000 {
            assert!(below(7) < 7);
        }
    }

    #[test]
    fn partial_shuffle_is_permutation() {
        let mut idx = [0usize, 1, 2, 3, 4];
        partial_shuffle(&mut idx, 3);
        let mut sorted = idx;
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2, 3, 4]); // still a permutation
    }
}

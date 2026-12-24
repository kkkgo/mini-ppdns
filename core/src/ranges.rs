// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Sets of addresses: a few clients, or all the networks of a country.

use std::net::IpAddr;
use std::ops::Sub;
use std::str::FromStr;

/// The addresses from one to another, both included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpRange {
    V4(u32, u32),
    V6(u128, u128),
}

impl IpRange {
    /// `None` if there is no way from `first` to `last`.
    pub fn new(first: IpAddr, last: IpAddr) -> Option<IpRange> {
        match (first, last) {
            (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => Some(IpRange::V4(a.into(), b.into())),
            (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => Some(IpRange::V6(a.into(), b.into())),
            _ => None,
        }
    }

    /// The network with a prefix of `bits` that `addr` is in, if a prefix can
    /// be that long.
    pub fn network(addr: IpAddr, bits: u8) -> Option<IpRange> {
        let bits = u32::from(bits);
        match addr {
            IpAddr::V4(ip) => {
                let host = u32::MAX.checked_shr(bits).unwrap_or(0);
                let ip = u32::from(ip);
                (bits <= 32).then_some(IpRange::V4(ip & !host, ip | host))
            }
            IpAddr::V6(ip) => {
                let host = u128::MAX.checked_shr(bits).unwrap_or(0);
                let ip = u128::from(ip);
                (bits <= 128).then_some(IpRange::V6(ip & !host, ip | host))
            }
        }
    }
}

/// A single address, or a network as `address/bits`.
impl FromStr for IpRange {
    type Err = String;

    fn from_str(s: &str) -> Result<IpRange, String> {
        let Some((addr, bits)) = s.split_once('/') else {
            let ip = s.parse().map_err(|_| format!("invalid IP {s}"))?;
            return IpRange::new(ip, ip).ok_or_else(|| format!("invalid IP {s}"));
        };
        let addr = addr
            .parse()
            .map_err(|_| format!("invalid CIDR {s}: bad address"))?;
        let bits: u16 = bits
            .parse()
            .map_err(|_| format!("invalid CIDR {s}: bad prefix length"))?;
        u8::try_from(bits)
            .ok()
            .and_then(|bits| IpRange::network(addr, bits))
            .ok_or_else(|| format!("invalid CIDR {s}: prefix length out of range"))
    }
}

/// Any number of [`IpRange`]s, compiled so that asking about an address costs
/// one binary search however many there are.
#[derive(Clone, Debug, Default)]
pub struct IpSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl IpSet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => holds(&self.v4, ip.into()),
            IpAddr::V6(ip) => holds(&self.v6, ip.into()),
        }
    }
}

impl FromIterator<IpRange> for IpSet {
    fn from_iter<T: IntoIterator<Item = IpRange>>(ranges: T) -> IpSet {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for range in ranges {
            match range {
                IpRange::V4(first, last) => v4.push((first, last)),
                IpRange::V6(first, last) => v6.push((first, last)),
            }
        }
        IpSet {
            v4: merged(v4),
            v6: merged(v6),
        }
    }
}

/// `ranges` in order, with those that overlap or touch made one. Their ends
/// ascend like their starts then, so the only one that can hold an address is
/// the last to start at or below it.
fn merged<T>(mut ranges: Vec<(T, T)>) -> Box<[(T, T)]>
where
    T: Copy + Ord + Sub<Output = T> + From<u8>,
{
    sort(&mut ranges);
    let mut merged: Vec<(T, T)> = Vec::new();
    for (first, last) in ranges {
        match merged.last_mut() {
            Some(end) if first <= end.1 || first - end.1 == T::from(1) => end.1 = end.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    merged.into_boxed_slice()
}

/// Heapsort. The library's sort adds kilobytes of code per type to a program
/// that has to fit into small flash.
fn sort<T: Ord>(list: &mut [T]) {
    fn sift<T: Ord>(heap: &mut [T], mut at: usize) {
        loop {
            let mut child = 2 * at + 1;
            if heap.get(child + 1) > heap.get(child) {
                child += 1;
            }
            if child >= heap.len() || heap[child] <= heap[at] {
                return;
            }
            heap.swap(at, child);
            at = child;
        }
    }
    // The way lists of networks usually come.
    if list.is_sorted() {
        return;
    }
    for at in (0..list.len() / 2).rev() {
        sift(list, at);
    }
    for end in (1..list.len()).rev() {
        list.swap(0, end);
        sift(&mut list[..end], 0);
    }
}

fn holds<T: Copy + Ord>(ranges: &[(T, T)], x: T) -> bool {
    let after = ranges.partition_point(|&(first, _)| first <= x);
    after.checked_sub(1).is_some_and(|i| x <= ranges[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_range_is_an_address_a_network_or_from_one_to_another() {
        let parsed = |s: &str| s.parse::<IpRange>();
        let range = |first, last| IpRange::new(ip(first), ip(last)).unwrap();
        for (written, first, last) in [
            ("10.0.0.1", "10.0.0.1", "10.0.0.1"),
            ("10.1.2.3/24", "10.1.2.0", "10.1.2.255"),
            ("10.1.2.3/32", "10.1.2.3", "10.1.2.3"),
            ("1.2.3.4/0", "0.0.0.0", "255.255.255.255"),
            ("fd00::1", "fd00::1", "fd00::1"),
            ("fd00::1/127", "fd00::", "fd00::1"),
            ("::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            assert_eq!(parsed(written), Ok(range(first, last)), "{written}");
        }
        for bad in [
            "",
            "10.0.0",
            "10.0.0.0/33",
            "::/129",
            "::/257",
            "1.1.1.1/",
            "/8",
            "a/8",
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        assert_eq!(IpRange::new(ip("10.0.0.2"), ip("10.0.0.1")), None);
        assert_eq!(IpRange::new(ip("10.0.0.2"), ip("::1")), None);
    }

    /// Whatever the ranges, in whatever order: overlapping, nested, touching.
    #[test]
    fn a_set_holds_what_its_ranges_hold() {
        // From a narrow window, so that they meet each other.
        let base = |v4: bool| match v4 {
            true => (0xC0A8_0000, u128::from(u32::MAX)),
            false => (0xfd00 << 112, u128::MAX),
        };
        let addr = |v4: bool, x: u128| match v4 {
            true => IpAddr::V4((x as u32).into()),
            false => IpAddr::V6(x.into()),
        };
        for _ in 0..2000 {
            let mut list: Vec<(bool, u128, u128)> = Vec::new();
            for _ in 0..rng::below(8) {
                let v4 = rng::below(2) == 0;
                let first = base(v4).0 + rng::below(200) as u128;
                list.push((v4, first, first + rng::below(30) as u128));
                if rng::below(20) == 0 {
                    list.push((v4, base(v4).0 + 190, base(v4).1));
                }
            }
            let ranges = list
                .iter()
                .map(|&(v4, a, b)| IpRange::new(addr(v4, a), addr(v4, b)).unwrap());
            let set: IpSet = ranges.collect();
            assert!(set.v4.windows(2).all(|w| w[0].1 + 1 < w[1].0), "{set:?}");
            assert!(set.v6.windows(2).all(|w| w[0].1 + 1 < w[1].0), "{set:?}");
            for v4 in [true, false] {
                let near = (0..260).map(|i| base(v4).0 - 10 + i);
                for x in near.chain([0, base(v4).1]) {
                    let held = |&(is_v4, a, b): &_| is_v4 == v4 && (a..=b).contains(&x);
                    assert_eq!(set.contains(addr(v4, x)), list.iter().any(held), "{list:?}");
                }
            }
        }
        assert!(!IpSet::default().contains(ip("::")));
    }

    #[test]
    fn lists_of_any_order_are_sorted() {
        for len in (0..40).chain([1000]) {
            let ascending: Vec<usize> = (0..len).map(|i| i / 2).collect();
            let descending = ascending.iter().rev().copied().collect();
            let mut shuffled = ascending.clone();
            for i in 1..len {
                shuffled.swap(i, rng::below(i + 1));
            }
            for mut list in [ascending.clone(), descending, shuffled] {
                sort(&mut list);
                assert_eq!(list, ascending);
            }
        }
    }
}

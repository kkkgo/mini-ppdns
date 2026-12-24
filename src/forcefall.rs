// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! force_fall client matching.
//!
//! Include rules (no `^`) use OR logic: any match triggers force_fall.
//! Negate rules (`^` prefix) use AND logic: the client IP must NOT be in ANY
//! negated prefix for force_fall to trigger. When both kinds are present,
//! include rules are checked first and take precedence.

use std::net::IpAddr;

use ppdns_core::ranges::{IpRange, IpSet};

/// force_fall matcher: include rules (OR) and negate rules (AND). It runs for
/// every query that reaches the cache.
#[derive(Default, Debug, Clone)]
pub struct ForceFallMatcher {
    include: IpSet,
    negate: IpSet,
    /// Whether any negate rule exists, of either family. Once one does, a
    /// client no rule names is forced — a client of the other family too,
    /// since no negate rule can hold it.
    negates: bool,
    /// Whether there is any rule at all. Most configurations have none, and
    /// then no client is forced, without looking at its address.
    rules: bool,
}

impl ForceFallMatcher {
    pub fn new(include: &[IpRange], negate: &[IpRange]) -> Self {
        ForceFallMatcher {
            include: include.iter().copied().collect(),
            negate: negate.iter().copied().collect(),
            negates: !negate.is_empty(),
            rules: !include.is_empty() || !negate.is_empty(),
        }
    }

    /// Reports whether `addr` should be forced onto the fallback DNS.
    pub fn matches(&self, addr: IpAddr) -> bool {
        self.rules && (self.include.contains(addr) || (self.negates && !self.negate.contains(addr)))
    }
}

/// Parsed result of a single force_fall entry.
pub struct ForceFallEntry {
    /// `None` for an entry that names nobody.
    pub clients: Option<IpRange>,
    pub negated: bool,
}

/// Parse a single force_fall entry: single IP, CIDR, or `start-end` range,
/// with an optional leading `^` for negation.
pub fn parse_force_fall_entry(s: &str) -> Result<ForceFallEntry, String> {
    let s = s.trim();
    let (s, negated) = match s.strip_prefix('^') {
        Some(rest) => (rest, true),
        None => (s, false),
    };
    let clients = if s.is_empty() {
        None
    } else if let Some((start_s, end_s)) = s.split_once('-') {
        let start: IpAddr = start_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid range start IP {start_s}"))?;
        let end: IpAddr = end_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid range end IP {end_s}"))?;
        if !(start.is_ipv4() && end.is_ipv4()) {
            return Err(format!(
                "IPv6 range {start_s}-{end_s} is not supported; use CIDR or single addresses"
            ));
        }
        let range = IpRange::new(start, end);
        Some(range.ok_or_else(|| format!("invalid IP range {start_s}-{end_s}"))?)
    } else {
        Some(s.parse()?)
    };
    Ok(ForceFallEntry { clients, negated })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn matcher(include: &[&str], negate: &[&str]) -> ForceFallMatcher {
        let parse = |list: &[&str]| -> Vec<IpRange> {
            let entries = list.iter().map(|s| parse_force_fall_entry(s).unwrap());
            entries.filter_map(|e| e.clients).collect()
        };
        ForceFallMatcher::new(&parse(include), &parse(negate))
    }

    /// Best-of-rounds nanoseconds per `matches` call over `clients`.
    fn ns_per_match(m: &ForceFallMatcher, clients: &[IpAddr]) -> f64 {
        let mut best = f64::MAX;
        for _ in 0..7 {
            let started = std::time::Instant::now();
            let mut forced = 0usize;
            for _ in 0..40 {
                for c in clients {
                    forced += usize::from(std::hint::black_box(m).matches(*c));
                }
            }
            std::hint::black_box(forced);
            best = best.min(started.elapsed().as_nanos() as f64 / (40 * clients.len()) as f64);
        }
        best
    }

    /// Every query that reaches the cache is classified, so the cost must
    /// not grow with the number of rules.
    #[test]
    fn matching_cost_does_not_grow_with_the_rule_count() {
        let one = [IpRange::V4(0x0A00_0001, 0x0A00_0001)];
        let many: Vec<IpRange> = (0..1000u32)
            .map(|i| 0x0A00_0000 | (i * 7))
            .map(|ip| IpRange::V4(ip, ip))
            .collect();
        let clients: Vec<IpAddr> = (0..512u32)
            .map(|i| IpAddr::V4((0x0A00_0000 | (i * 13)).into()))
            .collect();
        let small = ns_per_match(&ForceFallMatcher::new(&[], &one), &clients);
        let large = ns_per_match(&ForceFallMatcher::new(&[], &many), &clients);
        // A scan of 1000 rules costs hundreds of times one; ten binary search
        // steps cost a few times one.
        assert!(
            large < small * 25.0,
            "1000 rules cost {large:.1} ns per client, one rule {small:.1} ns"
        );
    }

    #[test]
    fn a_range_rule_covers_exactly_its_span() {
        let m = matcher(&[], &["^192.168.1.3-192.168.1.250"]);
        for last in 0..=255u8 {
            let client = IpAddr::from([192, 168, 1, last]);
            let covered = (3..=250).contains(&last);
            assert_eq!(m.matches(client), !covered, "client {client}");
        }
        // Negate rules of one family force every client of the other.
        assert!(m.matches(ip("fd00::1")));
    }

    #[test]
    fn force_fall_matcher() {
        // (include, negate, client, want).
        let cases: &[(&[&str], &[&str], &str, bool)] = &[
            (&[], &[], "192.168.1.1", false),
            (&["192.168.1.10/32"], &[], "192.168.1.10", true),
            (&["192.168.1.10/32"], &[], "192.168.1.11", false),
            (&["192.168.2.0/24"], &[], "192.168.2.100", true),
            (&["192.168.2.0/24"], &[], "192.168.3.1", false),
            (&["10.0.0.1/32", "192.168.1.0/24"], &[], "10.0.0.1", true),
            (
                &["10.0.0.1/32", "192.168.1.0/24"],
                &[],
                "192.168.1.50",
                true,
            ),
            (&["10.0.0.1/32", "192.168.1.0/24"], &[], "172.16.0.1", false),
            (&[], &["192.168.1.10/32"], "192.168.1.11", true),
            (&[], &["192.168.1.10/32"], "192.168.1.10", false),
            (&[], &["192.168.1.10/32", "10.0.0.0/8"], "172.16.0.1", true),
            (&[], &["192.168.1.10/32", "10.0.0.0/8"], "10.0.0.5", false),
            (&["10.0.0.1/32"], &["192.168.1.0/24"], "10.0.0.1", true),
            (&["10.0.0.1/32"], &["192.168.1.0/24"], "172.16.0.1", true),
            (&["10.0.0.1/32"], &["192.168.1.0/24"], "192.168.1.50", false),
            (&["10.0.0.0/8"], &["10.0.0.1/32"], "10.0.0.1", true),
            (
                &["192.168.0.0/16"],
                &["192.168.1.0/24"],
                "192.168.1.50",
                true,
            ),
        ];
        for (inc, neg, client, want) in cases {
            let m = matcher(inc, neg);
            assert_eq!(
                m.matches(ip(client)),
                *want,
                "include={inc:?} negate={neg:?} client={client}"
            );
        }
    }

    #[test]
    fn parse_force_fall_entry_vectors() {
        // (input, negated, the first and the last address it names)
        for (input, negated, clients) in [
            ("", false, None),
            ("^", true, None),
            (
                "192.168.1.10",
                false,
                Some(("192.168.1.10", "192.168.1.10")),
            ),
            (
                "192.168.2.0/24",
                false,
                Some(("192.168.2.0", "192.168.2.255")),
            ),
            (
                "192.168.1.10 - 192.168.1.13",
                false,
                Some(("192.168.1.10", "192.168.1.13")),
            ),
            (
                " ^192.168.1.126 ",
                true,
                Some(("192.168.1.126", "192.168.1.126")),
            ),
            ("^fd00::/127", true, Some(("fd00::", "fd00::1"))),
        ] {
            let entry = parse_force_fall_entry(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
            let range = clients.map(|(a, b)| IpRange::new(ip(a), ip(b)).unwrap());
            assert_eq!(
                (entry.negated, entry.clients),
                (negated, range),
                "{input:?}"
            );
        }
        for bad in [
            "not.an.ip",
            "192.168.1.10-bad",
            "192.168.1.0/99",
            "192.168.1.9-192.168.1.8",
            "fd00::1-fd00::2",
        ] {
            assert!(parse_force_fall_entry(bad).is_err(), "{bad:?}");
        }
    }
}

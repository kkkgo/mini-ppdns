// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! System/interface inspection — sizing and listen-address helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::descriptors::{MIN_TCP, MIN_TCP_CONNS, MIN_UDP};
use crate::server::Limits;
use crate::util::{normalize_host_port, v6_is_link_local, v6_is_private_special};
use crate::zone::scope_id;

/// Bytes per cache entry the capacity is computed from; the cache's byte
/// budget is derived from the same figure, so the two agree.
const ESTIMATED_ENTRY_SIZE: u64 = crate::cache::ENTRY_BYTES as u64;
const MAX_CACHE_SIZE: usize = 102400; // absolute upper limit
const MIN_CACHE_SIZE: usize = 1024; // minimum entries
const MIN_FALLBACK_CACHE_SIZE: usize = 256; // minimum entries, fallback cache
/// Upper estimate of what a client's TCP connection costs without a query on
/// it, in bytes: socket, tasks and buffers, the kernel's part included.
const PER_CONNECTION: u64 = 16 << 10;

/// Memory this process can still use, in bytes: what `/proc/meminfo` reports
/// available, lowered to the headroom of any memory-limited cgroup the process
/// runs in. A container sees the host's whole meminfo, so without the cgroup
/// a cache sized from it can be killed for exceeding its own limit. Returns 0
/// when neither can be read (non-Linux) — callers treat 0 as "unknown".
pub fn get_available_memory() -> u64 {
    let host = std::fs::read_to_string("/proc/meminfo")
        .map(|c| meminfo_available(&c))
        .unwrap_or(0);
    let cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|own| cgroup_headroom(std::path::Path::new("/sys/fs/cgroup"), &own));
    match (host, cgroup) {
        (0, Some(c)) => c,
        (h, Some(c)) => h.min(c),
        (h, None) => h,
    }
}

/// What a cgroup's memory limit leaves free: limit minus usage, or `None`
/// for no limit — `max` under cgroup v2, a near-`i64::MAX` value under v1.
/// `reclaimable` is the part of the usage that does not count. Never 0, which
/// would read as "unknown".
fn limit_headroom(limit: &str, usage: &str, reclaimable: u64) -> Option<u64> {
    let limit: u64 = limit.trim().parse().ok()?;
    if limit >= 1 << 62 {
        return None;
    }
    let usage: u64 = usage.trim().parse().unwrap_or(0);
    let used = usage.saturating_sub(reclaimable);
    Some(limit.saturating_sub(used).max(1))
}

/// The page cache that the kernel takes back before it kills anything: the
/// value of `key` in `stat`, the text of a cgroup's `memory.stat`. A file read
/// or written once, by an entry script for example, stays charged to the group
/// and can fill it up to its limit.
fn idle_page_cache(stat: &str, key: &str) -> u64 {
    stat.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or(0)
}

/// The tightest headroom any memory-limited cgroup on the path from the
/// process's own group (`own`, the text of `/proc/self/cgroup`) up to the
/// hierarchy root leaves. Both cgroup v2 (`0::/path`) and the v1 `memory`
/// controller are read; `None` when no group on the way sets a limit.
fn cgroup_headroom(root: &std::path::Path, own: &str) -> Option<u64> {
    let mut tightest: Option<u64> = None;
    for line in own.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (base, limit_file, usage_file, idle_key) = if controllers.is_empty() {
            (
                root.to_path_buf(),
                "memory.max",
                "memory.current",
                "inactive_file",
            )
        } else if controllers.split(',').any(|c| c == "memory") {
            (
                root.join("memory"),
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                // Without the prefix it leaves out the groups below, which the
                // usage includes.
                "total_inactive_file",
            )
        } else {
            continue;
        };
        // A parent's limit binds the children as much as their own does.
        let mut dir = base.join(path.trim_start_matches('/'));
        loop {
            let read = |f: &str| std::fs::read_to_string(dir.join(f));
            if let (Ok(limit), Ok(usage)) = (read(limit_file), read(usage_file)) {
                let stat = read("memory.stat").unwrap_or_default();
                let idle = idle_page_cache(&stat, idle_key);
                if let Some(h) = limit_headroom(&limit, &usage, idle) {
                    tightest = Some(tightest.map_or(h, |t| t.min(h)));
                }
            }
            if dir == base || !dir.pop() {
                break;
            }
        }
    }
    tightest
}

/// `MemAvailable` from `/proc/meminfo` text, or its classic estimate on
/// kernels too old to report it; 0 when neither is there.
fn meminfo_available(contents: &str) -> u64 {
    let (mut mem_available, mut mem_free, mut buffers) = (0u64, 0u64, 0u64);
    let (mut cached, mut shmem) = (0u64, 0u64);
    for line in contents.lines() {
        let mut it = line.split_whitespace();
        let (Some(key), Some(val)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(v) = val.parse::<u64>() else { continue };
        let bytes = v.saturating_mul(1024); // /proc/meminfo values are in kB
        match key {
            "MemAvailable:" => mem_available = bytes,
            "MemFree:" => mem_free = bytes,
            "Buffers:" => buffers = bytes,
            "Cached:" => cached = bytes,
            "Shmem:" => shmem = bytes,
            _ => {}
        }
    }
    if mem_available > 0 {
        return mem_available;
    }
    // Files in a tmpfs, like /tmp of a router, count as cached, but the kernel
    // cannot drop them.
    mem_free + buffers + cached.saturating_sub(shmem)
}

/// Compute the cache capacity (entries) from available memory: 20% of
/// available / entry size, clamped to `[MIN, MAX]`. When `available_bytes`
/// is 0 (unknown), returns the max.
pub fn calculate_cache_size(available_bytes: u64) -> usize {
    if available_bytes == 0 {
        return MAX_CACHE_SIZE;
    }
    let mem_based = (available_bytes / 5 / ESTIMATED_ENTRY_SIZE) as usize;
    mem_based.clamp(MIN_CACHE_SIZE, MAX_CACHE_SIZE)
}

/// Capacity for the fallback-answer cache, derived from the main one.
///
/// It only holds answers produced by the fallback upstream: hot for force_fall
/// clients and while the main DNS is down, near-empty in a healthy default
/// deployment. A quarter of the main budget caps the worst-case cache footprint
/// at a quarter more, which matters on the 64/128 MB routers this targets.
pub fn calculate_fallback_cache_size(main_cap: usize) -> usize {
    (main_cap / 4).max(MIN_FALLBACK_CACHE_SIZE)
}

/// Lower `limits` until what is under way fits into a quarter of
/// `available_bytes` (0 for unknown, which leaves them as they are).
/// `per_query` is an upper estimate of what a query costs while it waits for
/// its upstreams, in bytes and including the kernel's part.
///
/// While nothing answers, every query stays until its deadline, so that even a
/// modest load reaches whatever limit there is. Descriptors alone set it too
/// high for a small machine: memory runs out first, and the kernel kills the
/// process, which until then still had its cache to answer from.
pub fn limit_to_memory(limits: Limits, available_bytes: u64, per_query: u64) -> Limits {
    if available_bytes == 0 {
        return limits;
    }
    let cap = |limit: usize, floor: usize, share: u64, cost: u64| {
        let affordable = (available_bytes / share / cost).max(floor as u64);
        affordable.min(limit as u64) as usize
    };
    Limits {
        udp: cap(limits.udp, MIN_UDP, 8, per_query),
        tcp: cap(limits.tcp, MIN_TCP, 16, per_query),
        tcp_conns: cap(limits.tcp_conns, MIN_TCP_CONNS, 16, PER_CONNECTION),
    }
}

/// The host's name, empty when it cannot be read.
pub fn hostname() -> String {
    read_line(std::path::Path::new("/proc/sys/kernel/hostname"))
}

/// Text that stays the same on this machine and differs on others, for telling
/// apart devices configured alike: the address of a hardware network card, or
/// where there is none to see (a container) the machine id and host name.
pub fn machine_identity() -> String {
    hardware_address(std::path::Path::new("/sys/class/net")).unwrap_or_else(|| {
        let id = read_line(std::path::Path::new("/etc/machine-id"));
        format!("{id}/{}", hostname())
    })
}

/// The lowest hardware address among the network cards under `net`
/// (`/sys/class/net`). Lowest rather than first, because the order cards are
/// found in may change between boots; and only addresses the kernel does not
/// report as random.
fn hardware_address(net: &std::path::Path) -> Option<String> {
    const RANDOM: &str = "1"; // NET_ADDR_RANDOM
    std::fs::read_dir(net)
        .ok()?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|card| {
            card.join("device").exists()
                && read_line(&card.join("type")) == "1" // ARPHRD_ETHER
                && read_line(&card.join("addr_assign_type")) != RANDOM
        })
        .map(|card| read_line(&card.join("address")))
        .filter(|addr| addr.bytes().any(|b| !matches!(b, b'0' | b':')))
        .min()
}

fn read_line(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.trim().to_string()
}

/// The addresses of this host that a wildcard address stands for when it comes
/// to serving: private, loopback and link-local ones. A router must not offer
/// its DNS to the internet because nobody said otherwise. `0.0.0.0` means the
/// IPv4 ones, and `[::]` those of both families.
pub fn private_addrs(any: SocketAddr) -> Vec<SocketAddr> {
    let (port, v6) = (any.port(), any.is_ipv6());
    let mut found: Vec<SocketAddr> = Vec::new();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        match iface.ip() {
            IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local() => {
                found.push((ip, port).into());
            }
            IpAddr::V6(ip) if v6 && v6_is_link_local(ip) => {
                // Whatever arrives at the port of a bridge belongs to the
                // bridge, and a host with containers has a port for each.
                if let Some(index) = iface.index.filter(|_| !is_bridge_port(&iface.name)) {
                    found.push(SocketAddrV6::new(ip, port, 0, index).into());
                }
            }
            IpAddr::V6(ip) if v6 && v6_is_private_special(ip) => found.push((ip, port).into()),
            _ => {}
        }
    }
    if found.is_empty() {
        found.push((Ipv4Addr::LOCALHOST, port).into());
        if v6 {
            found.push((Ipv6Addr::LOCALHOST, port).into());
        }
    }
    found
}

fn is_bridge_port(iface: &str) -> bool {
    let net = std::path::Path::new("/sys/class/net");
    net.join(iface).join("brport").exists()
}

/// Whether this host has the address, usable already or not.
pub fn has_address(addr: SocketAddr) -> bool {
    let zone = scope_id(addr);
    let all = if_addrs::get_if_addrs().unwrap_or_default();
    all.iter()
        .any(|iface| iface.ip() == addr.ip() && (zone == 0 || iface.index == Some(zone)))
}

/// Append the default DNS port (:53) to an address that has no port.
pub fn ensure_listen_port(addr: &str) -> String {
    match addr.trim() {
        "" => String::new(),
        addr => normalize_host_port(addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_size_clamp() {
        assert_eq!(calculate_cache_size(0), MAX_CACHE_SIZE);
        // Tiny memory → floored at MIN.
        assert_eq!(calculate_cache_size(1024), MIN_CACHE_SIZE);
        // Huge memory → capped at MAX.
        assert_eq!(calculate_cache_size(1 << 40), MAX_CACHE_SIZE);
        // Mid-range: 100 MiB → 100Mi/5/2048.
        let hundred_mib = 100u64 * 1024 * 1024;
        let want = (hundred_mib / 5 / ESTIMATED_ENTRY_SIZE) as usize;
        assert_eq!(
            calculate_cache_size(hundred_mib),
            want.clamp(MIN_CACHE_SIZE, MAX_CACHE_SIZE)
        );
    }

    #[test]
    fn fallback_cache_size_is_a_quarter_with_a_floor() {
        assert_eq!(calculate_fallback_cache_size(102400), 25600);
        // Never below the floor, even off the smallest main cache.
        assert_eq!(
            calculate_fallback_cache_size(MIN_CACHE_SIZE),
            MIN_FALLBACK_CACHE_SIZE
        );
    }

    #[test]
    fn concurrency_is_bounded_by_memory() {
        const MIB: u64 = 1 << 20;
        let limits = |udp, tcp, tcp_conns| Limits {
            udp,
            tcp,
            tcp_conns,
        };
        let most = limits(4096, 1024, 2048);
        let floors = limits(MIN_UDP, MIN_TCP, MIN_TCP_CONNS);
        for (available, want) in [
            (0, most),
            (1, floors),
            (32 * MIB, limits(128, 64, 128)),
            (128 * MIB, limits(512, 256, 512)),
            (1024 * MIB, limits(4096, 1024, 2048)),
            (u64::MAX, most),
        ] {
            assert_eq!(limit_to_memory(most, available, 32 << 10), want);
        }
        // More upstreams per query leave room for fewer queries, but for as
        // many connections.
        let wide = limit_to_memory(most, 128 * MIB, 64 << 10);
        assert_eq!(wide, limits(256, 128, 512));
        // It never raises what the descriptors allow.
        let few = limits(70, 17, 33);
        assert_eq!(limit_to_memory(few, 1024 * MIB, 32 << 10), few);
    }

    /// Everything at its limit at once takes a quarter of the memory.
    #[test]
    fn what_is_under_way_fits_into_its_share_of_memory() {
        let (available, per_query) = (256 << 20, 80 << 10);
        let most = Limits {
            udp: usize::MAX,
            tcp: usize::MAX,
            tcp_conns: usize::MAX,
        };
        let l = limit_to_memory(most, available, per_query);
        let queries = (l.udp + l.tcp) as u64 * per_query;
        let all = queries + l.tcp_conns as u64 * PER_CONNECTION;
        assert!((available * 24 / 100..=available / 4).contains(&all));
    }

    #[test]
    fn ensure_port() {
        assert_eq!(ensure_listen_port("127.0.0.1"), "127.0.0.1:53");
        assert_eq!(ensure_listen_port("127.0.0.1:5353"), "127.0.0.1:5353");
        assert_eq!(ensure_listen_port("::1"), "[::1]:53");
        assert_eq!(ensure_listen_port("[::1]:53"), "[::1]:53");
        assert_eq!(ensure_listen_port("  10.0.0.1 "), "10.0.0.1:53");
        assert_eq!(ensure_listen_port(""), "");
        assert_eq!(ensure_listen_port("fe80::1%br-lan"), "[fe80::1%br-lan]:53");
    }

    #[test]
    fn a_wildcard_stands_for_private_addresses() {
        for any in ["0.0.0.0:5353", "[::]:5353"].map(|a| a.parse::<SocketAddr>().unwrap()) {
            let found = private_addrs(any);
            assert!(found.contains(&"127.0.0.1:5353".parse().unwrap()));
            for addr in &found {
                assert_eq!(addr.port(), 5353);
                assert!(has_address(*addr), "{addr}");
                let private = match addr {
                    SocketAddr::V4(v4) => !matches!(v4.ip().octets(), [1..=9 | 11..=126, ..]),
                    SocketAddr::V6(v6) => {
                        let zoned = v6_is_link_local(*v6.ip()) == (v6.scope_id() != 0);
                        any.is_ipv6() && v6_is_private_special(*v6.ip()) && zoned
                    }
                };
                assert!(private, "{addr} for {any}");
            }
        }
    }

    #[test]
    fn a_host_has_its_addresses_and_no_others() {
        let has = |addr: &str| has_address(addr.parse().unwrap());
        assert!(has("127.0.0.1:53"));
        assert!(!has("192.0.2.1:53") && !has("[2001:db8::1]:53"));
        // No interface has that index.
        assert!(!has("[::1%4000000000]:53"));
    }

    #[test]
    fn meminfo_prefers_mem_available() {
        let with = "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 600 kB\nBuffers: 50 kB\nCached: 200 kB\n";
        assert_eq!(meminfo_available(with), 600 * 1024);
        let without = "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 200 kB\n";
        assert_eq!(meminfo_available(without), 350 * 1024);
        let with_files_in_tmpfs = format!("{without}Shmem: 80 kB\n");
        assert_eq!(meminfo_available(&with_files_in_tmpfs), 270 * 1024);
        assert_eq!(meminfo_available(""), 0);
    }

    #[test]
    fn a_cgroup_limit_leaves_its_headroom_and_no_limit_leaves_none() {
        assert_eq!(
            limit_headroom("104857600\n", "4857600\n", 0),
            Some(100_000_000)
        );
        assert_eq!(limit_headroom("100", "90", 70), Some(80));
        // Usage and `memory.stat` are not read at the same instant.
        assert_eq!(limit_headroom("100", "90", 95), Some(100));
        assert_eq!(
            limit_headroom("100", "250", 0),
            Some(1),
            "usage past the limit, which is not the same as unknown"
        );
        let unlimited = |limit| limit_headroom(limit, "123", 0).is_none();
        assert!(unlimited("max\n"), "cgroup v2");
        assert!(unlimited("9223372036854771712\n"), "cgroup v1");
        assert_eq!(limit_headroom("", "", 0), None);
    }

    /// A scratch cgroup hierarchy under the system temp directory.
    struct FakeCgroups(std::path::PathBuf);

    impl FakeCgroups {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "mini-ppdns-cgroup-{tag}-{}-{}",
                std::process::id(),
                crate::rng::next_u64()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            FakeCgroups(dir)
        }

        fn group(&self, path: &str, limit: &str, usage: &str, names: (&str, &str)) {
            let dir = self.0.join(path);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(names.0), limit).unwrap();
            std::fs::write(dir.join(names.1), usage).unwrap();
        }
    }

    impl Drop for FakeCgroups {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// In a container the host's meminfo says nothing about what the process
    /// may use: the cache has to be sized from the tightest cgroup limit on
    /// the way up from the process's own group.
    #[test]
    fn the_tightest_cgroup_on_the_way_to_the_root_bounds_available_memory() {
        const V2: (&str, &str) = ("memory.max", "memory.current");
        const V1: (&str, &str) = ("memory.limit_in_bytes", "memory.usage_in_bytes");
        let fs = FakeCgroups::new("v2");
        fs.group("system.slice", "300000000", "100000000", V2);
        fs.group("system.slice/dns.service", "max", "5000000", V2);
        // The slice's limit binds the service inside it.
        assert_eq!(
            cgroup_headroom(&fs.0, "0::/system.slice/dns.service\n"),
            Some(200_000_000)
        );
        // A namespaced container sees its own group as the root.
        fs.group("", "64000000", "14000000", V2);
        assert_eq!(cgroup_headroom(&fs.0, "0::/\n"), Some(50_000_000));
        // Files somebody has read or written once do not count as used.
        let stat = "file 13500000\ninactive_file 13000000\nactive_file 500000\n";
        std::fs::write(fs.0.join("memory.stat"), stat).unwrap();
        assert_eq!(cgroup_headroom(&fs.0, "0::/\n"), Some(63_000_000));

        let fs = FakeCgroups::new("v1");
        fs.group("memory/docker/abc", "268435456", "68435456", V1);
        fs.group("memory/docker", "9223372036854771712", "0", V1);
        let own = "12:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n";
        assert_eq!(cgroup_headroom(&fs.0, own), Some(200_000_000));
        let stat = "inactive_file 1\ntotal_inactive_file 60000000\n";
        std::fs::write(fs.0.join("memory/docker/abc/memory.stat"), stat).unwrap();
        assert_eq!(cgroup_headroom(&fs.0, own), Some(260_000_000));

        // No limited group anywhere: nothing to say.
        let fs = FakeCgroups::new("none");
        fs.group("user.slice", "max", "1", V2);
        assert_eq!(cgroup_headroom(&fs.0, "0::/user.slice\n"), None);
        assert_eq!(cgroup_headroom(&fs.0, ""), None);
    }

    #[test]
    fn a_machine_is_known_by_its_lowest_hardware_address() {
        let root = std::env::temp_dir().join(format!("mini-ppdns-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let card = |name: &str, kind: &str, assigned: &str, address: &str, hardware: bool| {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            for (file, text) in [
                ("type", kind),
                ("addr_assign_type", assigned),
                ("address", address),
            ] {
                std::fs::write(dir.join(file), format!("{text}\n")).unwrap();
            }
            if hardware {
                std::fs::create_dir(dir.join("device")).unwrap();
            }
        };
        assert_eq!(hardware_address(&root), None, "nothing to read");
        card("lo", "772", "0", "00:00:00:00:00:00", false);
        card("br-lan", "1", "3", "02:00:00:00:00:01", false);
        card("dummy0", "1", "1", "02:00:00:00:00:02", false);
        card("wlan0", "1", "1", "02:00:00:00:00:03", true);
        card("eth9", "1", "0", "00:00:00:00:00:00", true);
        assert_eq!(hardware_address(&root), None, "none of these will last");
        card("eth1", "1", "0", "a0:00:00:00:00:02", true);
        card("eth0", "1", "3", "a0:00:00:00:00:01", true);
        assert_eq!(
            hardware_address(&root).as_deref(),
            Some("a0:00:00:00:00:01")
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

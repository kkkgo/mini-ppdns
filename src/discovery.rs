// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! The upstreams the `[dns]` and `[fall]` entries stand for, which for `dns://`
//! entries are whatever servers the system is configured with at the time.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ppdns_core::log;
use ppdns_core::route::Group;
use ppdns_core::upstream::{merge, Do53, Upstream};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};

use crate::ifdns::{self, Found, Lookup, Selector, DEFAULT_SERVERS};

/// How often the servers behind `dns://` entries are looked up again.
const REDISCOVER_EVERY: Duration = Duration::from_secs(60);
/// Least spacing between lookups set off by queries no upstream answered, so
/// an outage that fails every query does not re-read the system for each one.
const REDISCOVER_GAP: Duration = Duration::from_secs(10);

/// One `[dns]` / `[fall]` entry: `[<interface>@]<target>`.
#[derive(Clone, Debug)]
pub struct UpstreamSpec {
    /// Interface this entry's sockets are bound to; in its place the global
    /// `out` applies.
    pub device: Option<Arc<str>>,
    pub target: Target,
}

#[derive(Clone, Debug)]
pub enum Target {
    /// A normalized `scheme://ip:port` address.
    Addr(String),
    /// A `dns://` entry: whatever servers the host's configuration names.
    Iface(Selector),
}

impl UpstreamSpec {
    pub fn new(device: Option<Arc<str>>, target: Target) -> Self {
        UpstreamSpec { device, target }
    }
}

impl fmt::Display for UpstreamSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(dev) = &self.device {
            write!(f, "{dev}@")?;
        }
        match &self.target {
            Target::Addr(a) => f.write_str(a),
            Target::Iface(s) => s.fmt(f),
        }
    }
}

pub fn show_specs(specs: &[UpstreamSpec]) -> String {
    let names: Vec<String> = specs.iter().map(|s| s.to_string()).collect();
    format!("[{}]", names.join(", "))
}

fn show_ips(ips: &[IpAddr]) -> String {
    let names: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
    names.join(", ")
}

/// Whether any of these entries stands for servers that have to be found out,
/// and may be others a while later.
pub fn discovered(specs: &[UpstreamSpec]) -> bool {
    specs.iter().any(|s| matches!(s.target, Target::Iface(_)))
}

/// The upstreams a group with `dns://` entries asks at the moment.
struct Live {
    specs: Vec<UpstreamSpec>,
    group: Arc<Group>,
    asked: Vec<Arc<Do53>>,
}

impl Live {
    /// Have the group ask `list` from now on. An upstream that was asked before
    /// goes on being the same one, with the sockets it has pooled.
    fn replace(&mut self, list: Vec<Do53>) {
        let before = std::mem::take(&mut self.asked);
        let keep = |new: Do53| {
            let same = before.iter().find(|old| old.same_endpoint(&new));
            same.cloned().unwrap_or_else(|| Arc::new(new))
        };
        self.asked = list.into_iter().map(keep).collect();
        self.group.upstreams.replace(to_ask(&self.asked));
    }
}

/// `list` as a forwarder takes it, which does not care what kind they are.
pub fn to_ask(list: &[Arc<Do53>]) -> Vec<Arc<dyn Upstream>> {
    let any = |up: &Arc<Do53>| up.clone() as Arc<dyn Upstream>;
    list.iter().map(any).collect()
}

/// The `dns://` lookups in use, the servers each currently stands for, and
/// the groups that ask them.
pub struct Discovery {
    lookups: Vec<Lookup>,
    servers: Vec<Vec<IpAddr>>,
    /// Whether the latest lookup for each entry found anything. When it did
    /// not, `servers` keeps the previous answer, or the defaults at startup.
    found: Vec<bool>,
    out: Option<Arc<str>>,
    live: Vec<Live>,
}

impl Discovery {
    pub fn new(specs: &[&[UpstreamSpec]], out: Option<Arc<str>>) -> Self {
        let mut disc = Discovery {
            lookups: Vec::new(),
            servers: Vec::new(),
            found: Vec::new(),
            out,
            live: Vec::new(),
        };
        for spec in specs.iter().flat_map(|s| s.iter()) {
            if let Some(l) = disc.lookup_of(spec) {
                if !disc.lookups.contains(&l) {
                    disc.lookups.push(l);
                }
            }
        }
        disc.servers = vec![DEFAULT_SERVERS.to_vec(); disc.lookups.len()];
        disc.found = vec![false; disc.lookups.len()];
        disc
    }

    /// The interface `spec`'s sockets are bound to: its own, else `out`.
    fn device_of<'a>(&'a self, spec: &'a UpstreamSpec) -> Option<&'a Arc<str>> {
        spec.device.as_ref().or(self.out.as_ref())
    }

    fn lookup_of(&self, spec: &UpstreamSpec) -> Option<Lookup> {
        match &spec.target {
            Target::Iface(sel) => Some(Lookup::new(sel.clone(), self.device_of(spec).cloned())),
            Target::Addr(_) => None,
        }
    }

    /// The first lookup, logged in full: what each `dns://` entry stands for
    /// is the first thing to check when forwarding goes wrong.
    pub async fn start(&mut self) {
        if self.lookups.is_empty() {
            return;
        }
        let found = ifdns::detect(&self.lookups).await;
        for (i, f) in found.into_iter().enumerate() {
            let lookup = &self.lookups[i];
            match f {
                Some(Found { servers, source }) => {
                    log::info(&format!(
                        "{lookup} -> {} (from {source})",
                        log::hl_value(show_ips(&servers))
                    ));
                    self.servers[i] = servers;
                    self.found[i] = true;
                }
                None => log::warn(&format!(
                    "{lookup}: no DNS server found on this system, using {}",
                    show_ips(&self.servers[i])
                )),
            }
        }
    }

    /// Take in a later lookup. An entry that finds nothing keeps what it had:
    /// losing the uplink's servers for a moment (a PPP redial) is no reason to
    /// drop servers that may still answer.
    fn update(&mut self, found: Vec<Option<Found>>) {
        let mut changed = false;
        for (i, f) in found.into_iter().enumerate() {
            let lookup = &self.lookups[i];
            match f {
                Some(Found { servers, source }) => {
                    if servers != self.servers[i] {
                        log::info(&format!(
                            "{lookup} -> {} (from {source}), was {}",
                            log::hl_value(show_ips(&servers)),
                            show_ips(&self.servers[i])
                        ));
                        self.servers[i] = servers;
                        changed = true;
                    }
                    self.found[i] = true;
                }
                None if self.found[i] => {
                    log::warn(&format!(
                        "{lookup}: no DNS server found any more, keeping {}",
                        show_ips(&self.servers[i])
                    ));
                    self.found[i] = false;
                }
                None => {}
            }
        }
        if changed {
            for mut live in std::mem::take(&mut self.live) {
                live.replace(self.upstreams(&live.specs));
                self.live.push(live);
            }
        }
    }

    /// The upstreams `specs` currently stand for, in order and without
    /// repeats. An address that does not parse never gets here (see `plan`).
    pub fn upstreams(&self, specs: &[UpstreamSpec]) -> Vec<Do53> {
        let mut list = Vec::new();
        for spec in specs {
            let device = self.device_of(spec);
            match &spec.target {
                Target::Addr(url) => {
                    merge(&mut list, Do53::parse(url).map(|u| u.bound_to(device)));
                }
                Target::Iface(_) => {
                    let Some(i) = self
                        .lookup_of(spec)
                        .and_then(|l| self.lookups.iter().position(|x| *x == l))
                    else {
                        continue;
                    };
                    let found = self.servers[i].iter();
                    merge(&mut list, found.map(|ip| Do53::udp53(*ip).bound_to(device)));
                }
            }
        }
        list
    }

    /// Have `group`, which asks what `specs` stand for, `asked` at the moment,
    /// kept current by [`run`](Discovery::run) if there is anything about it
    /// that can change.
    pub fn keep_current(
        &mut self,
        specs: Vec<UpstreamSpec>,
        group: &Arc<Group>,
        asked: Vec<Arc<Do53>>,
    ) {
        if discovered(&specs) {
            self.live.push(Live {
                specs,
                group: group.clone(),
                asked,
            });
        }
    }

    /// Look the `dns://` servers up again every [`REDISCOVER_EVERY`], and
    /// sooner when a query found every upstream of a group with such entries
    /// silent, until `stopped`.
    pub async fn run(mut self, stale: Arc<Notify>, mut stopped: watch::Receiver<bool>) {
        if self.live.is_empty() {
            return;
        }
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + REDISCOVER_EVERY,
            REDISCOVER_EVERY,
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last = Instant::now();
        loop {
            tokio::select! {
                _ = stopped.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
                _ = stale.notified() => {
                    if last.elapsed() < REDISCOVER_GAP { continue; }
                }
            }
            last = Instant::now();
            let found = ifdns::detect(&self.lookups).await;
            self.update(found);
        }
    }
}

/// Every interface upstream sockets get bound to: `out` and each entry's own.
pub fn bound_devices(out: Option<&Arc<str>>, specs: &[&[UpstreamSpec]]) -> Vec<Arc<str>> {
    let mut devs: Vec<Arc<str>> = out.into_iter().cloned().collect();
    for dev in specs
        .iter()
        .flat_map(|s| s.iter())
        .filter_map(|s| s.device.as_ref())
    {
        if !devs.contains(dev) {
            devs.push(dev.clone());
        }
    }
    devs
}

/// Make sure sockets can be bound to `dev` before serving: without that right
/// every query to an upstream bound there would fail. An interface that does
/// not exist yet (a PPP link still dialing) is only warned about.
pub async fn check_bind_device(dev: &str) -> Result<(), String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("Error: interface {dev}: {e}"))?;
    match sock.bind_device(Some(dev.as_bytes())) {
        Ok(()) => {
            log::info(&format!(
                "upstream sockets can bind to {}",
                log::hl_value(dev)
            ));
            Ok(())
        }
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
            log::warn(&format!(
                "interface {dev} does not exist yet; upstreams bound to it fail until it appears"
            ));
            Ok(())
        }
        Err(e) => Err(format!(
            "Error: interface {dev}: cannot bind sockets to it: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ppdns_core::cache::Cache;
    use ppdns_core::upstream::Forwarder;
    use std::collections::HashSet;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn labels(list: &[Do53]) -> Vec<String> {
        list.iter().map(|u| u.label().to_string()).collect()
    }

    fn found(servers: &[&str]) -> Option<Found> {
        Some(Found {
            servers: ips(servers),
            source: "test".into(),
        })
    }

    fn addr(url: &str) -> UpstreamSpec {
        UpstreamSpec::new(None, Target::Addr(url.into()))
    }

    fn auto() -> UpstreamSpec {
        UpstreamSpec::new(None, Target::Iface(Selector::Auto))
    }

    fn iface(name: &str) -> UpstreamSpec {
        UpstreamSpec::new(None, Target::Iface(Selector::Iface(name.into())))
    }

    fn on(dev: &str, spec: UpstreamSpec) -> UpstreamSpec {
        UpstreamSpec::new(Some(Arc::from(dev)), spec.target)
    }

    fn devices(list: &[Do53]) -> Vec<Option<&str>> {
        list.iter().map(Do53::device).collect()
    }

    #[test]
    fn dns_entries_expand_in_place_without_repeats() {
        let main = vec![addr("udp://10.0.0.8:53"), auto(), iface("eth0")];
        let fall = vec![auto(), addr("udp://223.5.5.5:53")];
        let mut disc = Discovery::new(&[&main, &fall], None);
        assert_eq!(
            disc.lookups,
            [
                Lookup::new(Selector::Auto, None),
                Lookup::new(Selector::Iface("eth0".into()), None)
            ],
            "each lookup is done once however often it appears"
        );
        assert_eq!(
            labels(&disc.upstreams(&fall)),
            ["udp://223.5.5.5:53", "udp://119.29.29.29:53"],
            "before anything is found the defaults stand in, and are not repeated"
        );
        disc.servers = vec![
            ips(&["192.0.2.1", "192.0.2.2"]),
            ips(&["192.0.2.2", "192.0.2.3"]),
        ];
        assert_eq!(
            labels(&disc.upstreams(&main)),
            [
                "udp://10.0.0.8:53",
                "udp://192.0.2.1:53",
                "udp://192.0.2.2:53",
                "udp://192.0.2.3:53"
            ]
        );
        assert_eq!(
            show_specs(&main),
            "[udp://10.0.0.8:53, dns://%, dns://eth0]"
        );
    }

    /// A group asking what `specs` stand for in `disc`, and kept current by it.
    fn follow(disc: &mut Discovery, specs: &[UpstreamSpec]) -> Arc<Group> {
        let asked: Vec<_> = disc.upstreams(specs).into_iter().map(Arc::new).collect();
        let group = Arc::new(Group {
            upstreams: Forwarder::new(to_ask(&asked), Duration::from_secs(1)),
            cache: Arc::new(Cache::new(64)),
            cache_label: Arc::from(""),
            alone_for: Duration::ZERO,
            trusted_rcodes: HashSet::new(),
            trusted_empty_aaaa: false,
        });
        disc.keep_current(specs.to_vec(), &group, asked);
        group
    }

    #[test]
    fn a_lookup_that_finds_nothing_keeps_the_servers_in_force() {
        let specs = vec![auto()];
        let mut disc = Discovery::new(&[&specs], None);
        let group = follow(&mut disc, &specs);
        let now = |disc: &Discovery| -> Vec<String> {
            let asked = disc.live[0].asked.iter();
            asked.map(|u| u.label().to_string()).collect()
        };
        assert_eq!(group.upstreams.sockets_per_query(), 2);

        disc.update(vec![found(&["192.0.2.1"])]);
        assert_eq!(now(&disc), ["udp://192.0.2.1:53"]);
        assert_eq!(group.upstreams.sockets_per_query(), 1, "asked from now on");
        assert!(disc.found[0]);

        disc.update(vec![None]);
        assert_eq!(
            now(&disc),
            ["udp://192.0.2.1:53"],
            "a lost answer (a PPP redial in progress) does not drop the servers"
        );
        assert!(!disc.found[0]);

        let kept = disc.live[0].asked[0].clone();
        disc.update(vec![found(&["192.0.2.9", "192.0.2.1"])]);
        assert_eq!(now(&disc), ["udp://192.0.2.9:53", "udp://192.0.2.1:53"]);
        assert!(
            Arc::ptr_eq(&disc.live[0].asked[1], &kept),
            "a server that is still there keeps its pooled sockets"
        );
    }

    #[test]
    fn plain_addresses_leave_nothing_to_keep_current() {
        let specs = vec![on("br-lan", addr("udp://10.0.0.8:53"))];
        let mut disc = Discovery::new(&[&specs], None);
        assert!(disc.lookups.is_empty());
        follow(&mut disc, &specs);
        assert!(disc.live.is_empty());
    }

    #[test]
    fn out_binds_every_upstream_it_can() {
        let specs = vec![
            addr("udp://127.0.0.1:5353"),
            addr("tcp://10.0.0.8:53"),
            auto(),
        ];
        let disc = Discovery::new(&[&specs], Some(Arc::from("pppoe-wan")));
        let list = disc.upstreams(&specs);
        assert_eq!(
            devices(&list),
            [
                None,
                Some("pppoe-wan"),
                Some("pppoe-wan"),
                Some("pppoe-wan")
            ],
            "loopback stays unbound"
        );
    }

    #[test]
    fn an_entrys_own_interface_wins_over_out() {
        let main = vec![on("br-lan", addr("udp://10.10.10.8:53"))];
        let fall = vec![auto(), addr("udp://223.5.5.5:53")];
        let disc = Discovery::new(&[&main, &fall], Some(Arc::from("pppoe-wan")));
        assert_eq!(
            devices(&disc.upstreams(&main)),
            [Some("br-lan")],
            "the LAN main DNS stays on the LAN while out sends the rest to the WAN"
        );
        // The defaults already include 223.5.5.5, so it is listed once.
        assert_eq!(
            devices(&disc.upstreams(&fall)),
            [Some("pppoe-wan"), Some("pppoe-wan")]
        );
        let none = Discovery::new(&[&main], None);
        assert_eq!(devices(&none.upstreams(&main)), [Some("br-lan")]);
    }

    #[test]
    fn a_bound_automatic_entry_means_that_interfaces_dns() {
        let main = vec![on("eth1", auto())];
        let fall = vec![auto(), iface("wan"), on("eth1", iface("wan"))];
        let mut disc = Discovery::new(&[&main, &fall], Some(Arc::from("pppoe-wan")));
        assert_eq!(
            disc.lookups,
            [
                Lookup::new(Selector::Auto, Some(Arc::from("eth1"))),
                Lookup::new(Selector::Auto, Some(Arc::from("pppoe-wan"))),
                Lookup::new(Selector::Iface("wan".into()), None),
            ],
            "dns://% is looked up per egress; a named interface once"
        );
        disc.servers = vec![
            ips(&["192.0.2.1"]),
            ips(&["192.0.2.2"]),
            ips(&["192.0.2.3"]),
        ];
        let main_list = disc.upstreams(&main);
        assert_eq!(labels(&main_list), ["udp://192.0.2.1:53"]);
        assert_eq!(devices(&main_list), [Some("eth1")]);
        let fall_list = disc.upstreams(&fall);
        assert_eq!(
            labels(&fall_list),
            [
                "udp://192.0.2.2:53",
                "udp://192.0.2.3:53",
                "udp://192.0.2.3:53"
            ]
        );
        assert_eq!(
            devices(&fall_list),
            [Some("pppoe-wan"), Some("pppoe-wan"), Some("eth1")],
            "the same server bound to two interfaces is two upstreams"
        );
    }

    #[test]
    fn every_bound_interface_is_checked_once() {
        let main = vec![
            on("br-lan", addr("udp://10.10.10.8:53")),
            on("eth1", auto()),
        ];
        let fall = vec![on("br-lan", auto()), addr("udp://223.5.5.5:53")];
        let out: Arc<str> = Arc::from("pppoe-wan");
        let devs = bound_devices(Some(&out), &[&main, &fall]);
        let names: Vec<&str> = devs.iter().map(|d| &**d).collect();
        assert_eq!(names, ["pppoe-wan", "br-lan", "eth1"]);
        assert!(bound_devices(None, &[&fall[1..]]).is_empty());
    }
}

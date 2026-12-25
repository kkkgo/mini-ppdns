// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What runs for one configuration: the main and the fallback DNS with their
//! caches, the monitor that tells whether the main one is up, and the handler
//! that ties them together. How configurations come and go is up to
//! [`ppdns_core::program`].

use std::collections::HashSet;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use ppdns_core::cache::Cache;
use ppdns_core::conffile::Document;
use ppdns_core::handler::Handler;
use ppdns_core::local_resolver::{AutoDetect, PtrResolver};
use ppdns_core::pplog::Peer;
use ppdns_core::program::{self, Program, Supervisor, Works};
use ppdns_core::route::Group;
use ppdns_core::sysinfo::{
    calculate_cache_size, calculate_fallback_cache_size, get_available_memory, limit_to_memory,
};
use ppdns_core::upstream::{Do53, Forwarder, MAX_UPSTREAMS};
use ppdns_core::{descriptors, log};
use tokio::sync::{watch, Notify, Semaphore};

use crate::config::Config;
use crate::discovery::{
    bound_devices, check_bind_device, discovered, show_specs, to_ask, Discovery, UpstreamSpec,
};
use crate::hook::HookMonitor;
use crate::plan::{Settings, Source};
use crate::routes::Routes;

/// How many main queries may go on at a time after the fallback has answered
/// their clients. An answer that arrives then still fills the cache.
const MAX_LINGERING: usize = 64;

/// Upper estimates, in bytes, of what a query costs while it waits for its
/// upstreams, and of what each socket it holds adds. The kernel's part and what
/// the allocator loses to rounding are included.
const PER_QUERY: u64 = 8 << 10;
const PER_SOCKET: u64 = 12 << 10;

type Plan = program::Plan<Settings>;

/// Serve what `plan` says, made from `doc`, and whatever comes to replace it,
/// until SIGINT/SIGTERM. Blocks on a fresh Tokio runtime. Returns an error
/// string on fatal setup failure.
pub fn run(source: Source, doc: Document, plan: Plan) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build runtime: {e}"))?;
    #[cfg(feature = "profiling")]
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(1997)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .ok();

    let result = rt.block_on(serve(source, doc, plan));

    #[cfg(feature = "profiling")]
    if let Some(g) = guard {
        if let Ok(report) = g.report().build() {
            if let Ok(f) = std::fs::File::create("flamegraph.svg") {
                let _ = report.flamegraph(f);
                eprintln!("wrote flamegraph.svg");
            }
            // Folded stacks (leaf-first per frame) for exact self-time analysis.
            let mut folded = String::new();
            for (frames, count) in report.data.iter() {
                let mut names: Vec<String> = Vec::new();
                for f in frames.frames.iter().rev() {
                    for sym in f.iter().rev() {
                        names.push(sym.name());
                    }
                }
                folded.push_str(&names.join(";"));
                folded.push_str(&format!(" {count}\n"));
            }
            let _ = std::fs::write("folded.txt", folded);
            eprintln!("wrote folded.txt");
        }
    }

    // Dropping the runtime would wait for as long as a name lookup hangs.
    rt.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn serve(source: Source, doc: Document, plan: Plan) -> Result<(), String> {
    let avail = get_available_memory();
    log::info(&format!("mini-ppdns {}", crate::VERSION));
    log::info(&format!(
        "available memory {} {}",
        log::hl_value(avail / 1024 / 1024),
        log::hl_unit("MB")
    ));
    let app = App {
        available: avail,
        lingering: Arc::new(Semaphore::new(MAX_LINGERING)),
    };
    let supervisor = Supervisor::start(app, source, doc, plan).await?;
    // Everything is bound and serving; a `-d` parent is waiting to hear it.
    crate::ready::serving();
    supervisor.run().await;
    log::info("shutdown complete");
    Ok(())
}

/// What outlives any one configuration.
struct App {
    /// Memory available at startup, in bytes, 0 for unknown. Measured once:
    /// later on, the caches themselves would count as used.
    available: u64,
    /// Shared, so that the main queries still under way for a configuration
    /// that was replaced count as well.
    lingering: Arc<Semaphore>,
}

/// What one configuration leaves to the next.
struct State {
    answers: Answers,
    cache: Arc<Cache>,
    fall_cache: Arc<Cache>,
    /// Whether its hook has found the main DNS down.
    main_down: Arc<AtomicBool>,
}

/// The settings that decide what goes into the caches. A configuration that
/// agrees with the previous one on all of them takes its caches over: every
/// other setting is applied to a query before it gets to a cache.
#[derive(PartialEq)]
struct Answers {
    dns: Vec<String>,
    fall: Vec<String>,
    out: String,
    aaaa: String,
    lite: String,
    trust_rcode: Vec<i32>,
}

impl Answers {
    fn of(cfg: &Config) -> Answers {
        Answers {
            dns: cfg.dns.clone(),
            fall: cfg.fall.clone(),
            out: cfg.out.clone(),
            aaaa: cfg.aaaa.clone(),
            lite: cfg.lite.clone(),
            trust_rcode: cfg.trust_rcode.clone(),
        }
    }
}

impl Program for App {
    type Source = Source;
    type Cache = Cache;
    type State = State;

    async fn start(
        &mut self,
        settings: Settings,
        peer: Option<Arc<Peer>>,
        old: Option<&State>,
        stopped: &watch::Receiver<bool>,
    ) -> Result<Works<Cache, State>, String> {
        let Settings {
            cfg,
            matcher,
            dns,
            fall,
        } = settings;

        let out: Option<Arc<str>> = (!cfg.out.is_empty()).then(|| Arc::from(cfg.out.as_str()));
        for dev in bound_devices(out.as_ref(), &[&dns, &fall]) {
            check_bind_device(&dev).await?;
        }

        let mut disc = Discovery::new(&[&dns, &fall], out);
        disc.start().await;
        let [main_list, fall_list] = [&dns, &fall].map(|specs| {
            disc.upstreams(specs)
                .into_iter()
                .map(Arc::new)
                .collect::<Vec<_>>()
        });
        // Upstreams past MAX_UPSTREAMS are never queried (the per-query
        // candidate set is capped). Warn rather than silently ignore them.
        let cap = MAX_UPSTREAMS;
        for (what, list) in [("dns", &main_list), ("fallback", &fall_list)] {
            if list.len() > cap {
                log::warn(&format!(
                    "{} {what} upstreams configured; only the first {cap} are used per query",
                    list.len()
                ));
            }
        }

        let timings = Timings::from_qtime(Duration::from_millis(cfg.qtime as u64));
        log::info(&format!(
            "upstreams dns={} fall={}",
            show_specs(&dns),
            show_specs(&fall)
        ));

        let answers = Answers::of(&cfg);
        let (cache, fall_cache) = match old.filter(|o| o.answers == answers) {
            Some(o) => (o.cache.clone(), o.fall_cache.clone()),
            None => self.new_caches(),
        };

        let stale = Arc::new(Notify::new());
        let forwarder = |specs: &[UpstreamSpec], list: &[Arc<Do53>], timeout: Duration| {
            // An NXDOMAIN waits up to `qtime` for a peer's NOERROR: the
            // threshold already chosen for how long a slow upstream is waited
            // on.
            let fwd = Forwarder::new(to_ask(list), timeout).settle_after(timings.hedge_after);
            match discovered(specs) {
                true => fwd.report_silence(stale.clone()),
                false => fwd,
            }
        };
        let trusted = cfg.trust_rcode.iter().filter_map(|&r| u8::try_from(r).ok());
        let main = Arc::new(Group {
            // Something stands in for this group, and for the other nothing.
            upstreams: forwarder(&dns, &main_list, timings.main).with_breaker(),
            cache: cache.clone(),
            cache_label: Arc::from("cache"),
            alone_for: timings.hedge_after,
            trusted_rcodes: trusted.collect(),
            trusted_empty_aaaa: cfg.aaaa == "noerror",
        });
        let fall_back = Arc::new(Group {
            upstreams: forwarder(&fall, &fall_list, timings.fall),
            cache: fall_cache.clone(),
            cache_label: Arc::from("cache-fall"),
            alone_for: timings.fall,
            trusted_rcodes: HashSet::new(),
            trusted_empty_aaaa: false,
        });
        disc.keep_current(dns, &main, main_list);
        disc.keep_current(fall, &fall_back, fall_list);
        let fall = fall_back;
        tokio::spawn(disc.run(stale, stopped.clone()));

        let resolver = local_resolver(&cfg);
        if let Some(r) = &resolver {
            tokio::spawn(r.clone().watch(stopped.clone()));
        }

        // Built before the hook, which reports to it.
        let pplog = peer.and_then(|peer| cfg.pplog.reporter(peer));

        // Hook health monitor.
        let hook = cfg.hook.as_ref().filter(|h| !h.exec.is_empty());
        let main_down = match (hook, old) {
            (Some(_), Some(old)) => old.main_down.clone(),
            _ => Arc::default(),
        };
        if let Some(h) = hook {
            let mon = HookMonitor {
                cfg: h.clone(),
                failed: main_down.clone(),
                cache: cache.clone(),
                pplog: pplog.clone(),
            };
            tokio::spawn(mon.run(stopped.clone()));
            log::info(&format!(
                "hook enabled exec={:?} sleep={} retry={} count={}",
                h.exec, h.sleep_time, h.retry_time, h.count
            ));
        }

        let sockets = [&main, &fall].map(|g| g.upstreams.sockets_per_query());
        let per_query = sockets.iter().sum();
        let lingering = MAX_LINGERING * sockets[0];
        let limits = limit_to_memory(
            descriptors::share_out(descriptors::limit(), per_query, lingering),
            self.available,
            PER_QUERY + PER_SOCKET * per_query as u64,
        );
        descriptors::make_room(limits, per_query, lingering);
        let routes = Routes::new(&main, &fall, matcher, main_down.clone());
        Ok(Works {
            handler: Handler {
                router: Box::new(routes),
                resolver,
                block_aaaa: cfg.aaaa == "no",
                block_svcb: cfg.block_svcb,
                boguspriv: cfg.boguspriv,
                lite: cfg.lite == "yes",
                lingering: self.lingering.clone(),
                pplog,
            },
            limits,
            groups: vec![("dns", main), ("fall", fall)],
            state: State {
                answers,
                cache,
                fall_cache,
                main_down,
            },
        })
    }
}

impl App {
    /// Empty caches for the answers of the main and the fallback upstreams.
    /// The two are kept apart (see [`Group::cache`]): that is what lets
    /// force_fall clients and a hook-down outage share entries safely.
    fn new_caches(&self) -> (Arc<Cache>, Arc<Cache>) {
        let cap = calculate_cache_size(self.available);
        let fall_cap = calculate_fallback_cache_size(cap);
        let cache = Arc::new(Cache::new(cap));
        let fall_cache = Arc::new(Cache::new(fall_cap));
        log::info(&format!(
            "cache capacity {} entries / {} {} (fallback {} entries / {} {})",
            log::hl_value(cap),
            log::hl_value(cache.byte_budget() / 1024 / 1024),
            log::hl_unit("MB"),
            log::hl_value(fall_cap),
            log::hl_value(fall_cache.byte_budget() / 1024 / 1024),
            log::hl_unit("MB")
        ));
        (cache, fall_cache)
    }
}

/// The deadlines the two upstream stages run on, all derived from `qtime`.
struct Timings {
    /// How long the main DNS gets alone before the fallback joins in.
    hedge_after: Duration,
    /// The main's whole deadline. It is the full window the client waits, not
    /// `qtime`: once the fallback has joined in, a main answer that still
    /// arrives first is the answer this client asked for — and only a main
    /// that misses this deadline is the failure the breaker counts.
    main: Duration,
    /// The fallback's deadline, and so the longest the client waits.
    fall: Duration,
}

impl Timings {
    fn from_qtime(qtime: Duration) -> Self {
        let fall = qtime * 10;
        Timings {
            hedge_after: qtime,
            main: qtime + fall,
            fall,
        }
    }
}

/// Which group of default paths to probe. Each group answers only for itself:
/// naming a lease file says nothing about hosts files, and `[hosts]` entries
/// overlay the hosts files instead of standing in for them — which is what the
/// ReadMe promises.
fn auto_detect_for(cfg: &Config) -> AutoDetect {
    AutoDetect {
        lease: cfg.lease_file.is_empty(),
        hosts: cfg.hosts_file.is_empty(),
    }
}

/// Local resolver (lease/hosts files + `[hosts]` statics) — None if nothing to
/// resolve.
fn local_resolver(cfg: &Config) -> Option<Arc<PtrResolver>> {
    let resolver = PtrResolver::with_static_ptr(
        cfg.lease_file.clone(),
        cfg.hosts_file.clone(),
        auto_detect_for(cfg),
        &cfg.hosts.addresses,
        &cfg.hosts.names,
    )?;
    log::info(&format!(
        "local resolver enabled lease_files {} hosts_files {} static_hosts {} boguspriv {}",
        log::hl_value(resolver.lease_files_desc()),
        log::hl_value(resolver.hosts_files_desc()),
        log::hl_value(cfg.hosts.addresses.len()),
        log::hl_value(cfg.boguspriv),
    ));
    Some(Arc::new(resolver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ppdns_core::program::Source as _;
    use ppdns_core::server::Limits;
    use ppdns_core::settings::Hosts;

    #[test]
    fn the_main_stage_may_answer_for_as_long_as_the_client_waits() {
        for ms in [50u64, 250, 1_000] {
            let t = Timings::from_qtime(Duration::from_millis(ms));
            assert_eq!(t.hedge_after, Duration::from_millis(ms), "{ms}ms");
            // The fallback joins in at the threshold; the main keeps going to
            // the end of the window, so a late main answer can still win —
            // and a main cut off at the threshold would look like a failure
            // to the breaker when it is only slow.
            assert!(
                t.hedge_after < t.main,
                "{ms}ms: the main must outlast the threshold"
            );
            assert!(
                t.main >= t.hedge_after + t.fall,
                "{ms}ms: the main must last as long as the client is willing to wait"
            );
        }
    }

    /// Memory bounds what is taken on, and a query costs more of it the more
    /// upstreams it is put to.
    #[tokio::test]
    async fn a_small_machine_takes_on_less() {
        // Or descriptors may be what is scarce.
        descriptors::raise_limit();
        let start = |available: u64, dns: &'static str| async move {
            let args = ["-dns", dns, "-fall", "192.0.2.9"].map(String::from);
            let source = Source::new(crate::cli::parse(args).unwrap());
            let plan = source.plan(&source.read().unwrap()).unwrap();
            let lingering = Arc::new(Semaphore::new(MAX_LINGERING));
            let mut app = App {
                available,
                lingering,
            };
            let (_stop, stopped) = watch::channel(false);
            app.start(plan.own, None, None, &stopped).await.unwrap()
        };
        let limits = |udp, tcp, tcp_conns| Limits {
            udp,
            tcp,
            tcp_conns,
        };
        let one = start(40 << 20, "192.0.2.1").await;
        assert_eq!(one.limits, limits(160, 80, 160));
        let three = start(40 << 20, "192.0.2.1,192.0.2.2,192.0.2.3").await;
        assert_eq!(three.limits, limits(91, 45, 160));
        let unknown = start(0, "192.0.2.1").await;
        let all = descriptors::share_out(descriptors::limit(), 2, MAX_LINGERING);
        assert_eq!(unknown.limits, all);
        // The kernel's table is large enough for that before it is served.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let entries = status.lines().find_map(|l| l.strip_prefix("FDSize:"));
        let entries: usize = entries.unwrap().trim().parse().unwrap();
        assert!(entries >= (all.udp + all.tcp) * 2, "{entries} for {all:?}");
        // The caches go by the same figure.
        let budget = |w: &Works<Cache, State>| w.state.cache.byte_budget();
        assert!((7 << 20..=8 << 20).contains(&budget(&one)));
        assert!(budget(&unknown) > 100 << 20);
    }

    #[test]
    fn each_file_group_probes_its_own_default() {
        let with = |lease: &[&str], hosts: &[&str]| {
            auto_detect_for(&Config {
                lease_file: lease.iter().map(|s| (*s).to_string()).collect(),
                hosts_file: hosts.iter().map(|s| (*s).to_string()).collect(),
                hosts: Hosts {
                    addresses: [("static.lan.".to_string(), Vec::new())].into(),
                    ..Hosts::default()
                },
                ..Config::default()
            })
        };
        let a = with(&[], &[]);
        assert!(a.lease && a.hosts, "nothing named: both defaults apply");
        let b = with(&["/tmp/x.leases"], &[]);
        assert!(!b.lease && b.hosts, "a named lease file leaves hosts alone");
        let c = with(&[], &["/tmp/x.hosts"]);
        assert!(
            c.lease && !c.hosts,
            "a named hosts file leaves leases alone"
        );
        let d = with(&["/tmp/x.leases"], &["/tmp/x.hosts"]);
        assert!(!d.lease && !d.hosts);
    }
}

// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! A handler for the tests: a main group, and a fallback that stands in for it.

use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::Duration;

use domain::base::iana::Rtype;
use tokio::sync::Semaphore;

use super::Handler;
use crate::cache::{Cache, Store};
use crate::pplog::{ROUTE_FALL, ROUTE_FORCE_FALL, ROUTE_HOOK_FALL, ROUTE_LOCAL};
use crate::route::{Group, Origin, Route, Router, Step};
use crate::upstream::{Do53, Forwarder, Upstream};

pub struct Rig {
    handler: Handler,
    pub main: Arc<Group>,
    pub fall: Arc<Group>,
}

/// Everybody goes the usual way, except for one client.
pub struct ByClient<C = Cache> {
    pub usual: Route<C>,
    pub other: Option<(IpAddr, Route<C>)>,
}

impl<C: Store> Router<C> for ByClient<C> {
    fn route(&self, _: &[u8], _: Rtype, from: Origin) -> &Route<C> {
        match &self.other {
            Some((ip, route)) if *ip == from.client => route,
            _ => &self.usual,
        }
    }
}

/// The upstreams at `urls`, with nothing special about them.
pub fn group(urls: Vec<String>, timeout: Duration, label: &str) -> Group {
    group_with(Cache::new(1024), urls, timeout, label)
}

pub fn group_with<C>(cache: C, urls: Vec<String>, timeout: Duration, label: &str) -> Group<C> {
    let parsed = urls.iter().map(|url| Do53::parse(url).unwrap());
    let upstreams = parsed.map(|up| Arc::new(up) as Arc<dyn Upstream>).collect();
    Group {
        upstreams: Forwarder::new(upstreams, timeout),
        cache: Arc::new(cache),
        cache_label: Arc::from(label),
        alone_for: Duration::ZERO,
        trusted_rcodes: HashSet::new(),
        trusted_empty_aaaa: false,
    }
}

pub fn step<C>(group: &Arc<Group<C>>, label: &'static str, report: u8, stand_in: bool) -> Step<C> {
    Step {
        group: group.clone(),
        label,
        report,
        stand_in,
        condition: None,
        passed: None,
    }
}

/// `client`, at the first of the addresses listened on.
pub fn origin(client: &str) -> Origin {
    Origin {
        client: client.parse().unwrap(),
        listener: 0,
    }
}

/// How many queries may go on without their client.
pub const LINGERING: usize = 16;

/// A handler that sends every query down this route.
pub fn handler<C: Store>(steps: impl Into<Route<C>>) -> Handler<C> {
    Handler {
        router: Box::new(ByClient {
            usual: steps.into(),
            other: None,
        }),
        resolver: None,
        block_aaaa: true,
        block_svcb: true,
        boguspriv: true,
        lite: true,
        lingering: Arc::new(Semaphore::new(LINGERING)),
        pplog: None,
    }
}

impl Rig {
    /// `main` and `fall` are the URLs of the two groups' upstreams. The main
    /// group has `alone_ms` to itself and `main_ms` altogether, the fallback
    /// `fall_ms`. `adjust` may change the main group.
    pub fn new(
        main: Vec<String>,
        fall: Vec<String>,
        [alone_ms, main_ms, fall_ms]: [u64; 3],
        adjust: impl FnOnce(&mut Group),
    ) -> Rig {
        let mut main = group(main, Duration::from_millis(main_ms), "cache");
        main.upstreams = main.upstreams.with_breaker();
        main.alone_for = Duration::from_millis(alone_ms);
        adjust(&mut main);
        let main = Arc::new(main);
        let fall = Arc::new(group(fall, Duration::from_millis(fall_ms), "cache-fall"));
        Rig {
            handler: handler([
                step(&main, "local", ROUTE_LOCAL, false),
                step(&fall, "fall", ROUTE_FALL, true),
            ]),
            main,
            fall,
        }
    }

    /// Send `client` to the fallback alone, as a matter of policy.
    pub fn force(&mut self, client: &str) {
        let forced = [step(&self.fall, "force_fall", ROUTE_FORCE_FALL, false)];
        let from = origin(client);
        let usual = self.router.route(b"\0", Rtype::A, from).clone();
        self.router = Box::new(ByClient {
            usual,
            other: Some((from.client, forced.into())),
        });
    }

    /// Send everybody to the fallback alone, for as long as the main group is
    /// down.
    pub fn outage(&mut self) {
        self.router = handler([step(&self.fall, "hook_fall", ROUTE_HOOK_FALL, true)]).router;
    }

    pub fn into_handler(self) -> Handler {
        self.handler
    }
}

impl Deref for Rig {
    type Target = Handler;
    fn deref(&self) -> &Handler {
        &self.handler
    }
}

impl DerefMut for Rig {
    fn deref_mut(&mut self) -> &mut Handler {
        &mut self.handler
    }
}

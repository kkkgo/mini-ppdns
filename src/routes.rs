// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Who a query goes to: the main DNS with the fallback standing in for it, or
//! the fallback alone.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use domain::base::iana::Rtype;
use ppdns_core::pplog::{ROUTE_FALL, ROUTE_FORCE_FALL, ROUTE_HOOK_FALL, ROUTE_LOCAL};
use ppdns_core::route::{Group, Origin, Route, Router, Step};

use crate::forcefall::ForceFallMatcher;

/// The name the main DNS answers for itself, lower-cased on the wire. Whoever
/// asks for it wants to know whether the main DNS is there, so nothing else may
/// answer in its place as a matter of course.
const PAOPAO_DNS_WIRE: &[u8] = b"\x06paopao\x03dns\x00";

pub struct Routes {
    usual: Route,
    /// For the clients `force_fall` names. That is a policy and no failure, so
    /// they get to see the real TTLs.
    forced: Route,
    /// For everyone, while the hook says that the main DNS is down.
    outage: Route,
    force_fall: ForceFallMatcher,
    main_down: Arc<AtomicBool>,
}

impl Routes {
    pub fn new(
        main: &Arc<Group>,
        fall: &Arc<Group>,
        force_fall: ForceFallMatcher,
        main_down: Arc<AtomicBool>,
    ) -> Routes {
        let step = |group: &Arc<Group>, label, report, stand_in| Step {
            group: group.clone(),
            label,
            report,
            stand_in,
            condition: None,
            passed: None,
        };
        Routes {
            usual: Arc::new([
                step(main, "local", ROUTE_LOCAL, false),
                step(fall, "fall", ROUTE_FALL, true),
            ]),
            forced: Arc::new([step(fall, "force_fall", ROUTE_FORCE_FALL, false)]),
            outage: Arc::new([step(fall, "hook_fall", ROUTE_HOOK_FALL, true)]),
            force_fall,
            main_down,
        }
    }
}

impl Router for Routes {
    fn route(&self, name: &[u8], _: Rtype, from: Origin) -> &Route {
        let down = self.main_down.load(Ordering::Relaxed);
        let fall_only = down || self.force_fall.matches(from.client);
        if !fall_only || name == PAOPAO_DNS_WIRE {
            &self.usual
        } else if down {
            &self.outage
        } else {
            &self.forced
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ppdns_core::cache::Cache;
    use ppdns_core::upstream::Forwarder;
    use std::collections::HashSet;
    use std::time::Duration;

    fn group() -> Arc<Group> {
        Arc::new(Group {
            upstreams: Forwarder::new(vec![], Duration::ZERO),
            cache: Arc::new(Cache::new(64)),
            cache_label: Arc::from(""),
            alone_for: Duration::ZERO,
            trusted_rcodes: HashSet::new(),
            trusted_empty_aaaa: false,
        })
    }

    /// The labels of the route `client` gets for `name`.
    fn taken(routes: &Routes, name: &[u8], client: &str) -> Vec<&'static str> {
        let from = Origin {
            client: client.parse().unwrap(),
            listener: 0,
        };
        let route = routes.route(name, Rtype::A, from);
        route.iter().map(|step| step.label).collect()
    }

    #[test]
    fn clients_go_where_policy_and_health_send_them() {
        let (main, fall) = (group(), group());
        let forced = ForceFallMatcher::new(&["10.0.0.7".parse().unwrap()], &[]);
        let down = Arc::new(AtomicBool::new(false));
        let routes = Routes::new(&main, &fall, forced, down.clone());
        let name = b"\x07example\x03com\x00";
        assert_eq!(taken(&routes, name, "10.0.0.9"), ["local", "fall"]);
        assert_eq!(taken(&routes, name, "10.0.0.7"), ["force_fall"]);
        down.store(true, Ordering::Relaxed);
        for client in ["10.0.0.9", "10.0.0.7"] {
            assert_eq!(taken(&routes, name, client), ["hook_fall"]);
        }
        // The main DNS is asked about itself whatever else is the case.
        for client in ["10.0.0.9", "10.0.0.7"] {
            assert_eq!(taken(&routes, PAOPAO_DNS_WIRE, client), ["local", "fall"]);
        }
    }

    /// An answer in place of the main DNS's has to be asked for again soon; one
    /// the client is meant to get from the fallback does not.
    #[test]
    fn only_a_failover_hides_the_real_ttl() {
        let (main, fall) = (group(), group());
        let routes = Routes::new(&main, &fall, ForceFallMatcher::default(), Arc::default());
        let stand_ins = |route: &Route| -> Vec<bool> { route.iter().map(|s| s.stand_in).collect() };
        assert_eq!(stand_ins(&routes.usual), [false, true]);
        assert_eq!(stand_ins(&routes.forced), [false]);
        assert_eq!(stand_ins(&routes.outage), [true]);
        assert!(Arc::ptr_eq(&routes.usual[0].group, &main));
        for route in [&routes.usual, &routes.forced, &routes.outage] {
            assert!(Arc::ptr_eq(&route.last().unwrap().group, &fall));
        }
    }
}

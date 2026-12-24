// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Who gets to answer a query, and in what order.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use domain::base::iana::{Rcode, Rtype};

use crate::cache::Cache;
use crate::recent::{Noted, Recent};
use crate::upstream::Forwarder;

/// One way to resolve names: who to ask, what they said before, and how far
/// their word goes.
pub struct Group<C = Cache> {
    pub upstreams: Forwarder,
    /// Answers of these upstreams and of no others. Who asked makes no
    /// difference to it, which is what makes sharing it between routes safe:
    /// every reader gets what this group has said.
    pub cache: Arc<C>,
    /// What the log calls an answer out of `cache`.
    pub cache_label: Arc<str>,
    /// How long the group is asked on its own before the next one of the route
    /// is asked alongside. Its query is *not* cancelled at that point and can
    /// still win, which is the whole point: its answer is the one the route
    /// prefers.
    pub alone_for: Duration,
    /// Rcodes to take from this group as the answer, although another group
    /// might know better.
    pub trusted_rcodes: HashSet<u8>,
    /// Whether its "no such record" is the answer for an AAAA query.
    pub trusted_empty_aaaa: bool,
}

impl<C> Group<C> {
    /// Whether the group's word is final on something other than records.
    pub(crate) fn is_trusted_with(&self, rcode: Rcode, empty: bool, qtype: Rtype) -> bool {
        self.trusted_rcodes.contains(&u8::from(rcode))
            || (self.trusted_empty_aaaa && qtype == Rtype::AAAA && rcode == Rcode::NOERROR && empty)
    }
}

/// Decides whether records count, by the addresses among them and the type
/// asked for. Every answer out of a cache is put to it as well, on the loops
/// that take the queries in, so it has to be quick and must not block.
pub type Condition = dyn Fn(Rtype, &mut dyn Iterator<Item = IpAddr>) -> bool + Send + Sync;

/// A group's place in a [`Route`].
pub struct Step<C = Cache> {
    pub group: Arc<Group<C>>,
    /// What the log calls answers obtained here.
    pub label: &'static str,
    /// What telemetry calls them: one of the `ROUTE_*` of [`crate::pplog`].
    pub report: u8,
    /// Whether the group only stands in for one that ought to have answered.
    /// Its answers then reach the client with a TTL of 1, so that the client
    /// is soon back to ask the right one. The cache keeps the real TTL.
    pub stand_in: bool,
    /// What the group's records have to satisfy, if anything. Those that do not
    /// are never handed out and never cached, and the groups after this one are
    /// asked.
    pub condition: Option<Arc<Condition>>,
    /// The names the group had nothing for: its records did not count, or it
    /// said "no" and a group after it knew better. The route goes past it for
    /// them, and looks into the matter again once that is long ago. `None` is
    /// for a group that is asked every time.
    ///
    /// Groups that are late or fail are not gone past on their account, so one
    /// bad moment does not stick.
    pub passed: Option<Arc<Recent>>,
}

impl<C> Step<C> {
    pub(crate) fn passed(&self, hash: u64) -> Option<Noted> {
        self.passed.as_ref()?.look(hash)
    }
}

/// The groups a query is put to, in this order, until one has an answer.
///
/// The first of them that is not gone past is the one whose cache can answer
/// the query on the spot. Those after it are asked only if it has nothing, and
/// what is in their caches does not change that: it may be there because of
/// another route, on which they come first.
pub type Route<C = Cache> = Arc<[Step<C>]>;

/// Where a query came from.
#[derive(Clone, Copy, Debug)]
pub struct Origin {
    pub client: IpAddr,
    /// Which address it came in on, by its place in [`Plan::listen`].
    ///
    /// [`Plan::listen`]: crate::program::Plan::listen
    pub listener: usize,
}

/// The rules by which queries find their [`Route`].
pub trait Router<C = Cache>: Send + Sync {
    /// The route for a query for the `qtype` records of `name`, in lower-cased
    /// wire form. Called for every query that gets as far as the caches, on the
    /// loop that takes the queries in, so it has to be quick and must not
    /// block.
    fn route(&self, name: &[u8], qtype: Rtype, from: Origin) -> &Route<C>;
}

// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! The request-processing pipeline.
//!
//! Order: static rewrites → route → cache of the group the route begins with →
//! the groups themselves (see `forward`).

mod forward;
mod local;
mod parts;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use domain::base::iana::{Opcode, Rcode, Rtype};
use domain::base::Message;
use domain::dep::octseq::Octets;
use tokio::sync::Semaphore;

use crate::cache::{Asker, Cache, Found, KeyRef, KeyView, Store};
use crate::dns::{
    self, ClientEdns, OwnedQueryInfo, OwnedRecord, QueryInfo, QueryScratch, ResponseData,
};
use crate::local_resolver::PtrResolver;
use crate::log;
use crate::pplog::{Reporter, RCODE_NODATA, ROUTE_CACHE};
use crate::recent::Noted;
use crate::route::{Origin, Route, Router, Step};
use parts::Parts;

/// Answers queries.
pub struct Handler<C = Cache> {
    /// Says which upstreams a query goes to.
    pub router: Box<dyn Router<C>>,
    /// Names and addresses known locally, which no upstream is asked about.
    pub resolver: Option<Arc<PtrResolver>>,
    /// Answer every AAAA query with "no such record".
    pub block_aaaa: bool,
    /// The same for SVCB and HTTPS queries.
    pub block_svcb: bool,
    /// Answer reverse lookups of private addresses with "no such name" where
    /// the resolver does not know them.
    pub boguspriv: bool,
    /// Reduce answers to the records asked for.
    pub lite: bool,
    /// Room for queries that go on after their client was answered by another
    /// group. Each holds the sockets of a whole fan-out with no front-end permit
    /// to account for them, so whoever budgets descriptors has to reserve some
    /// for these.
    pub lingering: Arc<Semaphore>,
    pub pplog: Option<Arc<Reporter>>,
}

/// Human-readable rcode label for logs. Borrowed for every label known
/// statically: labels are built on the cache-hit and upstream-response paths
/// *before* `dlog` gets to check whether debug logging is on (arguments are
/// evaluated first), so an owned `String` here would allocate on every query
/// whether or not the line is ever emitted.
fn rcode_label(rcode: Rcode, empty_answer: bool) -> Cow<'static, str> {
    match rcode {
        Rcode::NOERROR if empty_answer => Cow::Borrowed("NODATA"),
        Rcode::NOERROR => Cow::Borrowed("NOERROR"),
        Rcode::NXDOMAIN => Cow::Borrowed("NXDOMAIN"),
        Rcode::SERVFAIL => Cow::Borrowed("SERVFAIL"),
        Rcode::REFUSED => Cow::Borrowed("REFUSED"),
        Rcode::FORMERR => Cow::Borrowed("FORMERR"),
        other => Cow::Owned(format!("RCODE_{}", u8::from(other))),
    }
}

/// The same for telemetry. Only a NOERROR with no answers is NODATA: an empty
/// NXDOMAIN or REFUSED has a code of its own to report.
fn rcode_byte(rcode: Rcode, empty_answer: bool) -> u8 {
    match rcode {
        Rcode::NOERROR if empty_answer => RCODE_NODATA,
        other => u8::from(other),
    }
}

/// Parsed state carried from the synchronous fast path to the upstream (slow)
/// path, so nothing is parsed twice. Opaque outside this module.
pub struct PendingQuery<C = Cache> {
    msg: Message<Vec<u8>>,
    query: OwnedQueryInfo,
    route: Route<C>,
    /// The step to begin with.
    at: usize,
    udp_limit: Option<u16>,
    /// Whether it is for the sake of the caches: the client has got its answer
    /// out of one of them, and it is time to ask again.
    refresh: bool,
}

/// Result of the synchronous fast path.
pub enum FastOutcome<C = Cache> {
    /// Answered without upstream IO; the response is in the caller's buffer.
    /// What comes along, if anything, is to be finished like a pending query,
    /// but nobody waits for its response.
    Reply(Option<Box<PendingQuery<C>>>),
    /// Dropped without an answer.
    Drop,
    /// Needs upstream IO; finish with [`Handler::process_slow`]. Boxed so the
    /// answered outcomes stay small.
    Pending(Box<PendingQuery<C>>),
}

impl<C: Store> Step<C> {
    /// Whether what the group said before counts here. Anything but records
    /// does.
    fn takes(&self, found: &C::Found, qtype: Rtype) -> bool {
        let Some(condition) = &self.condition else {
            return true;
        };
        let records = found.rcode() == Rcode::NOERROR && !found.is_empty();
        !records || found.meets(&**condition, qtype)
    }
}

impl<C: Store> Handler<C> {
    /// Process one query, returning the wire response to send (None = drop).
    /// Both front-ends drive the two halves separately — the fast one inline,
    /// the slow one in a task — so this whole-query form is for tests.
    #[cfg(test)]
    pub async fn process(&self, req: Vec<u8>, client: IpAddr, is_udp: bool) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let from = Origin {
            client,
            listener: 0,
        };
        match self.process_fast(&req, from, is_udp, &mut out) {
            FastOutcome::Reply(_) => Some(out),
            FastOutcome::Drop => None,
            FastOutcome::Pending(p) => Some(self.process_slow(p, client).await),
        }
    }

    /// The no-IO paths: parse, FORMERR, static rewrite (block/hosts/PTR), and
    /// cache hit. Synchronous and bounded (~µs), so the UDP receive loop can
    /// run it inline without spawning a task; only a `Pending` result pays the
    /// per-task scheduling cost.
    ///
    /// A reply is written into `out`, replacing its contents, so a loop that
    /// answers query after query can keep one buffer. The query name is parsed
    /// onto the stack and the cache is searched with a borrowed key, which
    /// leaves the cache-hit and block paths nothing to allocate.
    pub fn process_fast(
        &self,
        req: &[u8],
        from: Origin,
        is_udp: bool,
        out: &mut Vec<u8>,
    ) -> FastOutcome<C> {
        let client = from.client;
        let Ok(msg) = Message::from_octets(req) else {
            return FastOutcome::Drop;
        };
        // A response must never be processed as a query (RFC 1035 §7.3):
        // answering one would forward it upstream and reply to the "client".
        if msg.header().qr() {
            return FastOutcome::Drop;
        }
        // Non-QUERY opcodes (IQUERY/STATUS/NOTIFY/UPDATE) are not supported;
        // forwarding them as plain queries would silently change semantics.
        if msg.header().opcode() != Opcode::QUERY {
            reject(&msg, Rcode::NOTIMP, is_udp, out);
            return FastOutcome::Reply(None);
        }
        let mut scratch = QueryScratch::new();
        let Some(info) = dns::extract_query(&msg, &mut scratch) else {
            // No sole question → FORMERR.
            reject(&msg, Rcode::FORMERR, is_udp, out);
            return FastOutcome::Reply(None);
        };

        // An EDNS version we do not implement gets BADVERS before anything
        // else looks at the query (RFC 6891 §6.1.3): an answer composed under
        // version 0 rules is not an answer to a version-1 query.
        if let Some(edns) = info.client_edns.filter(|e| e.version != dns::EDNS_VERSION) {
            dlog("badvers", &info, client, None, "BADVERS", None, None);
            dns::build_badvers_into(&msg, edns, out);
            return FastOutcome::Reply(None);
        }

        let udp_limit = if is_udp {
            Some(dns::udp_response_limit(info.client_edns))
        } else {
            None
        };

        if self.try_static_rewrite(&msg, &info, client, udp_limit, out) {
            return FastOutcome::Reply(None);
        }

        let route = self.router.route(info.lower(), info.qtype, from);
        let key = key_of(&info);
        // Past the groups that had nothing for the name, if there are any.
        let mut at = 0;
        let mut long_ago = false;
        while at + 1 < route.len() {
            let Some(noted) = route[at].passed(key.full_hash()) else {
                break;
            };
            long_ago |= noted == Noted::LongAgo;
            at += 1;
        }
        let known = route.get(at).and_then(|step| {
            let found = step.group.cache.find(&key)?;
            step.takes(&found, info.qtype).then_some((step, found))
        });

        // Only a query that goes on to an upstream needs copies of the message
        // and the names. That takes a task and a network round trip, next to
        // which they are noise; a query answered here never pays for them.
        let pending = |refresh| {
            Some(Box::new(PendingQuery {
                msg: Message::from_octets(req.to_vec()).ok()?,
                query: info.detach(),
                route: route.clone(),
                at: if long_ago { 0 } else { at },
                udp_limit,
                refresh,
            }))
        };
        let Some((step, found)) = known else {
            return pending(false).map_or(FastOutcome::Drop, FastOutcome::Pending);
        };
        let (rcode, empty) = (found.rcode(), found.is_empty());
        let label = rcode_label(rcode, empty);
        dlog(
            &step.group.cache_label,
            &info,
            client,
            None,
            &label,
            None,
            None,
        );
        if let Some(level) = self.pplog.as_ref().map(|p| p.level()) {
            let message = (level >= 3).then(|| found.message());
            let (answers, additional) = match message.as_deref() {
                Some(m) => (&m.answers[..], &m.additional[..]),
                None => (&[][..], &[][..]),
            };
            self.preport(
                ROUTE_CACHE,
                rcode_byte(rcode, empty),
                0,
                "",
                answers,
                additional,
                &info,
                client,
            );
        }
        let to = Asker {
            query: &msg,
            qtype: info.qtype,
            edns: info.client_edns,
            udp_limit,
            ttl: if step.stand_in { 1 } else { found.ttl_left() },
        };
        found.respond(&to, out);
        if long_ago {
            for passed in route[..at].iter().filter_map(|step| step.passed.as_ref()) {
                passed.postpone(key.full_hash());
            }
        }
        let again = long_ago || found.wants_refresh();
        FastOutcome::Reply(again.then(|| pending(true)).flatten())
    }

    /// Emit a pplog telemetry entry (no-op unless pplog is enabled).
    #[allow(clippy::too_many_arguments)]
    fn preport(
        &self,
        route: u8,
        rcode: u8,
        dur_ms: u16,
        upstream: &str,
        answers: &[OwnedRecord],
        additional: &[OwnedRecord],
        info: &QueryInfo<'_>,
        client: IpAddr,
    ) {
        let Some(rep) = &self.pplog else {
            return;
        };
        let lvl = rep.level();
        let entry = crate::pplog::QueryEntry {
            client,
            qtype: info.qtype.to_int(),
            rcode,
            route,
            duration_ms: dur_ms,
            qname_wire: info.name_bytes(),
            upstream: if lvl >= 2 { upstream } else { "" },
            answers: if lvl >= 3 { answers } else { &[] },
            additional: if lvl >= 4 { additional } else { &[] },
        };
        rep.report(&entry);
    }
}

/// Emit a debug query log line (no-op unless debug is enabled).
fn dlog(
    route: &str,
    info: &QueryInfo<'_>,
    client: IpAddr,
    upstream: Option<&str>,
    rcode: &str,
    dur: Option<Duration>,
    extra: Option<&str>,
) {
    if !log::debug_enabled() {
        return;
    }
    let domain = info.qname().to_string();
    log::query(&log::Query {
        route,
        client,
        upstream,
        qtype: info.qtype,
        domain: &domain,
        rcode,
        dur,
        extra,
    });
}

/// Write the answer to `msg` made of `parts` into `out`, replacing its
/// contents. Records of type `qtype` come in random order.
fn respond<Octs: Octets + ?Sized>(
    msg: &Message<Octs>,
    parts: &Parts,
    edns: Option<ClientEdns>,
    udp_limit: Option<u16>,
    qtype: Option<Rtype>,
    out: &mut Vec<u8>,
) {
    let data = ResponseData {
        rcode: parts.rcode,
        answers: &parts.answers,
        authority: &parts.authority,
        additional: &parts.additional,
        ttl_override: None,
        age: None,
        edns,
        shuffle_qtype: qtype,
    };
    dns::build_response_into(msg, &data, udp_limit, out);
}

/// Build a question-echoing error response (FORMERR/NOTIMP). The client's
/// EDNS is still echoed even though the query wasn't processed
/// (RFC 6891 §7), and the UDP size budget still applies.
fn reject<Octs: Octets + ?Sized>(
    msg: &Message<Octs>,
    rcode: Rcode,
    is_udp: bool,
    out: &mut Vec<u8>,
) {
    let edns = dns::edns_of(msg);
    let udp_limit = is_udp.then(|| dns::udp_response_limit(edns));
    respond(msg, &Parts::empty(rcode), edns, udp_limit, None, out);
}

/// The cache key for `info`, borrowed from the query itself.
fn key_of<'a>(info: &QueryInfo<'a>) -> KeyRef<'a> {
    KeyRef::new(
        info.lower(),
        info.qtype.to_int(),
        info.qclass.to_int(),
        info.name_hash,
    )
}

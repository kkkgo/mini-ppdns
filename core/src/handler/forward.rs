// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Asking others: the groups of a route, and what to make of what they say.

use std::borrow::Cow;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use domain::base::iana::Rcode;
use domain::base::Message;

use super::parts::Parts;
use super::{dlog, key_of, rcode_byte, rcode_label, Handler, PendingQuery};
use crate::cache::{CacheKey, CachedMsg, Found, KeyView, Life, Store};
use crate::dns::{self, QueryInfo, ResponseData};
use crate::pplog::{dur_to_ms, RCODE_TIMEOUT};
use crate::recent::Noted;
use crate::route::{Group, Route, Step};
use crate::upstream::Outcome;

/// A query put to a group, owning all it needs, so that it can go on without
/// the client's query it started from.
type Errand = Pin<Box<dyn Future<Output = Outcome> + Send>>;

fn send_out<C: Store>(group: Arc<Group<C>>, info: &QueryInfo<'_>) -> Errand {
    let mut wire = dns::build_upstream_query(info);
    Box::pin(async move { group.upstreams.exec(&mut wire).await })
}

/// A client's query, as the groups get it.
struct Asked<'a, C> {
    info: QueryInfo<'a>,
    client: IpAddr,
    route: &'a Route<C>,
    /// Whether everything is to be asked anew (see [`PendingQuery`]).
    refresh: bool,
}

impl<C: Store> Asked<'_, C> {
    /// Keep in mind which groups had nothing for the name, for the queries to
    /// come: those that were heard, and still another one's reply prevailed.
    fn learn(&self, replies: &[Reply<'_, C>], winner: Option<usize>) {
        let hash = key_of(&self.info).full_hash();
        match winner.filter(|&i| replies[i].worth() > Some(Worth::Failure)) {
            Some(i) => {
                replies[i].step.forget(hash);
                for reply in &replies[..i] {
                    reply.pass(hash);
                }
            }
            // The one they were gone past for does not have it either.
            None => self.route.iter().for_each(|step| step.forget(hash)),
        }
    }
}

impl<C> Step<C> {
    fn forget(&self, hash: u64) {
        if let Some(passed) = &self.passed {
            passed.forget(hash);
        }
    }
}

/// What asking one group came to.
struct Reply<'r, C> {
    step: &'r Step<C>,
    /// Who it is from: an upstream, or the group's cache.
    source: Arc<str>,
    took: Duration,
    /// `None` when nothing came.
    parts: Option<Parts>,
    /// Set for an answer out of the group's cache: its seconds left, and age.
    cached: Option<(u32, u32)>,
    standing: Standing,
    /// Whether the records are still as they came, in spite of lite mode.
    raw: bool,
    keep: Keep,
}

/// All that is said about a query, in the order of the route.
type Replies<'r, C> = Pin<Box<dyn Future<Output = Vec<Reply<'r, C>>> + Send + 'r>>;

/// How a reply is taken, apart from what it says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// For what it says.
    Plain,
    /// For the answer, although it is no record.
    Trusted,
    /// For nothing: its records are not what the route wants from the group.
    Rejected,
}

/// What a reply is worth to the client, the least first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Worth {
    /// The group cannot tell; its error code says "ask someone else".
    Failure,
    /// The name does not exist.
    NoName,
    /// The name exists and has no such record. It takes knowing the name to say
    /// so, and a client told instead that it does not exist may give up on its
    /// other records too.
    NoRecord,
    /// The records, or what else the group is trusted with.
    Answer,
}

/// What the group's cache makes of a reply.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Keep {
    /// Nothing.
    No,
    /// It is kept for a moment, since nobody else stands behind it.
    Briefly,
    /// It is kept for as long as it is good.
    Fully,
}

impl<'r, C: Store> Reply<'r, C> {
    /// What `outcome` says, coming from the group of `step`. Only the `last`
    /// group's records are left as they came until they have been reported:
    /// nobody has to judge what is missing from them.
    fn new(
        step: &'r Step<C>,
        outcome: Outcome,
        info: &QueryInfo<'_>,
        lite: bool,
        last: bool,
    ) -> Reply<'r, C> {
        let mut parts = outcome.response.as_ref().map(Parts::from_msg);
        if let Some(parts) = parts.as_mut().filter(|_| lite && !last) {
            parts.apply_lite(info);
        }
        let standing = match &parts {
            Some(p) if p.rcode == Rcode::NOERROR && !p.answers.is_empty() => {
                match &step.condition {
                    Some(c) if !c(info.qtype, &mut dns::addresses(&p.answers)) => {
                        Standing::Rejected
                    }
                    _ => Standing::Plain,
                }
            }
            Some(p)
                if step
                    .group
                    .is_trusted_with(p.rcode, p.is_nodata(), info.qtype) =>
            {
                Standing::Trusted
            }
            _ => Standing::Plain,
        };
        Reply {
            step,
            source: outcome.upstream,
            took: outcome.duration,
            parts,
            cached: None,
            standing,
            raw: last,
            keep: Keep::No,
        }
    }

    /// What the group of `step` said before.
    fn recalled(step: &'r Step<C>, found: &C::Found) -> Reply<'r, C> {
        let message = found.message().into_owned();
        let age = message.stored.elapsed().as_secs();
        Reply {
            step,
            source: step.group.cache_label.clone(),
            took: Duration::ZERO,
            cached: Some((found.ttl_left(), age.min(u64::from(u32::MAX)) as u32)),
            parts: Some(Parts::from_cached(message)),
            standing: Standing::Plain,
            raw: false,
            keep: Keep::No,
        }
    }

    /// `None` when nothing came, or nothing that counts.
    fn worth(&self) -> Option<Worth> {
        self.parts.as_ref().and_then(|parts| match parts {
            _ if self.standing == Standing::Rejected => None,
            _ if self.standing == Standing::Trusted => Some(Worth::Answer),
            p if p.is_error() => Some(Worth::Failure),
            p if p.is_nodata() => Some(Worth::NoRecord),
            p if p.is_negative() => Some(Worth::NoName),
            _ => Some(Worth::Answer),
        })
    }

    /// What the group's cache keeps of the reply, if it prevails over the best
    /// that the groups after it had to offer. It is the `last` one if there are
    /// none.
    ///
    /// The reply worth most prevails. Among several that say the same "no" it
    /// is the one of the group the route prefers, and an error code only ever
    /// stands in for silence: handing it out in place of a definite "no" would
    /// turn an answer into a reason to retry.
    ///
    /// What the last group said is its own word, whoever prevails: its cache
    /// keeps it, unless it is an error code, which would hand the failure on to
    /// everyone who reads that cache next. A "no" that made others be asked is
    /// kept only if they knew no better, and briefly unless one of them said
    /// "no" as well: a fallback that cannot answer must not make it stick.
    fn prevails(&self, others: Option<Worth>, last: bool) -> Option<Keep> {
        let worth = self.worth();
        let definite = worth > Some(Worth::Failure);
        if worth < others || (worth == others && !definite) {
            return None;
        }
        Some(match self.cached {
            Some(_) => Keep::No,
            None if last && !definite => Keep::No,
            None if last || others > Some(Worth::Failure) => Keep::Fully,
            None => Keep::Briefly,
        })
    }

    /// Note that the group has nothing for the name, if the reply says so.
    fn pass(&self, hash: u64) {
        let heard = self.standing == Standing::Rejected || self.worth() > Some(Worth::Failure);
        if let Some(passed) = self.step.passed.as_ref().filter(|_| heard) {
            passed.note(hash);
        }
    }

    /// What the log says about it.
    fn label(&self) -> Cow<'static, str> {
        let Some(p) = &self.parts else {
            return Cow::Borrowed("timeout/error");
        };
        let label = rcode_label(p.rcode, p.answers.is_empty());
        match self.standing {
            Standing::Plain => label,
            Standing::Trusted => Cow::Owned(format!("{label}(trusted)")),
            Standing::Rejected => Cow::Owned(format!("{label}(rejected)")),
        }
    }

    fn log(&self, info: &QueryInfo<'_>, client: IpAddr, extra: Option<&str>) {
        if crate::log::debug_enabled() {
            let (from, took) = (Some(&*self.source), Some(self.took));
            let label = self.label();
            dlog(self.step.label, info, client, from, &label, took, extra);
        }
    }
}

/// Pick the reply the client gets out of `replies`, by its place there, and
/// settle what the caches keep (see [`Reply::prevails`]).
fn judge<C: Store>(replies: &mut [Reply<'_, C>]) -> Option<usize> {
    let mut winner = None;
    // The most that any of the groups further on had to offer.
    let mut others = None;
    let mut last = true;
    for (i, reply) in replies.iter_mut().enumerate().rev() {
        if let Some(keep) = reply.prevails(others, last) {
            reply.keep = keep;
            winner = Some(i);
            others = reply.worth();
        }
        last = false;
    }
    winner
}

impl<C: Store> Handler<C> {
    /// Finish a query the fast path couldn't answer: put it to the groups of
    /// its route. Returns the response, which is empty for one that nobody is
    /// waiting for.
    pub async fn process_slow(&self, p: Box<PendingQuery<C>>, client: IpAddr) -> Vec<u8> {
        let PendingQuery {
            msg,
            query,
            route,
            at,
            udp_limit,
            refresh,
        } = *p;
        let q = Asked {
            info: query.info(),
            client,
            route: &route,
            refresh,
        };

        let mut replies = self.gather(&q, at).await;
        let winner = judge(&mut replies);
        q.learn(&replies, winner);
        for reply in &mut replies {
            self.note(&q, reply);
            if let Some(parts) = reply.parts.as_mut().filter(|_| reply.raw && self.lite) {
                parts.apply_lite(&q.info);
            }
        }
        let mut out = Vec::new();
        if !refresh {
            respond(
                &msg,
                &q.info,
                winner.map(|i| &replies[i]),
                udp_limit,
                &mut out,
            );
        }
        for reply in replies {
            if let Some(parts) = reply.parts {
                store(&*reply.step.group.cache, &q.info, parts, reply.keep);
            }
        }
        out
    }

    /// Ask the groups of the route from the one `at` this place on, until one
    /// has the answer.
    ///
    /// A group that takes longer than it gets on its own is not given up on:
    /// the others are asked alongside, and the first to say anything definite
    /// wins the race. A self-hosted recursive resolver often needs that long
    /// for a cold name, and its answer is the one the route prefers. It also
    /// matters to the breaker, which this way sees only a group that misses its
    /// whole deadline as failing, not one that is merely slow.
    ///
    /// Others that only fail end nothing: the first group may still answer
    /// within its own deadline, which bounds the wait. Once its breaker is
    /// open it fails at once, and there is nothing to wait for.
    async fn gather<'r>(&'r self, q: &'r Asked<'_, C>, at: usize) -> Vec<Reply<'r, C>> {
        let Some(step) = q.route.get(at) else {
            return Vec::new();
        };
        let reply = |outcome, last| Reply::new(step, outcome, &q.info, self.lite, last);
        if at + 1 == q.route.len() {
            let mut wire = dns::build_upstream_query(&q.info);
            let outcome = step.group.upstreams.exec(&mut wire).await;
            return vec![reply(outcome, true)];
        }
        let mut first = send_out(step.group.clone(), &q.info);
        let (outcome, joined) = match tokio::time::timeout(step.group.alone_for, &mut first).await {
            Ok(outcome) => (outcome, None),
            Err(_) => {
                let mut joined = self.gather_more(q, at + 1);
                tokio::select! {
                    biased;
                    outcome = &mut first => (outcome, Some(joined)),
                    said = &mut joined => {
                        let best = said.iter().filter_map(Reply::worth).max();
                        let outcome = if best > Some(Worth::Failure) {
                            self.linger(first, q, at, best);
                            Outcome::nothing(Duration::ZERO)
                        } else {
                            first.await
                        };
                        let said: Replies<'_, C> = Box::pin(std::future::ready(said));
                        (outcome, Some(said))
                    }
                }
            }
        };
        let reply = reply(outcome, false);
        let found = reply.worth() == Some(Worth::Answer);
        let mut replies = vec![reply];
        if !found {
            replies.extend(joined.unwrap_or_else(|| self.gather_more(q, at + 1)).await);
        }
        replies
    }

    /// [`gather`](Handler::gather) from groups whose caches have not been
    /// looked at yet. An answer there costs nothing, and it is what keeps an
    /// outage of the group before from turning every client's retry into a
    /// query to an upstream.
    fn gather_more<'r>(&'r self, q: &'r Asked<'_, C>, mut at: usize) -> Replies<'r, C> {
        Box::pin(async move {
            if !q.refresh {
                let key = key_of(&q.info);
                while at + 1 < q.route.len()
                    && q.route[at].passed(key.full_hash()) == Some(Noted::Lately)
                {
                    at += 1;
                }
                if let Some(step) = q.route.get(at) {
                    let found = step.group.cache.find(&key);
                    let good = |f: &C::Found| !f.is_stale() && step.takes(f, q.info.qtype);
                    if let Some(found) = found.filter(good) {
                        return vec![Reply::recalled(step, &found)];
                    }
                }
            }
            self.gather(q, at).await
        })
    }

    /// Let the query put to the group `at` this place go on, although nobody
    /// waits for it any more: others have had something definite to say, of
    /// which `others` is the best.
    ///
    /// The breaker has to learn whether the group answers at all: abandoning
    /// the query here would blind it during exactly the outage it exists for.
    /// And what the group says in the end is worth as much as if it had come in
    /// time. If it did not get into the cache, a name that takes the group long
    /// would take it as long for the next client, and the one after that. Past
    /// the cap the query is dropped instead.
    fn linger(&self, errand: Errand, q: &Asked<'_, C>, at: usize, others: Option<Worth>) {
        let Ok(permit) = self.lingering.clone().try_acquire_owned() else {
            return;
        };
        let (route, query, client) = (q.route.clone(), q.info.detach(), q.client);
        let lite = self.lite;
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = errand.await;
            let (step, info) = (&route[at], query.info());
            let reply = Reply::new(step, outcome, &info, lite, false);
            reply.log(&info, client, Some("late"));
            let hash = key_of(&info).full_hash();
            let Some(keep) = reply.prevails(others, false) else {
                return reply.pass(hash);
            };
            step.forget(hash);
            if let Some(parts) = reply.parts {
                store(&*step.group.cache, &info, parts, keep);
            }
        });
    }

    /// Log and report what a group said. What was asked for the sake of the
    /// caches is not a client's query, nor reported as one.
    fn note(&self, q: &Asked<'_, C>, reply: &Reply<'_, C>) {
        reply.log(&q.info, q.client, q.refresh.then_some("refresh"));
        if q.refresh {
            return;
        }
        let (rcode, answers, additional) = match &reply.parts {
            None => (RCODE_TIMEOUT, &[][..], &[][..]),
            Some(p) => (
                rcode_byte(p.rcode, p.answers.is_empty()),
                &p.answers[..],
                &p.additional[..],
            ),
        };
        self.preport(
            reply.step.report,
            rcode,
            dur_to_ms(reply.took),
            &reply.source,
            answers,
            additional,
            &q.info,
            q.client,
        );
    }
}

/// Write what the `winner` said, or that nobody said anything, as the response
/// to `msg` into `out`.
fn respond<C>(
    msg: &Message<Vec<u8>>,
    info: &QueryInfo<'_>,
    winner: Option<&Reply<'_, C>>,
    udp_limit: Option<u16>,
    out: &mut Vec<u8>,
) {
    let nothing = Parts::empty(Rcode::SERVFAIL);
    let (parts, age, ttl) = match winner {
        Some(reply) => {
            let (left, age) = reply.cached.unzip();
            let ttl = if reply.step.stand_in { Some(1) } else { left };
            (reply.parts.as_ref().unwrap_or(&nothing), age, ttl)
        }
        None => (&nothing, None, None),
    };
    let data = ResponseData {
        rcode: parts.rcode,
        answers: &parts.answers,
        authority: &parts.authority,
        additional: &parts.additional,
        ttl_override: ttl,
        age,
        edns: info.client_edns,
        shuffle_qtype: Some(info.qtype),
    };
    dns::build_response_into(msg, &data, udp_limit, out);
}

/// Put an answer into `cache` under the policy its kind calls for: a definite
/// negative goes by what its zone allows (see [`Life::Negative`]), anything
/// else keeps the records' own lifetime.
pub(super) fn store(cache: &impl Store, info: &QueryInfo<'_>, parts: Parts, keep: Keep) {
    let confirmed = match keep {
        Keep::No => return,
        Keep::Briefly => false,
        Keep::Fully => true,
    };
    let nothing = dns::found_nothing(parts.rcode, &parts.answers, info.qtype);
    let life = if !nothing {
        // An error code nobody could improve on is only worth keeping for the
        // retries that are about to come in, whatever records came with it.
        Life::Records(if confirmed { parts.min_ttl() } else { 0 })
    } else {
        // An alias in front of the "no" may change before that does.
        let alias = dns::min_ttl(&parts.answers);
        match (dns::negative_ttl_cap(&parts.authority), alias) {
            (Some(soa), alias) => Life::Negative {
                cap: alias.map_or(soa, |ttl| soa.min(ttl)),
                confirmed,
            },
            // With no answers at all, the other sections' TTLs decide.
            (None, None) => Life::Records(parts.min_ttl()),
            // NXDOMAIN can carry CNAMEs leading to the absent target. An alias
            // alone cannot supply a negative lifetime (RFC 2308 §5).
            (None, Some(_)) if parts.rcode == Rcode::NXDOMAIN => Life::Records(0),
            // A forwarder that answers from its cache may leave out the SOA.
            // Its clients see no other answer than this, and go by how often
            // they have got it.
            (None, Some(cap)) => Life::Negative { cap, confirmed },
        }
    };
    let (key, message) = seal(info, parts);
    cache.keep(key, message, life);
}

/// Turn a response into what a cache holds: the key for this question, and
/// the records with their slack handed back.
fn seal(info: &QueryInfo<'_>, mut parts: Parts) -> (CacheKey, CachedMsg) {
    // The record vectors were built by pushing and filtering, so they hold
    // spare capacity (a filter keeps what it removed — every upstream OPT
    // leaves an empty but allocated additional section behind). A cached
    // entry can live for a day; hand the slack back first.
    parts.answers.shrink_to_fit();
    parts.authority.shrink_to_fit();
    parts.additional.shrink_to_fit();
    let message = CachedMsg::new(
        parts.rcode,
        parts.answers,
        parts.authority,
        parts.additional,
    );
    let key = CacheKey::with_hash(
        info.lower().to_vec(),
        info.qtype.to_int(),
        info.qclass.to_int(),
        info.name_hash,
    );
    (key, message)
}

#[cfg(test)]
mod tests {
    use super::super::testing::{group, step};
    use super::*;
    use crate::cache::Cache;
    use crate::dns::OwnedRecord;
    use crate::recent::Recent;
    use domain::base::iana::Class;
    use domain::base::{Name, Ttl};
    use domain::rdata::{AllRecordData, A};
    use std::str::FromStr;

    /// What a group said, in a letter: `-` nothing, `e` an error code, `x` the
    /// name does not exist, `n` it has no such record, `a` here it is, `t` an
    /// error code the group is trusted with, `r` records that do not count. A
    /// capital comes from its cache.
    fn reply(step: &Step, said: char) -> Reply<'_, Cache> {
        let record = || {
            OwnedRecord::new(
                Name::from_str("example.").unwrap(),
                Class::IN,
                Ttl::from_secs(60),
                AllRecordData::A(A::from_octets(1, 2, 3, 4)),
            )
        };
        let parts = match said.to_ascii_lowercase() {
            '-' => None,
            'e' => Some(Parts::empty(Rcode::SERVFAIL)),
            't' => Some(Parts::empty(Rcode::REFUSED)),
            'x' => Some(Parts::empty(Rcode::NXDOMAIN)),
            'n' => Some(Parts::empty(Rcode::NOERROR)),
            'a' | 'r' => Some(Parts::answer(Rcode::NOERROR, vec![record()])),
            _ => unreachable!(),
        };
        Reply {
            step,
            source: Arc::from("test"),
            took: Duration::ZERO,
            parts,
            cached: said.is_ascii_uppercase().then_some((1, 1)),
            standing: match said {
                't' => Standing::Trusted,
                'r' => Standing::Rejected,
                _ => Standing::Plain,
            },
            raw: false,
            keep: Keep::No,
        }
    }

    /// Who wins, and what each cache keeps: `f`ully, `b`riefly or not at all.
    #[test]
    fn the_most_useful_reply_wins_and_caches_keep_what_is_settled() {
        let nobody = Arc::new(group(vec![], Duration::ZERO, ""));
        let step = step(&nobody, "", 0, false);
        for (said, winner, keep) in [
            // One group: its word is what there is.
            ("a", Some(0), "f"),
            ("n", Some(0), "f"),
            ("x", Some(0), "f"),
            ("t", Some(0), "f"),
            ("e", Some(0), "."),
            ("-", None, "."),
            // The second one knows better.
            ("na", Some(1), ".f"),
            ("xa", Some(1), ".f"),
            ("ea", Some(1), ".f"),
            ("-a", Some(1), ".f"),
            ("xn", Some(1), ".f"),
            ("en", Some(1), ".f"),
            ("-x", Some(1), ".f"),
            // It agrees, or thinks it knows better.
            ("nn", Some(0), "ff"),
            ("xx", Some(0), "ff"),
            ("nx", Some(0), "ff"),
            // It has nothing to say.
            ("ne", Some(0), "b."),
            ("xe", Some(0), "b."),
            ("n-", Some(0), "b."),
            ("x-", Some(0), "b."),
            ("e-", Some(0), "b."),
            ("ee", Some(1), ".."),
            ("-e", Some(1), ".."),
            ("--", None, ".."),
            // What is in a cache stays as it is.
            ("nN", Some(0), "f."),
            ("xA", Some(1), ".."),
            ("eX", Some(1), ".."),
            ("eE", Some(1), ".."),
            // Records that do not count are as good as nothing.
            ("r", None, "."),
            ("ra", Some(1), ".f"),
            ("rn", Some(1), ".f"),
            ("nr", Some(0), "b."),
            ("er", Some(0), "b."),
            ("re", Some(1), ".."),
            ("r-", None, ".."),
            ("rr", None, ".."),
            // Three groups.
            ("xna", Some(2), "..f"),
            ("xnn", Some(1), ".ff"),
            ("nxe", Some(0), "fb."),
            ("x-n", Some(2), "..f"),
            ("n-e", Some(0), "b.."),
            ("ex-", Some(1), ".b."),
            ("x--", Some(0), "b.."),
            ("ee-", Some(1), ".b."),
        ] {
            let mut replies: Vec<_> = said.chars().map(|c| reply(&step, c)).collect();
            assert_eq!(judge(&mut replies), winner, "{said}");
            let kept: String = replies
                .iter()
                .map(|r| match r.keep {
                    Keep::No => '.',
                    Keep::Briefly => 'b',
                    Keep::Fully => 'f',
                })
                .collect();
            assert_eq!(kept, keep, "{said}");
        }
    }

    /// Which groups later queries go past, marked `p`: those that were heard
    /// and had nothing, provided that somebody else had something.
    #[test]
    fn groups_that_had_nothing_are_gone_past_from_then_on() {
        let nobody = Arc::new(group(vec![], Duration::ZERO, ""));
        let query = dns::parse(crate::upstream::testing::query()).unwrap();
        let mut scratch = dns::QueryScratch::new();
        let info = dns::extract_query(&query, &mut scratch).unwrap();
        let hash = key_of(&info).full_hash();
        for (said, before, after) in [
            ("a", ".", "."),
            ("ra", "..", "p."),
            ("na", "..", "p."),
            ("xn", "..", "p."),
            ("rx", "..", "p."),
            ("rN", "..", "p."),
            // It agrees, so there is nothing to be gained by going past it.
            ("nn", "..", ".."),
            // One bad moment does not stick.
            ("ea", "..", ".."),
            ("-a", "..", ".."),
            // Nobody has anything, or nothing that would settle it.
            ("r-", "..", ".."),
            ("re", "..", ".."),
            ("nr", "..", ".."),
            ("rra", "...", "pp."),
            ("r-a", "...", "p.."),
            ("-ra", "...", ".p."),
            ("er-", "...", "..."),
            // It has something again.
            ("aa", "p.", ".."),
            ("raa", "pp.", "p.."),
            // It was not heard this time.
            ("-a", "p.", "p."),
            // The one they were gone past for has nothing any more.
            ("r-", "p.", ".."),
            ("--", "p.", ".."),
        ] {
            let route: Route = before
                .chars()
                .map(|mark| {
                    let passed = Recent::new(1, Duration::from_secs(60));
                    if mark == 'p' {
                        passed.note(hash);
                    }
                    Step {
                        passed: Some(Arc::new(passed)),
                        ..step(&nobody, "", 0, false)
                    }
                })
                .collect();
            let mut replies: Vec<_> = said
                .chars()
                .zip(route.iter())
                .map(|(c, step)| reply(step, c))
                .collect();
            let winner = judge(&mut replies);
            let asked = Asked {
                info,
                client: IpAddr::from([127, 0, 0, 1]),
                route: &route,
                refresh: false,
            };
            asked.learn(&replies, winner);
            let marks: String = route
                .iter()
                .map(|step| step.passed(hash).map_or('.', |_| 'p'))
                .collect();
            assert_eq!(marks, after, "{said} after {before}");
        }
    }
}

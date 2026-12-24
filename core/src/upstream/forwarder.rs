// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Upstreams that answer for the same names, asked as one.

use std::slice::ChunksExactMut;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use domain::base::iana::Rcode;
use domain::base::Message;
use tokio::sync::Notify;
use tokio::time::{timeout_at, Instant};

use super::breaker::Breaker;
use super::flights::{key_of, End, Flights, Role, KEY_MAX};
use super::{Asking, Failure, Upstream};
use crate::counter::Counter;
use crate::sync::RwLock;
use crate::{dns, rng};

/// How many upstreams one query is put to at once.
const FAN_OUT: usize = 3;
/// Upstreams beyond this are ignored so the per-query shuffle scratch stays on
/// the stack (allocation-free). A failover forwarder with >16 upstreams is a
/// misconfiguration.
pub const MAX_UPSTREAMS: usize = 16;
/// Label reported where no single upstream is to blame.
const NOBODY: &str = "timeout/err";

/// Puts a query to several upstreams at once and takes the best reply.
pub struct Forwarder {
    upstreams: RwLock<Arc<[Arc<dyn Upstream>]>>,
    timeout: Duration,
    settle: Duration,
    breaker: Option<Breaker>,
    silence: Option<Arc<Notify>>,
    /// Per forwarder: two of them never share an exchange, so the answer of
    /// one cannot reach a query meant for the other.
    flights: Flights<Outcome>,
    pub counts: Counts,
}

/// What a forwarder has done so far.
#[derive(Default)]
pub struct Counts {
    /// Exchanges started.
    pub asked: Counter,
    /// Queries that needed none, because an identical one was under way.
    pub joined: Counter,
    /// Exchanges that ended without a reply.
    pub failed: Counter,
    /// Times the breaker tripped.
    pub tripped: Counter,
    /// Queries it kept from the network.
    pub refused: Counter,
}

/// What became of a query.
#[derive(Clone)]
pub struct Outcome {
    /// The reply chosen: the first NOERROR, else an NXDOMAIN, else the first
    /// other rcode. `None` when there was none to choose from.
    pub response: Option<Message<Vec<u8>>>,
    /// Label of the upstream that sent it, or of the first that failed to.
    pub upstream: Arc<str>,
    pub duration: Duration,
}

impl Outcome {
    /// No reply after `duration`, and no upstream to name for it.
    pub fn nothing(duration: Duration) -> Outcome {
        Outcome {
            response: None,
            upstream: Arc::from(NOBODY),
            duration,
        }
    }
}

impl Forwarder {
    /// A forwarder that gives every query `timeout`.
    pub fn new(upstreams: Vec<Arc<dyn Upstream>>, timeout: Duration) -> Self {
        Forwarder {
            upstreams: RwLock::new(upstreams.into()),
            timeout,
            settle: timeout,
            breaker: None,
            silence: None,
            flights: Flights::default(),
            counts: Counts::default(),
        }
    }

    /// Fail queries at once while nothing answers (see `Breaker`). Only for a
    /// forwarder that others can stand in for: where it is the last resort,
    /// failing fast would leave the query with nowhere to go.
    pub fn with_breaker(mut self) -> Self {
        self.breaker = Some(Breaker::new());
        self
    }

    /// Let an NXDOMAIN stand once `settle` has passed without a NOERROR from
    /// another upstream, instead of waiting out every peer's whole deadline.
    ///
    /// The upstreams of one forwarder answer for the same names, so one that
    /// has gone silent must not make every NXDOMAIN its peers return cost the
    /// full deadline. The wait is still worth having: a peer that caches a
    /// name's earlier absence answers NXDOMAIN at once while another is still
    /// resolving the record that now exists.
    pub fn settle_after(mut self, settle: Duration) -> Self {
        self.settle = settle;
        self
    }

    /// Wake `silence` whenever a query got no reply from any upstream, for
    /// whoever may know better ones (see [`Forwarder::replace`]).
    pub fn report_silence(mut self, silence: Arc<Notify>) -> Self {
        self.silence = Some(silence);
        self
    }

    /// Ask `upstreams` from now on. Exchanges under way end where they began.
    pub fn replace(&self, upstreams: Vec<Arc<dyn Upstream>>) {
        *self.upstreams.write() = upstreams.into();
    }

    fn upstreams(&self) -> Arc<[Arc<dyn Upstream>]> {
        self.upstreams.read().clone()
    }

    /// The most descriptors one query can hold here. It is measured by the
    /// upstreams of the moment; a replacement that needs more is not reflected
    /// in budgets already derived from this.
    pub fn sockets_per_query(&self) -> usize {
        let upstreams = self.upstreams();
        let widest = upstreams.iter().map(|u| u.sockets()).max();
        widest.unwrap_or(1) * upstreams.len().clamp(1, FAN_OUT)
    }

    #[cfg(test)]
    pub fn breaker_is_open(&self) -> bool {
        self.breaker.as_ref().is_some_and(Breaker::is_open)
    }

    /// Put `query` to the upstreams and choose among their replies (see
    /// [`Outcome`]). It is changed in place: every upstream asked gets it with
    /// a transaction ID of its own.
    ///
    /// A query identical to one already in flight here waits for that
    /// exchange's outcome instead of starting another (see
    /// `Forwarder::share`).
    pub async fn exec(&self, query: &mut [u8]) -> Outcome {
        if let Some(breaker) = self.breaker.as_ref().filter(|b| !b.admit()) {
            self.counts.refused.add_one();
            return Outcome {
                response: None,
                upstream: breaker.label.clone(),
                duration: Duration::ZERO,
            };
        }
        let out = self.share(query).await;
        if let Some(silence) = self.silence.as_ref().filter(|_| out.response.is_none()) {
            silence.notify_one();
        }
        out
    }

    /// Run `query`, or join the identical exchange already in flight.
    ///
    /// A cold name that many clients ask for at once — the moment a popular
    /// entry expires, or a stub retrying while the first try is still out —
    /// would otherwise cost one exchange per query, times the fan-out. The
    /// joiners get the leader's outcome, failures included: it is what their
    /// own exchange, sent a moment later to the same upstreams, would have
    /// met.
    ///
    /// Every caller keeps its own deadline, `timeout` from its own start. A
    /// leader that is cancelled (its caller got an answer elsewhere) leaves
    /// its joiners nothing; one of them then leads a new exchange in the
    /// time it has left.
    async fn share(&self, query: &mut [u8]) -> Outcome {
        // When this query started, read only once it has to wait: a query
        // that leads straight away runs exactly as it would unshared.
        let mut started: Option<Instant> = None;
        loop {
            match self.board(query) {
                None => return self.exchange(query, self.timeout).await,
                Some(Role::Lead(leading)) => {
                    // A query that waited on a cancelled leader has only what
                    // is left of its own timeout, and counts the wait.
                    let waited = started.map_or(Duration::ZERO, |at| at.elapsed());
                    let left = self.timeout.saturating_sub(waited);
                    if left.is_zero() {
                        return Outcome::nothing(self.timeout);
                    }
                    let mut out = self.exchange(query, left).await;
                    leading.land(&out);
                    out.duration += waited;
                    return out;
                }
                Some(Role::Follow(flight)) => {
                    let start = *started.get_or_insert_with(|| {
                        self.counts.joined.add_one();
                        Instant::now()
                    });
                    match flight.end(start + self.timeout).await {
                        End::Landed(out) => {
                            return Outcome {
                                duration: start.elapsed(),
                                ..out.clone()
                            }
                        }
                        End::TooLate => return Outcome::nothing(self.timeout),
                        End::Abandoned => {}
                    }
                }
            }
        }
    }

    /// The flight for `query`, `None` if it has to go on its own. Not part of
    /// [`share`](Forwarder::share), whose state would have to hold the key
    /// for as long as the exchange takes.
    fn board(&self, query: &[u8]) -> Option<Role<'_, Outcome>> {
        let mut buf = [0u8; KEY_MAX];
        Some(self.flights.board(key_of(query, &mut buf)?))
    }

    /// One exchange, counted and reported to the breaker. Here and nowhere
    /// else, so that the breaker counts exchanges and not the queries waiting
    /// on them: its threshold stands for that many separate losses, and one
    /// lost packet must stay one however many clients were asking.
    async fn exchange(&self, query: &mut [u8], limit: Duration) -> Outcome {
        self.counts.asked.add_one();
        let out = self.race(query, limit).await;
        let answered = out.response.is_some();
        if !answered {
            self.counts.failed.add_one();
        }
        if self.breaker.as_ref().is_some_and(|b| b.record(answered)) {
            self.counts.tripped.add_one();
        }
        out
    }

    /// Put `query` to up to [`FAN_OUT`] randomly chosen upstreams, giving each
    /// `limit`.
    async fn race(&self, query: &mut [u8], limit: Duration) -> Outcome {
        let start = Instant::now();
        let upstreams = self.upstreams();
        // One buffer holds all the copies; a query that goes to one upstream
        // needs none.
        let len = query.len().max(1);
        let mut copies;
        let queries = match upstreams.len().min(FAN_OUT) {
            0 | 1 => query,
            wide => {
                copies = query.repeat(wide);
                &mut copies[..]
            }
        };
        let mut race = Race::start(&upstreams, queries.chunks_exact_mut(len), start + limit);

        let mut held: Option<Outcome> = None;
        let mut failed: Option<Outcome> = None;
        // Set by the first NXDOMAIN: past it, that answer stands.
        let mut settled: Option<Instant> = None;
        loop {
            let next = match settled {
                Some(at) => timeout_at(at, race.next()).await.unwrap_or(None),
                None => race.next().await,
            };
            let Some((i, reply)) = next else { break };
            let outcome = |response| Outcome {
                response,
                upstream: upstreams[i].label().clone(),
                duration: start.elapsed(),
            };
            let Some(msg) = reply.ok().and_then(dns::parse) else {
                failed.get_or_insert_with(|| outcome(None));
                continue;
            };
            match msg.header().rcode() {
                Rcode::NOERROR => return outcome(Some(msg)),
                // A definite "no such name" outranks an error code, which only
                // says this upstream could not answer.
                Rcode::NXDOMAIN if settled.is_none() => {
                    settled = Some(Instant::now() + self.settle);
                    held = Some(outcome(Some(msg)));
                }
                _ => {
                    held.get_or_insert_with(|| outcome(Some(msg)));
                }
            }
        }
        held.or(failed)
            .unwrap_or_else(|| Outcome::nothing(start.elapsed()))
    }
}

/// Upstreams being asked, each with its place in the list. They are polled
/// where they are: a task for each would cost more than it does, and dropping
/// the race ends them there and then.
#[derive(Default)]
struct Race<'a>([Option<(usize, Asking<'a>)>; FAN_OUT]);

impl<'a> Race<'a> {
    /// Put each of `queries` to another one of `upstreams`, chosen at random.
    fn start(
        upstreams: &'a [Arc<dyn Upstream>],
        queries: ChunksExactMut<'a, u8>,
        deadline: Instant,
    ) -> Race<'a> {
        let mut order: [usize; MAX_UPSTREAMS] = std::array::from_fn(|i| i);
        let n = upstreams.len().min(MAX_UPSTREAMS);
        rng::partial_shuffle(&mut order[..n], n.min(FAN_OUT));
        let mut race = Race::default();
        for ((place, query), &i) in race.0.iter_mut().zip(queries).zip(&order[..n]) {
            randomize_id(query);
            *place = Some((i, upstreams[i].ask(query, deadline)));
        }
        race
    }

    /// The next one to end, `None` once all have.
    async fn next(&mut self) -> Option<(usize, Result<Vec<u8>, Failure>)> {
        std::future::poll_fn(|cx| {
            let mut pending = false;
            for place in &mut self.0 {
                let Some((i, asking)) = place else { continue };
                match asking.as_mut().poll(cx) {
                    Poll::Ready(reply) => {
                        let i = *i;
                        *place = None;
                        return Poll::Ready(Some((i, reply)));
                    }
                    Poll::Pending => pending = true,
                }
            }
            if pending {
                Poll::Pending
            } else {
                Poll::Ready(None)
            }
        })
        .await
    }
}

/// Give this attempt its own DNS transaction ID, in place. Every hop draws
/// independently: the copies of one query that go out together, and those of a
/// later stage, must not share an ID (RFC 5452 §9 — ID entropy is per-query,
/// not per-client-request). Uses `getrandom` rather than
/// [`rng::next_u64`], which is explicitly documented as non-cryptographic; on
/// failure the ID built by [`dns::build_upstream_query`] (already CSPRNG)
/// stands.
fn randomize_id(query: &mut [u8]) {
    if query.len() >= 2 {
        let mut id = [0u8; 2];
        if getrandom::fill(&mut id).is_ok() {
            query[0..2].copy_from_slice(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::breaker::{CIRCUIT_OPEN, FAILS};
    use super::super::testing::*;
    use super::super::Do53;
    use super::*;
    use domain::base::iana::Rtype;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Those at `urls`, as a list for a forwarder.
    fn upstreams(urls: &[String]) -> Vec<Arc<dyn Upstream>> {
        let parsed = urls.iter().map(|url| Do53::parse(url).unwrap());
        parsed.map(|up| Arc::new(up) as Arc<dyn Upstream>).collect()
    }

    fn fwd(urls: &[String], to_ms: u64) -> Forwarder {
        Forwarder::new(upstreams(urls), Duration::from_millis(to_ms))
    }

    /// The descriptor budget is derived from this, so it has to track the
    /// fan-out the forwarder actually performs.
    #[test]
    fn a_query_claims_the_sockets_of_every_upstream_it_fans_out_to() {
        let claims = |n: usize| {
            let urls: Vec<_> = (0..n)
                .map(|i| format!("udp://127.0.0.1:{}", 60000 + i))
                .collect();
            fwd(&urls, 100).sockets_per_query()
        };
        assert_eq!(claims(0), 1, "an empty forwarder holds one");
        assert_eq!(claims(1), 1);
        assert_eq!(claims(2), 2);
        assert_eq!(claims(3), FAN_OUT);
        assert_eq!(claims(9), FAN_OUT);
    }

    #[tokio::test]
    async fn first_noerror_wins() {
        let bad = mock(Rcode::SERVFAIL).await;
        let good = mock(Rcode::NOERROR).await;
        let f = fwd(&[bad, good], 500);
        let r = f.exec(&mut query()).await;
        assert!(r.response.is_some());
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
    }

    #[tokio::test]
    async fn non_success_is_surfaced_not_dropped() {
        let bad = mock(Rcode::SERVFAIL).await;
        let f = fwd(&[bad], 500);
        let r = f.exec(&mut query()).await;
        assert!(r.response.is_some()); // a parsed non-NOERROR is still a response
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::SERVFAIL);
    }

    /// One peer of a group gone silent must not make every NXDOMAIN the others
    /// return cost the whole deadline: the answer stands once the settle window
    /// has passed with no NOERROR.
    #[tokio::test]
    async fn an_nxdomain_does_not_wait_out_a_silent_peer() {
        let up = [mock(Rcode::NXDOMAIN).await, mock_silent().await.0];
        let f = fwd(&up, 3000).settle_after(Duration::from_millis(100));
        let started = Instant::now();
        let r = f.exec(&mut query()).await;
        let took = started.elapsed();
        assert!(r.response.is_some());
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::NXDOMAIN);
        assert!(
            took < Duration::from_millis(1000),
            "an NXDOMAIN waited {took:?} for a peer that never answers"
        );
        assert!(
            took >= Duration::from_millis(90),
            "the peers get the settle window to contradict it ({took:?})"
        );
    }

    /// Inside the window, a peer's NOERROR still beats an NXDOMAIN that came
    /// first: one upstream remembering a name as absent must not hide the
    /// record another one has just resolved.
    #[tokio::test]
    async fn a_noerror_inside_the_settle_window_beats_an_earlier_nxdomain() {
        let up = [
            mock(Rcode::NXDOMAIN).await,
            mock_after(Rcode::NOERROR, Duration::from_millis(60)).await,
        ];
        let f = fwd(&up, 3000).settle_after(Duration::from_millis(400));
        for _ in 0..3 {
            let r = f.exec(&mut query()).await;
            assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
        }
    }

    /// An error code only says that upstream could not answer; an NXDOMAIN
    /// from a peer is an answer, whichever arrived first.
    #[tokio::test]
    async fn an_nxdomain_outranks_an_earlier_error_code() {
        let up = [
            mock(Rcode::SERVFAIL).await,
            mock_after(Rcode::NXDOMAIN, Duration::from_millis(30)).await,
            mock_silent().await.0,
        ];
        let f = fwd(&up, 3000).settle_after(Duration::from_millis(100));
        let started = Instant::now();
        let r = f.exec(&mut query()).await;
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::NXDOMAIN);
        assert!(started.elapsed() < Duration::from_millis(1000));
    }

    /// Error codes alone start no settle window: another peer may still
    /// answer, so they wait for it as before.
    #[tokio::test]
    async fn an_error_code_still_waits_for_a_slower_answer() {
        let up = [
            mock(Rcode::SERVFAIL).await,
            mock_after(Rcode::NOERROR, Duration::from_millis(300)).await,
        ];
        let f = fwd(&up, 3000).settle_after(Duration::from_millis(50));
        let r = f.exec(&mut query()).await;
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
    }

    #[tokio::test]
    async fn all_dead_reports_error() {
        let f = fwd(&["udp://127.0.0.1:1".to_string()], 200);
        let r = f.exec(&mut query()).await;
        assert!(r.response.is_none());
    }

    #[tokio::test]
    async fn breaker_trips_on_a_silent_upstream_then_closes_on_recovery() {
        let alive = Arc::new(AtomicBool::new(false));
        let answers = alive.clone();
        let up = udp_mock(Duration::ZERO, move |query, _| {
            let alive = answers.load(Ordering::Relaxed);
            alive.then(|| empty_answer(query, Rcode::NOERROR))
        })
        .await;
        let f = fwd(&[up], 60).with_breaker();

        // A silent upstream costs a full timeout per query — the cost the
        // breaker exists to remove. It must not trip early.
        for i in 0..FAILS {
            let r = f.exec(&mut query()).await;
            assert!(r.response.is_none(), "attempt {i}");
            assert_ne!(
                &*r.upstream, CIRCUIT_OPEN,
                "attempt {i} must still reach the network"
            );
        }

        // Tripped: fails immediately, without touching the network.
        let t = Instant::now();
        let r = f.exec(&mut query()).await;
        assert!(r.response.is_none());
        assert_eq!(&*r.upstream, CIRCUIT_OPEN);
        assert!(
            t.elapsed() < Duration::from_millis(30),
            "a tripped breaker must not wait out the timeout (took {:?})",
            t.elapsed()
        );

        // Recovery: after the cooldown one probe is let through, and a single
        // success closes the breaker again — switching back must not get slower.
        alive.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let probe = f.exec(&mut query()).await;
        assert!(
            probe.response.is_some(),
            "the probe reaches the recovered upstream"
        );
        let after = f.exec(&mut query()).await;
        assert!(after.response.is_some());
        assert_ne!(
            &*after.upstream, CIRCUIT_OPEN,
            "one success must close the breaker"
        );
    }

    /// What the status of a running process is made of.
    #[tokio::test]
    async fn a_forwarder_counts_what_becomes_of_queries() {
        let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(100)).await;
        let f = Arc::new(fwd(&[up], 2000));
        let counts = |f: &Forwarder| {
            let c = &f.counts;
            [&c.asked, &c.joined, &c.failed, &c.tripped, &c.refused].map(Counter::get)
        };
        let queries = (0..8).map(|_| query()).collect();
        exec_all(&f, queries).await;
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        assert_eq!(counts(&f), [1, 7, 0, 0, 0]);

        let f = fwd(&["udp://127.0.0.1:1".to_string()], 60).with_breaker();
        for _ in 0..FAILS + 3 {
            f.exec(&mut query()).await;
        }
        let lost = FAILS as usize;
        assert_eq!(counts(&f), [lost, 0, lost, 1, 3]);
    }

    /// The fallback forwarder never gets a breaker: short-circuiting the last
    /// resort would leave the query with nowhere to go.
    #[tokio::test]
    async fn fallback_forwarder_keeps_trying() {
        let f = fwd(&["udp://127.0.0.1:1".to_string()], 60);
        for i in 0..(FAILS + 3) {
            let r = f.exec(&mut query()).await;
            assert!(r.response.is_none(), "attempt {i}");
            assert_ne!(
                &*r.upstream, CIRCUIT_OPEN,
                "attempt {i} must not short-circuit"
            );
        }
    }

    /// Of a group, all but one query is dropped once the fastest answers. That
    /// is the normal case, so it must not cost the others their sockets.
    #[tokio::test]
    async fn an_upstream_that_loses_the_race_keeps_its_socket() {
        let (fast, _) = mock_listing_ports(Duration::ZERO).await;
        let (slow, ports) = mock_listing_ports(Duration::from_millis(40)).await;
        let f = fwd(&[fast, slow], 1000);
        for i in 0..20 {
            let name = format!("n{i}.example.com.");
            let r = f.exec(&mut query_for(&name, Rtype::A)).await;
            // The answer to an earlier query, still on its way to a socket
            // that is in use again, must not be taken for this one's.
            let reply = r.response.unwrap();
            let asked = reply.sole_question().unwrap().qname().to_string();
            assert_eq!(asked, name.trim_end_matches('.'));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(ports.lock().unwrap().len(), 20, "asked every time");
        let used = distinct(&ports);
        assert!(used <= 3, "{used} sockets for 20 queries, one at a time");
    }

    #[tokio::test]
    async fn a_forwarder_follows_replacements_and_reports_silence() {
        let silence = Arc::new(Notify::new());
        let f = fwd(&["udp://127.0.0.1:1".to_string()], 300).report_silence(silence.clone());
        assert!(f.exec(&mut query()).await.response.is_none());
        tokio::time::timeout(Duration::from_millis(100), silence.notified())
            .await
            .expect("no upstream answered, and whoever knows more is told");

        let good = mock(Rcode::NOERROR).await;
        f.replace(upstreams(std::slice::from_ref(&good)));
        let r = f.exec(&mut query()).await;
        assert!(
            r.response.is_some(),
            "the replacement is used by the next query"
        );
        assert_eq!(&*r.upstream, good.as_str());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), silence.notified())
                .await
                .is_err(),
            "an answered query reports nothing"
        );
    }

    /// Run `queries` concurrently on `f`, each from its own task.
    async fn exec_all(f: &Arc<Forwarder>, queries: Vec<Vec<u8>>) -> Vec<Outcome> {
        let tasks: Vec<_> = queries
            .into_iter()
            .map(|mut q| {
                let f = f.clone();
                tokio::spawn(async move { f.exec(&mut q).await })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        out
    }

    fn no_flights_left(f: &Forwarder) -> bool {
        f.flights.0.lock().is_empty()
    }

    /// A burst of one cold question must cost the upstream one exchange, not
    /// one per client, and every client still gets the answer.
    #[tokio::test]
    async fn identical_queries_in_flight_share_one_exchange() {
        let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(150)).await;
        let f = Arc::new(fwd(&[up], 2000));
        let queries = (0..32)
            .map(|_| query_for("example.com.", Rtype::A))
            .collect();
        for r in exec_all(&f, queries).await {
            assert!(r.response.is_some());
            assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "one exchange for the burst"
        );
        assert!(no_flights_left(&f));
    }

    /// The same holds across a fan-out: each upstream of the group is asked
    /// once for the whole burst.
    #[tokio::test]
    async fn a_fanned_out_exchange_is_shared_too() {
        let mut ups = Vec::new();
        let mut counts = Vec::new();
        for _ in 0..3 {
            let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(150)).await;
            ups.push(up);
            counts.push(asked);
        }
        let f = Arc::new(fwd(&ups, 2000));
        let queries = (0..16)
            .map(|_| query_for("example.com.", Rtype::A))
            .collect();
        for r in exec_all(&f, queries).await {
            assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
        }
        let per_upstream: Vec<u32> = counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        assert_eq!(per_upstream, [1, 1, 1], "each upstream asked once");
    }

    /// Only the same question shares: names compare case-insensitively, but
    /// another type or another name is another exchange.
    #[tokio::test]
    async fn only_the_same_question_shares_an_exchange() {
        let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(150)).await;
        let f = Arc::new(fwd(&[up], 2000));
        let queries = vec![
            query_for("example.com.", Rtype::A),
            query_for("EXAMPLE.com.", Rtype::A),
            query_for("Example.Com.", Rtype::A),
            query_for("example.com.", Rtype::AAAA),
            query_for("example.org.", Rtype::A),
            query_for("example.org.", Rtype::A),
        ];
        for r in exec_all(&f, queries).await {
            assert!(r.response.is_some());
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            3,
            "A, AAAA, and the other name"
        );
    }

    /// The leader's caller may stop waiting (its client got an answer
    /// elsewhere). Its waiters must still get an answer, from a new exchange.
    #[tokio::test]
    async fn a_cancelled_leader_leaves_its_waiters_a_new_exchange() {
        let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(100)).await;
        let f = Arc::new(fwd(&[up], 2000));
        let leader = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let waiter = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();
        let r = tokio::time::timeout(Duration::from_millis(1000), waiter)
            .await
            .expect("the waiter must not hang on a cancelled leader")
            .unwrap();
        assert!(r.response.is_some());
        assert_eq!(r.response.unwrap().header().rcode(), Rcode::NOERROR);
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        assert!(no_flights_left(&f));
    }

    /// Cancelled with nobody waiting, a leader still withdraws its flight:
    /// entries must not outlive their exchanges.
    #[tokio::test]
    async fn a_cancelled_leader_leaves_no_flight_behind() {
        let (up, _) = mock_silent().await;
        let f = Arc::new(fwd(&[up], 2000));
        let leader = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!no_flights_left(&f), "the leader is listed while in flight");
        leader.abort();
        let _ = leader.await;
        assert!(no_flights_left(&f));
    }

    /// A waiter that has to lead after a cancellation only gets the time its
    /// own deadline leaves, not a fresh one.
    #[tokio::test]
    async fn a_waiter_keeps_its_own_deadline_after_a_cancellation() {
        let (up, _) = mock_silent().await;
        let f = Arc::new(fwd(&[up], 400));
        let leader = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let started = Instant::now();
        let waiter = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(280)).await;
        leader.abort();
        let r = waiter.await.unwrap();
        let took = started.elapsed();
        assert!(r.response.is_none());
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_millis(550),
            "the waiter's whole wait is its own timeout ({took:?})"
        );
    }

    /// Failures are shared like answers: a silent upstream costs one exchange
    /// for the burst, and nobody goes round again after it.
    #[tokio::test]
    async fn a_failed_exchange_fails_its_waiters_without_retrying() {
        let (up, asked) = mock_silent().await;
        let f = Arc::new(fwd(&[up], 150));
        let started = Instant::now();
        let queries = (0..16)
            .map(|_| query_for("example.com.", Rtype::A))
            .collect();
        for r in exec_all(&f, queries).await {
            assert!(r.response.is_none());
            assert!(r.response.is_none());
        }
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        assert!(no_flights_left(&f));
    }

    /// A query that joins late gets the failure the moment its leader meets
    /// it, not at its own later deadline.
    #[tokio::test]
    async fn a_late_waiter_gets_its_leaders_failure_at_once() {
        let (up, asked) = mock_silent().await;
        let f = Arc::new(fwd(&[up], 300));
        let leader = {
            let f = f.clone();
            tokio::spawn(async move { f.exec(&mut query_for("example.com.", Rtype::A)).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        let r = f.exec(&mut query_for("example.com.", Rtype::A)).await;
        let took = started.elapsed();
        assert!(r.response.is_none());
        assert!(
            took < Duration::from_millis(200),
            "the waiter sat out its own timeout ({took:?})"
        );
        assert!(leader.await.unwrap().response.is_none());
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }

    /// Sharing ends when the exchange lands: the next query asks again
    /// rather than reusing an outcome (the cache is what keeps answers).
    #[tokio::test]
    async fn a_query_after_the_exchange_landed_goes_out_again() {
        let (up, asked) = mock_counting(Rcode::NOERROR, Duration::from_millis(5)).await;
        let f = fwd(&[up], 2000);
        for _ in 0..2 {
            let r = f.exec(&mut query_for("example.com.", Rtype::A)).await;
            assert!(r.response.is_some());
            assert!(no_flights_left(&f));
        }
        assert_eq!(asked.load(Ordering::Relaxed), 2);
    }

    /// The breaker's threshold is so many exchanges lost in a row. However
    /// many clients were waiting on one, it is one packet that got lost.
    #[tokio::test]
    async fn a_shared_exchange_counts_once_toward_the_breaker() {
        let (up, asked) = mock_silent().await;
        let f = Arc::new(fwd(&[up], 100).with_breaker());
        for lost in 1..=FAILS {
            assert!(!f.breaker_is_open(), "open after {} lost", lost - 1);
            let queries = (0..4 * FAILS)
                .map(|_| query_for("example.com.", Rtype::A))
                .collect();
            for r in exec_all(&f, queries).await {
                assert!(r.response.is_none());
            }
            assert_eq!(asked.load(Ordering::Relaxed), lost);
        }
        assert!(f.breaker_is_open(), "{FAILS} lost in a row");
    }
}

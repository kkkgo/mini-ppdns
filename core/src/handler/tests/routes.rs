// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What a route can do that the usual one, a group and its stand-in, does not:
//! turn records down, go past groups that had nothing, and have caches of
//! another kind.

use std::sync::Mutex;

use super::*;
use crate::cache::{CacheStats, Life};
use crate::handler::testing::{group_with, origin, ByClient};
use crate::recent::Recent;
use crate::route::Condition;

const US: &str = "10.0.0.1";
const THEM: &str = "10.0.0.2";
const ALONE: Duration = Duration::from_millis(100);

/// An upstream with the address `net`.0.0.1 for every name, and how often it
/// was asked. Names beginning with "no" do not exist there.
async fn upstream(net: u8, delay: Duration) -> (String, Arc<AtomicU32>) {
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let url = udp_mock(delay, move |query, _| {
        seen.fetch_add(1, Ordering::Relaxed);
        let query = parse_resp(query);
        let name = query.sole_question().unwrap().qname().to_string();
        Some(if name.starts_with("no") {
            negative(&query, Rcode::NXDOMAIN, 900, 900)
        } else {
            answer(&query, Rcode::NOERROR, &[([net, 0, 0, 1], 300)])
        })
    });
    (url.await, asked)
}

/// A step with a group of its own.
fn asking<C: Store>(cache: C, url: String) -> Step<C> {
    let mut group = group_with(cache, vec![url], Duration::from_millis(1500), "cache");
    group.alone_for = ALONE;
    step(&Arc::new(group), "test", 0, false)
}

/// Only addresses in this /8 count.
fn only(net: u8) -> Option<Arc<Condition>> {
    let condition = move |_, ips: &mut dyn Iterator<Item = IpAddr>| {
        let mut ips = ips.peekable();
        ips.peek().is_some() && ips.all(|ip| matches!(ip, IpAddr::V4(ip) if ip.octets()[0] == net))
    };
    Some(Arc::new(condition))
}

fn remembering() -> Option<Arc<Recent>> {
    Some(Arc::new(Recent::new(64, Duration::from_secs(600))))
}

/// The same, with `name` an old story in it.
fn long_ago(name: &str) -> Option<Arc<Recent>> {
    let mut passed = Recent::new(64, Duration::from_secs(600));
    passed.note(key_of(&info_for(name, Rtype::A).info()).full_hash());
    passed.grow_old();
    Some(Arc::new(passed))
}

/// The step again, on another route: the same group, and its answers all count.
fn unconditional<C>(step: &Step<C>) -> Step<C> {
    Step {
        group: step.group.clone(),
        condition: None,
        passed: None,
        ..*step
    }
}

async fn ask_as<C: Store>(h: &Handler<C>, name: &str, client: &str) -> Vec<u8> {
    let query = client_query(name, Rtype::A);
    h.process(query, client.parse().unwrap(), true)
        .await
        .expect("a response")
}

/// The first number of the address in the answer.
fn net(response: &[u8]) -> Option<u8> {
    first_addr(response).map(|ip| ip[0])
}

/// Answer a query from what is known; returns the response and what is left to
/// do. Fails if somebody has to be asked for it.
fn inline<C: Store>(h: &Handler<C>, name: &str) -> (Vec<u8>, Option<Box<PendingQuery<C>>>) {
    let mut out = Vec::new();
    let query = client_query(name, Rtype::A);
    match h.process_fast(&query, origin(US), true, &mut out) {
        FastOutcome::Reply(rest) => (out, rest),
        _ => panic!("{name} is not known"),
    }
}

fn count(asked: &AtomicU32) -> u32 {
    asked.swap(0, Ordering::Relaxed)
}

#[tokio::test]
async fn records_that_do_not_count_are_as_good_as_none() {
    let (near, near_asked) = upstream(10, Duration::ZERO).await;
    let (wrong, _) = upstream(20, Duration::ZERO).await;
    let (far, far_asked) = upstream(30, Duration::ZERO).await;
    let first = |url, condition| Step {
        condition,
        ..asking(Cache::new(64), url)
    };

    // They count: nobody else is asked, and they are kept.
    let h = handler([first(near, only(10)), asking(Cache::new(64), far.clone())]);
    for _ in 0..2 {
        assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(10));
    }
    assert_eq!((count(&near_asked), count(&far_asked)), (1, 0));

    // They do not: the next group's answer is as good as any other.
    let step = first(wrong.clone(), only(10));
    let cache = step.group.cache.clone();
    let h = handler([step, asking(Cache::new(64), far)]);
    let out = ask_as(&h, "example.com.", US).await;
    assert_eq!((net(&out), first_ttl(&out)), (Some(30), Some(300)));
    assert_eq!(cached_ttl(&cache, "example.com.", Rtype::A), None);

    // Not even when there is nothing else to be had.
    for nobody in [dead().remove(0), spawn_rcode_mock(Rcode::SERVFAIL).await] {
        let h = handler([
            first(wrong.clone(), only(10)),
            asking(Cache::new(64), nobody),
        ]);
        let out = ask_as(&h, "example.com.", US).await;
        assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
        assert_eq!(answer_count(&out), 0);
    }
    // A single group's as well, whose records are looked at as they came.
    let h = handler([first(wrong, only(10))]);
    let out = ask_as(&h, "example.com.", US).await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
}

/// Another route may take everything the group says, so its cache can hold
/// what does not count on this one.
#[tokio::test]
async fn what_a_cache_has_must_count_too() {
    let (near, near_asked) = upstream(20, Duration::ZERO).await;
    let (far, _) = upstream(30, Duration::ZERO).await;
    let (none, _) = upstream(99, Duration::ZERO).await;
    for picky_comes_second in [false, true] {
        let picky = Step {
            condition: only(10),
            ..asking(Cache::new(64), near.clone())
        };
        let anything = unconditional(&picky);
        let far = asking(Cache::new(64), far.clone());
        let usual: Route = if picky_comes_second {
            let nothing = Step {
                condition: only(10),
                ..asking(Cache::new(64), none.clone())
            };
            [nothing, picky, far].into()
        } else {
            [picky, far].into()
        };
        let mut h = handler(usual.clone());
        h.router = Box::new(ByClient {
            usual,
            other: Some((THEM.parse().unwrap(), [anything].into())),
        });
        assert_eq!(net(&ask_as(&h, "example.com.", THEM).await), Some(20));
        assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
        assert_eq!(net(&ask_as(&h, "example.com.", THEM).await), Some(20));
        assert_eq!(count(&near_asked), 2, "once for each of them");
    }
}

/// Two groups whose records do not count, and the one at `last` after them; and
/// how often the first two were asked.
async fn turned_down_twice(remember: bool, last: String) -> (Handler, [Arc<AtomicU32>; 2]) {
    let mut steps = Vec::new();
    let mut asked = Vec::new();
    for number in [10, 20] {
        let (url, count) = upstream(number, Duration::ZERO).await;
        asked.push(count);
        steps.push(Step {
            condition: only(99),
            passed: remembering().filter(|_| remember),
            ..asking(Cache::new(64), url)
        });
    }
    steps.push(asking(Cache::new(64), last));
    (handler(steps), asked.try_into().unwrap())
}

#[tokio::test]
async fn a_group_that_had_nothing_is_not_asked_again() {
    for remember in [true, false] {
        let (last, last_asked) = upstream(30, Duration::ZERO).await;
        let (h, [first, second]) = turned_down_twice(remember, last).await;
        let counts = || [&first, &second, &last_asked].map(|asked| count(asked));
        assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
        assert_eq!(counts(), [1, 1, 1]);
        if remember {
            // Not even a task is started for it.
            let (out, rest) = inline(&h, "example.com.");
            assert_eq!(net(&out), Some(30));
            assert!(rest.is_none());
        } else {
            assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
            assert_eq!(counts(), [1, 1, 0]);
        }

        // Once the answer has run out, the group that had it is asked for more.
        let route = h.router.route(b"\0", Rtype::A, origin(US));
        route[2].group.cache.flush();
        assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
        let others = u32::from(!remember);
        assert_eq!(counts(), [others, others, 1]);

        // Other names are another matter.
        assert_eq!(net(&ask_as(&h, "example.net.", US).await), Some(30));
        assert_eq!(counts(), [1, 1, 1]);
    }
}

/// "No" is an answer as well: the group that is left is taken at its word.
#[tokio::test]
async fn a_no_from_the_group_that_is_left_is_final() {
    let last = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 900, 900)).await;
    let (h, asked) = turned_down_twice(true, last).await;
    let out = ask_as(&h, "example.com.", US).await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
    let (out, _) = inline(&h, "example.com.");
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.each_ref().map(|asked| count(asked)), [1, 1]);
}

/// When the group that is left fails, the ones gone past get another chance
/// with the next query.
#[tokio::test]
async fn groups_are_not_gone_past_in_favour_of_one_that_fails() {
    let works = Arc::new(AtomicBool::new(true));
    let working = works.clone();
    let last = spawn_mock(move |q| {
        if working.load(Ordering::Relaxed) {
            answer(q, Rcode::NOERROR, &[([30, 0, 0, 1], 300)])
        } else {
            answer(q, Rcode::SERVFAIL, &[])
        }
    });
    let (h, asked) = turned_down_twice(true, last.await).await;
    ask_as(&h, "example.com.", US).await;
    assert_eq!(asked.each_ref().map(|asked| count(asked)), [1, 1]);

    works.store(false, Ordering::Relaxed);
    let route = h.router.route(b"\0", Rtype::A, origin(US));
    route[2].group.cache.flush();
    for others in [0, 1, 1] {
        let out = ask_as(&h, "example.com.", US).await;
        assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
        let asked = asked.each_ref().map(|asked| count(asked));
        assert_eq!(asked, [others, others]);
    }
}

/// The group a name is left to may be the first one on another route. What it
/// told the clients of that one does not make it the right one for ours.
#[tokio::test]
async fn an_answer_another_route_got_does_not_jump_the_queue() {
    let (near, near_asked) = upstream(10, Duration::ZERO).await;
    let (far, _) = upstream(30, Duration::ZERO).await;
    let near = Step {
        condition: only(10),
        passed: remembering(),
        ..asking(Cache::new(64), near)
    };
    let far = asking(Cache::new(64), far);
    let mut h = handler([]);
    h.router = Box::new(ByClient {
        other: Some((THEM.parse().unwrap(), [unconditional(&far)].into())),
        usual: [near, far].into(),
    });
    assert_eq!(net(&ask_as(&h, "example.com.", THEM).await), Some(30));
    assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(10));
    assert_eq!(count(&near_asked), 1);
}

/// Once it is long ago that a group had nothing for a name, clients still get
/// the answer at once that they got before, and the group is asked meanwhile.
#[tokio::test]
async fn a_group_gone_past_long_ago_is_asked_again_in_the_background() {
    for (what_counts, expected) in [(10, 10), (99, 30)] {
        let (near, near_asked) = upstream(10, Duration::ZERO).await;
        let (far, far_asked) = upstream(30, Duration::ZERO).await;
        let counts = || [&near_asked, &far_asked].map(|asked| count(asked));
        let everybody = [1, u32::from(expected == 30)];
        let near = || Step {
            condition: only(what_counts),
            passed: long_ago("example.com."),
            ..asking(Cache::new(64), near.clone())
        };
        let far = || asking(Cache::new(64), far.clone());

        // Nothing is known: everybody is asked, from the front.
        let h = handler([near(), far()]);
        assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(expected));
        assert_eq!(counts(), everybody);
        let (out, rest) = inline(&h, "example.com.");
        assert_eq!(net(&out), Some(expected));
        assert!(rest.is_none(), "that was not long ago any more");

        // The answer of the second group is known.
        let (near, far) = (near(), far());
        let mut h = handler([]);
        h.router = Box::new(ByClient {
            other: Some((THEM.parse().unwrap(), [unconditional(&far)].into())),
            usual: [near, far].into(),
        });
        ask_as(&h, "example.com.", THEM).await;
        assert_eq!(counts(), [0, 1]);
        let (out, rest) = inline(&h, "example.com.");
        assert_eq!(net(&out), Some(30));
        let rest = rest.expect("it is time to ask again");
        let (_, no_more) = inline(&h, "example.com.");
        assert!(no_more.is_none(), "one query is enough to find out");
        assert_eq!(counts(), [0, 0]);

        let nobody_waits = h.process_slow(rest, US.parse().unwrap()).await;
        assert!(nobody_waits.is_empty());
        assert_eq!(counts(), everybody, "whatever the caches have");
        let (out, rest) = inline(&h, "example.com.");
        assert_eq!(net(&out), Some(expected));
        assert!(rest.is_none());
    }
}

/// A group can be gone past on one route for what it said on another, where
/// other groups come before it.
#[tokio::test]
async fn a_group_in_the_middle_is_gone_past_as_well() {
    let (first, first_asked) = upstream(10, Duration::ZERO).await;
    let (middle, middle_asked) = upstream(20, Duration::ZERO).await;
    let (last, _) = upstream(30, Duration::ZERO).await;
    let turned_down = |url| Step {
        condition: only(99),
        passed: remembering(),
        ..asking(Cache::new(64), url)
    };
    let (first, middle, last) = (
        turned_down(first),
        turned_down(middle),
        asking(Cache::new(64), last),
    );
    let without_first = [
        Step {
            condition: middle.condition.clone(),
            passed: middle.passed.clone(),
            ..unconditional(&middle)
        },
        unconditional(&last),
    ];
    let mut h = handler([]);
    h.router = Box::new(ByClient {
        other: Some((THEM.parse().unwrap(), without_first.into())),
        usual: [first, middle, last].into(),
    });
    let counts = || [&first_asked, &middle_asked].map(|asked| count(asked));
    assert_eq!(net(&ask_as(&h, "example.com.", THEM).await), Some(30));
    assert_eq!(counts(), [0, 1]);
    assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
    assert_eq!(counts(), [1, 0]);
}

/// A group that takes long for a name would take as long the next time, if its
/// answer were lost because somebody else's was quicker.
#[tokio::test]
async fn what_a_group_says_too_late_is_there_for_the_next_client() {
    let late = ALONE * 3;
    for (name, condition, next) in [
        ("example.com.", None, 10),
        // It has nothing, or nothing that counts. That is worth knowing, too.
        ("no.example.com.", None, 30),
        ("example.com.", only(99), 30),
    ] {
        let (slow, asked) = upstream(10, late).await;
        let quick = |q: &_| answer(q, Rcode::NOERROR, &[([30, 0, 0, 1], 300)]);
        let slow = Step {
            condition,
            passed: remembering(),
            ..asking(Cache::new(64), slow)
        };
        let h = handler([slow, asking(Cache::new(64), spawn_mock(quick).await)]);
        assert_eq!(net(&ask_as(&h, name, US).await), Some(30), "{name}");

        let query = client_query(name, Rtype::A);
        let so_far = h.process_fast(&query, origin(US), true, &mut Vec::new());
        assert!(matches!(so_far, FastOutcome::Pending(_)), "{name}");
        tokio::time::sleep(late).await;
        assert_eq!(net(&inline(&h, name).0), Some(next), "{name}");
        assert_eq!(count(&asked), 1, "{name}");
    }

    // A group that was gone past, and turns out to have the name.
    let (slow, _) = upstream(10, late).await;
    let (quick, _) = upstream(30, Duration::ZERO).await;
    let slow = Step {
        passed: long_ago("example.com."),
        ..asking(Cache::new(64), slow)
    };
    let h = handler([slow, asking(Cache::new(64), quick)]);
    assert_eq!(net(&ask_as(&h, "example.com.", US).await), Some(30));
    tokio::time::sleep(late).await;
    let (out, rest) = inline(&h, "example.com.");
    assert_eq!(net(&out), Some(10));
    assert!(rest.is_none());
}

/// A cache of another kind: it keeps messages the way they are sent, and what
/// it says about them is up to the test.
#[derive(Default)]
struct Shelf {
    messages: Mutex<HashMap<Vec<u8>, Arc<[u8]>>>,
    kept: Mutex<Vec<Life>>,
    stale: AtomicBool,
    wants_refresh: AtomicBool,
}

struct Item {
    message: Arc<[u8]>,
    stale: bool,
    wants_refresh: bool,
}

const SHELF_TTL: u32 = 5;

impl Store for Shelf {
    type Found = Item;

    fn find(&self, key: &KeyRef<'_>) -> Option<Item> {
        let messages = self.messages.lock().unwrap();
        Some(Item {
            message: messages.get(key.name_bytes())?.clone(),
            stale: self.stale.load(Ordering::Relaxed),
            wants_refresh: self.wants_refresh.swap(false, Ordering::Relaxed),
        })
    }

    fn keep(&self, key: CacheKey, msg: CachedMsg, life: Life) {
        let name = Name::from_octets(key.name.clone()).unwrap();
        let query = parse_resp(&client_query(&format!("{name}."), Rtype::A));
        let data = ResponseData {
            rcode: msg.rcode,
            answers: &msg.answers,
            authority: &msg.authority,
            additional: &msg.additional,
            ttl_override: None,
            age: None,
            edns: None,
            shuffle_qtype: None,
        };
        let mut message = Vec::new();
        dns::build_response_into(&query, &data, None, &mut message);
        self.messages
            .lock()
            .unwrap()
            .insert(key.name, message.into());
        self.kept.lock().unwrap().push(life);
    }

    fn sweep(&self) {}

    fn stats(&self) -> CacheStats {
        CacheStats::default()
    }
}

impl Found for Item {
    fn message(&self) -> Cow<'_, CachedMsg> {
        let parts = Parts::from_msg(&parse_resp(&self.message));
        let [answers, authority, additional] = [parts.answers, parts.authority, parts.additional];
        Cow::Owned(CachedMsg::new(parts.rcode, answers, authority, additional))
    }

    fn ttl_left(&self) -> u32 {
        SHELF_TTL
    }

    fn is_stale(&self) -> bool {
        self.stale
    }

    fn wants_refresh(&self) -> bool {
        self.wants_refresh
    }

    fn respond(&self, to: &Asker<'_>, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&to.query.as_slice()[..2]);
        out.extend_from_slice(&self.message[2..]);
        // The only record there is ends in its TTL, data length and address.
        let ttl = out.len() - 10;
        out[ttl..ttl + 4].copy_from_slice(&to.ttl.to_be_bytes());
    }
}

#[tokio::test]
async fn a_cache_may_be_of_another_kind_and_have_its_answers_replaced() {
    let (first, first_asked) = upstream(10, Duration::ZERO).await;
    let (second, second_asked) = upstream(20, Duration::ZERO).await;
    let first = Step {
        condition: only(10),
        ..asking(Shelf::default(), first)
    };
    let second = asking(Shelf::default(), second);
    let caches = [&first, &second].map(|step| step.group.cache.clone());
    let mut h = handler([first, second]);
    let counts = || [&first_asked, &second_asked].map(|asked| count(asked));

    let fresh = ask_as(&h, "example.com.", US).await;
    assert_eq!((net(&fresh), first_ttl(&fresh)), (Some(10), Some(300)));
    assert_eq!(*caches[0].kept.lock().unwrap(), [Life::Records(300)]);
    let (out, rest) = inline(&h, "example.com.");
    assert_eq!((net(&out), first_ttl(&out)), (Some(10), Some(SHELF_TTL)));
    assert!(rest.is_none());
    assert_eq!(counts(), [1, 0]);

    // One past its time is handed out all the same, and then asked for again.
    let (reports, reporter) = Reports::new().await;
    h.pplog = Some(reporter);
    caches[0].stale.store(true, Ordering::Relaxed);
    caches[0].wants_refresh.store(true, Ordering::Relaxed);
    let (out, rest) = inline(&h, "example.com.");
    assert_eq!((net(&out), first_ttl(&out)), (Some(10), Some(SHELF_TTL)));
    let response = h.process_slow(rest.unwrap(), US.parse().unwrap()).await;
    assert!(response.is_empty());
    assert_eq!(counts(), [1, 0]);
    assert_eq!(caches[0].kept.lock().unwrap().len(), 2);

    // Where the group is not the first to be asked, it is no substitute for
    // asking.
    for (stale, asked) in [(true, [1, 1]), (false, [1, 0])] {
        caches[0].messages.lock().unwrap().clear();
        caches[1].stale.store(stale, Ordering::Relaxed);
        let name = "no.example.com.";
        let known = answer(
            &parse_resp(&client_query(name, Rtype::A)),
            Rcode::NOERROR,
            &[([20, 0, 0, 1], 300)],
        );
        let key = cache_key(name, Rtype::A).name;
        let known = HashMap::from([(key, known.into())]);
        *caches[1].messages.lock().unwrap() = known;
        ask_as(&h, name, US).await;
        assert_eq!(counts(), asked, "stale: {stale}");
    }

    // Only the queries of clients are reported.
    let ok = u8::from(Rcode::NOERROR);
    let no_name = u8::from(Rcode::NXDOMAIN);
    for want in [
        (ROUTE_CACHE, ok),
        (0, no_name),
        (0, no_name),
        (0, no_name),
        (0, ok),
    ] {
        assert_eq!(reports.next().await, want);
    }
}

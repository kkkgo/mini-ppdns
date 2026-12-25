// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use domain::base::iana::Class;
use domain::base::name::ToName;
use domain::base::{MessageBuilder, Name, Ttl};
use domain::rdata::{AllRecordData, Cname, A};
use tokio::task::JoinSet;

use super::forward::{store, Keep};
use super::local::{ANY_HINFO_TTL, LOCAL_TTL};
use super::parts::{name_eq_lower, resolve_cname_chain};
use super::testing::{group, handler, origin, step, Rig, LINGERING};
use super::*;
use crate::cache::{Cache, CacheKey, CachedMsg};
use crate::local_resolver::AutoDetect;
use crate::pplog::{Peer, RCODE_TIMEOUT, ROUTE_FALL, ROUTE_FORCE_FALL, ROUTE_LOCAL};
use crate::route::{Group, Step};
use crate::upstream::testing::udp_mock;

mod routes;

/// A handler asking these upstreams, on timings of the shape `qtime` gives
/// them: what the main group has to itself, its whole deadline, and the
/// fallback's.
fn mk(main: Vec<String>, fall: Vec<String>) -> Rig {
    mk_timed(main, fall, 300, 1100, 800)
}

fn mk_timed(
    main: Vec<String>,
    fall: Vec<String>,
    alone_ms: u64,
    main_ms: u64,
    fall_ms: u64,
) -> Rig {
    Rig::new(main, fall, [alone_ms, main_ms, fall_ms], |_| ())
}

/// Counts the heap allocations each thread makes, so a test can pin down
/// that a code path makes none. Counters are per thread, so tests running
/// in parallel do not see each other's allocations.
mod alloc_count {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }

    struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static GLOBAL: Counting = Counting;

    /// Allocations (and reallocations) this thread has made so far.
    pub fn allocations() -> usize {
        COUNT.with(|c| c.get())
    }
}

/// A pair of unreachable upstreams (port 1) for paths that must not forward.
fn dead() -> Vec<String> {
    vec!["udp://127.0.0.1:1".to_string()]
}

fn client_query(name: &str, qtype: Rtype) -> Vec<u8> {
    let mut b = MessageBuilder::new_vec();
    b.header_mut().set_rd(true);
    let mut q = b.question();
    q.push((Name::<Vec<u8>>::from_str(name).unwrap(), qtype))
        .unwrap();
    q.finish()
}

async fn ask(h: &Rig, name: &str, qtype: Rtype, client: &str) -> Vec<u8> {
    h.process(client_query(name, qtype), client.parse().unwrap(), true)
        .await
        .expect("a response")
}

fn a_rec(name: &str, ip: [u8; 4], ttl: u32) -> OwnedRecord {
    OwnedRecord::new(
        Name::<Vec<u8>>::from_str(name).unwrap(),
        Class::IN,
        Ttl::from_secs(ttl),
        AllRecordData::A(A::from_octets(ip[0], ip[1], ip[2], ip[3])),
    )
}

fn cname_rec(owner: &str, target: &str) -> OwnedRecord {
    cname_rec_with_ttl(owner, target, 300)
}

fn cname_rec_with_ttl(owner: &str, target: &str, ttl: u32) -> OwnedRecord {
    OwnedRecord::new(
        Name::<Vec<u8>>::from_str(owner).unwrap(),
        Class::IN,
        Ttl::from_secs(ttl),
        AllRecordData::Cname(Cname::new(Name::<Vec<u8>>::from_str(target).unwrap())),
    )
}

/// Build an answer to `q` with the given rcode and A records (echoing the
/// query's id + question, so the forwarder's id check accepts it).
fn answer(q: &Message<Vec<u8>>, rcode: Rcode, a: &[([u8; 4], u32)]) -> Vec<u8> {
    let mut b = MessageBuilder::new_vec().start_answer(q, rcode).unwrap();
    let name = q.sole_question().unwrap().qname().to_vec();
    for (ip, ttl) in a {
        b.push((
            &name,
            Class::IN,
            Ttl::from_secs(*ttl),
            A::from_octets(ip[0], ip[1], ip[2], ip[3]),
        ))
        .unwrap();
    }
    b.finish()
}

/// An answer with an NS authority record and two glue records, TTLs 30,
/// 5 and 100 against the answer's 300.
fn answer_with_sections(q: &Message<Vec<u8>>) -> Vec<u8> {
    use domain::rdata::Ns;
    let name = q.sole_question().unwrap().qname().to_vec();
    let n = |s: &str| Name::<Vec<u8>>::from_str(s).unwrap();
    let mut b = MessageBuilder::new_vec()
        .start_answer(q, Rcode::NOERROR)
        .unwrap();
    b.push((
        &name,
        Class::IN,
        Ttl::from_secs(300),
        A::from_octets(10, 0, 0, 1),
    ))
    .unwrap();
    let mut b = b.authority();
    b.push((
        n("example.com."),
        Class::IN,
        Ttl::from_secs(30),
        Ns::new(n("ns.example.com.")),
    ))
    .unwrap();
    let mut b = b.additional();
    b.push((
        n("ns.example.com."),
        Class::IN,
        Ttl::from_secs(5),
        A::from_octets(10, 9, 9, 9),
    ))
    .unwrap();
    b.push((
        n("ns2.example.com."),
        Class::IN,
        Ttl::from_secs(100),
        A::from_octets(10, 9, 9, 8),
    ))
    .unwrap();
    b.finish()
}

/// With lite off, a cached answer keeps the upstream's authority and
/// additional records, and each must expire on its own clock. The entry
/// lives as long as its answer: serving a 5-second glue record or a
/// 30-second NS record for the answer's 300 seconds hands clients data
/// the upstream told them to drop long ago.
#[tokio::test]
async fn a_cache_hit_never_extends_the_records_beside_the_answer() {
    let up = spawn_mock(answer_with_sections).await;
    let mut h = mk(vec![up], dead());
    h.lite = false;
    let fresh = ask(&h, "www.example.com.", Rtype::A, "10.0.0.1").await;
    let sections = |bytes: &[u8]| -> [Vec<(String, u32)>; 3] {
        let m = parse_resp(bytes);
        let read = |s: domain::base::message::RecordSection<'_, Vec<u8>>| {
            s.limit_to::<AllRecordData<_, _>>()
                .map(|r| {
                    let r = r.unwrap();
                    (r.owner().to_string(), r.ttl().as_secs())
                })
                .collect::<Vec<_>>()
        };
        [
            read(m.answer().unwrap()),
            read(m.authority().unwrap()),
            read(m.additional().unwrap()),
        ]
    };
    assert_eq!(sections(&fresh)[1], vec![("example.com".to_string(), 30)]);

    h.main.cache.age_entry(
        &cache_key("www.example.com.", Rtype::A),
        Duration::from_secs(10),
    );
    let hit = sections(&ask(&h, "www.example.com.", Rtype::A, "10.0.0.1").await);
    // The entry's own remaining life, rounded down: 290 or a hair under.
    assert!(matches!(hit[0][..], [(_, 289..=290)]), "{:?}", hit[0]);
    assert_eq!(
        hit[1],
        vec![("example.com".to_string(), 20)],
        "the NS record counts down from its own TTL"
    );
    assert_eq!(
        hit[2],
        vec![("ns2.example.com".to_string(), 90)],
        "expired glue is dropped, live glue counts down"
    );

    h.main.cache.age_entry(
        &cache_key("www.example.com.", Rtype::A),
        Duration::from_secs(100),
    );
    let late = sections(&ask(&h, "www.example.com.", Rtype::A, "10.0.0.1").await);
    assert!(matches!(late[0][..], [(_, 189..=190)]), "{:?}", late[0]);
    assert!(
        late[1].is_empty() && late[2].is_empty(),
        "nothing but the answer outlives its TTL: {late:?}"
    );
}

/// Spawn a UDP mock upstream; returns its `udp://ip:port` label.
async fn spawn_mock<F>(f: F) -> String
where
    F: Fn(&Message<Vec<u8>>) -> Vec<u8> + Send + Sync + 'static,
{
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if let Some(msg) = crate::dns::parse(buf[..n].to_vec()) {
                let _ = sock.send_to(&f(&msg), peer).await;
            }
        }
    });
    format!("udp://{addr}")
}

fn parse_resp(bytes: &[u8]) -> Message<Vec<u8>> {
    crate::dns::parse(bytes.to_vec()).unwrap()
}

fn answer_count(bytes: &[u8]) -> usize {
    parse_resp(bytes)
        .answer()
        .unwrap()
        .limit_to::<AllRecordData<_, _>>()
        .count()
}

fn first_ttl(bytes: &[u8]) -> Option<u32> {
    parse_resp(bytes)
        .answer()
        .unwrap()
        .limit_to::<AllRecordData<_, _>>()
        .next()
        .and_then(|r| r.ok())
        .map(|r| r.ttl().as_secs())
}

/// A negative answer with an SOA in authority, which is what RFC 2308 §5
/// caps its cache lifetime by.
fn negative(q: &Message<Vec<u8>>, rcode: Rcode, soa_ttl: u32, minimum: u32) -> Vec<u8> {
    use domain::base::Serial;
    use domain::rdata::Soa;
    let name = q.sole_question().unwrap().qname().to_vec();
    let n = |s: &str| Name::<Vec<u8>>::from_str(s).unwrap();
    let mut b = MessageBuilder::new_vec()
        .start_answer(q, rcode)
        .unwrap()
        .authority();
    b.push((
        &name,
        Class::IN,
        Ttl::from_secs(soa_ttl),
        Soa::new(
            n("ns.example.com."),
            n("hostmaster.example.com."),
            Serial(1),
            Ttl::from_secs(7200),
            Ttl::from_secs(3600),
            Ttl::from_secs(1_209_600),
            Ttl::from_secs(minimum),
        ),
    ))
    .unwrap();
    b.finish()
}

fn cache_key(name: &str, qtype: Rtype) -> CacheKey {
    let mut lower = Name::<Vec<u8>>::from_str(name).unwrap().as_slice().to_vec();
    lower.make_ascii_lowercase();
    CacheKey::new(lower, qtype.to_int(), Class::IN.to_int())
}

/// Remaining lifetime of what a cache holds for this question.
fn cached_ttl(cache: &Cache, name: &str, qtype: Rtype) -> Option<u32> {
    cache.get(&cache_key(name, qtype)).map(|(_, ttl)| ttl)
}

/// What the next confirmation would cache for after this negative expires.
/// Advance to a new cycle before probing whether the answer already banked
/// a confirmation: "both upstreams said no" versus "the other one was
/// unreachable". Concurrent responses in one live cycle must not count as
/// further confirmations.
fn next_negative_ttl(cache: &Cache, name: &str, qtype: Rtype) -> u32 {
    let key = cache_key(name, qtype);
    let (_, ttl) = cache.get(&key).expect("negative entry cached");
    cache.age_entry(&key, Duration::from_secs(u64::from(ttl) + 1));
    let msg = Arc::new(CachedMsg {
        stored: std::time::Instant::now(),
        rcode: Rcode::NXDOMAIN,
        answers: vec![],
        authority: vec![],
        additional: vec![],
    });
    cache.store_negative(key, msg, 86_400, true)
}

/// An alias to `missing.example.`, which `rcode` is said of.
fn cname_negative_parts(rcode: Rcode, alias_ttl: u32, soa: Option<(u32, u32)>) -> Parts {
    let query = parse_resp(&client_query("alias.example.", Rtype::A));
    let mut parts = match soa {
        Some((ttl, minimum)) => {
            Parts::from_msg(&parse_resp(&negative(&query, rcode, ttl, minimum)))
        }
        None => Parts::empty(rcode),
    };
    parts.answers.push(cname_rec_with_ttl(
        "alias.example.",
        "missing.example.",
        alias_ttl,
    ));
    parts
}

#[test]
fn an_alias_to_nothing_respects_soa_and_alias_lifetimes() {
    let without_soa = |rcode| match rcode {
        // A negative without SOA stays at the 1s floor.
        Rcode::NXDOMAIN => 1,
        _ => crate::cache::NEG_TTL_FLOOR,
    };
    let rcodes = [Rcode::NXDOMAIN, Rcode::NOERROR];
    for (lite, rcode) in [false, true]
        .into_iter()
        .flat_map(|l| rcodes.map(|r| (l, r)))
    {
        for (alias_ttl, soa, expected) in [
            (300, Some((900, 5)), 5),
            (300, Some((5, 900)), 5),
            (7, Some((900, 900)), 7),
            (300, Some((900, 900)), crate::cache::NEG_TTL_FLOOR),
            (300, Some((0, 900)), 1),
            (0, Some((900, 900)), 1),
            (300, None, without_soa(rcode)),
        ] {
            for keep in [Keep::Briefly, Keep::Fully] {
                let mut h = mk(dead(), dead());
                h.lite = lite;
                let owned = info_for("alias.example.", Rtype::A);
                let info = owned.info();
                let mut parts = cname_negative_parts(rcode, alias_ttl, soa);
                if lite {
                    parts.apply_lite(&info);
                }
                store(&*h.main.cache, &info, parts, keep);
                let key = cache_key("alias.example.", Rtype::A);
                let (cached, ttl) = h.main.cache.get(&key).expect("negative cached");
                assert!(
                    (expected.saturating_sub(1).max(1)..=expected).contains(&ttl),
                    "lite={lite} {rcode} {keep:?} alias={alias_ttl} soa={soa:?}: expected about {expected}s, got {ttl}s"
                );
                assert_eq!(cached.rcode, rcode);
                assert_eq!(cached.answers.len(), 1, "keep the alias in the answer");
                assert_eq!(cached.answers[0].ttl().as_secs(), alias_ttl);

                let mut out = Vec::new();
                assert!(matches!(
                    h.process_fast(
                        &client_query("alias.example.", Rtype::A),
                        origin("127.0.0.1"),
                        true,
                        &mut out,
                    ),
                    FastOutcome::Reply(None)
                ));
                assert_eq!(parse_resp(&out).header().rcode(), rcode);
                assert!(first_ttl(&out).unwrap() <= expected);
                h.main
                    .cache
                    .age_entry(&key, Duration::from_secs(u64::from(expected)));
                assert!(h.main.cache.get(&key).is_none(), "not served past its cap");
            }
        }
    }
}

#[test]
fn bursts_of_an_alias_to_nothing_only_confirm_one_period() {
    for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR] {
        let h = mk(dead(), dead());
        let owned = info_for("alias.example.", Rtype::A);
        let key = cache_key("alias.example.", Rtype::A);
        for _ in 0..12 {
            store(
                &*h.fall.cache,
                &owned.info(),
                cname_negative_parts(rcode, 86_400, Some((86_400, 86_400))),
                Keep::Fully,
            );
            assert!(h.fall.cache.get(&key).unwrap().1 <= crate::cache::NEG_TTL_FLOOR);
        }
        assert_eq!(
            next_negative_ttl(&h.fall.cache, "alias.example.", Rtype::A),
            crate::cache::NEG_TTL_FLOOR * 2
        );
    }
}

/// To those who ask for the alias itself it is the answer.
#[test]
fn an_alias_lives_by_its_own_ttl_where_it_was_asked_for() {
    for qtype in [Rtype::CNAME, Rtype::ANY] {
        let h = mk(dead(), dead());
        let owned = info_for("alias.example.", qtype);
        let parts = cname_negative_parts(Rcode::NOERROR, 7200, Some((5, 5)));
        store(&*h.main.cache, &owned.info(), parts, Keep::Fully);
        let ttl = cached_ttl(&h.main.cache, "alias.example.", qtype).unwrap();
        assert!((7199..=7200).contains(&ttl), "{qtype}: {ttl}s");
    }
}

#[test]
fn empty_negative_without_soa_preserves_existing_section_lifetime() {
    for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR] {
        for authority in [false, true] {
            let h = mk(dead(), dead());
            let owned = info_for("alias.example.", Rtype::A);
            let mut parts = Parts::empty(rcode);
            let record = OwnedRecord::new(
                Name::from_str("example.").unwrap(),
                Class::IN,
                Ttl::from_secs(90),
                domain::rdata::Ns::new(Name::from_str("ns.example.").unwrap()).into(),
            );
            if authority {
                parts.authority.push(record);
            } else {
                parts.additional.push(record);
            }
            store(&*h.main.cache, &owned.info(), parts, Keep::Fully);
            let (cached, ttl) = h
                .main
                .cache
                .get(&cache_key("alias.example.", Rtype::A))
                .unwrap();
            assert_eq!(cached.rcode, rcode);
            assert!((89..=90).contains(&ttl), "existing lifetime was {ttl}s");
        }
    }
}

#[tokio::test]
async fn a_negative_the_fallback_could_not_confirm_is_held_only_briefly() {
    // The main DNS says so with a day-long SOA; the fallback, which would
    // normally get the last word, times out. Both kinds of "no" take their
    // own route through the fallback stage, so both are checked.
    for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR] {
        let main = spawn_mock(move |q| negative(q, rcode, 86_400, 86_400)).await;
        let mut h = mk(vec![main], dead());
        h.block_aaaa = false;
        let out = ask(&h, "gone.example.com.", Rtype::AAAA, "127.0.0.1").await;
        assert_eq!(parse_resp(&out).header().rcode(), rcode);

        let ttl = cached_ttl(&h.main.cache, "gone.example.com.", Rtype::AAAA).expect("cached");
        assert!(
            ttl <= crate::cache::NEG_TTL_FLOOR,
            "{rcode}: an unconfirmed negative must not stick for the SOA's lifetime ({ttl}s)"
        );
        assert_eq!(
            next_negative_ttl(&h.main.cache, "gone.example.com.", Rtype::AAAA),
            crate::cache::NEG_TTL_FLOOR,
            "{rcode}: it must not bank a confirmation the fallback never gave"
        );
    }
}

#[tokio::test]
async fn a_negative_both_upstreams_agree_on_starts_short_and_counts() {
    let main = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 86_400, 86_400)).await;
    let fall = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 86_400, 86_400)).await;
    let h = mk(vec![main], vec![fall]);
    let out = ask(&h, "gone.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);

    // The fallback answered, so its cache holds it — briefly at first.
    let ttl = cached_ttl(&h.fall.cache, "gone.example.com.", Rtype::A).expect("cached");
    assert!(
        ttl <= crate::cache::NEG_TTL_FLOOR,
        "the first negative must be short-lived (got {ttl}s)"
    );
    assert_eq!(
        next_negative_ttl(&h.fall.cache, "gone.example.com.", Rtype::A),
        crate::cache::NEG_TTL_FLOOR * 2,
        "a confirmed negative escalates when it comes back again"
    );
}

#[tokio::test]
async fn a_definite_main_answer_beats_a_fallback_that_only_errored() {
    for (main_rcode, fall_rcode) in [
        (Rcode::NOERROR, Rcode::SERVFAIL),
        (Rcode::NOERROR, Rcode::REFUSED),
        (Rcode::NXDOMAIN, Rcode::SERVFAIL),
        (Rcode::NXDOMAIN, Rcode::REFUSED),
    ] {
        let main = spawn_mock(move |q| negative(q, main_rcode, 900, 900)).await;
        let fall = spawn_mock(move |q| {
            MessageBuilder::new_vec()
                .start_answer(q, fall_rcode)
                .unwrap()
                .finish()
        })
        .await;
        let mut h = mk(vec![main], vec![fall]);
        h.block_aaaa = false;
        let out = ask(&h, "nodata.example.com.", Rtype::AAAA, "127.0.0.1").await;
        assert_eq!(
            parse_resp(&out).header().rcode(),
            main_rcode,
            "{main_rcode} from the main DNS must survive a {fall_rcode} fallback"
        );
        assert_eq!(answer_count(&out), 0);
        assert!(
            cached_ttl(&h.fall.cache, "nodata.example.com.", Rtype::AAAA).is_none(),
            "an error code is not an answer to cache"
        );
    }
}

#[tokio::test]
async fn a_fallback_error_is_still_served_when_the_main_dns_has_nothing() {
    let fall = spawn_mock(|q| {
        MessageBuilder::new_vec()
            .start_answer(q, Rcode::SERVFAIL)
            .unwrap()
            .finish()
    })
    .await;
    let h = mk(dead(), vec![fall]);
    let out = ask(&h, "broken.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
    // Served, but not remembered: the next client must get a fresh try
    // rather than the same failure out of the cache.
    assert!(
        cached_ttl(&h.fall.cache, "broken.example.com.", Rtype::A).is_none(),
        "an error code must not be cached"
    );
}

/// force_fall clients never consult the main DNS, so `fall_cache` is the
/// only cache they read: the negative policy has to reach it too.
#[tokio::test]
async fn a_fallback_only_client_gets_the_same_negative_policy() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 300)])).await;
    let fall = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 86_400, 86_400)).await;
    let mut h = mk(vec![main], vec![fall]);
    h.force("127.0.0.1");
    let out = ask(&h, "gone.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
    assert!(
        h.main.cache.is_empty(),
        "a forced route must not touch the main cache"
    );
    let ttl = cached_ttl(&h.fall.cache, "gone.example.com.", Rtype::A).expect("cached");
    assert!(
        ttl <= crate::cache::NEG_TTL_FLOOR,
        "a fallback-only client's negative must not stick for a day either (got {ttl}s)"
    );
    assert_eq!(
        next_negative_ttl(&h.fall.cache, "gone.example.com.", Rtype::A),
        crate::cache::NEG_TTL_FLOOR * 2,
        "and it escalates the same way when the name keeps coming back"
    );
}

/// A UDP mock that waits before answering with `ip`, and counts how many
/// queries it was asked.
async fn spawn_delayed_mock(delay: Duration, ip: [u8; 4]) -> (String, Arc<AtomicU32>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let sock = Arc::new(sock);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(msg) = crate::dns::parse(buf[..n].to_vec()) else {
                continue;
            };
            let sock = sock.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = sock
                    .send_to(&answer(&msg, Rcode::NOERROR, &[(ip, 300)]), peer)
                    .await;
            });
        }
    });
    (format!("udp://{addr}"), asked)
}

/// A UDP mock that never answers, but counts.
async fn spawn_silent_mock() -> (String, Arc<AtomicU32>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while sock.recv_from(&mut buf).await.is_ok() {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    });
    (format!("udp://{addr}"), asked)
}

fn first_addr(bytes: &[u8]) -> Option<[u8; 4]> {
    parse_resp(bytes)
        .answer()
        .unwrap()
        .limit_to::<AllRecordData<_, _>>()
        .next()
        .and_then(|r| r.ok())
        .and_then(|r| match r.data() {
            AllRecordData::A(a) => Some(a.addr().octets()),
            _ => None,
        })
}

/// The point of hedging: past the threshold the main query is not thrown
/// away, so an answer that arrives while the fallback is still in flight
/// is still the one the client gets.
#[tokio::test]
async fn a_slow_main_still_wins_when_it_beats_the_fallback() {
    let (main, _) = spawn_delayed_mock(Duration::from_millis(250), [1, 1, 1, 1]).await;
    let (fall, fall_asked) = spawn_delayed_mock(Duration::from_millis(600), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 100, 1500, 1200);

    let out = ask(&h, "slow.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(
        first_addr(&out),
        Some([1, 1, 1, 1]),
        "the main answered before the fallback and must win"
    );
    assert_eq!(
        fall_asked.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the fallback was started at the threshold"
    );
    // A main answer is a main answer: it belongs in the main cache, with
    // its own TTL, not in the failover one.
    assert_eq!(first_ttl(&out), Some(300));
    assert!(!h.main.cache.is_empty(), "cached as a main answer");
    assert!(h.fall.cache.is_empty(), "and not as a fallback answer");
}

#[tokio::test]
async fn the_fallback_wins_when_the_main_stays_silent() {
    let (main, _) = spawn_silent_mock().await;
    let (fall, _) = spawn_delayed_mock(Duration::from_millis(10), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 120, 1500, 1200);

    let started = std::time::Instant::now();
    let out = ask(&h, "silent.example.com.", Rtype::A, "127.0.0.1").await;
    let took = started.elapsed();
    assert_eq!(first_addr(&out), Some([2, 2, 2, 2]));
    // Failover answers reach the client with TTL=1 so it rechecks soon.
    assert_eq!(first_ttl(&out), Some(1));
    assert!(
        took < Duration::from_millis(600),
        "the client must not wait past the threshold plus the fallback's own time ({took:?})"
    );
}

/// Hedging must not add upstream load: a main that answers in time means
/// the fallback is never asked at all.
#[tokio::test]
async fn a_main_that_answers_in_time_never_reaches_the_fallback() {
    let (main, _) = spawn_delayed_mock(Duration::from_millis(10), [1, 1, 1, 1]).await;
    let (fall, fall_asked) = spawn_delayed_mock(Duration::from_millis(10), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 300, 1500, 1200);

    for _ in 0..3 {
        let out = ask(&h, "quick.example.com.", Rtype::A, "127.0.0.1").await;
        assert_eq!(first_addr(&out), Some([1, 1, 1, 1]));
    }
    assert_eq!(
        fall_asked.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "no fallback query may be sent while the main is answering in time"
    );
}

/// The hedge checks the fallback cache before putting a query on the wire,
/// and the fallback stage must not then ask a second time.
#[tokio::test]
async fn the_hedge_takes_the_fallback_cache_over_a_second_query() {
    let (main, _) = spawn_silent_mock().await;
    let (fall, fall_asked) = spawn_delayed_mock(Duration::from_millis(10), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 100, 1500, 1200);

    let out = ask(&h, "cached.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(first_addr(&out), Some([2, 2, 2, 2]));
    assert_eq!(fall_asked.load(std::sync::atomic::Ordering::Relaxed), 1);

    let out = ask(&h, "cached.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(first_addr(&out), Some([2, 2, 2, 2]));
    assert_eq!(
        fall_asked.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the cached fallback answer must be reused, not re-fetched"
    );
}

/// The breaker is what keeps a dead main DNS from costing every query the
/// threshold. Hedging must not blind it: the abandoned main queries still
/// run to their deadline and report back.
#[tokio::test]
async fn a_dead_main_still_trips_the_breaker() {
    let (main, _) = spawn_silent_mock().await;
    let (fall, _) = spawn_delayed_mock(Duration::from_millis(5), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 60, 250, 1200);

    for i in 0..6 {
        let out = ask(&h, &format!("dead{i}.example.com."), Rtype::A, "127.0.0.1").await;
        assert_eq!(first_addr(&out), Some([2, 2, 2, 2]));
    }
    // The queries the fallback outran are still running; they trip the
    // breaker when they hit the main's deadline.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        h.main.upstreams.breaker_is_open(),
        "a main that never answers must still be recognised as down"
    );
}

/// A UDP mock answering every query with an empty response of `rcode`.
async fn spawn_rcode_mock(rcode: Rcode) -> String {
    spawn_mock(move |q| {
        MessageBuilder::new_vec()
            .start_answer(q, rcode)
            .unwrap()
            .finish()
    })
    .await
}

/// A fallback that fails fast must not cost the client an answer the main
/// DNS is still on its way to giving: the race goes to the first real
/// answer, not the first reply.
#[tokio::test]
async fn a_fast_failing_fallback_does_not_beat_a_slow_main_answer() {
    for fall in [
        spawn_rcode_mock(Rcode::SERVFAIL).await,
        spawn_rcode_mock(Rcode::REFUSED).await,
        // Nothing listens there: the send is refused at once.
        "udp://127.0.0.1:1".to_string(),
    ] {
        let (main, _) = spawn_delayed_mock(Duration::from_millis(150), [1, 1, 1, 1]).await;
        let h = mk_timed(vec![main], vec![fall.clone()], 20, 1500, 1200);
        let out = ask(&h, "coldname.example.com.", Rtype::A, "127.0.0.1").await;
        assert_eq!(
            parse_resp(&out).header().rcode(),
            Rcode::NOERROR,
            "fallback {fall}: the main's late answer must be served"
        );
        assert_eq!(first_addr(&out), Some([1, 1, 1, 1]), "fallback {fall}");
        // It is a main answer like any other: own TTL, main cache.
        assert_eq!(first_ttl(&out), Some(300), "fallback {fall}");
        assert!(
            !h.main.cache.is_empty(),
            "fallback {fall}: cached as a main answer"
        );
    }
}

/// The wait for the main is bounded by the main's own deadline; when the
/// main never answers, the fallback's failure is what the client gets.
#[tokio::test]
async fn a_failing_fallback_waits_only_for_the_mains_deadline() {
    let (main, _) = spawn_silent_mock().await;
    let fall = spawn_rcode_mock(Rcode::SERVFAIL).await;
    let h = mk_timed(vec![main], vec![fall], 20, 300, 1200);
    let started = std::time::Instant::now();
    let out = ask(&h, "bothdown.example.com.", Rtype::A, "127.0.0.1").await;
    let took = started.elapsed();
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
    assert!(
        took >= Duration::from_millis(250),
        "the main still had time left when the fallback failed ({took:?})"
    );
    assert!(
        took < Duration::from_millis(900),
        "nothing may wait past the main's deadline ({took:?})"
    );
    assert!(h.fall.cache.is_empty(), "an error code is not cached");
}

/// A main that answers a definite negative after the fallback failed still
/// wins over that failure, under the same rule as when it answers first.
#[tokio::test]
async fn a_late_main_negative_beats_a_fallback_that_failed_first() {
    let main_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let main = format!("udp://{}", main_sock.local_addr().unwrap());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = main_sock.recv_from(&mut buf).await {
            let q = crate::dns::parse(buf[..n].to_vec()).unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = main_sock
                .send_to(&negative(&q, Rcode::NXDOMAIN, 900, 900), peer)
                .await;
        }
    });
    let fall_asked = Arc::new(AtomicU32::new(0));
    let seen = fall_asked.clone();
    let fall = spawn_mock(move |q| {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        MessageBuilder::new_vec()
            .start_answer(q, Rcode::SERVFAIL)
            .unwrap()
            .finish()
    })
    .await;
    let h = mk_timed(vec![main], vec![fall], 20, 1500, 1200);
    let out = ask(&h, "absent.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        fall_asked.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the failure the hedge already has is reused, not asked for again"
    );
}

/// The rule is only about failures: a fallback that does answer — NXDOMAIN
/// included — still ends the race at once.
#[tokio::test]
async fn a_fallback_that_answers_first_still_wins() {
    let fall_nx = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 900, 900)).await;
    let (fall_a, _) = spawn_delayed_mock(Duration::from_millis(1), [2, 2, 2, 2]).await;
    for (fall, rcode) in [(fall_a, Rcode::NOERROR), (fall_nx, Rcode::NXDOMAIN)] {
        let (main, _) = spawn_delayed_mock(Duration::from_millis(600), [1, 1, 1, 1]).await;
        let h = mk_timed(vec![main], vec![fall], 20, 1500, 1200);
        let started = std::time::Instant::now();
        let out = ask(&h, "race.example.com.", Rtype::A, "127.0.0.1").await;
        let took = started.elapsed();
        assert_eq!(parse_resp(&out).header().rcode(), rcode);
        assert!(
            took < Duration::from_millis(400),
            "a {rcode} fallback answer must not wait for the main ({took:?})"
        );
    }
}

/// The other half of that bargain: a main that is merely slower than the
/// threshold is alive, and must not be cut off.
#[tokio::test]
async fn a_slow_but_alive_main_never_trips_the_breaker() {
    let (main, _) = spawn_delayed_mock(Duration::from_millis(120), [1, 1, 1, 1]).await;
    let (fall, _) = spawn_delayed_mock(Duration::from_millis(500), [2, 2, 2, 2]).await;
    let h = mk_timed(vec![main], vec![fall], 60, 900, 1200);

    for i in 0..6 {
        let out = ask(&h, &format!("slow{i}.example.com."), Rtype::A, "127.0.0.1").await;
        assert_eq!(
            first_addr(&out),
            Some([1, 1, 1, 1]),
            "query {i}: the main answered, late but alive"
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !h.main.upstreams.breaker_is_open(),
        "being slower than the threshold is not a failure"
    );
}

// ---- static rewrites (no upstream) ----

#[tokio::test]
async fn aaaa_block_returns_empty_noerror() {
    let h = mk(dead(), dead());
    let out = ask(&h, "example.com.", Rtype::AAAA, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&out), 0);
}

#[tokio::test]
async fn svcb_blocked() {
    let h = mk(dead(), dead());
    let out = ask(&h, "example.com.", Rtype::SVCB, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&out), 0);
}

#[tokio::test]
async fn hosts_forward_hit() {
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert("host.lan.".to_string(), vec!["1.2.3.4".parse().unwrap()]);
    let resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);
    let mut h = mk(dead(), dead());
    h.resolver = resolver;
    let out = ask(&h, "host.lan.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&out), 1);
    assert_eq!(first_ttl(&out), Some(300));
}

/// A name whose entry holds both families answers each question with its
/// own family only, and echoes the question's name as the client wrote it
/// (some resolvers compare the echo case-sensitively as a spoofing check).
#[tokio::test]
async fn a_hosts_answer_carries_one_family_and_the_clients_own_name() {
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert(
        "both.lan.".to_string(),
        vec![
            "10.1.2.3".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "10.1.2.4".parse().unwrap(),
        ],
    );
    let mut h = mk(dead(), dead());
    h.block_aaaa = false;
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);

    for (qtype, want) in [(Rtype::A, 2), (Rtype::AAAA, 1)] {
        let out = ask(&h, "BoTh.LaN.", qtype, "127.0.0.1").await;
        assert_eq!(answer_count(&out), want, "{qtype}");
        let resp = parse_resp(&out);
        for rec in resp.answer().unwrap().limit_to::<AllRecordData<_, _>>() {
            let rec = rec.unwrap();
            assert_eq!(rec.rtype(), qtype, "answered with the other family");
            assert_eq!(
                rec.owner().to_name::<Vec<u8>>().as_slice(),
                Name::<Vec<u8>>::from_str("BoTh.LaN.").unwrap().as_slice(),
                "the owner must echo the question's own bytes"
            );
        }
    }
}

/// Several addresses for one name are handed out in varying order, which
/// is the only load balancing a hosts entry gets.
#[tokio::test]
async fn a_multi_address_hosts_answer_is_ordered_differently_over_time() {
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert(
        "many.lan.".to_string(),
        (0..4)
            .map(|i| IpAddr::V4(std::net::Ipv4Addr::new(10, 4, 0, i)))
            .collect(),
    );
    let mut h = mk(dead(), dead());
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);
    let mut seen = HashSet::new();
    for _ in 0..64 {
        let out = ask(&h, "many.lan.", Rtype::A, "127.0.0.1").await;
        assert_eq!(answer_count(&out), 4);
        let resp = parse_resp(&out);
        let order: Vec<u8> = resp
            .answer()
            .unwrap()
            .limit_to::<AllRecordData<_, _>>()
            .map(|r| match r.unwrap().data() {
                AllRecordData::A(a) => a.addr().octets()[3],
                other => panic!("unexpected record {other}"),
            })
            .collect();
        seen.insert(order);
    }
    assert!(seen.len() > 1, "every answer came back in the same order");
}

/// An entry too large for the inline writer still gets answered: the
/// record path picks it up, including the compression and truncation the
/// writer has no way to do.
#[tokio::test]
async fn a_hosts_entry_past_the_inline_writer_is_still_answered() {
    let ips: Vec<IpAddr> = (0..40)
        .map(|i| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, i)))
        .collect();
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert("wide.lan.".to_string(), ips);
    let mut h = mk(dead(), dead());
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);

    let tcp = h
        .process(
            client_query("wide.lan.", Rtype::A),
            "127.0.0.1".parse().unwrap(),
            false,
        )
        .await
        .expect("a response");
    assert_eq!(parse_resp(&tcp).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&tcp), 40);
    assert_eq!(first_ttl(&tcp), Some(LOCAL_TTL));

    // Over UDP the same answer overflows and comes back truncated.
    let udp = h
        .process(
            client_query("wide.lan.", Rtype::A),
            "127.0.0.1".parse().unwrap(),
            true,
        )
        .await
        .expect("a response");
    let resp = parse_resp(&udp);
    assert_eq!(resp.header().rcode(), Rcode::NOERROR);
    assert!(udp.len() <= usize::from(dns::MAX_UDP_RESPONSE));
    assert!(
        answer_count(&udp) > 0 && (answer_count(&udp) < 40) == resp.header().tc(),
        "a dropped record must set TC"
    );
}

#[tokio::test]
async fn bogus_priv_nxdomain() {
    let h = mk(dead(), dead());
    let out = ask(&h, "1.1.168.192.in-addr.arpa.", Rtype::PTR, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
}

// ---- message hygiene ----

#[tokio::test]
async fn qr_response_is_dropped() {
    let h = mk(dead(), dead());
    let mut q = client_query("example.com.", Rtype::A);
    q[2] |= 0x80; // QR=1: a response, not a query
    let out = h.process(q, "127.0.0.1".parse().unwrap(), true).await;
    assert!(out.is_none(), "a response must be dropped, not answered");
}

#[tokio::test]
async fn non_query_opcode_gets_notimp() {
    let h = mk(dead(), dead());
    let mut q = client_query("example.com.", Rtype::A);
    q[2] |= 0x28; // opcode 5 (UPDATE), RD preserved
    let out = h
        .process(q, "127.0.0.1".parse().unwrap(), true)
        .await
        .expect("a response");
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOTIMP);
    assert_eq!(answer_count(&out), 0);
}

#[tokio::test]
async fn formerr_echoes_edns() {
    // Two questions → FORMERR, but the client's OPT is still echoed
    // (RFC 6891 §7).
    let h = mk(dead(), dead());
    let mut b = MessageBuilder::new_vec();
    b.header_mut().set_rd(true);
    let mut q = b.question();
    q.push((Name::<Vec<u8>>::from_str("a.example.").unwrap(), Rtype::A))
        .unwrap();
    q.push((Name::<Vec<u8>>::from_str("b.example.").unwrap(), Rtype::A))
        .unwrap();
    let mut add = q.additional();
    add.opt(|opt| {
        opt.set_udp_payload_size(1232);
        Ok(())
    })
    .unwrap();
    let out = h
        .process(add.finish(), "127.0.0.1".parse().unwrap(), true)
        .await
        .expect("a response");
    let resp = parse_resp(&out);
    assert_eq!(resp.header().rcode(), Rcode::FORMERR);
    assert!(resp.opt().is_some(), "OPT echoed per RFC 6891");
}

// ---- routing / forwarding (mock upstreams) ----

#[tokio::test]
async fn forward_noerror_is_cached() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 60)])).await;
    let h = mk(vec![main], dead());
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1);
    assert_eq!(first_ttl(&out), Some(60));
    // The NOERROR+answer was stored.
    let key = CacheKey::new(
        b"\x07example\x03com\x00".to_vec(),
        Rtype::A.to_int(),
        Class::IN.to_int(),
    );
    assert!(h.main.cache.get(&key).is_some());
}

#[tokio::test]
async fn cache_hit_served_without_upstream() {
    // Pre-populate; upstreams are dead, so a response proves a cache read.
    let h = mk(dead(), dead());
    let key = CacheKey::new(
        b"\x07example\x03com\x00".to_vec(),
        Rtype::A.to_int(),
        Class::IN.to_int(),
    );
    h.main.cache.store(
        key,
        Arc::new(CachedMsg {
            stored: std::time::Instant::now(),
            rcode: Rcode::NOERROR,
            answers: vec![a_rec("example.com.", [9, 9, 9, 9], 200)],
            authority: vec![],
            additional: vec![],
        }),
        200,
    );
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1);
    // Cache read rewrites TTL to the remaining lifetime (<= stored).
    assert!(matches!(first_ttl(&out), Some(t) if (1..=200).contains(&t)));
}

#[tokio::test]
async fn force_fall_uses_the_fallback_cache_not_the_main_one() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 1, 1, 1], 60)])).await;
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let mut h = mk(vec![main], vec![fall]);
    h.force("127.0.0.1");
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    // Policy-routed clients keep the upstream TTL (only failover gets 1).
    assert_eq!(first_ttl(&out), Some(60));
    // The main cache stays clean: a fallback answer must never be visible
    // to main-preferring clients.
    assert!(h.main.cache.is_empty());
    // …but the answer is cached, in the fallback cache, with the upstream's
    // own TTL, so repeat queries from policy-routed clients are served
    // locally instead of hitting the fallback upstream every time.
    assert_eq!(h.fall.cache.len(), 1);
}

#[tokio::test]
async fn hook_down_fallback_ttl_stays_short() {
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let mut h = mk(dead(), vec![fall]);
    h.outage();
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    // Failover (hook-down) answers stay TTL=1 for fast switch-back.
    assert_eq!(first_ttl(&out), Some(1));
}

#[tokio::test]
async fn main_nodata_prefers_fallback_answer() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[])).await; // NODATA
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let h = mk(vec![main], vec![fall]);
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1);
    assert_eq!(first_ttl(&out), Some(1)); // served from fallback
}

/// A mock that counts the queries it answers.
async fn spawn_counting_mock<F>(f: F) -> (String, Arc<AtomicU32>)
where
    F: Fn(&Message<Vec<u8>>) -> Vec<u8> + Send + Sync + 'static,
{
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let up = spawn_mock(move |q| {
        seen.fetch_add(1, Ordering::Relaxed);
        f(q)
    })
    .await;
    (up, asked)
}

/// A name on the local network that only the main DNS knows, and only by
/// its IPv4 address. The public DNS behind it says there is no such name.
/// A client that is told so about AAAA may not use the A record either.
#[tokio::test]
async fn a_name_only_the_main_dns_knows_exists_for_every_type() {
    let (main, asked) = spawn_counting_mock(|q| {
        if q.sole_question().unwrap().qtype() == Rtype::A {
            answer(q, Rcode::NOERROR, &[([10, 0, 0, 5], 60)])
        } else {
            negative(q, Rcode::NOERROR, 3600, 3600)
        }
    })
    .await;
    let fall = spawn_mock(|q| negative(q, Rcode::NXDOMAIN, 3600, 3600)).await;
    let mut h = mk(vec![main], vec![fall]);
    h.block_aaaa = false;
    let a = ask(&h, "nas.lan.", Rtype::A, "10.0.0.9").await;
    assert_eq!(first_addr(&a), Some([10, 0, 0, 5]));
    for qtype in [Rtype::AAAA, Rtype::TXT, Rtype::SRV] {
        asked.store(0, Ordering::Relaxed);
        for _ in 0..3 {
            let out = ask(&h, "nas.lan.", qtype, "10.0.0.9").await;
            let rcode = parse_resp(&out).header().rcode();
            assert_eq!(rcode, Rcode::NOERROR, "{qtype}: the name exists");
            assert_eq!(answer_count(&out), 0);
        }
        assert_eq!(asked.load(Ordering::Relaxed), 1, "{qtype}: and is cached");
    }
}

/// Search domains, dead links and scanners ask for names that do not exist
/// all day long. Once both upstreams have said so, neither is asked again
/// until the answer expires, whichever cache the client reads.
#[tokio::test]
async fn a_name_both_upstreams_deny_is_asked_for_once() {
    for alias in [false, true] {
        let deny = move |q: &Message<Vec<u8>>| {
            if !alias {
                return negative(q, Rcode::NXDOMAIN, 3600, 3600);
            }
            // An alias of a name that does not exist.
            let mut b = MessageBuilder::new_vec()
                .start_answer(q, Rcode::NXDOMAIN)
                .unwrap();
            b.push(cname_rec("gone.example.com.", "target.example.net."))
                .unwrap();
            let whole = parse_resp(&negative(q, Rcode::NXDOMAIN, 3600, 3600));
            let mut b = b.authority();
            for soa in dns::authority_owned(&whole) {
                b.push(soa).unwrap();
            }
            b.finish()
        };
        let (main, main_asked) = spawn_counting_mock(deny).await;
        let (fall, fall_asked) = spawn_counting_mock(deny).await;
        let mut h = mk(vec![main], vec![fall]);
        h.force("10.0.0.7");
        for i in 0..10 {
            // One client in five is served by the fallback alone.
            let client = if i % 5 == 4 { "10.0.0.7" } else { "10.0.0.9" };
            let out = ask(&h, "gone.example.com.", Rtype::A, client).await;
            assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
        }
        let asked = [&main_asked, &fall_asked].map(|n| n.load(Ordering::Relaxed));
        assert_eq!(asked, [1, 1], "alias: {alias}");
    }
}

/// Failover is the point of having a fallback: what it finds is served
/// whatever the main DNS said, and the main is asked again next time.
#[tokio::test]
async fn records_from_the_fallback_beat_any_no_from_the_main() {
    for rcode in [Rcode::NXDOMAIN, Rcode::NOERROR, Rcode::REFUSED] {
        let (main, asked) = spawn_counting_mock(move |q| negative(q, rcode, 3600, 3600)).await;
        let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
        let h = mk(vec![main], vec![fall]);
        for _ in 0..3 {
            let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
            assert_eq!(first_addr(&out), Some([2, 2, 2, 2]), "main said {rcode}");
            assert_eq!(first_ttl(&out), Some(1));
        }
        assert_eq!(asked.load(Ordering::Relaxed), 3, "main said {rcode}");
    }
}

/// The cap is on main queries that outlive their client's. Queries still
/// being waited for must not use it up, or under load the breaker would
/// stop hearing how the abandoned ones ended.
#[tokio::test]
async fn queries_still_waited_for_take_no_room_from_the_abandoned_ones() {
    let (main, _) = spawn_delayed_mock(Duration::from_millis(300), [1, 1, 1, 1]).await;
    let h = Arc::new(mk_timed(vec![main], dead(), 2000, 3000, 3000));
    let mut clients = JoinSet::new();
    for i in 0..LINGERING * 2 {
        let h = h.clone();
        clients.spawn(async move {
            ask(&h, &format!("n{i}.example.com."), Rtype::A, "127.0.0.1").await
        });
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.lingering.available_permits(), LINGERING);
    while let Some(out) = clients.join_next().await {
        assert_eq!(first_addr(&out.unwrap()), Some([1, 1, 1, 1]));
    }
}

#[tokio::test]
async fn both_nodata_yields_nodata() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[])).await;
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[])).await;
    let h = mk(vec![main], vec![fall]);
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&out), 0);
}

#[tokio::test]
async fn trust_rcode_skips_fallback() {
    // Main NXDOMAIN is trusted; fallback (which would answer) must be ignored.
    let main = spawn_mock(|q| answer(q, Rcode::NXDOMAIN, &[])).await;
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let h = Rig::new(vec![main], vec![fall], [300, 1100, 800], |main| {
        main.trusted_rcodes.insert(u8::from(Rcode::NXDOMAIN));
    });
    let out = ask(&h, "nope.example.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::NXDOMAIN);
    assert_eq!(answer_count(&out), 0);
}

/// Trust in the main DNS's "no such AAAA" goes no further than AAAA.
#[tokio::test]
async fn a_trusted_empty_aaaa_skips_the_fallback() {
    let main = spawn_mock(|q| negative(q, Rcode::NOERROR, 3600, 3600)).await;
    let (fall, asked) =
        spawn_counting_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let mut h = Rig::new(vec![main], vec![fall], [300, 1100, 800], |main| {
        main.trusted_empty_aaaa = true;
    });
    h.block_aaaa = false;
    for _ in 0..2 {
        let out = ask(&h, "v4only.example.", Rtype::AAAA, "127.0.0.1").await;
        assert_eq!(parse_resp(&out).header().rcode(), Rcode::NOERROR);
        assert_eq!(answer_count(&out), 0);
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    assert!(cached_ttl(&h.main.cache, "v4only.example.", Rtype::AAAA).is_some());
    ask(&h, "v4only.example.", Rtype::A, "127.0.0.1").await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "other types go on");
}

/// Both groups' "no" is good for the clients of either.
#[tokio::test]
async fn a_no_from_the_fallback_is_kept_for_its_own_clients() {
    let (main, main_asked) = spawn_counting_mock(|q| negative(q, Rcode::NOERROR, 60, 60)).await;
    let (fall, fall_asked) = spawn_counting_mock(|q| negative(q, Rcode::NOERROR, 60, 60)).await;
    let mut h = mk(vec![main], vec![fall]);
    h.force("10.0.0.7");
    for client in ["10.0.0.9", "10.0.0.7", "10.0.0.9"] {
        ask(&h, "nodata.example.", Rtype::A, client).await;
    }
    let asked = [&main_asked, &fall_asked].map(|n| n.load(Ordering::Relaxed));
    assert_eq!(asked, [1, 1]);
}

/// A failure is only kept for the retries it sets off, although it may come
/// with records that would live longer.
#[tokio::test]
async fn an_error_code_is_not_kept_for_as_long_as_its_records() {
    let main = spawn_mock(|q| negative(q, Rcode::SERVFAIL, 3600, 3600)).await;
    let h = mk(vec![main], dead());
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(parse_resp(&out).header().rcode(), Rcode::SERVFAIL);
    let ttl = cached_ttl(&h.main.cache, "example.com.", Rtype::A);
    assert_eq!(ttl, Some(1));
}

/// The main DNS may say "no" while the fallback is being asked alongside. It
/// is under way with exactly what is needed next.
#[tokio::test]
async fn a_fallback_query_under_way_is_waited_for_not_repeated() {
    let (asked, seen) = (Arc::new(AtomicU32::new(0)), Duration::from_millis(250));
    let main = udp_mock(Duration::from_millis(150), |q, _| {
        Some(negative(&parse_resp(q), Rcode::NXDOMAIN, 60, 60))
    })
    .await;
    let counted = asked.clone();
    let fall = udp_mock(seen, move |q, _| {
        counted.fetch_add(1, Ordering::Relaxed);
        Some(answer(
            &parse_resp(q),
            Rcode::NOERROR,
            &[([2, 2, 2, 2], 60)],
        ))
    })
    .await;
    let h = mk_timed(vec![main], vec![fall], 50, 2000, 2000);
    let started = std::time::Instant::now();
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    let took = started.elapsed();
    assert_eq!(first_addr(&out), Some([2, 2, 2, 2]));
    assert_eq!(asked.load(Ordering::Relaxed), 1);
    assert!(took < Duration::from_millis(380), "started over: {took:?}");
}

// ---- routes of more than two groups ----

/// A handler asking `groups` one after the other, each given `alone_ms` to
/// itself and a second altogether.
fn chain<const N: usize>(groups: [&str; N], alone_ms: u64) -> (Handler, [Arc<Group>; N]) {
    let groups = groups.map(|url| {
        let mut one = group(vec![url.to_string()], Duration::from_secs(1), "cache");
        one.alone_for = Duration::from_millis(alone_ms);
        Arc::new(one)
    });
    let steps: Vec<Step> = groups
        .iter()
        .map(|g| step(g, "test", crate::pplog::ROUTE_LOCAL, false))
        .collect();
    (handler(steps), groups)
}

async fn put(h: &Handler, name: &str) -> Vec<u8> {
    h.process(client_query(name, Rtype::A), [127, 0, 0, 1].into(), true)
        .await
        .expect("a response")
}

#[tokio::test]
async fn every_group_of_a_route_gets_its_turn() {
    let (no, no_asked) = spawn_counting_mock(|q| negative(q, Rcode::NXDOMAIN, 60, 60)).await;
    let (fails, fails_asked) = spawn_counting_mock(|q| answer(q, Rcode::SERVFAIL, &[])).await;
    let (has, has_asked) =
        spawn_counting_mock(|q| answer(q, Rcode::NOERROR, &[([3, 3, 3, 3], 60)])).await;
    let (h, [first, second, third]) = chain([&no, &fails, &has], 500);
    let out = put(&h, "example.com.").await;
    assert_eq!(first_addr(&out), Some([3, 3, 3, 3]));
    // Nothing here stands in for another group, so the TTL is the record's.
    assert_eq!(first_ttl(&out), Some(60));
    // The third group's records are kept, where the way there leads past the
    // others the next time as well.
    assert!(first.cache.is_empty() && second.cache.is_empty());
    assert_eq!(third.cache.len(), 1);
    third.cache.age_entry(
        &cache_key("example.com.", Rtype::A),
        Duration::from_secs(20),
    );
    let out = put(&h, "example.com.").await;
    assert_eq!(first_addr(&out), Some([3, 3, 3, 3]));
    let left = first_ttl(&out).unwrap();
    assert!((39..=40).contains(&left), "{left}s left of the entry");
    let asked = [&no_asked, &fails_asked, &has_asked].map(|n| n.load(Ordering::Relaxed));
    assert_eq!(asked, [2, 2, 1]);
}

/// Each group has its time to itself, and none is given up on for it.
#[tokio::test]
async fn slow_groups_are_joined_one_by_one() {
    let (slow, _) = spawn_delayed_mock(Duration::from_millis(700), [1, 1, 1, 1]).await;
    let (silent, _) = spawn_silent_mock().await;
    let (fast, _) = spawn_delayed_mock(Duration::ZERO, [3, 3, 3, 3]).await;
    let started = std::time::Instant::now();
    let (h, _) = chain([&slow, &silent, &fast], 150);
    assert_eq!(first_addr(&put(&h, "a.example.").await), Some([3, 3, 3, 3]));
    let took = started.elapsed();
    assert!(
        (Duration::from_millis(280)..Duration::from_millis(500)).contains(&took),
        "{took:?}"
    );
    // With nothing better further on, the first one is waited for.
    let (h, _) = chain([&slow, &silent, "udp://127.0.0.1:1"], 100);
    assert_eq!(first_addr(&put(&h, "b.example.").await), Some([1, 1, 1, 1]));
}

// ---- pure logic ----

#[test]
fn rcode_label_maps() {
    assert_eq!(rcode_label(Rcode::NOERROR, false), "NOERROR");
    assert_eq!(rcode_label(Rcode::NOERROR, true), "NODATA");
    assert_eq!(rcode_label(Rcode::NXDOMAIN, false), "NXDOMAIN");
}

#[test]
fn cname_chain_followed() {
    let answers = vec![
        cname_rec("www.example.com.", "cdn.example.net."),
        cname_rec("cdn.example.net.", "edge.example.org."),
        a_rec("edge.example.org.", [5, 6, 7, 8], 60),
    ];
    let (end, _) = resolve_cname_chain(&answers, b"\x03www\x07example\x03com\x00");
    assert_eq!(end, b"\x04edge\x07example\x03org\x00".to_vec());
}

#[test]
fn cname_chain_cycle_terminates() {
    let answers = vec![
        cname_rec("a.example.", "b.example."),
        cname_rec("b.example.", "a.example."),
    ];
    // Hop count is bounded by the link count (2): a → b → a, then stop.
    let (end, _) = resolve_cname_chain(&answers, b"\x01a\x07example\x00");
    assert_eq!(end, b"\x01a\x07example\x00".to_vec());
}

fn info_for(name: &str, qtype: Rtype) -> OwnedQueryInfo {
    let req = Message::from_octets(client_query(name, qtype)).unwrap();
    let mut scratch = QueryScratch::new();
    dns::extract_query(&req, &mut scratch).unwrap().detach()
}

#[test]
fn lite_collapses_cname_chain() {
    let mut parts = Parts {
        rcode: Rcode::NOERROR,
        answers: vec![
            cname_rec("www.example.com.", "edge.example.org."),
            a_rec("edge.example.org.", [5, 6, 7, 8], 60),
        ],
        authority: vec![],
        additional: vec![],
    };
    let owned = info_for("www.example.com.", Rtype::A);
    parts.apply_lite(&owned.info());
    assert_eq!(parts.answers.len(), 1);
    let r = &parts.answers[0];
    assert_eq!(r.rtype(), Rtype::A);
    // Owner rewritten back to the original qname.
    assert!(name_eq_lower(r.owner(), b"\x03www\x07example\x03com\x00"));
}

#[test]
fn lite_collapsed_ttls_respect_every_link_and_each_terminal_record() {
    let owned = info_for("WWW.Example.COM.", Rtype::A);
    // Each case has two terminal A records, deliberately unordered links,
    // mixed-case names, and an unrelated zero-TTL alias. Only links reached
    // from the question may limit either synthesized answer's lifetime.
    for (case, first, middle, terminal, expected) in [
        ("short terminal", 300, 450, 60, [60, 300]),
        ("short first alias", 7, 450, 60, [7, 7]),
        ("short middle alias", 300, 11, 60, [11, 11]),
        ("zero alias", 0, 450, 60, [0, 0]),
        ("zero terminal", 300, 450, 0, [0, 300]),
    ] {
        let mut parts = Parts {
            rcode: Rcode::NOERROR,
            answers: vec![
                cname_rec_with_ttl("unrelated.example.", "elsewhere.example.", 0),
                a_rec("EDGE.Example.ORG.", [5, 6, 7, 8], terminal),
                cname_rec_with_ttl("CDN.Example.NET.", "edge.example.org.", middle),
                cname_rec_with_ttl("www.example.com.", "cdn.example.net.", first),
                // Preserve the existing first-record-wins duplicate policy.
                cname_rec_with_ttl("www.example.com.", "unused.example.", 0),
                a_rec("edge.example.org.", [5, 6, 7, 9], 600),
            ],
            authority: vec![],
            additional: vec![],
        };
        parts.apply_lite(&owned.info());
        assert_eq!(
            parts.answers,
            vec![
                a_rec("WWW.Example.COM.", [5, 6, 7, 8], expected[0]),
                a_rec("WWW.Example.COM.", [5, 6, 7, 9], expected[1]),
            ],
            "{case}"
        );
        // DNS record equality deliberately ignores the TTL.
        let ttls: Vec<_> = parts.answers.iter().map(|r| r.ttl().as_secs()).collect();
        assert_eq!(ttls, expected, "{case}");
        assert_eq!(parts.min_ttl(), expected[0], "cache lifetime: {case}");
    }
}

#[test]
fn lite_cname_query_preserves_each_alias_ttl() {
    let owned = info_for("www.example.com.", Rtype::CNAME);
    let aliases = vec![
        cname_rec_with_ttl("www.example.com.", "cdn.example.net.", 7),
        cname_rec_with_ttl("cdn.example.net.", "edge.example.org.", 300),
    ];
    let mut parts = Parts {
        rcode: Rcode::NOERROR,
        answers: aliases.clone(),
        authority: vec![],
        additional: vec![a_rec("edge.example.org.", [5, 6, 7, 8], 60)],
    };
    parts
        .answers
        .push(a_rec("edge.example.org.", [5, 6, 7, 8], 60));
    parts.apply_lite(&owned.info());
    assert_eq!(parts.answers, aliases);
    let ttls: Vec<_> = parts.answers.iter().map(|r| r.ttl().as_secs()).collect();
    assert_eq!(ttls, [7, 300]);
    assert!(parts.additional.is_empty());
}

#[test]
fn lite_keeps_all_when_chain_unresolvable() {
    // Final A missing → chain can't validate → no filtering (compat).
    let mut parts = Parts {
        rcode: Rcode::NOERROR,
        answers: vec![cname_rec_with_ttl(
            "www.example.com.",
            "edge.example.org.",
            7,
        )],
        authority: vec![a_rec("authority.example.", [1, 2, 3, 4], 40)],
        additional: vec![a_rec("additional.example.", [1, 2, 3, 5], 50)],
    };
    let owned = info_for("www.example.com.", Rtype::A);
    parts.apply_lite(&owned.info());
    assert_eq!(parts.answers.len(), 1);
    assert_eq!(parts.answers[0].rtype(), Rtype::CNAME);
    assert_eq!(parts.answers[0].ttl().as_secs(), 7);
    assert_eq!(parts.authority.len(), 1);
    assert_eq!(parts.additional.len(), 1);
}

// ---- local authority for hosts-defined names ----

/// A name defined in `[hosts]`/hosts_file is authoritative for both A and
/// AAAA. An IPv4-only entry — what every ad-blocking list looks like — must
/// answer AAAA locally, or the block leaks over IPv6.
#[tokio::test]
async fn hosts_entry_is_authoritative_for_aaaa() {
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert(
        "ads.example.com.".to_string(),
        vec!["0.0.0.0".parse().unwrap()],
    );
    let hit = Arc::new(AtomicBool::new(false));
    let flag = hit.clone();
    // The mock would happily answer; reaching it at all is the failure.
    let main = spawn_mock(move |q| {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 60)])
    })
    .await;
    let mut h = mk(vec![main], dead());
    h.block_aaaa = false;
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);

    let a = ask(&h, "ads.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&a), 1, "A comes from hosts");
    assert_eq!(first_ttl(&a), Some(300));

    let aaaa = ask(&h, "ads.example.com.", Rtype::AAAA, "127.0.0.1").await;
    assert_eq!(parse_resp(&aaaa).header().rcode(), Rcode::NOERROR);
    assert_eq!(answer_count(&aaaa), 0, "AAAA is a local NODATA");
    assert!(
        !hit.load(std::sync::atomic::Ordering::Relaxed),
        "a hosts-defined name must never reach the upstream"
    );

    // Matching is case-insensitive (the key owns the lower-cased name).
    let mixed = ask(&h, "ADS.Example.COM.", Rtype::AAAA, "127.0.0.1").await;
    assert_eq!(answer_count(&mixed), 0);
    assert!(
        !hit.load(std::sync::atomic::Ordering::Relaxed),
        "case must not change local-authority matching"
    );

    // The local NODATA is not cached: hosts answers are always live.
    assert!(h.main.cache.is_empty());
}

/// The authority is scoped to names the resolver actually knows: anything
/// else must still be forwarded.
#[tokio::test]
async fn name_absent_from_hosts_still_forwards() {
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert(
        "ads.example.com.".to_string(),
        vec!["0.0.0.0".parse().unwrap()],
    );
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 60)])).await;
    let mut h = mk(vec![main], dead());
    h.block_aaaa = false;
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);

    let out = ask(&h, "other.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1);
    assert_eq!(first_ttl(&out), Some(60), "answer came from the upstream");
}

/// The CNAME-chain walk in `apply_lite` matches lower-cased wire names, so
/// it must be handed the lower-cased query name (which now lives in the
/// cache key). A mixed-case query is the case that catches getting this
/// wrong: the chain would silently fail to resolve and the final record
/// would keep the chain-end owner instead of the queried name.
#[tokio::test]
async fn lite_collapses_cname_chain_for_mixed_case_query() {
    let main = spawn_mock(|q| {
        let name = q.sole_question().unwrap().qname().to_vec();
        let target = Name::<Vec<u8>>::from_str("edge.example.org.").unwrap();
        let mut b = MessageBuilder::new_vec()
            .start_answer(q, Rcode::NOERROR)
            .unwrap();
        b.push((
            &name,
            Class::IN,
            Ttl::from_secs(7),
            Cname::new(target.clone()),
        ))
        .unwrap();
        b.push((
            &target,
            Class::IN,
            Ttl::from_secs(60),
            A::from_octets(5, 6, 7, 8),
        ))
        .unwrap();
        b.finish()
    })
    .await;
    let h = mk(vec![main], dead()); // mk() enables lite
    let out = ask(&h, "WWW.Example.COM.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1, "lite keeps only the qtype record");
    assert_eq!(first_ttl(&out), Some(7), "wire TTL respects the alias");
    let key = CacheKey::new(
        b"\x03www\x07example\x03com\x00".to_vec(),
        u16::from(Rtype::A),
        u16::from(Class::IN),
    );
    let (cached, _) = h.main.cache.get(&key).expect("collapsed answer cached");
    assert_eq!(cached.answers[0].ttl().as_secs(), 7);
    let msg = parse_resp(&out);
    let rec = msg
        .answer()
        .unwrap()
        .limit_to::<AllRecordData<_, _>>()
        .next()
        .unwrap()
        .unwrap();
    let owner = rec.owner().to_string().to_ascii_lowercase();
    assert_eq!(
        owner.trim_end_matches('.'),
        "www.example.com",
        "chain end must be rewritten back to the queried name"
    );
}

/// Which group an answer is from makes no difference to what lite mode leaves
/// of it.
#[tokio::test]
async fn lite_reduces_a_fallback_answer_as_well() {
    let fall = spawn_mock(|q| {
        let mut b = MessageBuilder::new_vec()
            .start_answer(q, Rcode::NOERROR)
            .unwrap();
        b.push(cname_rec("www.example.com.", "edge.example.org."))
            .unwrap();
        b.push(a_rec("edge.example.org.", [5, 6, 7, 8], 60))
            .unwrap();
        b.finish()
    })
    .await;
    let mut h = mk(dead(), vec![fall]);
    h.force("10.0.0.7");
    for client in ["10.0.0.7", "10.0.0.9"] {
        let out = ask(&h, "www.example.com.", Rtype::A, client).await;
        assert_eq!(answer_count(&out), 1, "{client}");
        assert_eq!(first_addr(&out), Some([5, 6, 7, 8]), "{client}");
    }
}

// ---- telemetry ----

/// Takes in what a handler reports.
struct Reports {
    server: tokio::net::UdpSocket,
    peer: Peer,
}

impl Reports {
    async fn new() -> (Reports, Arc<Reporter>) {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = Arc::new(Peer::new(
            &server.local_addr().unwrap().to_string(),
            [9; 16],
        ));
        let reports = Reports {
            server,
            peer: peer.other_end(),
        };
        (reports, Reporter::new(peer, 1, 0))
    }

    /// The next one: where an answer came from, and what it was.
    async fn next(&self) -> (u8, u8) {
        let (mut buf, mut plain) = ([0u8; 1500], Vec::new());
        let recv = self.server.recv_from(&mut buf);
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), recv)
            .await
            .expect("an entry")
            .unwrap();
        let mut frames = self.peer.open(&buf[..n], &mut plain).unwrap();
        let (_, entry) = frames.next().unwrap();
        // After the time, the flags, an IPv4 client and the type.
        (entry[12], entry[11])
    }
}

/// Every group a query was put to has an entry, in the order of the route, so
/// that whoever reads them sees what each made of the same question.
#[tokio::test]
async fn each_group_asked_is_reported_in_turn() {
    let (reports, reporter) = Reports::new().await;
    let main = spawn_mock(|q| match q.sole_question().unwrap().qname().to_string() {
        name if name == "gone.example" => negative(q, Rcode::NXDOMAIN, 60, 60),
        _ => answer(q, Rcode::NOERROR, &[([1, 1, 1, 1], 60)]),
    });
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)]));
    let (main, fall) = (main.await, fall.await);

    let no_error = u8::from(Rcode::NOERROR);
    let no_name = u8::from(Rcode::NXDOMAIN);
    let mut h = mk(vec![main], vec![fall.clone()]);
    h.force("10.0.0.7");
    h.pplog = Some(reporter);
    for (name, client) in [
        ("here.example.", "10.0.0.9"),
        ("here.example.", "10.0.0.9"),
        ("gone.example.", "10.0.0.9"),
        ("here.example.", "10.0.0.7"),
    ] {
        ask(&h, name, Rtype::A, client).await;
    }
    let mut outage = mk(dead(), vec![fall]);
    outage.pplog = h.pplog.clone();
    ask(&outage, "other.example.", Rtype::A, "10.0.0.9").await;

    for want in [
        (ROUTE_LOCAL, no_error),
        (ROUTE_CACHE, no_error),
        (ROUTE_LOCAL, no_name),
        (ROUTE_FALL, no_error),
        (ROUTE_FORCE_FALL, no_error),
        (ROUTE_LOCAL, RCODE_TIMEOUT),
        (ROUTE_FALL, no_error),
    ] {
        assert_eq!(reports.next().await, want);
    }
}

// ---- fallback cache / failover behaviour ----

fn answer_ip(bytes: &[u8]) -> [u8; 4] {
    let msg = parse_resp(bytes);
    let rec = msg
        .answer()
        .unwrap()
        .limit_to::<AllRecordData<_, _>>()
        .next()
        .expect("an answer")
        .expect("a parsable answer");
    match rec.data() {
        AllRecordData::A(a) => a.addr().octets(),
        _ => panic!("expected an A record"),
    }
}

/// While the hook says the main DNS is down, repeat queries are served from
/// the fallback cache instead of hammering the fallback upstream — but the
/// client still sees TTL=1 so it re-asks and lands back on the main DNS as
/// soon as the hook clears.
#[tokio::test]
async fn hook_down_serves_repeat_queries_from_the_fallback_cache() {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = hits.clone();
    let fall = spawn_mock(move |q| {
        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])
    })
    .await;
    let mut h = mk(dead(), vec![fall]);
    h.outage();

    let a = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    let b = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the second query must come from the fallback cache"
    );
    assert_eq!(first_ttl(&a), Some(1), "failover answers stay TTL=1");
    assert_eq!(first_ttl(&b), Some(1), "including the cached one");
    assert!(
        h.main.cache.is_empty(),
        "main cache untouched during an outage"
    );

    // The entry itself keeps the upstream's TTL — that split is the point.
    let key = CacheKey::new(
        b"\x07example\x03com\x00".to_vec(),
        Rtype::A.to_int(),
        Class::IN.to_int(),
    );
    let (_, ttl_left) = h
        .fall
        .cache
        .get(&key)
        .expect("stored in the fallback cache");
    assert!(
        ttl_left > 1,
        "cache holds the upstream TTL ({ttl_left}), not the client's 1"
    );
}

/// The two caches are partitioned by which upstream produced the answer, so
/// a policy-routed client and a main-preferring client asking the same name
/// must keep getting their own upstream's answer.
#[tokio::test]
async fn main_and_fallback_caches_do_not_cross_contaminate() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 1, 1, 1], 60)])).await;
    let fall = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])).await;
    let mut h = mk(vec![main], vec![fall]);
    h.force("127.0.0.2");

    // Policy-routed client primes the fallback cache…
    assert_eq!(
        answer_ip(&ask(&h, "example.com.", Rtype::A, "127.0.0.2").await),
        [2, 2, 2, 2]
    );
    // …a main-preferring client still gets the main DNS's answer…
    assert_eq!(
        answer_ip(&ask(&h, "example.com.", Rtype::A, "127.0.0.1").await),
        [1, 1, 1, 1]
    );
    // …and the main answer never leaks back to the policy-routed client.
    assert_eq!(
        answer_ip(&ask(&h, "example.com.", Rtype::A, "127.0.0.2").await),
        [2, 2, 2, 2]
    );
    assert_eq!(h.main.cache.len(), 1);
    assert_eq!(h.fall.cache.len(), 1);
}

/// Every upstream hop draws its own transaction ID (RFC 5452 §9). Sampled
/// over several queries so a chance 1-in-65536 collision cannot fail the
/// run, while a shared ID — which makes *every* pair identical — does.
#[tokio::test]
async fn each_upstream_hop_draws_its_own_transaction_id() {
    let ids: Arc<std::sync::Mutex<Vec<(bool, u16)>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let i1 = ids.clone();
    let main = spawn_mock(move |q| {
        i1.lock().unwrap().push((true, q.header().id()));
        answer(q, Rcode::SERVFAIL, &[])
    })
    .await;
    let i2 = ids.clone();
    let fall = spawn_mock(move |q| {
        i2.lock().unwrap().push((false, q.header().id()));
        answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])
    })
    .await;
    let h = mk(vec![main], vec![fall]);

    const ROUNDS: usize = 5;
    for i in 0..ROUNDS {
        let name = format!("q{i}.example.com.");
        let _ = ask(&h, &name, Rtype::A, "127.0.0.1").await;
    }
    let seen = ids.lock().unwrap().clone();
    assert_eq!(seen.len(), ROUNDS * 2, "both hops ran every round");
    let main_ids: Vec<u16> = seen.iter().filter(|(m, _)| *m).map(|(_, id)| *id).collect();
    let fall_ids: Vec<u16> = seen
        .iter()
        .filter(|(m, _)| !*m)
        .map(|(_, id)| *id)
        .collect();
    let shared = main_ids
        .iter()
        .zip(&fall_ids)
        .filter(|(a, b)| a == b)
        .count();
    assert!(
        shared <= 1,
        "hops reused the same id in {shared}/{ROUNDS} rounds: {main_ids:?} vs {fall_ids:?}"
    );
}

/// With no hook configured — the default — a dead main DNS must not turn
/// every client retry into a fallback-upstream query. The fallback stage
/// reads the fallback cache first.
#[tokio::test]
async fn fallback_stage_reads_the_fallback_cache() {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = hits.clone();
    let fall = spawn_mock(move |q| {
        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        answer(q, Rcode::NOERROR, &[([2, 2, 2, 2], 60)])
    })
    .await;
    let h = mk(dead(), vec![fall]); // main unreachable, no hook
    for i in 0..3 {
        let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
        assert_eq!(answer_count(&out), 1, "round {i}");
        assert_eq!(first_ttl(&out), Some(1), "failover answers stay TTL=1");
    }
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the fallback upstream must be asked once, not once per retry"
    );
}

/// An answer served *from* the fallback cache must not be written back:
/// the stored records carry their original TTLs, so re-storing would reset
/// the entry's expiry and a name queried every second would never age out.
#[tokio::test]
async fn serving_from_the_fallback_cache_does_not_extend_the_entry() {
    let h = mk(dead(), dead()); // both dead: only a cache hit can answer
    let key = CacheKey::new(
        b"\x07example\x03com\x00".to_vec(),
        Rtype::A.to_int(),
        Class::IN.to_int(),
    );
    // Records carry a long TTL, but this entry only has 2s of life left.
    h.fall.cache.store(
        key.clone(),
        Arc::new(CachedMsg {
            stored: std::time::Instant::now(),
            rcode: Rcode::NOERROR,
            answers: vec![a_rec("example.com.", [2, 2, 2, 2], 300)],
            authority: vec![],
            additional: vec![],
        }),
        2,
    );
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1, "served from the fallback cache");
    assert_eq!(first_ttl(&out), Some(1), "failover answers stay TTL=1");
    let (_, ttl_left) = h.fall.cache.get(&key).expect("entry survives");
    assert!(
        ttl_left <= 2,
        "expiry must not be pushed out by a cache-served answer (ttl_left={ttl_left})"
    );
}

/// RFC 8482: an ANY query is answered with a synthesised HINFO and never
/// forwarded.
///
/// Checked under both `lite` settings: the answer is produced in the static
/// rewrite stage, before any route decision or upstream query, so the two
/// must be indistinguishable.
#[tokio::test]
async fn any_queries_get_the_rfc8482_hinfo_whatever_lite_says() {
    for lite in [true, false] {
        let hit = Arc::new(AtomicBool::new(false));
        let flag = hit.clone();
        let main = spawn_mock(move |q| {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
            answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 60)])
        })
        .await;
        let mut h = mk(vec![main], dead());
        h.lite = lite;
        let out = ask(&h, "example.com.", Rtype::ANY, "127.0.0.1").await;

        let msg = parse_resp(&out);
        assert_eq!(msg.header().rcode(), Rcode::NOERROR, "lite={lite}");
        assert!(
            !hit.load(std::sync::atomic::Ordering::Relaxed),
            "ANY must not reach the upstream (lite={lite})"
        );
        let rec = msg
            .answer()
            .unwrap()
            .limit_to::<AllRecordData<_, _>>()
            .next()
            .expect("one answer")
            .expect("parses");
        assert_eq!(rec.rtype(), Rtype::HINFO, "lite={lite}");
        assert_eq!(rec.ttl().as_secs(), ANY_HINFO_TTL);
        match rec.data() {
            AllRecordData::Hinfo(hi) => {
                assert_eq!(hi.cpu().as_slice(), b"RFC8482");
                assert!(hi.os().as_slice().is_empty());
            }
            other => panic!("expected HINFO, got {other:?}"),
        }
        // Synthesised, so nothing goes into either cache.
        assert!(
            h.main.cache.is_empty() && h.fall.cache.is_empty(),
            "lite={lite}"
        );
    }
}

/// The ANY handling must not touch any other qtype.
#[tokio::test]
async fn non_any_queries_still_forward() {
    let main = spawn_mock(|q| answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 60)])).await;
    let h = mk(vec![main], dead());
    let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&out), 1);
    assert_eq!(first_ttl(&out), Some(60));
}

// ---- hot-path resource use ----

fn client_query_with_edns(name: &str, qtype: Rtype) -> Vec<u8> {
    let mut b = MessageBuilder::new_vec();
    b.header_mut().set_rd(true);
    let mut q = b.question();
    q.push((Name::<Vec<u8>>::from_str(name).unwrap(), qtype))
        .unwrap();
    let mut add = q.additional();
    add.opt(|opt| {
        opt.set_udp_payload_size(1232);
        Ok(())
    })
    .unwrap();
    add.finish()
}

/// A query carrying an OPT of EDNS `version`, optionally behind another
/// additional record so the OPT is not where the fast reader looks.
fn query_with_edns_version(name: &str, qtype: Rtype, version: u8, opt_second: bool) -> Vec<u8> {
    let mut b = MessageBuilder::new_vec();
    b.header_mut().set_rd(true);
    b.header_mut().set_id(0x5a5a);
    let mut q = b.question();
    q.push((Name::<Vec<u8>>::from_str(name).unwrap(), qtype))
        .unwrap();
    let mut add = q.additional();
    if opt_second {
        add.push((
            Name::<Vec<u8>>::from_str("pad.example.").unwrap(),
            Class::IN,
            Ttl::from_secs(1),
            A::from_octets(10, 0, 0, 1),
        ))
        .unwrap();
    }
    add.opt(|opt| {
        opt.set_udp_payload_size(1232);
        opt.set_version(version);
        Ok(())
    })
    .unwrap();
    add.finish()
}

fn assert_badvers(out: &[u8], name: &str, qtype: Rtype, what: &str) {
    let m = parse_resp(out);
    assert_eq!(m.header().id(), 0x5a5a, "{what}");
    assert!(m.header().qr(), "{what}");
    assert_eq!(
        m.opt_rcode(),
        domain::base::iana::OptRcode::BADVERS,
        "{what}: the extended rcode must be BADVERS"
    );
    let opt = m.opt().expect("an OPT");
    assert_eq!(
        opt.version(),
        0,
        "{what}: the OPT names the version we speak"
    );
    assert_eq!(m.header_counts().ancount(), 0, "{what}: no answers");
    assert_eq!(m.header_counts().nscount(), 0, "{what}");
    let q = m.sole_question().expect("the question is echoed");
    assert_eq!(q.qname().to_string(), name.trim_end_matches('.'), "{what}");
    assert_eq!(q.qtype(), qtype, "{what}");
}

/// RFC 6891 §6.1.3: a responder that does not implement the requested
/// EDNS version answers BADVERS — on every path, before any local
/// rewrite, cache or upstream gets a say.
#[tokio::test]
async fn an_unsupported_edns_version_gets_badvers_on_every_path() {
    let asked = Arc::new(AtomicU32::new(0));
    let seen = asked.clone();
    let main = spawn_mock(move |q| {
        seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        answer(q, Rcode::NOERROR, &[([1, 2, 3, 4], 300)])
    })
    .await;
    let mut h = mk(vec![main], dead());
    let mut hosts = HashMap::new();
    hosts.insert(
        "printer.lan.".to_string(),
        vec!["10.0.0.9".parse().unwrap()],
    );
    h.resolver = PtrResolver::new(
        vec![],
        vec![],
        AutoDetect {
            lease: false,
            hosts: false,
        },
        &hosts,
    )
    .map(Arc::new);
    // A cached name: version 0 fills the cache first.
    let warm = ask(&h, "cached.example.com.", Rtype::A, "127.0.0.1").await;
    assert_eq!(answer_count(&warm), 1);
    let before = asked.load(std::sync::atomic::Ordering::Relaxed);

    let cases = [
        ("blocked.example.com.", Rtype::AAAA, "blocked AAAA"),
        ("any.example.com.", Rtype::ANY, "ANY"),
        ("printer.lan.", Rtype::A, "hosts"),
        ("1.168.192.in-addr.arpa.", Rtype::PTR, "bogus-priv PTR"),
        ("cached.example.com.", Rtype::A, "cache hit"),
        ("fresh.example.com.", Rtype::A, "would forward"),
    ];
    for (name, qtype, what) in cases {
        for udp in [true, false] {
            for opt_second in [false, true] {
                let q = query_with_edns_version(name, qtype, 1, opt_second);
                let out = h
                    .process(q, "127.0.0.1".parse().unwrap(), udp)
                    .await
                    .expect("an answer");
                let what = format!("{what} udp={udp} opt_second={opt_second}");
                assert_badvers(&out, name, qtype, &what);
            }
        }
    }
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::Relaxed),
        before,
        "a BADVERS query must not reach an upstream"
    );

    // Version 0 is unaffected.
    let q = query_with_edns_version("fresh.example.com.", Rtype::A, 0, false);
    let out = h
        .process(q, "127.0.0.1".parse().unwrap(), true)
        .await
        .unwrap();
    let m = parse_resp(&out);
    assert_eq!(m.opt_rcode(), domain::base::iana::OptRcode::NOERROR);
    assert_eq!(answer_count(&out), 1);
}

/// The paths answered inline in the UDP receive loop must not touch the
/// heap: with one reply buffer kept by the loop, every allocation there is
/// one more trip through the process-wide allocator for every datagram,
/// on every core.
#[test]
fn answered_inline_queries_do_not_allocate() {
    let mut h = mk(dead(), dead());
    let mut statics: HashMap<String, Vec<IpAddr>> = HashMap::new();
    statics.insert(
        "blocked.ads.example.".to_string(),
        vec!["0.0.0.0".parse().unwrap(), "10.1.2.3".parse().unwrap()],
    );
    statics.insert(
        "six.ads.example.".to_string(),
        vec!["2001:db8::1".parse().unwrap()],
    );
    h.resolver = PtrResolver::new(vec![], vec![], AutoDetect::none(), &statics).map(Arc::new);
    let store = |name: &str, answers: usize| {
        let mut lower = Name::<Vec<u8>>::from_str(name).unwrap().as_slice().to_vec();
        lower.make_ascii_lowercase();
        h.main.cache.store(
            CacheKey::new(lower, Rtype::A.to_int(), Class::IN.to_int()),
            Arc::new(CachedMsg {
                stored: std::time::Instant::now(),
                rcode: Rcode::NOERROR,
                answers: (0..answers)
                    .map(|i| a_rec(name, [10, 0, 0, i as u8], 300))
                    .collect(),
                authority: vec![],
                additional: vec![],
            }),
            300,
        );
    };
    store("one.example.com.", 1);
    store("many.example.com.", 6);

    let mut notimp = client_query("one.example.com.", Rtype::A);
    notimp[2] |= 0x28; // opcode 5 (UPDATE)
    let cases: [(&str, Vec<u8>); 12] = [
        ("cache hit", client_query("one.example.com.", Rtype::A)),
        (
            "cache hit, mixed case, EDNS",
            client_query_with_edns("ONE.Example.com.", Rtype::A),
        ),
        (
            "cache hit, shuffled answers",
            client_query("many.example.com.", Rtype::A),
        ),
        (
            "AAAA block",
            client_query_with_edns("blocked.example.com.", Rtype::AAAA),
        ),
        (
            "SVCB block",
            client_query("blocked.example.com.", Rtype::SVCB),
        ),
        (
            "HTTPS block",
            client_query_with_edns("blocked.example.com.", Rtype::HTTPS),
        ),
        (
            "bogus-priv v4",
            client_query("5.1.168.192.in-addr.arpa.", Rtype::PTR),
        ),
        (
            "bogus-priv v6",
            client_query(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
                Rtype::PTR,
            ),
        ),
        ("NOTIMP", notimp),
        ("hosts hit", client_query("blocked.ads.example.", Rtype::A)),
        (
            "hosts hit, several addresses, EDNS",
            client_query_with_edns("Blocked.Ads.Example.", Rtype::A),
        ),
        (
            "hosts hit, AAAA",
            client_query_with_edns("six.ads.example.", Rtype::AAAA),
        ),
    ];

    let client = origin("192.168.1.20");
    let mut out = Vec::with_capacity(usize::from(dns::MAX_UDP_RESPONSE));
    // The counter itself must work, or every check below passes vacuously.
    let before = alloc_count::allocations();
    drop(std::hint::black_box(Vec::<u8>::with_capacity(16)));
    assert!(
        alloc_count::allocations() > before,
        "allocation counter is dead"
    );

    for (label, query) in &cases {
        // First pass settles anything initialized lazily on first use.
        assert!(
            matches!(
                h.process_fast(query, client, true, &mut out),
                FastOutcome::Reply(None)
            ),
            "{label}: expected an inline reply"
        );
        let before = alloc_count::allocations();
        for _ in 0..16 {
            let outcome = h.process_fast(query, client, true, &mut out);
            assert!(matches!(outcome, FastOutcome::Reply(None)), "{label}");
        }
        assert_eq!(
            alloc_count::allocations(),
            before,
            "{label}: the inline path allocated"
        );
        assert!(parse_resp(&out).header().qr(), "{label}: a real response");
    }
}

/// A cached entry can live for a day, so it must not keep the spare
/// capacity its record vectors picked up while being built and filtered —
/// in particular the additional section an upstream OPT leaves behind
/// empty, which every EDNS-speaking upstream produces.
#[tokio::test]
async fn cached_entries_hold_no_spare_capacity() {
    let main = spawn_mock(|q| {
        let mut b = MessageBuilder::new_vec()
            .start_answer(q, Rcode::NOERROR)
            .unwrap();
        let name = q.sole_question().unwrap().qname().to_vec();
        b.push((
            &name,
            Class::IN,
            Ttl::from_secs(60),
            A::from_octets(1, 2, 3, 4),
        ))
        .unwrap();
        let mut add = b.additional();
        add.opt(|opt| {
            opt.set_udp_payload_size(1232);
            Ok(())
        })
        .unwrap();
        add.finish()
    })
    .await;
    for lite in [true, false] {
        let mut h = mk(vec![main.clone()], dead());
        h.lite = lite;
        let out = ask(&h, "example.com.", Rtype::A, "127.0.0.1").await;
        assert_eq!(answer_count(&out), 1);
        let key = CacheKey::new(
            b"\x07example\x03com\x00".to_vec(),
            Rtype::A.to_int(),
            Class::IN.to_int(),
        );
        let (entry, _) = h.main.cache.get(&key).expect("cached");
        assert_eq!(entry.answers.len(), 1, "lite={lite}");
        assert!(entry.additional.is_empty(), "lite={lite}");
        for (section, records) in [
            ("answer", &entry.answers),
            ("authority", &entry.authority),
            ("additional", &entry.additional),
        ] {
            assert_eq!(
                records.capacity(),
                records.len(),
                "lite={lite}: {section} section keeps spare capacity"
            );
        }
    }
}

/// A burst of clients asking one cold name costs the main DNS a single
/// exchange, and each client still gets a reply to its own query: its own
/// ID and its own spelling of the question.
#[tokio::test]
async fn a_burst_for_one_cold_name_reaches_the_main_dns_once() {
    let (main, main_asked) = spawn_delayed_mock(Duration::from_millis(150), [1, 1, 1, 1]).await;
    let (fall, fall_asked) = spawn_delayed_mock(Duration::ZERO, [2, 2, 2, 2]).await;
    let h = Arc::new(mk_timed(vec![main], vec![fall], 1000, 2000, 1000));
    let spellings = [
        "burst.example.com.",
        "BURST.example.com.",
        "Burst.Example.Com.",
    ];
    let mut tasks = Vec::new();
    for i in 0..24u16 {
        let mut req = client_query(spellings[usize::from(i) % 3], Rtype::A);
        req[0..2].copy_from_slice(&(0x4000 + i).to_be_bytes());
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            let out = h
                .process(req.clone(), "127.0.0.1".parse().unwrap(), true)
                .await
                .expect("a response");
            (req, out)
        }));
    }
    for t in tasks {
        let (req, out) = t.await.unwrap();
        assert_eq!(out[0..2], req[0..2], "the client's own ID");
        assert_eq!(
            out[12..req.len()],
            req[12..],
            "the client's own question, as it spelled it"
        );
        assert_eq!(first_addr(&out), Some([1, 1, 1, 1]));
    }
    assert_eq!(main_asked.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(fall_asked.load(std::sync::atomic::Ordering::Relaxed), 0);
}

/// Sharing never crosses between the main DNS and the fallback: a forced
/// client asking for a name the main DNS is still resolving for someone
/// else gets the fallback's answer, at the fallback's speed.
#[tokio::test]
async fn a_forced_client_never_joins_a_main_exchange() {
    let (main, main_asked) = spawn_delayed_mock(Duration::from_millis(300), [1, 1, 1, 1]).await;
    let (fall, fall_asked) = spawn_delayed_mock(Duration::ZERO, [2, 2, 2, 2]).await;
    let mut h = mk_timed(vec![main], vec![fall], 1000, 2000, 1000);
    h.force("127.0.0.2");
    let h = Arc::new(h);
    let normal = {
        let h = h.clone();
        tokio::spawn(async move { ask(&h, "split.example.com.", Rtype::A, "127.0.0.1").await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let started = std::time::Instant::now();
    let forced = ask(&h, "split.example.com.", Rtype::A, "127.0.0.2").await;
    assert_eq!(first_addr(&forced), Some([2, 2, 2, 2]));
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "the forced client waited on the main DNS ({:?})",
        started.elapsed()
    );
    assert_eq!(first_addr(&normal.await.unwrap()), Some([1, 1, 1, 1]));
    assert_eq!(main_asked.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(fall_asked.load(std::sync::atomic::Ordering::Relaxed), 1);
}

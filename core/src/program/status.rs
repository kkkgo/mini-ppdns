// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! How things are going, for the log.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::Groups;
use crate::cache::{CacheStats, Store};
use crate::log;
use crate::server::Intake;
use crate::upstream::Counts;

/// How often the caches are swept.
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// Least spacing between warnings that there was no room for a query.
const OVERLOAD_GAP: Duration = Duration::from_secs(60);

/// Log what the groups and the front ends of a configuration have done since
/// it was taken up. Caches it took over from the one before count on.
pub fn report<C: Store>(groups: &Groups<C>, intake: &Intake<C>) {
    for (name, group) in groups {
        log::info(&format!("{name}: {}", exchanges(&group.upstreams.counts)));
        log::info(&format!("{name} cache: {}", lookups(&group.cache.stats())));
    }
    log::info(&format!(
        "no room for: {} udp queries, {} tcp connections",
        log::hl_value(intake.dropped.get()),
        log::hl_value(intake.turned_away.get())
    ));
}

fn exchanges(c: &Counts) -> String {
    format!(
        "exchanges {} failed {} shared {}, breaker tripped {} refused {}",
        log::hl_value(c.asked.get()),
        log::hl_value(c.failed.get()),
        log::hl_value(c.joined.get()),
        log::hl_value(c.tripped.get()),
        log::hl_value(c.refused.get())
    )
}

fn lookups(c: &CacheStats) -> String {
    // In parts of a thousand; `u64`, because the product may not fit a word.
    let all = c.hits as u64 + c.misses as u64;
    let share = (c.hits as u64 * 1000).checked_div(all).unwrap_or(0);
    format!(
        "hits {} misses {} ({}.{}%), entries {} / {} {}, evicted {}",
        log::hl_value(c.hits),
        log::hl_value(c.misses),
        share / 10,
        share % 10,
        log::hl_value(c.entries),
        log::hl_value(c.bytes / 1024),
        log::hl_unit("KB"),
        log::hl_value(c.evicted)
    )
}

/// Drop the expired entries of the groups' caches, until `stopped`. They are
/// never served, so this only returns their memory: without it, dead entries
/// stay until the capacity evicts them. On the same round, say if there was no
/// room for queries.
pub async fn keep_house<C: Store>(
    groups: Groups<C>,
    intake: Arc<Intake<C>>,
    mut stopped: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(SWEEP_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut overload = Overload::default();
    loop {
        tokio::select! {
            _ = stopped.wait_for(|stop| *stop) => return,
            _ = tick.tick() => {}
        }
        for (_, group) in &groups {
            group.cache.sweep();
        }
        if let Some(news) = overload.news(&intake, Instant::now()) {
            log::warn(&news);
        }
    }
}

/// Notices when queries found no room. The clients cannot tell that from a slow
/// network, so the log has to say it.
#[derive(Default)]
struct Overload {
    dropped: usize,
    turned_away: usize,
    warned: Option<Instant>,
}

impl Overload {
    /// What to warn of `now`, if there is anything new and the last warning is
    /// a while ago.
    fn news<C: Store>(&mut self, intake: &Intake<C>, now: Instant) -> Option<String> {
        let recent = |at| now.duration_since(at) < OVERLOAD_GAP;
        if self.warned.is_some_and(recent) {
            return None;
        }
        let dropped = intake.dropped.get().wrapping_sub(self.dropped);
        let turned_away = intake.turned_away.get().wrapping_sub(self.turned_away);
        if dropped == 0 && turned_away == 0 {
            return None;
        }
        self.dropped = intake.dropped.get();
        self.turned_away = intake.turned_away.get();
        self.warned = Some(now);
        Some(format!(
            "too much at once: {dropped} udp queries and {turned_away} tcp connections were dropped"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{Cache, CacheKey, CachedMsg};
    use crate::handler::testing::{group, handler};
    use crate::server::Limits;
    use domain::base::iana::Rcode;

    /// Front ends with nothing behind them.
    fn intake() -> Arc<Intake> {
        let one = Limits {
            udp: 1,
            tcp: 1,
            tcp_conns: 1,
        };
        Intake::new(Arc::new(handler::<Cache>([])), one)
    }

    #[tokio::test]
    async fn every_cache_is_swept() {
        let groups: Groups<Cache> = ["a", "b"]
            .map(|name| (name, Arc::new(group(vec![], Duration::ZERO, name))))
            .into();
        for (_, group) in &groups {
            let name = b"\x01a\x00".to_vec();
            let hash = crate::util::hash(&name);
            let key = CacheKey::with_hash(name, 1, 1, hash);
            let empty = CachedMsg::new(Rcode::NOERROR, vec![], vec![], vec![]);
            group.cache.store(key, Arc::new(empty), 1);
        }
        // A stored TTL is at least a second.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (stop, stopped) = watch::channel(false);
        let house = tokio::spawn(keep_house(groups.clone(), intake(), stopped));
        let empty = || groups.iter().all(|(_, g)| g.cache.stats().entries == 0);
        for _ in 0..100 {
            if empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(empty(), "an expired entry was kept");
        stop.send_replace(true);
        house.await.unwrap();
    }

    #[test]
    fn a_shortage_is_reported_once_in_a_while_and_in_full() {
        let intake = intake();
        let start = Instant::now();
        let mut overload = Overload::default();
        assert_eq!(overload.news(&intake, start), None);
        intake.dropped.add_one();
        let first = overload.news(&intake, start).expect("something to say");
        assert!(first.contains("1 udp queries and 0 tcp"), "{first}");
        // What comes in the meantime is not lost, only told later.
        for _ in 0..3 {
            intake.dropped.add_one();
        }
        intake.turned_away.add_one();
        assert_eq!(overload.news(&intake, start + OVERLOAD_GAP / 2), None);
        let second = overload.news(&intake, start + OVERLOAD_GAP).unwrap();
        assert!(second.contains("3 udp queries and 1 tcp"), "{second}");
        assert_eq!(overload.news(&intake, start + OVERLOAD_GAP * 3), None);
    }

    #[test]
    fn the_hit_rate_survives_an_unused_cache_and_large_counts() {
        let stats = |hits, misses| CacheStats {
            entries: 0,
            bytes: 0,
            hits,
            misses,
            evicted: 0,
        };
        assert!(lookups(&stats(0, 0)).contains("(0.0%)"));
        assert!(lookups(&stats(2, 1)).contains("(66.6%)"));
        let many = u32::MAX as usize;
        assert!(lookups(&stats(many, many)).contains("(50.0%)"));
    }
}

// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What was found out about a name a while ago, where a yes is all there is to
//! say.

use std::time::{Duration, Instant};

use crate::sync::Mutex;

/// The places a hash can be in. All of them are looked at each time.
const WAYS: usize = 8;

/// How long [`Recent::postpone`] puts a hash off, in seconds.
const GRACE: u32 = 10;

/// Hashes noted a while ago, as many as there is room for: a new one takes the
/// place of the one that has been there the longest. It is not a list to rely
/// on, since two hashes can be alike, though that takes billions of them.
pub struct Recent {
    start: Instant,
    /// Seconds until a hash is an old one.
    life: u32,
    sets: Box<[Mutex<[Slot; WAYS]>]>,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    /// The half of the hash that does not say which set it is in.
    tag: u32,
    /// The second it is getting old, or 0 if there is nothing here.
    until: u32,
}

/// How long ago a hash was noted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    Lately,
    /// So long ago that it is time to look into the matter again.
    LongAgo,
}

impl Recent {
    /// Room for about `room` hashes, each good for `life`.
    pub fn new(room: usize, life: Duration) -> Recent {
        let sets = room.div_ceil(WAYS).next_power_of_two();
        Recent {
            start: Instant::now(),
            life: u32::try_from(life.as_secs()).unwrap_or(u32::MAX).max(1),
            sets: (0..sets).map(|_| Mutex::default()).collect(),
        }
    }

    /// The second it is, the first being 1.
    fn now(&self) -> u32 {
        u32::try_from(self.start.elapsed().as_secs()).map_or(u32::MAX, |s| s.saturating_add(1))
    }

    /// What `change` makes of the places for `hash`, given its tag.
    fn with<T>(&self, hash: u64, change: impl FnOnce(&mut [Slot; WAYS], u32) -> T) -> T {
        let set = hash as usize & (self.sets.len() - 1);
        change(&mut self.sets[set].lock(), (hash >> 32) as u32)
    }

    pub fn look(&self, hash: u64) -> Option<Noted> {
        let until = self.with(hash, |set, tag| find(set, tag).map(|slot| slot.until))?;
        Some(if self.now() < until {
            Noted::Lately
        } else {
            Noted::LongAgo
        })
    }

    pub fn note(&self, hash: u64) {
        let until = self.now().saturating_add(self.life);
        self.with(hash, |set, tag| {
            let slot = match find(set, tag) {
                Some(slot) => Some(slot),
                None => set.iter_mut().min_by_key(|slot| slot.until),
            };
            if let Some(slot) = slot {
                *slot = Slot { tag, until };
            }
        });
    }

    /// Have an old `hash` pass for a new one for a moment, in which the matter
    /// can be looked into without everybody else setting out to do so as well.
    pub fn postpone(&self, hash: u64) {
        let until = self.now().saturating_add(GRACE);
        self.with(hash, |set, tag| {
            if let Some(slot) = find(set, tag) {
                slot.until = slot.until.max(until);
            }
        });
    }

    pub fn forget(&self, hash: u64) {
        self.with(hash, |set, tag| {
            if let Some(slot) = find(set, tag) {
                *slot = Slot::default();
            }
        });
    }

    /// Make every hash noted so far an old one.
    #[cfg(test)]
    pub(crate) fn grow_old(&mut self) {
        self.start -= Duration::from_secs(u64::from(self.life));
    }
}

fn find(set: &mut [Slot; WAYS], tag: u32) -> Option<&mut Slot> {
    set.iter_mut()
        .find(|slot| slot.tag == tag && slot.until != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_new_then_old_and_can_be_put_off_or_forgotten() {
        let mut recent = Recent::new(100, Duration::from_secs(60));
        let (this, other) = (7 << 32 | 3, 8 << 32 | 3);
        assert_eq!(recent.look(this), None);
        recent.postpone(this);
        recent.forget(this);
        assert_eq!(recent.look(this), None, "nothing comes of nothing");

        recent.note(this);
        assert_eq!(recent.look(this), Some(Noted::Lately));
        assert_eq!(recent.look(other), None, "same set, different hash");

        recent.grow_old();
        assert_eq!(recent.look(this), Some(Noted::LongAgo));
        assert_eq!(recent.look(this), Some(Noted::LongAgo), "looking is free");
        recent.postpone(this);
        assert_eq!(recent.look(this), Some(Noted::Lately));
        recent.start -= Duration::from_secs(u64::from(GRACE));
        assert_eq!(recent.look(this), Some(Noted::LongAgo));

        recent.note(this);
        recent.postpone(this);
        recent.start -= Duration::from_secs(u64::from(GRACE));
        assert_eq!(recent.look(this), Some(Noted::Lately), "never cut short");
        recent.forget(this);
        assert_eq!(recent.look(this), None);
    }

    /// A tag of zero and an empty place must not be taken for one another.
    #[test]
    fn a_hash_of_zeros_is_a_hash() {
        let recent = Recent::new(1, Duration::ZERO);
        assert_eq!(recent.look(0), None);
        recent.note(0);
        assert_eq!(recent.look(0), Some(Noted::Lately));
    }

    #[test]
    fn a_full_set_gives_up_what_is_oldest() {
        let mut recent = Recent::new(WAYS, Duration::from_secs(60));
        assert_eq!(recent.sets.len(), 1);
        let hash = |i: usize| (i as u64 + 1) << 32;
        for i in 0..WAYS {
            recent.note(hash(i));
            recent.start -= Duration::from_secs(1);
        }
        // Noting one again renews it, in the place it has.
        recent.note(hash(0));
        recent.note(hash(WAYS));
        for i in 0..=WAYS {
            let expected = (i != 1).then_some(Noted::Lately);
            assert_eq!(recent.look(hash(i)), expected, "{i}");
        }
    }

    #[test]
    fn it_has_the_room_it_was_asked_for() {
        for (room, sets) in [(0, 1), (1, 1), (8, 1), (9, 2), (17, 4), (4096, 512)] {
            assert_eq!(Recent::new(room, Duration::MAX).sets.len(), sets, "{room}");
        }
    }
}

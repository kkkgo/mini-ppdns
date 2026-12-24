// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! One exchange for all the queries that ask the same thing at once.

use std::sync::{Arc, OnceLock};

use hashbrown::HashTable;
use tokio::sync::Notify;
use tokio::time::{timeout_at, Instant};

use crate::dns::question_end;
use crate::sync::Mutex;
use crate::util::hash;

/// Room for the [`key_of`] any query the handler builds: a name of the full
/// 255 bytes, the header, type and class, and an OPT record. A longer query
/// simply goes out on its own.
pub(super) const KEY_MAX: usize = 320;

/// What identifies a query for sharing an exchange, written into `buf`:
/// every byte except the transaction ID, with the question name lower-cased,
/// since names compare case-insensitively (the cache's keys do the same).
/// `None` for a query whose question cannot be walked or that does not fit;
/// such a query goes out on its own.
pub(super) fn key_of<'b>(query: &[u8], buf: &'b mut [u8; KEY_MAX]) -> Option<&'b [u8]> {
    let end = question_end(query)?;
    let key = buf.get_mut(..query.len() - 2)?;
    key.copy_from_slice(&query[2..]);
    // The name spans query[12..end - 4]. Its length bytes are all below 64,
    // under b'A', so lower-casing the whole span leaves them intact.
    key[10..end - 6].make_ascii_lowercase();
    Some(key)
}

/// One exchange in flight, as the queries waiting on it see it.
pub(super) struct Flight<T> {
    /// Inline: a flight then costs one allocation.
    key: [u8; KEY_MAX],
    key_len: u16,
    /// Set once, when the flight ends: what it landed, or `None` when its
    /// leader was cancelled first. Left unset when nobody joined.
    outcome: OnceLock<Option<T>>,
    /// Woken once `outcome` is set.
    ended: Notify,
}

impl<T> Flight<T> {
    fn new(key: &[u8]) -> Self {
        let mut inline = [0u8; KEY_MAX];
        inline[..key.len()].copy_from_slice(key);
        Flight {
            key: inline,
            key_len: key.len() as u16,
            outcome: OnceLock::new(),
            ended: Notify::new(),
        }
    }

    fn key(&self) -> &[u8] {
        &self.key[..usize::from(self.key_len)]
    }

    /// Wait for the flight to end, until `deadline`.
    pub async fn end(&self, deadline: Instant) -> End<'_, T> {
        // Registered before the outcome is read, so an outcome set in between
        // still wakes this wait.
        let ended = self.ended.notified();
        tokio::pin!(ended);
        ended.as_mut().enable();
        if self.outcome.get().is_none() && timeout_at(deadline, ended).await.is_err() {
            return End::TooLate;
        }
        match self.outcome.get() {
            Some(Some(landed)) => End::Landed(landed),
            _ => End::Abandoned,
        }
    }
}

/// How a flight ended for a query that joined it.
pub(super) enum End<'a, T> {
    /// With this.
    Landed(&'a T),
    /// With nothing: the query leading it was cancelled.
    Abandoned,
    /// Not by the deadline.
    TooLate,
}

/// Exchanges in flight on one forwarder, keyed by [`key_of`] under
/// [`util::hash`](hash) (seeded, so no client can pick names that collide).
///
/// Each entry belongs to the query leading that exchange, which removes it
/// — by identity, so never another flight's — when the exchange ends.
/// Entries thus live exactly as long as their exchanges, which caps the
/// table at the queries the front ends let in flight.
pub(super) struct Flights<T>(pub(super) Mutex<HashTable<Arc<Flight<T>>>>);

impl<T> Default for Flights<T> {
    fn default() -> Self {
        Flights(Mutex::new(HashTable::new()))
    }
}

/// Which exchange a query rides: one it leads, or one already in flight.
pub(super) enum Role<'a, T: Clone> {
    Lead(Leading<'a, T>),
    Follow(Arc<Flight<T>>),
}

impl<T: Clone> Flights<T> {
    /// The flight for `key`: the one under way, or else a new one for the
    /// caller to lead.
    pub fn board(&self, key: &[u8]) -> Role<'_, T> {
        let hash_of = hash(key);
        let mut table = self.0.lock();
        match table.find_entry(hash_of, |f| f.key() == key) {
            Ok(entry) if entry.get().outcome.get().is_none() => Role::Follow(entry.get().clone()),
            found => {
                // A flight that has ended but is still listed can land nothing
                // more; this query takes its place.
                if let Ok(ended) = found {
                    ended.remove();
                }
                let flight = Arc::new(Flight::new(key));
                table.insert_unique(hash_of, flight.clone(), |f| hash(f.key()));
                Role::Lead(Leading {
                    flights: self,
                    flight,
                    hash: hash_of,
                    landed: false,
                })
            }
        }
    }
}

/// The exchange one query leads. Dropped before [`Leading::land`] — the
/// leading query was cancelled — it withdraws the flight and tells the
/// queries waiting on it, which then ask again themselves.
pub(super) struct Leading<'a, T: Clone> {
    flights: &'a Flights<T>,
    flight: Arc<Flight<T>>,
    hash: u64,
    landed: bool,
}

impl<T: Clone> Leading<'_, T> {
    fn withdraw(&self) {
        let mut table = self.flights.0.lock();
        if let Ok(entry) = table.find_entry(self.hash, |f| Arc::ptr_eq(f, &self.flight)) {
            entry.remove();
        }
    }

    fn end(&self, outcome: Option<T>) {
        let _ = self.flight.outcome.set(outcome);
        self.flight.ended.notify_waiters();
    }

    /// Withdraw the flight, then hand `outcome` to every query that joined it.
    pub fn land(mut self, outcome: &T) {
        self.withdraw();
        self.landed = true;
        // Joining clones the flight out of the table under its lock, so once
        // the entry is gone nobody else joins: a count of one is this leader
        // alone, with nobody to hand the outcome to.
        if Arc::strong_count(&self.flight) > 1 {
            self.end(Some(outcome.clone()));
        }
    }
}

impl<T: Clone> Drop for Leading<'_, T> {
    fn drop(&mut self) {
        if !self.landed {
            self.withdraw();
            self.end(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::query_for;
    use super::*;
    use domain::base::iana::Rtype;

    fn key(query: &[u8]) -> Option<Vec<u8>> {
        key_of(query, &mut [0u8; KEY_MAX]).map(<[u8]>::to_vec)
    }

    #[test]
    fn the_flight_key_ignores_the_id_and_the_name_case_only() {
        let a = query_for("www.Example.COM.", Rtype::A);
        let mut b = query_for("WWW.example.com.", Rtype::A);
        b[0] ^= 0xFF;
        assert_eq!(key(&a), key(&b));
        // The type, and every header byte past the ID, still tell apart.
        assert_ne!(key(&a), key(&query_for("www.example.com.", Rtype::AAAA)));
        let mut cd = a.clone();
        cd[3] |= 0x10;
        assert_ne!(key(&a), key(&cd));
        // Lower-casing touches the name only, never a label length byte or
        // the type that follows it.
        let whole = key(&a).unwrap();
        assert_eq!(&whole[10..27], b"\x03www\x07example\x03com\x00");
        assert_eq!(&whole[27..31], &a[29..33]);
        // A question that cannot be walked never shares.
        assert_eq!(key(&a[..20]), None);
    }

    /// A flight that has ended can land nothing more. A query finding one still
    /// listed must take its place rather than follow it round and round.
    #[test]
    fn an_ended_flight_left_listed_is_taken_over() {
        let flights = Flights::<u32>::default();
        let ended = Arc::new(Flight::new(b"key"));
        let _ = ended.outcome.set(None);
        let mut table = flights.0.lock();
        table.insert_unique(hash(b"key"), ended, |f| hash(f.key()));
        drop(table);
        let Role::Lead(leading) = flights.board(b"key") else {
            panic!("following a flight that has ended");
        };
        assert!(matches!(flights.board(b"key"), Role::Follow(_)));
        assert!(matches!(flights.board(b"yek"), Role::Lead(_)));
        leading.land(&1);
        assert!(flights.0.lock().is_empty());
    }
}

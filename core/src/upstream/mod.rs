// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Where answers come from.
//!
//! An [`Upstream`] is one place a query can be put to. A [`Forwarder`] asks a
//! number of them as one and adds what they all need: it asks several at once
//! and takes the best reply, lets identical queries share an exchange, and
//! stops asking for a while when nothing comes back.

mod breaker;
mod do53;
mod flights;
mod forwarder;
mod pool;
#[cfg(test)]
pub(crate) mod testing;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use domain::base::iana::OptRcode;
use domain::base::Message;
use domain::rdata::AllRecordData;
use tokio::time::Instant;

use crate::dns::question_end;

pub use do53::{merge, Do53};
pub use forwarder::{Counts, Forwarder, Outcome, MAX_UPSTREAMS};
pub use pool::Pool;

/// An exchange with an upstream, under way.
pub type Asking<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, Failure>> + Send + 'a>>;

/// Something that answers DNS queries: a server spoken to over UDP or TCP, over
/// an encrypted transport or through a proxy, or a resolver that does the work
/// itself. All it has to do is turn one query into one reply.
pub trait Upstream: Send + Sync {
    /// What the log and the telemetry call it. An `Arc`, because every
    /// forwarded query hands the label on.
    fn label(&self) -> &Arc<str>;

    /// Put `query`, a whole DNS message, to it and return the reply, a whole
    /// message as well.
    ///
    /// * The reply has to be the one to this query: nobody checks it again
    ///   (see [`is_reply_to`]). One that says it was truncated is of no use to the
    ///   caller either.
    /// * It has to be over by `deadline`, with [`Failure::Timeout`] if nothing
    ///   came. Only the upstream itself can draw conclusions for its
    ///   connections from that, so nobody else watches the clock.
    /// * A [`Failure`] means that the upstream is not there. After several in a
    ///   row it may be left alone for a while. One that is there and cannot tell,
    ///   such as a resolver that finds nobody to ask about this one name, says
    ///   so in a reply with an error code.
    /// * The future may be dropped at any point, because another upstream was
    ///   faster. That says nothing about this one.
    fn ask<'a>(&'a self, query: &'a [u8], deadline: Instant) -> Asking<'a>;

    /// The most descriptors one exchange holds at a time. How many queries the
    /// process takes on at once is worked out from it.
    fn sockets(&self) -> usize {
        1
    }
}

/// Why there is no reply.
#[derive(Debug)]
pub enum Failure {
    /// Nothing came by the deadline.
    Timeout,
    /// The connection could not be made, or broke.
    Io(std::io::Error),
    /// Something came that is not a reply to the query, or not one that can be
    /// used.
    Unusable(&'static str),
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Failure::Io(e)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Timeout => f.write_str("timeout"),
            Failure::Io(e) => e.fmt(f),
            Failure::Unusable(what) => f.write_str(what),
        }
    }
}

/// Whether `reply` is a complete and well-formed answer to `query`.
pub fn is_reply_to(reply: &[u8], query: &[u8]) -> bool {
    reply_matches(reply, query, question_end(query)) && is_complete(reply)
}

/// Whether `reply` has the matching response header and question. The question
/// sits at the same offset (12) in query and reply, uncompressed, so a byte
/// compare is sufficient and stricter than a parse (it also pins QTYPE/QCLASS).
/// `qend` is the offset just past it in the query.
///
/// A reply carrying no question (QDCOUNT==0, as some servers' error replies do)
/// is accepted only for an error rcode, preserving those servers' error
/// replies.
fn reply_matches(reply: &[u8], query: &[u8], qend: Option<usize>) -> bool {
    if reply.len() < 12
        || query.len() < 12
        || reply[0..2] != query[0..2]
        || reply[2] & 0x80 == 0
        || reply[2] & 0x78 != query[2] & 0x78
    {
        return false;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]);
    if qdcount == 0 {
        if reply[3] & 0x0f != 0 {
            return true;
        }
        // EDNS errors such as BADVERS have zero in the header's rcode bits.
        // Only this questionless case needs the extra OPT lookup. Parsing the
        // OPT also rejects a cut-off record or malformed option lengths;
        // complete replies still undergo the full record validation below.
        return Message::from_octets(reply).ok().is_some_and(|msg| {
            msg.opt()
                .is_some_and(|opt| opt.rcode(msg.header()) != OptRcode::NOERROR)
        });
    }
    if qdcount != 1 || query[4..6] != [0, 1] {
        return false;
    }
    match qend {
        Some(end) => reply.len() >= end && reply[12..end] == query[12..end],
        None => false,
    }
}

/// `Message::from_octets` only checks the header length. Walk every question
/// and every record, including its typed RDATA, before accepting a complete
/// response. Otherwise a valid first RR can hide a malformed later RR and be
/// forwarded/cached as a successful partial answer. AllRecordData also keeps
/// unknown record types as opaque data, as DNS requires.
fn is_complete(reply: &[u8]) -> bool {
    let Ok(msg) = Message::from_octets(reply) else {
        return false;
    };
    let mut questions = msg.question();
    if questions.by_ref().any(|question| question.is_err()) {
        return false;
    }
    let Ok(mut section) = questions.next_section() else {
        return false;
    };
    loop {
        let mut records = section.into_records::<AllRecordData<_, _>>();
        if records.by_ref().any(|record| record.is_err()) {
            return false;
        }
        match records.next_section() {
            Ok(Some(next)) => section = next,
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::testing::{query, response};
    use super::*;

    #[test]
    fn question_end_and_reply_matching() {
        let q = query(); // A? example.com. (no OPT)
        let qend = question_end(&q);
        assert_eq!(qend, Some(29)); // 12 header + 13 qname + 4 (qtype+qclass)

        // Verbatim echo with matching id and QR set matches.
        let mut good = q.clone();
        good[2] |= 0x80; // QR
        assert!(reply_matches(&good, &q, qend));

        // A different question is rejected.
        let mut bad = good.clone();
        bad[13] ^= 0xFF; // corrupt a QNAME byte
        assert!(!reply_matches(&bad, &q, qend));

        // A valid error reply may omit its question.
        let mut noq = good.clone();
        noq[3] = 2; // SERVFAIL
        noq[4] = 0;
        noq[5] = 0;
        noq.truncate(12);
        assert!(reply_matches(&noq, &q, qend));

        // Too-short datagram is rejected.
        assert!(!reply_matches(&q[..4], &q, qend));
    }

    #[test]
    fn a_reply_is_marked_as_one() {
        let q = query();
        assert!(!reply_matches(&q, &q, question_end(&q)));
    }

    #[test]
    fn a_reply_has_the_opcode_of_the_query() {
        let q = query();
        let mut reply = response(&q);
        reply[2] |= 0x08;
        assert!(!reply_matches(&reply, &q, question_end(&q)));
    }

    #[test]
    fn a_reply_has_the_id_of_the_query() {
        let q = query();
        let mut reply = response(&q);
        reply[0] ^= 0xff;
        assert!(!reply_matches(&reply, &q, question_end(&q)));
    }

    #[test]
    fn a_reply_has_one_question() {
        let q = query();
        let mut reply = response(&q);
        reply[5] = 2;
        reply.extend_from_slice(&q[12..]);
        assert!(!reply_matches(&reply, &q, question_end(&q)));
    }

    #[test]
    fn a_success_without_a_question_is_no_reply() {
        let q = query();
        let mut reply = response(&q);
        reply[5] = 0;
        reply.truncate(12);
        assert!(!reply_matches(&reply, &q, question_end(&q)));
    }

    #[test]
    fn an_error_without_a_question_is_a_reply() {
        let q = query();
        let mut reply = response(&q);
        reply[3] = 2; // SERVFAIL
        reply[5] = 0;
        reply.truncate(12);
        assert!(reply_matches(&reply, &q, question_end(&q)));
    }

    pub fn questionless_edns_reply(query: &[u8], extended_rcode: u8) -> Vec<u8> {
        let mut reply = response(query);
        reply[3] &= 0xf0;
        reply[5] = 0;
        reply[11] = 1;
        reply.truncate(12);
        // Root OPT, UDP payload 1232, version 0, no flags or options.
        reply.extend_from_slice(&[0, 0, 41, 4, 208, extended_rcode, 0, 0, 0, 0, 0]);
        reply
    }

    #[test]
    fn an_edns_error_without_a_question_is_a_reply() {
        let q = query();
        // BADVERS = 16 has a zero header rcode and a nonzero OPT rcode.
        let mut reply = questionless_edns_reply(&q, 1);
        assert!(reply_matches(&reply, &q, question_end(&q)));
        // Unknown but well-formed EDNS options must remain acceptable.
        reply[22] = 5;
        reply.extend_from_slice(&[0xfd, 0xe8, 0, 1, 42]);
        assert!(reply_matches(&reply, &q, question_end(&q)));
    }
}

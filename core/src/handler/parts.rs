// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What an answer is made of, and how much of an answer it is.

use std::collections::HashMap;

use domain::base::iana::{Rcode, Rtype};
use domain::base::{Message, Ttl};
use domain::rdata::AllRecordData;

use crate::cache::CachedMsg;
use crate::dns::{self, OwnedName, OwnedRecord, QueryInfo};

/// The sectioned, owned records of a response.
pub(super) struct Parts {
    pub rcode: Rcode,
    pub answers: Vec<OwnedRecord>,
    pub authority: Vec<OwnedRecord>,
    pub additional: Vec<OwnedRecord>,
}

impl Parts {
    /// No records, to go with `rcode`.
    pub fn empty(rcode: Rcode) -> Self {
        Parts::answer(rcode, Vec::new())
    }

    /// `answers` and nothing else.
    pub fn answer(rcode: Rcode, answers: Vec<OwnedRecord>) -> Self {
        Parts {
            rcode,
            answers,
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    pub fn from_msg(msg: &Message<Vec<u8>>) -> Self {
        Parts {
            rcode: msg.header().rcode(),
            answers: dns::answers_owned(msg),
            authority: dns::authority_owned(msg),
            additional: dns::additional_owned(msg),
        }
    }

    /// A cached message, to be weighed and served like one freshly fetched.
    pub fn from_cached(c: CachedMsg) -> Self {
        Parts {
            rcode: c.rcode,
            answers: c.answers,
            authority: c.authority,
            additional: c.additional,
        }
    }

    /// Nothing at all. An alias is something, even one that leads to nothing,
    /// so that no other group is asked. How long it is kept is another matter,
    /// see [`dns::found_nothing`].
    pub fn is_nodata(&self) -> bool {
        self.rcode == Rcode::NOERROR && self.answers.is_empty()
    }

    /// A definite "no": the name does not exist, possibly at the end of the
    /// aliases listed, or it does and has nothing of the type asked for.
    pub fn is_negative(&self) -> bool {
        self.rcode == Rcode::NXDOMAIN || self.is_nodata()
    }

    /// Whether this is an error code: the upstream could not answer, which is
    /// not the same as answering that there is nothing.
    pub fn is_error(&self) -> bool {
        !matches!(self.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
    }

    pub fn min_ttl(&self) -> u32 {
        // Positive entries live as long as their answers; negative/NODATA
        // entries as long as the authority (SOA). Padding sections must not
        // shorten the entry: an additional record with TTL 0 would otherwise
        // collapse a long-lived answer to 1s.
        dns::min_ttl(&self.answers)
            .or_else(|| dns::min_ttl(&self.authority))
            .or_else(|| dns::min_ttl(&self.additional))
            .unwrap_or(0)
    }

    /// lite mode: keep only qtype records (following any CNAME chain and
    /// rewriting the final owner back to the query name), keep only SOA in the
    /// authority section, and drop the additional section.
    pub fn apply_lite(&mut self, info: &QueryInfo<'_>) {
        let qtype = info.qtype;
        let qname_lower = info.lower();
        if qtype == Rtype::CNAME {
            self.answers.retain(|r| r.rtype() == Rtype::CNAME);
            self.authority.retain(|r| r.rtype() == Rtype::SOA);
            self.additional.clear();
            return;
        }

        let (final_name, cname_ttl) = resolve_cname_chain(&self.answers, qname_lower);
        let has_chain = final_name != qname_lower;
        if has_chain {
            let ok = self
                .answers
                .iter()
                .any(|r| r.rtype() == qtype && name_eq_lower(r.owner(), &final_name));
            if !ok {
                // Chain end can't be validated in-response → don't filter (compat).
                return;
            }
        }

        let mut out = Vec::new();
        for r in self.answers.drain(..) {
            if r.rtype() != qtype {
                continue;
            }
            if has_chain {
                if !name_eq_lower(r.owner(), &final_name) {
                    continue;
                }
                out.push(OwnedRecord::new(
                    info.qname_owned(),
                    r.class(),
                    // The synthesized mapping depends on every alias followed,
                    // so it must expire when either a link or this record does.
                    cname_ttl.map_or(r.ttl(), |ttl| r.ttl().min(ttl)),
                    r.data().clone(),
                ));
            } else {
                out.push(r);
            }
        }
        self.answers = out;
        self.authority.retain(|r| r.rtype() == Rtype::SOA);
        self.additional.clear();
    }
}

/// Follow the CNAME chain from `start_lower` (lower-cased wire name), returning
/// the final target as lower-cased wire bytes and the lowest TTL of the links
/// actually followed (`None` for no links). One pass builds an owner→target/TTL
/// map so long chains stay O(n) — rescanning the answers per hop is O(n²),
/// measurable on a hostile 64 KiB TCP response. The hop count is bounded by
/// the link count, which also terminates cycles.
pub(super) fn resolve_cname_chain(
    answers: &[OwnedRecord],
    start_lower: &[u8],
) -> (Vec<u8>, Option<Ttl>) {
    let mut links: HashMap<Vec<u8>, (Vec<u8>, Ttl)> = HashMap::new();
    for r in answers {
        if r.rtype() != Rtype::CNAME {
            continue;
        }
        if let AllRecordData::Cname(c) = r.data() {
            // First record wins on a duplicate owner, like the scan it replaces.
            links
                .entry(lower_wire(r.owner().as_slice()))
                .or_insert_with(|| (lower_wire(c.cname().as_slice()), r.ttl()));
        }
    }
    let mut current = start_lower.to_vec();
    let mut min_ttl = None;
    for _ in 0..links.len() {
        match links.get(&current) {
            Some((next, ttl)) => {
                min_ttl = Some(min_ttl.map_or(*ttl, |min: Ttl| min.min(*ttl)));
                current = next.clone();
            }
            None => break,
        }
    }
    (current, min_ttl)
}

/// Case-insensitive comparison of an owner name against lower-cased wire bytes.
pub(super) fn name_eq_lower(name: &OwnedName, lower: &[u8]) -> bool {
    let s = name.as_slice();
    s.len() == lower.len()
        && s.iter()
            .zip(lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn lower_wire(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.make_ascii_lowercase();
    v
}

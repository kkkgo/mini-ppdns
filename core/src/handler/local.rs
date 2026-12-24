// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Answers that need nobody else: blocked types, names and addresses from the
//! local tables.

use std::net::IpAddr;

use domain::base::iana::{Class, Rcode, Rtype};
use domain::base::{CharStr, Message, Ttl};
use domain::dep::octseq::Octets;
use domain::rdata::{Aaaa, AllRecordData, Hinfo, Ptr, A};

use super::parts::Parts;
use super::{dlog, respond, Handler};
use crate::cache::Store;
use crate::dns::{self, OwnedRecord, QueryInfo};
use crate::local_resolver::{hostname_to_name, is_private_ptr_name};
use crate::pplog::{RCODE_NODATA, ROUTE_HOSTS};

/// TTL on the synthesised ANY answer. Long enough that a client which insists
/// on asking gets the same cheap answer from its own cache.
pub(super) const ANY_HINFO_TTL: u32 = 3600;

/// TTL on answers synthesised from local tables (hosts/lease entries). Short
/// enough that a client picks up an edited table within minutes.
pub(super) const LOCAL_TTL: u32 = 300;

impl<C: Store> Handler<C> {
    /// Answers needing no upstream: AAAA/SVCB/HTTPS blocking, hosts forward
    /// lookups, local PTR, and bogus-priv. Returns whether it answered, in
    /// which case the response is in `out`.
    pub(super) fn try_static_rewrite<Octs: Octets + ?Sized>(
        &self,
        msg: &Message<Octs>,
        info: &QueryInfo<'_>,
        client: IpAddr,
        udp_limit: Option<u16>,
        out: &mut Vec<u8>,
    ) -> bool {
        let qt = info.qtype;
        let answer = |parts: &Parts, out: &mut Vec<u8>| {
            respond(msg, parts, info.client_edns, udp_limit, Some(qt), out);
            true
        };

        // RFC 8482: a conventional ANY response — every RRset a name has — is
        // deprecated, and a forwarder is the wrong place to assemble one. Answer
        // with the synthesised HINFO the RFC defines instead of asking upstream.
        if qt == Rtype::ANY {
            dlog("any", info, client, None, "RFC8482", None, None);
            self.preport(ROUTE_HOSTS, 0, 0, "rfc8482", &[], &[], info, client);
            let hinfo = OwnedRecord::new(
                info.qname_owned(),
                info.qclass,
                Ttl::from_secs(ANY_HINFO_TTL),
                AllRecordData::Hinfo(Hinfo::new(
                    CharStr::from_octets(b"RFC8482".to_vec()).expect("7 bytes"),
                    CharStr::from_octets(Vec::new()).expect("empty"),
                )),
            );
            return answer(&Parts::answer(Rcode::NOERROR, vec![hinfo]), out);
        }

        // Blocking is checked first (an AAAA block shadows a hosts AAAA entry).
        let block = (self.block_svcb && (qt == Rtype::SVCB || qt == Rtype::HTTPS))
            || (self.block_aaaa && qt == Rtype::AAAA);
        if block {
            let (route, up_label) = match qt {
                Rtype::SVCB => ("block-svcb", "block-svcb"),
                Rtype::HTTPS => ("block-https", "block-https"),
                _ => ("block", "block-aaaa"),
            };
            dlog(route, info, client, None, "BLOCKED", None, None);
            self.preport(
                ROUTE_HOSTS,
                RCODE_NODATA,
                0,
                up_label,
                &[],
                &[],
                info,
                client,
            );
            return answer(&Parts::empty(Rcode::NOERROR), out);
        }

        // Forward lookup from hosts files / [hosts] config. A locally defined
        // name is authoritative for *every* type, as it is in dnsmasq: when the
        // entry holds no address of the queried family the answer is an empty
        // NOERROR, not a fall-through. Falling through would resolve the name
        // upstream for real, so an IPv4-only entry — the shape every ad-blocking
        // hosts list uses — would be bypassed over IPv6, and an internal name
        // would leak.
        if qt == Rtype::A || qt == Rtype::AAAA {
            if let Some(res) = &self.resolver {
                let mut ips = res.lookup_ip(info.lower(), info.name_hash);
                if !ips.is_empty() {
                    // A name the table defines answers only with addresses of
                    // the queried family; the rest of the entry is not an
                    // answer to this question.
                    ips.retain(|ip| ip.is_ipv4() == (qt == Rtype::A));
                    if self.hosts_response(msg, info, client, ips.as_slice(), udp_limit, out) {
                        dlog("hosts", info, client, None, "NOERROR", None, None);
                        return true;
                    }
                    dlog("hosts", info, client, None, "NODATA", None, None);
                    self.preport(
                        ROUTE_HOSTS,
                        RCODE_NODATA,
                        0,
                        "hosts",
                        &[],
                        &[],
                        info,
                        client,
                    );
                    return answer(&Parts::empty(Rcode::NOERROR), out);
                }
            }
        }

        // Local PTR, then bogus-priv.
        if qt == Rtype::PTR {
            if let Some(res) = &self.resolver {
                if let Some(host) = res.lookup(info.lower()) {
                    if self.ptr_response(msg, info, client, &host, udp_limit, out) {
                        dlog(
                            "local-ptr",
                            info,
                            client,
                            None,
                            "NOERROR",
                            None,
                            Some(&host),
                        );
                        return true;
                    }
                }
            }
            if self.boguspriv && is_private_ptr_name(info.lower()) {
                dlog("bogus-priv", info, client, None, "NXDOMAIN", None, None);
                self.preport(
                    ROUTE_HOSTS,
                    u8::from(Rcode::NXDOMAIN),
                    0,
                    "bogus-priv",
                    &[],
                    &[],
                    info,
                    client,
                );
                return answer(&Parts::empty(Rcode::NXDOMAIN), out);
            }
        }
        false
    }

    /// Build a NOERROR response with A/AAAA records (TTL [`LOCAL_TTL`]) for a
    /// hosts hit into `out`. `ips` holds the queried family only. Returns
    /// false, leaving `out` untouched, when there is nothing to answer with.
    fn hosts_response<Octs: Octets + ?Sized>(
        &self,
        msg: &Message<Octs>,
        info: &QueryInfo<'_>,
        client: IpAddr,
        ips: &[IpAddr],
        udp_limit: Option<u16>,
        out: &mut Vec<u8>,
    ) -> bool {
        if ips.is_empty() {
            return false;
        }
        // Straight to the wire, with no records to allocate. Telemetry wants
        // the records themselves, so a reporting build takes the path below.
        if self.pplog.is_none() {
            let data = dns::AddrAnswers {
                owner: info.name_bytes(),
                ips,
                qtype: info.qtype,
                ttl: LOCAL_TTL,
                edns: info.client_edns,
            };
            if dns::build_addr_response_into(msg, &data, udp_limit, out) {
                return true;
            }
        }
        let record = |ip: &IpAddr| {
            let data = match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    AllRecordData::A(A::from_octets(o[0], o[1], o[2], o[3]))
                }
                IpAddr::V6(v6) => AllRecordData::Aaaa(Aaaa::new(*v6)),
            };
            OwnedRecord::new(
                info.qname_owned(),
                Class::IN,
                Ttl::from_secs(LOCAL_TTL),
                data,
            )
        };
        let parts = Parts::answer(Rcode::NOERROR, ips.iter().map(record).collect());
        respond(
            msg,
            &parts,
            info.client_edns,
            udp_limit,
            Some(info.qtype),
            out,
        );
        self.preport(
            ROUTE_HOSTS,
            0,
            0,
            "hosts",
            &parts.answers,
            &[],
            info,
            client,
        );
        true
    }

    /// Build a NOERROR PTR response (TTL [`LOCAL_TTL`]) for a local reverse hit into
    /// `out`. Returns false, leaving `out` untouched, if the hostname is not a
    /// usable domain name.
    fn ptr_response<Octs: Octets + ?Sized>(
        &self,
        msg: &Message<Octs>,
        info: &QueryInfo<'_>,
        client: IpAddr,
        hostname: &str,
        udp_limit: Option<u16>,
        out: &mut Vec<u8>,
    ) -> bool {
        let Some(target) = hostname_to_name(hostname) else {
            return false;
        };
        let record = OwnedRecord::new(
            info.qname_owned(),
            Class::IN,
            Ttl::from_secs(LOCAL_TTL),
            AllRecordData::Ptr(Ptr::new(target)),
        );
        let parts = Parts::answer(Rcode::NOERROR, vec![record]);
        respond(
            msg,
            &parts,
            info.client_edns,
            udp_limit,
            Some(info.qtype),
            out,
        );
        self.preport(
            ROUTE_HOSTS,
            0,
            0,
            "local-ptr",
            &parts.answers,
            &[],
            info,
            client,
        );
        true
    }
}

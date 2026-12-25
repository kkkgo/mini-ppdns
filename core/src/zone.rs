// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! IPv6 zones (RFC 4007): a link-local address stands for nothing without the
//! interface it belongs to. People know an interface by its name, the kernel
//! wants its index.

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// An IP address with a port. Unlike a `SocketAddr` it can be written with the
/// name of an interface: `[fe80::1%br-lan]:53`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZonedAddr {
    addr: SocketAddr,
    /// The interface, if it was given by name. The index is looked up for each
    /// use: an interface that is created anew gets another one.
    zone: Option<Arc<str>>,
}

impl ZonedAddr {
    pub fn parse(text: &str) -> Option<ZonedAddr> {
        if let Ok(addr) = text.parse::<SocketAddr>() {
            return Some(addr.into());
        }
        let (ip, rest) = text.strip_prefix('[')?.split_once('%')?;
        let (zone, port) = rest.split_once("]:")?;
        let addr = SocketAddr::new(ip.parse::<Ipv6Addr>().ok()?.into(), port.parse().ok()?);
        valid_ifname(zone).then(|| ZonedAddr {
            addr,
            zone: Some(Arc::from(zone)),
        })
    }

    pub fn ip(&self) -> IpAddr {
        self.addr.ip()
    }

    /// Whether it says which interface it belongs to.
    pub fn has_zone(&self) -> bool {
        self.zone.is_some() || scope_id(self.addr) != 0
    }

    /// The address as the kernel takes it. An error if there is no such
    /// interface at the moment.
    pub fn resolve(&self) -> io::Result<SocketAddr> {
        let mut addr = self.addr;
        if let (SocketAddr::V6(v6), Some(zone)) = (&mut addr, &self.zone) {
            v6.set_scope_id(if_index(zone)?);
        }
        Ok(addr)
    }
}

impl From<SocketAddr> for ZonedAddr {
    fn from(addr: SocketAddr) -> Self {
        ZonedAddr { addr, zone: None }
    }
}

impl fmt::Display for ZonedAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.zone {
            Some(zone) => write!(f, "[{}%{zone}]:{}", self.addr.ip(), self.addr.port()),
            None => self.addr.fmt(f),
        }
    }
}

/// `addr` in the form people can read, and give to [`ZonedAddr::parse`]: with
/// the name of the interface instead of its index.
pub fn show(addr: SocketAddr) -> String {
    let zone = if_name(scope_id(addr)).map(Arc::from);
    ZonedAddr { addr, zone }.to_string()
}

/// The index of the interface `addr` belongs to, 0 if it does not say.
pub fn scope_id(addr: SocketAddr) -> u32 {
    match addr {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    }
}

/// What `name` stands for: an address with a port, or a host with a port, which
/// is looked up.
pub async fn lookup(name: &str) -> io::Result<Vec<SocketAddr>> {
    match ZonedAddr::parse(name) {
        Some(addr) => Ok(vec![addr.resolve()?]),
        None => Ok(tokio::net::lookup_host(name).await?.collect()),
    }
}

/// Whether `name` can be a kernel interface name, as `SO_BINDTODEVICE` needs:
/// 1 to `IFNAMSIZ - 1` bytes, not `.` or `..`, and no `/`, `:` or whitespace
/// (the kernel's own `dev_valid_name` rules).
pub fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IF_NAMESIZE
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == ':' || c.is_whitespace())
}

fn if_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// The name of the interface with this index; `None` also for 0, which no
/// interface has.
pub fn if_name(index: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` is IF_NAMESIZE bytes, which is what if_indextoname writes
    // at most, NUL included.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: on success `buf` holds a NUL-terminated name.
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) };
    name.to_str().ok().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_can_be_given_by_name_or_by_index() {
        let lo = if_index("lo").unwrap();
        for text in ["[fe80::1%lo]:53".to_string(), format!("[fe80::1%{lo}]:53")] {
            let addr = ZonedAddr::parse(&text).unwrap();
            assert!(addr.has_zone());
            assert_eq!(addr.to_string(), text);
            let resolved = addr.resolve().unwrap();
            assert_eq!((scope_id(resolved), resolved.port()), (lo, 53), "{text}");
            assert_eq!(resolved.ip(), addr.ip(), "{text}");
            assert_eq!(show(resolved), "[fe80::1%lo]:53", "{text}");
        }
    }

    #[test]
    fn an_address_without_a_zone_is_what_it_is() {
        for text in ["192.0.2.1:53", "[2001:db8::1]:5353", "[::]:53"] {
            let addr = ZonedAddr::parse(text).unwrap();
            assert!(!addr.has_zone());
            assert_eq!(addr.resolve().unwrap(), text.parse().unwrap());
            assert_eq!(addr.to_string(), text);
            assert_eq!(show(text.parse().unwrap()), text);
        }
    }

    #[test]
    fn what_is_no_address_is_refused() {
        for text in [
            "",
            "localhost:53",
            "192.0.2.1",
            "fe80::1%lo",
            "[fe80::1%lo]",
            "[fe80::1%lo]:",
            "[fe80::1%lo]:65536",
            "[fe80::1%]:53",
            "[fe80::1%a b]:53",
            "[fe80::1%abcdefghijklmnop]:53",
            "[192.0.2.1%lo]:53",
        ] {
            assert_eq!(ZonedAddr::parse(text), None, "{text:?}");
        }
    }

    /// It may be there later, so this is no matter of how it is written.
    #[tokio::test]
    async fn an_interface_that_is_not_there_is_an_error_when_it_is_needed() {
        let text = "[fe80::1%not-there]:53";
        assert!(ZonedAddr::parse(text).unwrap().resolve().is_err());
        assert!(lookup(text).await.is_err());
        let found = lookup("127.0.0.1:53").await.unwrap();
        assert_eq!(found, ["127.0.0.1:53".parse().unwrap()]);
    }

    #[test]
    fn interface_names_follow_the_kernels_rules() {
        for ok in ["eth0", "pppoe-wan", "br-lan", "eth0.6", "abcdefghijklmno"] {
            assert!(valid_ifname(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "eth0:1", "a b", "abcdefghijklmnop"] {
            assert!(!valid_ifname(bad), "{bad:?}");
        }
    }
}

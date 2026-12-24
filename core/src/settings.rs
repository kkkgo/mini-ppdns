// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Sections that mean the same in the config file of every program.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::ini::{entries, is_yes, key_value};
use crate::log;
use crate::pplog::{parse_uuid, Peer, Reporter};

/// `[pplog]`: the server that is told what goes on here, and what it may do in
/// return.
#[derive(Debug, Clone, Default)]
pub struct Pplog {
    pub uuid: String,
    pub server: String,
    /// What is reported to it: 1 to 5, or 0 for nothing.
    pub level: i64,
    pub heart_beat: i64,
    pub remote_config: RemoteConfig,
}

/// What the pplog server may do to the config file, least first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemoteConfig {
    /// Nothing: no control channel is opened.
    #[default]
    No,
    /// Read the file, and change all of it but [`Pplog::LOCKED`] and what the
    /// program adds to that.
    Yes,
    /// Change anything, commands to run included.
    Full,
}

impl Pplog {
    /// The settings that decide who is in control, by section and key.
    pub const LOCKED: [(&'static str, &'static str); 3] = [
        ("pplog", "uuid"),
        ("pplog", "server"),
        ("pplog", "remote_config"),
    ];

    /// Take in a line of the section.
    pub fn parse(&mut self, line: &str, warnings: &mut Vec<String>) {
        let Some((k, v)) = key_value(line) else {
            return;
        };
        match k {
            "uuid" => self.uuid = v.to_string(),
            "server" => self.server = v.to_string(),
            "level" => match v.parse() {
                Ok(n) => self.level = n,
                Err(_) => warnings.push(format!("invalid pplog level value, using default: {v}")),
            },
            "heart_beat" => match v.parse() {
                Ok(n) if n >= 0 => self.heart_beat = n,
                _ => warnings.push(format!("invalid pplog heart_beat value, ignoring: {v}")),
            },
            "remote_config" => {
                self.remote_config = match v.to_ascii_lowercase().as_str() {
                    "full" => RemoteConfig::Full,
                    "no" | "0" | "false" => RemoteConfig::No,
                    word if is_yes(word) => RemoteConfig::Yes,
                    _ => {
                        warnings.push(format!("invalid pplog remote_config value, using no: {v}"));
                        RemoteConfig::No
                    }
                }
            }
            _ => warnings.push(format!("unknown config key in [pplog], ignored: {k}")),
        }
    }

    /// The section as a whole config file has it.
    pub fn of(text: &str) -> Pplog {
        let mut pplog = Pplog::default();
        for (section, line) in entries(text) {
            if section == "pplog" {
                pplog.parse(line, &mut Vec::new());
            }
        }
        pplog
    }

    /// The server the section names. Whatever is wrong with it only costs what
    /// it was to provide, never the DNS service.
    pub fn peer(&self, warnings: &mut Vec<String>) -> Option<Arc<Peer>> {
        if self.level != 0 && !(1..=5).contains(&self.level) {
            let level = self.level;
            warnings.push(format!(
                "pplog: level must be 1-5, got {level}; nothing is reported"
            ));
        }
        let uuid = parse_uuid(&self.uuid);
        if uuid.is_none() && !self.uuid.is_empty() {
            warnings.push("pplog: invalid UUID; pplog is off".to_string());
        }
        let peer = uuid
            .filter(|_| !self.server.is_empty())
            .map(|uuid| Arc::new(Peer::new(&self.server, uuid)));
        if peer.is_none() && self.remote_config != RemoteConfig::No {
            warnings.push("pplog: remote_config needs a uuid and a server; it is off".to_string());
        }
        peer
    }

    /// What reports to `peer`, unless nothing is to be reported.
    pub fn reporter(&self, peer: Arc<Peer>) -> Option<Arc<Reporter>> {
        let level = u8::try_from(self.level).ok()?;
        if !(1..=5).contains(&level) {
            return None;
        }
        log::info(&format!(
            "pplog enabled server {} level {}",
            log::hl_addr(&peer.server),
            log::hl_value(level)
        ));
        Some(Reporter::new(peer, level, self.heart_beat))
    }
}

/// `[hosts]`: names and addresses that are known here, written the way they
/// are in a hosts file.
#[derive(Debug, Clone, Default)]
pub struct Hosts {
    pub addresses: HashMap<String, Vec<IpAddr>>,
    /// The name an address answers reverse lookups with: the first name on its
    /// line, as in a hosts file, and the latest line naming the address wins,
    /// as it does across a hosts file's lines.
    pub names: HashMap<IpAddr, String>,
}

impl Hosts {
    /// Take in a line of the section.
    pub fn parse(&mut self, line: &str, warnings: &mut Vec<String>) {
        // Strip inline comment before tokenizing.
        let bare = line.split_once('#').map_or(line, |(head, _)| head);
        let mut fields = bare.split_whitespace();
        let Some(ip) = fields.next() else {
            return;
        };
        let mut names = fields.peekable();
        if names.peek().is_none() {
            return;
        }
        let Ok(ip) = ip.parse::<IpAddr>() else {
            warnings.push(format!("invalid hosts IP, skipping: {line}"));
            return;
        };
        let mut canonical = true;
        for name in names.filter(|name| *name != "*") {
            let name = name.strip_suffix('.').unwrap_or(name);
            let name = format!("{}.", name.to_ascii_lowercase());
            if std::mem::take(&mut canonical) {
                self.names.insert(ip, name.clone());
            }
            // Same reason as the hosts-file loader: no duplicate RRs.
            let ips = self.addresses.entry(name).or_default();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(lines: &str) -> (Hosts, Vec<String>) {
        let (mut hosts, mut warnings) = (Hosts::default(), Vec::new());
        for line in lines.lines() {
            hosts.parse(line, &mut warnings);
        }
        (hosts, warnings)
    }

    /// A line's first name is the one its address answers reverse lookups with,
    /// like a hosts file's; a later line for the same address takes over, also
    /// like a hosts file's.
    #[test]
    fn a_hosts_line_records_its_first_name_as_the_reverse_name() {
        let (hosts, warnings) = hosts(
            "10.0.0.5 NAS.lan files.lan # inline\n10.0.0.6 * Printer.lan. scan.lan\n\
             10.0.0.7 old.lan\n10.0.0.7 new.lan\n10.0.0.8\n10.0.0.9 *\nten.0.0.1 a.lan",
        );
        let ptr = |a: &str| hosts.names.get(&a.parse::<IpAddr>().unwrap());
        assert_eq!(ptr("10.0.0.5").unwrap(), "nas.lan.");
        assert_eq!(ptr("10.0.0.6").unwrap(), "printer.lan.", "`*` is no name");
        assert_eq!(ptr("10.0.0.7").unwrap(), "new.lan.");
        assert!(ptr("10.0.0.8").is_none() && ptr("10.0.0.9").is_none());
        for name in ["old.lan.", "files.lan.", "scan.lan."] {
            assert!(hosts.addresses.contains_key(name), "{name}");
        }
        assert_eq!(hosts.addresses.len(), 6);
        assert_eq!(warnings, ["invalid hosts IP, skipping: ten.0.0.1 a.lan"]);
    }

    #[test]
    fn a_hosts_entry_repeated_in_the_config_is_kept_once() {
        let (hosts, _) = hosts("10.0.0.5 dup.lan\n10.0.0.5 dup.lan alias.lan\n10.0.0.6 dup.lan\n");
        let ips = ["10.0.0.5", "10.0.0.6"].map(|ip| ip.parse::<IpAddr>().unwrap());
        assert_eq!(hosts.addresses["dup.lan."], ips);
        assert_eq!(hosts.addresses["alias.lan."].len(), 1);
    }

    #[test]
    fn remote_config_is_off_unless_it_says_otherwise() {
        let mode = |v: &str| {
            let (mut pplog, mut warnings) = (Pplog::default(), Vec::new());
            pplog.parse(&format!("remote_config={v}"), &mut warnings);
            (pplog.remote_config, warnings.len())
        };
        assert_eq!(Pplog::of("[pplog]\n").remote_config, RemoteConfig::No);
        for v in ["yes", "Yes", "1", "true"] {
            assert_eq!(mode(v), (RemoteConfig::Yes, 0), "{v}");
        }
        for v in ["no", "0", "false", "NO"] {
            assert_eq!(mode(v), (RemoteConfig::No, 0), "{v}");
        }
        assert_eq!(mode("full"), (RemoteConfig::Full, 0));
        for v in ["", "y", "all", "yes please"] {
            assert_eq!(mode(v), (RemoteConfig::No, 1), "{v:?} must not open it");
        }
        assert!(RemoteConfig::No < RemoteConfig::Yes && RemoteConfig::Yes < RemoteConfig::Full);
        let file = "remote_config=full\n[pplog]\nremote_config=yes\n[x]\nremote_config=full";
        assert_eq!(Pplog::of(file).remote_config, RemoteConfig::Yes);
    }

    #[test]
    fn a_broken_pplog_section_costs_only_pplog() {
        const UUID: &str = "uuid=00112233-4455-6677-8899-aabbccddeeff\n";
        let pplog = |lines: &str| {
            let (mut pplog, mut warnings) = (Pplog::default(), Vec::new());
            for line in lines.lines() {
                pplog.parse(line, &mut warnings);
            }
            (pplog.peer(&mut warnings).is_some(), warnings.len())
        };
        assert_eq!(pplog(""), (false, 0));
        assert_eq!(pplog(&format!("{UUID}server=s:1\nlevel=2")), (true, 0));
        assert_eq!(pplog(&format!("{UUID}server=s:1\nlevel=6")), (true, 1));
        assert_eq!(pplog(&format!("{UUID}level=2")), (false, 0));
        assert_eq!(pplog("uuid=1234\nserver=s:1\nlevel=2"), (false, 1));
        // Remote control does not depend on query logs being sent.
        let remote = format!("{UUID}server=s:1\nremote_config=yes");
        assert_eq!(pplog(&remote), (true, 0));
        assert_eq!(pplog(&format!("{UUID}remote_config=yes")), (false, 1));
        assert_eq!(pplog("remote_config=full"), (false, 1));
        assert_eq!(pplog("level=x\nheart_beat=-1\nbogus=1"), (false, 3));
    }
}

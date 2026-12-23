// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! From a config file's text to something that can be run.
//!
//! The same path serves startup, a reload and a change the pplog server asks
//! for, so whatever is refused at startup is refused, with the same words,
//! before a running instance is touched.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::app::{Target, UpstreamSpec};
use crate::cli::RawArgs;
use crate::conffile::Document;
use crate::config::{parse_ini, Config, RemoteConfig};
use crate::forcefall::{self, ForceFallMatcher};
use crate::ifdns::{self, Selector};
use crate::pplog::{parse_uuid, Peer};
use crate::sysinfo;
use crate::upstream::Upstream;
use crate::util;

/// What the process was started with. Every configuration it runs is the
/// config file as it reads at the time, merged with the same command line.
pub struct Source {
    raw: RawArgs,
    path: Option<PathBuf>,
}

/// A configuration that passed every check that does not need to run it.
pub struct Plan {
    pub cfg: Config,
    pub listen: Vec<String>,
    pub matcher: ForceFallMatcher,
    pub dns: Vec<UpstreamSpec>,
    pub fall: Vec<UpstreamSpec>,
    /// The pplog server, if there is one.
    pub peer: Option<Arc<Peer>>,
    /// Entries that were skipped or replaced by a default, for whoever wrote
    /// them to see.
    pub warnings: Vec<String>,
}

impl Source {
    pub fn new(raw: RawArgs) -> Source {
        let path = nonempty(raw.get_str("config")).map(PathBuf::from);
        Source { raw, path }
    }

    /// The config file, if there is one.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The options given on the command line that shape the configuration.
    /// They win over the file, or add to it, so editing the file may not have
    /// the effect it seems to.
    pub fn overrides(&self) -> Vec<&'static str> {
        let own = ["config", "d", "debug", "version"];
        self.raw.names().filter(|n| !own.contains(n)).collect()
    }

    /// The config file as it is now; empty when there is none.
    pub fn read(&self) -> Result<Document, String> {
        match &self.path {
            Some(path) => Document::read(path).map_err(|e| format!("Error reading config: {e}")),
            None => Ok(Document::default()),
        }
    }

    pub fn plan(&self, doc: &Document) -> Result<Plan, String> {
        let mut warnings = Vec::new();
        let cfg = build_config(&self.raw, &doc.text, &mut warnings);
        let dns = upstream_specs(&cfg.dns, &mut warnings);
        let fall = upstream_specs(&cfg.fall, &mut warnings);
        if dns.is_empty() {
            return Err("Error: No valid DNS upstream (-dns)".to_string());
        }
        if fall.is_empty() {
            return Err("Error: No valid fallback DNS (-fall)".to_string());
        }
        check_out(&cfg.out)?;
        if cfg.qtime <= 0 {
            return Err(format!("Error: qtime must be positive (got {})", cfg.qtime));
        }
        Ok(Plan {
            listen: resolve_listen(&cfg),
            matcher: build_force_fall(&cfg)?,
            dns,
            fall,
            peer: pplog_peer(&cfg, &mut warnings),
            warnings,
            cfg,
        })
    }
}

/// Merge the config file's text with CLI flags. Precedence is uniform:
/// CLI (when explicitly given) > config file > default. Collection flags
/// (dns/fall/listen/…) append CLI entries after the file's.
fn build_config(raw: &RawArgs, file: &str, warnings: &mut Vec<String>) -> Config {
    let mut cfg = Config::default();
    parse_ini(file, &mut cfg, warnings);

    // Scalars: an explicitly-given CLI flag overrides the file.
    if raw.was_set("qtime") {
        if let Some(n) = raw.get_int("qtime") {
            cfg.qtime = n;
        }
    }
    if let Some(v) = nonempty(raw.get_str("aaaa")) {
        cfg.aaaa = v.to_string();
    }
    if let Some(v) = nonempty(raw.get_str("lite")) {
        cfg.lite = v.to_string();
    }
    if let Some(v) = nonempty(raw.get_str("out")) {
        cfg.out = v.to_string();
    }
    cfg.out = cfg.out.trim().to_string();

    // Collection flags: config entries first, then CLI entries appended.
    if let Some(v) = nonempty(raw.get_str("dns")) {
        cfg.dns.extend(split_csv_raw(v));
    }
    if let Some(v) = nonempty(raw.get_str("fall")) {
        cfg.fall.extend(split_csv_raw(v));
    }
    if let Some(v) = nonempty(raw.get_str("listen")) {
        cfg.listen.extend(split_csv_raw(v));
    }
    if let Some(v) = nonempty(raw.get_str("force_fall")) {
        cfg.force_fall.extend(split_csv_raw(v));
    }
    if let Some(v) = nonempty(raw.get_str("lease_file")) {
        cfg.lease_file.extend(split_csv_trim(v));
    }
    if let Some(v) = nonempty(raw.get_str("hosts_file")) {
        cfg.hosts_file.extend(split_csv_trim(v));
    }

    // pplog: CLI overrides config when provided.
    if let Some(v) = nonempty(raw.get_str("pplog_server")) {
        cfg.pplog_server = v.to_string();
    }
    if let Some(v) = nonempty(raw.get_str("pplog_uuid")) {
        cfg.pplog_uuid = v.to_string();
    }
    if let Some(n) = raw.get_int("pplog_level") {
        if n > 0 {
            cfg.pplog_level = n;
        }
    }

    // trust_rcode: CLI (when non-empty) clears and replaces the config value.
    if let Some(v) = nonempty(raw.get_str("trust_rcode")) {
        cfg.trust_rcode.clear();
        for s in v.split(',') {
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            match s.parse::<i32>() {
                Ok(n) => cfg.trust_rcode.push(n),
                Err(_) => warnings.push(format!("invalid trust_rcode value, skipping: {s}")),
            }
        }
    }

    // Tri-state booleans: CLI (explicit) > config (if set) > default true.
    if raw.was_set("boguspriv") {
        cfg.boguspriv = raw.get_bool("boguspriv").unwrap_or(true);
    } else if !cfg.boguspriv_set {
        cfg.boguspriv = true;
    }
    if raw.was_set("block_svcb") {
        cfg.block_svcb = raw.get_bool("block_svcb").unwrap_or(true);
    } else if !cfg.block_svcb_set {
        cfg.block_svcb = true;
    }

    // Normalize enum-like values (case-insensitive) with fallback.
    cfg.aaaa = cfg.aaaa.trim().to_ascii_lowercase();
    // Reported with the other warnings, through the logger once it is up:
    // stdout is /dev/null under -d, and a bare line there has no level.
    if !matches!(cfg.aaaa.as_str(), "no" | "yes" | "noerror") {
        warnings.push(format!(
            "invalid aaaa value {:?}, falling back to \"no\"",
            cfg.aaaa
        ));
        cfg.aaaa = "no".to_string();
    }
    cfg.lite = cfg.lite.trim().to_ascii_lowercase();
    if !matches!(cfg.lite.as_str(), "no" | "yes") {
        warnings.push(format!(
            "invalid lite value {:?}, falling back to \"yes\"",
            cfg.lite
        ));
        cfg.lite = "yes".to_string();
    }

    cfg
}

/// Turn `[dns]`/`[fall]` entries into upstream specs. An empty list means the
/// host's own DNS (`dns://%`). Malformed entries are skipped with a warning,
/// like any other invalid upstream.
fn upstream_specs(entries: &[String], warnings: &mut Vec<String>) -> Vec<UpstreamSpec> {
    if entries.is_empty() {
        return vec![UpstreamSpec::new(None, Target::Iface(Selector::Auto))];
    }
    entries
        .iter()
        .filter_map(|e| match parse_spec(e) {
            Ok(spec) => Some(spec),
            Err(msg) => {
                warnings.push(format!("skipping invalid upstream: {msg}"));
                None
            }
        })
        .collect()
}

/// One entry: `[<interface>@]<target>`, where the target is an address in any
/// accepted form or a `dns://` entry. No target form contains `@`, so the
/// first one always ends the interface name.
fn parse_spec(entry: &str) -> Result<UpstreamSpec, String> {
    let entry = entry.trim();
    let (device, target) = match entry.split_once('@') {
        None => (None, entry),
        Some((dev, target)) => {
            let dev = dev.trim();
            if !ifdns::valid_ifname(dev) {
                return Err(format!("{entry:?}: {dev:?} is not a valid interface name"));
            }
            let target = target.trim();
            if target.is_empty() {
                return Err(format!("{entry:?} names no upstream after the @"));
            }
            (Some(Arc::from(dev)), target)
        }
    };
    let target = match Selector::parse(target) {
        Some(sel) => Target::Iface(sel?),
        None => {
            let url = util::format_upstream_addr(target);
            Upstream::parse(&url)?;
            Target::Addr(url)
        }
    };
    Ok(UpstreamSpec::new(device, target))
}

/// `out` has to be a name `SO_BINDTODEVICE` can take (or empty, for unset).
fn check_out(out: &str) -> Result<(), String> {
    if !out.is_empty() && !ifdns::valid_ifname(out) {
        return Err(format!("Error: out={out:?} is not a valid interface name"));
    }
    Ok(())
}

/// The pplog server `[pplog]` names. Whatever is wrong with that section only
/// costs what it was to provide, never the DNS service.
fn pplog_peer(cfg: &Config, warnings: &mut Vec<String>) -> Option<Arc<Peer>> {
    if cfg.pplog_level != 0 && !(1..=5).contains(&cfg.pplog_level) {
        let level = cfg.pplog_level;
        warnings.push(format!(
            "pplog: level must be 1-5, got {level}; nothing is reported"
        ));
    }
    let uuid = parse_uuid(&cfg.pplog_uuid);
    if uuid.is_none() && !cfg.pplog_uuid.is_empty() {
        warnings.push("pplog: invalid UUID; pplog is off".to_string());
    }
    let peer = uuid
        .filter(|_| !cfg.pplog_server.is_empty())
        .map(|uuid| Arc::new(Peer::new(&cfg.pplog_server, uuid)));
    if peer.is_none() && cfg.remote_config != RemoteConfig::No {
        warnings.push("pplog: remote_config needs a uuid and a server; it is off".to_string());
    }
    peer
}

fn resolve_listen(cfg: &Config) -> Vec<String> {
    if cfg.listen.is_empty() {
        return sysinfo::get_private_ips();
    }
    let mut expanded = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for a in &cfg.listen {
        let a = sysinfo::ensure_listen_port(a);
        for e in sysinfo::expand_wildcard_listen(&a) {
            if seen.insert(e.clone()) {
                expanded.push(e);
            }
        }
    }
    expanded
}

fn build_force_fall(cfg: &Config) -> Result<ForceFallMatcher, String> {
    let (mut include, mut negate) = (Vec::new(), Vec::new());
    for s in &cfg.force_fall {
        let entry = forcefall::parse_force_fall_entry(s)
            .map_err(|e| format!("invalid force_fall entry {s:?}: {e}"))?;
        if entry.negated {
            negate.extend(entry.prefixes);
        } else {
            include.extend(entry.prefixes);
        }
    }
    Ok(ForceFallMatcher::new(&include, &negate))
}

fn nonempty(o: Option<&str>) -> Option<&str> {
    o.filter(|s| !s.is_empty())
}

/// Split on commas without trimming (for dns/fall/listen/force_fall CLI flags).
fn split_csv_raw(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.to_string()).collect()
}

/// Split on commas, trimming and dropping empties (lease_file/hosts_file).
fn split_csv_trim(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(args: &[&str]) -> Source {
        Source::new(crate::cli::parse(args.iter().map(|s| s.to_string())).unwrap())
    }

    /// What `args` and a config file reading `file` add up to.
    fn config(args: &[&str], file: &str) -> (Config, Vec<String>) {
        let mut warnings = Vec::new();
        let cfg = build_config(&source(args).raw, file, &mut warnings);
        (cfg, warnings)
    }

    #[test]
    fn cli_overrides_config_file() {
        let (cfg, _) = config(
            &["-qtime", "100", "-aaaa", "yes"],
            "[adv]\nqtime=300\naaaa=noerror\nlite=no\n",
        );
        assert_eq!(cfg.qtime, 100, "CLI qtime wins over file");
        assert_eq!(cfg.aaaa, "yes", "CLI aaaa wins over file");
        assert_eq!(cfg.lite, "no", "file value kept when CLI absent");
    }

    /// A value that falls back to its default is reported as a warning, the
    /// channel every other configuration complaint goes through.
    #[test]
    fn invalid_enum_values_fall_back_with_a_warning() {
        let (cfg, warnings) = config(&["-aaaa", "maybe", "-lite", "sometimes"], "");
        assert_eq!(cfg.aaaa, "no");
        assert_eq!(cfg.lite, "yes");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("aaaa") && w.contains("maybe")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("lite") && w.contains("sometimes")),
            "{warnings:?}"
        );
    }

    #[test]
    fn unconfigured_upstreams_mean_the_hosts_own_dns() {
        let shown = |entries: &[&str]| -> Vec<String> {
            let given: Vec<String> = entries.iter().map(|s| s.to_string()).collect();
            upstream_specs(&given, &mut Vec::new())
                .iter()
                .map(|s| s.to_string())
                .collect()
        };
        assert_eq!(shown(&[]), ["dns://%"]);
        assert!(upstream_specs(&[], &mut Vec::new())[0].device.is_none());
        assert_eq!(
            shown(&["10.0.0.8", "dns://eth0", "dns://", "dns://%"]),
            ["udp://10.0.0.8:53", "dns://eth0", "dns://%"],
            "a malformed dns:// entry is dropped, not defaulted"
        );
    }

    #[test]
    fn an_entry_may_name_the_interface_it_goes_out_of() {
        let spec = parse_spec(" eth0@10.10.10.8:53 ").unwrap();
        assert_eq!(spec.device.as_deref(), Some("eth0"));
        assert!(matches!(&spec.target, Target::Addr(a) if a == "udp://10.10.10.8:53"));
        for (entry, shown) in [
            ("eth0@10.10.10.8", "eth0@udp://10.10.10.8:53"),
            ("br-lan @ 10.10.10.8:5353", "br-lan@udp://10.10.10.8:5353"),
            ("eth0@tcp://1.1.1.1", "eth0@tcp://1.1.1.1:53"),
            ("eth0@::1", "eth0@udp://[::1]:53"),
            (
                "pppoe-wan@[2001:db8::1]:53",
                "pppoe-wan@udp://[2001:db8::1]:53",
            ),
            ("pppoe-wan@dns://%", "pppoe-wan@dns://%"),
            ("eth1@dns://wan", "eth1@dns://wan"),
            ("10.10.10.8", "udp://10.10.10.8:53"),
        ] {
            assert_eq!(parse_spec(entry).unwrap().to_string(), shown, "{entry}");
        }
        for bad in [
            "@10.10.10.8",
            "eth0@",
            "eth 0@10.10.10.8",
            "eth0:1@10.10.10.8",
            "udp://eth0@10.10.10.8",
            "abcdefghijklmnop@10.10.10.8",
            "eth0@dns://",
            "not-an-address",
            "https://1.1.1.1",
        ] {
            assert!(parse_spec(bad).is_err(), "{bad:?}");
        }
        let given: Vec<String> = ["@1.2.3.4", "eth0@1.2.3.4"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut warnings = Vec::new();
        let specs = upstream_specs(&given, &mut warnings);
        assert_eq!(specs.len(), 1, "the bad entry is skipped");
        assert_eq!(warnings.len(), 1, "and said to be: {warnings:?}");
    }

    #[test]
    fn out_must_be_a_kernel_interface_name() {
        assert!(check_out("").is_ok(), "unset");
        assert!(check_out("pppoe-wan").is_ok());
        assert!(check_out("abcdefghijklmno").is_ok(), "15 bytes fit");
        assert!(check_out("abcdefghijklmnop").is_err(), "16 do not");
        assert!(check_out("eth0 eth1").is_err());
        assert!(check_out("../x").is_err());
    }

    #[test]
    fn out_comes_from_the_cli_over_the_file() {
        const FILE: &str = "[adv]\nout=eth0\n";
        assert_eq!(config(&[], FILE).0.out, "eth0");
        assert_eq!(config(&["-out", "pppoe-wan"], FILE).0.out, "pppoe-wan");
    }

    /// Whatever cannot run is refused while planning, with nothing started.
    #[test]
    fn a_plan_refuses_what_could_not_run() {
        let plan = |file: &str| source(&[]).plan(&Document::new(file.to_string()));
        let ok = plan("[dns]\n10.0.0.8\nbogus\n[fall]\n10.0.0.9\n[adv]\nnope=1\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((ok.dns.len(), ok.fall.len()), (1, 1));
        assert_eq!(ok.warnings.len(), 2, "{:?}", ok.warnings);
        for bad in [
            "[dns]\nbogus\n",
            "[fall]\nbogus\n",
            "[adv]\nqtime=0\n",
            "[adv]\nout=eth0 eth1\n",
            "[force_fall]\n10.0.0.0/99\n",
        ] {
            assert!(plan(bad).is_err(), "{bad:?}");
        }
    }

    /// `(whether there is a server, warnings)` for a `[pplog]` section.
    #[test]
    fn a_broken_pplog_section_costs_only_pplog() {
        const UUID: &str = "uuid=00112233-4455-6677-8899-aabbccddeeff\n";
        let pplog = |lines: &str| {
            let plan = source(&[]).plan(&Document::new(format!("[pplog]\n{lines}")));
            let plan = plan.unwrap_or_else(|e| panic!("{e}"));
            (plan.peer.is_some(), plan.warnings.len())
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
    }

    #[test]
    fn overrides_name_the_flags_that_shape_the_configuration() {
        let given = source(&[
            "-qtime", "9", "-config", "/x", "-d", "-debug", "-dns", "1.1.1.1",
        ]);
        assert_eq!(given.overrides(), ["dns", "qtime"]);
        assert_eq!(given.path(), Some(Path::new("/x")));
        assert!(source(&["-config", ""]).path().is_none());
    }
}

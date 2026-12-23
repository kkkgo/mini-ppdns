// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! Configuration model + INI parser.
//!
//! The parser is hand-rolled (not a generic INI crate) to match the original
//! exactly: repeated lines accumulate, `[hook]` values are quote-trimmed,
//! inline `#` comments are stripped in `[hosts]`, a leading UTF-8 BOM is
//! dropped, and section names strip exactly one bracket per side.

use std::collections::HashMap;
use std::net::IpAddr;

/// Fully-resolved configuration (after CLI + file merge). The `*_set` flags
/// track whether a tri-state boolean was explicitly present in the file so the
/// CLI-vs-file-vs-default precedence can be applied by the caller.
#[derive(Debug, Clone)]
pub struct Config {
    pub dns: Vec<String>,
    pub fall: Vec<String>,
    pub listen: Vec<String>,
    pub force_fall: Vec<String>,
    pub qtime: i64,
    pub aaaa: String,
    pub lite: String,
    pub trust_rcode: Vec<i32>,
    /// Interface every upstream socket is bound to; empty for none.
    pub out: String,

    pub lease_file: Vec<String>,
    pub hosts_file: Vec<String>,
    pub boguspriv: bool,
    pub boguspriv_set: bool,
    pub block_svcb: bool,
    pub block_svcb_set: bool,

    pub pplog_uuid: String,
    pub pplog_server: String,
    pub pplog_level: i64,
    pub pplog_heart_beat: i64,
    /// What the pplog server may do to the config file.
    pub remote_config: RemoteConfig,

    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// The name a `[hosts]` address answers reverse lookups with: the first
    /// name on its line, as in a hosts file, and the latest line naming the
    /// address wins, as it does across a hosts file's lines.
    pub hosts_ptr: HashMap<IpAddr, String>,
    pub hook: Option<HookConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            dns: Vec::new(),
            fall: Vec::new(),
            listen: Vec::new(),
            force_fall: Vec::new(),
            qtime: 250,
            aaaa: "no".to_string(),
            lite: "yes".to_string(),
            trust_rcode: Vec::new(),
            out: String::new(),
            lease_file: Vec::new(),
            hosts_file: Vec::new(),
            boguspriv: true,
            boguspriv_set: false,
            block_svcb: true,
            block_svcb_set: false,
            pplog_uuid: String::new(),
            pplog_server: String::new(),
            pplog_level: 0,
            pplog_heart_beat: 0,
            remote_config: RemoteConfig::No,
            hosts: HashMap::new(),
            hosts_ptr: HashMap::new(),
            hook: None,
        }
    }
}

/// What the pplog server may do to the config file, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemoteConfig {
    /// Nothing: no control channel is opened.
    No,
    /// Read the file, and change all of it but the settings in [`LOCKED`].
    Yes,
    /// Change anything, `[hook]` commands included.
    Full,
}

#[derive(Debug, Clone)]
pub struct HookConfig {
    pub exec: String,
    pub exit_code: i32,
    pub exit_code_set: bool,
    pub keyword: String,
    pub sleep_time: i64,
    pub retry_time: i64,
    pub count: i64,
    pub switch_fall_exec: String,
    pub switch_main_exec: String,
}

impl Default for HookConfig {
    fn default() -> Self {
        HookConfig {
            exec: String::new(),
            exit_code: 0,
            exit_code_set: false,
            keyword: String::new(),
            sleep_time: 60,
            retry_time: 5,
            count: 10,
            switch_fall_exec: String::new(),
            switch_main_exec: String::new(),
        }
    }
}

/// The name a config line opens a section with, if it is a section header.
/// Strips exactly one bracket per side.
pub fn section_name(line: &str) -> Option<&str> {
    line.trim().strip_prefix('[')?.strip_suffix(']')
}

/// Every line of INI text that says something, trimmed, with the section it is
/// in. Whatever reads a config file does so through this, and so agrees on
/// what is in which section.
fn entries(text: &str) -> impl Iterator<Item = (&str, &str)> {
    // Drop a leading UTF-8 BOM if present (Windows editors add it).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut section = "";
    text.lines().filter_map(move |line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            return None;
        }
        if let Some(name) = section_name(line) {
            section = name;
            return None;
        }
        Some((section, line))
    })
}

/// Settings that [`RemoteConfig::Yes`] keeps in local hands, as section and
/// key, no key meaning the whole section: whatever runs a command, names a
/// file for this process to open, or decides who is in control.
const LOCKED: [(&str, &str); 6] = [
    ("hook", ""),
    ("adv", "lease_file"),
    ("adv", "hosts_file"),
    ("pplog", "uuid"),
    ("pplog", "server"),
    ("pplog", "remote_config"),
];

/// The first of the [`LOCKED`] settings that is not written the same way in
/// two versions of the config file.
///
/// This compares every line that sets one, not what they add up to: a line
/// that a later one overrides has no effect now, but would come into force the
/// day somebody on the device removes the later one.
pub fn locked_change(old: &str, new: &str) -> Option<String> {
    let lines = |text| {
        let mut set: [Vec<(&str, &str)>; LOCKED.len()] = Default::default();
        for (section, line) in entries(text) {
            let Some((k, v)) = split_kv(line) else {
                continue;
            };
            let is = |l: &(&str, &str)| l.0 == section && (l.1.is_empty() || l.1 == k);
            if let Some(i) = LOCKED.iter().position(is) {
                set[i].push((k, v));
            }
        }
        set
    };
    let changed = std::iter::zip(lines(old), lines(new)).position(|(old, new)| old != new)?;
    let (section, key) = LOCKED[changed];
    Some(format!("[{section}] {key}").trim_end().to_string())
}

/// Parse INI text into `cfg`, appending collection entries and overwriting
/// scalar keys. Non-fatal issues are pushed onto `warnings`.
pub fn parse_ini(text: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    for (section, line) in entries(text) {
        match section {
            "dns" => cfg.dns.push(line.to_string()),
            "fall" => cfg.fall.push(line.to_string()),
            "listen" => cfg.listen.push(line.to_string()),
            "force_fall" => cfg.force_fall.push(line.to_string()),
            "adv" => parse_adv(line, cfg, warnings),
            "hosts" => parse_hosts(line, cfg, warnings),
            "pplog" => parse_pplog(line, cfg, warnings),
            "hook" => parse_hook(line, cfg, warnings),
            other => warnings.push(format!("unknown config section, ignored: {other}")),
        }
    }
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    line.split_once('=').map(|(k, v)| (k.trim(), v.trim()))
}

fn parse_bool_word(v: &str) -> bool {
    let lv = v.to_ascii_lowercase();
    lv == "1" || lv == "yes" || lv == "true"
}

fn parse_adv(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    let Some((k, v)) = split_kv(line) else { return };
    match k {
        "qtime" => match v.parse::<i64>() {
            Ok(n) => cfg.qtime = n,
            Err(_) => warnings.push(format!("invalid qtime value, using default: {v}")),
        },
        "aaaa" => cfg.aaaa = v.to_string(),
        "lite" => cfg.lite = v.to_string(),
        "trust_rcode" => {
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
        "boguspriv" => {
            cfg.boguspriv = parse_bool_word(v);
            cfg.boguspriv_set = true;
        }
        "block_svcb" => {
            cfg.block_svcb = parse_bool_word(v);
            cfg.block_svcb_set = true;
        }
        "out" => cfg.out = v.to_string(),
        "lease_file" => append_csv(&mut cfg.lease_file, v),
        "hosts_file" => append_csv(&mut cfg.hosts_file, v),
        _ => warnings.push(format!("unknown config key in [adv], ignored: {k}")),
    }
}

fn append_csv(dst: &mut Vec<String>, v: &str) {
    for item in v.split(',') {
        let item = item.trim();
        if !item.is_empty() {
            dst.push(item.to_string());
        }
    }
}

fn parse_hosts(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    // Strip inline comment before tokenizing.
    let hosts_line = match line.split_once('#') {
        Some((head, _)) => head,
        None => line,
    };
    let fields: Vec<&str> = hosts_line.split_whitespace().collect();
    if fields.len() < 2 {
        return;
    }
    let ip: IpAddr = match fields[0].parse() {
        Ok(ip) => ip,
        Err(_) => {
            warnings.push(format!("invalid hosts IP, skipping: {line}"));
            return;
        }
    };
    let mut canonical = true;
    for domain in &fields[1..] {
        if *domain == "*" || domain.is_empty() {
            continue;
        }
        let base = domain
            .strip_suffix('.')
            .unwrap_or(domain)
            .to_ascii_lowercase();
        let key = format!("{base}.");
        if std::mem::take(&mut canonical) {
            cfg.hosts_ptr.insert(ip, key.clone());
        }
        // Same reason as the hosts-file loader: no duplicate RRs.
        let ips = cfg.hosts.entry(key).or_default();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
}

fn parse_pplog(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    let Some((k, v)) = split_kv(line) else { return };
    match k {
        "uuid" => cfg.pplog_uuid = v.to_string(),
        "server" => cfg.pplog_server = v.to_string(),
        "level" => match v.parse::<i64>() {
            Ok(n) => cfg.pplog_level = n,
            Err(_) => warnings.push(format!("invalid pplog level value, using default: {v}")),
        },
        "heart_beat" => match v.parse::<i64>() {
            Ok(n) if n >= 0 => cfg.pplog_heart_beat = n,
            _ => warnings.push(format!("invalid pplog heart_beat value, ignoring: {v}")),
        },
        "remote_config" => {
            cfg.remote_config = match v.to_ascii_lowercase().as_str() {
                "full" => RemoteConfig::Full,
                "no" | "0" | "false" => RemoteConfig::No,
                word if parse_bool_word(word) => RemoteConfig::Yes,
                _ => {
                    warnings.push(format!("invalid pplog remote_config value, using no: {v}"));
                    RemoteConfig::No
                }
            }
        }
        _ => warnings.push(format!("unknown config key in [pplog], ignored: {k}")),
    }
}

fn parse_hook(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    let Some((k, raw)) = split_kv(line) else {
        return;
    };
    // Trim surrounding double quotes.
    let v = raw.trim_matches('"');
    let hook = cfg.hook.get_or_insert_with(HookConfig::default);
    match k {
        "exec" => hook.exec = v.to_string(),
        "exit_code" => match v.parse::<i32>() {
            Ok(n) => {
                hook.exit_code = n;
                hook.exit_code_set = true;
            }
            Err(_) => warnings.push(format!("invalid hook exit_code value: {v}")),
        },
        "keyword" => hook.keyword = v.to_string(),
        "sleep_time" => match v.parse::<i64>() {
            Ok(n) if n > 0 => hook.sleep_time = n,
            _ => warnings.push(format!("invalid hook sleep_time value, using default: {v}")),
        },
        "retry_time" => match v.parse::<i64>() {
            Ok(n) if n > 0 => hook.retry_time = n,
            _ => warnings.push(format!("invalid hook retry_time value, using default: {v}")),
        },
        "count" => match v.parse::<i64>() {
            Ok(n) if n > 0 => hook.count = n,
            _ => warnings.push(format!("invalid hook count value, using default: {v}")),
        },
        "switch_fall_exec" => hook.switch_fall_exec = v.to_string(),
        "switch_main_exec" => hook.switch_main_exec = v.to_string(),
        _ => warnings.push(format!("unknown config key in [hook], ignored: {k}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `[hosts]` line's first name is the one its address answers reverse
    /// lookups with, like a hosts file's; a later line for the same address
    /// takes over, also like a hosts file's.
    #[test]
    fn a_hosts_line_records_its_first_name_as_the_reverse_name() {
        let (cfg, _) = parse_str(
            "[hosts]\n10.0.0.5 NAS.lan files.lan\n10.0.0.6 * Printer.lan. scan.lan\n\
             10.0.0.7 old.lan\n10.0.0.7 new.lan\n",
        );
        let ptr = |a: &str| cfg.hosts_ptr.get(&a.parse::<IpAddr>().unwrap()).cloned();
        assert_eq!(ptr("10.0.0.5").as_deref(), Some("nas.lan."));
        assert_eq!(
            ptr("10.0.0.6").as_deref(),
            Some("printer.lan."),
            "`*` is not a name"
        );
        assert_eq!(ptr("10.0.0.7").as_deref(), Some("new.lan."));
        assert!(
            cfg.hosts.contains_key("old.lan."),
            "the forward entry stays"
        );
    }

    #[test]
    fn a_hosts_entry_repeated_in_the_config_is_kept_once() {
        let (cfg, _) =
            parse_str("[hosts]\n10.0.0.5 dup.lan\n10.0.0.5 dup.lan alias.lan\n10.0.0.6 dup.lan\n");
        let ips = cfg.hosts.get("dup.lan.").expect("entry");
        assert_eq!(
            ips,
            &vec![
                "10.0.0.5".parse::<IpAddr>().unwrap(),
                "10.0.0.6".parse().unwrap()
            ],
            "a repeated line must not become a repeated record"
        );
        assert_eq!(cfg.hosts.get("alias.lan.").map(Vec::len), Some(1));
    }

    fn parse_str(contents: &str) -> (Config, Vec<String>) {
        let mut cfg = Config::default();
        let mut warnings = Vec::new();
        parse_ini(contents, &mut cfg, &mut warnings);
        (cfg, warnings)
    }

    #[test]
    fn full_config() {
        let ini = "\u{feff}# comment\n\
            [dns]\n10.10.10.8:53\n10.10.10.9:53\n\
            [fall]\n223.5.5.5:53\n\
            [listen]\n127.0.0.1:53\n\
            [force_fall]\n192.168.1.10\n^192.168.10.0/24\n\
            [adv]\nqtime=300\naaaa=noerror\nlite=no\ntrust_rcode=0,3\nboguspriv=0\nblock_svcb=no\nlease_file=/tmp/a.leases,/tmp/b.leases\nout=pppoe-wan\n\
            [hosts]\n1.2.3.4 example.com ALIAS.example.com # inline\n\
            [pplog]\nuuid=abc\nserver=192.168.1.100:9999\nlevel=3\nheart_beat=60\n\
            [hook]\nexec=\"curl -s http://x/\"\nexit_code=0\nkeyword=\"204\"\nsleep_time=30\ncount=5\n";
        let (cfg, warnings) = parse_str(ini);

        assert_eq!(cfg.dns, ["10.10.10.8:53", "10.10.10.9:53"]);
        assert_eq!(cfg.fall, ["223.5.5.5:53"]);
        assert_eq!(cfg.listen, ["127.0.0.1:53"]);
        assert_eq!(cfg.force_fall, ["192.168.1.10", "^192.168.10.0/24"]);
        assert_eq!(cfg.qtime, 300);
        assert_eq!(cfg.aaaa, "noerror");
        assert_eq!(cfg.lite, "no");
        assert_eq!(cfg.trust_rcode, [0, 3]);
        assert!(!cfg.boguspriv && cfg.boguspriv_set);
        assert!(!cfg.block_svcb && cfg.block_svcb_set);
        assert_eq!(cfg.lease_file, ["/tmp/a.leases", "/tmp/b.leases"]);
        assert_eq!(cfg.out, "pppoe-wan");

        // hosts: inline comment stripped; both aliases mapped, lower-cased + fqdn.
        assert_eq!(cfg.hosts.get("example.com.").map(|v| v.len()), Some(1),);
        assert!(cfg.hosts.contains_key("alias.example.com."));

        assert_eq!(cfg.pplog_uuid, "abc");
        assert_eq!(cfg.pplog_server, "192.168.1.100:9999");
        assert_eq!(cfg.pplog_level, 3);
        assert_eq!(cfg.pplog_heart_beat, 60);

        let hook = cfg.hook.expect("hook present");
        assert_eq!(hook.exec, "curl -s http://x/"); // quotes trimmed
        assert!(hook.exit_code_set && hook.exit_code == 0);
        assert_eq!(hook.keyword, "204");
        assert_eq!(hook.sleep_time, 30);
        assert_eq!(hook.count, 5);
        assert_eq!(hook.retry_time, 5); // default preserved

        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn dns_entries_are_kept_verbatim() {
        let (cfg, warnings) =
            parse_str("[dns]\ndns://%\n10.0.0.1\n[fall]\ndns://pppoe-wan\n[adv]\nout = eth0\n");
        assert_eq!(cfg.dns, ["dns://%", "10.0.0.1"]);
        assert_eq!(cfg.fall, ["dns://pppoe-wan"]);
        assert_eq!(cfg.out, "eth0");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn unknown_section_and_key_warn() {
        let (_, warnings) = parse_str("[mystery]\nfoo=bar\n[adv]\nbogus_key=1\n");
        assert!(warnings
            .iter()
            .any(|w| w.contains("unknown config section")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("unknown config key in [adv]")));
    }

    #[test]
    fn remote_config_is_off_unless_it_says_otherwise() {
        let mode = |v: &str| {
            let (cfg, warnings) = parse_str(&format!("[pplog]\nremote_config={v}\n"));
            (cfg.remote_config, warnings.len())
        };
        assert_eq!(parse_str("[pplog]\n").0.remote_config, RemoteConfig::No);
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
    }

    #[test]
    fn a_locked_setting_is_noticed_wherever_it_is_written() {
        const BASE: &str = "[dns]\n10.0.0.8\n[adv]\nqtime=250\nlease_file=/a\n\
            [pplog]\nuuid=u\nserver=s:1\nremote_config=yes\n[hosts]\n1.2.3.4 a.lan\n\
            [hook]\nexec=true\n";
        let change = |from: &str, to: &str| {
            let text = BASE.replace(from, to);
            assert_ne!(text, BASE, "{from:?} is not there to be replaced");
            locked_change(BASE, &text)
        };
        assert_eq!(locked_change(BASE, BASE), None);

        for (from, to) in [
            ("10.0.0.8", "10.0.0.9\ndns://%"),
            ("qtime=250", "qtime=300\nout=eth0\naaaa=yes"),
            ("server=s:1", "server=s:1\nlevel=4\nheart_beat=30"),
            ("1.2.3.4 a.lan", "# none"),
            ("exec=true", "# a comment\n\n  exec = true"),
            ("[dns]\n", "\u{feff}[dns]\r\n"),
            // Not a setting there, only a line that makes no sense.
            ("10.0.0.8", "10.0.0.8\nlease_file=/b"),
        ] {
            assert_eq!(change(from, to), None, "{to:?}");
        }

        for (from, to, what) in [
            ("exec=true", "exec=reboot", "[hook]"),
            ("exec=true", "exec=true # reboot", "[hook]"),
            ("exec=true", "exec=true\nswitch_main_exec=reboot", "[hook]"),
            ("[hook]\nexec=true\n", "", "[hook]"),
            (
                "10.0.0.8",
                "10.0.0.8\n[hook]\nretry_time=1\n[dns]",
                "[hook]",
            ),
            // Without effect as long as the later line is there.
            (
                "1.2.3.4 a.lan",
                "1.2.3.4 a.lan\n[hook]\nexec=x\n[hosts]",
                "[hook]",
            ),
            ("server=s:1", "server=evil:1\nserver=s:1", "[pplog] server"),
            (
                "lease_file=/a",
                "lease_file=/a\nlease_file=/dev/zero",
                "[adv] lease_file",
            ),
            ("qtime=250", "hosts_file=/etc/shadow", "[adv] hosts_file"),
            ("uuid=u", "uuid=v", "[pplog] uuid"),
            ("server=s:1", "server=evil:1", "[pplog] server"),
            (
                "remote_config=yes",
                "remote_config=full",
                "[pplog] remote_config",
            ),
            (
                "1.2.3.4 a.lan",
                "[pplog]\nremote_config=no",
                "[pplog] remote_config",
            ),
        ] {
            assert_eq!(change(from, to).as_deref(), Some(what), "{to:?}");
        }
    }
}

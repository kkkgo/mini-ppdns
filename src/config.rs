// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! What the config file can say.
//!
//! Repeated lines accumulate in a section that lists something, and in the
//! others the last one counts. A `[hook]` value may be quoted.

use ppdns_core::ini::{entries, is_yes, items, key_value, unquoted};
use ppdns_core::settings::{Hosts, Pplog};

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

    pub pplog: Pplog,
    pub hosts: Hosts,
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
            pplog: Pplog::default(),
            hosts: Hosts::default(),
            hook: None,
        }
    }
}

/// Settings that are only changed on the device unless `remote_config=full`,
/// as section and key: those that run a command or name a file for this process
/// to open.
pub const LOCKED: [(&str, &str); 3] = [("hook", ""), ("adv", "lease_file"), ("adv", "hosts_file")];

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
            "hosts" => cfg.hosts.parse(line, warnings),
            "pplog" => cfg.pplog.parse(line, warnings),
            "hook" => parse_hook(line, cfg, warnings),
            other => warnings.push(format!("unknown config section, ignored: {other}")),
        }
    }
}

fn parse_adv(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    let Some((k, v)) = key_value(line) else {
        return;
    };
    match k {
        "qtime" => match v.parse::<i64>() {
            Ok(n) => cfg.qtime = n,
            Err(_) => warnings.push(format!("invalid qtime value, using default: {v}")),
        },
        "aaaa" => cfg.aaaa = v.to_string(),
        "lite" => cfg.lite = v.to_string(),
        "trust_rcode" => {
            cfg.trust_rcode.clear();
            for s in items(v) {
                match s.parse::<i32>() {
                    Ok(n) => cfg.trust_rcode.push(n),
                    Err(_) => warnings.push(format!("invalid trust_rcode value, skipping: {s}")),
                }
            }
        }
        "boguspriv" => {
            cfg.boguspriv = is_yes(v);
            cfg.boguspriv_set = true;
        }
        "block_svcb" => {
            cfg.block_svcb = is_yes(v);
            cfg.block_svcb_set = true;
        }
        "out" => cfg.out = v.to_string(),
        "lease_file" => cfg.lease_file.extend(items(v).map(String::from)),
        "hosts_file" => cfg.hosts_file.extend(items(v).map(String::from)),
        _ => warnings.push(format!("unknown config key in [adv], ignored: {k}")),
    }
}

fn parse_hook(line: &str, cfg: &mut Config, warnings: &mut Vec<String>) {
    let Some((k, raw)) = key_value(line) else {
        return;
    };
    let v = unquoted(raw);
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
        let addresses = &cfg.hosts.addresses;
        assert_eq!(addresses.get("example.com.").map(|v| v.len()), Some(1));
        assert!(addresses.contains_key("alias.example.com."));

        assert_eq!(cfg.pplog.uuid, "abc");
        assert_eq!(cfg.pplog.server, "192.168.1.100:9999");
        assert_eq!(cfg.pplog.level, 3);
        assert_eq!(cfg.pplog.heart_beat, 60);

        let hook = cfg.hook.expect("hook present");
        assert_eq!(hook.exec, "curl -s http://x/"); // quotes trimmed
        assert!(hook.exit_code_set && hook.exit_code == 0);
        assert_eq!(hook.keyword, "204");
        assert_eq!(hook.sleep_time, 30);
        assert_eq!(hook.count, 5);
        assert_eq!(hook.retry_time, 5); // default preserved

        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    /// A command is run by a shell, so a quote it loses is a syntax error, and
    /// a check that cannot run looks like a dead main DNS.
    #[test]
    fn only_the_quotes_around_a_whole_hook_value_are_dropped() {
        for (written, meant) in [
            (r#"test "a b" = "a b""#, r#"test "a b" = "a b""#),
            (r#""test "a b" = "a b"""#, r#"test "a b" = "a b""#),
            (r#""nslookup example.com""#, "nslookup example.com"),
            (r#"sh -c "exit 0""#, r#"sh -c "exit 0""#),
            (r#""/opt/my check" -q"#, r#""/opt/my check" -q"#),
            (r#"""#, r#"""#),
            (r#""""#, ""),
        ] {
            let (cfg, _) = parse_str(&format!("[hook]\nexec={written}\n"));
            assert_eq!(cfg.hook.unwrap().exec, meant, "written as {written}");
        }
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
    fn what_runs_or_opens_something_is_locked() {
        const BASE: &str = "[adv]\nqtime=250\nlease_file=/a\n[hook]\nexec=true\n";
        let change = |from, to| ppdns_core::ini::changed(&LOCKED, BASE, &BASE.replace(from, to));
        assert_eq!(change("qtime=250", "qtime=300\nout=eth0"), None);
        for (from, to, what) in [
            ("exec=true", "exec=reboot", "[hook]"),
            ("exec=true", "exec=true\nretry_time=1", "[hook]"),
            ("lease_file=/a", "lease_file=/b", "[adv] lease_file"),
            ("qtime=250", "hosts_file=/etc/shadow", "[adv] hosts_file"),
        ] {
            assert_eq!(change(from, to).as_deref(), Some(what), "{to:?}");
        }
    }
}

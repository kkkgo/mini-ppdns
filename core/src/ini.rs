// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

//! The form of a config file: `[name]` opens a section, and each line in it is
//! one entry, `key=value` or something else that the section takes. Lines that
//! begin with `#` or `;` are comments.
//!
//! What is what in a file is decided here and nowhere else, so that a program
//! and whoever edits its file for it always agree.

/// The name a config line opens a section with, if it is a section header.
/// Strips exactly one bracket per side.
pub fn section_name(line: &str) -> Option<&str> {
    line.trim().strip_prefix('[')?.strip_suffix(']')
}

/// Every line of a config file that says something, trimmed, with the section
/// it is in.
pub fn entries(text: &str) -> impl Iterator<Item = (&str, &str)> {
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

pub fn key_value(line: &str) -> Option<(&str, &str)> {
    line.split_once('=').map(|(k, v)| (k.trim(), v.trim()))
}

pub fn is_yes(value: &str) -> bool {
    ["1", "yes", "true"]
        .iter()
        .any(|yes| value.eq_ignore_ascii_case(yes))
}

/// The items of a comma-separated list.
pub fn items(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// `value` without the pair of double quotes around it, if it has both. Quotes
/// inside a command belong to the command, wherever they are.
pub fn unquoted(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// The first of `settings`, given as section and key, no key meaning the whole
/// section, that is not written the same way in two versions of a file.
///
/// This compares every line that sets one, not what they add up to: a line
/// that a later one overrides has no effect now, but would come into force the
/// day somebody on the device removes the later one.
pub fn changed(settings: &[(&str, &str)], old: &str, new: &str) -> Option<String> {
    let lines = |text| {
        let mut set: Vec<Vec<(&str, &str)>> = vec![Vec::new(); settings.len()];
        for (section, line) in entries(text) {
            // In a section that is a list, a line is not a setting but an item.
            let (k, v) = key_value(line).unwrap_or((line, ""));
            let is = |s: &(&str, &str)| s.0 == section && (s.1.is_empty() || s.1 == k);
            if let Some(i) = settings.iter().position(is) {
                set[i].push((k, v));
            }
        }
        set
    };
    let changed = std::iter::zip(lines(old), lines(new)).position(|(old, new)| old != new)?;
    let (section, key) = settings[changed];
    Some(format!("[{section}] {key}").trim_end().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_belongs_to_the_section_above_it() {
        let text = "\u{feff}early\n[a]\r\n one = 1 \r\n# not = this\n;nor this\n\n[b]\n\
                    two\n[c] three\n[a]\nfour=\n";
        assert_eq!(
            entries(text).collect::<Vec<_>>(),
            [
                ("", "early"),
                ("a", "one = 1"),
                ("b", "two"),
                ("b", "[c] three"),
                ("a", "four="),
            ]
        );
        assert_eq!(key_value("one = 1"), Some(("one", "1")));
        assert_eq!(key_value("four="), Some(("four", "")));
        assert_eq!(key_value("a = b = c"), Some(("a", "b = c")));
        assert_eq!(key_value("two"), None);
    }

    #[test]
    fn values_are_taken_apart() {
        for (value, yes) in [("1", true), ("YES", true), ("True", true)] {
            assert_eq!(is_yes(value), yes, "{value}");
        }
        for value in ["", "0", "no", "y", "yes please"] {
            assert!(!is_yes(value), "{value}");
        }
        assert_eq!(items(" a, ,b ,").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(items("").count(), 0);
        for (value, bare) in [
            (r#""a b""#, "a b"),
            (r#"sh -c "x""#, r#"sh -c "x""#),
            (r#"""#, r#"""#),
            (r#""""#, ""),
        ] {
            assert_eq!(unquoted(value), bare, "{value}");
        }
    }

    #[test]
    fn a_setting_is_noticed_wherever_it_is_written() {
        const BASE: &str = "[dns]\n10.0.0.8\n[adv]\nqtime=250\nlease_file=/a\n[hook]\nexec=true\n";
        let settings = [("hook", ""), ("adv", "lease_file")];
        let change = |from: &str, to: &str| {
            let text = BASE.replace(from, to);
            assert_ne!(text, BASE, "{from:?} is not there to be replaced");
            changed(&settings, BASE, &text)
        };
        assert_eq!(changed(&settings, BASE, BASE), None);

        for (from, to) in [
            ("10.0.0.8", "10.0.0.9\ndns://%"),
            ("qtime=250", "qtime=300\nout=eth0\naaaa=yes"),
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
            ("exec=true", "exec=true\nan item of a list", "[hook]"),
            ("[hook]\nexec=true\n", "", "[hook]"),
            (
                "10.0.0.8",
                "10.0.0.8\n[hook]\nretry_time=1\n[dns]",
                "[hook]",
            ),
            // Without effect as long as the later line is there.
            ("qtime=250", "[hook]\nexec=x\n[adv]", "[hook]"),
            (
                "lease_file=/a",
                "lease_file=/a\nlease_file=/dev/zero",
                "[adv] lease_file",
            ),
        ] {
            assert_eq!(change(from, to).as_deref(), Some(what), "{to:?}");
        }
    }
}

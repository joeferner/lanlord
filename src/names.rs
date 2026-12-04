//! Local DNS domains in device names: `nas.home.arpa`, `tv.lan` and
//! `host.fritz.box` name devices `nas`, `tv` and `host`.
//!
//! A suffix is removed only if it is a known local domain: the built-in
//! [`BUILT_IN`] ones, the search domains of this host's resolver
//! (`/etc/resolv.conf`, usually the router's domain) and the
//! `local_domains` setting. Cutting at the first dot instead would break
//! names people typed (`Mr. Smith's TV`), and a name with a domain nobody
//! listed (`my.device`) is left as it is.

use std::sync::OnceLock;

/// Domains home routers and resolvers use for the local network.
pub const BUILT_IN: &[&str] = &[
    "home.arpa",
    "local",
    "lan",
    "home",
    "localdomain",
    "internal",
    "intranet",
    "private",
    "fritz.box",
];

/// Most domains the `local_domains` setting takes.
pub const MAX_LOCAL_DOMAINS: usize = 32;

/// The resolver's search domains (`search` and `domain` lines of
/// `/etc/resolv.conf`), read once.
pub fn system_domains() -> &'static [String] {
    static DOMAINS: OnceLock<Vec<String>> = OnceLock::new();
    DOMAINS.get_or_init(|| {
        let domains = std::fs::read_to_string("/etc/resolv.conf")
            .map(|conf| resolv_conf_domains(&conf))
            .unwrap_or_default();
        if !domains.is_empty() {
            tracing::info!(
                ?domains,
                "resolver search domains are removed from device names"
            );
        }
        domains
    })
}

/// The search domains in a `resolv.conf`.
fn resolv_conf_domains(conf: &str) -> Vec<String> {
    let mut domains: Vec<String> = Vec::new();
    for line in conf.lines() {
        let mut words = line.split_whitespace();
        if matches!(words.next(), Some("search" | "domain")) {
            for d in words.filter_map(normalize_domain) {
                if !domains.contains(&d) {
                    domains.push(d);
                }
            }
        }
    }
    domains
}

/// A domain as the setting stores it: lowercase, without leading `*.` or
/// `.` and trailing `.`. `None` if it is not a domain name.
pub fn normalize_domain(s: &str) -> Option<String> {
    let d = s
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    let valid = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    valid.then_some(d)
}

/// `name` without a local domain at its end: the longest of [`BUILT_IN`],
/// the resolver's and `extra` that matches (ignoring case), so
/// `host.fritz.box` loses `fritz.box`, not `box`. A trailing dot goes too.
/// The name as it is if none matches, or nothing would be left.
pub fn strip_local_domain<'a>(name: &'a str, extra: &[String]) -> &'a str {
    strip_with(name, extra, system_domains())
}

fn strip_with<'a>(name: &'a str, extra: &[String], system: &[String]) -> &'a str {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    let lower = trimmed.to_ascii_lowercase();
    let best = BUILT_IN
        .iter()
        .copied()
        .chain(system.iter().map(String::as_str))
        .chain(extra.iter().map(String::as_str))
        .filter(|d| {
            lower.len() > d.len() + 1
                && lower.ends_with(d)
                && lower.as_bytes()[lower.len() - d.len() - 1] == b'.'
        })
        .map(str::len)
        .max();
    match best {
        // ASCII lowercasing keeps byte offsets, so the cut is at the same
        // place in the original.
        Some(len) => trimmed[..trimmed.len() - len - 1].trim_end(),
        None => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip<'a>(name: &'a str, extra: &[&str]) -> &'a str {
        let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
        strip_with(name, &extra, &["corp.example".to_string()])
    }

    #[test]
    fn local_domains_go() {
        assert_eq!(strip("nas.home.arpa", &[]), "nas");
        assert_eq!(strip("tv.lan", &[]), "tv");
        assert_eq!(strip("printer.local.", &[]), "printer");
        assert_eq!(strip("host.fritz.box", &[]), "host");
        assert_eq!(strip("NAS.Home.Arpa", &[]), "NAS");
        // From the resolver, and from the setting.
        assert_eq!(strip("build01.corp.example", &[]), "build01");
        assert_eq!(strip("pi.ferner.home", &["ferner.home"]), "pi");
        // The longest match: not just `home`.
        assert_eq!(strip("pi.ferner.home", &[]), "pi.ferner");
    }

    #[test]
    fn other_names_stay() {
        for name in [
            "Mr. Smith's TV",
            "my.device",
            "lan",
            ".lan",
            "home.arpa",
            "nas",
            "printerlan",
            "Living Room",
        ] {
            assert_eq!(strip(name, &[]), name);
        }
    }

    #[test]
    fn domains_are_normalized() {
        assert_eq!(
            normalize_domain(" *.Ferner.Home. ").as_deref(),
            Some("ferner.home")
        );
        assert_eq!(normalize_domain(".lan").as_deref(), Some("lan"));
        for bad in ["", ".", "a..b", "has space", "ümlaut.de", "x/y"] {
            assert_eq!(normalize_domain(bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_resolv_conf() {
        let conf =
            "# comment\nnameserver 192.168.1.1\nsearch ferner.home lan\ndomain Ferner.Home\n";
        assert_eq!(resolv_conf_domains(conf), ["ferner.home", "lan"]);
        assert!(resolv_conf_domains("nameserver 10.0.0.1\n").is_empty());
    }
}

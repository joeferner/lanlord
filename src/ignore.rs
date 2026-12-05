//! The ignore list: MACs, addresses and subnets lanlord does not track.
//!
//! Entries are written in the `ignore_list` setting, one of:
//! - a MAC in any notation (`AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`), stored
//!   lowercase and colon-separated,
//! - an IPv4 address (`192.168.1.50`),
//! - an IPv4 subnet (`172.17.0.0/16`), stored as its network address.
//!
//! A host that matches is skipped by sweeps and passive sightings, so no
//! device is added for it. A device that already exists and matches (by any
//! of its MACs or addresses) is marked `ignored`: it is hidden from the
//! device list, events and metrics and is never marked offline, and its
//! history is kept. Removing the entry brings it back.
//!
//! Hosts are matched after lanlord adds this machine itself to a sweep's
//! results, so its own entry can be ignored too (on a Docker bridge network
//! its MAC is not a real one).

use std::net::Ipv4Addr;

use ipnetwork::Ipv4Network;

/// The most entries the list may hold.
pub const MAX_ENTRIES: usize = 256;

/// One entry, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Mac(String),
    Net(Ipv4Network),
}

/// A parsed ignore list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IgnoreList {
    entries: Vec<Entry>,
}

/// An entry as stored, or `None` if it is not a MAC, address or subnet.
pub fn normalize_entry(raw: &str) -> Option<String> {
    parse_entry(raw).map(|e| match e {
        Entry::Mac(mac) => mac,
        Entry::Net(net) if net.prefix() == 32 => net.ip().to_string(),
        Entry::Net(net) => format!("{}/{}", net.network(), net.prefix()),
    })
}

fn parse_entry(raw: &str) -> Option<Entry> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return Some(Entry::Net(Ipv4Network::new(ip, 32).ok()?));
    }
    if raw.contains('/') {
        let net: Ipv4Network = raw.parse().ok()?;
        return Some(Entry::Net(
            Ipv4Network::new(net.network(), net.prefix()).ok()?,
        ));
    }
    crate::mac::normalize(raw).map(Entry::Mac)
}

impl IgnoreList {
    /// Parses stored entries; ones that do not parse are skipped (settings
    /// are validated before they are stored).
    pub fn new(entries: &[String]) -> Self {
        Self {
            entries: entries.iter().filter_map(|e| parse_entry(e)).collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether the normalized `mac` is listed.
    pub fn has_mac(&self, mac: &str) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e, Entry::Mac(m) if m == mac))
    }

    /// Whether `ip` is listed or inside a listed subnet. Text that is not an
    /// IPv4 address matches nothing.
    pub fn has_ip(&self, ip: &str) -> bool {
        let Ok(ip) = ip.parse::<Ipv4Addr>() else {
            return false;
        };
        self.entries
            .iter()
            .any(|e| matches!(e, Entry::Net(n) if n.contains(ip)))
    }

    /// Whether a host with the normalized `mac` seen at any of `ips` is
    /// ignored.
    pub fn matches<'a>(&self, mac: &str, ips: impl IntoIterator<Item = &'a str>) -> bool {
        self.has_mac(mac) || ips.into_iter().any(|ip| self.has_ip(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_entries() {
        let n = |s: &str| normalize_entry(s);
        assert_eq!(n("AA-BB-CC-DD-EE-FF").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(n("aabb.ccdd.eeff").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(n(" 192.168.1.50 ").as_deref(), Some("192.168.1.50"));
        assert_eq!(n("172.17.3.4/16").as_deref(), Some("172.17.0.0/16"));
        assert_eq!(n("10.0.0.7/32").as_deref(), Some("10.0.0.7"));
        for bad in ["", "router", "10.0.0.0/33", "1.2.3", "aa:bb:cc", "::1"] {
            assert_eq!(n(bad), None, "{bad}");
        }
    }

    #[test]
    fn matches_macs_addresses_and_subnets() {
        let list = IgnoreList::new(&[
            "aa:bb:cc:dd:ee:ff".into(),
            "192.168.1.50".into(),
            "172.17.0.0/16".into(),
        ]);
        assert!(list.matches("aa:bb:cc:dd:ee:ff", ["192.168.1.2"]));
        assert!(list.matches("11:22:33:44:55:66", ["192.168.1.50"]));
        assert!(list.matches("11:22:33:44:55:66", ["192.168.1.2", "172.17.200.1"]));
        assert!(!list.matches("11:22:33:44:55:66", ["192.168.1.51", "172.18.0.1"]));
        assert!(!list.matches("11:22:33:44:55:66", []));
        assert!(!list.has_ip("not an ip"));
        assert!(IgnoreList::new(&[]).is_empty());
    }
}

//! The address map (IPAM-lite): which addresses of the subnet are in use,
//! reserved, handed out by DHCP or free, so that a new device can be given
//! one that nothing else will claim.

use std::{fmt, net::Ipv4Addr};

use ipnetwork::Ipv4Network;

/// Most DHCP pools the `dhcp_pools` setting holds.
pub const MAX_POOLS: usize = 16;

/// An inclusive range of IPv4 addresses, e.g. a DHCP pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
}

impl Range {
    /// Reads `192.168.1.100-192.168.1.199` (spaces allowed), a subnet
    /// (`192.168.1.128/25`, all of its addresses) or one address. `None` if
    /// it is none of these or the range runs backwards.
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if let Some((a, b)) = raw.split_once('-') {
            let (start, end) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
            return (start <= end).then_some(Self { start, end });
        }
        if raw.contains('/') {
            let net: Ipv4Network = raw.parse().ok()?;
            let net = Ipv4Network::new(net.network(), net.prefix()).ok()?;
            return Some(Self {
                start: net.network(),
                end: net.broadcast(),
            });
        }
        let ip = raw.parse().ok()?;
        Some(Self { start: ip, end: ip })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (self.start..=self.end).contains(&ip)
    }
}

impl fmt::Display for Range {
    /// `start-end`, the form the setting stores.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

/// A pool as the setting stores it (`start-end`); `None` if unreadable.
pub fn normalize_pool(raw: &str) -> Option<String> {
    Range::parse(raw).map(|r| r.to_string())
}

/// The addresses of `cidr` a host can have: all but the network and
/// broadcast addresses (a /31 or /32 has no such addresses).
pub fn hosts(cidr: Ipv4Network) -> impl Iterator<Item = Ipv4Addr> {
    let (first, last) = (u32::from(cidr.network()), u32::from(cidr.broadcast()));
    let (first, last) = if cidr.prefix() >= 31 {
        (first, last)
    } else {
        (first + 1, last - 1)
    };
    (first..=last).map(Ipv4Addr::from)
}

/// The first host address of `cidr` that is not `taken` and lies outside
/// every pool: one that can be given to a device by hand.
pub fn first_free(
    cidr: Ipv4Network,
    pools: &[Range],
    taken: impl Fn(Ipv4Addr) -> bool,
) -> Option<Ipv4Addr> {
    hosts(cidr).find(|&ip| !taken(ip) && !pools.iter().any(|p| p.contains(ip)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_pools() {
        let n = normalize_pool;
        assert_eq!(
            n("192.168.1.100-192.168.1.199").as_deref(),
            Some("192.168.1.100-192.168.1.199")
        );
        assert_eq!(
            n(" 10.0.0.5 - 10.0.0.9 ").as_deref(),
            Some("10.0.0.5-10.0.0.9")
        );
        assert_eq!(
            n("192.168.1.130/25").as_deref(),
            Some("192.168.1.128-192.168.1.255")
        );
        assert_eq!(n("10.0.0.7").as_deref(), Some("10.0.0.7-10.0.0.7"));
        for bad in [
            "",
            "pool",
            "10.0.0.9-10.0.0.5",
            "10.0.0.1-",
            "10.0.0.0/33",
            "::1",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
    }

    #[test]
    fn hosts_skip_network_and_broadcast() {
        let all: Vec<_> = hosts("192.168.1.0/30".parse().unwrap()).collect();
        assert_eq!(all, [ip("192.168.1.1"), ip("192.168.1.2")]);
        assert_eq!(hosts("10.0.0.0/31".parse().unwrap()).count(), 2);
        assert_eq!(hosts("10.0.0.0/22".parse().unwrap()).count(), 1022);
    }

    #[test]
    fn first_free_skips_taken_and_pools() {
        let cidr = "192.168.1.0/24".parse().unwrap();
        let pools = [Range::parse("192.168.1.3-192.168.1.9").unwrap()];
        let taken = |a: Ipv4Addr| a == ip("192.168.1.1") || a == ip("192.168.1.2");
        assert_eq!(first_free(cidr, &pools, taken), Some(ip("192.168.1.10")));
        let full = [Range::parse("192.168.1.0/24").unwrap()];
        assert_eq!(first_free(cidr, &full, |_| false), None);
    }
}

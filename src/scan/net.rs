//! Choosing the interface and subnet to scan.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, bail};
use ipnetwork::{IpNetwork, Ipv4Network};
use pnet_datalink::{MacAddr, NetworkInterface};

use crate::config::ScanConfig;

/// Larger subnets would take too long to sweep (and are unusual for one LAN).
pub const MIN_PREFIX: u8 = 16;

/// The resolved scan target.
#[derive(Debug, Clone)]
pub struct Target {
    pub interface: NetworkInterface,
    /// Our own MAC on that interface (ARP sender hardware address).
    pub mac: MacAddr,
    /// Our own IPv4 address in the subnet (ARP sender protocol address).
    pub ip: Ipv4Addr,
    pub cidr: Ipv4Network,
}

impl Target {
    pub fn resolve(cfg: &ScanConfig) -> anyhow::Result<Self> {
        let interfaces = pnet_datalink::interfaces();
        let name = match &cfg.interface {
            Some(name) => name.clone(),
            None => default_route_interface()
                .or_else(|| {
                    interfaces
                        .iter()
                        .find(|i| usable(i) && ipv4_networks(i).next().is_some())
                        .map(|i| i.name.clone())
                })
                .context("no network interface with an IPv4 address found; set scan.interface")?,
        };
        let Some(interface) = interfaces.iter().find(|i| i.name == name).cloned() else {
            let names: Vec<_> = interfaces.iter().map(|i| i.name.as_str()).collect();
            bail!(
                "interface {name} not found (available: {})",
                names.join(", ")
            );
        };
        if !interface.is_up() {
            bail!("interface {name} is down");
        }
        let mac = interface
            .mac
            .filter(|m| *m != MacAddr::zero())
            .with_context(|| {
                format!("interface {name} has no MAC address (ARP needs Ethernet or Wi-Fi)")
            })?;

        let (ip, cidr) = match cfg.cidr {
            Some(cidr) => {
                // Normalize "192.168.1.5/24" to "192.168.1.0/24".
                let cidr = Ipv4Network::new(cidr.network(), cidr.prefix())?;
                let ip = ipv4_networks(&interface)
                    .map(|n| n.ip())
                    .find(|ip| cidr.contains(*ip))
                    .with_context(|| format!("interface {name} has no address in {cidr}"))?;
                (ip, cidr)
            }
            None => {
                let net = ipv4_networks(&interface)
                    .next()
                    .with_context(|| format!("interface {name} has no IPv4 address"))?;
                (net.ip(), Ipv4Network::new(net.network(), net.prefix())?)
            }
        };
        if cidr.prefix() < MIN_PREFIX {
            bail!(
                "subnet {cidr} is too large to sweep; set scan.cidr to a /{MIN_PREFIX} or smaller"
            );
        }
        Ok(Self {
            interface,
            mac,
            ip,
            cidr,
        })
    }
}

fn usable(i: &NetworkInterface) -> bool {
    i.is_up() && !i.is_loopback() && i.mac.is_some_and(|m| m != MacAddr::zero())
}

fn ipv4_networks(i: &NetworkInterface) -> impl Iterator<Item = Ipv4Network> + '_ {
    i.ips.iter().filter_map(|n| match n {
        IpNetwork::V4(n) => Some(*n),
        IpNetwork::V6(_) => None,
    })
}

/// The addresses to probe: every host address of `cidr` (see [`is_host`]).
pub fn hosts(cidr: Ipv4Network) -> impl Iterator<Item = Ipv4Addr> {
    cidr.iter().filter(move |ip| is_host(cidr, *ip))
}

/// Whether `ip` can be a host's address in `cidr`: inside it, and not its
/// network or broadcast address (which /31 and /32 do not have). Senders
/// claiming any other address are ignored: a confused device can answer ARP
/// from the broadcast address, and devices from other subnets show up on a
/// shared segment.
pub fn is_host(cidr: Ipv4Network, ip: Ipv4Addr) -> bool {
    cidr.contains(ip) && (cidr.prefix() > 30 || (ip != cidr.network() && ip != cidr.broadcast()))
}

pub fn in_subnet(cidr: Ipv4Network, ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if cidr.contains(v4))
}

/// The interface of the default IPv4 route with the lowest metric (Linux).
fn default_route_interface() -> Option<String> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_default_route(&table)
}

/// Parses `/proc/net/route`: columns Iface, Destination, Gateway, Flags,
/// RefCnt, Use, Metric, Mask, ...
fn parse_default_route(table: &str) -> Option<String> {
    const RTF_UP: u32 = 0x1;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            let metric: u32 = f.get(6)?.parse().ok()?;
            (f[1] == "00000000" && *f.get(7)? == "00000000" && flags & RTF_UP != 0)
                .then(|| (metric, f[0].to_string()))
        })
        .min()
        .map(|(_, iface)| iface)
}

/// The default gateway on interface `iface` (lowest metric), from
/// `/proc/net/route`.
pub fn default_gateway(iface: &str) -> Option<Ipv4Addr> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_gateway(&table, iface)
}

/// Parses `/proc/net/route` (see [`parse_default_route`]) for the gateway
/// of `iface`'s default route. Addresses are hex in host (little-endian)
/// byte order.
fn parse_gateway(table: &str, iface: &str) -> Option<Ipv4Addr> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let flags = u32::from_str_radix(f.get(3)?, 16).ok()?;
            let metric: u32 = f.get(6)?.parse().ok()?;
            let gateway = u32::from_str_radix(f.get(2)?, 16).ok()?;
            (f[0] == iface
                && f[1] == "00000000"
                && *f.get(7)? == "00000000"
                && flags & (RTF_UP | RTF_GATEWAY) == RTF_UP | RTF_GATEWAY)
                .then(|| (metric, Ipv4Addr::from(gateway.swap_bytes())))
        })
        .min()
        .map(|(_, gw)| gw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_of_an_interface() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlo1\t00000000\t0144A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            enp57s0u1\t00000000\tFE44A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            enp57s0u1\t0044A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(
            parse_gateway(table, "wlo1"),
            Some(Ipv4Addr::new(192, 168, 68, 1))
        );
        assert_eq!(
            parse_gateway(table, "enp57s0u1"),
            Some(Ipv4Addr::new(192, 168, 68, 254))
        );
        assert_eq!(parse_gateway(table, "eth9"), None);
    }

    #[test]
    fn picks_lowest_metric_default_route() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
            wlo1\t00000000\t0144A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            enp57s0u1\t00000000\t0144A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            enp57s0u1\t0044A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(parse_default_route(table).as_deref(), Some("enp57s0u1"));
        assert_eq!(parse_default_route("Iface\tDestination\n"), None);
    }

    #[test]
    fn host_enumeration() {
        let net: Ipv4Network = "192.168.1.0/24".parse().unwrap();
        let all: Vec<_> = hosts(net).collect();
        assert_eq!(all.len(), 254);
        assert_eq!(all[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(all[253], Ipv4Addr::new(192, 168, 1, 254));

        assert_eq!(hosts("10.0.0.0/31".parse().unwrap()).count(), 2);
        assert_eq!(hosts("10.0.0.5/32".parse().unwrap()).count(), 1);
    }

    #[test]
    fn host_addresses() {
        let net: Ipv4Network = "192.168.68.0/22".parse().unwrap();
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert!(is_host(net, ip("192.168.68.1")));
        // Inside a /22, .255 and .0 of the middle /24s are host addresses.
        assert!(is_host(net, ip("192.168.69.255")));
        assert!(is_host(net, ip("192.168.70.0")));
        assert!(!is_host(net, ip("192.168.68.0")), "network address");
        assert!(!is_host(net, ip("192.168.71.255")), "broadcast address");
        assert!(!is_host(net, ip("192.168.72.1")), "another subnet");
        assert!(!is_host(net, ip("255.255.255.255")));

        let p2p: Ipv4Network = "10.0.0.0/31".parse().unwrap();
        assert!(is_host(p2p, ip("10.0.0.0")) && is_host(p2p, ip("10.0.0.1")));
        let single: Ipv4Network = "10.0.0.5/32".parse().unwrap();
        assert!(is_host(single, ip("10.0.0.5")) && !is_host(single, ip("10.0.0.6")));
    }
}

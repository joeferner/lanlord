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

/// The addresses to probe: all of `cidr` except the network and broadcast
/// addresses (which /31 and /32 do not have).
pub fn hosts(cidr: Ipv4Network) -> impl Iterator<Item = Ipv4Addr> {
    let network = cidr.network();
    let broadcast = cidr.broadcast();
    let skip_edges = cidr.prefix() <= 30;
    cidr.iter()
        .filter(move |ip| !skip_edges || (*ip != network && *ip != broadcast))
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

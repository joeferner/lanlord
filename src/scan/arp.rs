//! ARP over raw Ethernet frames (needs `CAP_NET_RAW`): the sweep and the
//! passive listener.
//!
//! A [`Listener`] reads every ARP packet on the interface for as long as it
//! is open. Each sender with a host address in the subnet (see
//! [`super::net::is_host`]) (a device asking for the gateway, an
//! answer to anyone's request, a gratuitous announcement) is passed to its
//! callback as a passive sighting. A sweep sends a who-has request to every
//! address in the subnet through the listener and collects the senders the
//! listener sees while it runs, so replies and other ARP traffic during the
//! sweep both count. While a sweep runs, senders go to the sweep only: its
//! results are written moments later anyway.
//!
//! A host with two interfaces on the subnet may answer for each of its
//! addresses from both MACs ("ARP flux", Linux's default `arp_ignore = 0`).
//! The sweep keeps every address each MAC claims and [`resolve_flux`] picks
//! one per MAC.

use std::{
    collections::{HashMap, HashSet},
    io,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use pnet_datalink::{Channel, DataLinkReceiver, DataLinkSender, MacAddr};
use pnet_packet::{
    MutablePacket, Packet,
    arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket},
    ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket},
};

use super::net::{Target, hosts, is_host};

/// Tuning for one sweep.
#[derive(Debug, Clone)]
pub struct SweepOptions {
    /// Request rounds; a second round catches hosts that dropped the first.
    pub rounds: u32,
    /// Pause between requests, to avoid flooding the LAN and the switch.
    pub packet_interval: Duration,
    /// How long to keep listening after the last request.
    pub reply_wait: Duration,
}

impl Default for SweepOptions {
    fn default() -> Self {
        Self {
            rounds: 2,
            packet_interval: Duration::from_millis(2),
            reply_wait: Duration::from_secs(2),
        }
    }
}

/// Hosts found by a sweep: MAC → IPv4. Includes this machine itself.
pub type SweepHosts = HashMap<MacAddr, Ipv4Addr>;

/// Every address each MAC sent during a sweep, the most recent last.
type Claims = HashMap<MacAddr, Vec<Ipv4Addr>>;

/// Called for every ARP sender in the subnet but this machine, except while
/// a sweep runs, from the listener's thread: (MAC, IPv4). Must not block.
pub type OnSighting = Box<dyn Fn(MacAddr, Ipv4Addr) + Send + Sync>;

/// Reads ARP packets on one interface from its own thread until dropped.
pub struct Listener {
    target: Target,
    tx: Mutex<Box<dyn DataLinkSender>>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    stop: AtomicBool,
    /// What the sweep in progress has seen; `None` between sweeps.
    sweep: Mutex<Option<Claims>>,
}

impl Listener {
    /// Opens a raw socket on `target`'s interface and starts listening.
    pub fn open(target: &Target, on_sighting: OnSighting) -> anyhow::Result<Self> {
        let (tx, mut rx) = match open(target) {
            Ok(channel) => channel,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => bail!(
                "no permission to open a raw socket on {}: run as root or grant CAP_NET_RAW \
                 (e.g. `sudo setcap cap_net_raw,cap_net_admin+eip <lanlord binary>`)",
                target.interface.name
            ),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("cannot open a raw socket on {}", target.interface.name)
                });
            }
        };
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            sweep: Mutex::new(None),
        });
        let thread = {
            let shared = Arc::clone(&shared);
            let (own_mac, cidr) = (target.mac, target.cidr);
            thread::Builder::new()
                .name("arp-rx".into())
                .spawn(move || {
                    while !shared.stop.load(Ordering::Relaxed) {
                        match rx.next() {
                            Ok(frame) => {
                                if let Some((mac, ip)) = parse_arp_sender(frame)
                                    && counts(own_mac, cidr, mac, ip)
                                {
                                    let mut sweep = shared.sweep.lock().unwrap();
                                    match sweep.as_mut() {
                                        Some(claims) => {
                                            let ips = claims.entry(mac).or_default();
                                            ips.retain(|seen| *seen != ip);
                                            ips.push(ip);
                                        }
                                        None => {
                                            drop(sweep);
                                            on_sighting(mac, ip);
                                        }
                                    }
                                }
                            }
                            Err(err) if err.kind() == io::ErrorKind::TimedOut => {}
                            Err(err) => {
                                tracing::warn!("ARP receive error: {err}");
                                thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }
                })?
        };
        Ok(Self {
            target: target.clone(),
            tx: Mutex::new(tx),
            shared,
            thread: Some(thread),
        })
    }

    /// The interface, address and subnet it listens on.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Runs one blocking sweep of the subnet. One at a time: a second sweep
    /// started while one runs would share its hosts.
    pub fn sweep(&self, opts: &SweepOptions) -> anyhow::Result<SweepHosts> {
        let target = &self.target;
        *self.shared.sweep.lock().unwrap() = Some(Claims::new());
        let mut frame = [0u8; 42];
        let mut send_error = None;
        {
            let mut tx = self.tx.lock().unwrap();
            'rounds: for _ in 0..opts.rounds {
                for ip in hosts(target.cidr).filter(|ip| *ip != target.ip) {
                    build_request(&mut frame, target.mac, target.ip, ip);
                    match tx.send_to(&frame, None) {
                        Some(Ok(())) => {}
                        Some(Err(err)) => {
                            send_error = Some(err);
                            break 'rounds;
                        }
                        None => {
                            send_error = Some(io::Error::other("send buffer full"));
                            break 'rounds;
                        }
                    }
                    thread::sleep(opts.packet_interval);
                }
            }
        }
        if send_error.is_none() {
            thread::sleep(opts.reply_wait);
        }
        let found = self.shared.sweep.lock().unwrap().take();
        if let Some(err) = send_error {
            return Err(err).context("sending ARP requests failed");
        }
        let mut found = resolve_flux(found.unwrap_or_default());
        // We never answer our own requests, but this machine is on the network too.
        found.insert(target.mac, target.ip);
        Ok(found)
    }
}

/// Picks one address per MAC from everything each MAC claimed in a sweep.
///
/// A MAC that claims one address keeps it. A MAC that claims several (ARP
/// flux: one host answering for all its addresses on each interface) drops
/// those that another MAC claims alone, since that MAC is the interface
/// that owns them, then prefers what no other MAC claims at all. Ties and
/// leftovers go to the address it sent last, as before.
fn resolve_flux(claims: Claims) -> SweepHosts {
    let mut claimants: HashMap<Ipv4Addr, Vec<MacAddr>> = HashMap::new();
    for (mac, ips) in &claims {
        for ip in ips {
            claimants.entry(*ip).or_default().push(*mac);
        }
    }
    let owned: HashSet<Ipv4Addr> = claims
        .values()
        .filter_map(|ips| match ips.as_slice() {
            [ip] => Some(*ip),
            _ => None,
        })
        .collect();
    claims
        .into_iter()
        .filter_map(|(mac, ips)| {
            let last = *ips.last()?;
            if ips.len() == 1 {
                return Some((mac, last));
            }
            let free: Vec<Ipv4Addr> = ips
                .iter()
                .copied()
                .filter(|ip| !owned.contains(ip))
                .collect();
            let ip = free
                .iter()
                .rev()
                .find(|ip| claimants[ip].len() == 1)
                .or(free.last())
                .copied()
                .unwrap_or(last);
            tracing::debug!("ARP flux: {mac} claimed {ips:?}, keeping {ip}");
            Some((mac, ip))
        })
        .collect()
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // Reads time out every 100 ms, so this is quick.
            let _ = thread.join();
        }
    }
}

/// Whether an ARP sender counts as a device: not this machine, and with a
/// host address in the subnet (not its network or broadcast address, see
/// [`is_host`]).
fn counts(own_mac: MacAddr, cidr: ipnetwork::Ipv4Network, mac: MacAddr, ip: Ipv4Addr) -> bool {
    mac != own_mac && is_host(cidr, ip)
}

/// Opens a raw Ethernet channel on the target interface; reads time out
/// every 100 ms so callers can check their deadlines.
fn open(target: &Target) -> io::Result<(Box<dyn DataLinkSender>, Box<dyn DataLinkReceiver>)> {
    let config = pnet_datalink::Config {
        read_timeout: Some(Duration::from_millis(100)),
        ..Default::default()
    };
    match pnet_datalink::channel(&target.interface, config)? {
        Channel::Ethernet(tx, rx) => Ok((tx, rx)),
        _ => Err(io::Error::other(format!(
            "unsupported channel type on {}",
            target.interface.name
        ))),
    }
}

/// Asks who has `ip` now and returns the MAC that answers within `wait`, or
/// `None` if nobody does. The request is repeated a few times within `wait`.
///
/// Unlike a stored IP, the answer cannot be stale: only the host that holds
/// the address right now replies. Errors are those of opening the raw socket
/// (`PermissionDenied` without `CAP_NET_RAW`) or sending.
pub fn probe(target: &Target, ip: Ipv4Addr, wait: Duration) -> io::Result<Option<MacAddr>> {
    const TRIES: u32 = 3;
    if ip == target.ip {
        return Ok(Some(target.mac));
    }
    let (mut tx, mut rx) = open(target)?;
    let mut frame = [0u8; 42];
    build_request(&mut frame, target.mac, target.ip, ip);
    let start = Instant::now();
    let mut sent = 0;
    while start.elapsed() < wait {
        if sent < TRIES && start.elapsed() >= wait * sent / TRIES {
            tx.send_to(&frame, None)
                .unwrap_or_else(|| Err(io::Error::other("send buffer full")))?;
            sent += 1;
        }
        match rx.next() {
            Ok(frame) => {
                if let Some((mac, from)) = parse_arp_sender(frame)
                    && from == ip
                    && mac != target.mac
                {
                    return Ok(Some(mac));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {}
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

/// Writes an Ethernet broadcast frame with an ARP who-has request for `target_ip`.
fn build_request(buf: &mut [u8; 42], src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) {
    let mut eth = MutableEthernetPacket::new(&mut buf[..]).expect("buffer fits an Ethernet header");
    eth.set_destination(MacAddr::broadcast());
    eth.set_source(src_mac);
    eth.set_ethertype(EtherTypes::Arp);

    let mut arp = MutableArpPacket::new(eth.payload_mut()).expect("buffer fits an ARP packet");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherTypes::Ipv4);
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(src_mac);
    arp.set_sender_proto_addr(src_ip);
    arp.set_target_hw_addr(MacAddr::zero());
    arp.set_target_proto_addr(target_ip);
}

/// Returns the sender of an ARP request or reply, ignoring probes from
/// unconfigured hosts (sender IP 0.0.0.0).
fn parse_arp_sender(frame: &[u8]) -> Option<(MacAddr, Ipv4Addr)> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    if arp.get_hardware_type() != ArpHardwareTypes::Ethernet
        || arp.get_protocol_type() != EtherTypes::Ipv4
    {
        return None;
    }
    let op = arp.get_operation();
    if op != ArpOperations::Reply && op != ArpOperations::Request {
        return None;
    }
    let (mac, ip) = (arp.get_sender_hw_addr(), arp.get_sender_proto_addr());
    (ip != Ipv4Addr::UNSPECIFIED && mac != MacAddr::zero() && mac != MacAddr::broadcast())
        .then_some((mac, ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_through_parser() {
        let mac = MacAddr::new(0x02, 0, 0, 0, 0, 1);
        let mut frame = [0u8; 42];
        build_request(
            &mut frame,
            mac,
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
        );

        let eth = EthernetPacket::new(&frame).unwrap();
        assert_eq!(eth.get_destination(), MacAddr::broadcast());
        let arp = ArpPacket::new(eth.payload()).unwrap();
        assert_eq!(arp.get_operation(), ArpOperations::Request);
        assert_eq!(arp.get_target_proto_addr(), Ipv4Addr::new(192, 168, 1, 20));

        assert_eq!(
            parse_arp_sender(&frame),
            Some((mac, Ipv4Addr::new(192, 168, 1, 10)))
        );
    }

    fn mac(last: u8) -> MacAddr {
        MacAddr::new(2, 0, 0, 0, 0, last)
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 68, last)
    }

    #[test]
    fn flux_gives_shared_ip_to_its_only_claimant() {
        // Laptop on a dock: ethernet owns .68; Wi-Fi owns .62 but also
        // answers for .68, seen last.
        let (eth, wifi) = (mac(1), mac(2));
        let claims = Claims::from([(eth, vec![ip(68)]), (wifi, vec![ip(62), ip(68)])]);
        let hosts = resolve_flux(claims);
        assert_eq!(hosts, SweepHosts::from([(eth, ip(68)), (wifi, ip(62))]));
    }

    #[test]
    fn flux_both_ways_falls_back_to_last_seen() {
        // Both interfaces answer for both addresses; neither claims one
        // alone, so nothing is unambiguous and each keeps what it sent last.
        let (a, b) = (mac(1), mac(2));
        let claims = Claims::from([(a, vec![ip(20), ip(10)]), (b, vec![ip(10), ip(20)])]);
        let hosts = resolve_flux(claims);
        assert_eq!(hosts, SweepHosts::from([(a, ip(10)), (b, ip(20))]));
    }

    #[test]
    fn no_flux_is_unchanged() {
        let claims = Claims::from([
            (mac(1), vec![ip(1)]),
            (mac(2), vec![ip(2)]),
            (mac(3), vec![ip(3)]),
        ]);
        let hosts = resolve_flux(claims);
        assert_eq!(
            hosts,
            SweepHosts::from([(mac(1), ip(1)), (mac(2), ip(2)), (mac(3), ip(3))])
        );
    }

    #[test]
    fn several_unshared_ips_keep_the_last_seen() {
        // One interface with two addresses of its own (an alias).
        let claims = Claims::from([(mac(1), vec![ip(5), ip(6)])]);
        assert_eq!(resolve_flux(claims), SweepHosts::from([(mac(1), ip(6))]));
    }

    #[test]
    fn senders_that_count() {
        let own = MacAddr::new(2, 0, 0, 0, 0, 1);
        let other = MacAddr::new(2, 0, 0, 0, 0, 2);
        let cidr = "192.168.68.0/24".parse().unwrap();
        let ip = |last: u8| Ipv4Addr::new(192, 168, 68, last);
        assert!(counts(own, cidr, other, ip(20)));
        assert!(!counts(own, cidr, own, ip(20)), "this machine");
        // A Google Home hub was seen answering from the broadcast address.
        assert!(!counts(own, cidr, other, ip(255)));
        assert!(!counts(own, cidr, other, ip(0)));
        assert!(
            !counts(own, cidr, other, Ipv4Addr::new(10, 0, 0, 5)),
            "another subnet"
        );
    }

    #[test]
    fn ignores_probes_and_non_arp() {
        let mut frame = [0u8; 42];
        build_request(
            &mut frame,
            MacAddr::new(2, 0, 0, 0, 0, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_eq!(parse_arp_sender(&frame), None);

        frame[12] = 0x08; // EtherType IPv4
        frame[13] = 0x00;
        assert_eq!(parse_arp_sender(&frame), None);
    }
}

//! ARP over raw Ethernet frames (needs `CAP_NET_RAW`): the sweep and the
//! passive listener.
//!
//! A [`Listener`] reads every ARP packet on the interface for as long as it
//! is open. Each sender with a host address in the subnet (see
//! [`super::net::is_host`]) (a device asking for the gateway, an
//! answer to this machine's request, a gratuitous announcement) is passed to
//! its callback as a passive sighting. A sweep sends a who-has request to
//! every address in the subnet through the listener and collects the senders
//! the listener sees while it runs, so replies and other ARP traffic during
//! the sweep both count. While a sweep runs, senders go to the sweep only: its
//! results are written moments later anyway.
//!
//! Then the devices that were online before the sweep and have not answered
//! are asked again, a few times, with requests sent to their own MAC rather
//! than to everyone. A Wi-Fi device in power save often sleeps through
//! broadcasts: the access point sends those only at set times. Frames to one
//! device are kept for it until it wakes up, so it still answers those.
//!
//! The socket does not put the interface in promiscuous mode: requests and
//! announcements are broadcast and the answers this machine waits for are
//! sent to it, so all of them arrive anyway. Promiscuous mode would only add
//! answers between other hosts that a switch happens to flood, and turning it
//! on and off logs "entered/left promiscuous mode" in the kernel log every
//! time a socket opens or closes ([`probe`] opens one per call).
//!
//! A host with two interfaces on the subnet may answer for each of its
//! addresses from both MACs ("ARP flux", Linux's default `arp_ignore = 0`).
//! The sweep keeps every address each MAC claims and [`resolve_flux`] sorts
//! out which are whose.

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
use ipnetwork::Ipv4Network;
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
    /// Broadcast rounds; a second round catches hosts that dropped the
    /// first. See [`SweepOptions::for_subnet`].
    pub rounds: u32,
    /// Pause between requests, to avoid flooding the LAN and the switch.
    pub packet_interval: Duration,
    /// How long to keep listening after the last request.
    pub reply_wait: Duration,
    /// Hosts expected to answer (online before the sweep): MAC and address.
    /// Those that did not answer the broadcasts are asked again by unicast.
    /// Only the first [`MAX_RETRIED`] are.
    pub expected: Vec<(MacAddr, Ipv4Addr)>,
    /// Unicast rounds for expected hosts that did not answer.
    pub retry_rounds: u32,
    /// How long each unicast round listens for answers.
    pub retry_wait: Duration,
}

/// The most hosts a sweep asks again by unicast, so a large subnet with
/// many devices gone at once does not stretch the sweep.
pub const MAX_RETRIED: usize = 256;

impl Default for SweepOptions {
    fn default() -> Self {
        Self {
            rounds: 2,
            packet_interval: Duration::from_millis(2),
            reply_wait: Duration::from_secs(2),
            expected: Vec::new(),
            retry_rounds: 3,
            retry_wait: Duration::from_millis(1500),
        }
    }
}

/// Subnets with a prefix shorter than this (more than 1022 hosts) get one
/// broadcast round: a second would double a sweep that already takes long,
/// and the hosts it is for are mostly the ones online before the sweep,
/// which are asked again by unicast anyway.
pub const TWO_ROUNDS_MIN_PREFIX: u8 = 22;

/// How much longer than asked a pause between requests takes (scheduler
/// overshoot: about 5% for 2 ms on an idle machine), for estimates.
const SLEEP_OVERSHOOT: f64 = 1.1;

impl SweepOptions {
    /// The defaults, with one broadcast round on a large subnet (see
    /// [`TWO_ROUNDS_MIN_PREFIX`]).
    pub fn for_subnet(cidr: Ipv4Network) -> Self {
        let rounds = if cidr.prefix() < TWO_ROUNDS_MIN_PREFIX {
            1
        } else {
            2
        };
        Self {
            rounds,
            ..Default::default()
        }
    }

    /// About how long a sweep of `cidr` takes at most: every request
    /// round, the wait for replies, and full unicast retries.
    pub fn estimate(&self, cidr: Ipv4Network) -> Duration {
        let hosts = hosts(cidr).count().saturating_sub(1) as u32;
        let retried = hosts.min(MAX_RETRIED as u32);
        let sending = self.packet_interval * (self.rounds * hosts + self.retry_rounds * retried);
        sending.mul_f64(SLEEP_OVERSHOOT) + self.reply_wait + self.retry_wait * self.retry_rounds
    }
}

/// What a sweep found.
#[derive(Debug, Default)]
pub struct Swept {
    pub hosts: SweepHosts,
    /// Expected hosts that missed the broadcasts and were asked by unicast.
    pub retried: u32,
    /// Of those, how many answered.
    pub recovered: u32,
}

/// Hosts found by a sweep: MAC → the IPv4 addresses it holds, in numeric
/// order. Includes this machine itself.
pub type SweepHosts = HashMap<MacAddr, Vec<Ipv4Addr>>;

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
                "no permission to open a raw socket on {}: {}",
                target.interface.name,
                crate::health::raw_socket_hint()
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
    pub fn sweep(&self, opts: &SweepOptions) -> anyhow::Result<Swept> {
        let target = &self.target;
        *self.shared.sweep.lock().unwrap() = Some(Claims::new());
        let mut frame = [0u8; 42];
        let mut send_error = None;
        {
            let mut tx = self.tx.lock().unwrap();
            'rounds: for _ in 0..opts.rounds {
                for ip in hosts(target.cidr).filter(|ip| *ip != target.ip) {
                    build_request(&mut frame, target.mac, target.ip, ip);
                    if let Err(err) = send(tx.as_mut(), &frame) {
                        send_error = Some(err);
                        break 'rounds;
                    }
                    thread::sleep(opts.packet_interval);
                }
            }
        }
        let (mut retried, mut recovered) = (0, 0);
        if send_error.is_none() {
            thread::sleep(opts.reply_wait);
            let mut missing = self.missing(opts);
            retried = missing.len() as u32;
            for _ in 0..opts.retry_rounds {
                if missing.is_empty() {
                    break;
                }
                // The broadcasts went out: a failure here ends the retries,
                // not the sweep.
                let sent = {
                    let mut tx = self.tx.lock().unwrap();
                    missing.iter().try_for_each(|&(mac, ip)| {
                        build_unicast_request(&mut frame, target.mac, target.ip, mac, ip);
                        send(tx.as_mut(), &frame)?;
                        thread::sleep(opts.packet_interval);
                        Ok::<_, io::Error>(())
                    })
                };
                if let Err(err) = sent {
                    tracing::warn!("sending unicast ARP requests failed: {err}");
                    break;
                }
                thread::sleep(opts.retry_wait);
                missing = self.still_missing(missing);
            }
            recovered = retried - missing.len() as u32;
            if retried > 0 {
                tracing::debug!(
                    retried,
                    recovered,
                    "asked hosts that missed the broadcasts again"
                );
            }
        }
        let found = self.shared.sweep.lock().unwrap().take();
        if let Some(err) = send_error {
            return Err(err).context("sending ARP requests failed");
        }
        let mut hosts = resolve_flux(found.unwrap_or_default());
        // We never answer our own requests, but this machine is on the network too.
        hosts.insert(target.mac, vec![target.ip]);
        Ok(Swept {
            hosts,
            retried,
            recovered,
        })
    }

    /// The expected hosts (up to [`MAX_RETRIED`]) whose MAC has sent nothing
    /// in the sweep so far.
    fn missing(&self, opts: &SweepOptions) -> Vec<(MacAddr, Ipv4Addr)> {
        let claims = self.shared.sweep.lock().unwrap();
        let claims = claims.as_ref().expect("a sweep is running");
        retry_targets(&opts.expected, claims, self.target.mac)
    }

    /// Those of `hosts` whose MAC has still sent nothing.
    fn still_missing(&self, mut hosts: Vec<(MacAddr, Ipv4Addr)>) -> Vec<(MacAddr, Ipv4Addr)> {
        let claims = self.shared.sweep.lock().unwrap();
        let claims = claims.as_ref().expect("a sweep is running");
        hosts.retain(|(mac, _)| !claims.contains_key(mac));
        hosts
    }
}

/// The expected hosts to ask again: not this machine, not heard from in
/// the sweep, each MAC once, at most [`MAX_RETRIED`].
fn retry_targets(
    expected: &[(MacAddr, Ipv4Addr)],
    claims: &Claims,
    own_mac: MacAddr,
) -> Vec<(MacAddr, Ipv4Addr)> {
    let mut seen = HashSet::new();
    expected
        .iter()
        .filter(|(mac, _)| *mac != own_mac && !claims.contains_key(mac) && seen.insert(*mac))
        .take(MAX_RETRIED)
        .copied()
        .collect()
}

/// Picks each MAC's addresses from everything each MAC claimed in a sweep.
///
/// A MAC keeps every address that no other MAC claims: one host can hold
/// several (a VM host on a trunk, an interface with an alias). A MAC with
/// none of those (ARP flux: one host answering for all its addresses on
/// each interface) gets one address: not one that another MAC claims alone,
/// since that MAC is the interface that owns it, and of the rest the one it
/// sent last. Addresses are in numeric order.
fn resolve_flux(claims: Claims) -> SweepHosts {
    let mut claimants: HashMap<Ipv4Addr, HashSet<MacAddr>> = HashMap::new();
    for (mac, ips) in &claims {
        for ip in ips {
            claimants.entry(*ip).or_default().insert(*mac);
        }
    }
    let owned: HashSet<Ipv4Addr> = claims
        .values()
        .filter_map(|ips| {
            let first = *ips.first()?;
            ips.iter().all(|ip| *ip == first).then_some(first)
        })
        .collect();
    claims
        .into_iter()
        .filter_map(|(mac, ips)| {
            let last = *ips.last()?;
            let mut own: Vec<Ipv4Addr> = ips
                .iter()
                .copied()
                .filter(|ip| claimants[ip].len() == 1)
                .collect();
            own.sort();
            own.dedup();
            if !own.is_empty() {
                if own.len() < ips.len() {
                    tracing::debug!("ARP flux: {mac} claimed {ips:?}, keeping {own:?}");
                }
                return Some((mac, own));
            }
            let ip = ips
                .iter()
                .rev()
                .find(|ip| !owned.contains(ip))
                .copied()
                .unwrap_or(last);
            tracing::debug!("ARP flux: {mac} claimed {ips:?}, keeping {ip}");
            Some((mac, vec![ip]))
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
fn counts(own_mac: MacAddr, cidr: Ipv4Network, mac: MacAddr, ip: Ipv4Addr) -> bool {
    mac != own_mac && is_host(cidr, ip)
}

/// Opens a raw Ethernet channel on the target interface; reads time out
/// every 100 ms so callers can check their deadlines.
fn open(target: &Target) -> io::Result<(Box<dyn DataLinkSender>, Box<dyn DataLinkReceiver>)> {
    match pnet_datalink::channel(&target.interface, channel_config())? {
        Channel::Ethernet(tx, rx) => Ok((tx, rx)),
        _ => Err(io::Error::other(format!(
            "unsupported channel type on {}",
            target.interface.name
        ))),
    }
}

/// The raw channel's settings. Not promiscuous: see the module docs.
fn channel_config() -> pnet_datalink::Config {
    pnet_datalink::Config {
        read_timeout: Some(Duration::from_millis(100)),
        promiscuous: false,
        ..Default::default()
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
            send(tx.as_mut(), &frame)?;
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

fn send(tx: &mut dyn DataLinkSender, frame: &[u8]) -> io::Result<()> {
    tx.send_to(frame, None)
        .unwrap_or_else(|| Err(io::Error::other("send buffer full")))
}

/// Writes an Ethernet broadcast frame with an ARP who-has request for `target_ip`.
fn build_request(buf: &mut [u8; 42], src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) {
    build_frame(buf, MacAddr::broadcast(), src_mac, src_ip, target_ip);
}

/// Writes a frame to `dst_mac` alone with an ARP who-has request for
/// `target_ip` (as a host does to check that an entry in its ARP cache is
/// still good).
fn build_unicast_request(
    buf: &mut [u8; 42],
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    dst_mac: MacAddr,
    target_ip: Ipv4Addr,
) {
    build_frame(buf, dst_mac, src_mac, src_ip, target_ip);
}

fn build_frame(
    buf: &mut [u8; 42],
    dst_mac: MacAddr,
    src_mac: MacAddr,
    src_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
) {
    let mut eth = MutableEthernetPacket::new(&mut buf[..]).expect("buffer fits an Ethernet header");
    eth.set_destination(dst_mac);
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

    /// pnet defaults to promiscuous; the kernel then logs each socket's open
    /// and close (lanlord #78).
    #[test]
    fn channel_is_not_promiscuous() {
        assert!(!channel_config().promiscuous);
    }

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

    #[test]
    fn unicast_request_goes_to_one_mac() {
        let (me, phone) = (
            MacAddr::new(2, 0, 0, 0, 0, 1),
            MacAddr::new(2, 0, 0, 0, 0, 9),
        );
        let mut frame = [0u8; 42];
        build_unicast_request(
            &mut frame,
            me,
            Ipv4Addr::new(192, 168, 1, 10),
            phone,
            Ipv4Addr::new(192, 168, 1, 20),
        );
        let eth = EthernetPacket::new(&frame).unwrap();
        assert_eq!(eth.get_destination(), phone);
        let arp = ArpPacket::new(eth.payload()).unwrap();
        assert_eq!(arp.get_operation(), ArpOperations::Request);
        assert_eq!(arp.get_target_hw_addr(), MacAddr::zero());
        assert_eq!(arp.get_target_proto_addr(), Ipv4Addr::new(192, 168, 1, 20));
    }

    #[test]
    fn retries_go_to_expected_hosts_not_heard_from() {
        let own = mac(1);
        let claims = Claims::from([(mac(2), vec![ip(2)])]);
        let expected = [
            (own, ip(1)),
            (mac(2), ip(2)),
            (mac(3), ip(3)),
            (mac(3), ip(33)),
            (mac(4), ip(4)),
        ];
        assert_eq!(
            retry_targets(&expected, &claims, own),
            [(mac(3), ip(3)), (mac(4), ip(4))]
        );
        let many: Vec<_> = (0..300u16)
            .map(|i| (MacAddr::new(2, 1, 0, 0, (i >> 8) as u8, i as u8), ip(5)))
            .collect();
        assert_eq!(retry_targets(&many, &Claims::new(), own).len(), MAX_RETRIED);
    }

    #[test]
    fn large_subnets_get_one_broadcast_round() {
        let net = |s: &str| s.parse::<Ipv4Network>().unwrap();
        assert_eq!(SweepOptions::for_subnet(net("192.168.1.0/24")).rounds, 2);
        assert_eq!(SweepOptions::for_subnet(net("10.0.0.0/22")).rounds, 2);
        assert_eq!(SweepOptions::for_subnet(net("10.0.0.0/21")).rounds, 1);
        assert_eq!(SweepOptions::for_subnet(net("10.0.0.0/16")).rounds, 1);
    }

    #[test]
    fn sweep_estimates() {
        let est = |s: &str| {
            let cidr = s.parse::<Ipv4Network>().unwrap();
            SweepOptions::for_subnet(cidr).estimate(cidr).as_secs()
        };
        // 2 × 253 requests, 2 s of waiting, 3 × 253 unicast and 1.5 s.
        assert_eq!(est("192.168.1.0/24"), 9);
        // 65,533 requests once, not twice (which took about as long as the
        // default 5-minute interval), and 3 × 256 unicast.
        assert_eq!(est("10.0.0.0/16"), 152);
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
        assert_eq!(
            hosts,
            SweepHosts::from([(eth, vec![ip(68)]), (wifi, vec![ip(62)])])
        );
    }

    #[test]
    fn flux_both_ways_falls_back_to_last_seen() {
        // Both interfaces answer for both addresses; neither claims one
        // alone, so nothing is unambiguous and each keeps what it sent last.
        let (a, b) = (mac(1), mac(2));
        let claims = Claims::from([(a, vec![ip(20), ip(10)]), (b, vec![ip(10), ip(20)])]);
        let hosts = resolve_flux(claims);
        assert_eq!(
            hosts,
            SweepHosts::from([(a, vec![ip(10)]), (b, vec![ip(20)])])
        );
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
            SweepHosts::from([
                (mac(1), vec![ip(1)]),
                (mac(2), vec![ip(2)]),
                (mac(3), vec![ip(3)])
            ])
        );
    }

    #[test]
    fn several_unshared_ips_are_all_kept() {
        // One interface with two addresses of its own (an alias), next to a
        // dock whose Wi-Fi also answers for the ethernet's address.
        let (eth, wifi) = (mac(2), mac(3));
        let claims = Claims::from([
            (mac(1), vec![ip(6), ip(5), ip(6)]),
            (eth, vec![ip(68)]),
            (wifi, vec![ip(62), ip(68), ip(63)]),
        ]);
        assert_eq!(
            resolve_flux(claims),
            SweepHosts::from([
                (mac(1), vec![ip(5), ip(6)]),
                (eth, vec![ip(68)]),
                (wifi, vec![ip(62), ip(63)]),
            ])
        );
    }

    #[test]
    fn several_unshared_ips_do_not_depend_on_reply_order() {
        // A Proxmox host on a trunk (or a macvlan parent) holds .5 and .6 and
        // answers for both on every sweep, in whatever order the replies
        // arrive. Which addresses it holds must not change from sweep to
        // sweep, or every sweep records a fake address change.
        let one = resolve_flux(Claims::from([(mac(1), vec![ip(5), ip(6)])]));
        let other = resolve_flux(Claims::from([(mac(1), vec![ip(6), ip(5)])]));
        assert_eq!(one, other);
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

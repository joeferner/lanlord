//! ARP sweep over raw Ethernet frames (needs `CAP_NET_RAW`).
//!
//! Sends a who-has request to every address in the subnet and collects the
//! replies. Any other ARP packet seen during the sweep (e.g. a device asking
//! for the gateway) also counts as that device being present.

use std::{
    collections::HashMap,
    io,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use pnet_datalink::{Channel, DataLinkReceiver, DataLinkSender, MacAddr};
use pnet_packet::{
    MutablePacket, Packet,
    arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket},
    ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket},
};

use super::net::{Target, hosts};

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

/// Runs one blocking sweep of `target`.
pub fn sweep(target: &Target, opts: &SweepOptions) -> anyhow::Result<SweepHosts> {
    let (mut tx, mut rx) = match open(target) {
        Ok(channel) => channel,
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => bail!(
            "no permission to open a raw socket on {}: run as root or grant CAP_NET_RAW \
             (e.g. `sudo setcap cap_net_raw,cap_net_admin+eip <lanlord binary>`)",
            target.interface.name
        ),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("cannot open a raw socket on {}", target.interface.name));
        }
    };

    let found: Arc<Mutex<SweepHosts>> = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));

    let receiver = {
        let found = Arc::clone(&found);
        let stop = Arc::clone(&stop);
        let (own_mac, cidr) = (target.mac, target.cidr);
        thread::Builder::new()
            .name("arp-rx".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match rx.next() {
                        Ok(frame) => {
                            if let Some((mac, ip)) = parse_arp_sender(frame)
                                && mac != own_mac
                                && cidr.contains(ip)
                            {
                                found.lock().unwrap().insert(mac, ip);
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

    let mut frame = [0u8; 42];
    let mut send_error = None;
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

    let deadline = Instant::now()
        + if send_error.is_some() {
            Duration::ZERO
        } else {
            opts.reply_wait
        };
    thread::sleep(deadline.saturating_duration_since(Instant::now()));
    stop.store(true, Ordering::Relaxed);
    let _ = receiver.join();

    if let Some(err) = send_error {
        return Err(err).context("sending ARP requests failed");
    }
    let mut found = std::mem::take(&mut *found.lock().unwrap());
    // We never answer our own requests, but this machine is on the network too.
    found.insert(target.mac, target.ip);
    Ok(found)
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

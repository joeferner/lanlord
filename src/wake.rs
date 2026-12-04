//! Wake-on-LAN: the magic packet (six `0xff` bytes, then the MAC 16 times)
//! sent as a UDP broadcast to port 9 on the scanned subnet, e.g. to
//! `192.168.1.255`. A sleeping network card watches for its MAC in any
//! frame, so the packet only has to reach the device's network segment.
//!
//! A UDP broadcast needs no special rights, and sending it from our own
//! address on the scanned interface makes it leave through that interface.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use anyhow::Context;

use crate::{config::ScanConfig, scan::net::Target};

/// The port Wake-on-LAN tools send to (`discard`); network cards ignore it.
pub const PORT: u16 = 9;

/// Sends magic packets; cheap to clone.
#[derive(Clone, Debug)]
pub struct Waker {
    dest: Dest,
}

#[derive(Clone, Debug)]
enum Dest {
    /// The broadcast address of the scanned subnet, looked up at each wake,
    /// as the interface's address can change.
    Scan(ScanConfig),
    /// A fixed address (tests).
    Fixed(SocketAddrV4),
}

/// Why no packet was sent.
#[derive(Debug, thiserror::Error)]
pub enum WakeError {
    /// The interface or subnet could not be found.
    #[error("cannot tell where to send the packet: {0:#}")]
    NoNetwork(anyhow::Error),
    #[error("{0} is not a MAC address")]
    BadMac(String),
    #[error("cannot send the packet: {0:#}")]
    Send(anyhow::Error),
}

impl Waker {
    /// Sends to the broadcast address of the subnet `cfg` scans (whether
    /// or not scanning is on).
    pub fn new(cfg: ScanConfig) -> Self {
        Self {
            dest: Dest::Scan(cfg),
        }
    }

    /// Sends to `addr` instead, e.g. a test's socket on 127.0.0.1.
    pub fn to(addr: SocketAddrV4) -> Self {
        Self {
            dest: Dest::Fixed(addr),
        }
    }

    /// Sends a magic packet for each of `macs` (normalized MACs). Returns
    /// where they went.
    pub async fn wake(&self, macs: &[String]) -> Result<SocketAddrV4, WakeError> {
        let packets = macs
            .iter()
            .map(|m| magic_packet(m).ok_or_else(|| WakeError::BadMac(m.clone())))
            .collect::<Result<Vec<_>, _>>()?;
        let dest = self.dest.clone();
        tokio::task::spawn_blocking(move || {
            let (from, to) = match dest {
                Dest::Scan(cfg) => {
                    let target = Target::resolve(&cfg).map_err(WakeError::NoNetwork)?;
                    (target.ip, SocketAddrV4::new(broadcast(&target), PORT))
                }
                Dest::Fixed(to) => (Ipv4Addr::UNSPECIFIED, to),
            };
            send(from, to, &packets).map_err(WakeError::Send)?;
            Ok(to)
        })
        .await
        .map_err(|e| WakeError::Send(e.into()))?
    }
}

/// Where to broadcast on `target`'s subnet: its directed broadcast address,
/// or the limited one (`255.255.255.255`) if a /31 or /32 has none.
fn broadcast(target: &Target) -> Ipv4Addr {
    if target.cidr.prefix() >= 31 {
        Ipv4Addr::BROADCAST
    } else {
        target.cidr.broadcast()
    }
}

fn send(from: Ipv4Addr, to: SocketAddrV4, packets: &[[u8; 102]]) -> anyhow::Result<()> {
    let socket = UdpSocket::bind(SocketAddrV4::new(from, 0))
        .with_context(|| format!("cannot open a UDP socket on {from}"))?;
    socket.set_broadcast(true)?;
    for packet in packets {
        socket
            .send_to(packet, to)
            .with_context(|| format!("cannot send to {to}"))?;
    }
    Ok(())
}

/// The magic packet for `mac` (any notation), `None` if it is not a MAC.
pub fn magic_packet(mac: &str) -> Option<[u8; 102]> {
    let mac = crate::mac::normalize(mac)?;
    let mut bytes = [0u8; 6];
    for (b, hex) in bytes.iter_mut().zip(mac.split(':')) {
        *b = u8::from_str_radix(hex, 16).ok()?;
    }
    let mut packet = [0xffu8; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        *chunk = bytes;
    }
    Some(packet)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn packet() {
        let p = magic_packet("AA-BB-CC-00-11-22").unwrap();
        assert_eq!(p[..6], [0xff; 6]);
        for i in 0..16 {
            assert_eq!(
                p[6 + i * 6..12 + i * 6],
                [0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22]
            );
        }
        assert!(magic_packet("not a mac").is_none());
    }

    #[tokio::test]
    async fn sends_one_packet_per_mac() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let SocketAddr::V4(addr) = rx.local_addr().unwrap() else {
            unreachable!()
        };
        let macs = ["aa:bb:cc:00:11:22".to_string(), "aa:bb:cc:00:11:33".into()];
        assert_eq!(Waker::to(addr).wake(&macs).await.unwrap(), addr);
        let mut buf = [0u8; 200];
        for mac in &macs {
            let n = rx.recv(&mut buf).unwrap();
            assert_eq!(buf[..n], magic_packet(mac).unwrap());
        }
    }
}

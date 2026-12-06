//! DHCP fingerprinting: listening to the DHCP messages clients broadcast,
//! and spotting DHCP servers that do not belong (see [`servers`]).
//!
//! lanlord is not the DHCP server; it only watches. Clients broadcast a
//! DISCOVER and a REQUEST when they join or reconnect (and an INFORM now and
//! then), so devices are fingerprinted as they come and go. Renewals go to
//! the server directly and are not seen.
//!
//! Capture is a raw packet socket (`CAP_NET_RAW`, which the ARP sweep needs
//! anyway) on the scan interface with a kernel filter for UDP ports 67 and
//! 68 (servers' replies): it
//! needs no privileged port and works next to a DHCP server on the same
//! host. Messages carry the client's MAC, so they are matched to devices by
//! MAC, not by address. A message from a MAC lanlord has not swept yet is
//! kept and used once the device appears.
//!
//! What is used: the host name (option 12; the `dhcp` name candidate, after
//! the router's), and the vendor class (60) and parameter request list (55),
//! which identify the DHCP client and so the operating system. Each
//! DISCOVER, REQUEST and INFORM is also a passive sighting of the device
//! (see [`crate::presence`]); a REQUEST gives its address. The
//! `dhcp_enabled` setting turns it off.

pub mod fingerprint;
pub mod packet;
pub mod servers;

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use chrono::Utc;
use socket2::{Domain, Protocol, SockAddr, SockAddrStorage, SockFilter, Socket, Type};
use tokio::sync::mpsc;

use crate::{
    alerts::Alerter,
    config::ScanConfig,
    db::Db,
    health::{CheckState, Health},
    live::{Live, Topic},
    metrics::Metrics,
    presence::{Presence, Sighting},
    scan::net::Target,
};

use packet::{ClientMessage, Message};
use servers::ServerWatch;

/// Unchanged messages from a client are written at most this often.
const REWRITE_AFTER: Duration = Duration::from_secs(600);

/// Starts listening on the scan interface (see [`ScanConfig`]).
pub fn start(
    db: Db,
    cfg: ScanConfig,
    live: Live,
    metrics: Metrics,
    presence: Presence,
    alerter: Alerter,
    health: Health,
) {
    tokio::spawn(run(db, cfg, live, metrics, presence, alerter, health));
}

async fn run(
    db: Db,
    cfg: ScanConfig,
    live: Live,
    metrics: Metrics,
    presence: Presence,
    alerter: Alerter,
    health: Health,
) {
    let target = loop {
        let cfg = cfg.clone();
        match tokio::task::spawn_blocking(move || Target::resolve(&cfg)).await {
            Ok(Ok(t)) => break t,
            Ok(Err(err)) => {
                tracing::warn!("DHCP: no interface to listen on yet: {err:#}");
                health.set(
                    "dhcp",
                    CheckState::Pending,
                    format!("waiting for the network interface: {err:#}"),
                );
            }
            Err(err) => tracing::warn!("DHCP: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    let name = target.interface.name.clone();
    let socket = match capture_socket(target.interface.index) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(
                "DHCP: cannot capture on {name} ({err}); no DHCP fingerprints. \
                 It needs the same raw-socket permission as the sweep."
            );
            let fix = if err.kind() == std::io::ErrorKind::PermissionDenied {
                " (it needs raw-socket permission, see above)"
            } else {
                ""
            };
            health.failed(
                "dhcp",
                format!(
                    "cannot capture on {name} ({err}), so no DHCP host names, fingerprints or \
                     unknown DHCP server alerts{fix}"
                ),
            );
            return;
        }
    };
    tracing::info!("DHCP: listening on {name}");
    health.ok("dhcp", format!("capturing on {name}"));
    let (tx, mut rx) = mpsc::channel::<Message>(256);
    let capture_metrics = metrics.clone();
    std::thread::Builder::new()
        .name("dhcp-capture".into())
        .spawn(move || capture(socket, tx, capture_metrics))
        .expect("spawn the DHCP capture thread");

    let mut recorder = Recorder::new(db.clone(), live.clone());
    let mut watch = ServerWatch::new(db.clone(), alerter, live, name, target.cidr);
    let mut enabled = (true, Instant::now() - Duration::from_secs(3600));
    while let Some(m) = rx.recv().await {
        if enabled.1.elapsed() > Duration::from_secs(30) {
            enabled = (
                db.settings().await.map(|s| s.dhcp_enabled).unwrap_or(true),
                Instant::now(),
            );
        }
        if !enabled.0 {
            continue;
        }
        if let Some(s) = servers::server_sighting(&m)
            && let Err(err) = watch.seen(&s).await
        {
            tracing::warn!("DHCP: cannot record server {}: {err:#}", s.ip);
        }
        let Message::Client(m) = m else { continue };
        if let Some(s) = sighting(&m) {
            presence.sighted(s);
        }
        if let Err(err) = recorder.record(&m).await {
            tracing::warn!("DHCP: cannot record a message from {}: {err:#}", m.mac);
        }
    }
}

/// The sighting a message is: DISCOVER, REQUEST and INFORM come from a
/// device that is there (DECLINE and RELEASE do not count). Only a REQUEST's
/// address (option 50, or `ciaddr` when renewing) is the device's own.
pub fn sighting(m: &ClientMessage) -> Option<Sighting> {
    const DISCOVER: u8 = 1;
    const REQUEST: u8 = 3;
    const INFORM: u8 = 8;
    match m.message_type {
        DISCOVER | INFORM => Some(Sighting::dhcp(&m.mac, None)),
        REQUEST => Some(Sighting::dhcp(&m.mac, m.requested_ip)),
        _ => None,
    }
}

/// A packet socket on interface `ifindex` that only receives IPv4 UDP to
/// ports 67 and 68.
fn capture_socket(ifindex: u32) -> std::io::Result<Socket> {
    const ETH_P_IP: u16 = 0x0800;
    let s = Socket::new(
        Domain::PACKET,
        Type::RAW,
        Some(Protocol::from(i32::from(ETH_P_IP.to_be()))),
    )?;
    let filter: Vec<SockFilter> = packet::BPF_FILTER
        .iter()
        .map(|&(code, jt, jf, k)| SockFilter::new(code, jt, jf, k))
        .collect();
    s.attach_filter(&filter)?;
    let mut storage = SockAddrStorage::zeroed();
    // SAFETY: sockaddr_ll is a socket address type of this platform.
    let ll = unsafe { storage.view_as::<libc::sockaddr_ll>() };
    ll.sll_family = libc::AF_PACKET as u16;
    ll.sll_protocol = ETH_P_IP.to_be();
    ll.sll_ifindex = ifindex as i32;
    // SAFETY: the storage holds an initialized sockaddr_ll of that length.
    let addr = unsafe {
        SockAddr::new(
            storage,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    s.bind(&addr)?;
    Ok(s)
}

/// Reads frames until the receiver is gone (blocking; own thread).
fn capture(socket: Socket, tx: mpsc::Sender<Message>, metrics: Metrics) {
    let fd = socket.as_raw_fd();
    let mut buf = vec![0u8; 2048];
    loop {
        // SAFETY: `buf` is valid for writes of its length.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            tracing::warn!("DHCP: capture failed: {err}");
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        if let Some(m) = packet::parse_frame(&buf[..n as usize]) {
            metrics.record_dhcp_message();
            match tx.try_send(m) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    }
}

/// Stores client messages and keeps the `dhcp` names up to date.
pub struct Recorder {
    db: Db,
    live: Live,
    /// MAC -> when last written and a hash of what identifies the client.
    recent: HashMap<String, (Instant, u64)>,
}

impl Recorder {
    pub fn new(db: Db, live: Live) -> Self {
        Self {
            db,
            live,
            recent: HashMap::new(),
        }
    }

    pub async fn record(&mut self, m: &ClientMessage) -> anyhow::Result<()> {
        let mut h = DefaultHasher::new();
        (
            m.message_type,
            &m.hostname,
            &m.vendor_class,
            &m.parameter_list,
            &m.fqdn,
        )
            .hash(&mut h);
        let hash = h.finish();
        if let Some((at, prev)) = self.recent.get(&m.mac)
            && *prev == hash
            && at.elapsed() < REWRITE_AFTER
        {
            return Ok(());
        }
        if self.recent.len() > 10_000 {
            self.recent.clear();
        }
        self.recent.insert(m.mac.clone(), (Instant::now(), hash));
        tracing::debug!(
            mac = m.mac,
            hostname = m.hostname,
            vendor_class = m.vendor_class,
            "DHCP {}",
            m.type_name()
        );
        if self.db.record_dhcp(m, Utc::now()).await? {
            self.db
                .sync_dhcp_names(Some(std::slice::from_ref(&m.mac)))
                .await?;
            self.live.notify(&[Topic::Devices]);
            // A new device may just have sent a name a merge rule has.
            crate::merge_rules::apply(&self.db, &self.live).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::presence::Source;

    fn message(message_type: u8) -> ClientMessage {
        ClientMessage {
            mac: "aa:00:00:00:00:01".into(),
            message_type,
            hostname: None,
            vendor_class: None,
            parameter_list: None,
            fqdn: None,
            requested_ip: Some(Ipv4Addr::new(192, 168, 1, 40)),
            server_id: None,
            option_codes: vec![],
        }
    }

    #[test]
    fn sightings_by_message_type() {
        let s = sighting(&message(3)).unwrap();
        assert_eq!(s.source, Source::Dhcp);
        assert_eq!(s.ip, Some(Ipv4Addr::new(192, 168, 1, 40)));
        for t in [1, 8] {
            assert_eq!(sighting(&message(t)).unwrap().ip, None, "type {t}");
        }
        for t in [4, 7] {
            assert_eq!(sighting(&message(t)), None, "type {t}");
        }
    }
}

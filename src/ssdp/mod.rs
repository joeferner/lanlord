//! SSDP/UPnP discovery: what devices say about themselves.
//!
//! - **Listening** (all the time): UPnP devices announce themselves to the
//!   SSDP multicast group at startup and every few minutes.
//! - **Searching** (after every sweep, and at startup): one `M-SEARCH` for
//!   root devices; devices answer directly. Finds quiet devices sooner.
//! - **Fetching descriptions**: the XML at an announcement's `LOCATION` names
//!   the device (`friendlyName`), its manufacturer and model. Fetched when a
//!   root device (location) is new, its boot/config ID changed, or the last
//!   fetch is a day old (an hour after a failed one). One at a time. A
//!   rescan ([`refresh_device`]) fetches a device's descriptions right away.
//!
//! Announcements are matched to devices by IP (the sweep's last-known
//! address); senders lanlord has not seen yet are skipped until a later
//! announcement or search. Descriptions are fetched only from the sender's
//! own address, so a spoofed `LOCATION` cannot make lanlord fetch other URLs.
//! Every announcement and search answer is also a passive sighting of its
//! sender (see [`crate::presence`]). The `ssdp_enabled` setting turns all
//! of it off.

pub mod description;
pub mod message;

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use chrono::Utc;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, sync::mpsc};

use crate::{
    config::ScanConfig,
    db::{Db, UpnpFetch},
    health::{CheckState, Health},
    live::{Live, Topic},
    metrics::Metrics,
    presence::{Presence, Sighting, Source},
    scan::{net::Target, resolve::MacResolver},
};

pub use message::Announcement;

/// Seconds devices may wait before answering a search (`MX`).
const SEARCH_MX: u8 = 2;
/// How long answers to a search are collected.
const SEARCH_WINDOW: Duration = Duration::from_secs(SEARCH_MX as u64 + 2);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Descriptions are a few KiB; anything much larger is not one.
const MAX_DESCRIPTION: usize = 64 * 1024;
/// Repeated announcements (devices send one per service) are handled once
/// per this time.
const DEBOUNCE: Duration = Duration::from_secs(60);
const REFETCH_AFTER: chrono::TimeDelta = chrono::TimeDelta::hours(24);
const RETRY_AFTER: chrono::TimeDelta = chrono::TimeDelta::hours(1);

/// Handle to the SSDP task; cheap to clone.
#[derive(Clone)]
pub struct Ssdp {
    search: Option<mpsc::UnboundedSender<()>>,
}

impl Ssdp {
    /// SSDP off (tests).
    pub fn disabled() -> Self {
        Self { search: None }
    }

    /// Starts listening on the scan interface (see [`ScanConfig`]).
    pub fn start(
        db: Db,
        cfg: ScanConfig,
        live: Live,
        metrics: Metrics,
        presence: Presence,
        health: Health,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(db, cfg, live, metrics, presence, health, rx));
        Self { search: Some(tx) }
    }

    /// Sends an `M-SEARCH` (called after every sweep).
    pub fn search(&self) {
        if let Some(tx) = &self.search {
            let _ = tx.send(());
        }
    }
}

async fn run(
    db: Db,
    cfg: ScanConfig,
    live: Live,
    metrics: Metrics,
    presence: Presence,
    health: Health,
    mut search_rx: mpsc::UnboundedReceiver<()>,
) {
    // The interface to listen on; retried until it is there.
    let target = loop {
        let cfg = cfg.clone();
        match tokio::task::spawn_blocking(move || Target::resolve(&cfg)).await {
            Ok(Ok(t)) => break t,
            Ok(Err(err)) => {
                tracing::warn!("SSDP: no interface to listen on yet: {err:#}");
                health.set(
                    "ssdp",
                    CheckState::Pending,
                    format!("waiting for the network interface: {err:#}"),
                );
            }
            Err(err) => tracing::warn!("SSDP: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    let (iface_ip, cidr) = (target.ip, target.cidr);

    let (ann_tx, ann_rx) = mpsc::channel::<Announcement>(1024);
    tokio::spawn(record_loop(
        Recorder::new(db.clone(), live, metrics.clone())
            .with_resolver(MacResolver::arp(target.clone())),
        db,
        presence,
        ann_rx,
    ));

    let listener = match listener(iface_ip) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(
                "SSDP: cannot listen on UDP port {} ({err}); only searches find UPnP devices",
                message::PORT
            );
            health.limited(
                "ssdp",
                format!(
                    "cannot listen on UDP port {} ({err}; another UPnP or DLNA server may hold \
                     it), so only lanlord's own searches find UPnP devices, not their \
                     announcements",
                    message::PORT
                ),
            );
            None
        }
    };
    if listener.is_some() {
        tracing::info!("SSDP: listening on {} ({iface_ip})", target.interface.name);
        health.ok(
            "ssdp",
            format!(
                "listening on {}, UDP port {}",
                target.interface.name,
                message::PORT
            ),
        );
    }
    spawn_search(iface_ip, cidr, ann_tx.clone());

    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            res = recv(listener.as_ref(), &mut buf) => match res {
                Ok((len, from)) => {
                    if crate::scan::net::is_host(cidr, from)
                        && let Some(a) = message::parse(from, &buf[..len])
                    {
                        metrics.record_ssdp_announcement();
                        let _ = ann_tx.try_send(a); // full: drop, devices repeat themselves
                    }
                }
                Err(err) => {
                    tracing::warn!("SSDP: receive failed: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            },
            cmd = search_rx.recv() => match cmd {
                Some(()) => spawn_search(iface_ip, cidr, ann_tx.clone()),
                None => return, // shutting down
            },
        }
    }
}

/// Receives from the listener; never returns without one.
async fn recv(socket: Option<&UdpSocket>, buf: &mut [u8]) -> std::io::Result<(usize, Ipv4Addr)> {
    let Some(socket) = socket else {
        return std::future::pending().await;
    };
    loop {
        let (len, from) = socket.recv_from(buf).await?;
        if let std::net::SocketAddr::V4(from) = from {
            return Ok((len, *from.ip()));
        }
    }
}

/// UDP port 1900 in the SSDP group, shared with other UPnP software on the host.
fn listener(iface_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, message::PORT).into())?;
    s.join_multicast_v4(&message::GROUP, &iface_ip)?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

fn spawn_search(iface_ip: Ipv4Addr, cidr: ipnetwork::Ipv4Network, tx: mpsc::Sender<Announcement>) {
    tokio::spawn(async move {
        if let Err(err) = search(iface_ip, cidr, &tx).await {
            tracing::warn!("SSDP search failed: {err}");
        }
    });
}

/// Sends an `M-SEARCH` (twice, UDP gets lost) and forwards the answers.
async fn search(
    iface_ip: Ipv4Addr,
    cidr: ipnetwork::Ipv4Network,
    tx: &mpsc::Sender<Announcement>,
) -> std::io::Result<()> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.bind(&SocketAddrV4::new(iface_ip, 0).into())?;
    s.set_multicast_if_v4(&iface_ip)?;
    s.set_multicast_ttl_v4(2)?;
    s.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(s.into())?;
    let request = message::search_request(SEARCH_MX);
    let group = SocketAddrV4::new(message::GROUP, message::PORT);
    let deadline = tokio::time::Instant::now() + SEARCH_WINDOW;
    let mut buf = vec![0u8; 8192];
    let mut answers = 0;
    for round in 0..2 {
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        socket.send_to(request.as_bytes(), group).await?;
    }
    while let Ok(res) = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await {
        let (len, from) = res?;
        let std::net::SocketAddr::V4(from) = from else {
            continue;
        };
        if crate::scan::net::is_host(cidr, *from.ip())
            && let Some(a) = message::parse(*from.ip(), &buf[..len])
        {
            answers += 1;
            let _ = tx.try_send(a);
        }
    }
    tracing::debug!("SSDP search: {answers} answers");
    Ok(())
}

async fn record_loop(
    mut recorder: Recorder,
    db: Db,
    presence: Presence,
    mut rx: mpsc::Receiver<Announcement>,
) {
    // The setting is read at most every 30 s, not per packet.
    let mut enabled = (true, Instant::now() - Duration::from_secs(3600));
    while let Some(a) = rx.recv().await {
        if enabled.1.elapsed() > Duration::from_secs(30) {
            enabled = (
                db.settings().await.map(|s| s.ssdp_enabled).unwrap_or(true),
                Instant::now(),
            );
        }
        if !enabled.0 {
            continue;
        }
        presence.sighted(Sighting::from_ip(Source::Ssdp, a.from));
        if let Err(err) = recorder.record(&a).await {
            tracing::warn!("SSDP: cannot record announcement from {}: {err:#}", a.from);
        }
    }
}

/// Matches announcements to devices, stores them and fetches descriptions.
pub struct Recorder {
    db: Db,
    describer: Describer,
    live: Live,
    metrics: Metrics,
    resolver: MacResolver,
    /// (sender, location) -> when last handled and with what.
    recent: HashMap<(Ipv4Addr, String), (Instant, Announcement)>,
}

impl Recorder {
    pub fn new(db: Db, live: Live, metrics: Metrics) -> Self {
        Self {
            db,
            describer: Describer::new(),
            live,
            metrics,
            resolver: MacResolver::stored(),
            recent: HashMap::new(),
        }
    }

    /// Matches senders with `resolver` instead of the stored addresses.
    pub fn with_resolver(mut self, resolver: MacResolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Handles one announcement; fetches the description if it is due.
    pub async fn record(&mut self, a: &Announcement) -> anyhow::Result<()> {
        let key = (a.from, a.location.clone());
        if let Some((at, prev)) = self.recent.get(&key)
            && at.elapsed() < DEBOUNCE
            && prev == a
        {
            return Ok(());
        }
        let Some((device_id, mac)) = self.resolver.device_for_ip(&self.db, a.from).await? else {
            // Not debounced: the sweep may add it any moment.
            tracing::debug!("SSDP: {} is not a known device yet", a.from);
            return Ok(());
        };
        if self.recent.len() > 10_000 {
            self.recent.clear();
        }
        self.recent.insert(key, (Instant::now(), a.clone()));
        let now = Utc::now();
        let seen = self.db.upnp_seen(&mac, &a.location).await?;
        self.db
            .record_upnp_seen(
                &mac,
                &a.uuid,
                &a.location,
                a.server.as_deref(),
                a.boot_id.as_deref(),
                a.config_id.as_deref(),
                now,
            )
            .await?;
        let changed = |old: &Option<String>, new: &Option<String>| new.is_some() && old != new;
        let due = match &seen {
            None => true,
            Some(s) => {
                // Boot/config IDs count per UUID: some devices (Rokus)
                // announce two UUIDs with their own IDs at one location.
                (s.uuid == a.uuid
                    && (changed(&s.boot_id, &a.boot_id) || changed(&s.config_id, &a.config_id)))
                    || match s.fetched_at {
                        Some(t) => now - t > REFETCH_AFTER,
                        None => s.fetch_attempted_at.is_none_or(|t| now - t > RETRY_AFTER),
                    }
            }
        };
        if !due {
            return Ok(());
        }
        let fetch = self.describer.fetch(a.from, &a.location).await;
        let ok = matches!(fetch, UpnpFetch::Ok { .. });
        self.metrics.record_upnp_fetch(ok);
        if let UpnpFetch::Failed(err) = &fetch {
            tracing::debug!("SSDP: description of {} ({}): {err}", a.from, a.location);
        }
        self.db
            .record_upnp_fetch(&mac, &a.location, &fetch, now)
            .await?;
        if ok {
            self.db
                .refresh_ssdp_name(&mac, Some(&a.from.to_string()))
                .await?;
            tracing::debug!(device_id, "SSDP: described {} ({})", a.from, a.location);
        }
        self.live.notify(&[Topic::Devices]);
        Ok(())
    }
}

/// Fetches UPnP device descriptions; cheap to clone.
#[derive(Clone)]
pub struct Describer {
    http: reqwest::Client,
}

impl Default for Describer {
    fn default() -> Self {
        Self::new()
    }
}

impl Describer {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("lanlord/", env!("CARGO_PKG_VERSION"), " UPnP/1.1"))
            .build()
            .expect("HTTP client");
        Self { http }
    }

    /// Fetches and parses the description at `location`, which must be on
    /// `from` (the device's own address).
    pub async fn fetch(&self, from: Ipv4Addr, location: &str) -> UpnpFetch {
        match self.try_fetch(from, location).await {
            Ok(f) => f,
            Err(err) => UpnpFetch::Failed(format!("{err:#}")),
        }
    }

    async fn try_fetch(&self, from: Ipv4Addr, location: &str) -> anyhow::Result<UpnpFetch> {
        let url = url::Url::parse(location)?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https"),
            "not an http(s) URL"
        );
        // Only from the device itself: a LOCATION elsewhere could make lanlord
        // fetch arbitrary URLs on its network.
        let host_ip = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(ip),
            _ => None,
        };
        anyhow::ensure!(
            host_ip == Some(from),
            "the description is not on the announcing device ({from})"
        );
        let mut res = self.http.get(url).send().await.map_err(|e| {
            anyhow::anyhow!(if e.is_timeout() {
                "no answer".to_string()
            } else {
                e.without_url().to_string()
            })
        })?;
        anyhow::ensure!(res.status().is_success(), "HTTP {}", res.status());
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            body.extend_from_slice(&chunk);
            anyhow::ensure!(body.len() <= MAX_DESCRIPTION, "larger than 64 KiB");
        }
        let xml = String::from_utf8_lossy(&body).into_owned();
        let d = description::parse(&xml)?;
        Ok(UpnpFetch::Ok {
            device_type: d.device_type,
            friendly_name: d.friendly_name,
            manufacturer: d.manufacturer,
            model_name: d.model_name,
            model_number: d.model_number,
            model_description: d.model_description,
            xml,
        })
    }
}

/// Fetches the descriptions of all UPnP root devices a device announced
/// again, whether or not they are due (a rescan). Each is fetched from the
/// device's current address; one that moved elsewhere fails and keeps what
/// was found before. Returns how many fetches worked and failed.
pub async fn refresh_device(
    db: &Db,
    describer: &Describer,
    metrics: &Metrics,
    device_id: i64,
) -> anyhow::Result<(u32, u32)> {
    let Some(ip) = db
        .get_device(device_id)
        .await?
        .and_then(|d| d.ip)
        .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
    else {
        return Ok((0, 0));
    };
    let (mut ok, mut failed) = (0, 0);
    let mut described = Vec::new();
    for root in db.upnp_devices(device_id).await? {
        let fetch = describer.fetch(ip, &root.location).await;
        let worked = matches!(fetch, UpnpFetch::Ok { .. });
        metrics.record_upnp_fetch(worked);
        if let UpnpFetch::Failed(err) = &fetch {
            tracing::debug!(device_id, "UPnP: description at {}: {err}", root.location);
        }
        db.record_upnp_fetch(&root.mac, &root.location, &fetch, Utc::now())
            .await?;
        if worked {
            ok += 1;
            if !described.contains(&root.mac) {
                described.push(root.mac);
            }
        } else {
            failed += 1;
        }
    }
    let ip = ip.to_string();
    for mac in described {
        db.refresh_ssdp_name(&mac, Some(&ip)).await?;
    }
    Ok((ok, failed))
}

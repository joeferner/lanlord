//! Passive presence: noticing devices between sweeps.
//!
//! Sweeps run every few minutes, and a phone that sleeps through one is
//! counted as missing it. In between, devices keep talking: they ask for the
//! gateway's MAC (ARP), renew or ask for an address (DHCP) and announce
//! themselves (mDNS, SSDP). Each of those is a [`Sighting`]. It resets the
//! device's missed-sweep count and updates `last_seen`, the same as a sweep
//! finding it.
//!
//! An offline device is not brought back by a single sighting: a sleeping
//! laptop or phone wakes for a few seconds on a timer (to renew its DHCP
//! lease, say) and would come online and go offline again on every wake-up.
//! It comes online once it is still heard a couple of minutes later, or when
//! a sweep finds it; until then the sighting only updates `last_seen` and
//! `heard_via` (see [`crate::db::SightingOutcome::asleep`]).
//!
//! - **ARP** (the scanner's listener, see [`crate::scan::arp::Listener`])
//!   gives a MAC and an address in the subnet. Only ARP may add a new device:
//!   DHCP messages often come from MACs that never join, and mDNS/SSDP only
//!   give an address.
//! - **DHCP** gives the MAC; a REQUEST also gives the address asked for.
//! - **mDNS** and **SSDP** give the sender's address, resolved to a device
//!   with an ARP request (see [`MacResolver`]). They do not change addresses.
//!
//! Sightings of a device that is already online are written at most once a
//! minute (per MAC, and per address for mDNS/SSDP); a changed address is
//! written at once. A new device or one coming back online is handled like a
//! sweep would: events, new-device alerts, watched-device checks and probes.
//! The `passive_presence_enabled` setting turns it off; DHCP, mDNS and SSDP
//! sightings also follow those listeners' own settings.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use ipnetwork::Ipv4Network;
use tokio::sync::mpsc;

use crate::{
    alerts::Alerter,
    config::ScanConfig,
    db::{Db, SightingOutcome},
    live::{Live, Topic},
    metrics::Metrics,
    probe::Prober,
    scan::{arp, net::Target, resolve::MacResolver},
};

/// Sightings of an online device closer together than this are not written.
const THROTTLE: Duration = Duration::from_secs(60);
/// How often the setting is read again.
const SETTINGS_TTL: Duration = Duration::from_secs(30);
/// Sightings waiting to be handled; more are dropped (devices repeat).
const QUEUE: usize = 1024;

/// What saw the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    Arp,
    Dhcp,
    Mdns,
    Ssdp,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Arp => "arp",
            Self::Dhcp => "dhcp",
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }
}

/// A device showing itself between sweeps. At least one of `mac` and `ip`
/// is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub source: Source,
    /// Normalized MAC (lowercase, colon-separated); `None` for mDNS/SSDP.
    pub mac: Option<String>,
    /// The device's address, if the message gives it.
    pub ip: Option<Ipv4Addr>,
}

impl Sighting {
    /// An ARP sender. The MAC may be in any notation (see
    /// [`crate::mac::normalize`]); one that is not a MAC leaves only the
    /// address.
    pub fn arp(mac: &str, ip: Ipv4Addr) -> Self {
        Self {
            source: Source::Arp,
            mac: crate::mac::normalize(mac),
            ip: Some(ip),
        }
    }

    /// A DHCP client message; the MAC as for [`Sighting::arp`].
    pub fn dhcp(mac: &str, ip: Option<Ipv4Addr>) -> Self {
        Self {
            source: Source::Dhcp,
            mac: crate::mac::normalize(mac),
            ip,
        }
    }

    /// A packet from `ip` (mDNS or SSDP).
    pub fn from_ip(source: Source, ip: Ipv4Addr) -> Self {
        Self {
            source,
            mac: None,
            ip: Some(ip),
        }
    }
}

/// When sightings were last written, shared with the handle so that a sweep
/// can forget them.
#[derive(Default)]
struct Recent {
    /// MAC -> when written and with what address.
    macs: HashMap<String, (Instant, Option<Ipv4Addr>)>,
    /// Address -> when a sighting by address alone was handled.
    ips: HashMap<Ipv4Addr, Instant>,
}

/// Handle to the presence task; cheap to clone.
#[derive(Clone)]
pub struct Presence {
    tx: Option<mpsc::Sender<Sighting>>,
    recent: Arc<Mutex<Recent>>,
    /// Held while a sighting or a sweep is written, so that both never add
    /// the same new MAC at once.
    writes: Arc<tokio::sync::Mutex<()>>,
}

impl Presence {
    /// Sightings are dropped (tests).
    pub fn disabled() -> Self {
        Self {
            tx: None,
            recent: Arc::default(),
            writes: Arc::default(),
        }
    }

    /// Starts the task that applies sightings.
    pub fn start(
        db: Db,
        cfg: ScanConfig,
        live: Live,
        metrics: Metrics,
        alerter: Alerter,
        prober: Prober,
    ) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        let recent: Arc<Mutex<Recent>> = Arc::default();
        let writes: Arc<tokio::sync::Mutex<()>> = Arc::default();
        let tracker = Tracker {
            db,
            live,
            metrics,
            alerter,
            prober,
            resolver: MacResolver::stored(),
            subnet: None,
            recent: recent.clone(),
            writes: writes.clone(),
            enabled: (true, None),
        };
        tokio::spawn(run(tracker, cfg, rx));
        Self {
            tx: Some(tx),
            recent,
            writes,
        }
    }

    /// Queues a sighting; never blocks, so it can be called from capture
    /// threads. Dropped if the queue is full.
    pub fn sighted(&self, sighting: Sighting) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(sighting);
        }
    }

    /// The ARP listener's callback.
    pub fn arp_callback(&self) -> arp::OnSighting {
        let this = self.clone();
        Box::new(move |mac, ip| {
            this.sighted(Sighting::arp(&mac.to_string(), ip));
        })
    }

    /// Holds sightings back until the guard is dropped: take it while a
    /// sweep's results are written.
    pub async fn hold_writes(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.writes.clone().lock_owned().await
    }

    /// Forgets when sightings were written: call after a sweep took devices
    /// offline, so their next sighting is not held back.
    pub fn forget_recent(&self) {
        let mut recent = self.recent.lock().unwrap();
        recent.macs.clear();
        recent.ips.clear();
    }
}

async fn run(mut tracker: Tracker, cfg: ScanConfig, mut rx: mpsc::Receiver<Sighting>) {
    // The subnet and the resolver for mDNS/SSDP senders. Sightings that come
    // before the interface is there are dropped.
    let target = loop {
        let cfg = cfg.clone();
        match tokio::task::spawn_blocking(move || Target::resolve(&cfg)).await {
            Ok(Ok(t)) => break t,
            Ok(Err(err)) => tracing::warn!("presence: no interface yet: {err:#}"),
            Err(err) => tracing::warn!("presence: {err}"),
        }
        while rx.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    tracker.subnet = Some((target.cidr, target.mac.to_string().to_ascii_lowercase()));
    tracker.resolver = MacResolver::arp(target);
    while let Some(s) = rx.recv().await {
        if let Err(err) = tracker.handle(&s).await {
            tracing::warn!(
                "presence: cannot apply a {} sighting: {err:#}",
                s.source.as_str()
            );
        }
    }
}

/// Applies sightings to the database and does what follows from them.
pub struct Tracker {
    db: Db,
    live: Live,
    metrics: Metrics,
    alerter: Alerter,
    prober: Prober,
    resolver: MacResolver,
    /// The subnet and this machine's MAC on it; `None` accepts any address.
    subnet: Option<(Ipv4Network, String)>,
    recent: Arc<Mutex<Recent>>,
    writes: Arc<tokio::sync::Mutex<()>>,
    /// The setting, and when it was read.
    enabled: (bool, Option<Instant>),
}

impl Tracker {
    /// A tracker without a task (tests): senders are resolved with
    /// `resolver`, addresses are not checked against a subnet.
    pub fn new(
        db: Db,
        live: Live,
        metrics: Metrics,
        alerter: Alerter,
        prober: Prober,
        resolver: MacResolver,
    ) -> Self {
        Self {
            db,
            live,
            metrics,
            alerter,
            prober,
            resolver,
            subnet: None,
            recent: Arc::default(),
            writes: Arc::default(),
            enabled: (true, None),
        }
    }

    /// Checks addresses against `cidr` and ignores sightings of `own_mac`,
    /// as the running tracker does once it knows the interface (tests).
    pub fn with_subnet(mut self, cidr: Ipv4Network, own_mac: &str) -> Self {
        self.subnet = Some((cidr, own_mac.to_ascii_lowercase()));
        self
    }

    /// Applies one sighting. `None` if it was skipped: turned off, held back
    /// as a repeat, outside the subnet, or from an address that is not a
    /// known device.
    pub async fn handle(&mut self, s: &Sighting) -> anyhow::Result<Option<SightingOutcome>> {
        if !self.enabled().await {
            return Ok(None);
        }
        let mut ip = s.ip;
        if let Some((cidr, own_mac)) = &self.subnet {
            ip = ip.filter(|ip| crate::scan::net::is_host(*cidr, *ip));
            if s.mac.as_ref() == Some(own_mac) {
                return Ok(None);
            }
        }
        let now = Instant::now();
        let mac = match &s.mac {
            Some(mac) => mac.clone(),
            None => {
                let Some(ip) = ip else { return Ok(None) };
                {
                    let mut recent = self.recent.lock().unwrap();
                    if recent
                        .ips
                        .get(&ip)
                        .is_some_and(|at| now.duration_since(*at) < THROTTLE)
                    {
                        return Ok(None);
                    }
                    if recent.ips.len() > 10_000 {
                        recent.ips.clear();
                    }
                    recent.ips.insert(ip, now);
                }
                match self.resolver.device_for_ip(&self.db, ip).await? {
                    Some((_, mac)) => mac,
                    None => return Ok(None),
                }
            }
        };
        // mDNS and SSDP only told us the address we resolved: nothing new.
        let ip = ip.filter(|_| s.mac.is_some());
        {
            let mut recent = self.recent.lock().unwrap();
            if let Some((at, prev_ip)) = recent.macs.get(&mac)
                && now.duration_since(*at) < THROTTLE
                && (ip.is_none() || ip == *prev_ip)
            {
                return Ok(None);
            }
            if recent.macs.len() > 10_000 {
                recent.macs.clear();
            }
            let prev_ip = recent.macs.get(&mac).and_then(|(_, ip)| *ip);
            recent.macs.insert(mac.clone(), (now, ip.or(prev_ip)));
        }

        let create = s.source == Source::Arp;
        let out = {
            let _writing = self.writes.lock().await;
            self.db
                .apply_sighting(
                    &mac,
                    ip.map(|ip| ip.to_string()).as_deref(),
                    Utc::now(),
                    create,
                    s.source.as_str(),
                )
                .await?
        };
        if out.ip_taken {
            tracing::debug!(
                mac,
                ?ip,
                source = s.source.as_str(),
                "address belongs to another online device; keeping the stored one (ARP flux?)"
            );
        }
        let Some(id) = out.device_id else {
            return Ok(Some(out));
        };
        if out.asleep {
            tracing::debug!(
                mac,
                device_id = id,
                source = s.source.as_str(),
                "offline device heard between sweeps; online once heard again"
            );
            self.live.notify(&[Topic::Devices]);
            return Ok(Some(out));
        }
        self.metrics
            .record_sighting(s.source.as_str(), out.new, out.came_online);
        if out.new {
            tracing::info!(
                mac,
                ?ip,
                source = s.source.as_str(),
                "new device between sweeps"
            );
            // It may have sent DHCP messages before it was added.
            self.db
                .sync_dhcp_names(Some(std::slice::from_ref(&mac)))
                .await?;
            // A merge rule may name it: then it joins the rule's device
            // (and no new-device alert goes out for it).
            if crate::merge_rules::apply(&self.db, &self.live).await > 0 {
                self.alerter.check();
            }
            self.prober.new_devices(&[id]);
            self.alerter.new_devices(vec![id]);
        } else if out.came_online {
            tracing::info!(
                mac,
                device_id = id,
                source = s.source.as_str(),
                "device back online between sweeps"
            );
        }
        if out.new || out.came_online {
            self.alerter.check();
        }
        // Plain refreshes only move last_seen: the next sweep's update shows it.
        if out.new || out.came_online || out.ip_changed {
            self.live.notify(&[Topic::Devices, Topic::Events]);
        }
        Ok(Some(out))
    }

    async fn enabled(&mut self) -> bool {
        if self.enabled.1.is_none_or(|at| at.elapsed() > SETTINGS_TTL) {
            let on = match self.db.settings().await {
                Ok(s) => s.passive_presence_enabled,
                Err(err) => {
                    tracing::warn!("presence: cannot load settings: {err}");
                    self.enabled.0
                }
            };
            self.enabled = (on, Some(Instant::now()));
        }
        self.enabled.0
    }
}

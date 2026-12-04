//! Which device a packet came from.
//!
//! mDNS and SSDP arrive over UDP, so all lanlord knows of the sender is its
//! IP address. The address stored for a device is only as fresh as the last
//! sweep: when the router hands addresses out again (after a restart, say),
//! a device may announce from an address that the database still gives to
//! another device, and its records would be stored under the wrong MAC. So
//! the address is resolved on the network instead, with an ARP request that
//! only the current holder answers.

use std::{
    collections::HashMap,
    io,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use super::{arp, net::Target};
use crate::{config::ScanConfig, db::Db};

/// How long an answer (or the lack of one) is trusted.
const FRESH_FOR: Duration = Duration::from_secs(30);
/// How long to wait for the holder of an address to answer.
const PROBE_WAIT: Duration = Duration::from_millis(600);

/// Resolves the sender of a packet to a device; cheap to clone.
#[derive(Clone)]
pub struct MacResolver {
    source: Source,
}

#[derive(Clone)]
enum Source {
    Stored,
    Arp(Arc<Arp>),
    /// ARP on the scan interface, found on first use.
    Later(Arc<Later>),
    Fixed(Arc<HashMap<Ipv4Addr, String>>),
}

struct Later {
    cfg: ScanConfig,
    arp: Mutex<Option<Arc<Arp>>>,
}

/// Who holds an address, as far as the resolver can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// The device asked about, or the resolver cannot tell (no raw sockets
    /// and no other device stored at the address, or the request failed).
    Device,
    /// Another MAC answered (or the stored addresses give it to another
    /// device).
    Other,
    /// Nothing answered.
    Nobody,
}

/// What the resolver found out about an address.
enum Answer {
    /// The MAC that answered on the network, if any.
    Network(Option<String>),
    /// The device the stored addresses give it to.
    Stored(Option<(i64, String)>),
    /// The request failed.
    Failed,
}

struct Arp {
    target: Target,
    /// IP -> when asked and the MAC that answered.
    answers: Mutex<HashMap<Ipv4Addr, (Instant, Option<String>)>>,
    /// Raw sockets are not allowed: use the stored addresses.
    denied: AtomicBool,
}

impl MacResolver {
    /// Uses the addresses stored by sweeps (tests, or no raw sockets).
    pub fn stored() -> Self {
        Self {
            source: Source::Stored,
        }
    }

    /// Answers from a table of IP -> MAC instead of the network (tests).
    pub fn fixed(answers: impl IntoIterator<Item = (Ipv4Addr, String)>) -> Self {
        Self {
            source: Source::Fixed(Arc::new(answers.into_iter().collect())),
        }
    }

    /// Asks the network on `target`'s interface.
    pub fn arp(target: Target) -> Self {
        Self {
            source: Source::Arp(Arc::new(Arp::new(target))),
        }
    }

    /// Asks the network on the scan interface, which is looked up when it is
    /// first needed (and again while it cannot be found).
    pub fn arp_later(cfg: ScanConfig) -> Self {
        Self {
            source: Source::Later(Arc::new(Later {
                cfg,
                arp: Mutex::new(None),
            })),
        }
    }

    /// The device that holds `ip` now, and the MAC it holds it with. `None`
    /// if the address does not answer or its MAC is not a known device yet
    /// (the next sweep adds it).
    pub async fn device_for_ip(
        &self,
        db: &Db,
        ip: Ipv4Addr,
    ) -> anyhow::Result<Option<(i64, String)>> {
        match self.answer(db, ip).await? {
            Answer::Network(mac) => device_for_mac(db, mac).await,
            Answer::Stored(device) => Ok(device),
            Answer::Failed => Ok(None),
        }
    }

    /// Whether device `device_id`, with MACs `macs`, holds `ip` now: check
    /// before going to a device at its stored address, which may have been
    /// handed to another device since it was seen there.
    pub async fn holder(
        &self,
        db: &Db,
        ip: Ipv4Addr,
        device_id: i64,
        macs: &[String],
    ) -> anyhow::Result<Holder> {
        Ok(match self.answer(db, ip).await? {
            Answer::Network(Some(mac)) if macs.contains(&mac) => Holder::Device,
            Answer::Network(Some(_)) => Holder::Other,
            Answer::Network(None) => Holder::Nobody,
            Answer::Stored(Some((id, _))) if id != device_id => Holder::Other,
            Answer::Stored(_) | Answer::Failed => Holder::Device,
        })
    }

    async fn answer(&self, db: &Db, ip: Ipv4Addr) -> anyhow::Result<Answer> {
        let arp = match &self.source {
            Source::Arp(arp) => arp.clone(),
            Source::Later(later) => match later.arp().await {
                Some(arp) => arp,
                None => return stored(db, ip).await,
            },
            Source::Fixed(answers) => return Ok(Answer::Network(answers.get(&ip).cloned())),
            Source::Stored => return stored(db, ip).await,
        };
        if arp.denied.load(Ordering::Relaxed) {
            return stored(db, ip).await;
        }
        if let Some(mac) = arp.cached(ip) {
            return Ok(Answer::Network(mac));
        }
        match arp.ask(ip).await {
            Ok(mac) => Ok(Answer::Network(mac)),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                tracing::warn!(
                    "cannot send ARP requests ({err}); senders are matched by the addresses \
                     sweeps stored, which are wrong for a while after addresses change"
                );
                arp.denied.store(true, Ordering::Relaxed);
                stored(db, ip).await
            }
            Err(err) => {
                // Not stored: the next packet asks again.
                tracing::debug!("ARP request for {ip} failed: {err}");
                Ok(Answer::Failed)
            }
        }
    }
}

async fn stored(db: &Db, ip: Ipv4Addr) -> anyhow::Result<Answer> {
    Ok(Answer::Stored(db.device_for_ip(&ip.to_string()).await?))
}

impl Later {
    async fn arp(&self) -> Option<Arc<Arp>> {
        if let Some(arp) = self.arp.lock().unwrap().clone() {
            return Some(arp);
        }
        let cfg = self.cfg.clone();
        match tokio::task::spawn_blocking(move || Target::resolve(&cfg)).await {
            Ok(Ok(target)) => {
                let arp = Arc::new(Arp::new(target));
                *self.arp.lock().unwrap() = Some(arp.clone());
                Some(arp)
            }
            Ok(Err(err)) => {
                tracing::debug!("no interface to send ARP requests on yet: {err:#}");
                None
            }
            Err(err) => {
                tracing::debug!("{err}");
                None
            }
        }
    }
}

async fn device_for_mac(db: &Db, mac: Option<String>) -> anyhow::Result<Option<(i64, String)>> {
    let Some(mac) = mac else {
        return Ok(None);
    };
    Ok(db.device_for_mac(&mac).await?.map(|id| (id, mac)))
}

impl Arp {
    fn new(target: Target) -> Self {
        Self {
            target,
            answers: Mutex::new(HashMap::new()),
            denied: AtomicBool::new(false),
        }
    }

    fn cached(&self, ip: Ipv4Addr) -> Option<Option<String>> {
        let answers = self.answers.lock().unwrap();
        answers
            .get(&ip)
            .filter(|(at, _)| at.elapsed() < FRESH_FOR)
            .map(|(_, mac)| mac.clone())
    }

    async fn ask(&self, ip: Ipv4Addr) -> io::Result<Option<String>> {
        let target = self.target.clone();
        let mac = tokio::task::spawn_blocking(move || arp::probe(&target, ip, PROBE_WAIT))
            .await
            .map_err(io::Error::other)??
            .map(|m| m.to_string().to_ascii_lowercase());
        let mut answers = self.answers.lock().unwrap();
        if answers.len() > 4096 {
            answers.retain(|_, (at, _)| at.elapsed() < FRESH_FOR);
        }
        answers.insert(ip, (Instant::now(), mac.clone()));
        Ok(mac)
    }
}

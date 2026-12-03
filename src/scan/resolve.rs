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
use crate::db::Db;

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
    Fixed(Arc<HashMap<Ipv4Addr, String>>),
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
            source: Source::Arp(Arc::new(Arp {
                target,
                answers: Mutex::new(HashMap::new()),
                denied: AtomicBool::new(false),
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
        let arp = match &self.source {
            Source::Arp(arp) if !arp.denied.load(Ordering::Relaxed) => arp,
            Source::Fixed(answers) => return device_for_mac(db, answers.get(&ip).cloned()).await,
            Source::Stored | Source::Arp(_) => {
                return Ok(db.device_for_ip(&ip.to_string()).await?);
            }
        };
        let mac = match arp.cached(ip) {
            Some(mac) => mac,
            None => match arp.ask(ip).await {
                Ok(mac) => mac,
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    tracing::warn!(
                        "cannot send ARP requests ({err}); senders are matched by the addresses \
                         sweeps stored, which are wrong for a while after addresses change"
                    );
                    arp.denied.store(true, Ordering::Relaxed);
                    return Ok(db.device_for_ip(&ip.to_string()).await?);
                }
                Err(err) => {
                    // Not stored: the next packet asks again.
                    tracing::debug!("ARP request for {ip} failed: {err}");
                    return Ok(None);
                }
            },
        };
        device_for_mac(db, mac).await
    }
}

async fn device_for_mac(db: &Db, mac: Option<String>) -> anyhow::Result<Option<(i64, String)>> {
    let Some(mac) = mac else {
        return Ok(None);
    };
    Ok(db.device_for_mac(&mac).await?.map(|id| (id, mac)))
}

impl Arp {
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

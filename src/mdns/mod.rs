//! mDNS / DNS-SD discovery: host names and services devices announce.
//!
//! - **Listening** (all the time): UDP 5353 in the mDNS group, shared with
//!   other mDNS software on the host (Avahi, browsers). Devices announce
//!   themselves at startup and answer other hosts' queries by multicast.
//! - **Querying** (at startup and after every sweep): lists the service types
//!   on the network (`_services._dns-sd._udp.local`), asks for the instances
//!   of each, and asks every online device for its host name (reverse lookup
//!   of its address). Sent from a separate port, so answers also come back
//!   directly ("legacy unicast", RFC 6762 §6.7).
//!
//! Records are matched to devices by address: a service's host name (SRV) is
//! resolved through the address records in the packet, or ones from the
//! last few seconds. Otherwise the sender is taken to be the device, unless
//! it is a sleep proxy (it advertises `_sleep-proxy._udp`), which answers
//! for devices that sleep: then the service is skipped, since the address it
//! had may be another device's by now. Senders lanlord has not seen yet are
//! skipped until a later packet. Goodbyes (TTL 0) are ignored: devices send
//! them when they sleep and come back. Unchanged records are written at most
//! every 10 minutes. Every packet from the subnet is also a passive sighting
//! of its sender (see [`crate::presence`]). The `mdns_enabled` setting turns
//! all of it off.

pub mod info;
pub mod packet;

use std::{
    collections::{BTreeSet, HashMap},
    hash::{DefaultHasher, Hash, Hasher},
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use chrono::Utc;
use ipnetwork::Ipv4Network;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{net::UdpSocket, sync::mpsc};

use crate::{
    config::ScanConfig,
    db::{Db, MdnsServiceSeen},
    health::{CheckState, Health},
    live::{Live, Topic},
    metrics::Metrics,
    presence::{Presence, Sighting, Source},
    scan::{net::Target, resolve::MacResolver},
};

use packet::{Data, Name, Record};

/// How long answers to each round of queries are collected.
const ANSWER_WINDOW: Duration = Duration::from_secs(3);
/// Unchanged records are written (their last-seen time) at most this often.
const REWRITE_AFTER: Duration = Duration::from_secs(600);
/// An address record from an earlier packet resolves a service's host for
/// this long: answers to one query often come in several packets. After
/// that the address may have been handed to another device.
const HOST_FRESH: Duration = Duration::from_secs(10);
/// Host addresses, service hosts and sleep proxies are remembered this long.
const HOST_CACHE: Duration = Duration::from_secs(600);
/// A sender that advertised a sleep proxy counts as one for this long (it is
/// asked for one every query round).
const PROXY_FOR: Duration = Duration::from_secs(1800);
/// Service types asked for even if nothing lists them: some devices answer
/// for their services but not the type enumeration.
const WELL_KNOWN_TYPES: &[&str] = &[
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",
    "_device-info._tcp.local",
    "_companion-link._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_hap._tcp.local",
    "_smb._tcp.local",
    "_workstation._tcp.local",
    "_ssh._tcp.local",
    "_sleep-proxy._udp.local",
];
/// At most this many service types are asked for per round.
const MAX_TYPES: usize = 64;
/// Questions per query packet (they must fit in one datagram).
const QUESTIONS_PER_PACKET: usize = 20;

/// Handle to the mDNS task; cheap to clone.
#[derive(Clone)]
pub struct Mdns {
    query: Option<mpsc::UnboundedSender<()>>,
}

impl Mdns {
    /// mDNS off (tests).
    pub fn disabled() -> Self {
        Self { query: None }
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
        Self { query: Some(tx) }
    }

    /// Asks the network (called after every sweep).
    pub fn query(&self) {
        if let Some(tx) = &self.query {
            let _ = tx.send(());
        }
    }
}

/// A packet from the subnet.
struct Received {
    from: Ipv4Addr,
    records: Vec<Record>,
}

async fn run(
    db: Db,
    cfg: ScanConfig,
    live: Live,
    metrics: Metrics,
    presence: Presence,
    health: Health,
    mut query_rx: mpsc::UnboundedReceiver<()>,
) {
    let target = loop {
        let cfg = cfg.clone();
        match tokio::task::spawn_blocking(move || Target::resolve(&cfg)).await {
            Ok(Ok(t)) => break t,
            Ok(Err(err)) => {
                tracing::warn!("mDNS: no interface to listen on yet: {err:#}");
                health.set(
                    "mdns",
                    CheckState::Pending,
                    format!("waiting for the network interface: {err:#}"),
                );
            }
            Err(err) => tracing::warn!("mDNS: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    let (iface_ip, cidr) = (target.ip, target.cidr);

    let (tx, rx) = mpsc::channel::<Received>(1024);
    tokio::spawn(record_loop(
        Interpreter::new(cidr),
        Recorder::new(db.clone(), live).with_resolver(MacResolver::arp(target.clone())),
        db.clone(),
        presence,
        rx,
    ));

    let listener = match listener(iface_ip) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::warn!(
                "mDNS: cannot listen on UDP port {} ({err}); only queries find devices",
                packet::PORT
            );
            health.limited(
                "mdns",
                format!(
                    "cannot listen on UDP port {} ({err}), so only lanlord's own queries find \
                     devices, not their announcements",
                    packet::PORT
                ),
            );
            None
        }
    };
    if listener.is_some() {
        tracing::info!("mDNS: listening on {} ({iface_ip})", target.interface.name);
        health.ok(
            "mdns",
            format!(
                "listening on {}, UDP port {}",
                target.interface.name,
                packet::PORT
            ),
        );
    }
    let querying = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    spawn_query(&db, &querying, iface_ip, cidr, tx.clone(), metrics.clone());

    let mut buf = vec![0u8; 9000];
    loop {
        tokio::select! {
            res = recv(listener.as_ref(), &mut buf) => match res {
                Ok((len, from)) => forward(from, &buf[..len], cidr, &tx, &metrics),
                Err(err) => {
                    tracing::warn!("mDNS: receive failed: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            },
            cmd = query_rx.recv() => match cmd {
                Some(()) => spawn_query(&db, &querying, iface_ip, cidr, tx.clone(), metrics.clone()),
                None => return,
            },
        }
    }
}

fn forward(
    from: Ipv4Addr,
    datagram: &[u8],
    cidr: Ipv4Network,
    tx: &mpsc::Sender<Received>,
    metrics: &Metrics,
) {
    if !crate::scan::net::is_host(cidr, from) {
        return;
    }
    if let Some(records) = packet::parse_response(datagram)
        && !records.is_empty()
    {
        metrics.record_mdns_response();
        let _ = tx.try_send(Received { from, records }); // full: drop, devices repeat themselves
    }
}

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

/// UDP port 5353 in the mDNS group, shared with other mDNS software.
fn listener(iface_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, packet::PORT).into())?;
    s.join_multicast_v4(&packet::GROUP, &iface_ip)?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

fn spawn_query(
    db: &Db,
    lock: &std::sync::Arc<tokio::sync::Mutex<()>>,
    iface_ip: Ipv4Addr,
    cidr: Ipv4Network,
    tx: mpsc::Sender<Received>,
    metrics: Metrics,
) {
    // One round at a time; a round still running makes this one unneeded.
    let Ok(guard) = lock.clone().try_lock_owned() else {
        return;
    };
    let db = db.clone();
    tokio::spawn(async move {
        let _guard = guard;
        if !db.settings().await.map(|s| s.mdns_enabled).unwrap_or(true) {
            return;
        }
        if let Err(err) = query(&db, iface_ip, cidr, &tx, &metrics).await {
            tracing::warn!("mDNS query failed: {err}");
        }
    });
}

/// One round: service types, then their instances and every online
/// device's host name.
async fn query(
    db: &Db,
    iface_ip: Ipv4Addr,
    cidr: Ipv4Network,
    tx: &mpsc::Sender<Received>,
    metrics: &Metrics,
) -> anyhow::Result<()> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.bind(&SocketAddrV4::new(iface_ip, 0).into())?;
    s.set_multicast_if_v4(&iface_ip)?;
    s.set_multicast_ttl_v4(255)?; // RFC 6762 §11
    s.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(s.into())?;
    let group = SocketAddrV4::new(packet::GROUP, packet::PORT);
    let mut buf = vec![0u8; 9000];

    // Round 1: which service types are there.
    socket
        .send_to(
            &packet::query(&[("_services._dns-sd._udp.local", packet::TYPE_PTR)]),
            group,
        )
        .await?;
    let mut types: BTreeSet<String> = WELL_KNOWN_TYPES.iter().map(|t| t.to_string()).collect();
    collect(&socket, &mut buf, cidr, tx, metrics, |records| {
        types.extend(service_types(records));
    })
    .await?;

    // Round 2: instances of each type, and host names by address.
    let ips: Vec<Ipv4Addr> = db
        .online_ips()
        .await?
        .into_iter()
        .filter_map(|ip| ip.parse().ok())
        .filter(|ip| cidr.contains(*ip) && *ip != iface_ip)
        .collect();
    let reverse: Vec<String> = ips.iter().map(|ip| packet::reverse_name(*ip)).collect();
    let questions: Vec<(&str, u16)> = types
        .iter()
        .take(MAX_TYPES)
        .map(|t| (t.as_str(), packet::TYPE_PTR))
        .chain(reverse.iter().map(|r| (r.as_str(), packet::TYPE_PTR)))
        .collect();
    for chunk in questions.chunks(QUESTIONS_PER_PACKET) {
        socket.send_to(&packet::query(chunk), group).await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut answers = 0;
    collect(&socket, &mut buf, cidr, tx, metrics, |_| answers += 1).await?;
    tracing::debug!(
        types = types.len(),
        hosts = ips.len(),
        "mDNS query: {answers} answers"
    );
    Ok(())
}

/// Forwards answers arriving within [`ANSWER_WINDOW`], calling `each` too.
async fn collect(
    socket: &UdpSocket,
    buf: &mut [u8],
    cidr: Ipv4Network,
    tx: &mpsc::Sender<Received>,
    metrics: &Metrics,
    mut each: impl FnMut(&[Record]),
) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + ANSWER_WINDOW;
    while let Ok(res) = tokio::time::timeout_at(deadline, socket.recv_from(buf)).await {
        let (len, from) = res?;
        let std::net::SocketAddr::V4(from) = from else {
            continue;
        };
        let from = *from.ip();
        if !crate::scan::net::is_host(cidr, from) {
            continue;
        }
        if let Some(records) = packet::parse_response(&buf[..len]) {
            each(&records);
            metrics.record_mdns_response();
            let _ = tx.try_send(Received { from, records });
        }
    }
    Ok(())
}

/// Service types listed in answers to `_services._dns-sd._udp.local`.
fn service_types(records: &[Record]) -> Vec<String> {
    records
        .iter()
        .filter(|r| is_name(&r.name, &["_services", "_dns-sd", "_udp", "local"]))
        .filter_map(|r| match &r.data {
            Data::Ptr(t) if service_type(t).is_some() && t.len() == 3 => {
                Some(format!("{}.local", service_type(t)?))
            }
            _ => None,
        })
        .collect()
}

fn is_name(name: &[String], labels: &[&str]) -> bool {
    name.len() == labels.len()
        && name
            .iter()
            .zip(labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// `_airplay._tcp` for a name ending in `_airplay._tcp.local`.
fn service_type(name: &[String]) -> Option<String> {
    let [.., svc, proto, local] = name else {
        return None;
    };
    let proto = proto.to_ascii_lowercase();
    (local.eq_ignore_ascii_case("local")
        && (proto == "_tcp" || proto == "_udp")
        && svc.starts_with('_')
        && svc.len() > 1
        && svc.len() <= 64)
        .then(|| format!("{svc}._{}", &proto[1..]))
}

/// A host name without `.local`; `None` for other domains.
fn local_host(name: &[String]) -> Option<String> {
    match name {
        [host, local] if local.eq_ignore_ascii_case("local") && !host.is_empty() => {
            Some(host.chars().take(253).collect())
        }
        _ => None,
    }
}

/// What a packet says, matched to addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    Host { ip: Ipv4Addr, hostname: String },
    Service { ip: Ipv4Addr, seen: MdnsServiceSeen },
}

impl Observation {
    pub fn ip(&self) -> Ipv4Addr {
        match self {
            Observation::Host { ip, .. } | Observation::Service { ip, .. } => *ip,
        }
    }
}

/// Turns packets into observations; remembers host addresses and service
/// hosts across packets.
pub struct Interpreter {
    cidr: Ipv4Network,
    /// host name (lowercase) -> address
    hosts: HashMap<String, (Ipv4Addr, Instant)>,
    /// (service, instance) -> host name (lowercase)
    targets: HashMap<(String, String), String>,
    /// Senders that advertised a sleep proxy, and when.
    proxies: HashMap<Ipv4Addr, Instant>,
}

impl Interpreter {
    pub fn new(cidr: Ipv4Network) -> Self {
        Self {
            cidr,
            hosts: HashMap::new(),
            targets: HashMap::new(),
            proxies: HashMap::new(),
        }
    }

    pub fn interpret(&mut self, from: Ipv4Addr, records: &[Record]) -> Vec<Observation> {
        self.interpret_at(from, records, Instant::now())
    }

    /// [`Self::interpret`] for a packet that arrived at `now` (tests).
    pub fn interpret_at(
        &mut self,
        from: Ipv4Addr,
        records: &[Record],
        now: Instant,
    ) -> Vec<Observation> {
        let age = |at: Instant| now.saturating_duration_since(at);
        if self.hosts.len() > 4096 {
            self.hosts.retain(|_, (_, at)| age(*at) < HOST_CACHE);
            if self.hosts.len() > 4096 {
                self.hosts.clear();
            }
        }
        if self.targets.len() > 4096 {
            self.targets.clear();
        }
        if self.proxies.len() > 256 {
            self.proxies.retain(|_, at| age(*at) < PROXY_FOR);
        }
        let mut out = Vec::new();
        // Hosts first, so services in the same packet resolve.
        for r in records.iter().filter(|r| r.ttl > 0) {
            let (host, ip) = match &r.data {
                Data::A(ip) => match local_host(&r.name) {
                    Some(h) => (h, *ip),
                    None => continue,
                },
                Data::Ptr(target) => {
                    match (packet::parse_reverse_name(&r.name), local_host(target)) {
                        (Some(ip), Some(h)) => (h, ip),
                        _ => continue,
                    }
                }
                _ => continue,
            };
            if !crate::scan::net::is_host(self.cidr, ip) {
                continue; // link-local, Docker bridges, ...
            }
            self.hosts.insert(host.to_ascii_lowercase(), (ip, now));
            let obs = Observation::Host { ip, hostname: host };
            if !out.contains(&obs) {
                out.push(obs);
            }
        }

        // Services: SRV and TXT records owned by an instance, and PTRs naming
        // one.
        let mut services: Vec<MdnsServiceSeen> = Vec::new();
        for r in records.iter().filter(|r| r.ttl > 0) {
            match &r.data {
                Data::Ptr(target) if service_type(&r.name).is_some() && r.name.len() == 3 => {
                    if !is_name(&r.name, &["_services", "_dns-sd", "_udp", "local"]) {
                        entry(&mut services, target);
                    }
                }
                Data::Srv { port, target } => {
                    if let Some(i) = entry(&mut services, &r.name) {
                        services[i].port = Some(*port);
                        services[i].hostname = local_host(target);
                    }
                }
                Data::Txt(strings) => {
                    if let Some(i) = entry(&mut services, &r.name) {
                        services[i].txt = Some(info::txt_map(strings));
                    }
                }
                _ => {}
            }
        }
        if services.iter().any(|s| s.service == "_sleep-proxy._udp") {
            self.proxies.insert(from, now);
        }
        let proxy = self
            .proxies
            .get(&from)
            .is_some_and(|at| age(*at) < PROXY_FOR);
        for s in services {
            let key = (s.service.clone(), s.instance.clone());
            if let Some(h) = &s.hostname {
                self.targets.insert(key.clone(), h.to_ascii_lowercase());
            }
            let host = self
                .targets
                .get(&key)
                .and_then(|h| self.hosts.get(h))
                .filter(|(_, at)| age(*at) < HOST_CACHE);
            let ip = match host {
                Some((ip, at)) if age(*at) < HOST_FRESH => *ip,
                _ if s.service == "_sleep-proxy._udp" => from,
                // A sleep proxy answers for others: only its own services
                // (at its own address) are the sender's.
                Some((ip, _)) if proxy && *ip != from => continue,
                None if proxy => continue,
                _ => from,
            };
            if crate::scan::net::is_host(self.cidr, ip) {
                out.push(Observation::Service { ip, seen: s });
            }
        }
        out
    }
}

/// The index of the instance `instance_name` names in `services`, added if
/// new; `None` if it is not an instance name.
fn entry(services: &mut Vec<MdnsServiceSeen>, instance_name: &Name) -> Option<usize> {
    let [instance, ..] = instance_name.as_slice() else {
        return None;
    };
    if instance_name.len() != 4 || instance.is_empty() {
        return None; // subtypes (`_printer._sub._http._tcp`), other domains
    }
    let service = service_type(instance_name)?;
    let instance: String = instance.chars().take(128).collect();
    if let Some(i) = services
        .iter()
        .position(|s| s.service == service && s.instance == instance)
    {
        return Some(i);
    }
    services.push(MdnsServiceSeen {
        service,
        instance,
        hostname: None,
        port: None,
        txt: None,
    });
    Some(services.len() - 1)
}

async fn record_loop(
    mut interpreter: Interpreter,
    mut recorder: Recorder,
    db: Db,
    presence: Presence,
    mut rx: mpsc::Receiver<Received>,
) {
    let mut enabled = (true, Instant::now() - Duration::from_secs(3600));
    while let Some(p) = rx.recv().await {
        if enabled.1.elapsed() > Duration::from_secs(30) {
            enabled = (
                db.settings().await.map(|s| s.mdns_enabled).unwrap_or(true),
                Instant::now(),
            );
        }
        if !enabled.0 {
            continue;
        }
        presence.sighted(Sighting::from_ip(Source::Mdns, p.from));
        let observations = interpreter.interpret(p.from, &p.records);
        if let Err(err) = recorder.record(&observations).await {
            tracing::warn!("mDNS: cannot record what {} said: {err:#}", p.from);
        }
    }
}

/// Matches observations to devices and stores them.
pub struct Recorder {
    db: Db,
    live: Live,
    resolver: MacResolver,
    /// (address, what) -> when last written and a hash of it.
    recent: HashMap<(Ipv4Addr, String), (Instant, u64)>,
}

impl Recorder {
    pub fn new(db: Db, live: Live) -> Self {
        Self {
            db,
            live,
            resolver: MacResolver::stored(),
            recent: HashMap::new(),
        }
    }

    /// Matches senders with `resolver` instead of the stored addresses.
    pub fn with_resolver(mut self, resolver: MacResolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// Stores observations (of one packet); refreshes names of the devices
    /// whose records changed.
    pub async fn record(&mut self, observations: &[Observation]) -> anyhow::Result<()> {
        let now = Utc::now();
        let mut macs: HashMap<Ipv4Addr, Option<String>> = HashMap::new();
        let mut changed: BTreeSet<String> = BTreeSet::new();
        for obs in observations {
            let (key, hash) = match obs {
                Observation::Host { hostname, .. } => (format!("h:{hostname}"), hash_of(hostname)),
                Observation::Service { seen, .. } => (
                    format!("s:{}/{}", seen.service, seen.instance),
                    hash_of(&(&seen.hostname, seen.port, &seen.txt)),
                ),
            };
            let recent_key = (obs.ip(), key);
            if let Some((at, h)) = self.recent.get(&recent_key)
                && *h == hash
                && at.elapsed() < REWRITE_AFTER
            {
                continue;
            }
            let mac = match macs.get(&obs.ip()) {
                Some(m) => m.clone(),
                None => {
                    let m = self
                        .resolver
                        .device_for_ip(&self.db, obs.ip())
                        .await?
                        .map(|(_, mac)| mac);
                    macs.insert(obs.ip(), m.clone());
                    m
                }
            };
            let Some(mac) = mac else {
                continue; // not debounced: the sweep may add it any moment
            };
            if self.recent.len() > 10_000 {
                self.recent.clear();
            }
            self.recent.insert(recent_key, (Instant::now(), hash));
            let new = match obs {
                Observation::Host { hostname, .. } => {
                    self.db.record_mdns_host(&mac, hostname, now).await?
                }
                Observation::Service { seen, .. } => {
                    self.db.record_mdns_service(&mac, seen, now).await?
                }
            };
            if new {
                changed.insert(mac);
            }
        }
        for mac in &changed {
            self.db.refresh_mdns_name(mac).await?;
        }
        if !changed.is_empty() {
            self.live.notify(&[Topic::Devices]);
            // A new device may just have sent a host name a merge rule has.
            crate::merge_rules::apply(&self.db, &self.live).await;
        }
        Ok(())
    }
}

fn hash_of(v: &impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet::tests::n;

    const CIDR: &str = "192.168.1.0/24";

    fn rec(name: &str, ttl: u32, data: Data) -> Record {
        Record {
            name: n(name),
            ttl,
            data,
        }
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    #[test]
    fn services_resolve_through_address_records() {
        let mut i = Interpreter::new(CIDR.parse().unwrap());
        // A sleep proxy (.2) answering for a sleeping Mac (.30).
        let obs = i.interpret(
            ip(2),
            &[
                rec(
                    "_airplay._tcp.local",
                    4500,
                    Data::Ptr(n("Joe's Mac._airplay._tcp.local")),
                ),
                rec(
                    "Joe's Mac._airplay._tcp.local",
                    120,
                    Data::Srv {
                        port: 7000,
                        target: n("joes-mac.local"),
                    },
                ),
                rec(
                    "Joe's Mac._airplay._tcp.local",
                    4500,
                    Data::Txt(vec![b"model=Mac14,3".to_vec()]),
                ),
                rec("joes-mac.local", 120, Data::A(ip(30))),
                rec("other.local", 120, Data::A("169.254.3.4".parse().unwrap())),
            ],
        );
        assert_eq!(
            obs,
            vec![
                Observation::Host {
                    ip: ip(30),
                    hostname: "joes-mac".into()
                },
                Observation::Service {
                    ip: ip(30),
                    seen: MdnsServiceSeen {
                        service: "_airplay._tcp".into(),
                        instance: "Joe's Mac".into(),
                        hostname: Some("joes-mac".into()),
                        port: Some(7000),
                        txt: Some(
                            [("model".to_string(), "Mac14,3".to_string())]
                                .into_iter()
                                .collect()
                        ),
                    }
                },
            ]
        );

        // A TXT-only update right after still goes to .30.
        let t0 = Instant::now();
        let txt = [rec(
            "Joe's Mac._airplay._tcp.local",
            4500,
            Data::Txt(vec![b"model=Mac14,4".to_vec()]),
        )];
        let obs = i.interpret_at(ip(2), &txt, t0);
        assert_eq!(obs[0].ip(), ip(30));

        // Later, .30 may be another device's. From a sender not known as a
        // sleep proxy, the update is the sender's own (the Mac at a new
        // address).
        let later = t0 + HOST_FRESH + Duration::from_secs(1);
        let obs = i.interpret_at(ip(31), &txt, later);
        assert_eq!(obs[0].ip(), ip(31));
    }

    #[test]
    fn sleep_proxies_answer_only_for_fresh_addresses() {
        let mut i = Interpreter::new(CIDR.parse().unwrap());
        let t0 = Instant::now();
        let srv = |port| {
            rec(
                "Bedroom TV._airplay._tcp.local",
                120,
                Data::Srv {
                    port,
                    target: n("bedroom-tv.local"),
                },
            )
        };
        // .2 is a sleep proxy, answering for the TV at .63.
        let obs = i.interpret_at(
            ip(2),
            &[
                rec(
                    "_sleep-proxy._udp.local",
                    4500,
                    Data::Ptr(n("70-35-60-63 Living Room._sleep-proxy._udp.local")),
                ),
                srv(7000),
                rec("bedroom-tv.local", 120, Data::A(ip(63))),
            ],
            t0,
        );
        let ips: Vec<Ipv4Addr> = obs.iter().map(Observation::ip).collect();
        assert_eq!(ips, [ip(63), ip(2), ip(63)]);

        // Minutes later the proxy answers again without the address record:
        // .63 may be another device's by now, and the proxy is not the TV.
        let later = t0 + Duration::from_secs(120);
        assert_eq!(i.interpret_at(ip(2), &[srv(7001)], later), []);
        let unknown = rec(
            "Kitchen._raop._tcp.local",
            4500,
            Data::Txt(vec![b"am=AudioAccessory5,1".to_vec()]),
        );
        assert_eq!(
            i.interpret_at(ip(2), std::slice::from_ref(&unknown), later),
            []
        );

        // Its own services, at its own address, are still its own.
        i.interpret_at(ip(2), &[rec("living-room.local", 120, Data::A(ip(2)))], t0);
        let own = rec(
            "Living Room._airplay._tcp.local",
            120,
            Data::Srv {
                port: 7000,
                target: n("living-room.local"),
            },
        );
        assert_eq!(i.interpret_at(ip(2), &[own], later)[0].ip(), ip(2));

        // Any other sender owns what it says without an address record.
        assert_eq!(i.interpret_at(ip(40), &[unknown], later)[0].ip(), ip(40));
    }

    #[test]
    fn unresolved_services_belong_to_the_sender_and_goodbyes_are_ignored() {
        let mut i = Interpreter::new(CIDR.parse().unwrap());
        let obs = i.interpret(
            ip(50),
            &[
                rec(
                    "_ipp._tcp.local",
                    4500,
                    Data::Ptr(n("Brother MFC._ipp._tcp.local")),
                ),
                rec(
                    "_services._dns-sd._udp.local",
                    4500,
                    Data::Ptr(n("_ipp._tcp.local")),
                ),
                rec(
                    "_printer._sub._http._tcp.local",
                    4500,
                    Data::Ptr(n("Brother MFC._http._tcp.local")),
                ),
                rec("gone.local", 0, Data::A(ip(51))),
            ],
        );
        assert_eq!(
            obs,
            vec![Observation::Service {
                ip: ip(50),
                seen: MdnsServiceSeen {
                    service: "_ipp._tcp".into(),
                    instance: "Brother MFC".into(),
                    hostname: None,
                    port: None,
                    txt: None,
                }
            }]
        );
    }

    #[test]
    fn reverse_lookups_name_hosts() {
        let mut i = Interpreter::new(CIDR.parse().unwrap());
        let obs = i.interpret(
            ip(21),
            &[rec(
                "21.1.168.192.in-addr.arpa",
                10,
                Data::Ptr(n("nas.local")),
            )],
        );
        assert_eq!(
            obs,
            vec![Observation::Host {
                ip: ip(21),
                hostname: "nas".into()
            }]
        );
    }

    #[test]
    fn lists_service_types() {
        let recs = [
            rec(
                "_services._dns-sd._udp.local",
                4500,
                Data::Ptr(n("_googlecast._tcp.local")),
            ),
            rec(
                "_services._dns-sd._udp.local",
                4500,
                Data::Ptr(n("_matter._udp.local")),
            ),
            rec(
                "_services._dns-sd._udp.local",
                4500,
                Data::Ptr(n("bogus.local")),
            ),
        ];
        assert_eq!(
            service_types(&recs),
            vec!["_googlecast._tcp.local", "_matter._udp.local"]
        );
    }
}

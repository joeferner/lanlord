//! Periodic network scanning.
//!
//! [`Scanner::start`] spawns a task that sweeps the subnet once at startup and
//! then every `scan_interval_secs` (a runtime setting), and applies the
//! results to device presence. If a router integration is configured, the
//! router is polled alongside each sweep: its online clients count as seen,
//! and its names and DHCP reservations are applied. The API can ask for a
//! sweep right away and read the status of the last one.
//!
//! The ARP socket stays open between sweeps (see [`arp::Listener`]): ARP
//! traffic in between counts as passive sightings (see [`crate::presence`]).
//!
//! With the `fake-network` feature, sweeps can ask a made-up network instead
//! (see [`Source`] and `crate::fake`), for UI tests.
//!
//! A sweep that panics counts as a failed sweep; the task goes on. If sweeps
//! stop finishing anyway (a hung sweep), [`Scanner::stalled`] says so and
//! `/healthz` fails, so that the process is restarted.

pub mod arp;
pub mod net;
pub mod resolve;

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use ipnetwork::Ipv4Network;
use serde::Serialize;
use tokio::{sync::mpsc, time::Duration};
use utoipa::ToSchema;

use crate::{
    alerts::Alerter,
    config::ScanConfig,
    db::{Db, SeenHost},
    health::Health,
    live::{Live, Topic},
    mdns::Mdns,
    metrics::{Metrics, SweepCounts},
    presence::Presence,
    probe::Prober,
    router::{RouterIntegration, RouterSnapshot},
    ssdp::Ssdp,
};

/// How long past its due time a sweep may take to finish before the
/// scanner counts as stalled: far more than a sweep and a router poll need.
const STALL_GRACE: Duration = Duration::from_secs(15 * 60);

/// How long a router poll may take before the sweep goes on without it.
const ROUTER_TIMEOUT: Duration = Duration::from_secs(120);

/// The state of the scanner, as shown in the UI.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct ScanStatus {
    /// `false` if scanning is turned off in the configuration.
    pub enabled: bool,
    /// A sweep is in progress.
    pub running: bool,
    /// Interface used by the last sweep.
    #[schema(example = "eth0")]
    pub interface: Option<String>,
    /// Subnet swept by the last sweep.
    #[schema(example = "192.168.1.0/24")]
    pub cidr: Option<String>,
    /// About how long a sweep of that subnet takes at most, in seconds. The
    /// scan interval cannot be set shorter.
    #[schema(example = 9)]
    pub estimated_sweep_secs: Option<u32>,
    pub last_scan: Option<ScanSummary>,
    pub next_scan_at: Option<DateTime<Utc>>,
    /// The router integration; `null` if none is configured.
    pub router: Option<RouterStatus>,
}

/// The result of the last router poll.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RouterStatus {
    /// Integration, e.g. `deco`.
    #[schema(example = "deco")]
    pub kind: String,
    /// When the last poll finished; `null` before the first one.
    pub last_poll_at: Option<DateTime<Utc>>,
    /// Clients in the router's list at the last poll, online or not; `null`
    /// if the router could not list them.
    pub clients: Option<u32>,
    /// Clients the router reported online at the last poll, from its client
    /// list or, when that failed, its lighter list of online clients (e.g.
    /// a Deco's traffic statistics); `null` if neither worked.
    pub online: Option<u32>,
    /// DHCP address reservations; `null` if the router could not list them.
    pub reservations: Option<u32>,
    /// What failed in the last poll; `null` if everything worked. With
    /// `clients` or `reservations` set, the poll worked in part.
    pub error: Option<String>,
}

/// The result of one sweep.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ScanSummary {
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    /// Hosts that answered, including this machine.
    pub hosts_found: u32,
    pub new_devices: u32,
    pub came_online: u32,
    pub went_offline: u32,
    /// Why the sweep failed; `null` if it succeeded.
    pub error: Option<String>,
}

#[derive(Debug)]
enum Command {
    ScanNow,
    /// Settings changed: recompute the next sweep time.
    Reschedule,
}

/// Where sweeps find hosts.
#[derive(Clone)]
pub enum Source {
    /// ARP requests on the configured interface.
    Arp,
    /// A made-up network, for UI tests. Sweeps run only at startup and on
    /// request, not on a schedule.
    #[cfg(feature = "fake-network")]
    Fake(crate::fake::FakeNetwork),
}

impl Source {
    fn periodic(&self) -> bool {
        match self {
            Self::Arp => true,
            #[cfg(feature = "fake-network")]
            Self::Fake(_) => false,
        }
    }
}

/// Handle to the scanner task; cheap to clone.
#[derive(Clone)]
pub struct Scanner {
    status: Arc<RwLock<ScanStatus>>,
    commands: Option<mpsc::UnboundedSender<Command>>,
    /// By when the next sweep should have finished; see [`Scanner::stalled`].
    due: Arc<Mutex<DateTime<Utc>>>,
}

/// Why a sweep could not be started.
#[derive(Debug, thiserror::Error)]
pub enum ScanNowError {
    #[error("scanning is disabled in the configuration (scan.enabled = false)")]
    Disabled,
    #[error("a sweep is already running")]
    AlreadyRunning,
}

impl Scanner {
    /// A scanner that never scans (scanning disabled, or tests).
    pub fn disabled() -> Self {
        Self {
            status: Arc::default(),
            commands: None,
            due: Arc::new(Mutex::new(DateTime::<Utc>::MAX_UTC)),
        }
    }

    /// Starts the scanner task, or returns a disabled scanner if `cfg.enabled`
    /// is off (a fake network is swept either way).
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        db: Db,
        cfg: ScanConfig,
        source: Source,
        router: Option<Arc<dyn RouterIntegration>>,
        discovery: Discovery,
        live: Live,
        metrics: Metrics,
        alerter: Alerter,
        prober: Prober,
        presence: Presence,
        health: Health,
    ) -> Self {
        #[cfg(feature = "fake-network")]
        if let Source::Fake(_) = source {
            tracing::warn!("sweeping a FAKE network (fake_network.enabled); for tests only");
            health.ok("interface", "fake network (for tests)");
            health.ok("arp", "fake network (for tests)");
        }
        if !cfg.enabled && matches!(source, Source::Arp) {
            tracing::info!("network scanning is disabled");
            health.off(
                "arp",
                "scanning is turned off in the configuration (scan.enabled = false)",
            );
            if router.is_some() {
                tracing::warn!(
                    "the router is polled along with sweeps, so it is not polled either"
                );
            }
            return Self::disabled();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let scanner = Self {
            status: Arc::new(RwLock::new(ScanStatus {
                enabled: true,
                router: router.as_ref().map(|r| RouterStatus {
                    kind: r.kind().into(),
                    last_poll_at: None,
                    clients: None,
                    online: None,
                    reservations: None,
                    error: None,
                }),
                ..Default::default()
            })),
            commands: Some(tx),
            due: Arc::new(Mutex::new(Utc::now() + STALL_GRACE)),
        };
        let ctx = Ctx {
            db,
            cfg,
            source,
            router,
            discovery,
            status: scanner.status.clone(),
            live,
            metrics,
            alerter,
            prober,
            presence,
            health,
            listener: Mutex::new(None),
            due: scanner.due.clone(),
        };
        tokio::spawn(run(ctx, rx));
        scanner
    }

    pub fn status(&self) -> ScanStatus {
        self.status.read().unwrap().clone()
    }

    /// Why the scanner is stuck at `now`, or `None` if it is working (or
    /// disabled): its task has ended, or no sweep finished by the time one
    /// should have (the next sweep's time, or a running sweep's start, plus
    /// 15 minutes). A failed sweep still counts as finished: it is the
    /// loop that must go on.
    pub fn stalled(&self, now: DateTime<Utc>) -> Option<String> {
        let tx = self.commands.as_ref()?;
        if tx.is_closed() {
            return Some("the scanner task has stopped".into());
        }
        let due = *self.due.lock().unwrap();
        (now > due).then(|| {
            format!(
                "no sweep has finished since it was due at {}",
                (due - STALL_GRACE).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )
        })
    }

    pub fn scan_now(&self) -> Result<(), ScanNowError> {
        let tx = self.commands.as_ref().ok_or(ScanNowError::Disabled)?;
        // Check and set under one lock so that two quick requests queue one sweep.
        let mut status = self.status.write().unwrap();
        if status.running {
            return Err(ScanNowError::AlreadyRunning);
        }
        if tx.send(Command::ScanNow).is_err() {
            return Err(ScanNowError::Disabled); // the task has stopped
        }
        status.running = true;
        Ok(())
    }

    /// Call after the scan interval setting changed.
    pub fn reschedule(&self) {
        if let Some(tx) = &self.commands {
            let _ = tx.send(Command::Reschedule);
        }
    }
}

/// The passive listeners, asked to look actively after every successful
/// sweep so that new devices are described soon.
#[derive(Clone)]
pub struct Discovery {
    pub ssdp: Ssdp,
    pub mdns: Mdns,
}

impl Discovery {
    pub fn disabled() -> Self {
        Self {
            ssdp: Ssdp::disabled(),
            mdns: Mdns::disabled(),
        }
    }

    fn after_sweep(&self) {
        self.ssdp.search();
        self.mdns.query();
    }
}

/// What the scanner task works with.
struct Ctx {
    db: Db,
    cfg: ScanConfig,
    source: Source,
    router: Option<Arc<dyn RouterIntegration>>,
    discovery: Discovery,
    status: Arc<RwLock<ScanStatus>>,
    live: Live,
    metrics: Metrics,
    alerter: Alerter,
    prober: Prober,
    presence: Presence,
    health: Health,
    /// The ARP listener, opened by the first sweep and kept open.
    listener: Mutex<Option<Arc<arp::Listener>>>,
    /// By when the next sweep should have finished (see [`Scanner::stalled`]).
    due: Arc<Mutex<DateTime<Utc>>>,
}

async fn run(ctx: Ctx, mut rx: mpsc::UnboundedReceiver<Command>) {
    let Ctx {
        db, status, live, ..
    } = &ctx;
    loop {
        let started = Instant::now();
        *ctx.due.lock().unwrap() = Utc::now() + STALL_GRACE;
        guarded(sweep_once(&ctx), || {
            // Recorded as a failed sweep; the loop goes on. A panic while
            // the status was locked poisoned it: clear that too.
            status.clear_poison();
            let mut s = status.write().unwrap_or_else(|e| e.into_inner());
            s.running = false;
            s.last_scan = Some(ScanSummary {
                started_at: Utc::now(),
                duration_ms: started.elapsed().as_millis() as u64,
                hosts_found: 0,
                new_devices: 0,
                came_online: 0,
                went_offline: 0,
                error: Some("the sweep crashed (see the log)".into()),
            });
        })
        .await;

        let periodic = ctx.source.periodic();
        let mut next = started + interval(db).await;
        loop {
            let next_at = Utc::now() + next.saturating_duration_since(Instant::now());
            if periodic {
                *ctx.due.lock().unwrap() = next_at + STALL_GRACE;
                status.write().unwrap().next_scan_at = Some(next_at);
            } else {
                *ctx.due.lock().unwrap() = DateTime::<Utc>::MAX_UTC;
            }
            live.notify(&[Topic::Scan]);
            tokio::select! {
                _ = tokio::time::sleep_until(next.into()), if periodic => break,
                cmd = rx.recv() => match cmd {
                    None => return, // all handles dropped: shutting down
                    Some(Command::ScanNow) => break,
                    Some(Command::Reschedule) => next = started + interval(db).await,
                },
            }
        }
    }
}

/// Whether no host but this machine (`own_mac`) was seen.
fn nobody_else(hosts: &[SeenHost], own_mac: &str) -> bool {
    hosts.iter().all(|h| h.mac == own_mac)
}

/// Runs `fut`; if it panics, logs it and calls `on_panic` instead of
/// unwinding further, so that one bad sweep does not end the scanner task.
async fn guarded(fut: impl std::future::Future<Output = ()>, on_panic: impl FnOnce()) {
    if let Err(panic) = std::panic::AssertUnwindSafe(fut).catch_unwind().await {
        let what = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".into());
        tracing::error!("sweep crashed: {what}");
        on_panic();
    }
}

async fn interval(db: &Db) -> Duration {
    let settings = db.settings().await.unwrap_or_else(|err| {
        tracing::warn!("cannot load settings, using defaults: {err}");
        Default::default()
    });
    Duration::from_secs(settings.scan_interval_secs.into())
}

async fn sweep_once(ctx: &Ctx) {
    let Ctx {
        status,
        live,
        metrics,
        alerter,
        ..
    } = ctx;
    status.write().unwrap().running = true;
    live.notify(&[Topic::Scan]);
    let started_at = Utc::now();
    let started = Instant::now();

    let result = sweep_and_record(ctx).await;
    let elapsed = started.elapsed();
    let duration_ms = elapsed.as_millis() as u64;
    metrics.record_sweep(
        elapsed.as_secs_f64(),
        result.as_ref().ok().map(|r| SweepCounts {
            hosts_found: r.hosts_found,
            new_devices: r.outcome.new_devices,
            came_online: r.outcome.came_online,
            went_offline: r.outcome.went_offline,
            retried: r.retried,
            recovered: r.recovered,
        }),
    );
    let summary = match result {
        Ok(Recorded {
            hosts_found,
            outcome,
            retried,
            recovered,
        }) => {
            tracing::info!(
                hosts_found,
                retried,
                recovered,
                new = outcome.new_devices,
                online = outcome.came_online,
                offline = outcome.went_offline,
                "sweep finished in {duration_ms} ms"
            );
            ctx.prober.new_devices(&outcome.new_device_ids);
            ctx.prober.queue_unprobed(&ctx.db).await;
            alerter.new_devices(outcome.new_device_ids.clone());
            alerter.check();
            ctx.discovery.after_sweep();
            ScanSummary {
                started_at,
                duration_ms,
                hosts_found,
                new_devices: outcome.new_devices,
                came_online: outcome.came_online,
                went_offline: outcome.went_offline,
                error: None,
            }
        }
        Err(err) => {
            tracing::error!("sweep failed: {err:#}");
            ScanSummary {
                started_at,
                duration_ms,
                hosts_found: 0,
                new_devices: 0,
                came_online: 0,
                went_offline: 0,
                error: Some(format!("{err:#}")),
            }
        }
    };
    let changed = summary.error.is_none();
    {
        let mut s = status.write().unwrap();
        s.running = false;
        s.last_scan = Some(summary);
    }
    // Every successful sweep updates last-seen times; presence events only
    // sometimes, but a refetch of an unchanged page is cheap.
    if changed {
        live.notify(&[Topic::Scan, Topic::Devices, Topic::Events]);
    } else {
        live.notify(&[Topic::Scan]);
    }
}

/// What a sweep found, before it is recorded.
struct Swept {
    cidr: Ipv4Network,
    /// This machine's MAC, normalized.
    own_mac: String,
    /// One per address: a MAC can hold several.
    hosts: Vec<SeenHost>,
    /// The router's answer, if there is a router and it answered.
    snapshot: Option<RouterSnapshot>,
    /// Online devices that missed the broadcasts and were asked again by
    /// unicast, and how many of them answered.
    retried: u32,
    recovered: u32,
}

/// What a sweep found and changed.
struct Recorded {
    hosts_found: u32,
    outcome: crate::db::SweepOutcome,
    /// See [`Swept`].
    retried: u32,
    recovered: u32,
}

async fn sweep_and_record(ctx: &Ctx) -> anyhow::Result<Recorded> {
    let db = &ctx.db;
    let Swept {
        cidr,
        own_mac,
        mut hosts,
        snapshot,
        retried,
        recovered,
    } = match &ctx.source {
        Source::Arp => arp_sweep(ctx).await?,
        #[cfg(feature = "fake-network")]
        Source::Fake(fake) => {
            let found = fake.sweep(&db.online_hosts().await?);
            for m in &found.dhcp {
                db.record_dhcp(m, Utc::now()).await?;
            }
            {
                let mut s = ctx.status.write().unwrap();
                s.interface = Some("fake0".into());
                s.cidr = Some(found.cidr.to_string());
            }
            Swept {
                cidr: found.cidr,
                own_mac: found.own_mac,
                hosts: found.hosts,
                snapshot: poll_router(ctx).await,
                retried: found.retried,
                recovered: found.recovered,
            }
        }
    };
    let settings = db.settings().await?;
    let now = Utc::now();
    // Hosts that did not answer the sweep but the router says are online.
    let mut router_only: HashSet<String> = HashSet::new();
    if let Some(snapshot) = &snapshot {
        // Online router clients count as seen; the ARP answer wins for the
        // IP. Clients outside the swept subnet (e.g. a guest network) are
        // out of scope.
        // An address someone answered for is theirs: a router entry or a
        // stored address that puts another MAC there is out of date (and
        // would take the address away from its holder, see `apply_sweep`).
        let arp_macs: HashSet<String> = hosts.iter().map(|h| h.mac.clone()).collect();
        let mut taken: HashSet<String> = hosts.iter().map(|h| h.ip.clone()).collect();
        // A router may keep a client "online" long after it left: its word
        // alone counts for a while only (see `router_presence_max_minutes`).
        let stale = match settings.router_presence_cutoff(now) {
            Some(cutoff) => {
                let claimed: Vec<String> = snapshot
                    .clients
                    .iter()
                    .flatten()
                    .filter(|c| c.online)
                    .map(|c| c.mac.clone())
                    .chain(snapshot.online_macs.iter().flatten().cloned())
                    .filter(|m| !arp_macs.contains(m))
                    .collect();
                db.stale_router_macs(&claimed, cutoff).await?
            }
            None => HashSet::new(),
        };
        if !stale.is_empty() {
            tracing::debug!(
                count = stale.len(),
                "router reports devices online that were not heard from directly; not counted as seen"
            );
        }
        let from_router: Vec<SeenHost> = snapshot
            .clients
            .iter()
            .flatten()
            .filter(|c| c.online && !arp_macs.contains(&c.mac) && !stale.contains(&c.mac))
            .filter_map(|c| {
                let ip = c.ip.filter(|ip| net::is_host(cidr, *ip))?;
                Some(SeenHost {
                    mac: c.mac.clone(),
                    ip: ip.to_string(),
                })
            })
            .filter(|h| !taken.contains(&h.ip))
            .collect();
        taken.extend(from_router.iter().map(|h| h.ip.clone()));
        hosts.extend(from_router);
        // Without a client list, the router may still say who is online,
        // without addresses: those count as seen at their stored address.
        if let Some(macs) = &snapshot.online_macs {
            let missing: Vec<String> = macs
                .iter()
                .filter(|m| !arp_macs.contains(*m) && !stale.contains(*m))
                .cloned()
                .collect();
            hosts.extend(
                db.stored_ips(&missing)
                    .await?
                    .into_iter()
                    .filter(|(_, ip)| ip.parse().is_ok_and(|ip| net::is_host(cidr, ip)))
                    .filter(|(_, ip)| !taken.contains(ip))
                    .map(|(mac, ip)| SeenHost { mac, ip }),
            );
        }
        router_only = hosts
            .iter()
            .map(|h| &h.mac)
            .filter(|m| !arp_macs.contains(*m))
            .cloned()
            .collect();
    }
    hosts.sort_by(|a, b| a.mac.cmp(&b.mac));

    // Nobody but this machine answered, while others were online: most
    // likely its own link is down. Counted as a miss, every watched device
    // would get a down alert now and a back-up alert when the link returns.
    if nobody_else(&hosts, &own_mac) {
        let online = db.online_device_count_except(&own_mac).await?;
        if online > 0 {
            anyhow::bail!(
                "nothing answered the sweep (not even the router) while {online} devices were online; \
                 this machine's network link may be down, so this sweep does not count as a miss"
            );
        }
    }

    let outcome = {
        let _writing = ctx.presence.hold_writes().await;
        db.apply_sweep_with_router(&hosts, &router_only, now, settings.offline_after_sweeps)
            .await?
    };
    if outcome.went_offline > 0 {
        // So that their next sighting is not held back as a repeat.
        ctx.presence.forget_recent();
    }
    // New devices may have sent DHCP messages before the sweep found them.
    if !outcome.new_device_ids.is_empty() {
        db.sync_dhcp_names(None).await?;
        // A new device a merge rule names joins its device before the
        // new-device alerts (the sweep's notification shows the merge).
        if let Err(err) = db.apply_merge_rules(now).await {
            tracing::warn!("cannot apply merge rules: {err:#}");
        }
    }
    // After the sweep, so that devices it created get their names too
    // (before new-device alerts go out).
    // A failure here is logged, not returned: the sweep itself is already
    // recorded, and failing it would also hold back its new-device alerts.
    if let Some(snapshot) = snapshot {
        let unit_prefix = match ctx.router.as_ref().map(|r| r.kind()) {
            Some("deco") => "Deco",
            _ => "Router",
        };
        if let Err(err) = apply_router(db, &snapshot, unit_prefix, now).await {
            tracing::warn!("cannot apply the router's data: {err:#}");
        }
    }
    Ok(Recorded {
        hosts_found: hosts.len() as u32,
        outcome,
        retried,
        recovered,
    })
}

/// Sweeps the configured interface with ARP, polling the router meanwhile.
async fn arp_sweep(ctx: &Ctx) -> anyhow::Result<Swept> {
    let cfg = ctx.cfg.clone();
    let target = match tokio::task::spawn_blocking(move || net::Target::resolve(&cfg)).await? {
        Ok(t) => t,
        Err(err) => {
            ctx.health.failed("interface", format!("{err:#}"));
            return Err(err);
        }
    };
    let cidr = target.cidr;
    let mut opts = arp::SweepOptions::for_subnet(cidr);
    let estimate = opts.estimate(cidr);
    let interval = interval(&ctx.db).await;
    match sweep_too_long(estimate, interval) {
        None => ctx.health.ok("interface", describe_target(&target)),
        Some(why) => {
            tracing::warn!("{why}");
            ctx.health
                .limited("interface", format!("{}; {why}", describe_target(&target)));
        }
    }
    {
        let mut s = ctx.status.write().unwrap();
        s.interface = Some(target.interface.name.clone());
        s.cidr = Some(cidr.to_string());
        s.estimated_sweep_secs = Some(estimate.as_secs_f64().ceil() as u32);
    }
    let own_mac = target.mac.to_string().to_ascii_lowercase();
    let listener = listener(ctx, target).await?;
    opts.expected = expected_hosts(&ctx.db.online_hosts().await?, cidr);
    // The router is asked while the ARP sweep runs.
    let (found, snapshot) = tokio::join!(
        tokio::task::spawn_blocking(move || listener.sweep(&opts)),
        poll_router(ctx),
    );
    let found = found??;
    let hosts = found
        .hosts
        .into_iter()
        .flat_map(|(mac, ips)| {
            let mac = mac.to_string().to_ascii_lowercase();
            ips.into_iter().map(move |ip| SeenHost {
                mac: mac.clone(),
                ip: ip.to_string(),
            })
        })
        .collect();
    Ok(Swept {
        cidr,
        own_mac,
        hosts,
        snapshot,
        retried: found.retried,
        recovered: found.recovered,
    })
}

/// Why the scan interval is too short for a sweep that takes about
/// `estimate`, or `None` if it is not: sweeps then run back to back, so the
/// interval means nothing and the network gets broadcasts nonstop.
fn sweep_too_long(estimate: Duration, interval: Duration) -> Option<String> {
    (estimate > interval).then(|| {
        format!(
            "a sweep takes about {} s, longer than the scan interval of {} s, so sweeps run back \
             to back; set a longer interval",
            estimate.as_secs_f64().ceil(),
            interval.as_secs()
        )
    })
}

/// The stored hosts the sweep can ask again: a MAC and an address in the
/// subnet.
fn expected_hosts(
    online: &[(String, String)],
    cidr: Ipv4Network,
) -> Vec<(pnet_datalink::MacAddr, std::net::Ipv4Addr)> {
    online
        .iter()
        .filter_map(|(mac, ip)| {
            let ip: std::net::Ipv4Addr = ip.parse().ok()?;
            net::is_host(cidr, ip).then_some((mac.parse().ok()?, ip))
        })
        .collect()
}

/// Records a router poll: names, static IP flags, links and details.
async fn apply_router(
    db: &Db,
    snapshot: &RouterSnapshot,
    unit_prefix: &str,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let names = snapshot.names(unit_prefix);
    let mut changed = db
        .apply_router(&names, snapshot.reserved_macs().as_deref(), now)
        .await?;
    changed.links_changed = db.apply_router_links(&snapshot.links(), now).await?;
    db.record_router_details(snapshot, now).await?;
    if changed.renamed > 0 || changed.static_ip_changed > 0 || changed.links_changed > 0 {
        tracing::info!(
            renamed = changed.renamed,
            static_ip_changed = changed.static_ip_changed,
            links_changed = changed.links_changed,
            "applied router data"
        );
    }
    Ok(())
}

/// The interface, address and subnet, for the system checks.
pub fn describe_target(t: &net::Target) -> String {
    format!("{} ({}, subnet {})", t.interface.name, t.ip, t.cidr)
}

/// The ARP listener on `target`: the open one, or a new one if there is none
/// yet or the interface, address or subnet changed.
async fn listener(ctx: &Ctx, target: net::Target) -> anyhow::Result<Arc<arp::Listener>> {
    let same = |t: &net::Target| {
        t.interface.name == target.interface.name
            && t.mac == target.mac
            && t.ip == target.ip
            && t.cidr == target.cidr
    };
    let old = {
        let mut current = ctx.listener.lock().unwrap();
        match current.as_ref() {
            Some(l) if same(l.target()) => return Ok(l.clone()),
            _ => current.take(),
        }
    };
    let on_sighting = ctx.presence.arp_callback();
    let opened = tokio::task::spawn_blocking(move || {
        drop(old); // stops its thread (blocking, briefly)
        arp::Listener::open(&target, on_sighting)
    })
    .await?;
    let listener = match opened {
        Ok(l) => {
            ctx.health.ok(
                "arp",
                format!("raw socket open on {}", l.target().interface.name),
            );
            l
        }
        Err(err) => {
            ctx.health.failed(
                "arp",
                format!("{err:#}, so sweeps fail and devices are not seen between them"),
            );
            return Err(err);
        }
    };
    tracing::info!(
        "ARP: listening on {} ({})",
        listener.target().interface.name,
        listener.target().cidr
    );
    let listener = Arc::new(listener);
    *ctx.listener.lock().unwrap() = Some(listener.clone());
    Ok(listener)
}

/// Polls the router, if there is one, and records the result in the status.
/// `None` if there is no router or the poll failed.
async fn poll_router(ctx: &Ctx) -> Option<RouterSnapshot> {
    let router = ctx.router.as_ref()?;
    let result = match tokio::time::timeout(ROUTER_TIMEOUT, router.poll()).await {
        Ok(r) => r,
        Err(_) => Err(anyhow::anyhow!(
            "the router did not answer within {} s",
            ROUTER_TIMEOUT.as_secs()
        )),
    };
    let ok = result.as_ref().is_ok_and(|s| s.problems.is_empty());
    ctx.metrics.record_router_poll(router.kind(), ok);
    let mut status = ctx.status.write().unwrap();
    let rs = status.router.as_mut()?;
    rs.last_poll_at = Some(Utc::now());
    match result {
        Ok(snapshot) => {
            let clients = snapshot.clients.as_deref();
            rs.clients = clients.map(|c| c.len() as u32);
            rs.online = clients
                .map(|c| c.iter().filter(|c| c.online).count() as u32)
                .or(snapshot.online_macs.as_ref().map(|m| m.len() as u32));
            rs.reservations = snapshot.reservations.as_ref().map(|m| m.len() as u32);
            rs.error = if snapshot.problems.is_empty() {
                None
            } else {
                let problems = snapshot.problems.join("; ");
                tracing::warn!("router poll worked in part: {problems}");
                Some(problems)
            };
            Some(snapshot)
        }
        Err(err) => {
            tracing::warn!("router poll failed: {err:#}");
            rs.clients = None;
            rs.online = None;
            rs.reservations = None;
            rs.error = Some(format!("{err:#}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_machine_answered() {
        let host = |mac: &str| SeenHost {
            mac: mac.into(),
            ip: "10.0.0.1".into(),
        };
        let own = "02:00:00:00:00:01";
        assert!(nobody_else(&[host(own)], own));
        assert!(nobody_else(&[], own));
        assert!(!nobody_else(&[host(own), host("02:00:00:00:00:02")], own));
        assert!(!nobody_else(&[host("02:00:00:00:00:02")], own));
    }

    fn scanner(due: DateTime<Utc>) -> (Scanner, mpsc::UnboundedReceiver<Command>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let scanner = Scanner {
            status: Arc::default(),
            commands: Some(tx),
            due: Arc::new(Mutex::new(due)),
        };
        (scanner, rx)
    }

    #[test]
    fn warns_when_sweeps_cannot_fit_the_interval() {
        let secs = Duration::from_secs;
        assert_eq!(sweep_too_long(secs(9), secs(300)), None);
        assert_eq!(sweep_too_long(secs(300), secs(300)), None);
        let why = sweep_too_long(Duration::from_millis(152_400), secs(60)).unwrap();
        assert!(
            why.contains("about 153 s") && why.contains("of 60 s"),
            "{why}"
        );
    }

    #[test]
    fn stalls_when_no_sweep_finishes_in_time() {
        let now = Utc::now();
        assert_eq!(Scanner::disabled().stalled(now), None, "disabled: fine");

        let (s, _rx) = scanner(now + chrono::Duration::minutes(1));
        assert_eq!(s.stalled(now), None);

        let due = now - chrono::Duration::seconds(1);
        let (s, _rx) = scanner(due);
        let why = s.stalled(now).unwrap();
        let was_due = (due - STALL_GRACE).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        assert!(why.contains(&was_due), "{why}");

        // The task has ended (its receiver is gone).
        let (s, rx) = scanner(now + chrono::Duration::minutes(1));
        drop(rx);
        assert_eq!(
            s.stalled(now).as_deref(),
            Some("the scanner task has stopped")
        );
    }

    #[tokio::test]
    async fn a_panicking_sweep_does_not_unwind() {
        let mut crashed = false;
        guarded(async { panic!("boom") }, || crashed = true).await;
        assert!(crashed);

        let mut crashed = false;
        guarded(async {}, || crashed = true).await;
        assert!(!crashed);
    }
}

//! Active probes: asking a device directly what it is (nmap, SNMP, ...).
//!
//! Everything else lanlord learns comes from listening or from the router.
//! Probes go to the device itself, can take minutes and put load on the
//! network, so they run from their own queue, one device at a time with a
//! pause between devices, and never hold up the presence sweep.
//!
//! A device is probed once when the sweep first sees it, and again when
//! someone asks for a rescan (`POST /devices/{id}/rescan`). After every
//! sweep, online devices that have no result yet for some probe (devices
//! from before probing existed, or from before a probe was added) are
//! queued as well, so each device is probed at least once without a rescan.
//! So are online devices whose results are older than the
//! `probe_refresh_hours` setting, behind everything else, so that changes
//! show (a port opened, see [`crate::db::Db::record_probe_result`]). Such
//! jobs run only the probes that are due (no result, or an old one), so
//! adding a probe does not run the others again on every device. A failed
//! run counts as a result. Rescans go to the front of the queue
//! and also fetch the device's UPnP descriptions again. A device is queued
//! at most once. The latest result of each probe is stored per device with
//! its raw output. The `disabled_probes` setting turns probes off one by
//! one; with all of them off, rescans only refetch UPnP descriptions.
//!
//! Probes go to the address the device had when it was last seen. Before
//! they do, an ARP request checks that the device still holds it: after
//! addresses move, another device may answer there, and its answers would be
//! stored as this device's. If another device (or nothing) answers, the
//! probes are recorded as failed runs that say so, and nothing goes out.
//!
//! A probe implements [`Probe`] and is passed to [`Prober::start`]. One that
//! cannot run here (its program is missing, or the configuration turns it
//! off) is passed as an [`Unavailable`], so the UI can say why.

pub mod dns;
pub mod netbios;
pub mod nmap;
pub mod snmp;

use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use futures_util::future::BoxFuture;
use serde::Serialize;
use tokio::sync::Notify;
use utoipa::ToSchema;

use crate::{
    db::{Db, ProbeFields},
    health::{Check, CheckState},
    live::{Live, Topic},
    metrics::Metrics,
    scan::resolve::{Holder, MacResolver},
    ssdp::{self, Describer},
};

/// How long one probe may run against one device.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Pause after each device that was probed, so probes never flood the network.
const GAP: Duration = Duration::from_secs(2);
/// New devices beyond this many waiting are not queued (a first sweep of a
/// large subnet); they can still be rescanned.
const MAX_QUEUE: usize = 4096;

/// One way of asking a device about itself.
pub trait Probe: Send + Sync {
    /// Short name for results, logs and metrics, e.g. `nmap`.
    fn name(&self) -> &'static str;
    /// Probes `target`. An `Err` is stored as the run's error (keeping what an
    /// earlier run found), so make its message useful to a person.
    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>>;
    /// Whether it can run on this server. Checked once, at startup.
    fn readiness(&self) -> Readiness {
        Readiness::Ready
    }
}

/// Whether a probe can run on this server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    /// It runs, but finds less than it could; says why, e.g. no OS
    /// detection without raw-socket rights.
    Limited(String),
    /// It never runs; says why, e.g. its program is not installed.
    Unavailable(String),
    /// It never runs: the configuration turns it off; says how.
    Off(String),
}

impl Readiness {
    pub fn usable(&self) -> bool {
        matches!(self, Readiness::Ready | Readiness::Limited(_))
    }

    /// What keeps the probe from running fully, if anything.
    pub fn problem(&self) -> Option<&str> {
        match self {
            Readiness::Ready => None,
            Readiness::Limited(why) | Readiness::Unavailable(why) | Readiness::Off(why) => {
                Some(why)
            }
        }
    }
}

/// A probe that cannot run here, listed so the UI can say why.
pub struct Unavailable {
    name: &'static str,
    why: String,
    /// The configuration turns it off (rather than something missing).
    off: bool,
}

impl Unavailable {
    pub fn new(name: &'static str, why: impl Into<String>) -> Self {
        Self {
            name,
            why: why.into(),
            off: false,
        }
    }

    /// A probe the configuration turns off; `why` says how.
    pub fn off(name: &'static str, why: impl Into<String>) -> Self {
        Self {
            off: true,
            ..Self::new(name, why)
        }
    }
}

impl Probe for Unavailable {
    fn name(&self) -> &'static str {
        self.name
    }

    fn run<'a>(&'a self, _target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>> {
        Box::pin(async move { Err(anyhow::anyhow!("{}", self.why)) })
    }

    fn readiness(&self) -> Readiness {
        if self.off {
            Readiness::Off(self.why.clone())
        } else {
            Readiness::Unavailable(self.why.clone())
        }
    }
}

/// A probe this server has, for the settings page.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProbeInfo {
    /// Its name, as in `disabled_probes`.
    #[schema(example = "nmap")]
    pub name: &'static str,
    pub readiness: ProbeReadiness,
    /// Why it is `limited` or `unavailable`.
    #[schema(example = "nmap is not installed (`nmap` was not found on the PATH)")]
    pub problem: Option<String>,
}

/// Whether a probe can run on this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeReadiness {
    /// It runs.
    Ready,
    /// It runs but finds less than it could (see `problem`).
    Limited,
    /// It cannot run here (see `problem`); turning it on does nothing.
    Unavailable,
}

/// The device a probe runs against.
#[derive(Debug, Clone)]
pub struct Target {
    pub device_id: i64,
    /// Its address as of the last sweep.
    pub ip: Ipv4Addr,
    pub macs: Vec<String>,
}

/// What a probe run found.
#[derive(Debug, Clone, Default)]
pub struct ProbeOutput {
    /// The tool's output as it came (e.g. nmap's XML), shown for inspection.
    /// Cut off after 256 KiB.
    pub raw: String,
    /// What was parsed out of it.
    pub fields: ProbeFields,
}

/// Where a device is in the probe queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    /// Not queued.
    Idle,
    /// Waiting for its turn.
    Queued,
    /// Being probed now.
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    /// First seen by the sweep, or missing a probe's result: the probes it
    /// has no result for (or an old one).
    NewDevice,
    /// Results older than `probe_refresh_hours`: the probes that are due,
    /// as for `NewDevice`. Behind everything else.
    Refresh,
    /// Asked for: probes and a fresh UPnP description fetch.
    Rescan,
}

#[derive(Debug, Clone, Copy)]
struct Job {
    device_id: i64,
    trigger: Trigger,
}

/// Why a rescan could not be queued.
#[derive(Debug, thiserror::Error)]
pub enum RescanError {
    #[error("scanning is disabled in the configuration (scan.enabled = false)")]
    Disabled,
}

/// How the queue works; the defaults suit tests, see [`Options::network`].
#[derive(Clone)]
pub struct Options {
    /// Pause after each device that was probed.
    pub gap: Duration,
    /// How long one probe may run against one device.
    pub timeout: Duration,
    /// Says whether a device still holds its stored address.
    pub resolver: MacResolver,
}

impl Default for Options {
    /// Real timing; addresses are checked against the stored ones only.
    fn default() -> Self {
        Self {
            gap: GAP,
            timeout: PROBE_TIMEOUT,
            resolver: MacResolver::stored(),
        }
    }
}

impl Options {
    /// Real timing; addresses are checked with ARP on the scan interface.
    pub fn network(cfg: crate::config::ScanConfig) -> Self {
        Self {
            resolver: MacResolver::arp_later(cfg),
            ..Self::default()
        }
    }
}

/// Handle to the probe queue; cheap to clone.
#[derive(Clone)]
pub struct Prober {
    shared: Option<Arc<Shared>>,
    /// Every probe, usable or not.
    probes: Arc<[Arc<dyn Probe>]>,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Notify,
    metrics: Metrics,
}

#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    running: Option<i64>,
}

impl Prober {
    /// A prober that never probes (scanning disabled, or tests).
    pub fn disabled() -> Self {
        Self {
            shared: None,
            probes: Arc::new([]),
        }
    }

    /// Starts the worker with these probes.
    pub fn start_with(
        db: Db,
        probes: Vec<Arc<dyn Probe>>,
        live: Live,
        metrics: Metrics,
        options: Options,
    ) -> Self {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            wake: Notify::new(),
            metrics: metrics.clone(),
        });
        let prober = Self {
            shared: Some(shared.clone()),
            probes: probes.into(),
        };
        let worker = Worker {
            db,
            probes: prober.usable().cloned().collect(),
            live,
            metrics,
            describer: Describer::new(),
            options,
        };
        tokio::spawn(worker.run(shared));
        let names: Vec<&str> = prober.usable().map(|p| p.name()).collect();
        if !names.is_empty() {
            tracing::info!("active probes: {}", names.join(", "));
        }
        for probe in prober.probes.iter() {
            match probe.readiness() {
                Readiness::Ready => {}
                Readiness::Limited(why) => tracing::warn!("{} probe: {why}", probe.name()),
                Readiness::Unavailable(why) => {
                    tracing::warn!("{} probe is not available: {why}", probe.name())
                }
                Readiness::Off(why) => tracing::info!("{} probe: {why}", probe.name()),
            }
        }
        prober
    }

    fn usable(&self) -> impl Iterator<Item = &Arc<dyn Probe>> {
        self.probes.iter().filter(|p| p.readiness().usable())
    }

    /// Names of the probes this server can run, turned on or not.
    pub fn probe_names(&self) -> Vec<&'static str> {
        self.usable().map(|p| p.name()).collect()
    }

    /// Names of the probes that run with these settings: usable and turned
    /// on.
    pub fn enabled_probe_names(&self, settings: &crate::db::Settings) -> Vec<&'static str> {
        self.usable()
            .map(|p| p.name())
            .filter(|name| settings.probe_enabled(name))
            .collect()
    }

    /// Every probe this server has, with whether it can run. Empty while
    /// scanning is disabled.
    pub fn probes(&self) -> Vec<ProbeInfo> {
        if self.shared.is_none() {
            return Vec::new();
        }
        self.probes
            .iter()
            .map(|p| {
                let readiness = p.readiness();
                ProbeInfo {
                    name: p.name(),
                    problem: readiness.problem().map(str::to_string),
                    readiness: match readiness {
                        Readiness::Ready => ProbeReadiness::Ready,
                        Readiness::Limited(_) => ProbeReadiness::Limited,
                        Readiness::Unavailable(_) | Readiness::Off(_) => {
                            ProbeReadiness::Unavailable
                        }
                    },
                }
            })
            .collect()
    }

    /// Whether each probe works, for the system checks (`probe:<name>`),
    /// with these settings. Empty while scanning is disabled.
    pub fn checks(&self, settings: &crate::db::Settings) -> Vec<Check> {
        if self.shared.is_none() {
            return Vec::new();
        }
        self.probes
            .iter()
            .map(|p| {
                let (state, detail) = match p.readiness() {
                    Readiness::Off(why) => (CheckState::Off, Some(why)),
                    Readiness::Unavailable(why) => (CheckState::Failed, Some(why)),
                    // Not a problem while it does not run.
                    r if !settings.probe_enabled(p.name()) => (
                        CheckState::Off,
                        Some(match r.problem() {
                            Some(why) => format!("turned off in Settings. If turned on: {why}"),
                            None => "turned off in Settings".to_string(),
                        }),
                    ),
                    Readiness::Limited(why) => (CheckState::Limited, Some(why)),
                    Readiness::Ready => (CheckState::Ok, None),
                };
                Check {
                    name: format!("probe:{}", p.name()),
                    label: format!("{} probe", probe_label(p.name())),
                    state,
                    detail,
                }
            })
            .collect()
    }

    /// Whether rescans can be queued at all.
    pub fn enabled(&self) -> bool {
        self.shared.is_some()
    }

    /// Queues devices for their first probe (new, or never probed),
    /// behind what is waiting except refreshes. Devices already waiting are
    /// skipped.
    pub fn new_devices(&self, ids: &[i64]) {
        self.enqueue(ids, Trigger::NewDevice);
    }

    /// Queues devices whose results are old, behind everything. Devices
    /// already waiting are skipped.
    pub fn refresh(&self, ids: &[i64]) {
        self.enqueue(ids, Trigger::Refresh);
    }

    fn enqueue(&self, ids: &[i64], trigger: Trigger) {
        let Some(shared) = &self.shared else { return };
        if self.usable().next().is_none() || ids.is_empty() {
            return;
        }
        let mut q = shared.queue.lock().unwrap();
        let mut dropped = 0;
        for &device_id in ids {
            if q.jobs.iter().any(|j| j.device_id == device_id) {
                continue;
            }
            if q.jobs.len() >= MAX_QUEUE {
                dropped += 1;
                continue;
            }
            let job = Job { device_id, trigger };
            match trigger {
                Trigger::NewDevice => {
                    let pos = q
                        .jobs
                        .iter()
                        .position(|j| j.trigger == Trigger::Refresh)
                        .unwrap_or(q.jobs.len());
                    q.jobs.insert(pos, job);
                }
                _ => q.jobs.push_back(job),
            }
        }
        if dropped > 0 {
            tracing::warn!("probe queue is full: {dropped} devices are not probed for now");
        }
        shared.queued(&q);
    }

    /// Queues online devices that some probe that is turned on has never
    /// run against: devices from before probing existed, or from before a
    /// probe was added or turned on. Then, behind everything, online devices
    /// whose result of such a probe is older than `probe_refresh_hours`.
    /// Called after every sweep. Only probes that are turned on count, so
    /// devices are not queued for nothing every sweep.
    pub async fn queue_unprobed(&self, db: &Db) {
        if self.shared.is_none() || self.usable().next().is_none() {
            return;
        }
        let result = async {
            let settings = db.settings().await?;
            let probes = self.enabled_probe_names(&settings);
            let missing = db.devices_missing_probes(&probes).await?;
            let stale = match settings.probe_stale_before(Utc::now()) {
                Some(before) => db.devices_with_stale_probes(&probes, before).await?,
                None => Vec::new(),
            };
            Ok::<_, sqlx::Error>((missing, stale))
        }
        .await;
        match result {
            Ok((missing, stale)) => {
                if !missing.is_empty() {
                    tracing::debug!("{} devices not probed yet: queued", missing.len());
                    self.new_devices(&missing);
                }
                if !stale.is_empty() {
                    tracing::debug!("{} devices due to be probed again: queued", stale.len());
                    self.refresh(&stale);
                }
            }
            Err(err) => tracing::warn!("cannot list devices to probe: {err}"),
        }
    }

    /// Queues a rescan of a device ahead of new devices. A device already
    /// waiting moves up instead of being queued twice. One being probed
    /// right now is queued again, since what is running may not include
    /// everything a rescan does. Returns the device's state afterwards.
    pub fn rescan(&self, device_id: i64) -> Result<ProbeState, RescanError> {
        let shared = self.shared.as_ref().ok_or(RescanError::Disabled)?;
        let mut q = shared.queue.lock().unwrap();
        if let Some(pos) = q.jobs.iter().position(|j| j.device_id == device_id) {
            q.jobs.remove(pos);
        }
        // Behind earlier rescans, ahead of new devices and refreshes.
        let pos = q
            .jobs
            .iter()
            .position(|j| j.trigger != Trigger::Rescan)
            .unwrap_or(q.jobs.len());
        q.jobs.insert(
            pos,
            Job {
                device_id,
                trigger: Trigger::Rescan,
            },
        );
        shared.queued(&q);
        Ok(q.state(device_id))
    }

    /// Where a device is in the queue.
    pub fn state(&self, device_id: i64) -> ProbeState {
        match &self.shared {
            Some(shared) => shared.queue.lock().unwrap().state(device_id),
            None => ProbeState::Idle,
        }
    }

    /// Devices waiting (not counting the one being probed).
    pub fn queue_depth(&self) -> usize {
        self.shared
            .as_ref()
            .map_or(0, |s| s.queue.lock().unwrap().jobs.len())
    }
}

impl Queue {
    fn state(&self, device_id: i64) -> ProbeState {
        if self.running == Some(device_id) {
            ProbeState::Running
        } else if self.jobs.iter().any(|j| j.device_id == device_id) {
            ProbeState::Queued
        } else {
            ProbeState::Idle
        }
    }
}

impl Shared {
    /// Call with the lock held after adding jobs.
    fn queued(&self, q: &Queue) {
        self.metrics.set_probe_queue_depth(q.jobs.len());
        self.wake.notify_one();
    }
}

struct Worker {
    db: Db,
    probes: Arc<[Arc<dyn Probe>]>,
    live: Live,
    metrics: Metrics,
    describer: Describer,
    options: Options,
}

impl Worker {
    async fn run(self, shared: Arc<Shared>) {
        loop {
            let job = loop {
                {
                    let mut q = shared.queue.lock().unwrap();
                    if let Some(job) = q.jobs.pop_front() {
                        q.running = Some(job.device_id);
                        self.metrics.set_probe_queue_depth(q.jobs.len());
                        break job;
                    }
                }
                // A permit stored by `notify_one` while we were not waiting
                // wakes us at once, so no job is missed.
                shared.wake.notified().await;
            };
            self.live.notify(&[Topic::Devices]);
            let worked = match self.run_job(job).await {
                Ok(worked) => worked,
                Err(err) => {
                    tracing::warn!(device_id = job.device_id, "probing failed: {err:#}");
                    true
                }
            };
            shared.queue.lock().unwrap().running = None;
            self.live.notify(&[Topic::Devices]);
            if worked {
                tokio::time::sleep(self.options.gap).await;
            }
        }
    }

    /// Runs what the job asks for that is turned on. Returns whether
    /// anything went out to the device.
    async fn run_job(&self, job: Job) -> anyhow::Result<bool> {
        let Some(device) = self.db.get_device(job.device_id).await? else {
            return Ok(false); // deleted while it waited
        };
        let Some(ip) = device
            .ip
            .as_deref()
            .and_then(|ip| ip.parse::<Ipv4Addr>().ok())
        else {
            tracing::debug!(device_id = job.device_id, "no IPv4 address to probe");
            return Ok(false);
        };
        let settings = self.db.settings().await?;
        let target = Target {
            device_id: device.id,
            ip,
            macs: device.macs.clone(),
        };
        // Probes with a recent enough result are not due (a rescan may have
        // run them since this job was queued).
        let done = match job.trigger {
            Trigger::Rescan => Vec::new(),
            Trigger::NewDevice | Trigger::Refresh => {
                let since = settings.probe_stale_before(Utc::now());
                self.db.probes_run(device.id, since).await?
            }
        };
        let probes: Vec<&dyn Probe> = self
            .probes
            .iter()
            .map(|p| p.as_ref())
            .filter(|p| settings.probe_enabled(p.name()) && !done.iter().any(|d| d == p.name()))
            .collect();
        let refetch = job.trigger == Trigger::Rescan && settings.ssdp_enabled;
        if probes.is_empty() && !refetch {
            return Ok(false);
        }
        // The address is the one the device had when it was last seen; by
        // now it may be another device's, whose answers would be stored as
        // this one's.
        let elsewhere = match self
            .options
            .resolver
            .holder(&self.db, ip, device.id, &device.macs)
            .await?
        {
            Holder::Device => None,
            Holder::Other => Some(format!(
                "not probed: another device holds {ip} now (this one moved or is offline)"
            )),
            Holder::Nobody => Some(format!("not probed: nothing answers at {ip}")),
        };
        if let Some(why) = elsewhere {
            tracing::debug!(device_id = device.id, "{why}");
            for probe in probes {
                self.record(probe.name(), &target, &Err(why.clone()))
                    .await?;
            }
            return Ok(false);
        }
        let mut worked = false;
        for probe in probes {
            self.run_probe(probe, &target).await?;
            worked = true;
        }
        if refetch {
            let (ok, failed) =
                ssdp::refresh_device(&self.db, &self.describer, &self.metrics, device.id).await?;
            if ok + failed > 0 {
                tracing::debug!(
                    device_id = device.id,
                    ok,
                    failed,
                    "refetched UPnP descriptions"
                );
                worked = true;
                self.live.notify(&[Topic::Devices]);
            }
        }
        Ok(worked)
    }

    async fn run_probe(&self, probe: &dyn Probe, target: &Target) -> anyhow::Result<()> {
        let name = probe.name();
        let result = match tokio::time::timeout(self.options.timeout, probe.run(target)).await {
            Ok(Ok(out)) => Ok((out.raw, out.fields)),
            Ok(Err(err)) => Err(format!("{err:#}")),
            Err(_) => Err(format!(
                "no result within {} s",
                self.options.timeout.as_secs()
            )),
        };
        self.metrics.record_probe_run(name, result.is_ok());
        // The name the device reports for itself (e.g. SNMP sysName), for
        // probes that are name sources. A failed run keeps the old one.
        let candidate = match &result {
            Ok((_, fields)) if crate::db::NAME_SOURCES.contains(&name) => Some(
                fields
                    .hostname
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| usable_name(h, target.ip)),
            ),
            _ => None,
        };
        match &result {
            Ok(_) => tracing::debug!(device_id = target.device_id, "{name}: probed {}", target.ip),
            Err(err) => {
                tracing::debug!(
                    device_id = target.device_id,
                    "{name}: {} failed: {err}",
                    target.ip
                )
            }
        }
        let changes = self.record(name, target, &result).await?;
        if changes > 0 {
            tracing::info!(
                device_id = target.device_id,
                "{name}: {changes} ports opened or closed on {}",
                target.ip
            );
            self.live.notify(&[Topic::Events]);
        }
        if let Some(candidate) = candidate {
            self.db
                .set_probe_name(target.device_id, name, candidate)
                .await?;
        }
        Ok(())
    }

    /// Stores a run's result; an error keeps what earlier runs found.
    /// Returns how many ports opened or closed.
    async fn record(
        &self,
        name: &str,
        target: &Target,
        result: &Result<(String, ProbeFields), String>,
    ) -> anyhow::Result<usize> {
        let changes = self
            .db
            .record_probe_result(
                target.device_id,
                name,
                &target.ip.to_string(),
                result,
                Utc::now(),
            )
            .await?;
        self.live.notify(&[Topic::Devices]);
        Ok(changes)
    }
}

/// How a probe is called in messages: `SNMP`, `nmap`, ...
fn probe_label(name: &str) -> &str {
    match name {
        "dns" => "DNS",
        "netbios" => "NetBIOS",
        "snmp" => "SNMP",
        other => other,
    }
}

/// Whether a name a device reports can name it: not empty, not its address
/// and not generated (serial numbers, `localhost`, ...).
fn usable_name(name: &str, ip: Ipv4Addr) -> bool {
    !name.is_empty()
        && name != ip.to_string()
        && name.parse::<Ipv4Addr>().is_err()
        && crate::mdns::info::meaningful_hostname(name)
}

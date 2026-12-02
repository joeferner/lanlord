//! Periodic network scanning.
//!
//! [`Scanner::start`] spawns a task that sweeps the subnet once at startup and
//! then every `scan_interval_secs` (a runtime setting), and applies the
//! results to device presence. The API can ask for a sweep right away and
//! read the status of the last one.

pub mod arp;
pub mod net;

use std::{
    sync::{Arc, RwLock},
    time::Instant,
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::{sync::mpsc, time::Duration};
use utoipa::ToSchema;

use crate::{
    alerts::Alerter,
    config::ScanConfig,
    db::{Db, SeenHost},
    live::{Live, Topic},
    metrics::{Metrics, SweepCounts},
};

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
    pub last_scan: Option<ScanSummary>,
    pub next_scan_at: Option<DateTime<Utc>>,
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

/// Handle to the scanner task; cheap to clone.
#[derive(Clone)]
pub struct Scanner {
    status: Arc<RwLock<ScanStatus>>,
    commands: Option<mpsc::UnboundedSender<Command>>,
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
        }
    }

    /// Starts the scanner task, or returns a disabled scanner if `cfg.enabled` is off.
    pub fn start(db: Db, cfg: ScanConfig, live: Live, metrics: Metrics, alerter: Alerter) -> Self {
        if !cfg.enabled {
            tracing::info!("network scanning is disabled");
            return Self::disabled();
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let scanner = Self {
            status: Arc::new(RwLock::new(ScanStatus {
                enabled: true,
                ..Default::default()
            })),
            commands: Some(tx),
        };
        tokio::spawn(run(
            db,
            cfg,
            scanner.status.clone(),
            rx,
            live,
            metrics,
            alerter,
        ));
        scanner
    }

    pub fn status(&self) -> ScanStatus {
        self.status.read().unwrap().clone()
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

async fn run(
    db: Db,
    cfg: ScanConfig,
    status: Arc<RwLock<ScanStatus>>,
    mut rx: mpsc::UnboundedReceiver<Command>,
    live: Live,
    metrics: Metrics,
    alerter: Alerter,
) {
    loop {
        let started = Instant::now();
        sweep_once(&db, &cfg, &status, &live, &metrics, &alerter).await;

        let mut next = started + interval(&db).await;
        loop {
            status.write().unwrap().next_scan_at =
                Some(Utc::now() + next.saturating_duration_since(Instant::now()));
            live.notify(&[Topic::Scan]);
            tokio::select! {
                _ = tokio::time::sleep_until(next.into()) => break,
                cmd = rx.recv() => match cmd {
                    None => return, // all handles dropped: shutting down
                    Some(Command::ScanNow) => break,
                    Some(Command::Reschedule) => next = started + interval(&db).await,
                },
            }
        }
    }
}

async fn interval(db: &Db) -> Duration {
    let settings = db.settings().await.unwrap_or_else(|err| {
        tracing::warn!("cannot load settings, using defaults: {err}");
        Default::default()
    });
    Duration::from_secs(settings.scan_interval_secs.into())
}

async fn sweep_once(
    db: &Db,
    cfg: &ScanConfig,
    status: &RwLock<ScanStatus>,
    live: &Live,
    metrics: &Metrics,
    alerter: &Alerter,
) {
    status.write().unwrap().running = true;
    live.notify(&[Topic::Scan]);
    let started_at = Utc::now();
    let started = Instant::now();

    let result = sweep_and_record(db, cfg, status).await;
    let elapsed = started.elapsed();
    let duration_ms = elapsed.as_millis() as u64;
    metrics.record_sweep(
        elapsed.as_secs_f64(),
        result.as_ref().ok().map(|(hosts_found, o)| SweepCounts {
            hosts_found: *hosts_found,
            new_devices: o.new_devices,
            came_online: o.came_online,
            went_offline: o.went_offline,
        }),
    );
    let summary = match result {
        Ok((hosts_found, outcome)) => {
            tracing::info!(
                hosts_found,
                new = outcome.new_devices,
                online = outcome.came_online,
                offline = outcome.went_offline,
                "sweep finished in {duration_ms} ms"
            );
            alerter.new_devices(outcome.new_device_ids.clone());
            alerter.check();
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

async fn sweep_and_record(
    db: &Db,
    cfg: &ScanConfig,
    status: &RwLock<ScanStatus>,
) -> anyhow::Result<(u32, crate::db::SweepOutcome)> {
    let cfg = cfg.clone();
    let target = tokio::task::spawn_blocking(move || net::Target::resolve(&cfg)).await??;
    {
        let mut s = status.write().unwrap();
        s.interface = Some(target.interface.name.clone());
        s.cidr = Some(target.cidr.to_string());
    }
    let found =
        tokio::task::spawn_blocking(move || arp::sweep(&target, &arp::SweepOptions::default()))
            .await??;

    let mut hosts: Vec<SeenHost> = found
        .into_iter()
        .map(|(mac, ip)| SeenHost {
            mac: mac.to_string().to_ascii_lowercase(),
            ip: ip.to_string(),
        })
        .collect();
    hosts.sort_by(|a, b| a.mac.cmp(&b.mac));

    let settings = db.settings().await?;
    let outcome = db
        .apply_sweep(&hosts, Utc::now(), settings.offline_after_sweeps)
        .await?;
    Ok((hosts.len() as u32, outcome))
}

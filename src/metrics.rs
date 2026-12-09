//! Prometheus metrics, served at `/metrics` (OpenMetrics text format).
//!
//! Sweep metrics are recorded by the scanner as sweeps finish. Device counts
//! and table row counts are read from the database at scrape time, so they
//! are always current.

use std::sync::{Arc, atomic::AtomicU64};

use prometheus_client::{
    encoding::{EncodeLabelSet, text::encode},
    metrics::{
        counter::Counter,
        family::Family,
        gauge::Gauge,
        histogram::{Histogram, exponential_buckets},
        info::Info,
    },
    registry::Registry,
};
use tokio::sync::Mutex;

use crate::db::Db;

// Label values are lowercase strings, as Prometheus convention has it.

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ScanLabels {
    /// `ok` or `error`.
    result: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RouterLabels {
    /// Integration: `deco`, ...
    router: &'static str,
    /// `ok` or `error`.
    result: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct DeviceLabels {
    /// `online` or `offline`.
    status: &'static str,
    known: &'static str,
    watched: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ChangeLabels {
    /// `online` or `offline`.
    change: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct SightingLabels {
    source: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct AlertLabels {
    /// Channel kind: `ntfy`, `gotify`, `webhook`, `email`.
    channel: &'static str,
    /// `ok` or `error`.
    result: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct TableLabels {
    table: &'static str,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ProbeLabels {
    /// Probe: `nmap`, `snmp`, ...
    probe: &'static str,
    /// `ok` or `error`.
    result: &'static str,
}

fn flag(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

/// Handle to the metrics; cheap to clone.
#[derive(Clone)]
pub struct Metrics {
    inner: Arc<Inner>,
}

struct Inner {
    registry: Registry,
    scans: Family<ScanLabels, Counter>,
    scan_duration: Histogram,
    hosts_found: Gauge,
    last_success: Gauge<f64, AtomicU64>,
    new_devices: Counter,
    sweep_retried: Counter,
    sweep_recovered: Counter,
    presence_changes: Family<ChangeLabels, Counter>,
    devices: Family<DeviceLabels, Gauge>,
    alerts: Family<AlertLabels, Counter>,
    router_polls: Family<RouterLabels, Counter>,
    ssdp_announcements: Counter,
    upnp_fetches: Family<ScanLabels, Counter>,
    mdns_responses: Counter,
    dhcp_messages: Counter,
    probe_queue_depth: Gauge,
    probe_runs: Family<ProbeLabels, Counter>,
    sightings: Family<SightingLabels, Counter>,
    table_rows: Family<TableLabels, Gauge>,
    /// Serializes scrapes: device counts are cleared and refilled per scrape.
    scrape: Mutex<()>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let mut registry = Registry::with_prefix("lanlord");
        let scans = Family::<ScanLabels, Counter>::default();
        // 0.25 s .. ~64 s: a /24 sweep takes a few seconds, a /16 minutes.
        let scan_duration = Histogram::new(exponential_buckets(0.25, 2.0, 9));
        let hosts_found = Gauge::default();
        let last_success = Gauge::<f64, AtomicU64>::default();
        let new_devices = Counter::default();
        let sweep_retried = Counter::default();
        let sweep_recovered = Counter::default();
        let presence_changes = Family::<ChangeLabels, Counter>::default();
        let devices = Family::<DeviceLabels, Gauge>::default();
        let alerts = Family::<AlertLabels, Counter>::default();
        let router_polls = Family::<RouterLabels, Counter>::default();
        let ssdp_announcements = Counter::default();
        let upnp_fetches = Family::<ScanLabels, Counter>::default();
        let mdns_responses = Counter::default();
        let dhcp_messages = Counter::default();
        let probe_queue_depth = Gauge::default();
        let probe_runs = Family::<ProbeLabels, Counter>::default();
        let sightings = Family::<SightingLabels, Counter>::default();
        let table_rows = Family::<TableLabels, Gauge>::default();

        registry.register(
            "build",
            "Build information",
            Info::new(vec![("version", env!("CARGO_PKG_VERSION"))]),
        );
        registry.register("scans", "Network sweeps, by result", scans.clone());
        registry.register(
            "scan_duration_seconds",
            "Duration of network sweeps",
            scan_duration.clone(),
        );
        registry.register(
            "scan_hosts_found",
            "Hosts that answered the last successful sweep",
            hosts_found.clone(),
        );
        registry.register(
            "scan_last_success_timestamp_seconds",
            "Unix time of the last successful sweep",
            last_success.clone(),
        );
        registry.register(
            "new_devices",
            "Devices discovered, by sweeps or between them",
            new_devices.clone(),
        );
        registry.register(
            "scan_unicast_retries",
            "Online devices that did not answer a sweep's broadcast requests and were asked again \
             with requests sent to their own MAC",
            sweep_retried.clone(),
        );
        registry.register(
            "scan_unicast_recovered",
            "Devices asked again by unicast that answered, so the sweep did not count them as missed",
            sweep_recovered.clone(),
        );
        registry.register(
            "presence_changes",
            "Devices that came online or went offline",
            presence_changes.clone(),
        );
        registry.register(
            "devices",
            "Devices, by status, whether they are known, and whether they are watched",
            devices.clone(),
        );
        registry.register(
            "alerts",
            "Alert messages sent, by channel kind and result",
            alerts.clone(),
        );
        registry.register(
            "router_polls",
            "Router integration polls, by router and result",
            router_polls.clone(),
        );
        registry.register(
            "ssdp_announcements",
            "SSDP announcements and search answers received from the subnet",
            ssdp_announcements.clone(),
        );
        registry.register(
            "upnp_fetches",
            "UPnP device description fetches, by result",
            upnp_fetches.clone(),
        );
        registry.register(
            "mdns_responses",
            "mDNS responses (announcements and answers) received from the subnet",
            mdns_responses.clone(),
        );
        registry.register(
            "dhcp_messages",
            "DHCP client messages (DISCOVER, REQUEST, ...) seen on the subnet",
            dhcp_messages.clone(),
        );
        registry.register(
            "probe_queue_depth",
            "Devices waiting for active probes (not counting the one being probed)",
            probe_queue_depth.clone(),
        );
        registry.register(
            "probe_runs",
            "Active probe runs, by probe and result",
            probe_runs.clone(),
        );
        registry.register(
            "sightings",
            "Passive sightings of devices between sweeps that were applied, by source \
             (arp, dhcp, mdns, ssdp); repeats within a minute are not counted",
            sightings.clone(),
        );
        registry.register(
            "db_table_rows",
            "Rows in each database table, read at scrape time",
            table_rows.clone(),
        );

        Self {
            inner: Arc::new(Inner {
                registry,
                scans,
                scan_duration,
                hosts_found,
                last_success,
                new_devices,
                sweep_retried,
                sweep_recovered,
                presence_changes,
                devices,
                alerts,
                router_polls,
                ssdp_announcements,
                upnp_fetches,
                mdns_responses,
                dhcp_messages,
                probe_queue_depth,
                probe_runs,
                sightings,
                table_rows,
                scrape: Mutex::new(()),
            }),
        }
    }

    /// Records a finished sweep. `outcome` is `None` if it failed.
    pub fn record_sweep(&self, duration_secs: f64, outcome: Option<SweepCounts>) {
        let m = &self.inner;
        m.scan_duration.observe(duration_secs);
        let result = match outcome {
            Some(c) => {
                m.hosts_found.set(c.hosts_found.into());
                m.last_success
                    .set(chrono::Utc::now().timestamp_millis() as f64 / 1000.0);
                m.new_devices.inc_by(c.new_devices.into());
                m.sweep_retried.inc_by(c.retried.into());
                m.sweep_recovered.inc_by(c.recovered.into());
                m.presence_changes
                    .get_or_create(&ChangeLabels { change: "online" })
                    .inc_by(c.came_online.into());
                m.presence_changes
                    .get_or_create(&ChangeLabels { change: "offline" })
                    .inc_by(c.went_offline.into());
                "ok"
            }
            None => "error",
        };
        m.scans.get_or_create(&ScanLabels { result }).inc();
    }

    /// Counts one passive sighting from `source`, and what it changed.
    pub fn record_sighting(&self, source: &'static str, new: bool, came_online: bool) {
        let m = &self.inner;
        m.sightings.get_or_create(&SightingLabels { source }).inc();
        if new {
            m.new_devices.inc();
        }
        if came_online {
            m.presence_changes
                .get_or_create(&ChangeLabels { change: "online" })
                .inc();
        }
    }

    /// Counts one alert message sent to a channel of this kind.
    pub fn record_alert(&self, channel: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.inner
            .alerts
            .get_or_create(&AlertLabels { channel, result })
            .inc();
    }

    /// Counts one poll of the router integration `router`.
    pub fn record_router_poll(&self, router: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.inner
            .router_polls
            .get_or_create(&RouterLabels { router, result })
            .inc();
    }

    pub fn record_ssdp_announcement(&self) {
        self.inner.ssdp_announcements.inc();
    }

    pub fn record_dhcp_message(&self) {
        self.inner.dhcp_messages.inc();
    }

    pub fn record_mdns_response(&self) {
        self.inner.mdns_responses.inc();
    }

    pub fn record_upnp_fetch(&self, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.inner
            .upnp_fetches
            .get_or_create(&ScanLabels { result })
            .inc();
    }

    /// Sets how many devices wait for active probes.
    pub fn set_probe_queue_depth(&self, depth: usize) {
        self.inner.probe_queue_depth.set(depth as i64);
    }

    /// Counts one run of the active probe `probe`.
    pub fn record_probe_run(&self, probe: &'static str, ok: bool) {
        let result = if ok { "ok" } else { "error" };
        self.inner
            .probe_runs
            .get_or_create(&ProbeLabels { probe, result })
            .inc();
    }

    /// The metrics in OpenMetrics text format, with device counts read now.
    pub async fn render(&self, db: &Db) -> anyhow::Result<String> {
        let m = &self.inner;
        let _guard = m.scrape.lock().await;
        let devices = db.list_devices().await?;
        m.devices.clear();
        // Devices without a MAC or Z-Wave node (added by hand, e.g. an
        // unmanaged switch) are never online or offline: not counted.
        // Ignored devices are hidden.
        for d in devices.iter().filter(|d| d.tracked() && !d.ignored) {
            m.devices
                .get_or_create(&DeviceLabels {
                    status: if d.online { "online" } else { "offline" },
                    known: flag(d.known),
                    watched: flag(d.watched),
                })
                .inc();
        }
        for (table, rows) in db.table_row_counts().await? {
            m.table_rows.get_or_create(&TableLabels { table }).set(rows);
        }
        let mut out = String::new();
        encode(&mut out, &m.registry)?;
        Ok(out)
    }
}

/// What a successful sweep found, for [`Metrics::record_sweep`].
#[derive(Debug, Clone, Copy)]
pub struct SweepCounts {
    pub hosts_found: u32,
    pub new_devices: u32,
    pub came_online: u32,
    pub went_offline: u32,
    /// Online devices that missed the broadcasts and were asked by unicast.
    pub retried: u32,
    /// Of those, how many answered.
    pub recovered: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn records_sweeps() {
        let db = Db::connect_with("sqlite::memory:", 1).await.unwrap();
        let metrics = Metrics::new();
        metrics.record_sweep(
            1.5,
            Some(SweepCounts {
                hosts_found: 44,
                new_devices: 2,
                came_online: 3,
                went_offline: 1,
                retried: 4,
                recovered: 3,
            }),
        );
        metrics.record_sweep(0.1, None);
        metrics.record_router_poll("deco", true);
        metrics.set_probe_queue_depth(3);
        metrics.record_probe_run("nmap", false);
        let text = metrics.render(&db).await.unwrap();
        for line in [
            r#"lanlord_scans_total{result="ok"} 1"#,
            r#"lanlord_scans_total{result="error"} 1"#,
            "lanlord_scan_hosts_found 44",
            "lanlord_new_devices_total 2",
            "lanlord_scan_unicast_retries_total 4",
            "lanlord_scan_unicast_recovered_total 3",
            r#"lanlord_presence_changes_total{change="online"} 3"#,
            r#"lanlord_presence_changes_total{change="offline"} 1"#,
            "lanlord_scan_duration_seconds_count 2",
            r#"lanlord_router_polls_total{router="deco",result="ok"} 1"#,
            "lanlord_probe_queue_depth 3",
            r#"lanlord_probe_runs_total{probe="nmap",result="error"} 1"#,
            r#"lanlord_db_table_rows{table="devices"} 0"#,
            r#"lanlord_db_table_rows{table="mdns_services"} 0"#,
        ] {
            assert!(text.contains(line), "missing {line:?} in:\n{text}");
        }
    }
}

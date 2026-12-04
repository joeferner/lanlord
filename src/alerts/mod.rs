//! Alerts: new devices, and watched devices going down and coming back up.
//!
//! - **New device**: sent when a sweep finds a MAC it has never seen (setting
//!   `alert_new_devices`; random/private MACs can be left out with
//!   `alert_ignore_random_mac`). It waits up to `alert_new_device_wait_minutes`
//!   for what is learned about the device after the sweep (mDNS and UPnP
//!   names, then its first active probes), so that it can say what the device
//!   is: it goes out once the device is no longer waiting for or being
//!   probed, but not before [`MIN_NEW_DEVICE_WAIT`], or when the wait is
//!   over. A device the user marked known or named meanwhile gets none.
//!   Waiting alerts are kept in memory: a restart drops them. Devices that
//!   come due together, if many (e.g. after the first sweep), are sent as a
//!   single summary.
//! - **Down**: a watched device has been offline for its grace period
//!   (`alert_grace_minutes` on the device, else the `alert_down_grace_minutes`
//!   setting), counted from when the scanner marked it offline.
//! - **Up**: a watched device whose down alert was sent is back online.
//! - **Unknown DHCP server**: a DHCP server that is not trusted answered a
//!   client, or a client accepted its offer (see [`crate::dhcp`]). Once per
//!   server.
//!
//! Whether a down alert was sent is stored on the device, so a restart
//! neither repeats it nor loses the up alert. The check runs after every
//! sweep and every [`CHECK_INTERVAL`], so grace periods end on time between
//! sweeps. Messages go to every enabled channel that takes the alert type.

mod notifiers;

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use tokio::sync::mpsc;

pub use notifiers::{ChannelKind, Notifier};

use crate::{
    db::{AlertChannelRow, Db, Device},
    mac,
    metrics::Metrics,
    oui::Oui,
    probe::{ProbeState, Prober},
};

/// How often grace periods are checked between sweeps.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// The shortest wait of a new-device alert (unless the wait is 0): mDNS and
/// UPnP answers come in seconds after the sweep.
pub const MIN_NEW_DEVICE_WAIT: chrono::Duration = chrono::Duration::minutes(1);
/// More new devices than this at once are sent as one summary.
const MAX_SINGLE_NEW: usize = 3;
/// Devices listed by name in a summary.
const MAX_LISTED: usize = 10;

/// An alert, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub title: String,
    pub body: String,
    pub priority: Priority,
    /// ntfy tags; emoji short codes show as icons.
    pub tags: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Low,
    Default,
    High,
}

/// Which channels an alert goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    NewDevices,
    WatchedDevices,
    DhcpServers,
}

/// A DHCP server that is not trusted, seen serving a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpServerAlert {
    pub ip: String,
    pub mac: Option<String>,
    pub client_mac: String,
    /// The address it gave the client, if known.
    pub client_ip: Option<String>,
}

/// Sends alerts. Used by the background task and, for test messages, by the API.
#[derive(Clone)]
pub struct Dispatcher {
    db: Db,
    oui: Arc<Oui>,
    http: reqwest::Client,
    metrics: Metrics,
}

impl Dispatcher {
    pub fn new(db: Db, oui: Arc<Oui>, metrics: Metrics) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("HTTP client");
        Self {
            db,
            oui,
            http,
            metrics,
        }
    }

    /// Sends new-device alerts for these devices now, if enabled. Devices
    /// that are gone, or that the user marked known or named, are skipped.
    pub async fn new_devices(&self, ids: &[i64]) -> anyhow::Result<()> {
        let settings = self.db.settings().await?;
        if !settings.alert_new_devices || ids.is_empty() {
            return Ok(());
        }
        let mut devices = Vec::new();
        for &id in ids {
            let Some(d) = self.device(id).await? else {
                continue;
            };
            if settings.alert_ignore_random_mac && d.random_mac {
                continue;
            }
            if d.known || d.name_source.as_deref() == Some("user") {
                continue; // someone has seen it already
            }
            devices.push(d);
        }
        if devices.is_empty() {
            return Ok(());
        }
        if devices.len() > MAX_SINGLE_NEW {
            return self
                .deliver(Route::NewDevices, &new_devices_summary(&devices))
                .await;
        }
        for d in &devices {
            self.deliver(Route::NewDevices, &new_device_message(d))
                .await?;
        }
        Ok(())
    }

    /// Sends an "unknown DHCP server" alert.
    pub async fn dhcp_server(&self, a: &DhcpServerAlert) -> anyhow::Result<()> {
        let server = match self.db.device_for_ip(&a.ip).await? {
            Some((id, _)) => self.device(id).await?,
            None => match &a.mac {
                Some(mac) => match self.db.device_for_mac(mac).await? {
                    Some(id) => self.device(id).await?,
                    None => None,
                },
                None => None,
            },
        };
        let client = match self.db.device_for_mac(&a.client_mac).await? {
            Some(id) => self.device(id).await?,
            None => None,
        };
        let msg = dhcp_server_message(a, server.as_ref(), client.as_ref(), |mac| {
            self.oui.lookup(mac).map(str::to_string)
        });
        self.deliver(Route::DhcpServers, &msg).await
    }

    /// Sends down alerts whose grace period has passed at `now`, and up
    /// alerts for devices that came back.
    pub async fn check_watched(&self, now: DateTime<Utc>) -> anyhow::Result<()> {
        let settings = self.db.settings().await?;
        for s in self.db.watch_states().await? {
            if s.down_alerted {
                // Back online (or unwatched, which ends alerting quietly).
                if (s.online || !s.watched)
                    && self.db.clear_down_alert(s.id).await?
                    && s.watched
                    && let Some(d) = self.device(s.id).await?
                {
                    self.deliver(Route::WatchedDevices, &up_message(&d)).await?;
                }
                continue;
            }
            let grace = s
                .alert_grace_minutes
                .and_then(|m| u32::try_from(m).ok())
                .unwrap_or(settings.alert_down_grace_minutes);
            let Some(since) = s.offline_since.or(s.last_seen) else {
                continue;
            };
            if now < since + chrono::Duration::minutes(grace.into()) {
                continue;
            }
            if self.db.claim_down_alert(s.id).await?
                && let Some(d) = self.device(s.id).await?
            {
                self.deliver(Route::WatchedDevices, &down_message(&d, now))
                    .await?;
            }
        }
        Ok(())
    }

    /// Sends a test message to one channel, whatever its settings.
    pub async fn send_test(&self, channel: &AlertChannelRow) -> anyhow::Result<()> {
        let msg = Message {
            title: "lanlord test alert".into(),
            body: format!("Alerts to \"{}\" work.", channel.name),
            priority: Priority::Default,
            tags: vec!["white_check_mark"],
        };
        self.send(channel, &msg).await
    }

    async fn device(&self, id: i64) -> sqlx::Result<Option<Device>> {
        Ok(self.db.get_device(id).await?.map(|d| d.enrich(&self.oui)))
    }

    /// Sends to every enabled channel on this route. A channel that fails is
    /// logged and counted; the others still get the message.
    async fn deliver(&self, route: Route, msg: &Message) -> anyhow::Result<()> {
        let channels = self.db.list_alert_channels().await?;
        let targets: Vec<_> = channels
            .iter()
            .filter(|c| {
                c.enabled
                    && match route {
                        Route::NewDevices => c.new_devices,
                        Route::WatchedDevices => c.watched_devices,
                        Route::DhcpServers => c.dhcp_servers,
                    }
            })
            .collect();
        if targets.is_empty() {
            tracing::info!(title = %msg.title, "alert not sent: no channel takes it");
        }
        for c in targets {
            match self.send(c, msg).await {
                Ok(()) => tracing::info!(channel = %c.name, title = %msg.title, "alert sent"),
                Err(err) => {
                    tracing::warn!(channel = %c.name, title = %msg.title, "alert failed: {err:#}")
                }
            }
        }
        Ok(())
    }

    async fn send(&self, c: &AlertChannelRow, msg: &Message) -> anyhow::Result<()> {
        let kind = ChannelKind::parse(&c.kind)
            .ok_or_else(|| anyhow::anyhow!("unknown channel kind {:?}", c.kind))?;
        let notifier = kind.notifier(&c.url, c.topic.as_deref(), c.token.as_deref());
        let result = notifier.send(&self.http, msg).await;
        self.metrics.record_alert(kind.as_str(), result.is_ok());
        result
    }
}

enum Command {
    NewDevices(Vec<i64>),
    DhcpServer(DhcpServerAlert),
    Check,
}

/// New-device alerts that wait for the device to be probed.
#[derive(Debug, Default)]
struct PendingNew(Vec<Pending>);

#[derive(Debug, Clone, Copy)]
struct Pending {
    device_id: i64,
    /// Not sent before this, even if probing is done.
    earliest: DateTime<Utc>,
    /// Sent by this, even if probing is not done.
    deadline: DateTime<Utc>,
}

impl PendingNew {
    /// Devices created at `now`, whose alerts may wait `wait`.
    fn add(&mut self, ids: &[i64], now: DateTime<Utc>, wait: chrono::Duration) {
        for &device_id in ids {
            if self.0.iter().all(|p| p.device_id != device_id) {
                self.0.push(Pending {
                    device_id,
                    earliest: now + wait.min(MIN_NEW_DEVICE_WAIT),
                    deadline: now + wait,
                });
            }
        }
    }

    /// Removes and returns the devices whose alert is due at `now`. `busy`
    /// says whether a device is waiting for or being probed.
    fn take_due(&mut self, now: DateTime<Utc>, busy: impl Fn(i64) -> bool) -> Vec<i64> {
        let mut due = Vec::new();
        self.0.retain(|p| {
            let ready = now >= p.deadline || (now >= p.earliest && !busy(p.device_id));
            if ready {
                due.push(p.device_id);
            }
            !ready
        });
        due
    }
}

/// Handle to the alert task; cheap to clone.
#[derive(Clone)]
pub struct Alerter {
    dispatcher: Dispatcher,
    commands: Option<mpsc::UnboundedSender<Command>>,
}

impl Alerter {
    /// Starts the task that sends alerts. New-device alerts wait for
    /// `prober` to finish with the device.
    pub fn start(db: Db, oui: Arc<Oui>, metrics: Metrics, prober: Prober) -> Self {
        let dispatcher = Dispatcher::new(db, oui, metrics);
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run(dispatcher.clone(), prober, rx));
        Self {
            dispatcher,
            commands: Some(tx),
        }
    }

    /// An alerter without the background task (tests): only test messages
    /// are sent.
    pub fn without_task(db: Db, oui: Arc<Oui>, metrics: Metrics) -> Self {
        Self {
            dispatcher: Dispatcher::new(db, oui, metrics),
            commands: None,
        }
    }

    pub fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    /// A sweep (or a sighting) created these devices. Queue their probes
    /// first, so that the alert waits for them.
    pub fn new_devices(&self, ids: Vec<i64>) {
        if !ids.is_empty() {
            self.command(Command::NewDevices(ids));
        }
    }

    /// A DHCP server that is not trusted was seen (once per server).
    pub fn dhcp_server(&self, alert: DhcpServerAlert) {
        self.command(Command::DhcpServer(alert));
    }

    /// Presence may have changed: check watched devices now.
    pub fn check(&self) {
        self.command(Command::Check);
    }

    fn command(&self, cmd: Command) {
        if let Some(tx) = &self.commands {
            let _ = tx.send(cmd);
        }
    }
}

async fn run(d: Dispatcher, prober: Prober, mut rx: mpsc::UnboundedReceiver<Command>) {
    let mut tick = tokio::time::interval(CHECK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut pending = PendingNew::default();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            cmd = rx.recv() => match cmd {
                None => return,
                Some(Command::NewDevices(ids)) => {
                    let wait = match d.db.settings().await {
                        Ok(s) => s.alert_new_device_wait_minutes,
                        Err(err) => {
                            tracing::warn!("cannot read settings, not waiting: {err}");
                            0
                        }
                    };
                    let wait = chrono::Duration::minutes(wait.into());
                    pending.add(&ids, Utc::now(), wait);
                }
                Some(Command::DhcpServer(a)) => {
                    if let Err(err) = d.dhcp_server(&a).await {
                        tracing::warn!("DHCP server alert failed: {err:#}");
                    }
                }
                Some(Command::Check) => {}
            },
        }
        let due = pending.take_due(Utc::now(), |id| prober.state(id) != ProbeState::Idle);
        if !due.is_empty()
            && let Err(err) = d.new_devices(&due).await
        {
            tracing::warn!("new-device alerts failed: {err:#}");
        }
        if let Err(err) = d.check_watched(Utc::now()).await {
            tracing::warn!("checking watched devices failed: {err:#}");
        }
    }
}

/// How a device is named in alerts.
fn label(d: &Device) -> String {
    if let Some(name) = &d.name {
        return name.clone();
    }
    let mac = d.macs.first().map(String::as_str).unwrap_or("unknown MAC");
    match &d.vendor {
        Some(vendor) => format!("{vendor} device ({mac})"),
        None => format!("Device {mac}"),
    }
}

/// MACs, vendor, type, model, OS and IP, one per line, as far as known.
fn details(d: &Device) -> String {
    let mut lines = Vec::new();
    for m in &d.macs {
        if mac::is_locally_administered(m) {
            lines.push(format!("MAC: {m} (random/private)"));
        } else {
            lines.push(format!("MAC: {m}"));
        }
    }
    if let Some(v) = &d.vendor {
        lines.push(format!("Vendor: {v}"));
    }
    if let Some(t) = d.device_type {
        lines.push(format!("Type: {}", t.as_str().replace('_', " ")));
    }
    let model = match (&d.manufacturer, &d.model) {
        (Some(m), Some(model)) if model.to_lowercase().starts_with(&m.to_lowercase()) => {
            Some(model.clone())
        }
        (Some(m), Some(model)) => Some(format!("{m} {model}")),
        (m, model) => model.clone().or_else(|| m.clone()),
    };
    if let Some(model) = model {
        lines.push(format!("Model: {model}"));
    }
    if let Some(os) = &d.os {
        lines.push(format!("OS: {os}"));
    }
    if let Some(ip) = &d.ip {
        lines.push(format!("IP: {ip}"));
    }
    lines.join("\n")
}

fn dhcp_server_message(
    a: &DhcpServerAlert,
    server: Option<&Device>,
    client: Option<&Device>,
    vendor: impl Fn(&str) -> Option<String>,
) -> Message {
    let mut lines = Vec::new();
    match (server, &a.mac) {
        (Some(d), _) => lines.push(format!("Server: {} ({})", label(d), a.ip)),
        (None, Some(mac)) => match vendor(mac) {
            Some(v) => lines.push(format!("Server: {v} device ({mac}) at {}", a.ip)),
            None => lines.push(format!("Server: {mac} at {}", a.ip)),
        },
        (None, None) => lines.push(format!("Server: {}", a.ip)),
    }
    let client_name = client.map(label).unwrap_or_else(|| a.client_mac.clone());
    match &a.client_ip {
        Some(ip) => lines.push(format!("Gave {ip} to {client_name}")),
        None => lines.push(format!("Answered {client_name}")),
    }
    lines.push(
        "A second DHCP server can hand out wrong addresses, gateways or DNS. If it belongs on \
         the network, add it to the trusted DHCP servers in Settings."
            .into(),
    );
    Message {
        title: format!("Unknown DHCP server: {}", a.ip),
        body: lines.join("\n"),
        priority: Priority::High,
        tags: vec!["warning"],
    }
}

fn new_device_message(d: &Device) -> Message {
    Message {
        title: format!("New device: {}", label(d)),
        body: details(d),
        priority: Priority::Default,
        tags: vec!["new"],
    }
}

fn new_devices_summary(devices: &[Device]) -> Message {
    let mut lines: Vec<String> = devices
        .iter()
        .take(MAX_LISTED)
        .map(|d| match &d.ip {
            Some(ip) => format!("{} at {ip}", label(d)),
            None => label(d),
        })
        .collect();
    if devices.len() > MAX_LISTED {
        lines.push(format!("…and {} more", devices.len() - MAX_LISTED));
    }
    Message {
        title: format!("{} new devices", devices.len()),
        body: lines.join("\n"),
        priority: Priority::Default,
        tags: vec!["new"],
    }
}

fn down_message(d: &Device, now: DateTime<Utc>) -> Message {
    let mut body = match d.last_seen {
        Some(seen) => format!("Last seen {} ago.", ago(now - seen)),
        None => "Not seen yet.".into(),
    };
    body.push('\n');
    body.push_str(&details(d));
    Message {
        title: format!("{} is down", label(d)),
        body,
        priority: Priority::High,
        tags: vec!["warning"],
    }
}

fn up_message(d: &Device) -> Message {
    Message {
        title: format!("{} is back up", label(d)),
        body: details(d),
        priority: Priority::Default,
        tags: vec!["white_check_mark"],
    }
}

/// "5 minutes", "3 hours", "2 days".
fn ago(d: chrono::Duration) -> String {
    let minutes = d.num_minutes().max(0);
    let (n, unit) = if minutes < 120 {
        (minutes, "minute")
    } else if minutes < 48 * 60 {
        (minutes / 60, "hour")
    } else {
        (minutes / (24 * 60), "day")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        let m = chrono::Duration::minutes;
        assert_eq!(ago(m(1)), "1 minute");
        assert_eq!(ago(m(25)), "25 minutes");
        assert_eq!(ago(m(180)), "3 hours");
        assert_eq!(ago(m(3 * 24 * 60)), "3 days");
        assert_eq!(ago(m(-5)), "0 minutes");
    }

    #[test]
    fn new_device_alerts_wait_for_probes() {
        let m = chrono::Duration::minutes;
        let t0 = Utc::now();
        let mut p = PendingNew::default();
        p.add(&[1, 2, 3], t0, m(5));
        p.add(&[1], t0 + m(1), m(5)); // already waiting: keeps its times
        let busy = |id| id == 2;

        // Probed at once: still not before the shortest wait.
        assert!(
            p.take_due(t0 + chrono::Duration::seconds(30), busy)
                .is_empty()
        );
        assert_eq!(p.take_due(t0 + m(1), busy), [1, 3]);
        // Still being probed: until the wait is over.
        assert!(p.take_due(t0 + m(4), busy).is_empty());
        assert_eq!(p.take_due(t0 + m(5), busy), [2]);
        assert!(p.take_due(t0 + m(60), |_| false).is_empty(), "sent once");

        // No wait: at once, probed or not.
        p.add(&[4], t0, m(0));
        assert_eq!(p.take_due(t0, |_| true), [4]);
        // A wait shorter than the shortest one is the whole wait.
        p.add(&[5], t0, chrono::Duration::seconds(20));
        assert_eq!(
            p.take_due(t0 + chrono::Duration::seconds(20), |_| false),
            [5]
        );
    }
}

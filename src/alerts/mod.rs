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
//!   setting), counted from when the scanner marked it offline. A device
//!   that is flapping (it went offline `flapping_offline_count` times within
//!   `flapping_window_hours`, like a phone that dozes off) gets none until
//!   it stops: if it stays offline, its offline events age out of the window
//!   and the alert goes out then.
//! - **Up**: a watched device whose down alert was sent is back online.
//! - **Unknown DHCP server**: a DHCP server that is not trusted answered a
//!   client, or a client accepted its offer (see [`crate::dhcp`]). Once per
//!   server.
//! - **IP changed**: a device with a static IP (set by a person or from a
//!   router reservation) changed its main address: an `ip_change` event.
//!   A device whose address another device took, and that falls back to
//!   another address of its own, counts too. Several changes of a device
//!   between checks are one alert, from the first address to the last; none
//!   if it is back where it was. Changes recorded before lanlord started
//!   are not sent.
//! - **Integration down / back up**: lanlord has not been able to reach an
//!   integration (Z-Wave JS UI, see [`crate::zwave`]) for a while, and when
//!   it can again. Not filtered by device lists.
//! - **New open ports**: an active probe found ports open on a device that
//!   its previous run did not (`port_opened` events, see
//!   [`Db::record_probe_result`]). One alert per device for the ports found
//!   together. Ports that closed are recorded but not alerted on. Ports
//!   found before lanlord started are not sent.
//!
//! Whether a down alert was sent is stored on the device, so a restart
//! neither repeats it nor loses the up alert. The check runs after every
//! sweep and every [`CHECK_INTERVAL`], so grace periods end on time between
//! sweeps. Messages go to every enabled channel that takes the alert type.
//! Down, up, IP-changed and open-port alerts go only to the channels whose
//! device list includes the device; a summary about several devices is split
//! so that each channel hears only about its own. New-device and DHCP-server
//! alerts are not filtered by device lists: a new device has no tags or
//! location yet.

mod email;
mod notifiers;
mod payload;
mod webhook;

use std::{collections::HashSet, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use tokio::sync::mpsc;

pub use email::{EmailSettings, SmtpSecurity};
pub use notifiers::{ChannelHeader, ChannelKind, Notifier, http_client, parse_ca_cert};
pub use payload::{AlertDevice, DhcpServerInfo, Event};
pub use webhook::validate_template;

use crate::{
    db::{AlertChannelRow, Db, Device, PortOpened, StaticIpChange},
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
/// How far back each check looks for address changes and opened ports.
/// Rather than a cursor on event IDs: a transaction can commit after a later
/// one (Postgres), and a sweep's events carry the time the sweep started.
const EVENT_LOOKBACK: chrono::Duration = chrono::Duration::minutes(15);

/// An alert, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub title: String,
    pub body: String,
    pub priority: Priority,
    /// ntfy tags; emoji short codes show as icons.
    pub tags: Vec<&'static str>,
    /// The page in lanlord the alert is about, a path such as `/devices/7`.
    /// With a public URL set, tapping the notification opens it.
    pub link: Option<String>,
    /// What happened, for channels that pass alerts on as data.
    pub event: Event,
    /// The devices it is about; for `dhcp_server` the server, if it is a
    /// known device.
    pub devices: Vec<AlertDevice>,
    /// `dhcp_server`: the server and the client it answered.
    pub dhcp_server: Option<DhcpServerInfo>,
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
    IpChanges,
    OpenPorts,
    Integrations,
}

/// An integration lanlord cannot reach, or can again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationAlert {
    /// What it is, e.g. `Z-Wave JS UI`.
    pub name: String,
    /// Where lanlord connects to it.
    pub address: String,
    /// `true`: it cannot be reached; `false`: it is back.
    pub down: bool,
    /// Since when it could not be reached.
    pub since: DateTime<Utc>,
    /// The last error, if down.
    pub error: Option<String>,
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
    /// lanlord's public address without a trailing slash; empty: no links.
    public_url: String,
}

impl Dispatcher {
    pub fn new(db: Db, oui: Arc<Oui>, metrics: Metrics) -> Self {
        let http = http_client(true, None).expect("HTTP client");
        Self {
            db,
            oui,
            http,
            metrics,
            public_url: String::new(),
        }
    }

    /// Links alerts to lanlord at this address (the `public_url` setting);
    /// empty sends no links.
    pub fn with_public_url(mut self, public_url: &str) -> Self {
        self.public_url = public_url.trim().trim_end_matches('/').to_string();
        self
    }

    /// The address a message links to, if any.
    fn link_url(&self, msg: &Message) -> Option<String> {
        let path = msg.link.as_deref()?;
        (!self.public_url.is_empty()).then(|| format!("{}{path}", self.public_url))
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
            self.oui.vendor(mac).map(|v| v.to_string())
        });
        self.deliver(Route::DhcpServers, &msg).await
    }

    /// Sends an "integration down" or "back up" alert.
    pub async fn integration(
        &self,
        a: &IntegrationAlert,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        self.deliver(Route::Integrations, &integration_message(a, now))
            .await
    }

    /// Sends down alerts whose grace period has passed at `now`, and up
    /// alerts for devices that came back.
    pub async fn check_watched(&self, now: DateTime<Utc>) -> anyhow::Result<()> {
        let settings = self.db.settings().await?;
        let flapping = self.db.flapping_devices(now).await?;
        for s in self.db.watch_states().await? {
            if s.down_alerted {
                // Back online (or unwatched, which ends alerting quietly).
                if (s.online || !s.watched)
                    && self.db.clear_down_alert(s.id).await?
                    && s.watched
                    && let Some(d) = self.device(s.id).await?
                {
                    self.deliver_about(
                        Route::WatchedDevices,
                        &[d],
                        |d| d,
                        |ds| ds.iter().map(up_message).collect(),
                    )
                    .await?;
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
            if now < since + chrono::Duration::minutes(grace.into()) || flapping.contains(&s.id) {
                continue;
            }
            if self.db.claim_down_alert(s.id).await?
                && let Some(d) = self.device(s.id).await?
            {
                self.deliver_about(
                    Route::WatchedDevices,
                    &[d],
                    |d| d,
                    |ds| ds.iter().map(|d| down_message(d, now)).collect(),
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Sends alerts for address changes of devices with a static IP recorded
    /// since the last call. The first call only notes what is there.
    pub async fn ip_changes(
        &self,
        watch: &mut EventWatch,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let events = self
            .db
            .static_ip_changes_since(now - EVENT_LOOKBACK)
            .await?;
        let mut moves = Vec::new();
        for m in moves_of(&watch.take_new(&events, |e| e.id)) {
            if let Some(d) = self.device(m.device_id).await? {
                moves.push((d, m));
            }
        }
        self.deliver_about(
            Route::IpChanges,
            &moves,
            |(d, _)| d,
            |sel| {
                if sel.len() > MAX_SINGLE_NEW {
                    vec![ip_changes_summary(sel)]
                } else {
                    sel.iter().map(|(d, m)| ip_change_message(d, m)).collect()
                }
            },
        )
        .await
    }

    /// Sends alerts for ports found newly open since the last call, one per
    /// device. The first call only notes what is there.
    pub async fn open_ports(
        &self,
        watch: &mut EventWatch,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let events = self.db.ports_opened_since(now - EVENT_LOOKBACK).await?;
        let mut opened: Vec<(Device, Vec<String>)> = Vec::new();
        for (device_id, ports) in ports_by_device(&watch.take_new(&events, |e| e.id)) {
            if let Some(d) = self.device(device_id).await? {
                opened.push((d, ports));
            }
        }
        self.deliver_about(
            Route::OpenPorts,
            &opened,
            |(d, _)| d,
            |sel| {
                if sel.len() > MAX_SINGLE_NEW {
                    vec![open_ports_summary(sel)]
                } else {
                    sel.iter()
                        .map(|(d, ports)| open_ports_message(d, ports))
                        .collect()
                }
            },
        )
        .await
    }

    /// Sends a test message to one channel, whatever its settings.
    pub async fn send_test(&self, channel: &AlertChannelRow) -> anyhow::Result<()> {
        let msg = Message {
            title: "lanlord test alert".into(),
            body: format!("Alerts to \"{}\" work.", channel.name),
            priority: Priority::Default,
            tags: vec!["white_check_mark"],
            link: Some("/".into()),
            event: Event::Test,
            devices: Vec::new(),
            dhcp_server: None,
        };
        self.send(channel, &msg).await
    }

    /// The device to alert about; `None` if it is gone or ignored (see
    /// `ignore_list`).
    async fn device(&self, id: i64) -> sqlx::Result<Option<Device>> {
        Ok(self
            .db
            .get_device(id)
            .await?
            .filter(|d| !d.ignored)
            .map(|d| d.enrich(&self.oui)))
    }

    /// The enabled channels that take alerts on this route.
    async fn channels_for(&self, route: Route) -> anyhow::Result<Vec<AlertChannelRow>> {
        let mut channels = self.db.list_alert_channels().await?;
        channels.retain(|c| {
            c.enabled
                && match route {
                    Route::NewDevices => c.new_devices,
                    Route::WatchedDevices => c.watched_devices,
                    Route::DhcpServers => c.dhcp_servers,
                    Route::IpChanges => c.ip_changes,
                    Route::OpenPorts => c.open_ports,
                    Route::Integrations => c.integrations,
                }
        });
        Ok(channels)
    }

    /// Sends to every enabled channel on this route.
    async fn deliver(&self, route: Route, msg: &Message) -> anyhow::Result<()> {
        let channels = self.channels_for(route).await?;
        if channels.is_empty() {
            tracing::info!(title = %msg.title, "alert not sent: no channel takes it");
        }
        self.send_all(channels.iter(), msg).await;
        Ok(())
    }

    /// Sends alerts about `items`, each about the device `device` gives, to
    /// the enabled channels on this route whose device list includes it.
    /// `messages` builds the alerts about the items one channel gets;
    /// channels that get the same items get the same alerts.
    async fn deliver_about<T: Clone>(
        &self,
        route: Route,
        items: &[T],
        device: impl Fn(&T) -> &Device,
        messages: impl Fn(&[T]) -> Vec<Message>,
    ) -> anyhow::Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let channels = self.channels_for(route).await?;
        // The items each channel takes, and the channels that take them.
        let mut groups: Vec<(Vec<usize>, Vec<&AlertChannelRow>)> = Vec::new();
        for c in &channels {
            let taken: Vec<usize> = (0..items.len())
                .filter(|&i| c.takes_device(device(&items[i])))
                .collect();
            if taken.is_empty() {
                continue;
            }
            match groups.iter_mut().find(|(t, _)| *t == taken) {
                Some((_, cs)) => cs.push(c),
                None => groups.push((taken, vec![c])),
            }
        }
        if groups.is_empty() {
            let title = messages(items).first().map(|m| m.title.clone());
            tracing::info!(title = ?title, "alert not sent: no channel takes it");
        }
        for (taken, targets) in groups {
            let selected: Vec<T> = taken.iter().map(|&i| items[i].clone()).collect();
            for msg in messages(&selected) {
                self.send_all(targets.iter().copied(), &msg).await;
            }
        }
        Ok(())
    }

    /// Sends to these channels. A channel that fails is logged and counted;
    /// the others still get the message.
    async fn send_all<'a>(
        &self,
        channels: impl Iterator<Item = &'a AlertChannelRow>,
        msg: &Message,
    ) {
        for c in channels {
            match self.send(c, msg).await {
                Ok(()) => tracing::info!(channel = %c.name, title = %msg.title, "alert sent"),
                Err(err) => {
                    tracing::warn!(channel = %c.name, title = %msg.title, "alert failed: {err:#}")
                }
            }
        }
    }

    /// The shared client, or one of its own for a channel with its own TLS
    /// settings. Alerts are rare, so that one is not kept.
    fn client_for(&self, c: &AlertChannelRow) -> anyhow::Result<reqwest::Client> {
        if c.tls_verify && c.ca_cert.is_none() {
            Ok(self.http.clone())
        } else {
            http_client(c.tls_verify, c.ca_cert.as_deref())
        }
    }

    async fn send(&self, c: &AlertChannelRow, msg: &Message) -> anyhow::Result<()> {
        let kind = ChannelKind::parse(&c.kind)
            .ok_or_else(|| anyhow::anyhow!("unknown channel kind {:?}", c.kind))?;
        let result = async {
            let notifier = kind.notifier(c)?;
            let http = self.client_for(c)?;
            notifier
                .send(&http, msg, self.link_url(msg).as_deref())
                .await
        }
        .await;
        self.metrics.record_alert(kind.as_str(), result.is_ok());
        result
    }
}

enum Command {
    NewDevices(Vec<i64>),
    DhcpServer(DhcpServerAlert),
    Integration(IntegrationAlert),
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

/// Which events an alert that reads them ([`Dispatcher::ip_changes`],
/// [`Dispatcher::open_ports`]) has dealt with. One per alert.
#[derive(Debug, Default)]
pub struct EventWatch {
    /// Events seen in the look-back window.
    seen: HashSet<i64>,
    /// The first look happened.
    primed: bool,
}

impl EventWatch {
    /// The events not seen before, of those in the window now. The first
    /// call returns none: those happened before lanlord started.
    fn take_new<'a, T>(&mut self, events: &'a [T], id: impl Fn(&T) -> i64) -> Vec<&'a T> {
        let new = if self.primed {
            events
                .iter()
                .filter(|e| !self.seen.contains(&id(e)))
                .collect()
        } else {
            Vec::new()
        };
        self.primed = true;
        self.seen = events.iter().map(id).collect();
        new
    }
}

/// The ports each device opened, in order of each device's first.
fn ports_by_device(events: &[&PortOpened]) -> Vec<(i64, Vec<String>)> {
    let mut out: Vec<(i64, Vec<String>)> = Vec::new();
    for e in events {
        match out.iter_mut().find(|(id, _)| *id == e.device_id) {
            Some((_, ports)) => ports.push(e.detail.clone()),
            None => out.push((e.device_id, vec![e.detail.clone()])),
        }
    }
    out
}

/// A device's address changes between two checks, taken together.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IpMove {
    device_id: i64,
    from: String,
    to: String,
}

/// One move per device, from its first change's old address to its last
/// change's new one; none for a device back where it was. In order of each
/// device's first change.
fn moves_of(events: &[&StaticIpChange]) -> Vec<IpMove> {
    let mut moves: Vec<IpMove> = Vec::new();
    for e in events {
        match moves.iter_mut().find(|m| m.device_id == e.device_id) {
            Some(m) => m.to = e.ip.clone(),
            None => moves.push(IpMove {
                device_id: e.device_id,
                from: e.previous_ip.clone(),
                to: e.ip.clone(),
            }),
        }
    }
    moves.retain(|m| m.from != m.to);
    moves
}

/// Handle to the alert task; cheap to clone.
#[derive(Clone)]
pub struct Alerter {
    dispatcher: Dispatcher,
    commands: Option<mpsc::UnboundedSender<Command>>,
}

impl Alerter {
    /// Starts the task that sends alerts. New-device alerts wait for
    /// `prober` to finish with the device. Alerts link to `public_url` (empty:
    /// no links).
    pub fn start(
        db: Db,
        oui: Arc<Oui>,
        metrics: Metrics,
        prober: Prober,
        public_url: &str,
    ) -> Self {
        let dispatcher = Dispatcher::new(db, oui, metrics).with_public_url(public_url);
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

    /// An integration cannot be reached, or can again.
    pub fn integration(&self, alert: IntegrationAlert) {
        self.command(Command::Integration(alert));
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
    let mut ip_watch = EventWatch::default();
    let mut port_watch = EventWatch::default();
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
                Some(Command::Integration(a)) => {
                    if let Err(err) = d.integration(&a, Utc::now()).await {
                        tracing::warn!("integration alert failed: {err:#}");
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
        if let Err(err) = d.ip_changes(&mut ip_watch, Utc::now()).await {
            tracing::warn!("IP change alerts failed: {err:#}");
        }
        if let Err(err) = d.open_ports(&mut port_watch, Utc::now()).await {
            tracing::warn!("open port alerts failed: {err:#}");
        }
    }
}

/// How a device is named in alerts.
fn label(d: &Device) -> String {
    if let Some(name) = &d.name {
        return name.clone();
    }
    if let Some(z) = &d.zwave {
        return format!("Z-Wave node {}", z.node_id);
    }
    let mac = d.macs.first().map(String::as_str).unwrap_or("unknown MAC");
    match &d.vendor {
        Some(vendor) => format!("{vendor} device ({mac})"),
        None => format!("Device {mac}"),
    }
}

/// MACs, vendor, type, model, OS, IP, location, what it is connected to and
/// comments, one per line, as far as known.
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
    if let Some(z) = &d.zwave {
        let protocol = if z.protocol == "long_range" {
            ", Long Range"
        } else {
            ""
        };
        lines.push(format!(
            "Z-Wave: node {}{protocol}, {}",
            z.node_id,
            z.status.as_str()
        ));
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
    if let Some(location) = nonblank(&d.location_name) {
        lines.push(format!("Location: {location}"));
    }
    if let Some(to) = nonblank(&d.connected_to_name) {
        match nonblank(&d.connected_port) {
            Some(port) => lines.push(format!("Connected to: {to}, port {port}")),
            None => lines.push(format!("Connected to: {to}")),
        }
    }
    if let Some(comments) = nonblank(&d.comments) {
        // One line, so that it does not read as more fields.
        let comments = comments.split_whitespace().collect::<Vec<_>>().join(" ");
        lines.push(format!("Comments: {comments}"));
    }
    lines.join("\n")
}

/// The trimmed text, if there is any.
fn nonblank(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// A device as data for an alert.
fn alert_device(d: &Device) -> AlertDevice {
    AlertDevice::new(d, label(d))
}

/// The device's page in lanlord.
fn device_link(d: &Device) -> Option<String> {
    Some(format!("/devices/{}", d.id))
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
        link: server
            .and_then(device_link)
            .or_else(|| Some("/events".into())),
        event: Event::DhcpServer,
        devices: server.map(alert_device).into_iter().collect(),
        dhcp_server: Some(a.into()),
    }
}

fn integration_message(a: &IntegrationAlert, now: DateTime<Utc>) -> Message {
    if a.down {
        let mut body = format!(
            "lanlord has not been able to reach {} at {} for {}.",
            a.name,
            a.address,
            ago(now - a.since)
        );
        if let Some(err) = &a.error {
            body.push_str(&format!("\nLast error: {err}"));
        }
        body.push_str("\nUntil it is back, lanlord cannot tell whether its devices are up.");
        Message {
            title: format!("Cannot reach {}", a.name),
            body,
            priority: Priority::High,
            tags: vec!["warning"],
            link: Some("/".into()),
            event: Event::IntegrationDown,
            devices: Vec::new(),
            dhcp_server: None,
        }
    } else {
        Message {
            title: format!("{} is back", a.name),
            body: format!(
                "lanlord can reach {} at {} again, after {}.",
                a.name,
                a.address,
                ago(now - a.since)
            ),
            priority: Priority::Default,
            tags: vec!["white_check_mark"],
            link: Some("/".into()),
            event: Event::IntegrationUp,
            devices: Vec::new(),
            dhcp_server: None,
        }
    }
}

fn new_device_message(d: &Device) -> Message {
    Message {
        title: format!("New device: {}", label(d)),
        body: details(d),
        priority: Priority::Default,
        tags: vec!["new"],
        link: device_link(d),
        event: Event::NewDevice,
        devices: vec![alert_device(d)],
        dhcp_server: None,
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
        link: Some("/".into()),
        event: Event::NewDevice,
        devices: devices.iter().map(alert_device).collect(),
        dhcp_server: None,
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
        link: device_link(d),
        event: Event::DeviceDown,
        devices: vec![alert_device(d)],
        dhcp_server: None,
    }
}

fn up_message(d: &Device) -> Message {
    Message {
        title: format!("{} is back up", label(d)),
        body: details(d),
        priority: Priority::Default,
        tags: vec!["white_check_mark"],
        link: device_link(d),
        event: Event::DeviceUp,
        devices: vec![alert_device(d)],
        dhcp_server: None,
    }
}

fn ip_change_message(d: &Device, m: &IpMove) -> Message {
    Message {
        title: format!("{} changed IP: {} → {}", label(d), m.from, m.to),
        body: format!(
            "It has a static IP, so this is unexpected: its DHCP reservation may be gone, or \
             another device may be using its address.\n{}",
            details(d)
        ),
        priority: Priority::Default,
        tags: vec!["warning"],
        link: device_link(d),
        event: Event::IpChange,
        devices: vec![moved_device(d, m)],
        dhcp_server: None,
    }
}

/// A device that changed address, as data.
fn moved_device(d: &Device, m: &IpMove) -> AlertDevice {
    AlertDevice {
        ip: Some(m.to.clone()),
        previous_ip: Some(m.from.clone()),
        ..alert_device(d)
    }
}

fn ip_changes_summary(moves: &[(Device, IpMove)]) -> Message {
    let mut lines: Vec<String> = moves
        .iter()
        .take(MAX_LISTED)
        .map(|(d, m)| format!("{}: {} → {}", label(d), m.from, m.to))
        .collect();
    if moves.len() > MAX_LISTED {
        lines.push(format!("…and {} more", moves.len() - MAX_LISTED));
    }
    Message {
        title: format!("{} devices with a static IP changed address", moves.len()),
        body: lines.join("\n"),
        priority: Priority::Default,
        tags: vec!["warning"],
        link: Some("/events".into()),
        event: Event::IpChange,
        devices: moves.iter().map(|(d, m)| moved_device(d, m)).collect(),
        dhcp_server: None,
    }
}

fn open_ports_message(d: &Device, ports: &[String]) -> Message {
    let title = match ports {
        [port] => format!("{}: new open port {port}", label(d)),
        _ => format!("{}: {} new open ports", label(d), ports.len()),
    };
    let mut lines: Vec<String> = ports.iter().take(MAX_LISTED).cloned().collect();
    if ports.len() > MAX_LISTED {
        lines.push(format!("…and {} more", ports.len() - MAX_LISTED));
    }
    Message {
        title,
        body: format!(
            "{}\nA service started, or something new is listening.\n{}",
            lines.join("\n"),
            details(d)
        ),
        priority: Priority::Default,
        tags: vec!["warning"],
        link: device_link(d),
        event: Event::OpenPorts,
        devices: vec![ports_device(d, ports)],
        dhcp_server: None,
    }
}

/// A device with newly open ports, as data.
fn ports_device(d: &Device, ports: &[String]) -> AlertDevice {
    AlertDevice {
        new_ports: ports.to_vec(),
        ..alert_device(d)
    }
}

fn open_ports_summary(opened: &[(Device, Vec<String>)]) -> Message {
    let mut lines: Vec<String> = opened
        .iter()
        .take(MAX_LISTED)
        .map(|(d, ports)| format!("{}: {}", label(d), ports.join(", ")))
        .collect();
    if opened.len() > MAX_LISTED {
        lines.push(format!("…and {} more", opened.len() - MAX_LISTED));
    }
    Message {
        title: format!("New open ports on {} devices", opened.len()),
        body: lines.join("\n"),
        priority: Priority::Default,
        tags: vec!["warning"],
        link: Some("/events".into()),
        event: Event::OpenPorts,
        devices: opened.iter().map(|(d, p)| ports_device(d, p)).collect(),
        dhcp_server: None,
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

    fn change(id: i64, device_id: i64, from: &str, to: &str) -> StaticIpChange {
        StaticIpChange {
            id,
            device_id,
            at: Utc::now(),
            ip: to.into(),
            previous_ip: from.into(),
        }
    }

    #[test]
    fn ip_changes_are_sent_once_and_taken_together() {
        let mut watch = EventWatch::default();
        let before = [change(1, 7, ".2", ".3")];
        assert!(
            watch.take_new(&before, |e| e.id).is_empty(),
            "before the start"
        );

        let window = [
            change(1, 7, ".2", ".3"),
            change(2, 8, ".10", ".11"),
            change(3, 9, ".20", ".21"),
            change(4, 8, ".11", ".12"),
            change(5, 9, ".21", ".20"),
        ];
        let new = watch.take_new(&window, |e| e.id);
        assert_eq!(new.len(), 4);
        assert_eq!(
            moves_of(&new),
            [IpMove {
                device_id: 8,
                from: ".10".into(),
                to: ".12".into()
            }],
            "device 9 is back where it was"
        );
        assert!(watch.take_new(&window, |e| e.id).is_empty(), "sent once");
        // Event 1 left the window; event 6 is new.
        let later = [change(4, 8, ".11", ".12"), change(6, 7, ".3", ".4")];
        assert_eq!(watch.take_new(&later, |e| e.id).len(), 1);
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

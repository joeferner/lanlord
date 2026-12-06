//! Publishes the presence of devices over MQTT: the devices with "Publish to
//! MQTT" set (`mqtt_publish`), for presence detection in Home Assistant and
//! anything else that reads MQTT (Node-RED, openHAB, scripts).
//!
//! Topics, all retained, under `mqtt.topic_prefix` (`lanlord`):
//!
//! - `lanlord/status`: `online` while lanlord runs, `offline` (the last will,
//!   and on shutdown) when it does not.
//! - `lanlord/device/<id>/state`: `online` or `offline`.
//! - `lanlord/device/<id>/attributes`: JSON with its name, addresses, MACs,
//!   vendor, last seen, ...
//!
//! With `mqtt.discovery` each device is also announced to Home Assistant as a
//! `device_tracker` (`online` is home) on
//! `homeassistant/device_tracker/lanlord/device_<id>/config`. Its unique ID is
//! lanlord's device ID and every MAC is a device connection, so Home Assistant
//! merges it with the same device from other integrations, and the entity
//! stays the same after a merge in lanlord (the device keeps its ID).
//!
//! A device that stops being published (switched off, ignored, deleted or
//! merged into another) has its topics cleared, which also removes its entity
//! from Home Assistant. On every (re)connect lanlord reads its own retained
//! topics back, so devices that stopped being published while it was away are
//! cleared too.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, RwLock},
    time::Duration,
};

use chrono::{DateTime, Utc};
use rumqttc::{
    AsyncClient, Event, LastWill, MqttOptions, Packet, QoS, TlsConfiguration, Transport,
};
use serde::Serialize;
use serde_json::json;
use tokio::sync::{mpsc, watch};
use utoipa::ToSchema;

use crate::{
    config::MqttConfig,
    db::{Db, Device},
    live::{Live, Topic},
    oui::Oui,
};

/// How often everything is compared with what was published, for changes
/// that are not announced (such as `last_seen` moving on).
const RESYNC_EVERY: Duration = Duration::from_secs(60);
/// Waits for the rest of an earlier run's retained topics before clearing.
const STALE_DELAY: Duration = Duration::from_secs(2);

/// Sleeps until `at`; never returns without one.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Wait between connection attempts.
const RETRY_AFTER: Duration = Duration::from_secs(10);

/// What `GET /api/v1/mqtt` shows.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct MqttStatus {
    /// A broker is configured (`mqtt.host`).
    pub configured: bool,
    /// `host:port`; `null` when not configured.
    #[schema(example = "mqtt.lan:1883")]
    pub broker: Option<String>,
    pub tls: bool,
    pub connected: bool,
    /// Why the last connection attempt failed; `null` once connected.
    pub error: Option<String>,
    /// lanlord's topics start with this.
    #[schema(example = "lanlord")]
    pub topic_prefix: String,
    /// Devices are announced to Home Assistant (MQTT discovery).
    pub discovery: bool,
    #[schema(example = "homeassistant")]
    pub discovery_prefix: String,
    /// Devices published now.
    pub published: u32,
}

/// Handle to the publisher; cheap to clone.
#[derive(Clone)]
pub struct Mqtt {
    status: Arc<RwLock<MqttStatus>>,
    stopped: Option<watch::Receiver<bool>>,
}

impl Mqtt {
    /// No broker: nothing is published.
    pub fn disabled() -> Self {
        Self {
            status: Arc::default(),
            stopped: None,
        }
    }

    /// Connects to the broker in `config` (if any) and keeps the published
    /// devices up to date until `live` shuts down.
    pub fn start(config: &MqttConfig, db: Db, oui: Arc<Oui>, live: Live) -> anyhow::Result<Self> {
        if !config.enabled() {
            return Ok(Self::disabled());
        }
        let options = options(config)?;
        let status = Arc::new(RwLock::new(MqttStatus {
            configured: true,
            broker: Some(format!("{}:{}", config.host.trim(), config.port)),
            tls: config.tls,
            topic_prefix: config.topic_prefix.clone(),
            discovery: config.discovery,
            discovery_prefix: config.discovery_prefix.clone(),
            ..Default::default()
        }));
        let (client, eventloop) = AsyncClient::new(options, 256);
        let (events_tx, events) = mpsc::unbounded_channel();
        let (stopped_tx, stopped) = watch::channel(false);
        tokio::spawn(drive(eventloop, events_tx, status.clone()));
        tokio::spawn(
            Publisher {
                topics: Topics::new(config),
                client,
                db,
                oui,
                status: status.clone(),
                sync: Sync::default(),
            }
            .run(events, live, stopped_tx),
        );
        tracing::info!(
            broker = config.host.trim(),
            port = config.port,
            tls = config.tls,
            "publishing device presence over MQTT"
        );
        Ok(Self {
            status,
            stopped: Some(stopped),
        })
    }

    pub fn status(&self) -> MqttStatus {
        self.status.read().unwrap().clone()
    }

    /// After shutdown began: waits (at most `limit`) until `offline` was sent.
    pub async fn wait_stopped(&self, limit: Duration) {
        if let Some(mut stopped) = self.stopped.clone() {
            let _ = tokio::time::timeout(limit, stopped.wait_for(|s| *s)).await;
        }
    }
}

fn options(config: &MqttConfig) -> anyhow::Result<MqttOptions> {
    let topics = Topics::new(config);
    let mut o = MqttOptions::new(config.client_id.trim(), config.host.trim(), config.port);
    o.set_keep_alive(Duration::from_secs(30));
    // Attribute payloads of a device with many addresses are a few KiB.
    o.set_max_packet_size(256 * 1024, 256 * 1024);
    if !config.username.is_empty() {
        o.set_credentials(config.username.clone(), config.password.expose());
    }
    o.set_last_will(LastWill::new(
        topics.status(),
        OFFLINE,
        QoS::AtLeastOnce,
        true,
    ));
    if config.tls {
        o.set_transport(Transport::tls_with_config(TlsConfiguration::Rustls(
            Arc::new(tls_config(config)?),
        )));
    }
    Ok(o)
}

fn tls_config(config: &MqttConfig) -> anyhow::Result<rustls::ClientConfig> {
    use anyhow::Context;
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    match &config.ca_file {
        Some(path) => {
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("cannot read mqtt.ca_file {}", path.display()))?
            {
                roots
                    .add(cert.context("mqtt.ca_file has an invalid certificate")?)
                    .context("mqtt.ca_file has an unusable certificate")?;
            }
            anyhow::ensure!(!roots.is_empty(), "mqtt.ca_file has no certificates");
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

const ONLINE: &str = "online";
const OFFLINE: &str = "offline";

/// What the connection reports to the publisher.
enum Conn {
    Connected,
    /// A retained message on one of lanlord's own topics.
    Message {
        topic: String,
        empty: bool,
    },
}

/// Drives the connection: rumqttc reconnects on the next poll after an error.
async fn drive(
    mut eventloop: rumqttc::EventLoop,
    events: mpsc::UnboundedSender<Conn>,
    status: Arc<RwLock<MqttStatus>>,
) {
    loop {
        match eventloop.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(ack))) => {
                if ack.code != rumqttc::ConnectReturnCode::Success {
                    // The poll after this one fails and retries.
                    continue;
                }
                tracing::info!("connected to the MQTT broker");
                {
                    let mut s = status.write().unwrap();
                    s.connected = true;
                    s.error = None;
                }
                if events.send(Conn::Connected).is_err() {
                    return;
                }
            }
            Ok(Event::Incoming(Packet::Publish(p))) => {
                let msg = Conn::Message {
                    topic: p.topic,
                    empty: p.payload.is_empty(),
                };
                if events.send(msg).is_err() {
                    return;
                }
            }
            Ok(Event::Outgoing(rumqttc::Outgoing::Disconnect)) => {
                status.write().unwrap().connected = false;
                return;
            }
            Ok(_) => {}
            Err(err) => {
                let was = {
                    let mut s = status.write().unwrap();
                    let was = s.connected;
                    s.connected = false;
                    s.error = Some(err.to_string());
                    was
                };
                if was {
                    tracing::warn!("lost the MQTT broker: {err}; reconnecting");
                } else {
                    tracing::debug!("cannot connect to the MQTT broker: {err}");
                }
                if events.is_closed() {
                    return;
                }
                tokio::time::sleep(RETRY_AFTER).await;
            }
        }
    }
}

struct Publisher {
    topics: Topics,
    client: AsyncClient,
    db: Db,
    oui: Arc<Oui>,
    status: Arc<RwLock<MqttStatus>>,
    sync: Sync,
}

impl Publisher {
    async fn run(
        mut self,
        mut events: mpsc::UnboundedReceiver<Conn>,
        live: Live,
        stopped: watch::Sender<bool>,
    ) {
        let (mut changes, mut shutdown) = live.subscribe();
        let mut tick = tokio::time::interval(RESYNC_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut connected = false;
        // When to clear topics an earlier run left on the broker: shortly
        // after they arrive, so that they are cleared in one go.
        let mut clear_stale_at: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                ev = events.recv() => match ev {
                    Some(Conn::Connected) => {
                        connected = true;
                        // The broker may have lost everything: send it all again.
                        self.sync.reset();
                        if let Err(err) = self.on_connect().await {
                            tracing::warn!("MQTT: {err}");
                        }
                    }
                    Some(Conn::Message { topic, empty }) => {
                        if let Some(id) = self.topics.device_of(&topic)
                            && !empty
                            && !self.sync.is_published(id)
                        {
                            self.sync.seen_on_broker(id);
                            clear_stale_at.get_or_insert(tokio::time::Instant::now() + STALE_DELAY);
                        }
                        continue;
                    }
                    None => break,
                },
                change = changes.recv() => match change {
                    Ok(topics) if !topics.contains(&Topic::Devices) => continue,
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                _ = tick.tick() => {}
                () = sleep_until(clear_stale_at) => clear_stale_at = None,
                // Wrapped: the `Ref` it returns must not live across an await.
                () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            }
            if connected && let Err(err) = self.publish_changes().await {
                tracing::warn!("cannot publish to MQTT: {err:#}");
            }
        }
        // A clean disconnect does not send the last will.
        let _ = self
            .client
            .publish(self.topics.status(), QoS::AtLeastOnce, true, OFFLINE)
            .await;
        let _ = self.client.disconnect().await;
        // Give the connection a moment to send them.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = stopped.send(true);
    }

    async fn on_connect(&mut self) -> Result<(), rumqttc::ClientError> {
        self.client
            .publish(self.topics.status(), QoS::AtLeastOnce, true, ONLINE)
            .await?;
        // Read back what an earlier run published, to clear what is stale.
        for filter in self.topics.own_filters() {
            self.client.subscribe(filter, QoS::AtLeastOnce).await?;
        }
        Ok(())
    }

    async fn publish_changes(&mut self) -> anyhow::Result<()> {
        let devices: Vec<Info> = self
            .db
            .list_devices()
            .await?
            .into_iter()
            .filter(|d| d.mqtt_publish && !d.ignored)
            .map(|d| Info::from(&d.enrich(&self.oui)))
            .collect();
        let messages = self.sync.plan(&self.topics, &devices);
        for m in messages {
            self.client
                .publish(m.topic, QoS::AtLeastOnce, true, m.payload)
                .await?;
        }
        self.status.write().unwrap().published = devices.len() as u32;
        Ok(())
    }
}

/// lanlord's topics.
#[derive(Debug, Clone)]
pub struct Topics {
    prefix: String,
    /// `None` without discovery.
    discovery_prefix: Option<String>,
    /// Home Assistant's node ID: the prefix as a topic level and ID part.
    node: String,
    public_url: String,
}

impl Topics {
    pub fn new(c: &MqttConfig) -> Self {
        Self {
            prefix: c.topic_prefix.clone(),
            discovery_prefix: c.discovery.then(|| c.discovery_prefix.clone()),
            node: c
                .topic_prefix
                .chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                        ch
                    } else {
                        '_'
                    }
                })
                .collect(),
            public_url: c.public_url.trim_end_matches('/').to_string(),
        }
    }

    pub fn status(&self) -> String {
        format!("{}/status", self.prefix)
    }

    pub fn state(&self, id: i64) -> String {
        format!("{}/device/{id}/state", self.prefix)
    }

    pub fn attributes(&self, id: i64) -> String {
        format!("{}/device/{id}/attributes", self.prefix)
    }

    /// The device's discovery topic, with whichever prefix is configured
    /// (also used to clear it when discovery is off).
    fn discovery(&self, prefix: &str, id: i64) -> String {
        format!("{prefix}/device_tracker/{}/device_{id}/config", self.node)
    }

    fn unique_id(&self, id: i64) -> String {
        format!("{}_device_{id}", self.node)
    }

    /// Subscriptions that bring back lanlord's retained topics.
    fn own_filters(&self) -> Vec<String> {
        let mut f = vec![format!("{}/device/+/state", self.prefix)];
        if let Some(p) = &self.discovery_prefix {
            f.push(format!("{p}/device_tracker/{}/+/config", self.node));
        }
        f
    }

    /// The device ID in one of lanlord's own device topics.
    fn device_of(&self, topic: &str) -> Option<i64> {
        if let Some(rest) = topic.strip_prefix(&format!("{}/device/", self.prefix)) {
            return rest.strip_suffix("/state")?.parse().ok();
        }
        let p = self.discovery_prefix.as_ref()?;
        topic
            .strip_prefix(&format!("{p}/device_tracker/{}/device_", self.node))?
            .strip_suffix("/config")?
            .parse()
            .ok()
    }
}

/// What is published about a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub id: i64,
    pub name: Option<String>,
    pub online: bool,
    pub ip: Option<String>,
    pub ips: Vec<String>,
    pub macs: Vec<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub first_seen: Option<DateTime<Utc>>,
}

impl From<&Device> for Info {
    fn from(d: &Device) -> Self {
        Self {
            id: d.id,
            name: d.name.clone(),
            online: d.online,
            ip: d.ip.clone(),
            ips: d.ips.clone(),
            macs: d.macs.clone(),
            vendor: d.vendor.clone().or_else(|| d.manufacturer.clone()),
            model: d.model.clone(),
            last_seen: d.last_seen,
            first_seen: d.first_seen,
        }
    }
}

impl Info {
    fn display_name(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("Device {}", self.id))
    }

    fn url(&self, t: &Topics) -> Option<String> {
        (!t.public_url.is_empty()).then(|| format!("{}/devices/{}", t.public_url, self.id))
    }

    pub fn state(&self) -> &'static str {
        if self.online { ONLINE } else { OFFLINE }
    }

    pub fn attributes(&self, t: &Topics) -> String {
        json!({
            "id": self.id,
            "name": self.display_name(),
            "ip": self.ip,
            "ips": self.ips,
            "mac": self.macs.first(),
            "macs": self.macs,
            "vendor": self.vendor,
            "model": self.model,
            "last_seen": self.last_seen,
            "first_seen": self.first_seen,
            "url": self.url(t),
        })
        .to_string()
    }

    /// Home Assistant's discovery config for the device's tracker.
    pub fn discovery(&self, t: &Topics) -> String {
        let mut device = json!({
            "identifiers": [t.unique_id(self.id)],
            "connections": self.macs.iter().map(|m| ["mac", m.as_str()]).collect::<Vec<_>>(),
            "name": self.display_name(),
        });
        let extra: BTreeMap<&str, Option<String>> = BTreeMap::from([
            ("manufacturer", self.vendor.clone()),
            ("model", self.model.clone()),
            ("configuration_url", self.url(t)),
        ]);
        for (k, v) in extra {
            if let Some(v) = v {
                device[k] = v.into();
            }
        }
        json!({
            // The entity takes the device's name.
            "name": null,
            "unique_id": t.unique_id(self.id),
            "state_topic": t.state(self.id),
            "payload_home": ONLINE,
            "payload_not_home": OFFLINE,
            "source_type": "router",
            "json_attributes_topic": t.attributes(self.id),
            "availability_topic": t.status(),
            "payload_available": ONLINE,
            "payload_not_available": OFFLINE,
            "device": device,
            "origin": {
                "name": "lanlord",
                "sw_version": env!("CARGO_PKG_VERSION"),
                "support_url": "https://github.com/joeferner/lanlord",
            },
        })
        .to_string()
    }
}

/// A retained message to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    /// Empty clears the topic.
    pub payload: String,
}

/// What was published, to send only what changed and to clear what is gone.
#[derive(Debug, Default)]
pub struct Sync {
    /// Device ID -> the payloads sent (discovery, state, attributes).
    published: HashMap<i64, [String; 3]>,
    /// Devices whose retained topics are on the broker from before.
    on_broker: HashSet<i64>,
}

impl Sync {
    /// After a (re)connect: everything is sent again.
    pub fn reset(&mut self) {
        self.published.clear();
        self.on_broker.clear();
    }

    /// Whether device `id` is published now.
    pub fn is_published(&self, id: i64) -> bool {
        self.published.contains_key(&id)
    }

    /// A retained topic of device `id` is on the broker.
    pub fn seen_on_broker(&mut self, id: i64) {
        self.on_broker.insert(id);
    }

    /// The messages that bring the broker up to date with `devices` (the
    /// devices to publish).
    pub fn plan(&mut self, t: &Topics, devices: &[Info]) -> Vec<Message> {
        let mut out = Vec::new();
        let ids: HashSet<i64> = devices.iter().map(|d| d.id).collect();
        // Stale first: a device merged into another one goes before the
        // other one's new connections appear.
        let mut gone: Vec<i64> = self
            .published
            .keys()
            .chain(&self.on_broker)
            .filter(|id| !ids.contains(id))
            .copied()
            .collect();
        gone.sort_unstable();
        gone.dedup();
        for id in gone {
            self.published.remove(&id);
            self.on_broker.remove(&id);
            // The discovery config first, so Home Assistant removes the
            // entity rather than seeing its state disappear. Cleared under the
            // configured prefix even with discovery off: it may have been on.
            let mut topics =
                vec![t.discovery(t.discovery_prefix.as_deref().unwrap_or("homeassistant"), id)];
            topics.extend([t.state(id), t.attributes(id)]);
            out.extend(topics.into_iter().map(|topic| Message {
                topic,
                payload: String::new(),
            }));
        }
        for d in devices {
            self.on_broker.remove(&d.id);
            let now = [
                t.discovery_prefix
                    .as_ref()
                    .map(|_| d.discovery(t))
                    .unwrap_or_default(),
                d.state().to_string(),
                d.attributes(t),
            ];
            let before = self.published.get(&d.id);
            let topics = [
                t.discovery_prefix.as_deref().map(|p| t.discovery(p, d.id)),
                Some(t.state(d.id)),
                Some(t.attributes(d.id)),
            ];
            // Discovery first, so Home Assistant has the entity before its state.
            for (i, topic) in topics.into_iter().enumerate() {
                if let Some(topic) = topic
                    && before.is_none_or(|b| b[i] != now[i])
                {
                    out.push(Message {
                        topic,
                        payload: now[i].clone(),
                    });
                }
            }
            self.published.insert(d.id, now);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topics(discovery: bool) -> Topics {
        Topics::new(&MqttConfig {
            host: "mqtt.lan".into(),
            discovery,
            public_url: "http://lanlord.lan:8686/".into(),
            ..MqttConfig::default()
        })
    }

    fn phone(online: bool) -> Info {
        Info {
            id: 7,
            name: Some("Sams-iPhone".into()),
            online,
            ip: Some("192.168.1.20".into()),
            ips: vec!["192.168.1.20".into()],
            macs: vec!["02:00:00:00:00:01".into(), "02:00:00:00:00:02".into()],
            vendor: None,
            model: Some("iPhone".into()),
            last_seen: None,
            first_seen: None,
        }
    }

    fn topics_of(m: &[Message]) -> Vec<&str> {
        m.iter().map(|m| m.topic.as_str()).collect()
    }

    #[test]
    fn discovery_config() {
        let t = topics(true);
        let v: serde_json::Value = serde_json::from_str(&phone(true).discovery(&t)).unwrap();
        assert_eq!(v["unique_id"], "lanlord_device_7");
        assert_eq!(v["state_topic"], "lanlord/device/7/state");
        assert_eq!(v["payload_home"], "online");
        assert_eq!(v["availability_topic"], "lanlord/status");
        assert_eq!(v["json_attributes_topic"], "lanlord/device/7/attributes");
        assert_eq!(v["name"], serde_json::Value::Null);
        assert_eq!(
            v["device"]["connections"],
            json!([["mac", "02:00:00:00:00:01"], ["mac", "02:00:00:00:00:02"]])
        );
        assert_eq!(v["device"]["identifiers"], json!(["lanlord_device_7"]));
        assert_eq!(v["device"]["name"], "Sams-iPhone");
        assert_eq!(v["device"]["model"], "iPhone");
        assert_eq!(
            v["device"]["configuration_url"],
            "http://lanlord.lan:8686/devices/7"
        );
        assert!(v["device"].get("manufacturer").is_none());

        let a: serde_json::Value = serde_json::from_str(&phone(true).attributes(&t)).unwrap();
        assert_eq!(a["mac"], "02:00:00:00:00:01");
        assert_eq!(a["url"], "http://lanlord.lan:8686/devices/7");
    }

    #[test]
    fn publishes_only_changes() {
        let t = topics(true);
        let mut sync = Sync::default();
        let first = sync.plan(&t, &[phone(true)]);
        assert_eq!(
            topics_of(&first),
            [
                "homeassistant/device_tracker/lanlord/device_7/config",
                "lanlord/device/7/state",
                "lanlord/device/7/attributes",
            ]
        );
        assert_eq!(first[1].payload, "online");
        assert_eq!(sync.plan(&t, &[phone(true)]), []);

        let left = sync.plan(&t, &[phone(false)]);
        assert_eq!(topics_of(&left), ["lanlord/device/7/state"]);
        assert_eq!(left[0].payload, "offline");

        // After a reconnect everything goes out again.
        sync.reset();
        assert_eq!(sync.plan(&t, &[phone(false)]).len(), 3);
    }

    #[test]
    fn clears_devices_no_longer_published() {
        let t = topics(true);
        let mut sync = Sync::default();
        sync.plan(&t, &[phone(true)]);
        let gone = sync.plan(&t, &[]);
        assert_eq!(
            topics_of(&gone),
            [
                "homeassistant/device_tracker/lanlord/device_7/config",
                "lanlord/device/7/state",
                "lanlord/device/7/attributes",
            ]
        );
        assert!(gone.iter().all(|m| m.payload.is_empty()));
        assert_eq!(sync.plan(&t, &[]), []);

        // Left over on the broker from an earlier run.
        sync.reset();
        sync.seen_on_broker(3);
        sync.seen_on_broker(7);
        let m = sync.plan(&t, &[phone(true)]);
        assert_eq!(m.iter().filter(|m| m.payload.is_empty()).count(), 3);
        assert!(m[0].topic.contains("device_3"));
        assert_eq!(m.len(), 6);
    }

    #[test]
    fn without_discovery() {
        let t = topics(false);
        let mut sync = Sync::default();
        assert_eq!(
            topics_of(&sync.plan(&t, &[phone(true)])),
            ["lanlord/device/7/state", "lanlord/device/7/attributes"]
        );
        assert_eq!(t.own_filters(), ["lanlord/device/+/state"]);
    }

    #[test]
    fn tls_roots() {
        let mut c = MqttConfig {
            host: "mqtt.lan".into(),
            tls: true,
            ..MqttConfig::default()
        };
        assert!(tls_config(&c).is_ok(), "public roots");
        let dir = std::env::temp_dir().join(format!("lanlord-mqtt-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "not a certificate\n").unwrap();
        c.ca_file = Some(empty);
        let err = tls_config(&c).unwrap_err().to_string();
        assert!(err.contains("no certificates"), "{err}");
        c.ca_file = Some(dir.join("missing.pem"));
        assert!(tls_config(&c).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_device_ids_from_topics() {
        let t = topics(true);
        assert_eq!(t.device_of("lanlord/device/12/state"), Some(12));
        assert_eq!(
            t.device_of("homeassistant/device_tracker/lanlord/device_12/config"),
            Some(12)
        );
        assert_eq!(t.device_of("lanlord/device/12/attributes"), None);
        assert_eq!(t.device_of("other/device/12/state"), None);
    }
}

//! Z-Wave devices from Z-Wave JS UI.
//!
//! lanlord cannot reach Z-Wave devices itself: the USB stick belongs to
//! Z-Wave JS UI. Z-Wave JS UI runs the WebSocket server Home Assistant uses
//! (zwave-js-server, port 3000), and lanlord connects to it as one more
//! client (`zwave.url`). Each node becomes a device, named and placed as in
//! Z-Wave JS UI (see [`crate::db::ZwaveNode`]).
//!
//! # Online and offline
//!
//! A node's device is online while Z-Wave JS says it is alive (or, for a
//! battery node, awake or asleep) and offline while it is dead. Z-Wave JS
//! marks a node dead only when talking to it fails, so an unplugged switch
//! nothing talks to stays alive. lanlord therefore pings every node that is
//! always or frequently listening each `zwave_ping_minutes` (one at a time):
//! one that does not answer is marked dead by Z-Wave JS, which says so, and
//! its device goes offline; down alerts follow as for any watched device.
//! Sleeping battery nodes are not pinged: they would answer only when they
//! wake.
//!
//! # The connection
//!
//! On connect lanlord picks the API schema, asks for every node
//! (`start_listening`) and then follows Z-Wave JS's events: status changes,
//! nodes added and removed, and when nodes were last heard. Each round of
//! pings is followed by reading every node again (`node.get_state`), for
//! names and locations changed in Z-Wave JS UI, which it does not announce.
//!
//! While lanlord cannot reach Z-Wave JS UI it does not know how the nodes
//! are, so it leaves their devices as they were: restarting Z-Wave JS UI
//! sends no down alerts. The health check says the connection is down, and
//! after `zwave_connection_alert_minutes` an "integration down" alert goes
//! out, followed by "back" once it reconnects. Reconnects back off up to a
//! minute.
//!
//! lanlord never changes anything in Z-Wave JS UI: pinging is the only
//! command it sends to nodes.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::{
    alerts::{Alerter, IntegrationAlert},
    config::ZwaveConfig,
    db::{Db, NodeStatus, ZwaveNode},
    health::Health,
    live::{Live, Topic},
};

/// The newest API schema lanlord knows (zwave-js-server 3.x).
pub const MAX_SCHEMA: u64 = 53;
/// The health check's name.
pub const CHECK: &str = "zwave";
/// What alerts and the health check call it.
pub const LABEL: &str = "Z-Wave JS UI";

/// Waits for the connection and for each step of the handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Reading every node can take a while on a big network.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// A command without a result after this is given up on.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// A WebSocket ping goes out this often...
const KEEPALIVE: Duration = Duration::from_secs(30);
/// ...and a connection silent this long is dead.
const SILENT_LIMIT: Duration = Duration::from_secs(90);
/// Nodes are read again this often when pinging is off.
const REFRESH_EVERY: Duration = Duration::from_secs(300);
/// A node's last-seen time is written at most this often.
const LAST_SEEN_THROTTLE: chrono::TimeDelta = chrono::TimeDelta::seconds(60);
/// Reconnect backoff.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Starts the integration if `zwave.url` is set. Runs until lanlord stops.
pub fn start(config: &ZwaveConfig, db: Db, live: Live, alerter: Alerter, health: Health) {
    if !config.enabled() {
        return;
    }
    let url = config.ws_url();
    health.expect(CHECK, LABEL);
    tracing::info!("Z-Wave integration: {url}");
    tokio::spawn(run(url, db, live, alerter, health));
}

/// Connects, and reconnects, for ever.
async fn run(url: String, db: Db, live: Live, alerter: Alerter, health: Health) {
    let ctx = Shared { db, live, alerter };
    // Unreachable since: lanlord has not connected yet.
    let mut down_since: Option<DateTime<Utc>> = Some(Utc::now());
    let mut alerted = false;
    let mut last_error: Option<String> = None;
    let mut backoff = BACKOFF_MIN;
    loop {
        let result = match connect(&url, &ctx).await {
            Ok((conn, summary)) => {
                health.ok(CHECK, format!("connected to {url}: {summary}"));
                tracing::info!("Z-Wave JS: connected to {url}: {summary}");
                if let Some(since) = down_since.take()
                    && alerted
                {
                    ctx.alerter.integration(IntegrationAlert {
                        name: LABEL.into(),
                        address: url.clone(),
                        down: false,
                        since,
                        error: None,
                    });
                }
                alerted = false;
                backoff = BACKOFF_MIN;
                conn.run(&ctx).await
            }
            Err(err) => Err(err),
        };
        let why = match result {
            Ok(()) => "the server closed the connection".to_string(),
            Err(err) => format!("{err:#}"),
        };
        if down_since.is_none() || last_error.as_deref() != Some(why.as_str()) {
            tracing::warn!("Z-Wave JS at {url}: {why}");
        }
        health.failed(
            CHECK,
            format!(
                "cannot reach {url}: {why}. Z-Wave devices keep their last state until it is back."
            ),
        );
        let since = *down_since.get_or_insert_with(Utc::now);
        last_error = Some(why);
        if !alerted {
            alerted = connection_alert_due(&ctx.db, since).await;
            if alerted {
                ctx.alerter.integration(IntegrationAlert {
                    name: LABEL.into(),
                    address: url.clone(),
                    down: true,
                    since,
                    error: last_error.clone(),
                });
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Whether lanlord has been unable to connect since `since` for longer than
/// the `zwave_connection_alert_minutes` setting (0: never).
async fn connection_alert_due(db: &Db, since: DateTime<Utc>) -> bool {
    let minutes = match db.settings().await {
        Ok(s) => s.zwave_connection_alert_minutes,
        Err(err) => {
            tracing::warn!("cannot read settings: {err}");
            return false;
        }
    };
    minutes > 0 && Utc::now() - since >= chrono::TimeDelta::minutes(i64::from(minutes))
}

/// What the connection needs from the rest of lanlord.
struct Shared {
    db: Db,
    live: Live,
    alerter: Alerter,
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A command waiting to be sent, one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Ping(u16),
    GetState(u16),
    /// Not sent: once reached, every node has been read again.
    Sync,
}

impl Cmd {
    fn message_id(self) -> String {
        match self {
            Self::Ping(n) => format!("ping:{n}"),
            Self::GetState(n) => format!("state:{n}"),
            Self::Sync => "sync".into(),
        }
    }

    fn body(self) -> Option<Value> {
        let id = self.message_id();
        match self {
            Self::Ping(n) => Some(json!({"command": "node.ping", "messageId": id, "nodeId": n})),
            Self::GetState(n) => {
                Some(json!({"command": "node.get_state", "messageId": id, "nodeId": n}))
            }
            Self::Sync => None,
        }
    }
}

/// An open connection, past the handshake.
struct Connection {
    ws: Ws,
    home_id: u32,
    nodes: BTreeMap<u16, ZwaveNode>,
    /// When each node's last-seen time was last written.
    seen_written: HashMap<u16, DateTime<Utc>>,
    queue: VecDeque<Cmd>,
    /// The command sent and waiting for its result.
    waiting: Option<(String, Instant)>,
}

/// Connects to `url`, picks the schema and reads every node into the
/// database. Returns the connection and a summary for the health check.
async fn connect(url: &str, ctx: &Shared) -> anyhow::Result<(Connection, String)> {
    let (mut ws, _) = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .map_err(|_| anyhow!("no answer within {}s", CONNECT_TIMEOUT.as_secs()))??;
    let version = tokio::time::timeout(CONNECT_TIMEOUT, next_json(&mut ws))
        .await
        .map_err(|_| anyhow!("the server sent no version"))??;
    if version["type"] != "version" {
        bail!("not a zwave-js-server: it did not start with its version");
    }
    let home_id = version["homeId"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
        .context("the server sent no home ID (is the Z-Wave stick connected?)")?;
    let min = version["minSchemaVersion"].as_u64().unwrap_or(0);
    let max = version["maxSchemaVersion"].as_u64().unwrap_or(0);
    let schema = max.min(MAX_SCHEMA);
    if schema < min {
        bail!("the server needs API schema {min} or later; lanlord speaks up to {MAX_SCHEMA}");
    }
    send(
        &mut ws,
        json!({"command": "set_api_schema", "messageId": "schema", "schemaVersion": schema}),
    )
    .await?;
    send(
        &mut ws,
        json!({"command": "start_listening", "messageId": "start"}),
    )
    .await?;
    let state = tokio::time::timeout(START_TIMEOUT, async {
        loop {
            let m = next_json(&mut ws).await?;
            if m["type"] != "result" {
                continue; // events before the node list are in it already
            }
            if m["success"] != true {
                bail!(
                    "{} failed: {}",
                    m["messageId"].as_str().unwrap_or("command"),
                    error_text(&m)
                );
            }
            if m["messageId"] == "start" {
                return Ok(m["result"]["state"].clone());
            }
        }
    })
    .await
    .map_err(|_| {
        anyhow!(
            "the server did not send its nodes within {}s",
            START_TIMEOUT.as_secs()
        )
    })??;
    let nodes: BTreeMap<u16, ZwaveNode> = state["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(parse_node)
        .map(|n| (n.node_id, n))
        .collect();
    let mut conn = Connection {
        ws,
        home_id,
        nodes,
        seen_written: HashMap::new(),
        queue: VecDeque::new(),
        waiting: None,
    };
    conn.sync(ctx).await?;
    let summary = format!(
        "{} nodes on network {}, zwave-js-server {}, driver {}",
        conn.nodes.len(),
        crate::db::zwave_home_id_hex(home_id),
        version["serverVersion"].as_str().unwrap_or("?"),
        version["driverVersion"].as_str().unwrap_or("?"),
    );
    Ok((conn, summary))
}

impl Connection {
    /// Follows events and pings nodes until the connection fails or closes.
    async fn run(mut self, ctx: &Shared) -> anyhow::Result<()> {
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first round right away: a node may have died while lanlord
        // was away and nothing has talked to it since.
        let mut next_round = Instant::now();
        let mut heard = Instant::now();
        loop {
            self.send_next().await?;
            tokio::select! {
                msg = self.ws.next() => {
                    let msg = match msg {
                        None => return Ok(()),
                        Some(m) => m.context("connection lost")?,
                    };
                    heard = Instant::now();
                    match msg {
                        Message::Text(text) => {
                            let m: Value = serde_json::from_str(&text).context("unreadable message")?;
                            self.handle(ctx, &m).await?;
                        }
                        Message::Close(_) => return Ok(()),
                        _ => {} // pongs; pings are answered by tungstenite
                    }
                }
                _ = keepalive.tick() => {
                    if heard.elapsed() > SILENT_LIMIT {
                        bail!("no answer for {}s", SILENT_LIMIT.as_secs());
                    }
                    self.ws.send(Message::Ping(Vec::new().into())).await.context("connection lost")?;
                    if let Some((id, sent)) = &self.waiting
                        && sent.elapsed() > COMMAND_TIMEOUT
                    {
                        tracing::warn!("Z-Wave JS: no result for {id}, going on");
                        self.waiting = None;
                    }
                }
                _ = tokio::time::sleep_until(next_round) => {
                    let ping_minutes = ctx.db.settings().await?.zwave_ping_minutes;
                    self.start_round(ping_minutes > 0);
                    next_round = Instant::now() + if ping_minutes > 0 {
                        Duration::from_secs(u64::from(ping_minutes) * 60)
                    } else {
                        REFRESH_EVERY
                    };
                }
            }
        }
    }

    /// Queues a round: a ping of every node that can answer one (if
    /// `ping`), then reading every node again. A round still under way is
    /// let finish.
    fn start_round(&mut self, ping: bool) {
        if !self.queue.is_empty() {
            return;
        }
        if ping {
            for n in self.nodes.values().filter(|n| n.pingable()) {
                self.queue.push_back(Cmd::Ping(n.node_id));
            }
        }
        for &id in self.nodes.keys() {
            self.queue.push_back(Cmd::GetState(id));
        }
        self.queue.push_back(Cmd::Sync);
    }

    /// Sends the next queued command, unless one is waiting for its result.
    async fn send_next(&mut self) -> anyhow::Result<()> {
        if self.waiting.is_some() {
            return Ok(());
        }
        while let Some(cmd) = self.queue.front().copied() {
            match cmd.body() {
                Some(body) => {
                    send(&mut self.ws, body).await?;
                    self.waiting = Some((cmd.message_id(), Instant::now()));
                    self.queue.pop_front();
                    return Ok(());
                }
                None => {
                    // The round's end marker; synced when the result before it came.
                    self.queue.pop_front();
                }
            }
        }
        Ok(())
    }

    /// Handles a message from the server.
    async fn handle(&mut self, ctx: &Shared, m: &Value) -> anyhow::Result<()> {
        match m["type"].as_str() {
            Some("result") => self.handle_result(ctx, m).await,
            Some("event") => self.handle_event(ctx, &m["event"]).await,
            _ => Ok(()),
        }
    }

    async fn handle_result(&mut self, ctx: &Shared, m: &Value) -> anyhow::Result<()> {
        let id = m["messageId"].as_str().unwrap_or_default();
        if self.waiting.as_ref().is_some_and(|(w, _)| w == id) {
            self.waiting = None;
        }
        let (kind, node) = id.split_once(':').unwrap_or((id, ""));
        let Ok(node_id) = node.parse::<u16>() else {
            return Ok(());
        };
        let now = Utc::now();
        match kind {
            "ping" => {
                if m["success"] == true {
                    let ok = m["result"]["responded"] == true;
                    if !ok {
                        tracing::info!("Z-Wave JS: node {node_id} did not answer a ping");
                    }
                    ctx.db
                        .record_zwave_ping(self.home_id, node_id, ok, now)
                        .await?;
                } else {
                    tracing::warn!(
                        "Z-Wave JS: ping of node {node_id} failed: {}",
                        error_text(m)
                    );
                }
            }
            "state" => {
                if m["success"] == true
                    && let Some(n) = parse_node(&m["result"]["state"])
                {
                    self.nodes.insert(n.node_id, n);
                } else if m["errorCode"] == "node_not_found" {
                    self.nodes.remove(&node_id);
                }
                if self.queue.front() == Some(&Cmd::Sync) {
                    self.sync(ctx).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_event(&mut self, ctx: &Shared, e: &Value) -> anyhow::Result<()> {
        let source = e["source"].as_str().unwrap_or_default();
        let event = e["event"].as_str().unwrap_or_default();
        let node_id = e["nodeId"].as_u64().and_then(|n| u16::try_from(n).ok());
        match (source, event, node_id) {
            ("node", "dead" | "alive" | "sleep" | "wake up", Some(id)) => {
                let status = match event {
                    "dead" => NodeStatus::Dead,
                    "alive" => NodeStatus::Alive,
                    "sleep" => NodeStatus::Asleep,
                    _ => NodeStatus::Awake,
                };
                if let Some(n) = self.nodes.get_mut(&id) {
                    n.status = status;
                }
                tracing::debug!("Z-Wave JS: node {id} is {}", status.as_str());
                let change = ctx
                    .db
                    .set_zwave_status(self.home_id, id, status, Utc::now())
                    .await?;
                if change.came_online || change.went_offline {
                    ctx.live.notify(&[Topic::Devices, Topic::Events]);
                    ctx.alerter.check();
                } else if change.device_id.is_some() {
                    ctx.live.notify(&[Topic::Devices]);
                }
            }
            ("node", "statistics updated", Some(id)) => {
                let seen = e["statistics"]["lastSeen"]
                    .as_str()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|t| t.with_timezone(&Utc));
                if let Some(seen) = seen {
                    if let Some(n) = self.nodes.get_mut(&id) {
                        n.last_seen = Some(seen);
                    }
                    let due = self
                        .seen_written
                        .get(&id)
                        .is_none_or(|w| seen - *w >= LAST_SEEN_THROTTLE);
                    if due {
                        self.seen_written.insert(id, seen);
                        ctx.db.set_zwave_last_seen(self.home_id, id, seen).await?;
                    }
                }
            }
            ("node", "ready", _) => {
                if let Some(n) = parse_node(&e["nodeState"]) {
                    self.nodes.insert(n.node_id, n);
                    self.sync(ctx).await?;
                }
            }
            ("node", "interview completed", Some(id)) => {
                // Read it again for what the interview found.
                self.queue.push_back(Cmd::GetState(id));
                self.queue.push_back(Cmd::Sync);
            }
            ("controller", "node added", _) => {
                if let Some(n) = parse_node(&e["node"]) {
                    tracing::info!("Z-Wave JS: node {} added", n.node_id);
                    self.nodes.insert(n.node_id, n);
                    self.sync(ctx).await?;
                }
            }
            ("controller", "node removed", _) => {
                if let Some(id) = e["node"]["nodeId"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                {
                    tracing::info!("Z-Wave JS: node {id} removed");
                    self.nodes.remove(&id);
                    self.sync(ctx).await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Writes the whole node list to the database and tells the rest of
    /// lanlord what changed.
    async fn sync(&mut self, ctx: &Shared) -> anyhow::Result<()> {
        let nodes: Vec<ZwaveNode> = self.nodes.values().cloned().collect();
        let out = ctx
            .db
            .sync_zwave_nodes(self.home_id, &nodes, Utc::now())
            .await?;
        if out.created > 0 {
            tracing::info!("Z-Wave JS: {} new devices", out.created);
        }
        if out.changed {
            ctx.live.notify(&[Topic::Devices, Topic::Events]);
        }
        if out.came_online > 0 || out.went_offline > 0 {
            ctx.alerter.check();
        }
        ctx.alerter.new_devices(out.new_device_ids);
        Ok(())
    }
}

/// Sends one JSON message.
async fn send(ws: &mut Ws, body: Value) -> anyhow::Result<()> {
    ws.send(Message::Text(body.to_string().into()))
        .await
        .context("connection lost")
}

/// The next JSON message, skipping pings and pongs.
async fn next_json(ws: &mut Ws) -> anyhow::Result<Value> {
    loop {
        match ws.next().await {
            None | Some(Ok(Message::Close(_))) => bail!("the server closed the connection"),
            Some(Err(err)) => return Err(err).context("connection lost"),
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).context("unreadable message");
            }
            Some(Ok(_)) => {}
        }
    }
}

/// The error of a failed result, for logs.
fn error_text(m: &Value) -> String {
    let code = m["errorCode"].as_str().unwrap_or("error");
    match m["message"].as_str().filter(|s| !s.is_empty()) {
        Some(msg) => format!("{code}: {msg}"),
        None => code.to_string(),
    }
}

/// A node from Z-Wave JS's node state; `None` without a node ID.
pub fn parse_node(v: &Value) -> Option<ZwaveNode> {
    let node_id = u16::try_from(v["nodeId"].as_u64()?).ok()?;
    let text = |v: &Value| {
        v.as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let last_seen = v["lastSeen"]
        .as_str()
        .or_else(|| v["statistics"]["lastSeen"].as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc));
    // `false`, or how often it listens (`"250ms"`, `"1000ms"`); older
    // servers sent `true`.
    let frequent_listening = match &v["isFrequentListening"] {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Bool(true) => Some("yes".into()),
        _ => None,
    };
    let mut raw = v.clone();
    if let Some(o) = raw.as_object_mut() {
        // Every setting and reading, changing all the time.
        o.remove("values");
        o.remove("statistics");
    }
    Some(ZwaveNode {
        node_id,
        name: text(&v["name"]),
        location: text(&v["location"]),
        manufacturer: text(&v["deviceConfig"]["manufacturer"]).or_else(|| text(&v["manufacturer"])),
        product: text(&v["label"]),
        description: text(&v["deviceConfig"]["description"]),
        firmware_version: text(&v["firmwareVersion"]),
        long_range: v["protocol"].as_u64() == Some(1),
        is_controller: v["isControllerNode"] == true,
        listening: v["isListening"] == true,
        frequent_listening,
        status: NodeStatus::from_code(v["status"].as_u64().unwrap_or(0)),
        last_seen,
        raw: Some(raw.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_node() {
        let v = json!({
            "nodeId": 256,
            "name": "Office Shades",
            "location": " Office ",
            "status": 4,
            "isListening": false,
            "isFrequentListening": "1000ms",
            "isControllerNode": false,
            "protocol": 1,
            "label": "WM25L",
            "firmwareVersion": "1.2.3",
            "deviceConfig": {"manufacturer": "SmartWings", "description": "Smart Motor"},
            "lastSeen": "2026-12-09T21:15:08.943Z",
            "values": [{"commandClass": 38}],
            "statistics": {"rtt": 51.7}
        });
        let n = parse_node(&v).unwrap();
        assert_eq!(n.node_id, 256);
        assert_eq!(n.name.as_deref(), Some("Office Shades"));
        assert_eq!(n.location.as_deref(), Some("Office"));
        assert_eq!(n.manufacturer.as_deref(), Some("SmartWings"));
        assert_eq!(n.product.as_deref(), Some("WM25L"));
        assert_eq!(n.description.as_deref(), Some("Smart Motor"));
        assert!(n.long_range);
        assert_eq!(n.frequent_listening.as_deref(), Some("1000ms"));
        assert_eq!(n.status, NodeStatus::Alive);
        assert!(n.pingable());
        assert!(n.last_seen.is_some());
        let raw: Value = serde_json::from_str(n.raw.as_deref().unwrap()).unwrap();
        assert!(raw.get("values").is_none() && raw.get("statistics").is_none());
        assert_eq!(raw["label"], "WM25L");
    }

    #[test]
    fn controller_and_sleepers_are_not_pinged() {
        let controller =
            parse_node(&json!({"nodeId": 1, "isControllerNode": true, "isListening": true}))
                .unwrap();
        assert!(!controller.pingable());
        let sensor = parse_node(
            &json!({"nodeId": 9, "isListening": false, "isFrequentListening": false, "status": 1}),
        )
        .unwrap();
        assert!(!sensor.pingable());
        assert_eq!(sensor.status, NodeStatus::Asleep);
        let switch = parse_node(&json!({"nodeId": 2, "isListening": true, "name": ""})).unwrap();
        assert!(switch.pingable());
        assert_eq!(switch.name, None);
        assert!(parse_node(&json!({"name": "no id"})).is_none());
    }
}

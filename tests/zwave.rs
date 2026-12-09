//! Z-Wave nodes from Z-Wave JS UI: storing them as devices, and the client
//! against a fake zwave-js-server.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, SubsecRound, TimeDelta, Utc};
use futures_util::{SinkExt, StreamExt};
use lanlord::{
    alerts::Alerter,
    config::ZwaveConfig,
    db::{Db, DeviceChanges, EventFilter, NodeStatus, SeenHost, ZwaveNode},
    health::{CheckState, Health},
    live::Live,
    metrics::Metrics,
    oui::Oui,
};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

async fn db() -> Db {
    match std::env::var("LANLORD_TEST_DATABASE_URL") {
        Ok(url) => {
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        Err(_) => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    }
}

const HOME: u32 = 0xcc88_88a2;

/// Now, as precisely as Postgres stores it.
fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

fn node(id: u16, name: &str, location: &str, status: NodeStatus) -> ZwaveNode {
    ZwaveNode {
        node_id: id,
        name: Some(name.into()).filter(|s: &String| !s.is_empty()),
        location: Some(location.into()).filter(|s: &String| !s.is_empty()),
        manufacturer: Some("GE".into()),
        product: Some("12718 / ZW3103".into()),
        description: Some("Plug-In Dimmer".into()),
        firmware_version: Some("5.26".into()),
        long_range: false,
        is_controller: id == 1,
        listening: true,
        frequent_listening: None,
        status,
        last_seen: None,
        raw: None,
    }
}

/// The device of node `id`.
async fn device_of(db: &Db, id: u16) -> lanlord::db::Device {
    db.list_devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.zwave.as_ref().is_some_and(|z| z.node_id == id))
        .unwrap_or_else(|| panic!("no device for node {id}"))
}

#[tokio::test]
async fn nodes_become_devices() {
    let db = db().await;
    let at = now();
    let out = db
        .sync_zwave_nodes(
            HOME,
            &[
                node(1, "Stick", "Basement", NodeStatus::Alive),
                node(7, "Corner lamp", "Family room", NodeStatus::Alive),
                node(8, "", "", NodeStatus::Dead),
            ],
            at,
        )
        .await
        .unwrap();
    assert_eq!(out.created, 3);
    assert!(out.new_device_ids.is_empty(), "the first read is not news");

    let lamp = device_of(&db, 7).await;
    assert_eq!(lamp.name.as_deref(), Some("Corner lamp"));
    assert_eq!(lamp.name_source.as_deref(), Some("zwave"));
    assert_eq!(lamp.location_name.as_deref(), Some("Family room"));
    assert_eq!(lamp.location_source.as_deref(), Some("zwave"));
    assert_eq!(lamp.manufacturer.as_deref(), Some("GE"));
    assert_eq!(lamp.model.as_deref(), Some("Plug-In Dimmer"));
    assert_eq!(
        lamp.clone().enrich(&Oui::bundled()).device_type,
        Some(lanlord::device_type::DeviceType::SmartHome)
    );
    assert!(lamp.online && lamp.macs.is_empty());
    let z = lamp.zwave.as_ref().unwrap();
    assert_eq!(z.home_id, "cc8888a2");
    assert_eq!(z.key(), "cc8888a2:7");
    assert_eq!(z.status, NodeStatus::Alive);

    let dead = device_of(&db, 8).await;
    assert!(!dead.online);
    assert_eq!(dead.name, None);
    assert_eq!(dead.location_name, None);

    // A node added later is news.
    let out = db
        .sync_zwave_nodes(
            HOME,
            &[
                node(1, "Stick", "Basement", NodeStatus::Alive),
                node(7, "Corner lamp", "Family room", NodeStatus::Alive),
                node(8, "", "", NodeStatus::Dead),
                node(9, "Floor lamp", "FAMILY ROOM", NodeStatus::Alive),
            ],
            at,
        )
        .await
        .unwrap();
    assert_eq!(out.created, 1);
    assert_eq!(out.new_device_ids, vec![device_of(&db, 9).await.id]);
    // Locations match by name, ignoring case, and are made once.
    let locations = db.list_locations().await.unwrap();
    assert_eq!(locations.len(), 2, "{locations:?}");
    assert_eq!(
        device_of(&db, 9).await.location_name.as_deref(),
        Some("Family room")
    );
}

#[tokio::test]
async fn status_moves_presence() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(HOME, &[node(5, "Porch lights", "", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let id = device_of(&db, 5).await.id;

    let later = at + TimeDelta::minutes(5);
    let change = db
        .set_zwave_status(HOME, 5, NodeStatus::Dead, later)
        .await
        .unwrap();
    assert_eq!(change.device_id, Some(id));
    assert!(change.went_offline && !change.came_online);
    let d = device_of(&db, 5).await;
    assert!(!d.online);
    assert_eq!(d.zwave.unwrap().status_since, Some(later));

    // Dead again changes nothing.
    let again = db
        .set_zwave_status(HOME, 5, NodeStatus::Dead, later)
        .await
        .unwrap();
    assert!(!again.went_offline);

    let change = db
        .set_zwave_status(HOME, 5, NodeStatus::Alive, later + TimeDelta::minutes(1))
        .await
        .unwrap();
    assert!(change.came_online);
    assert!(device_of(&db, 5).await.online);

    // Asleep is online: battery nodes sleep most of the time.
    let change = db
        .set_zwave_status(HOME, 5, NodeStatus::Asleep, later + TimeDelta::minutes(2))
        .await
        .unwrap();
    assert!(!change.went_offline);

    let events = db
        .list_events(&EventFilter {
            device_id: Some(id),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let kinds: Vec<(String, Option<String>)> = events
        .iter()
        .map(|e| {
            let kind = serde_json::to_value(e.kind).unwrap();
            (kind.as_str().unwrap().to_string(), e.detail.clone())
        })
        .collect();
    assert!(
        kinds.contains(&("offline".into(), Some("Z-Wave: dead".into()))),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&("online".into(), Some("Z-Wave: alive".into()))),
        "{kinds:?}"
    );

    // An unknown node changes nothing.
    let none = db
        .set_zwave_status(HOME, 99, NodeStatus::Dead, later)
        .await
        .unwrap();
    assert_eq!(none.device_id, None);
}

#[tokio::test]
async fn removed_nodes_go_offline_and_stay() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(
        HOME,
        &[
            node(2, "Media lights", "", NodeStatus::Alive),
            node(4, "Garage", "", NodeStatus::Alive),
        ],
        at,
    )
    .await
    .unwrap();
    let out = db
        .sync_zwave_nodes(HOME, &[node(2, "Media lights", "", NodeStatus::Alive)], at)
        .await
        .unwrap();
    assert_eq!(out.went_offline, 1);
    let garage = device_of(&db, 4).await;
    assert!(!garage.online);
    assert!(!garage.zwave.unwrap().present);
}

#[tokio::test]
async fn people_keep_their_names_and_locations() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(
        HOME,
        &[node(7, "Corner lamp", "Family room", NodeStatus::Alive)],
        at,
    )
    .await
    .unwrap();
    let d = device_of(&db, 7).await;
    let office = db.create_location("Office").await.unwrap();
    let mut changes = DeviceChanges::from(&d);
    changes.name = Some("Reading lamp".into());
    changes.name_source = Some("user".into());
    changes.location_id = Some(office.id);
    db.update_device(d.id, changes).await.unwrap();

    db.sync_zwave_nodes(HOME, &[node(7, "Lamp 2", "Den", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let d = device_of(&db, 7).await;
    assert_eq!(d.name.as_deref(), Some("Reading lamp"));
    assert_eq!(d.location_name.as_deref(), Some("Office"));
    assert_eq!(d.location_source.as_deref(), Some("user"));

    // Cleared, Z-Wave JS UI's fill in again.
    let mut changes = DeviceChanges::from(&d);
    changes.name = None;
    changes.name_source = None;
    changes.location_id = None;
    let d = db.update_device(d.id, changes).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Lamp 2"), "name refilled at once");
    db.sync_zwave_nodes(HOME, &[node(7, "Lamp 2", "Den", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let d = device_of(&db, 7).await;
    assert_eq!(d.location_name.as_deref(), Some("Den"));
    assert_eq!(d.location_source.as_deref(), Some("zwave"));

    // A Z-Wave JS UI rename follows when nobody set the name.
    db.sync_zwave_nodes(HOME, &[node(7, "Lamp 3", "Den", NodeStatus::Alive)], at)
        .await
        .unwrap();
    assert_eq!(device_of(&db, 7).await.name.as_deref(), Some("Lamp 3"));
}

#[tokio::test]
async fn sweeps_do_not_miss_zwave_devices() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(HOME, &[node(7, "Corner lamp", "", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let host = SeenHost {
        mac: "aa:00:00:00:00:01".into(),
        ip: "192.168.1.10".into(),
    };
    for i in 0..5 {
        db.apply_sweep(std::slice::from_ref(&host), at + TimeDelta::minutes(i), 1)
            .await
            .unwrap();
    }
    assert!(device_of(&db, 7).await.online);
}

#[tokio::test]
async fn merging_keeps_the_node() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(HOME, &[node(7, "Corner lamp", "", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let source = device_of(&db, 7).await.id;
    let target = db
        .create_device(lanlord::db::NewDevice {
            name: Some("Lamp".into()),
            name_source: Some("user".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .id;
    db.merge_devices(target, source).await.unwrap().unwrap();
    assert_eq!(device_of(&db, 7).await.id, target);
    // The node still moves the merged device.
    let change = db
        .set_zwave_status(HOME, 7, NodeStatus::Dead, at)
        .await
        .unwrap();
    assert_eq!(change.device_id, Some(target));
}

#[tokio::test]
async fn pings_and_last_seen() {
    let db = db().await;
    let at = now();
    db.sync_zwave_nodes(HOME, &[node(7, "Corner lamp", "", NodeStatus::Alive)], at)
        .await
        .unwrap();
    let later = at + TimeDelta::minutes(5);
    db.record_zwave_ping(HOME, 7, true, later).await.unwrap();
    let d = device_of(&db, 7).await;
    assert_eq!(d.last_seen, Some(later));
    let z = d.zwave.unwrap();
    assert_eq!((z.pinged_at, z.ping_ok), (Some(later), Some(true)));

    // Older than what is known: the device keeps its later sighting.
    db.set_zwave_last_seen(HOME, 7, at + TimeDelta::minutes(1))
        .await
        .unwrap();
    let d = device_of(&db, 7).await;
    assert_eq!(d.last_seen, Some(later));
    assert_eq!(d.zwave.unwrap().last_seen, Some(at + TimeDelta::minutes(1)));
}

#[tokio::test]
async fn odd_text_is_stored() {
    let db = db().await;
    let mut n = node(7, "Lamp\0", "Den\0", NodeStatus::Alive);
    n.description = Some("Dim\0mer".into());
    n.raw = Some("{\"x\":\"\0\"}".into());
    db.sync_zwave_nodes(HOME, &[n], Utc::now()).await.unwrap();
    let d = device_of(&db, 7).await;
    assert_eq!(d.name.as_deref(), Some("Lamp"));
    assert_eq!(d.location_name.as_deref(), Some("Den"));
}

// ---------------------------------------------------------------------------
// Fake zwave-js-server

/// What the fake server does and what it was asked.
#[derive(Default)]
struct Fake {
    /// Node states, as the server sends them.
    nodes: Vec<Value>,
    /// Nodes that do not answer pings.
    unreachable: Vec<u64>,
    /// Commands received, in order.
    commands: Vec<String>,
}

fn node_state(id: u64, name: &str, status: u64) -> Value {
    json!({
        "nodeId": id,
        "name": name,
        "location": "Den",
        "status": status,
        "isListening": true,
        "isFrequentListening": false,
        "isControllerNode": id == 1,
        "protocol": 0,
        "label": "ZW3103",
        "deviceConfig": {"manufacturer": "GE", "description": "Plug-In Dimmer"},
        "values": [],
    })
}

/// Serves one connection after another on a free port; returns its URL.
async fn fake_server(fake: Arc<Mutex<Fake>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let fake = fake.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let version = json!({
                    "type": "version", "homeId": HOME, "driverVersion": "15.34.0",
                    "serverVersion": "3.13.0", "minSchemaVersion": 0, "maxSchemaVersion": 60,
                });
                ws.send(Message::Text(version.to_string().into()))
                    .await
                    .unwrap();
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(text) = msg else { continue };
                    let m: Value = serde_json::from_str(&text).unwrap();
                    let command = m["command"].as_str().unwrap().to_string();
                    let id = m["messageId"].clone();
                    let mut replies = Vec::new();
                    {
                        let mut f = fake.lock().unwrap();
                        f.commands.push(match m["nodeId"].as_u64() {
                            Some(n) => format!("{command} {n}"),
                            None if command == "set_api_schema" => {
                                format!("{command} {}", m["schemaVersion"])
                            }
                            None => command.clone(),
                        });
                        let ok = |result: Value| json!({"type": "result", "messageId": id, "success": true, "result": result});
                        match command.as_str() {
                            "start_listening" => replies.push(ok(
                                json!({"state": {"controller": {"homeId": HOME}, "nodes": f.nodes}}),
                            )),
                            "node.ping" => {
                                let n = m["nodeId"].as_u64().unwrap();
                                let responded = !f.unreachable.contains(&n);
                                replies.push(ok(json!({"responded": responded})));
                                if !responded {
                                    // Z-Wave JS marks it dead, and says so.
                                    for s in f.nodes.iter_mut().filter(|s| s["nodeId"] == n) {
                                        s["status"] = json!(3);
                                    }
                                    replies.push(json!({"type": "event", "event": {
                                        "source": "node", "event": "dead", "nodeId": n, "oldStatus": 4}}));
                                }
                            }
                            "node.get_state" => {
                                let n = m["nodeId"].as_u64().unwrap();
                                match f.nodes.iter().find(|s| s["nodeId"] == n) {
                                    Some(s) => replies.push(ok(json!({"state": s}))),
                                    None => replies.push(json!({"type": "result", "messageId": id,
                                        "success": false, "errorCode": "node_not_found"})),
                                }
                            }
                            _ => replies.push(ok(json!({}))),
                        }
                    }
                    for r in replies {
                        if ws.send(Message::Text(r.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    url
}

/// Waits until `check` holds, for up to 10 seconds.
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn client_reads_nodes_and_pings_them() {
    let db = db().await;
    let fake = Arc::new(Mutex::new(Fake {
        nodes: vec![
            node_state(1, "Stick", 4),
            node_state(2, "Media lights", 4),
            node_state(5, "Porch lights", 4),
        ],
        unreachable: vec![5],
        ..Default::default()
    }));
    let url = fake_server(fake.clone()).await;
    let health = Health::new();
    let metrics = Metrics::new();
    let alerter = Alerter::without_task(db.clone(), Arc::new(Oui::bundled()), metrics);
    lanlord::zwave::start(
        &ZwaveConfig { url: url.clone() },
        db.clone(),
        Live::new(),
        alerter,
        health.clone(),
    );

    eventually("three devices", || async {
        db.list_devices().await.unwrap().len() == 3
    })
    .await;
    // The first round pings the switches but not the controller, then reads
    // every node again.
    eventually("node 5 offline", || async {
        !device_of(&db, 5).await.online
    })
    .await;
    assert!(device_of(&db, 2).await.online);
    eventually("the round to end", || async {
        fake.lock()
            .unwrap()
            .commands
            .iter()
            .any(|c| c == "node.get_state 5")
    })
    .await;
    let commands = fake.lock().unwrap().commands.clone();
    assert_eq!(
        commands[..5],
        [
            "set_api_schema 53",
            "start_listening",
            "node.ping 2",
            "node.ping 5",
            "node.get_state 1"
        ],
        "{commands:?}"
    );
    let z = device_of(&db, 5).await.zwave.unwrap();
    assert_eq!(z.ping_ok, Some(false));
    let check = health
        .checks()
        .into_iter()
        .find(|c| c.name == "zwave")
        .unwrap();
    assert_eq!(check.state, CheckState::Ok, "{check:?}");
    assert!(
        check.detail.as_deref().unwrap().contains("3 nodes"),
        "{check:?}"
    );
}

#[tokio::test]
async fn unreachable_server_is_reported() {
    let db = db().await;
    // Nothing listens here: bind a port and let it go.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let health = Health::new();
    let alerter = Alerter::without_task(db.clone(), Arc::new(Oui::bundled()), Metrics::new());
    lanlord::zwave::start(
        &ZwaveConfig {
            url: format!("127.0.0.1:{port}"),
        },
        db.clone(),
        Live::new(),
        alerter,
        health.clone(),
    );
    eventually("the check to fail", || {
        let health = health.clone();
        async move {
            health
                .checks()
                .iter()
                .any(|c| c.name == "zwave" && c.state == CheckState::Failed)
        }
    })
    .await;
}

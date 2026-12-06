//! Active probes: the job queue with fake probes, rescans (including the
//! forced UPnP refetch from a fake UPnP device) and the API.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::get,
};
use chrono::{Timelike, Utc};
use futures_util::future::BoxFuture;
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::sync::Semaphore;
use tower::ServiceExt;

use lanlord::{
    alerts::Alerter,
    api::AppState,
    auth::Auth,
    db::{Db, OpenPort, ProbeFields, SeenHost, Settings},
    health::{CheckState, Health},
    live::Live,
    metrics::Metrics,
    oui::Oui,
    probe::{Options, Probe, ProbeOutput, ProbeState, Prober, Target, Unavailable},
    scan::{Scanner, resolve::MacResolver},
    ssdp::{Announcement, Recorder},
    web,
};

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

/// What the fake probe does on each run.
#[derive(Clone, Copy)]
enum Behavior {
    Succeed,
    Fail,
    Hang,
}

/// Records which devices it probed, in order. With a gate, each run waits
/// for a permit first.
struct FakeProbe {
    name: &'static str,
    calls: Mutex<Vec<i64>>,
    behavior: Mutex<Behavior>,
    gate: Option<Arc<Semaphore>>,
}

impl FakeProbe {
    fn new(gate: Option<Arc<Semaphore>>) -> Arc<Self> {
        Self::named("fake", gate)
    }

    fn named(name: &'static str, gate: Option<Arc<Semaphore>>) -> Arc<Self> {
        Arc::new(Self {
            name,
            calls: Mutex::default(),
            behavior: Mutex::new(Behavior::Succeed),
            gate,
        })
    }

    fn calls(&self) -> Vec<i64> {
        self.calls.lock().unwrap().clone()
    }

    fn set(&self, b: Behavior) {
        *self.behavior.lock().unwrap() = b;
    }
}

impl Probe for FakeProbe {
    fn name(&self) -> &'static str {
        self.name
    }

    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>> {
        Box::pin(async move {
            if let Some(gate) = &self.gate {
                gate.acquire().await.unwrap().forget();
            }
            self.calls.lock().unwrap().push(target.device_id);
            let behavior = *self.behavior.lock().unwrap();
            match behavior {
                Behavior::Succeed => Ok(ProbeOutput {
                    raw: format!("<host addr=\"{}\"/>", target.ip),
                    fields: ProbeFields {
                        os: Some("Linux 6.x".into()),
                        hostname: Some("box".into()),
                        ports: vec![OpenPort {
                            port: 22,
                            protocol: "tcp".into(),
                            service: Some("ssh".into()),
                            product: None,
                        }],
                        ..Default::default()
                    },
                }),
                Behavior::Fail => anyhow::bail!("host seems down"),
                Behavior::Hang => std::future::pending().await,
            }
        })
    }
}

fn fast() -> Options {
    Options {
        gap: Duration::ZERO,
        timeout: Duration::from_millis(300),
        ..Default::default()
    }
}

fn start(db: &Db, probe: &Arc<FakeProbe>, metrics: &Metrics) -> Prober {
    Prober::start_with(
        db.clone(),
        vec![probe.clone() as Arc<dyn Probe>],
        Live::new(),
        metrics.clone(),
        fast(),
    )
}

/// Devices found by a sweep at these addresses, in order.
async fn sweep(db: &Db, hosts: &[(&str, &str)]) -> Vec<i64> {
    let hosts: Vec<SeenHost> = hosts
        .iter()
        .map(|(mac, ip)| SeenHost {
            mac: mac.to_string(),
            ip: ip.to_string(),
        })
        .collect();
    let out = db.apply_sweep(&hosts, Utc::now(), 3).await.unwrap();
    let mut ids = Vec::new();
    for h in &hosts {
        ids.push(db.device_for_mac(&h.mac).await.unwrap().unwrap());
    }
    assert_eq!(out.new_device_ids.len(), hosts.len());
    ids
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting until {what}");
}

async fn wait_idle(prober: &Prober, ids: &[i64]) {
    wait_until("the queue is idle", || {
        prober.queue_depth() == 0 && ids.iter().all(|&id| prober.state(id) == ProbeState::Idle)
    })
    .await;
}

#[tokio::test]
async fn new_devices_are_probed_once_and_results_kept() {
    let db = db().await;
    let metrics = Metrics::new();
    let probe = FakeProbe::new(None);
    let prober = start(&db, &probe, &metrics);
    let ids = sweep(&db, &[("aa:00:00:00:01:01", "192.168.1.10")]).await;

    prober.new_devices(&ids);
    let p = probe.clone();
    wait_until("the device is probed", move || p.calls().len() == 1).await;
    wait_idle(&prober, &ids).await;

    let results = db.probe_results(ids[0]).await.unwrap();
    assert_eq!(results.len(), 1);
    let r = &results[0];
    assert_eq!(r.probe, "fake");
    assert_eq!(r.ip, "192.168.1.10");
    assert_eq!(r.error, None);
    assert_eq!(r.raw.as_deref(), Some("<host addr=\"192.168.1.10\"/>"));
    assert_eq!(r.fields.os.as_deref(), Some("Linux 6.x"));
    assert_eq!(r.fields.ports[0].port, 22);
    let first_run = r.ran_at;

    // A failure records the error and keeps what the earlier run found.
    probe.set(Behavior::Fail);
    prober.rescan(ids[0]).unwrap();
    let p = probe.clone();
    wait_until("the rescan ran", move || p.calls().len() == 2).await;
    wait_idle(&prober, &ids).await;
    let r = &db.probe_results(ids[0]).await.unwrap()[0];
    assert_eq!(r.error.as_deref(), Some("host seems down"));
    assert_eq!(r.fields.os.as_deref(), Some("Linux 6.x"));
    assert!(r.raw.is_some());
    assert!(r.ran_at >= first_run);

    // A probe that hangs is cut off.
    probe.set(Behavior::Hang);
    prober.rescan(ids[0]).unwrap();
    wait_until("the hanging probe started", || {
        prober.state(ids[0]) == ProbeState::Running
    })
    .await;
    wait_idle(&prober, &ids).await;
    let r = &db.probe_results(ids[0]).await.unwrap()[0];
    assert!(
        r.error.as_deref().unwrap().starts_with("no result within"),
        "{:?}",
        r.error
    );

    let text = metrics.render(&db).await.unwrap();
    assert!(
        text.contains(r#"lanlord_probe_runs_total{probe="fake",result="ok"} 1"#),
        "{text}"
    );
    assert!(
        text.contains(r#"lanlord_probe_runs_total{probe="fake",result="error"} 2"#),
        "{text}"
    );
    assert!(text.contains("lanlord_probe_queue_depth 0"), "{text}");

    // Deleting the device deletes its results.
    assert!(db.delete_device(ids[0]).await.unwrap());
    assert!(db.probe_results(ids[0]).await.unwrap().is_empty());
}

#[tokio::test]
async fn rescans_go_first_and_are_queued_once() {
    let db = db().await;
    let metrics = Metrics::new();
    let gate = Arc::new(Semaphore::new(0));
    let probe = FakeProbe::new(Some(gate.clone()));
    let prober = start(&db, &probe, &metrics);
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:02:01", "192.168.1.21"),
            ("aa:00:00:00:02:02", "192.168.1.22"),
            ("aa:00:00:00:02:03", "192.168.1.23"),
        ],
    )
    .await;
    let [a, b, c] = ids[..] else { unreachable!() };

    prober.new_devices(&ids);
    prober.new_devices(&ids); // queued once
    wait_until("the first device is being probed", || {
        prober.state(a) == ProbeState::Running
    })
    .await;
    assert_eq!(prober.queue_depth(), 2);
    assert!(
        metrics
            .render(&db)
            .await
            .unwrap()
            .contains("lanlord_probe_queue_depth 2")
    );

    // c jumps ahead of b; asking twice does not queue it twice.
    assert_eq!(prober.rescan(c).unwrap(), ProbeState::Queued);
    assert_eq!(prober.rescan(c).unwrap(), ProbeState::Queued);
    // a, being probed, is queued again behind c.
    assert_eq!(prober.rescan(a).unwrap(), ProbeState::Running);
    assert_eq!(prober.queue_depth(), 3);
    assert_eq!(prober.state(b), ProbeState::Queued);

    gate.add_permits(10);
    wait_idle(&prober, &ids).await;
    assert_eq!(probe.calls(), vec![a, c, a, b]);
}

#[tokio::test]
async fn turned_off_or_without_an_address_nothing_is_probed() {
    let db = db().await;
    let probe = FakeProbe::new(None);
    let prober = start(&db, &probe, &Metrics::new());
    let ids = sweep(&db, &[("aa:00:00:00:03:01", "192.168.1.31")]).await;

    db.save_settings(&Settings {
        disabled_probes: vec!["fake".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    prober.new_devices(&ids);
    prober.rescan(ids[0]).unwrap();
    wait_idle(&prober, &ids).await;
    assert!(probe.calls().is_empty());
    assert!(db.probe_results(ids[0]).await.unwrap().is_empty());

    // Without probes, new devices are not even queued.
    let none = Prober::start_with(db.clone(), Vec::new(), Live::new(), Metrics::new(), fast());
    none.new_devices(&ids);
    assert_eq!(none.state(ids[0]), ProbeState::Idle);
    assert_eq!(Prober::disabled().state(ids[0]), ProbeState::Idle);
    assert!(Prober::disabled().rescan(ids[0]).is_err());
}

#[tokio::test]
async fn probes_are_turned_off_one_by_one() {
    let db = db().await;
    let a = FakeProbe::named("a", None);
    let b = FakeProbe::named("b", None);
    let prober = Prober::start_with(
        db.clone(),
        vec![
            a.clone() as Arc<dyn Probe>,
            b.clone(),
            Arc::new(Unavailable::new("gone", "gone is not installed")),
        ],
        Live::new(),
        Metrics::new(),
        fast(),
    );
    let settings = Settings {
        disabled_probes: vec!["b".into()],
        ..Default::default()
    };
    db.save_settings(&settings).await.unwrap();
    assert_eq!(prober.probe_names(), ["a", "b"], "usable ones");
    assert_eq!(prober.enabled_probe_names(&settings), ["a"]);

    let ids = sweep(&db, &[("aa:00:00:00:08:01", "192.168.1.81")]).await;
    prober.new_devices(&ids);
    let p = a.clone();
    wait_until("a ran", move || p.calls().len() == 1).await;
    wait_idle(&prober, &ids).await;
    assert!(b.calls().is_empty());
    let results = db.probe_results(ids[0]).await.unwrap();
    let names: Vec<&str> = results.iter().map(|r| r.probe.as_str()).collect();
    assert_eq!(names, ["a"], "turned off and unavailable probes do not run");

    let app = app(&db, prober.clone()).await;
    let (s, body) = call(&app, "GET", "/api/v1/settings/probes", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        serde_json::json!([
            {"name": "a", "readiness": "ready", "problem": null},
            {"name": "b", "readiness": "ready", "problem": null},
            {"name": "gone", "readiness": "unavailable", "problem": "gone is not installed"},
        ])
    );
    let (_, body) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/probes", ids[0]),
        None,
    )
    .await;
    assert_eq!(body["available"], serde_json::json!(["a", "b"]));
    assert_eq!(body["rescan_enabled"], true);

    // Scanning disabled: no probes to list.
    let off = app_disabled(&db).await;
    let (_, body) = call(&off, "GET", "/api/v1/settings/probes", None).await;
    assert_eq!(body, serde_json::json!([]));

    // Only unavailable probes: nothing is queued.
    let none = Prober::start_with(
        db.clone(),
        vec![Arc::new(Unavailable::new("gone", "not installed")) as Arc<dyn Probe>],
        Live::new(),
        Metrics::new(),
        fast(),
    );
    none.new_devices(&ids);
    assert_eq!(none.queue_depth(), 0);
}

#[tokio::test]
async fn a_probe_turned_on_later_runs_after_the_next_sweep() {
    let db = db().await;
    let snmp = FakeProbe::named("snmp", None);
    let nmap = FakeProbe::named("nmap", None);
    let prober = Prober::start_with(
        db.clone(),
        vec![snmp.clone() as Arc<dyn Probe>, nmap.clone()],
        Live::new(),
        Metrics::new(),
        fast(),
    );
    // nmap is off by default.
    assert_eq!(db.settings().await.unwrap().disabled_probes, ["nmap"]);
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:0a:01", "192.168.1.101"),
            ("aa:00:00:00:0a:02", "192.168.1.102"),
        ],
    )
    .await;
    prober.new_devices(&ids);
    let p = snmp.clone();
    wait_until("SNMP probed both", move || p.calls().len() == 2).await;
    wait_idle(&prober, &ids).await;
    assert!(nmap.calls().is_empty());

    // Nothing left to do while nmap is off: no device is queued again.
    prober.queue_unprobed(&db).await;
    assert_eq!(prober.queue_depth(), 0);
    wait_idle(&prober, &ids).await;
    assert_eq!(snmp.calls().len(), 2);

    // Turned on: the step after the next sweep queues every online device
    // that has no nmap result. Only nmap runs: SNMP has a result already.
    let mut settings = db.settings().await.unwrap();
    settings.disabled_probes.clear();
    db.save_settings(&settings).await.unwrap();
    prober.queue_unprobed(&db).await;
    let p = nmap.clone();
    wait_until("nmap probed both", move || p.calls().len() == 2).await;
    wait_idle(&prober, &ids).await;
    let mut probed = nmap.calls();
    probed.sort();
    assert_eq!(probed, ids);
    assert_eq!(snmp.calls().len(), 2);

    // Done once: later sweeps queue nothing.
    prober.queue_unprobed(&db).await;
    assert_eq!(prober.queue_depth(), 0);
}

#[tokio::test]
async fn old_results_are_probed_again() {
    let db = db().await;
    let probe = FakeProbe::new(None);
    let prober = start(&db, &probe, &Metrics::new());
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:0b:01", "192.168.1.111"),
            ("aa:00:00:00:0b:02", "192.168.1.112"),
        ],
    )
    .await;
    let [old, recent] = ids[..] else {
        unreachable!()
    };
    let now = Utc::now();
    let ok = Ok((String::new(), ProbeFields::default()));
    db.record_probe_result(
        old,
        "fake",
        "192.168.1.111",
        &ok,
        now - chrono::Duration::hours(25),
    )
    .await
    .unwrap();
    db.record_probe_result(
        recent,
        "fake",
        "192.168.1.112",
        &ok,
        now - chrono::Duration::hours(23),
    )
    .await
    .unwrap();
    assert_eq!(db.settings().await.unwrap().probe_refresh_hours, 24);

    // Only the result older than a day is due.
    prober.queue_unprobed(&db).await;
    let p = probe.clone();
    wait_until("the old result was refreshed", move || p.calls() == [old]).await;
    wait_idle(&prober, &ids).await;
    prober.queue_unprobed(&db).await;
    assert_eq!(prober.queue_depth(), 0, "fresh now");

    // 0: never again.
    let mut settings = db.settings().await.unwrap();
    settings.probe_refresh_hours = 0;
    db.save_settings(&settings).await.unwrap();
    db.record_probe_result(
        old,
        "fake",
        "192.168.1.111",
        &ok,
        now - chrono::Duration::days(400),
    )
    .await
    .unwrap();
    prober.queue_unprobed(&db).await;
    wait_idle(&prober, &ids).await;
    assert_eq!(probe.calls(), [old]);
}

#[tokio::test]
async fn refreshes_wait_behind_new_devices() {
    let db = db().await;
    let gate = Arc::new(Semaphore::new(0));
    let probe = FakeProbe::new(Some(gate.clone()));
    let prober = start(&db, &probe, &Metrics::new());
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:0c:01", "192.168.1.121"),
            ("aa:00:00:00:0c:02", "192.168.1.122"),
            ("aa:00:00:00:0c:03", "192.168.1.123"),
        ],
    )
    .await;
    let [a, b, c] = ids[..] else { unreachable!() };
    prober.refresh(&[a, b]);
    let p = prober.clone();
    wait_until("a is running", move || p.state(a) == ProbeState::Running).await;
    prober.new_devices(&[c]);
    gate.add_permits(3);
    let p = probe.clone();
    wait_until("all probed", move || p.calls().len() == 3).await;
    assert_eq!(probe.calls(), [a, c, b]);
}

#[tokio::test]
async fn port_changes_are_events() {
    let db = db().await;
    let ids = sweep(&db, &[("aa:00:00:00:0d:01", "192.168.1.131")]).await;
    let id = ids[0];
    let ports = |list: &[(u16, Option<&str>)]| -> Result<(String, ProbeFields), String> {
        Ok((
            String::new(),
            ProbeFields {
                ports: list
                    .iter()
                    .map(|(port, service)| OpenPort {
                        port: *port,
                        protocol: "tcp".into(),
                        service: service.map(Into::into),
                        product: None,
                    })
                    .collect(),
                ..Default::default()
            },
        ))
    };
    // Whole seconds: Postgres keeps microseconds.
    let t0 = (Utc::now() - chrono::Duration::hours(1))
        .with_nanosecond(0)
        .unwrap();
    let at = |m: i64| t0 + chrono::Duration::minutes(m);
    let record = |result: Result<(String, ProbeFields), String>, m: i64| {
        let db = db.clone();
        async move {
            db.record_probe_result(id, "nmap", "192.168.1.131", &result, at(m))
                .await
                .unwrap()
        }
    };
    let events = || async {
        let mut events: Vec<(String, String)> = db
            .list_events(&lanlord::db::EventFilter {
                device_id: Some(id),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    lanlord::db::EventKind::PortOpened | lanlord::db::EventKind::PortClosed
                )
            })
            .map(|e| (format!("{:?}", e.kind), e.detail.unwrap_or_default()))
            .collect();
        events.reverse();
        events
    };

    // The first run is what later runs are compared with.
    assert_eq!(record(ports(&[(22, Some("ssh"))]), 0).await, 0);
    // A failed run changes nothing, and the next is compared with the last
    // one that worked.
    assert_eq!(record(Err("host seems down".into()), 1).await, 0);
    assert_eq!(
        record(ports(&[(22, Some("ssh")), (80, Some("http"))]), 2).await,
        1
    );
    assert_eq!(record(ports(&[(80, Some("http"))]), 3).await, 1);
    // Same ports: nothing.
    assert_eq!(record(ports(&[(80, Some("http"))]), 4).await, 0);
    assert_eq!(
        events().await,
        [
            ("PortOpened".to_string(), "80/tcp (http)".to_string()),
            ("PortClosed".to_string(), "22/tcp (ssh)".to_string()),
        ]
    );
    let opened = db.ports_opened_since(t0).await.unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!((opened[0].device_id, opened[0].at), (id, at(2)));
}

const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
    <friendlyName>Living Room TV</friendlyName>
    <manufacturer>Example</manufacturer>
    <modelName>TV 55</modelName>
  </device>
</root>"#;

#[tokio::test]
async fn rescans_fetch_upnp_descriptions_again() {
    let db = db().await;
    let hits = Arc::new(AtomicU32::new(0));
    let h = hits.clone();
    let app = Router::new().route(
        "/desc.xml",
        get(move || {
            h.fetch_add(1, Ordering::SeqCst);
            async { DESCRIPTION }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ids = sweep(&db, &[("aa:00:00:00:04:01", "127.0.0.1")]).await;
    let announcement = Announcement {
        from: "127.0.0.1".parse().unwrap(),
        uuid: "tv".into(),
        location: format!("http://127.0.0.1:{port}/desc.xml"),
        server: None,
        boot_id: Some("1".into()),
        config_id: None,
    };
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new());
    rec.record(&announcement).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let first = db.upnp_devices(ids[0]).await.unwrap()[0]
        .fetched_at
        .unwrap();

    // Not due again for a day, but a rescan fetches it now, with probing
    // off and no probes at all.
    db.save_settings(&Settings {
        disabled_probes: vec!["fake".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let prober = Prober::start_with(db.clone(), Vec::new(), Live::new(), Metrics::new(), fast());
    // New devices only get probes, never a UPnP fetch.
    prober.new_devices(&ids);
    prober.rescan(ids[0]).unwrap();
    let h = hits.clone();
    wait_until("the description is fetched again", move || {
        h.load(Ordering::SeqCst) == 2
    })
    .await;
    wait_idle(&prober, &ids).await;
    let root = &db.upnp_devices(ids[0]).await.unwrap()[0];
    assert!(root.fetched_at.unwrap() >= first);
    assert_eq!(root.fetch_error, None);
    let d = db.get_device(ids[0]).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Living Room TV"));

    // With SSDP off, a rescan leaves descriptions alone.
    db.save_settings(&Settings {
        disabled_probes: vec!["fake".into()],
        ssdp_enabled: false,
        ..Default::default()
    })
    .await
    .unwrap();
    prober.rescan(ids[0]).unwrap();
    wait_idle(&prober, &ids).await;
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

async fn app(db: &Db, prober: Prober) -> Router {
    app_with_health(db, prober, Health::new()).await
}

async fn app_with_health(db: &Db, prober: Prober, health: Health) -> Router {
    let oui = Arc::new(Oui::bundled());
    web::router(AppState {
        db: db.clone(),
        scanner: Scanner::disabled(),
        oui: oui.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth: Auth::none(),
        alerter: Alerter::without_task(db.clone(), oui, Metrics::new()),
        prober,
        health,
        waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
        mqtt: lanlord::mqtt::Mqtt::disabled(),
    })
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            req = req.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

#[tokio::test]
async fn rescan_api() {
    let db = db().await;
    let probe = FakeProbe::new(None);
    let prober = start(&db, &probe, &Metrics::new());
    let app = app(&db, prober.clone()).await;
    let ids = sweep(&db, &[("aa:00:00:00:05:01", "192.168.1.51")]).await;
    let id = ids[0];

    let (s, _) = call(&app, "POST", "/api/v1/devices/999999/rescan", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, "GET", "/api/v1/devices/999999/probes", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, body) = call(&app, "GET", &format!("/api/v1/devices/{id}/probes"), None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "idle");
    assert_eq!(body["available"], serde_json::json!(["fake"]));
    assert_eq!(body["rescan_enabled"], true);
    assert_eq!(body["results"], serde_json::json!([]));

    let (s, body) = call(&app, "POST", &format!("/api/v1/devices/{id}/rescan"), None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{body}");
    assert!(
        ["queued", "running", "idle"].contains(&body["state"].as_str().unwrap()),
        "{body}"
    );
    wait_idle(&prober, &ids).await;
    let (_, body) = call(&app, "GET", &format!("/api/v1/devices/{id}/probes"), None).await;
    assert_eq!(body["state"], "idle");
    let r = &body["results"][0];
    assert_eq!(r["probe"], "fake");
    assert_eq!(r["ip"], "192.168.1.51");
    assert_eq!(r["fields"]["os"], "Linux 6.x");
    assert_eq!(r["fields"]["ports"][0]["service"], "ssh");
    assert!(
        r["fields"].get("model").is_none(),
        "unknown fields are left out"
    );

    // A device without an address cannot be probed.
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(serde_json::json!({"name": "Closet switch"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, body) = call(
        &app,
        "POST",
        &format!("/api/v1/devices/{}/rescan", dev["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");

    // Nothing to do with probing and SSDP both off.
    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({"disabled_probes": ["fake"], "ssdp_enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, body) = call(&app, "GET", &format!("/api/v1/devices/{id}/probes"), None).await;
    assert_eq!(body["rescan_enabled"], false);
    let (s, body) = call(&app, "POST", &format!("/api/v1/devices/{id}/rescan"), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    assert!(
        body["message"].as_str().unwrap().contains("turned off"),
        "{body}"
    );

    // Scanning disabled in the configuration: no rescans.
    let off = app_disabled(&db).await;
    let (s, body) = call(&off, "GET", &format!("/api/v1/devices/{id}/probes"), None).await;
    assert_eq!(body["rescan_enabled"], false);
    assert_eq!(s, StatusCode::OK);
    call(
        &off,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({"disabled_probes": [], "ssdp_enabled": true})),
    )
    .await;
    let (s, _) = call(&off, "POST", &format!("/api/v1/devices/{id}/rescan"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

async fn app_disabled(db: &Db) -> Router {
    app(db, Prober::disabled()).await
}

#[tokio::test]
async fn finds_devices_some_probe_never_ran_against() {
    let db = db().await;
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:07:01", "192.168.1.71"),
            ("aa:00:00:00:07:02", "192.168.1.72"),
            ("aa:00:00:00:07:03", "192.168.1.73"),
        ],
    )
    .await;
    let [a, b, c] = ids[..] else { unreachable!() };
    let now = Utc::now();
    let ok = Ok((String::new(), ProbeFields::default()));
    db.record_probe_result(a, "snmp", "192.168.1.71", &ok, now)
        .await
        .unwrap();
    // A failed run counts: it is not retried every sweep.
    db.record_probe_result(b, "snmp", "192.168.1.72", &Err("no answer".into()), now)
        .await
        .unwrap();
    db.record_probe_result(b, "nmap", "192.168.1.72", &ok, now)
        .await
        .unwrap();

    assert_eq!(db.devices_missing_probes(&["snmp"]).await.unwrap(), [c]);
    // A probe added later: everyone without its result.
    assert_eq!(
        db.devices_missing_probes(&["snmp", "nmap"]).await.unwrap(),
        [a, c]
    );
    assert!(db.devices_missing_probes(&[]).await.unwrap().is_empty());

    // Offline devices are left for when they are back.
    let mut hosts = Vec::new();
    for i in 1..=3 {
        hosts.push(SeenHost {
            mac: format!("aa:00:00:00:07:0{i}"),
            ip: format!("192.168.1.7{i}"),
        });
    }
    hosts.retain(|h| h.mac != "aa:00:00:00:07:03");
    db.apply_sweep(&hosts, Utc::now(), 1).await.unwrap();
    assert!(
        db.devices_missing_probes(&["snmp"])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn devices_that_left_their_address_are_not_probed() {
    let db = db().await;
    let probe = FakeProbe::new(None);
    let ids = sweep(
        &db,
        &[
            ("aa:00:00:00:07:01", "192.168.1.28"),
            ("aa:00:00:00:07:02", "192.168.1.29"),
            ("aa:00:00:00:07:03", "192.168.1.30"),
        ],
    )
    .await;
    // .28 is held by an unrelated device now and nothing answers at .29;
    // only .30 still has its device.
    let resolver = MacResolver::fixed([
        (
            "192.168.1.28".parse().unwrap(),
            "aa:00:00:00:07:99".to_string(),
        ),
        (
            "192.168.1.30".parse().unwrap(),
            "aa:00:00:00:07:03".to_string(),
        ),
    ]);
    let prober = Prober::start_with(
        db.clone(),
        vec![probe.clone() as Arc<dyn Probe>],
        Live::new(),
        Metrics::new(),
        Options { resolver, ..fast() },
    );
    prober.new_devices(&ids);
    let p = probe.clone();
    wait_until("the device at .30 is probed", move || p.calls().len() == 1).await;
    wait_idle(&prober, &ids).await;
    assert_eq!(probe.calls(), vec![ids[2]]);

    let result = async |id: i64| db.probe_results(id).await.unwrap().remove(0);
    let moved = result(ids[0]).await;
    assert_eq!(
        moved.error.as_deref(),
        Some("not probed: another device holds 192.168.1.28 now (this one moved or is offline)")
    );
    assert!(moved.raw.is_none());
    assert_eq!(
        result(ids[1]).await.error.as_deref(),
        Some("not probed: nothing answers at 192.168.1.29")
    );
    assert_eq!(result(ids[2]).await.error, None);
}

#[tokio::test]
async fn dns_and_netbios_names_come_last() {
    let db = db().await;
    let ids = sweep(&db, &[("aa:00:00:00:0b:01", "192.168.1.111")]).await;
    let id = ids[0];
    let name = |db: Db| async move {
        let d = db.get_device(id).await.unwrap().unwrap();
        (d.name, d.name_source)
    };
    let named = |n: &str, s: &str| (Some(n.to_string()), Some(s.to_string()));

    db.set_probe_name(id, "dns", Some("nas")).await.unwrap();
    assert_eq!(name(db.clone()).await, named("nas", "dns"));
    // NetBIOS (what the host calls itself) beats DNS.
    db.set_probe_name(id, "netbios", Some("NAS-01"))
        .await
        .unwrap();
    assert_eq!(name(db.clone()).await, named("NAS-01", "netbios"));
    // Every other source beats both.
    db.set_probe_name(id, "snmp", Some("storage"))
        .await
        .unwrap();
    assert_eq!(name(db.clone()).await, named("storage", "snmp"));
    // And when it goes, the next one takes over.
    db.set_probe_name(id, "snmp", None).await.unwrap();
    assert_eq!(name(db.clone()).await, named("NAS-01", "netbios"));
}

#[tokio::test]
async fn system_checks_api() {
    let db = db().await;
    let prober = Prober::start_with(
        db.clone(),
        vec![
            FakeProbe::named("dns", None) as Arc<dyn Probe>,
            FakeProbe::named("snmp", None),
            Arc::new(Unavailable::off("nmap", "turned off in the configuration")),
            Arc::new(Unavailable::new("gone", "gone is not installed")),
        ],
        Live::new(),
        Metrics::new(),
        fast(),
    );
    let health = Health::new();
    health.expect("arp", "ARP sweep and passive ARP");
    health.expect("dhcp", "DHCP capture");
    health.ok("arp", "raw socket open on eth0");
    // A stored probe check is replaced by one worked out from the settings.
    health.set("probe:dns", CheckState::Failed, Some("stale".to_string()));
    let mut settings = db.settings().await.unwrap();
    settings.disabled_probes = vec!["snmp".into()];
    db.save_settings(&settings).await.unwrap();
    let app = app_with_health(&db, prober, health).await;

    let (s, body) = call(&app, "GET", "/api/v1/system/checks", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let states: Vec<(String, String)> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_string(),
                c["state"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want = [
        ("arp", "ok"),
        ("dhcp", "pending"),
        ("probe:dns", "ok"),
        ("probe:snmp", "off"),
        ("probe:nmap", "off"),
        ("probe:gone", "failed"),
    ];
    assert_eq!(
        states,
        want.map(|(n, s)| (n.to_string(), s.to_string())),
        "{body}"
    );
    assert_eq!(body[0]["label"], "ARP sweep and passive ARP");
    assert_eq!(body[2]["label"], "DNS probe");
    assert_eq!(body[3]["detail"], "turned off in Settings");
    assert_eq!(body[5]["detail"], "gone is not installed");
}

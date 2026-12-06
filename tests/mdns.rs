//! mDNS: turning records into stored hosts, services and device names.

use std::{net::Ipv4Addr, sync::Arc};

use axum::{body::Body, http::Request};
use chrono::Utc;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use lanlord::{
    alerts::Alerter,
    api::AppState,
    auth::Auth,
    db::{Db, DeviceChanges, SeenHost},
    live::Live,
    mdns::{
        Interpreter, Recorder,
        packet::{Data, Record},
    },
    metrics::Metrics,
    oui::Oui,
    scan::{Scanner, resolve::MacResolver},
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

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 168, 1, last)
}

fn rec(name: &str, data: Data) -> Record {
    Record {
        name: name.split('.').map(str::to_string).collect(),
        ttl: 120,
        data,
    }
}

fn name(s: &str) -> Vec<String> {
    s.split('.').map(str::to_string).collect()
}

/// A Google Cast speaker's answer: its service, TXT, host and address.
fn cast_packet(friendly: &str) -> Vec<Record> {
    let instance = "Google-Home-Mini-bf7f2921._googlecast._tcp.local";
    vec![
        rec("_googlecast._tcp.local", Data::Ptr(name(instance))),
        rec(
            instance,
            Data::Srv {
                port: 8009,
                target: name("bf7f2921-db3d.local"),
            },
        ),
        rec(
            instance,
            Data::Txt(vec![
                format!("fn={friendly}").into_bytes(),
                b"md=Google Home Mini".to_vec(),
            ]),
        ),
        rec("bf7f2921-db3d.local", Data::A(ip(45))),
    ]
}

async fn device_at(db: &Db, mac: &str, last: u8) -> i64 {
    let out = db
        .apply_sweep(
            &[SeenHost {
                mac: mac.into(),
                ip: ip(last).to_string(),
            }],
            Utc::now(),
            3,
        )
        .await
        .unwrap();
    out.new_device_ids[0]
}

async fn api_get(db: &Db, uri: &str) -> Value {
    let oui = Arc::new(Oui::bundled());
    let app = web::router(AppState {
        db: db.clone(),
        scanner: Scanner::disabled(),
        oui: oui.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth: Auth::none(),
        alerter: Alerter::without_task(db.clone(), oui, Metrics::new()),
        prober: lanlord::probe::Prober::disabled(),
        health: lanlord::health::Health::new(),
        waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
        mqtt: lanlord::mqtt::Mqtt::disabled(),
    });
    let res = app
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(res.status().is_success(), "{uri}: {}", res.status());
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn names_and_describes_devices() {
    let db = db().await;
    let id = device_at(&db, "aa:00:00:00:00:45", 45).await;
    let mut interp = Interpreter::new("192.168.1.0/24".parse().unwrap());
    let mut recorder = Recorder::new(db.clone(), Live::new());

    // Sent by another host (a speaker group leader): the address record
    // says whose it is.
    let obs = interp.interpret(ip(49), &cast_packet("Kitchen speaker"));
    recorder.record(&obs).await.unwrap();

    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Kitchen speaker"));
    assert_eq!(d.name_source.as_deref(), Some("mdns"));
    assert_eq!(d.model.as_deref(), Some("Google Home Mini"));

    let details = db.mdns_details(id).await.unwrap();
    assert_eq!(details.hosts.len(), 1);
    assert_eq!(details.hosts[0].hostname, "bf7f2921-db3d");
    let s = &details.services[0];
    assert_eq!(
        (s.service.as_str(), s.instance.as_str()),
        ("_googlecast._tcp", "Google-Home-Mini-bf7f2921")
    );
    assert_eq!(s.port, Some(8009));
    assert_eq!(s.hostname.as_deref(), Some("bf7f2921-db3d"));
    assert_eq!(s.txt.get("fn").map(String::as_str), Some("Kitchen speaker"));

    // Through the API, with the type guessed from the model.
    let dev = api_get(&db, &format!("/api/v1/devices/{id}")).await;
    assert_eq!(dev["device_type_inferred"], "speaker");
    let api = api_get(&db, &format!("/api/v1/devices/{id}/mdns")).await;
    assert_eq!(api["services"][0]["txt"]["md"], "Google Home Mini");
    assert_eq!(api["hosts"][0]["hostname"], "bf7f2921-db3d");

    // Renamed in the Google Home app: the name follows.
    let obs = interp.interpret(ip(45), &cast_packet("Pantry speaker"));
    recorder.record(&obs).await.unwrap();
    assert_eq!(
        db.get_device(id).await.unwrap().unwrap().name.as_deref(),
        Some("Pantry speaker")
    );

    // The router's name beats mDNS; the user's beats both.
    db.apply_router(
        &[("aa:00:00:00:00:45".into(), "Router name".into())],
        None,
        Utc::now(),
    )
    .await
    .unwrap();
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Router name"));
    let mut changes = DeviceChanges::from(&d);
    changes.name = Some("Mine".into());
    changes.name_source = Some("user".into());
    db.update_device(id, changes).await.unwrap();
    let obs = interp.interpret(ip(45), &cast_packet("Hall speaker"));
    recorder.record(&obs).await.unwrap();
    assert_eq!(
        db.get_device(id).await.unwrap().unwrap().name.as_deref(),
        Some("Mine")
    );
}

#[tokio::test]
async fn printers_and_host_names() {
    let db = db().await;
    let printer = device_at(&db, "aa:00:00:00:00:50", 50).await;
    let nas = device_at(&db, "aa:00:00:00:00:21", 21).await;
    let mut interp = Interpreter::new("192.168.1.0/24".parse().unwrap());
    let mut recorder = Recorder::new(db.clone(), Live::new());

    // A printer whose packet names no host: the sender is the device. Its
    // serial-number host name does not become its name.
    let packet = vec![
        rec(
            "_ipp._tcp.local",
            Data::Ptr(name("Brother MFC-L3750CDW series._ipp._tcp.local")),
        ),
        rec(
            "Brother MFC-L3750CDW series._ipp._tcp.local",
            Data::Txt(vec![
                b"usb_MFG=Brother".to_vec(),
                b"usb_MDL=MFC-L3750CDW series".to_vec(),
            ]),
        ),
        rec(
            "50.1.168.192.in-addr.arpa",
            Data::Ptr(name("BRN3C2AF4D73263.local")),
        ),
    ];
    recorder
        .record(&interp.interpret(ip(50), &packet))
        .await
        .unwrap();
    let d = db.get_device(printer).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Brother MFC-L3750CDW series"));
    assert_eq!(d.manufacturer.as_deref(), Some("Brother"));
    assert_eq!(d.model.as_deref(), Some("MFC-L3750CDW series"));
    assert_eq!(
        api_get(&db, &format!("/api/v1/devices/{printer}")).await["device_type_inferred"],
        "printer"
    );

    // A host with no services, named by a reverse lookup.
    let packet = vec![rec(
        "21.1.168.192.in-addr.arpa",
        Data::Ptr(name("nas.local")),
    )];
    recorder
        .record(&interp.interpret(ip(21), &packet))
        .await
        .unwrap();
    let d = db.get_device(nas).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("nas"));
    assert_eq!(d.name_source.as_deref(), Some("mdns"));

    // Unknown senders are skipped until the sweep knows them.
    let packet = vec![rec("stranger.local", Data::A(ip(99)))];
    recorder
        .record(&interp.interpret(ip(99), &packet))
        .await
        .unwrap();
    assert!(
        db.device_for_ip(&ip(99).to_string())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn repeats_are_not_rewritten() {
    let db = db().await;
    let id = device_at(&db, "aa:00:00:00:00:45", 45).await;
    let mut interp = Interpreter::new("192.168.1.0/24".parse().unwrap());
    let mut recorder = Recorder::new(db.clone(), Live::new());
    recorder
        .record(&interp.interpret(ip(45), &cast_packet("Den")))
        .await
        .unwrap();
    let before = db.mdns_details(id).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    recorder
        .record(&interp.interpret(ip(45), &cast_packet("Den")))
        .await
        .unwrap();
    let after = db.mdns_details(id).await.unwrap();
    assert_eq!(before.services[0].last_seen, after.services[0].last_seen);
    assert_eq!(before.hosts[0].last_seen, after.hosts[0].last_seen);
}

#[tokio::test]
async fn records_go_to_the_current_holder_of_an_address() {
    let db = db().await;
    // The last sweep saw the old holder at .45 and the speaker at .50; since
    // then the router handed .45 to the speaker.
    let old_holder = device_at(&db, "aa:00:00:00:00:45", 45).await;
    let speaker = device_at(&db, "aa:00:00:00:00:50", 50).await;
    let resolver = MacResolver::fixed([(ip(45), "aa:00:00:00:00:50".to_string())]);
    let mut interp = Interpreter::new("192.168.1.0/24".parse().unwrap());
    let mut recorder = Recorder::new(db.clone(), Live::new()).with_resolver(resolver);
    recorder
        .record(&interp.interpret(ip(45), &cast_packet("Den")))
        .await
        .unwrap();
    let old = db.mdns_details(old_holder).await.unwrap();
    assert!(old.hosts.is_empty() && old.services.is_empty());
    let new = db.mdns_details(speaker).await.unwrap();
    assert_eq!(new.services[0].service, "_googlecast._tcp");

    // An address whose holder is not a known device yet is skipped, even if
    // a device had it at the last sweep.
    let resolver = MacResolver::fixed([(ip(45), "aa:00:00:00:00:99".to_string())]);
    let mut recorder = Recorder::new(db.clone(), Live::new()).with_resolver(resolver);
    let packet = vec![rec("stranger.local", Data::A(ip(45)))];
    recorder
        .record(&interp.interpret(ip(45), &packet))
        .await
        .unwrap();
    assert!(db.mdns_details(old_holder).await.unwrap().hosts.is_empty());
}

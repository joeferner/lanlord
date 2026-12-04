//! Text from devices on the network is not trusted to be tidy: a stray NUL,
//! quotes or markup in one device's name must not fail the write for
//! everyone else, and must come back out as written (less the NUL).
//!
//! Postgres rejects text with a NUL, and the error fails the whole
//! transaction; run these with `LANLORD_TEST_DATABASE_URL` set to cover it.

use chrono::Utc;
use lanlord::db::{Db, MdnsServiceSeen, ProbeFields, SeenHost, UpnpFetch};
use lanlord::dhcp::packet::ClientMessage;
use lanlord::router::{RouterClient, RouterNode, RouterSnapshot};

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

const GOOD: &str = "aa:00:00:00:00:01";
const BAD: &str = "aa:00:00:00:00:02";
/// Odd, but fine as it is: kept unchanged.
const ODD: &str = "Bob's \"TV\" <b>&amp; ; = , 📺\nline two";

async fn two_devices(db: &Db) -> (i64, i64) {
    let out = db
        .apply_sweep(
            &[
                SeenHost {
                    mac: GOOD.into(),
                    ip: "10.0.0.1".into(),
                },
                SeenHost {
                    mac: BAD.into(),
                    ip: "10.0.0.2".into(),
                },
            ],
            Utc::now(),
            1,
        )
        .await
        .unwrap();
    (out.new_device_ids[0], out.new_device_ids[1])
}

#[tokio::test]
async fn router_names_with_a_nul() {
    let db = db().await;
    let (good, bad) = two_devices(&db).await;
    let names = [
        (GOOD.to_string(), ODD.to_string()),
        (BAD.to_string(), "Kitchen\0 speaker\0".to_string()),
    ];
    db.apply_router(&names, None, Utc::now()).await.unwrap();
    let name = |id| {
        let db = db.clone();
        async move { db.get_device(id).await.unwrap().unwrap().name }
    };
    assert_eq!(name(good).await.as_deref(), Some(ODD));
    assert_eq!(name(bad).await.as_deref(), Some("Kitchen speaker"));

    let snap = RouterSnapshot {
        clients: Some(vec![
            RouterClient {
                mac: GOOD.into(),
                name: Some(ODD.into()),
                ..Default::default()
            },
            RouterClient {
                mac: BAD.into(),
                name: Some("Kitchen\0".into()),
                client_type: Some("speaker\0".into()),
                raw: serde_json::json!({"name": "Kitchen\0"}),
                ..Default::default()
            },
        ]),
        nodes: Some(vec![RouterNode {
            mac: BAD.into(),
            name: Some("Deco\0".into()),
            firmware: Some("1.0\0".into()),
            raw: serde_json::json!({}),
            ..Default::default()
        }]),
        ..Default::default()
    };
    db.record_router_details(&snap, Utc::now()).await.unwrap();
    let client = db.router_details(bad).await.unwrap().client.unwrap();
    assert_eq!(client.name.as_deref(), Some("Kitchen"));
    let client = db.router_details(good).await.unwrap().client.unwrap();
    assert_eq!(client.name.as_deref(), Some(ODD));
}

#[tokio::test]
async fn dhcp_with_a_nul() {
    let db = db().await;
    let (_, bad) = two_devices(&db).await;
    let m = ClientMessage {
        mac: BAD.into(),
        message_type: 3,
        hostname: Some("phone\0".into()),
        vendor_class: Some("android\0dhcp".into()),
        parameter_list: None,
        fqdn: Some("phone\0.lan".into()),
        requested_ip: None,
        server_id: None,
        option_codes: vec![53, 12],
    };
    assert!(db.record_dhcp(&m, Utc::now()).await.unwrap());
    // The same message again is no change.
    assert!(!db.record_dhcp(&m, Utc::now()).await.unwrap());
    let c = &db.dhcp_clients(bad).await.unwrap()[0];
    assert_eq!(c.hostname.as_deref(), Some("phone"));
    assert_eq!(c.vendor_class.as_deref(), Some("androiddhcp"));
}

#[tokio::test]
async fn mdns_with_a_nul() {
    let db = db().await;
    let (_, bad) = two_devices(&db).await;
    let now = Utc::now();
    assert!(db.record_mdns_host(BAD, "printer\0", now).await.unwrap());
    assert!(!db.record_mdns_host(BAD, "printer\0", now).await.unwrap());
    let seen = MdnsServiceSeen {
        service: "_ipp._tcp".into(),
        instance: "Office\0 printer".into(),
        hostname: Some("printer\0".into()),
        port: Some(631),
        txt: Some([("ty".to_string(), "Laser\0".to_string())].into()),
    };
    assert!(db.record_mdns_service(BAD, &seen, now).await.unwrap());
    assert!(!db.record_mdns_service(BAD, &seen, now).await.unwrap());
    let d = db.mdns_details(bad).await.unwrap();
    assert_eq!(d.hosts[0].hostname, "printer");
    assert_eq!(d.services[0].instance, "Office printer");
}

#[tokio::test]
async fn upnp_and_probes_with_a_nul() {
    let db = db().await;
    let (_, bad) = two_devices(&db).await;
    let now = Utc::now();
    let loc = "http://10.0.0.2:1400/xml\0";
    db.record_upnp_seen(BAD, "uuid:1\0", loc, Some("Linux\0"), None, None, now)
        .await
        .unwrap();
    let fetch = UpnpFetch::Ok {
        device_type: None,
        friendly_name: Some("Living room\0".into()),
        manufacturer: Some(ODD.into()),
        model_name: None,
        model_number: None,
        model_description: None,
        xml: "<root>\0</root>".into(),
    };
    db.record_upnp_fetch(BAD, loc, &fetch, now).await.unwrap();
    let u = &db.upnp_devices(bad).await.unwrap()[0];
    assert_eq!(u.friendly_name.as_deref(), Some("Living room"));
    assert_eq!(u.manufacturer.as_deref(), Some(ODD));

    let ok = Ok(("banner\0".to_string(), ProbeFields::default()));
    db.record_probe_result(bad, "nmap", "10.0.0.2", &ok, now)
        .await
        .unwrap();
    db.record_probe_result(bad, "snmp", "10.0.0.2", &Err("bad\0".into()), now)
        .await
        .unwrap();
    db.set_probe_name(bad, "snmp", Some("switch\0"))
        .await
        .unwrap();
    let d = db.get_device(bad).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("switch"));
}

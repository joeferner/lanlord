//! DHCP fingerprinting: recording client messages, names and OS guesses.

use chrono::Utc;
use lanlord::{
    db::{Db, SeenHost},
    dhcp::{Recorder, packet::ClientMessage},
    live::Live,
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

fn windows(mac: &str, hostname: &str) -> ClientMessage {
    ClientMessage {
        mac: mac.into(),
        message_type: 3,
        hostname: Some(hostname.into()),
        vendor_class: Some("MSFT 5.0".into()),
        parameter_list: Some(vec![
            1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252,
        ]),
        requested_ip: Some("192.168.1.24".parse().unwrap()),
        server_id: None,
        option_codes: vec![53, 61, 50, 12, 81, 60, 55],
        ..Default::default()
    }
}

async fn sweep(db: &Db, mac: &str, ip: &str) -> Vec<i64> {
    db.apply_sweep(
        &[SeenHost {
            mac: mac.into(),
            ip: ip.into(),
        }],
        Utc::now(),
        3,
    )
    .await
    .unwrap()
    .new_device_ids
}

#[tokio::test]
async fn names_and_fingerprints_known_devices() {
    let db = db().await;
    let id = sweep(&db, "08:bf:b8:17:24:0a", "192.168.1.24").await[0];
    let mut rec = Recorder::new(db.clone(), Live::new());
    rec.record(&windows("08:bf:b8:17:24:0a", "ian-desktop"))
        .await
        .unwrap();

    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("ian-desktop"));
    assert_eq!(d.name_source.as_deref(), Some("dhcp"));
    assert_eq!(d.os.as_deref(), Some("Windows"));

    let clients = db.dhcp_clients(id).await.unwrap();
    assert_eq!(clients.len(), 1);
    let c = &clients[0];
    assert_eq!(c.vendor_class.as_deref(), Some("MSFT 5.0"));
    assert_eq!(
        c.parameter_list.as_deref(),
        Some("1,3,6,15,31,33,43,44,46,47,119,121,249,252")
    );
    assert_eq!(c.os_basis.as_deref(), Some("vendor class"));
    assert_eq!(c.message_type, "REQUEST");
    assert_eq!(c.requested_ip.as_deref(), Some("192.168.1.24"));

    // Renamed on the device: the name follows. The router's name wins.
    rec.record(&windows("08:bf:b8:17:24:0a", "ian-pc"))
        .await
        .unwrap();
    assert_eq!(
        db.get_device(id).await.unwrap().unwrap().name.as_deref(),
        Some("ian-pc")
    );
    db.apply_router(
        &[("08:bf:b8:17:24:0a".into(), "Ian's PC".into())],
        None,
        Utc::now(),
    )
    .await
    .unwrap();
    assert_eq!(
        db.get_device(id).await.unwrap().unwrap().name.as_deref(),
        Some("Ian's PC")
    );

    // A RELEASE is counted, not taken as a new fingerprint.
    let release = ClientMessage {
        mac: "08:bf:b8:17:24:0a".into(),
        message_type: 7,
        ..Default::default()
    };
    rec.record(&release).await.unwrap();
    let c = &db.dhcp_clients(id).await.unwrap()[0];
    assert_eq!(c.message_type, "RELEASE");
    assert_eq!(c.hostname.as_deref(), Some("ian-pc"));
    assert_eq!(c.messages, 3);
}

#[tokio::test]
async fn devices_found_after_their_dhcp_messages() {
    let db = db().await;
    let mut rec = Recorder::new(db.clone(), Live::new());
    // The phone joins: DISCOVER before any sweep knows it.
    let phone = ClientMessage {
        mac: "fe:4b:5e:92:3d:ec".into(),
        message_type: 1,
        hostname: Some("Galaxy-S24".into()),
        vendor_class: Some("android-dhcp-14".into()),
        ..Default::default()
    };
    rec.record(&phone).await.unwrap();
    let id = sweep(&db, "fe:4b:5e:92:3d:ec", "192.168.1.61").await[0];
    db.sync_dhcp_names(None).await.unwrap();
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Galaxy-S24"));
    assert_eq!(d.os.as_deref(), Some("Android 14"));
    assert_eq!(
        db.dhcp_clients(id).await.unwrap()[0].message_type,
        "DISCOVER"
    );

    // Generated host names do not name devices.
    let id = sweep(&db, "aa:00:00:00:00:09", "192.168.1.62").await[0];
    let anon = ClientMessage {
        mac: "aa:00:00:00:00:09".into(),
        message_type: 3,
        hostname: Some("android-1a2b3c4d5e6f7a8b".into()),
        ..Default::default()
    };
    rec.record(&anon).await.unwrap();
    assert_eq!(db.get_device(id).await.unwrap().unwrap().name, None);

    // Retention forgets old clients.
    assert_eq!(
        db.prune_dhcp(Utc::now() + chrono::TimeDelta::seconds(1))
            .await
            .unwrap(),
        2
    );
}

mod servers {
    use std::{net::Ipv4Addr, sync::Arc};

    use chrono::Utc;
    use lanlord::{
        alerts::Alerter,
        db::{EventFilter, EventKind, SeenHost},
        dhcp::servers::{ServerSighting, ServerWatch},
        live::Live,
        metrics::Metrics,
        oui::Oui,
    };

    use super::db;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    fn seen(server: u8, mac: Option<&str>, client: &str, given: u8) -> ServerSighting {
        ServerSighting {
            ip: ip(server),
            mac: mac.map(Into::into),
            client_mac: client.into(),
            client_ip: Some(ip(given)),
        }
    }

    #[tokio::test]
    async fn untrusted_servers_are_flagged_once() {
        let db = db().await;
        // The rogue is a device lanlord knows.
        db.apply_sweep(
            &[SeenHost {
                mac: "50:91:e3:00:00:50".into(),
                ip: "192.168.1.50".into(),
            }],
            Utc::now(),
            3,
        )
        .await
        .unwrap();
        let alerter = Alerter::without_task(db.clone(), Arc::new(Oui::bundled()), Metrics::new());
        let mut w = ServerWatch::new(
            db.clone(),
            alerter,
            Live::new(),
            "eth0".into(),
            "192.168.1.0/24".parse().unwrap(),
        );
        let gw = Some(ip(1));
        let flagged = async || {
            db.dhcp_servers()
                .await
                .unwrap()
                .into_iter()
                .map(|s| (s.ip, s.alerted, s.clients))
                .collect::<Vec<_>>()
        };

        // The gateway is trusted while the setting is empty; another
        // server is not. A client naming the server counts too.
        w.seen_with_gateway(
            &seen(1, Some("aa:00:00:00:00:01"), "c0:00:00:00:00:01", 20),
            gw,
        )
        .await
        .unwrap();
        w.seen_with_gateway(
            &seen(50, Some("50:91:e3:00:00:50"), "c0:00:00:00:00:02", 120),
            gw,
        )
        .await
        .unwrap();
        w.seen_with_gateway(&seen(50, None, "c0:00:00:00:00:03", 121), gw)
            .await
            .unwrap();
        assert_eq!(
            flagged().await,
            [
                ("192.168.1.1".to_string(), false, 1),
                ("192.168.1.50".to_string(), true, 2)
            ]
        );
        let servers = db.dhcp_servers().await.unwrap();
        assert_eq!(servers[1].mac.as_deref(), Some("50:91:e3:00:00:50"));
        assert!(
            servers[1].device_id.is_some(),
            "matched to the device at its address"
        );

        // One event, on the rogue's device, however often it is seen.
        let events = db
            .list_events(&EventFilter {
                kind: Some(EventKind::DhcpServer),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].device_id, servers[1].device_id.unwrap());
        assert_eq!(events[0].ip.as_deref(), Some("192.168.1.50"));
        assert_eq!(
            events[0].detail.as_deref(),
            Some("gave 192.168.1.120 to c0:00:00:00:00:02")
        );

        // Once the setting lists servers, only those are trusted: the
        // gateway is judged like any other.
        let mut s = db.settings().await.unwrap();
        s.dhcp_trusted_servers = vec!["192.168.1.50".into()];
        db.save_settings(&s).await.unwrap();
        assert_eq!(s.dhcp_server_trust(ip(50), gw), Some("setting"));
        w.seen_with_gateway(&seen(1, None, "c0:00:00:00:00:04", 22), gw)
            .await
            .unwrap();
        assert!(flagged().await[0].1, "the gateway is not listed");

        // Servers outside the subnet answer through a relay: ignored.
        w.seen_with_gateway(&seen(1, None, "c0:00:00:00:00:05", 23), gw)
            .await
            .unwrap();
        w.seen_with_gateway(
            &ServerSighting {
                ip: Ipv4Addr::new(10, 9, 0, 1),
                ..seen(1, None, "c0:00:00:00:00:05", 23)
            },
            gw,
        )
        .await
        .unwrap();
        assert_eq!(db.dhcp_servers().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn without_a_gateway_or_setting_nothing_is_flagged() {
        let db = db().await;
        let alerter = Alerter::without_task(db.clone(), Arc::new(Oui::bundled()), Metrics::new());
        let mut w = ServerWatch::new(
            db.clone(),
            alerter,
            Live::new(),
            "eth0".into(),
            "192.168.1.0/24".parse().unwrap(),
        );
        w.seen_with_gateway(&seen(7, None, "c0:00:00:00:00:01", 20), None)
            .await
            .unwrap();
        let servers = db.dhcp_servers().await.unwrap();
        assert_eq!(servers.len(), 1, "still recorded");
        assert!(!servers[0].alerted);
    }
}

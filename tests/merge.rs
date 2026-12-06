//! Merging devices: a device seen again under a new (random) MAC.

use chrono::{Duration, Utc};
use lanlord::db::{Db, EventFilter, EventKind, NewDevice, ProbeFields, SeenHost};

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

fn host(mac: &str, ip: &str) -> SeenHost {
    SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    }
}

fn probe_ok(os: &str) -> Result<(String, ProbeFields), String> {
    Ok((
        "raw".into(),
        ProbeFields {
            os: Some(os.into()),
            ..Default::default()
        },
    ))
}

const OLD_MAC: &str = "02:00:00:00:00:01";
const NEW_MAC: &str = "02:00:00:00:00:02";

#[tokio::test]
async fn phone_with_a_new_mac() {
    let db = db().await;
    let t0 = Utc::now() - Duration::hours(3);
    let (t1, t2) = (t0 + Duration::hours(1), t0 + Duration::hours(2));

    // The phone as the user set it up, then gone (offline after one missed sweep).
    let phone = db
        .create_device(NewDevice {
            name: Some("Alex's phone".into()),
            name_source: Some("user".into()),
            macs: vec![OLD_MAC.into()],
            tags: vec!["family".into()],
            watched: true,
            known: true,
            comments: Some("blue case".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    db.apply_sweep(&[host(OLD_MAC, "10.0.0.10")], t0, 1)
        .await
        .unwrap();
    db.apply_sweep(&[], t1, 1).await.unwrap();
    db.record_probe_result(phone.id, "nmap", "10.0.0.10", &probe_ok("iOS 17"), t0)
        .await
        .unwrap();
    db.record_probe_result(phone.id, "snmp", "10.0.0.10", &probe_ok("snmp os"), t0)
        .await
        .unwrap();

    // Back under a private MAC: a new, unknown device.
    let out = db
        .apply_sweep(&[host(NEW_MAC, "10.0.0.11")], t2, 1)
        .await
        .unwrap();
    let new_id = out.new_device_ids[0];
    let mut changes =
        lanlord::db::DeviceChanges::from(&db.get_device(new_id).await.unwrap().unwrap());
    changes.tags = vec!["Family".into(), "wifi".into()];
    changes.comments = Some("dropped".into());
    db.update_device(new_id, changes).await.unwrap();
    db.record_probe_result(new_id, "nmap", "10.0.0.11", &probe_ok("iOS 18"), t2)
        .await
        .unwrap();
    // Something was linked to the new device (an odd case, but it must move).
    let child = db
        .create_device(NewDevice {
            name: Some("Watch".into()),
            name_source: Some("user".into()),
            connected_to_id: Some(new_id),
            connected_source: Some("user".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    let merged = db.merge_devices(phone.id, new_id).await.unwrap().unwrap();

    assert!(
        db.get_device(new_id).await.unwrap().is_none(),
        "source deleted"
    );
    assert_eq!(merged.macs, vec![OLD_MAC, NEW_MAC]);
    // The target's user fields stay.
    assert_eq!(merged.name.as_deref(), Some("Alex's phone"));
    assert_eq!(merged.name_source.as_deref(), Some("user"));
    assert_eq!(merged.comments.as_deref(), Some("blue case"));
    assert!(merged.watched && merged.known);
    // Tags are combined, without a case-insensitive duplicate.
    assert_eq!(merged.tags, vec!["family", "wifi"]);
    // Presence: online with the new IP, seen since the old device was.
    assert!(merged.online);
    assert_eq!(merged.ip.as_deref(), Some("10.0.0.11"));
    // Both addresses come along; the next sweep keeps the ones still held.
    assert_eq!(merged.ips, ["10.0.0.10", "10.0.0.11"]);
    assert_eq!(
        merged.first_seen.map(|t| t.timestamp()),
        Some(t0.timestamp())
    );
    assert_eq!(
        merged.last_seen.map(|t| t.timestamp()),
        Some(t2.timestamp())
    );
    // The newer nmap run wins; the snmp run only the target had stays.
    let probes = db.probe_results(phone.id).await.unwrap();
    let os: Vec<(String, Option<String>)> = probes
        .iter()
        .map(|p| (p.probe.clone(), p.fields.os.clone()))
        .collect();
    assert_eq!(
        os,
        vec![
            ("nmap".into(), Some("iOS 18".into())),
            ("snmp".into(), Some("snmp os".into()))
        ]
    );
    // Linked devices follow.
    let child = db.get_device(child.id).await.unwrap().unwrap();
    assert_eq!(child.connected_to_id, Some(phone.id));

    // History of both, plus the merge.
    let events = db
        .list_events(&EventFilter {
            device_id: Some(phone.id),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EventKind::Merged,
            // The new device's arrival...
            EventKind::New,
            // ...and the phone's own history (added by hand, so its first
            // sighting is `online`).
            EventKind::Offline,
            EventKind::Online,
        ]
    );
    assert_eq!(
        events[0].detail.as_deref(),
        Some(format!("device {new_id} ({NEW_MAC})").as_str())
    );
    assert_eq!(events[0].ip.as_deref(), Some("10.0.0.11"));
    assert!(
        db.list_events(&EventFilter {
            device_id: Some(new_id),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .is_empty()
    );

    // A sighting of the new MAC now lands on the merged device.
    let out = db
        .apply_sweep(&[host(NEW_MAC, "10.0.0.11")], t2 + Duration::minutes(5), 1)
        .await
        .unwrap();
    assert_eq!(out.new_devices, 0);
    let merged = db.get_device(merged.id).await.unwrap().unwrap();
    assert_eq!(merged.ips, ["10.0.0.11"]);
}

#[tokio::test]
async fn offline_devices_take_the_last_seen_ip() {
    let db = db().await;
    let t0 = Utc::now() - Duration::hours(3);
    let a = db
        .apply_sweep(&[host(OLD_MAC, "10.0.0.10")], t0, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    let b = db
        .apply_sweep(&[host(NEW_MAC, "10.0.0.11")], t0 + Duration::hours(1), 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.apply_sweep(&[], t0 + Duration::hours(2), 1)
        .await
        .unwrap();

    // The newer device merged into the older one, and the other way round.
    let m = db.merge_devices(a, b).await.unwrap().unwrap();
    assert!(!m.online);
    assert_eq!(m.ip.as_deref(), Some("10.0.0.11"));
    assert_eq!(m.first_seen.map(|t| t.timestamp()), Some(t0.timestamp()));
}

#[tokio::test]
async fn links_between_the_two_are_dropped() {
    let db = db().await;
    let switch = db
        .create_device(NewDevice {
            name: Some("Switch".into()),
            macs: vec![OLD_MAC.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    // The target is plugged into the source: after the merge it would be
    // plugged into itself.
    let other = db
        .create_device(NewDevice {
            name: Some("Switch again".into()),
            macs: vec![NEW_MAC.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let mut c = lanlord::db::DeviceChanges::from(&switch);
    c.connected_to_id = Some(other.id);
    c.connected_port = Some("3".into());
    c.connected_source = Some("user".into());
    db.update_device(switch.id, c).await.unwrap();

    let m = db
        .merge_devices(switch.id, other.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.connected_to_id, None);
    assert_eq!(m.connected_port, None);

    // A loop through a third device: target -> middle -> source. The middle
    // device moves to the target, so the target's own link must go.
    let source = db
        .create_device(NewDevice {
            name: Some("Source".into()),
            macs: vec!["02:00:00:00:00:03".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let middle = db
        .create_device(NewDevice {
            name: Some("Middle".into()),
            connected_to_id: Some(source.id),
            connected_source: Some("user".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut c = lanlord::db::DeviceChanges::from(&m);
    c.connected_to_id = Some(middle.id);
    c.connected_source = Some("user".into());
    db.update_device(m.id, c).await.unwrap();

    let m = db.merge_devices(m.id, source.id).await.unwrap().unwrap();
    assert_eq!(m.connected_to_id, None, "the loop is broken at the target");
    let middle = db.get_device(middle.id).await.unwrap().unwrap();
    assert_eq!(middle.connected_to_id, Some(m.id));
}

#[tokio::test]
async fn missing_devices() {
    let db = db().await;
    let a = db
        .create_device(NewDevice {
            macs: vec![OLD_MAC.into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(db.merge_devices(a.id, 999).await.unwrap().is_none());
    assert!(db.merge_devices(999, a.id).await.unwrap().is_none());
    assert!(db.get_device(a.id).await.unwrap().is_some());
}

fn dhcp(mac: &str, hostname: &str, vendor_class: &str) -> lanlord::dhcp::packet::ClientMessage {
    lanlord::dhcp::packet::ClientMessage {
        mac: mac.into(),
        message_type: 3,
        hostname: Some(hostname.into()),
        vendor_class: Some(vendor_class.into()),
        parameter_list: Some(vec![1, 121, 3, 6, 15, 108, 114, 119, 252]),
        option_codes: vec![53, 55, 57, 61, 50, 51, 12],
        ..Default::default()
    }
}

#[tokio::test]
async fn suggests_merging_a_phone_seen_under_a_new_mac() {
    use lanlord::merge_suggest::{Match, Signal};
    let db = db().await;
    let t0 = Utc::now() - Duration::hours(3);
    let (t1, t2) = (t0 + Duration::hours(1), t0 + Duration::hours(2));
    let old = db
        .apply_sweep(&[host(OLD_MAC, "10.0.0.10")], t0, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp(OLD_MAC, "Sams-iPhone", ""), t0)
        .await
        .unwrap();
    db.record_mdns_host(OLD_MAC, "Sams-iPhone", t0)
        .await
        .unwrap();
    // A guest's phone with the generic name, offline too.
    let guest = db
        .apply_sweep(&[host("02:00:00:00:00:99", "10.0.0.99")], t0, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp("02:00:00:00:00:99", "iPhone", ""), t0)
        .await
        .unwrap();

    // Back under a new private MAC while the old one is still online: no
    // suggestion (two devices using the name at once).
    let new = db
        .apply_sweep(
            &[host(OLD_MAC, "10.0.0.10"), host(NEW_MAC, "10.0.0.11")],
            t1,
            1,
        )
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp(NEW_MAC, "Sams-iPhone", ""), t1)
        .await
        .unwrap();
    db.record_mdns_host(NEW_MAC, "Sams-iPhone", t1)
        .await
        .unwrap();
    assert_eq!(db.merge_suggestions().await.unwrap(), []);

    // The old MAC is gone: suggested, on both names.
    db.apply_sweep(&[host(NEW_MAC, "10.0.0.11")], t2, 1)
        .await
        .unwrap();
    let got = db.merge_suggestions().await.unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].device_id, got[0].target_id), (new, old));
    assert_eq!(
        got[0].matches,
        [
            Match {
                signal: Signal::Dhcp,
                name: "Sams-iPhone".into()
            },
            Match {
                signal: Signal::Mdns,
                name: "Sams-iPhone".into()
            }
        ]
    );
    assert_ne!(got[0].target_id, guest);

    // Turned down: gone for good.
    assert!(db.dismiss_merge_suggestion(new, old).await.unwrap());
    assert!(
        db.dismiss_merge_suggestion(new, old).await.unwrap(),
        "again is fine"
    );
    assert_eq!(db.merge_suggestions().await.unwrap(), []);
    assert!(!db.dismiss_merge_suggestion(new, 9999).await.unwrap());
}

#[tokio::test]
async fn a_different_dhcp_fingerprint_is_another_device() {
    let db = db().await;
    let t0 = Utc::now() - Duration::hours(2);
    let t1 = t0 + Duration::hours(1);
    db.apply_sweep(&[host(OLD_MAC, "10.0.0.10")], t0, 1)
        .await
        .unwrap();
    db.record_dhcp(&dhcp(OLD_MAC, "kitchen-tablet", "android-dhcp-14"), t0)
        .await
        .unwrap();
    let new = db
        .apply_sweep(&[host(NEW_MAC, "10.0.0.11")], t1, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp(NEW_MAC, "kitchen-tablet", "MSFT 5.0"), t1)
        .await
        .unwrap();
    assert_eq!(db.merge_suggestions().await.unwrap(), []);

    // The same fingerprint: suggested; merging ends the suggestion.
    db.record_dhcp(&dhcp(NEW_MAC, "kitchen-tablet", "android-dhcp-14"), t1)
        .await
        .unwrap();
    let got = db.merge_suggestions().await.unwrap();
    assert_eq!(got.len(), 1);
    db.merge_devices(got[0].target_id, new).await.unwrap();
    assert_eq!(db.merge_suggestions().await.unwrap(), []);
}

const ROUTER_MAC: &str = "a0:00:00:00:00:01";

/// A phone known for days, with the rule `Sam's iPhone`, offline now.
async fn phone_with_rule(db: &Db) -> i64 {
    let t0 = Utc::now() - Duration::days(2);
    let old = db
        .apply_sweep(&[host(OLD_MAC, "10.0.0.10")], t0, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp(OLD_MAC, "Sams-iPhone", ""), t0)
        .await
        .unwrap();
    db.record_mdns_host(OLD_MAC, "Sams-iPhone.local", t0)
        .await
        .unwrap();
    assert_eq!(
        db.merge_rule_names_seen(old).await.unwrap(),
        [(lanlord::merge_suggest::Signal::Dhcp, "Sams-iPhone".into())]
    );
    assert!(
        db.set_merge_rules(old, &["Sam's iPhone".into()])
            .await
            .unwrap()
    );
    db.apply_sweep(&[host(ROUTER_MAC, "10.0.0.1")], t0 + Duration::hours(1), 1)
        .await
        .unwrap();
    old
}

/// A new device under `mac` that lanlord first saw `ago` before now and
/// that sends `hostname` with this DHCP vendor class.
async fn newcomer(db: &Db, mac: &str, ago: Duration, hostname: &str, vendor_class: &str) -> i64 {
    let at = Utc::now() - ago;
    let id = db
        .apply_sweep(
            &[host(ROUTER_MAC, "10.0.0.1"), host(mac, "10.0.0.11")],
            at,
            1,
        )
        .await
        .unwrap()
        .new_device_ids[0];
    db.record_dhcp(&dhcp(mac, hostname, vendor_class), at)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn a_merge_rule_merges_a_new_phone() {
    let db = db().await;
    let old = phone_with_rule(&db).await;
    let new = newcomer(&db, NEW_MAC, Duration::minutes(1), "Sams-iPhone", "").await;

    assert_eq!(db.apply_merge_rules(Utc::now()).await.unwrap(), 1);
    assert!(db.get_device(new).await.unwrap().is_none());
    let phone = db.get_device(old).await.unwrap().unwrap();
    assert_eq!(phone.macs, [OLD_MAC, NEW_MAC]);
    assert!(phone.online);
    let events = db
        .list_events(&EventFilter {
            device_id: Some(old),
            kind: Some(EventKind::Merged),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let detail = events[0].detail.as_deref().unwrap();
    assert!(detail.contains(NEW_MAC), "{detail}");
    assert!(
        detail.contains(
            "merged automatically by the rule \"Sam's iPhone\": it sent the DHCP host name Sams-iPhone"
        ),
        "{detail}"
    );
    // Nothing left to do.
    assert_eq!(db.apply_merge_rules(Utc::now()).await.unwrap(), 0);
}

#[tokio::test]
async fn merge_rule_guards() {
    let db = db().await;
    let old = phone_with_rule(&db).await;
    let now = Utc::now();

    // Known for a while: never merged automatically.
    let stale = newcomer(&db, NEW_MAC, Duration::minutes(30), "Sams-iPhone", "").await;
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 0);
    db.delete_device(stale).await.unwrap();

    // An Android sending the name: another device.
    let android = newcomer(
        &db,
        "02:00:00:00:00:03",
        Duration::minutes(1),
        "Sams-iPhone",
        "android-dhcp-14",
    )
    .await;
    assert_eq!(
        db.get_device(android).await.unwrap().unwrap().os.as_deref(),
        Some("Android 14")
    );
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 0);
    db.delete_device(android).await.unwrap();

    // Not a random MAC.
    let wired = newcomer(
        &db,
        "a0:00:00:00:00:44",
        Duration::minutes(1),
        "Sams-iPhone",
        "",
    )
    .await;
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 0);
    db.delete_device(wired).await.unwrap();

    // Another device has the same rule: neither is merged into.
    let other = db
        .create_device(NewDevice {
            name: Some("Sam's old iPhone".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    db.set_merge_rules(other.id, &["SAMS-IPHONE".into()])
        .await
        .unwrap();
    let shared = db.merge_rules_shared(old).await.unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].device_id, other.id);
    let new = newcomer(&db, NEW_MAC, Duration::minutes(1), "Sams-iPhone", "").await;
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 0);
    db.set_merge_rules(other.id, &[]).await.unwrap();

    // The phone is online under its old MAC: two devices use the name.
    db.apply_sweep(
        &[host(OLD_MAC, "10.0.0.10"), host(NEW_MAC, "10.0.0.11")],
        now,
        1,
    )
    .await
    .unwrap();
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 0);

    // Offline again: merged.
    db.apply_sweep(&[host(NEW_MAC, "10.0.0.11")], now, 1)
        .await
        .unwrap();
    assert_eq!(db.apply_merge_rules(now).await.unwrap(), 1);
    assert!(db.get_device(new).await.unwrap().is_none());
}

#[tokio::test]
async fn merge_rules_follow_a_manual_merge() {
    let db = db().await;
    let a = db.create_device(NewDevice::default()).await.unwrap();
    let b = db.create_device(NewDevice::default()).await.unwrap();
    db.set_merge_rules(a.id, &["Sams-iPhone".into(), "Sams-iPad".into()])
        .await
        .unwrap();
    db.set_merge_rules(b.id, &["sams iphone".into(), "Kitchen-Tablet".into()])
        .await
        .unwrap();
    db.merge_devices(a.id, b.id).await.unwrap().unwrap();
    assert_eq!(
        db.merge_rules(a.id).await.unwrap(),
        ["Sams-iPhone", "Sams-iPad", "Kitchen-Tablet"]
    );
}

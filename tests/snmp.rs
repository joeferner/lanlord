//! The SNMP probe against a fake SNMP agent on localhost, and what its
//! results do to devices (name, model, manufacturer, type).

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use chrono::Utc;
use lanlord::{
    db::{Db, DeviceChanges, SeenHost},
    device_type::DeviceType,
    live::Live,
    metrics::Metrics,
    probe::{
        Options, Probe, ProbeState, Prober, Target,
        snmp::{
            SnmpProbe,
            message::{self, Value},
        },
    },
};
use tokio::net::UdpSocket;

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

/// What the fake agent knows, by dotted OID.
type Mib = Arc<Mutex<HashMap<String, Value>>>;

struct Agent {
    port: u16,
    mib: Mib,
    /// Requests answered.
    requests: Arc<AtomicU32>,
    /// Answer requests for these OIDs with `genErr` instead.
    fail_prefix: Arc<Mutex<Option<String>>>,
}

fn dotted(oid: &[u32]) -> String {
    oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

fn s(v: &str) -> Value {
    Value::String(v.as_bytes().to_vec())
}

/// A v2c agent on 127.0.0.1 that answers GETs with community `community`
/// and ignores others, as real agents do.
async fn start_agent(community: &'static str, mib: &[(&str, Value)]) -> Agent {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let mib: Mib = Arc::new(Mutex::new(
        mib.iter()
            .map(|(o, v)| (o.to_string(), v.clone()))
            .collect(),
    ));
    let requests = Arc::new(AtomicU32::new(0));
    let fail_prefix = Arc::new(Mutex::new(None::<String>));
    let agent = Agent {
        port,
        mib: mib.clone(),
        requests: requests.clone(),
        fail_prefix: fail_prefix.clone(),
    };
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let (len, from): (usize, SocketAddr) = socket.recv_from(&mut buf).await.unwrap();
            let Ok((comm, id, oids)) = message::parse_get_request(&buf[..len]) else {
                continue;
            };
            if comm != community.as_bytes() {
                continue;
            }
            requests.fetch_add(1, Ordering::SeqCst);
            let fail = fail_prefix.lock().unwrap().clone();
            let failing = fail.is_some_and(|p| oids.iter().any(|o| dotted(o).starts_with(&p)));
            let varbinds: Vec<(Vec<u32>, Value)> = {
                let mib = mib.lock().unwrap();
                oids.iter()
                    .map(|o| {
                        let v = mib.get(&dotted(o)).cloned().unwrap_or(Value::NoSuchObject);
                        (o.clone(), v)
                    })
                    .collect()
            };
            let answer = if failing {
                message::encode_response(&comm, id, 5, &varbinds)
            } else {
                message::encode_response(&comm, id, 0, &varbinds)
            };
            socket.send_to(&answer, from).await.unwrap();
        }
    });
    agent
}

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";
const SYS_UP_TIME: &str = "1.3.6.1.2.1.1.3.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const SYS_LOCATION: &str = "1.3.6.1.2.1.1.6.0";
const HR_DEVICE_DESCR: &str = "1.3.6.1.2.1.25.3.2.1.3.1";
const PRT_CONFIG_CHANGES: &str = "1.3.6.1.2.1.43.5.1.1.1.1";
const PRT_SERIAL: &str = "1.3.6.1.2.1.43.5.1.1.17.1";

fn printer_mib() -> Vec<(&'static str, Value)> {
    vec![
        (SYS_DESCR, s("Brother NC-8300h, Firmware Ver.1.03")),
        (
            SYS_OBJECT_ID,
            Value::Oid(vec![1, 3, 6, 1, 4, 1, 2435, 2, 3, 9, 1]),
        ),
        (SYS_UP_TIME, Value::TimeTicks(123_456)),
        (SYS_NAME, s("BRN3C2AF4AABBCC")),
        (SYS_LOCATION, s("Office")),
        (PRT_CONFIG_CHANGES, Value::Counter32(2)),
        (HR_DEVICE_DESCR, s("Brother HL-L2350DW series")),
        (PRT_SERIAL, s("E78123A4N567890")),
    ]
}

fn target(id: i64) -> Target {
    Target {
        device_id: id,
        ip: Ipv4Addr::LOCALHOST,
        macs: vec![],
    }
}

fn probe(port: u16, community: &str) -> SnmpProbe {
    SnmpProbe::new(community)
        .with_port(port)
        .with_timeout(Duration::from_millis(200))
}

#[tokio::test]
async fn reads_a_printer() {
    let agent = start_agent("public", &printer_mib()).await;
    let out = probe(agent.port, "public").run(&target(1)).await.unwrap();
    let f = &out.fields;
    assert_eq!(f.model.as_deref(), Some("Brother HL-L2350DW series"));
    assert_eq!(f.manufacturer.as_deref(), Some("Brother"));
    assert_eq!(f.type_hint, Some(DeviceType::Printer));
    assert_eq!(f.hostname.as_deref(), Some("BRN3C2AF4AABBCC"));
    assert!(
        f.details
            .iter()
            .any(|d| d.label == "Serial number" && d.value == "E78123A4N567890")
    );
    assert!(
        out.raw
            .contains("SNMPv2-MIB::sysName.0 = STRING: \"BRN3C2AF4AABBCC\""),
        "{}",
        out.raw
    );
    assert_eq!(
        agent.requests.load(Ordering::SeqCst),
        2,
        "system group, then printer MIB"
    );
}

#[tokio::test]
async fn an_error_for_the_printer_mib_keeps_the_system_group() {
    let agent = start_agent("public", &printer_mib()).await;
    *agent.fail_prefix.lock().unwrap() = Some("1.3.6.1.2.1.43".into());
    let out = probe(agent.port, "public").run(&target(1)).await.unwrap();
    assert_eq!(out.fields.manufacturer.as_deref(), Some("Brother"));
    assert_eq!(out.fields.model, None);
    // Brother makes printers only: the enterprise says so anyway.
    assert_eq!(out.fields.type_hint, Some(DeviceType::Printer));
    assert!(!out.raw.contains("Printer-MIB"));
}

#[tokio::test]
async fn wrong_community_and_closed_port_are_errors() {
    let agent = start_agent("secret", &printer_mib()).await;
    let err = probe(agent.port, "public")
        .run(&target(1))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("no answer on UDP port"), "{err}");
    assert_eq!(agent.requests.load(Ordering::SeqCst), 0);
    let out = probe(agent.port, "secret").run(&target(1)).await.unwrap();
    assert_eq!(out.fields.manufacturer.as_deref(), Some("Brother"));

    // A port nothing listens on: refused at once (ICMP port unreachable).
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let started = std::time::Instant::now();
    let err = probe(port, "public")
        .run(&target(1))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("nothing listens on UDP port"), "{err}");
    assert!(started.elapsed() < Duration::from_millis(200));
}

async fn device_at_localhost(db: &Db, mac: &str) -> i64 {
    db.apply_sweep(
        &[SeenHost {
            mac: mac.into(),
            ip: "127.0.0.1".into(),
        }],
        Utc::now(),
        3,
    )
    .await
    .unwrap()
    .new_device_ids[0]
}

async fn probe_once(prober: &Prober, id: i64) {
    prober.rescan(id).unwrap();
    for _ in 0..500 {
        if prober.queue_depth() == 0 && prober.state(id) == ProbeState::Idle {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the probe did not finish");
}

#[tokio::test]
async fn names_and_describes_devices() {
    let db = db().await;
    let agent = start_agent(
        "public",
        &[
            (SYS_DESCR, s("Linux office-nas 4.4.302+ #72806 SMP x86_64")),
            (SYS_OBJECT_ID, Value::Oid(vec![1, 3, 6, 1, 4, 1, 6574, 1])),
            (SYS_NAME, s("office-nas")),
            (
                HR_DEVICE_DESCR,
                s("GenuineIntel: Intel(R) Celeron(R) CPU J4125"),
            ),
        ],
    )
    .await;
    let prober = Prober::start_with(
        db.clone(),
        vec![Arc::new(probe(agent.port, "public")) as Arc<dyn Probe>],
        Live::new(),
        Metrics::new(),
        Options {
            gap: Duration::ZERO,
            timeout: Duration::from_secs(5),
            ..Default::default()
        },
    );
    let id = device_at_localhost(&db, "aa:00:00:00:06:01").await;
    probe_once(&prober, id).await;

    let r = &db.probe_results(id).await.unwrap()[0];
    assert_eq!(r.probe, "snmp");
    assert_eq!(r.error, None, "{:?}", r.error);
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("office-nas"));
    assert_eq!(d.name_source.as_deref(), Some("snmp"));
    assert_eq!(d.manufacturer.as_deref(), Some("Synology"));
    assert_eq!(d.os.as_deref(), Some("Linux 4.4"));
    assert_eq!(d.model, None);
    assert_eq!(d.probe_type_hint, Some(DeviceType::Nas));

    // A new name follows; a generated one is not used.
    agent
        .mib
        .lock()
        .unwrap()
        .insert(SYS_NAME.into(), s("nas-2"));
    probe_once(&prober, id).await;
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("nas-2"));
    agent
        .mib
        .lock()
        .unwrap()
        .insert(SYS_NAME.into(), s("DS920-1A2B3C4D5E"));
    probe_once(&prober, id).await;
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("nas-2"));

    // A name the user set stays.
    agent
        .mib
        .lock()
        .unwrap()
        .insert(SYS_NAME.into(), s("office-nas"));
    let mut changes = DeviceChanges::from(&d);
    changes.name = Some("Backup box".into());
    changes.name_source = Some("user".into());
    db.update_device(id, changes).await.unwrap();
    probe_once(&prober, id).await;
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Backup box"));

    // A failed run keeps what the earlier one found.
    agent.mib.lock().unwrap().clear();
    let quiet = Prober::start_with(
        db.clone(),
        vec![Arc::new(probe(agent.port, "wrong")) as Arc<dyn Probe>],
        Live::new(),
        Metrics::new(),
        Options {
            gap: Duration::ZERO,
            timeout: Duration::from_secs(5),
            ..Default::default()
        },
    );
    probe_once(&quiet, id).await;
    let r = &db.probe_results(id).await.unwrap()[0];
    assert!(r.error.is_some());
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.manufacturer.as_deref(), Some("Synology"));
}

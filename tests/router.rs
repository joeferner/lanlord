//! Router integration: the Deco client against a fake Deco, and applying
//! router data (names, static IPs) to devices.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use lanlord::{
    config::{RouterConfig, RouterKind, Secret},
    db::{Db, DeviceChanges, NewDevice, SeenHost},
    router::{self, deco::crypto::Cipher},
};
use num_bigint::BigUint;
use serde_json::{Value, json};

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

// ---------------------------------------------------------------------------
// Fake Deco

/// 512-bit sign key and 1024-bit password key, like a real Deco's.
const SIGN_N: &str = "bf59ae885adba7c2a245acaad568846d8b5afa99aa93dd5deb361087dfceffcfe85901037de3e130b289095c7d8fa202ce22a69fa0e668b6e2c302c8facc4d51";
const SIGN_D: &str = "afe9297baf538a097396ec22ed2835be634393689b996e03be8da86ad14502842fbb78fb111f0b48fd96976246a296c5c69a0f739226ef6ed969e3dd377714c5";
const PWD_N: &str = "c136a28555a8f1a7fc299a4e2671d5dcc7be64f89b42f47ffdeec295b866a23e9be603fd1a9aab45686dd2a562e9c698d294e688f8bd1de13f8bf0fce0d880d2bfef8d1fddb35fd9fcb10f1fb3d6fd439b4cfee0d0da8cd742ee8508e3798bcf99c52d7b130ef86509430b719c27db864cc430ac11d7d3f489363c388d8d3723";
const PWD_D: &str = "91d4a3dc11685f65141d6e7ad7e789ac87127c716bf6a0464eaa3c31f7297801db7743c170a816e75f47acfae96a5b5c136d1187867e6f2408eb9debafe5996ca80ad4a1de3ea4f65f4989331b961c73f509b7b53b5efc413cd66e544557f2af1e77f0776a698c041db9885fe0810da019045836442c4be6d962d82d20a5c6e1";
const PASSWORD: &str = "deco-pass";
const SEQ: i64 = 766218342;

/// RSA-decrypts hex blocks (PKCS#1 v1.5) with a test private key.
fn rsa_decrypt(hex: &str, n: &str, d: &str) -> Vec<u8> {
    let n = BigUint::parse_bytes(n.as_bytes(), 16).unwrap();
    let d = BigUint::parse_bytes(d.as_bytes(), 16).unwrap();
    let block_hex = (n.bits().div_ceil(8) * 2) as usize;
    assert_eq!(hex.len() % block_hex, 0, "whole blocks");
    let mut out = Vec::new();
    for block in hex.as_bytes().chunks(block_hex) {
        let m = BigUint::parse_bytes(block, 16)
            .unwrap()
            .modpow(&d, &n)
            .to_bytes_be();
        assert_eq!(m[0], 2, "PKCS#1 v1.5 type 2");
        let sep = m.iter().skip(1).position(|b| *b == 0).unwrap() + 1;
        out.extend_from_slice(&m[sep + 1..]);
    }
    out
}

fn md5_hex(s: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Default)]
struct FakeState {
    logins: u32,
    /// Valid session token; changing it expires lanlord's session.
    stok: String,
    /// AES key and IV of the current session, from the login signature.
    cipher: Option<([u8; 16], [u8; 16])>,
    reservations_supported: bool,
    reservation_calls: u32,
    /// The client list fails with HTTP 502, as a hung Deco answers.
    client_list_broken: bool,
    /// The firmware has no unit list.
    units_missing: bool,
    /// The firmware has no traffic statistics.
    traffic_stat_missing: bool,
}

type Fake = Arc<Mutex<FakeState>>;

fn form_fields(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

/// Checks the signature of an encrypted request and returns its payload.
fn open_request(st: &mut FakeState, body: &str, is_login: bool) -> Result<Value, String> {
    let fields = form_fields(body);
    let data = fields.get("data").ok_or("no data")?;
    let sign = fields.get("sign").ok_or("no sign")?;
    let sig = String::from_utf8(rsa_decrypt(sign, SIGN_N, SIGN_D)).unwrap();
    let parts: HashMap<&str, &str> = sig.split('&').filter_map(|p| p.split_once('=')).collect();
    // With a wrong password the hash differs too; the login answers that.
    if !is_login {
        assert_eq!(parts["h"], md5_hex(&format!("admin{PASSWORD}")), "hash");
    }
    assert_eq!(
        parts["s"].parse::<i64>().unwrap(),
        SEQ + data.len() as i64,
        "seq + length of the data field"
    );
    let key: [u8; 16] = parts["k"].as_bytes().try_into().unwrap();
    let iv: [u8; 16] = parts["i"].as_bytes().try_into().unwrap();
    assert!(key.iter().chain(&iv).all(u8::is_ascii_digit));
    if is_login {
        st.cipher = Some((key, iv));
    } else if st.cipher != Some((key, iv)) {
        return Err("unknown session key".into());
    }
    let plain = Cipher::new(key, iv)
        .decrypt(data)
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&plain).map_err(|e| e.to_string())
}

fn sealed(st: &FakeState, value: Value) -> Response {
    let (key, iv) = st.cipher.unwrap();
    let data = Cipher::new(key, iv).encrypt(value.to_string().as_bytes());
    axum::Json(json!({ "data": data })).into_response()
}

async fn login_endpoint(
    State(fake): State<Fake>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    let mut st = fake.lock().unwrap();
    match q.get("form").map(String::as_str) {
        Some("keys") => axum::Json(json!({
            "error_code": 0,
            "result": {"username": "", "password": [PWD_N, "010001"]},
        }))
        .into_response(),
        Some("auth") => axum::Json(json!({
            "error_code": 0,
            "result": {"key": [SIGN_N, "010001"], "seq": SEQ},
        }))
        .into_response(),
        Some("login") => {
            let payload = open_request(&mut st, &body, true).unwrap();
            assert_eq!(payload["operation"], "login");
            let pwd = rsa_decrypt(
                payload["params"]["password"].as_str().unwrap(),
                PWD_N,
                PWD_D,
            );
            if pwd != PASSWORD.as_bytes() {
                return sealed(&st, json!({"error_code": -5002, "msg": "wrong password"}));
            }
            st.logins += 1;
            st.stok = format!("stok{}", st.logins);
            let mut res = sealed(&st, json!({"error_code": 0, "result": {"stok": st.stok}}));
            res.headers_mut().insert(
                header::SET_COOKIE,
                format!("sysauth=cookie{}; path=/cgi-bin/luci", st.logins)
                    .parse()
                    .unwrap(),
            );
            res
        }
        other => panic!("unexpected login form {other:?}"),
    }
}

async fn admin_endpoint(
    State(fake): State<Fake>,
    axum::extract::Path((stok, module)): axum::extract::Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut st = fake.lock().unwrap();
    let stok = stok.trim_start_matches(";stok=");
    let cookie = headers.get(header::COOKIE).and_then(|c| c.to_str().ok());
    if stok != st.stok || cookie != Some(&format!("sysauth=cookie{}", st.logins)) {
        // An expired session gets a plain error, as the Deco does.
        return axum::Json(json!({"error_code": -40401, "msg": "session expired"})).into_response();
    }
    let payload = match open_request(&mut st, &body, false) {
        Ok(p) => p,
        Err(_) => return StatusCode::FORBIDDEN.into_response(),
    };
    match (module.as_str(), q.get("form").map(String::as_str)) {
        ("client", Some("client_list")) => {
            if st.client_list_broken {
                return StatusCode::BAD_GATEWAY.into_response();
            }
            assert_eq!(payload["operation"], "read");
            // One unit's clients (as real units answer: same entries).
            match payload["params"]["device_mac"].as_str().unwrap() {
                "default" => {}
                "50-D4-F7-00-00-01" => {
                    return sealed(
                        &st,
                        json!({"error_code": 0, "result": {"client_list": [
                            {"mac": "AA-BB-CC-00-00-01", "ip": "192.168.68.10", "online": true},
                        ]}}),
                    );
                }
                "50-D4-F7-00-00-02" => {
                    return sealed(
                        &st,
                        json!({"error_code": 0, "result": {"client_list": [
                            {"mac": "AA-BB-CC-00-00-03", "online": true},
                        ]}}),
                    );
                }
                other => panic!("unexpected unit {other}"),
            }
            sealed(
                &st,
                json!({"error_code": 0, "result": {"client_list": [
                    {"mac": "AA-BB-CC-00-00-01", "ip": "192.168.68.10", "online": true,
                     "name": STANDARD.encode("Office printer"), "connection_type": "wired",
                     "client_type": "other", "wire_type": "wired", "down_speed": 0},
                    {"mac": "AA-BB-CC-00-00-02", "ip": "192.168.68.11", "online": false,
                     "name": STANDARD.encode("Old phone")},
                    {"mac": "AA-BB-CC-00-00-03", "ip": "UNKNOWN", "online": true, "name": "",
                     "connection_type": "band5", "client_type": "phone"},
                ]}}),
            )
        }
        ("client", Some("traffic_stat")) => {
            assert_eq!(
                payload,
                json!({"operation": "list", "params": {"device_mac": "default"}})
            );
            if st.traffic_stat_missing {
                return axum::Json(json!({"error_code": 1, "msg": "no such callback"}))
                    .into_response();
            }
            // As a 3-unit mesh answers: the online clients' MACs, no names or IPs.
            sealed(
                &st,
                json!({"error_code": 0, "result": {"client_list_speed": [
                    {"down_speed": 84, "mac": "AA-BB-CC-00-00-01", "up_speed": 52},
                    {"down_speed": 0, "mac": "AA-BB-CC-00-00-03", "up_speed": 0},
                ]}}),
            )
        }
        ("device", Some("device_list")) => {
            assert_eq!(payload, json!({"operation": "read"}));
            if st.units_missing {
                return axum::Json(json!({"error_code": 1, "msg": "no such callback"}))
                    .into_response();
            }
            sealed(
                &st,
                json!({"error_code": 0, "result": {"client_list": null, "device_list": [
                    {"mac": "50-D4-F7-00-00-01", "device_ip": "192.168.68.1", "device_model": "M9Plus",
                     "role": "master", "nickname": "Basement", "custom_nickname": STANDARD.encode("Basement"),
                     "software_ver": "1.7.1 Build 20250905 Rel. 58382", "hardware_ver": "1.0",
                     "inet_status": "online"},
                    {"mac": "50-D4-F7-00-00-02", "device_ip": "192.168.68.250", "device_model": "M9Plus",
                     "role": "slave", "nickname": "master_bedroom", "connection_type": ["band5"],
                     "software_ver": "1.7.1", "hardware_ver": "1.0", "inet_status": "online"},
                ]}}),
            )
        }
        ("client", Some("addr_reservation")) => {
            assert_eq!(payload, json!({"operation": "getlist"}));
            st.reservation_calls += 1;
            if !st.reservations_supported {
                return axum::Json(json!({"error_code": 1, "msg": "no such callback"}))
                    .into_response();
            }
            sealed(
                &st,
                json!({"error_code": 0, "result": {
                    "reservation_list": [{"mac": "AA-BB-CC-00-00-01", "ip": "192.168.68.10"}],
                    "reservation_list_max_count": 200,
                }}),
            )
        }
        other => panic!("unexpected call {other:?}"),
    }
}

async fn start_fake(reservations_supported: bool) -> (Fake, String) {
    let fake: Fake = Arc::new(Mutex::new(FakeState {
        reservations_supported,
        ..Default::default()
    }));
    let app = Router::new()
        .route("/cgi-bin/luci/{stok}/login", post(login_endpoint))
        .route("/cgi-bin/luci/{stok}/admin/{module}", post(admin_endpoint))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (fake, format!("http://{addr}"))
}

fn deco_config(url: &str, password: &str) -> RouterConfig {
    RouterConfig {
        kind: RouterKind::Deco,
        url: url.into(),
        password: Secret::new(password),
        ..Default::default()
    }
}

#[tokio::test]
async fn deco_polls_clients_and_reservations() {
    let (fake, url) = start_fake(true).await;
    let deco = router::from_config(&deco_config(&url, PASSWORD))
        .unwrap()
        .unwrap();
    assert_eq!(deco.kind(), "deco");

    let snap = deco.poll().await.unwrap();
    assert!(snap.problems.is_empty(), "{:?}", snap.problems);
    let clients = snap.clients.clone().unwrap();
    assert_eq!(clients.len(), 3);
    let printer = &clients[0];
    assert_eq!(printer.mac, "aa:bb:cc:00:00:01");
    assert_eq!(printer.ip, Some("192.168.68.10".parse().unwrap()));
    assert_eq!(printer.name.as_deref(), Some("Office printer"));
    assert!(printer.online);
    assert_eq!(printer.connection.as_deref(), Some("wired"));
    assert_eq!(printer.access_point.as_deref(), Some("50:d4:f7:00:00:01"));
    assert_eq!(
        printer.raw["name"], "Office printer",
        "decoded in the raw entry too"
    );
    assert_eq!(clients[2].connection.as_deref(), Some("5 GHz"));
    assert_eq!(clients[2].client_type.as_deref(), Some("phone"));
    assert_eq!(
        clients[2].access_point.as_deref(),
        Some("50:d4:f7:00:00:02")
    );
    assert_eq!(clients[1].access_point, None, "on no unit's list");
    let nodes = snap.nodes.clone().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].mac, "50:d4:f7:00:00:01");
    assert_eq!(nodes[0].name.as_deref(), Some("Basement"));
    assert_eq!(nodes[0].role.as_deref(), Some("main"));
    assert_eq!(nodes[0].model.as_deref(), Some("M9Plus"));
    assert!(nodes[0].online);
    assert_eq!(nodes[1].name.as_deref(), Some("master bedroom"));
    assert_eq!(nodes[1].role.as_deref(), Some("satellite"));
    assert_eq!(nodes[1].backhaul.as_deref(), Some("5 GHz"));
    assert_eq!(
        snap.reservations.as_ref().unwrap()[0].ip,
        Some("192.168.68.10".parse().unwrap())
    );
    assert!(!clients[1].online);
    assert_eq!((clients[2].ip, clients[2].name.as_deref()), (None, None));
    assert_eq!(
        snap.reserved_macs(),
        Some(vec!["aa:bb:cc:00:00:01".to_string()])
    );

    // The session is kept between polls.
    deco.poll().await.unwrap();
    assert_eq!(fake.lock().unwrap().logins, 1);

    // Expired session: one new login, and the poll still succeeds.
    fake.lock().unwrap().stok = "expired".into();
    let snap = deco.poll().await.unwrap();
    assert_eq!(snap.clients.unwrap().len(), 3);
    assert_eq!(fake.lock().unwrap().logins, 2);
}

#[tokio::test]
async fn deco_without_reservations_and_wrong_password() {
    let (fake, url) = start_fake(false).await;
    let deco = router::from_config(&deco_config(&url, PASSWORD))
        .unwrap()
        .unwrap();
    fake.lock().unwrap().units_missing = true;
    for _ in 0..2 {
        let snap = deco.poll().await.unwrap();
        let clients = snap.clients.clone().unwrap();
        assert_eq!(clients.len(), 3);
        assert!(clients.iter().all(|c| c.access_point.is_none()));
        assert_eq!(
            snap.reserved_macs(),
            None,
            "unsupported: static IPs are left alone"
        );
        assert_eq!(snap.nodes, None);
        assert!(snap.problems.is_empty(), "unsupported is not a problem");
    }
    {
        let st = fake.lock().unwrap();
        assert_eq!(st.reservation_calls, 2);
        assert_eq!(st.logins, 1, "a missing form does not cause new logins");
    }

    let wrong = router::from_config(&deco_config(&url, "nope"))
        .unwrap()
        .unwrap();
    let err = format!("{:#}", wrong.poll().await.unwrap_err());
    assert!(err.contains("wrong password"), "{err}");
}

#[tokio::test]
async fn deco_with_hanging_client_list() {
    let (fake, url) = start_fake(true).await;
    fake.lock().unwrap().client_list_broken = true;
    let deco = router::from_config(&deco_config(&url, PASSWORD))
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        // Reservations still count, and the traffic statistics say who is
        // online; the client list is reported.
        let snap = deco.poll().await.unwrap();
        assert_eq!(snap.clients, None);
        assert_eq!(
            snap.reserved_macs(),
            Some(vec!["aa:bb:cc:00:00:01".to_string()])
        );
        assert_eq!(
            snap.online_macs,
            Some(vec![
                "aa:bb:cc:00:00:01".to_string(),
                "aa:bb:cc:00:00:03".to_string()
            ])
        );
        assert_eq!(snap.problems.len(), 1, "{:?}", snap.problems);
        assert!(
            snap.problems[0].starts_with("client list")
                && snap.problems[0].contains("502")
                && snap.problems[0].contains("traffic statistics"),
            "{:?}",
            snap.problems
        );
    }
    assert_eq!(
        fake.lock().unwrap().logins,
        1,
        "a failing server is no reason to log in again"
    );

    // Only the traffic statistics: still a poll.
    fake.lock().unwrap().reservations_supported = false;
    let snap = deco.poll().await.unwrap();
    assert_eq!(
        (
            snap.reservations.clone(),
            snap.online_macs.as_ref().map(Vec::len)
        ),
        (None, Some(2))
    );

    // Only reservations: both failures are reported.
    {
        let mut st = fake.lock().unwrap();
        st.reservations_supported = true;
        st.traffic_stat_missing = true;
    }
    let snap = deco.poll().await.unwrap();
    assert_eq!(snap.online_macs, None);
    assert_eq!(snap.problems.len(), 2, "{:?}", snap.problems);
    assert!(
        snap.problems[1].starts_with("traffic statistics"),
        "{:?}",
        snap.problems
    );

    // Nothing readable: the poll fails with the client list's error.
    fake.lock().unwrap().reservations_supported = false;
    let err = format!("{:#}", deco.poll().await.unwrap_err());
    assert!(err.contains("502"), "{err}");
}

#[tokio::test]
async fn deco_reports_unreachable_router() {
    let deco = router::from_config(&deco_config("http://127.0.0.1:9", PASSWORD))
        .unwrap()
        .unwrap();
    let err = format!("{:#}", deco.poll().await.unwrap_err());
    assert!(err.contains("cannot reach the Deco"), "{err}");
}

// ---------------------------------------------------------------------------
// Applying router data

fn host(mac: &str, ip: &str) -> SeenHost {
    SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    }
}

fn names(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(m, n)| (m.to_string(), n.to_string()))
        .collect()
}

#[tokio::test]
async fn router_names_never_replace_user_names() {
    let db = db().await;
    let now = Utc::now();
    db.apply_sweep(
        &[
            host("aa:00:00:00:00:01", "10.0.0.1"),
            host("aa:00:00:00:00:02", "10.0.0.2"),
        ],
        now,
        3,
    )
    .await
    .unwrap();
    let user = db
        .create_device(NewDevice {
            name: Some("My NAS".into()),
            name_source: Some("user".into()),
            macs: vec!["aa:00:00:00:00:03".into()],
            ..Default::default()
        })
        .await
        .unwrap();

    let out = db
        .apply_router(
            &names(&[
                ("aa:00:00:00:00:01", "Printer"),
                ("aa:00:00:00:00:03", "DiskStation"),
                ("ff:ff:ff:ff:ff:ff", "Not a device"),
            ]),
            None,
            now,
        )
        .await
        .unwrap();
    assert_eq!(out.renamed, 1);
    let devices = db.list_devices().await.unwrap();
    let by_mac = |m: &str| {
        devices
            .iter()
            .find(|d| d.macs.iter().any(|x| x == m))
            .unwrap()
            .clone()
    };
    let printer = by_mac("aa:00:00:00:00:01");
    assert_eq!(printer.name.as_deref(), Some("Printer"));
    assert_eq!(printer.name_source.as_deref(), Some("router"));
    assert_eq!(by_mac("aa:00:00:00:00:02").name, None);
    assert_eq!(by_mac("aa:00:00:00:00:03").name.as_deref(), Some("My NAS"));
    assert_eq!(devices.len(), 3, "unknown MACs create no devices");

    // The router renames it: follows. Same data again: nothing to do.
    db.apply_router(&names(&[("aa:00:00:00:00:01", "Printer 2")]), None, now)
        .await
        .unwrap();
    let out = db
        .apply_router(&names(&[("aa:00:00:00:00:01", "Printer 2")]), None, now)
        .await
        .unwrap();
    assert_eq!(out.renamed, 0);
    assert_eq!(
        db.get_device(printer.id)
            .await
            .unwrap()
            .unwrap()
            .name
            .as_deref(),
        Some("Printer 2")
    );

    // The user clears their name: the router's fills in at once.
    let mut changes = DeviceChanges::from(&user);
    changes.name = None;
    changes.name_source = None;
    let cleared = db.update_device(user.id, changes).await.unwrap().unwrap();
    assert_eq!(cleared.name.as_deref(), Some("DiskStation"));
    assert_eq!(cleared.name_source.as_deref(), Some("router"));

    // Deleting a device forgets its MACs' names.
    assert!(db.delete_device(printer.id).await.unwrap());
}

#[tokio::test]
async fn static_ip_from_reservations() {
    let db = db().await;
    let now = Utc::now();
    db.apply_sweep(
        &[
            host("bb:00:00:00:00:01", "10.0.0.1"),
            host("bb:00:00:00:00:02", "10.0.0.2"),
        ],
        now,
        3,
    )
    .await
    .unwrap();
    let user_off = db
        .create_device(NewDevice {
            macs: vec!["bb:00:00:00:00:03".into()],
            static_ip: false,
            static_ip_source: Some("user".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let user_on = db
        .create_device(NewDevice {
            macs: vec!["bb:00:00:00:00:04".into()],
            static_ip: true,
            static_ip_source: Some("user".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let find = |devices: &[lanlord::db::Device], mac: &str| {
        devices
            .iter()
            .find(|d| d.macs.iter().any(|x| x == mac))
            .unwrap()
            .clone()
    };

    let reserved = vec![
        "bb:00:00:00:00:01".to_string(),
        "bb:00:00:00:00:03".to_string(),
    ];
    let out = db.apply_router(&[], Some(&reserved), now).await.unwrap();
    assert_eq!(out.static_ip_changed, 1);
    let devices = db.list_devices().await.unwrap();
    let reserved_dev = find(&devices, "bb:00:00:00:00:01");
    assert!(reserved_dev.static_ip);
    assert_eq!(reserved_dev.static_ip_source.as_deref(), Some("router"));
    assert!(!find(&devices, "bb:00:00:00:00:02").static_ip);
    assert_eq!(find(&devices, "bb:00:00:00:00:02").static_ip_source, None);
    assert!(
        !find(&devices, "bb:00:00:00:00:03").static_ip,
        "the user said no"
    );
    assert!(
        find(&devices, "bb:00:00:00:00:04").static_ip,
        "the user said yes"
    );
    assert_eq!(user_off.static_ip_source.as_deref(), Some("user"));
    assert_eq!(user_on.static_ip_source.as_deref(), Some("user"));

    // Reservations unknown (router could not list them): nothing changes.
    let out = db.apply_router(&[], None, now).await.unwrap();
    assert_eq!(out.static_ip_changed, 0);
    assert!(
        db.get_device(reserved_dev.id)
            .await
            .unwrap()
            .unwrap()
            .static_ip
    );

    // Reservation removed on the router.
    let out = db.apply_router(&[], Some(&[]), now).await.unwrap();
    assert_eq!(out.static_ip_changed, 1);
    let d = db.get_device(reserved_dev.id).await.unwrap().unwrap();
    assert!(!d.static_ip);
    assert_eq!(d.static_ip_source, None);
}

#[tokio::test]
async fn router_details_per_device() {
    let db = db().await;
    let now = Utc::now();
    let out = db
        .apply_sweep(
            &[
                host("aa:bb:cc:00:00:01", "192.168.68.10"),
                host("aa:bb:cc:00:00:03", "192.168.68.12"),
                host("50:d4:f7:00:00:01", "192.168.68.1"),
            ],
            now,
            3,
        )
        .await
        .unwrap();
    let (printer, phone, unit) = (
        out.new_device_ids[0],
        out.new_device_ids[1],
        out.new_device_ids[2],
    );
    let (_, url) = start_fake(true).await;
    let deco = router::from_config(&deco_config(&url, PASSWORD))
        .unwrap()
        .unwrap();
    let snap = deco.poll().await.unwrap();
    db.record_router_details(&snap, now).await.unwrap();
    // Units are named after their Deco name, unless the user named them.
    db.apply_router(&snap.names("Deco"), None, now)
        .await
        .unwrap();
    let d = db.get_device(unit).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Deco Basement"));
    assert_eq!(d.name_source.as_deref(), Some("router"));

    let d = db.router_details(printer).await.unwrap();
    let c = d.client.unwrap();
    assert_eq!(c.name.as_deref(), Some("Office printer"));
    assert!(c.online);
    assert_eq!(c.connection.as_deref(), Some("wired"));
    assert_eq!(c.access_point.as_deref(), Some("50:d4:f7:00:00:01"));
    assert_eq!(c.access_point_name.as_deref(), Some("Basement"));
    assert_eq!(c.access_point_device_id, Some(unit));
    assert_eq!(c.reserved_ip.as_deref(), Some("192.168.68.10"));
    let raw: Value = serde_json::from_str(c.raw.as_deref().unwrap()).unwrap();
    assert_eq!(raw["client_type"], "other");
    assert!(d.node.is_none());

    // The unit's own page: its details and how many clients it serves.
    let n = db.router_details(unit).await.unwrap().node.unwrap();
    assert_eq!(n.name.as_deref(), Some("Basement"));
    assert_eq!(n.role.as_deref(), Some("main"));
    assert_eq!(
        n.firmware.as_deref(),
        Some("1.7.1 Build 20250905 Rel. 58382")
    );
    assert_eq!(n.clients, 1);

    // Gone from the next client list: offline, details kept; reservation
    // dropped.
    let mut next = snap.clone();
    next.clients
        .as_mut()
        .unwrap()
        .retain(|c| c.mac != "aa:bb:cc:00:00:01");
    next.reservations = Some(vec![]);
    let later = now + chrono::TimeDelta::minutes(5);
    db.record_router_details(&next, later).await.unwrap();
    let c = db.router_details(printer).await.unwrap().client.unwrap();
    assert!(!c.online);
    assert_eq!(c.name.as_deref(), Some("Office printer"));
    assert_eq!(c.reserved_ip, None);
    assert_eq!(c.seen_at.map(|t| t.timestamp()), Some(now.timestamp()));
    assert!(
        db.router_details(phone)
            .await
            .unwrap()
            .client
            .unwrap()
            .online
    );
    // Parts the router could not read leave what is stored alone.
    db.record_router_details(&Default::default(), later)
        .await
        .unwrap();
    assert!(
        db.router_details(phone)
            .await
            .unwrap()
            .client
            .unwrap()
            .online
    );
}

#[tokio::test]
async fn wifi_links_from_the_router() {
    let db = db().await;
    let now = Utc::now();
    let dev = |mac: &str| NewDevice {
        macs: vec![mac.into()],
        ..Default::default()
    };
    let deco_a = db.create_device(dev("50:d4:f7:00:00:01")).await.unwrap();
    let deco_b = db.create_device(dev("50:d4:f7:00:00:02")).await.unwrap();
    let phone = db.create_device(dev("aa:00:00:00:00:01")).await.unwrap();
    let nas = db.create_device(dev("aa:00:00:00:00:02")).await.unwrap();
    let laptop = db.create_device(dev("aa:00:00:00:00:03")).await.unwrap();
    let pinned = db
        .create_device(NewDevice {
            connected_to_id: Some(deco_b.id),
            connected_port: Some("2".into()),
            connected_source: Some("user".into()),
            ..dev("aa:00:00:00:00:04")
        })
        .await
        .unwrap();
    let wifi = |ap: &str| Some(ap.to_string());
    let link = |id: i64| {
        let db = db.clone();
        async move {
            let d = db.get_device(id).await.unwrap().unwrap();
            (d.connected_to_id, d.connected_port, d.connected_source)
        }
    };

    let links = vec![
        ("aa:00:00:00:00:01".to_string(), wifi("50:d4:f7:00:00:01")),
        ("aa:00:00:00:00:02".to_string(), None),
        ("aa:00:00:00:00:03".to_string(), wifi("50:d4:f7:00:00:02")),
        ("aa:00:00:00:00:04".to_string(), wifi("50:d4:f7:00:00:01")),
        // An access point that is no device yet, and an unknown client.
        ("aa:00:00:00:00:05".to_string(), wifi("50:d4:f7:00:00:09")),
        ("ff:ff:ff:ff:ff:ff".to_string(), wifi("50:d4:f7:00:00:01")),
    ];
    assert_eq!(db.apply_router_links(&links, now).await.unwrap(), 2);
    assert_eq!(
        link(phone.id).await,
        (Some(deco_a.id), None, Some("router".into()))
    );
    assert_eq!(link(nas.id).await, (None, None, None), "wired: left alone");
    assert_eq!(
        link(laptop.id).await,
        (Some(deco_b.id), None, Some("router".into()))
    );
    assert_eq!(
        link(pinned.id).await,
        (Some(deco_b.id), Some("2".into()), Some("user".into())),
        "set by the user"
    );

    // Same report: nothing to write.
    assert_eq!(db.apply_router_links(&links, now).await.unwrap(), 0);

    // The phone roams, the laptop is plugged in, the rest are offline (not listed).
    let links = vec![
        ("aa:00:00:00:00:01".to_string(), wifi("50:d4:f7:00:00:02")),
        ("aa:00:00:00:00:03".to_string(), None),
    ];
    assert_eq!(db.apply_router_links(&links, now).await.unwrap(), 2);
    assert_eq!(link(phone.id).await.0, Some(deco_b.id));
    assert_eq!(
        link(laptop.id).await,
        (None, None, None),
        "router-set link cleared"
    );
    assert_eq!(db.apply_router_links(&[], now).await.unwrap(), 0);
    assert_eq!(
        link(phone.id).await.0,
        Some(deco_b.id),
        "offline keeps its link"
    );

    // Retention never forgets a device others are connected to, and
    // deleting one is the API's to refuse; the database names the children.
    let children = db.connected_device_names(deco_b.id).await.unwrap();
    assert_eq!(children.len(), 2);
}

#[tokio::test]
async fn online_macs_use_stored_addresses() {
    let db = db().await;
    let t0 = Utc::now();
    db.apply_sweep(
        &[
            host("aa:bb:cc:00:00:01", "192.168.68.10"),
            host("aa:bb:cc:00:00:03", "192.168.68.12"),
        ],
        t0,
        3,
    )
    .await
    .unwrap();
    // Added by hand without an address: nothing to count it at.
    db.create_device(NewDevice {
        macs: vec!["aa:bb:cc:00:00:04".into()],
        ..Default::default()
    })
    .await
    .unwrap();

    let macs = [
        "aa:bb:cc:00:00:03",
        "aa:bb:cc:00:00:04",
        "aa:bb:cc:00:00:99", // no device
    ]
    .map(String::from);
    assert_eq!(
        db.stored_ips(&macs).await.unwrap(),
        vec![("aa:bb:cc:00:00:03".to_string(), "192.168.68.12".to_string())]
    );
    assert!(db.stored_ips(&[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn router_names_of_other_devices_are_not_used() {
    let db = db().await;
    let now = Utc::now();
    let (laptop, amazon, dock, roku, tv) = (
        "34:2e:b7:00:00:01",
        "58:a8:e8:00:00:02",
        "9c:eb:e8:00:00:03",
        "d8:31:34:00:00:04",
        "c0:d2:f3:00:00:05",
    );
    db.apply_sweep(
        &[
            host(laptop, "10.0.0.1"),
            host(amazon, "10.0.0.2"),
            host(dock, "10.0.0.3"),
            host(roku, "10.0.0.4"),
            host(tv, "10.0.0.5"),
        ],
        now,
        3,
    )
    .await
    .unwrap();
    // The laptop and the Roku send their host names.
    let mut rec = lanlord::dhcp::Recorder::new(db.clone(), lanlord::live::Live::new());
    for (mac, hostname) in [(laptop, "fernejo-laptop"), (roku, "YJ000S468892")] {
        rec.record(&lanlord::dhcp::packet::ClientMessage {
            mac: mac.into(),
            message_type: 3,
            hostname: Some(hostname.into()),
            ..Default::default()
        })
        .await
        .unwrap();
    }
    let name_of = async |mac: &str| {
        let id = db.device_for_mac(mac).await.unwrap().unwrap();
        let d = db.get_device(id).await.unwrap().unwrap();
        (d.name, d.name_source)
    };

    // A first poll, before the dock and the Roku sent anything: the router
    // gives the Amazon device and the TV names of their own.
    db.apply_router(&names(&[(amazon, "Echo"), (tv, "Mia's TV")]), None, now)
        .await
        .unwrap();
    assert_eq!(name_of(amazon).await.0.as_deref(), Some("Echo"));

    // The Deco gives the laptop's name to clients that sent none, and the
    // Roku's to the TV that took its address.
    db.apply_router(
        &names(&[
            (laptop, "fernejo-laptop"),
            (amazon, "fernejo-laptop"),
            (dock, "FERNEJO-LAPTOP"),
            (tv, "YJ000S468892"),
        ]),
        None,
        now,
    )
    .await
    .unwrap();
    let router = Some("router".to_string());
    assert_eq!(
        name_of(laptop).await,
        (Some("fernejo-laptop".into()), router)
    );
    assert_eq!(
        name_of(amazon).await,
        (None, None),
        "its own router name is gone too"
    );
    assert_eq!(name_of(dock).await, (None, None));
    assert_eq!(name_of(tv).await, (None, None));
    assert_eq!(
        name_of(roku).await,
        (None, None),
        "a serial number names nothing"
    );

    // Once the dock is merged into the laptop, the name is its own.
    let (l, d) = (
        db.device_for_mac(laptop).await.unwrap().unwrap(),
        db.device_for_mac(dock).await.unwrap().unwrap(),
    );
    db.merge_devices(l, d).await.unwrap();
    let unreliable = db
        .apply_router(&names(&[(dock, "fernejo-laptop")]), None, now)
        .await
        .unwrap();
    assert_eq!(unreliable.renamed, 0);
    assert_eq!(name_of(dock).await.0.as_deref(), Some("fernejo-laptop"));
}

/// A client list in which `online` MACs are connected and `offline` ones
/// are listed but not.
fn clients(online: &[&str], offline: &[&str]) -> router::RouterSnapshot {
    let client = |mac: &&str, online: bool| router::RouterClient {
        mac: mac.to_string(),
        online,
        ..Default::default()
    };
    router::RouterSnapshot {
        clients: Some(
            online
                .iter()
                .map(|m| client(m, true))
                .chain(offline.iter().map(|m| client(m, false)))
                .collect(),
        ),
        ..Default::default()
    }
}

/// The router's "online" flag can stay on after a client left (lanlord
/// #75): it is stale once neither the device was heard directly nor the
/// flag turned on since the cutoff.
#[tokio::test]
async fn router_online_flag_goes_stale() {
    use std::collections::HashSet;

    use chrono::Duration;

    let db = db().await;
    let (a, b, c) = (
        "aa:bb:cc:00:00:01",
        "aa:bb:cc:00:00:02",
        "aa:bb:cc:00:00:03",
    );
    let macs = [a, b, c, "aa:bb:cc:00:00:99"].map(String::from);
    let set = |m: &[&str]| m.iter().map(|m| m.to_string()).collect::<HashSet<_>>();
    let t0 = Utc::now() - Duration::hours(10);
    let at = |minutes: i64| t0 + Duration::minutes(minutes);

    // A and B answer a sweep; the router lists both online.
    db.apply_sweep(&[host(a, "192.168.68.10"), host(b, "192.168.68.11")], t0, 3)
        .await
        .unwrap();
    db.record_router_details(&clients(&[a, b], &[]), t0)
        .await
        .unwrap();
    assert!(db.stale_router_macs(&macs, t0).await.unwrap().is_empty());
    assert_eq!(
        db.stale_router_macs(&macs, at(60)).await.unwrap(),
        set(&[a, b])
    );

    // The router keeps saying so, and its word alone does not refresh them.
    db.apply_sweep_with_router(
        &[host(a, "192.168.68.10"), host(b, "192.168.68.11")],
        &set(&[a, b]),
        at(30),
        3,
    )
    .await
    .unwrap();
    db.record_router_details(&clients(&[a, b], &[]), at(30))
        .await
        .unwrap();
    assert_eq!(
        db.stale_router_macs(&macs, at(60)).await.unwrap(),
        set(&[a, b])
    );

    // A is heard directly (a passive sighting).
    db.apply_sighting(a, Some("192.168.68.10"), at(70), false, "arp")
        .await
        .unwrap();
    assert_eq!(
        db.stale_router_macs(&macs, at(60)).await.unwrap(),
        set(&[b])
    );

    // B drops off the router's list and comes back: turning on is news.
    db.record_router_details(&clients(&[a], &[b]), at(80))
        .await
        .unwrap();
    db.record_router_details(&clients(&[a, b], &[]), at(90))
        .await
        .unwrap();
    assert_eq!(
        db.stale_router_macs(&macs, at(85)).await.unwrap(),
        set(&[a]),
        "B's flag turned on at 90"
    );
    assert_eq!(
        db.stale_router_macs(&macs, at(95)).await.unwrap(),
        set(&[a, b])
    );

    // C is known only from the router: fresh while its flag is new.
    db.apply_sweep_with_router(&[host(c, "192.168.68.12")], &set(&[c]), at(100), 3)
        .await
        .unwrap();
    assert!(
        db.stale_router_macs(&[c.to_string()], at(200))
            .await
            .unwrap()
            .is_empty(),
        "never stored as online: nothing to be stale"
    );
    db.record_router_details(&clients(&[a, b, c], &[]), at(100))
        .await
        .unwrap();
    assert!(
        db.stale_router_macs(&[c.to_string()], at(100))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        db.stale_router_macs(&[c.to_string()], at(101))
            .await
            .unwrap(),
        set(&[c])
    );

    // A router that lists no clients at all changes nothing.
    db.record_router_details(&Default::default(), at(110))
        .await
        .unwrap();
    assert_eq!(
        db.stale_router_macs(&macs, at(200)).await.unwrap(),
        set(&[a, b, c])
    );
}

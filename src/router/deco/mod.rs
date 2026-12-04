//! TP-Link Deco (router mode) through its unofficial local web API, the one
//! the Deco's web UI uses. Ported from the Python `tplinkrouterc6u` and
//! `tplink-deco-api` libraries.
//!
//! Every call is `POST {url}/cgi-bin/luci/;stok=<token>/<path>?form=<form>`.
//! Login:
//! 1. `login?form=keys` and `login?form=auth` (plain JSON) hand out the RSA
//!    keys and a sequence number.
//! 2. `login?form=login` with the RSA-encrypted password returns the session
//!    token (`stok`) and a `sysauth` cookie.
//!
//! Then each call sends `sign=<hex>&data=<base64>` (see [`crypto`]) and gets
//! `{"data": "<base64>"}` back, which decrypts to
//! `{"error_code": 0, "result": ...}`.
//!
//! The Deco allows one web session at a time, so a login here logs out a
//! browser that is on the Deco's web page (the app is not affected). lanlord
//! keeps its session and only logs in again when the session has expired.

pub mod crypto;

use std::{collections::HashMap, net::Ipv4Addr, time::Duration};

use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use self::crypto::{Cipher, RsaKey, login_hash};
use super::{Reservation, RouterClient, RouterIntegration, RouterNode, RouterSnapshot};
use crate::{config::RouterConfig, mac};

const TIMEOUT: Duration = Duration::from_secs(20);
/// The client list is slow on some units: it collects from every Deco.
const CLIENT_LIST_TIMEOUT: Duration = Duration::from_secs(40);
/// The traffic statistics: the fallback for presence when the client list hangs.
const TRAFFIC_STAT_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-unit client lists only say which unit a client is on: given less time.
const UNIT_CLIENTS_TIMEOUT: Duration = Duration::from_secs(10);

/// A Deco mesh, reached through its main unit.
pub struct Deco {
    base: String,
    username: String,
    password: String,
    http: reqwest::Client,
    session: Mutex<Option<Session>>,
}

/// A logged-in session.
struct Session {
    stok: String,
    sysauth: Option<String>,
    cipher: Cipher,
    sign_key: RsaKey,
    seq: i64,
    hash: String,
}

/// A call the router answered with an error code.
#[derive(Debug, thiserror::Error)]
#[error("the router answered error {code}{}", msg.as_deref().map(|m| format!(": {m}")).unwrap_or_default())]
pub struct ApiError {
    pub code: i64,
    pub msg: Option<String>,
}

/// The Deco did not answer, or its web server failed (timeout, HTTP 5xx). A new
/// login does not help with that, and would log out a browser on the Deco's
/// web page.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unreachable(String);

/// Whether logging in again might fix a failed call: the session expired or
/// another login replaced it.
fn session_problem(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<Unreachable>().is_some() {
        return false;
    }
    // 1: "no such callback", the firmware lacks the form.
    !matches!(
        err.downcast_ref::<ApiError>(),
        Some(ApiError { code: 1, .. })
    )
}

impl Deco {
    pub fn new(cfg: &RouterConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .danger_accept_invalid_certs(!cfg.tls_verify)
            // A redirect would turn the POST into a GET; report it instead.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("cannot create the HTTP client")?;
        Ok(Self {
            base: cfg.base_url(),
            username: cfg.username.clone(),
            password: cfg.password.expose().to_string(),
            http,
            session: Mutex::new(None),
        })
    }

    async fn post(
        &self,
        url: &str,
        cookie: Option<&str>,
        body: String,
        timeout: Duration,
    ) -> anyhow::Result<reqwest::Response> {
        let mut req = self
            .http
            .post(url)
            .timeout(timeout)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(c) = cookie {
            req = req.header(reqwest::header::COOKIE, format!("sysauth={c}"));
        }
        let res = req.send().await.map_err(|e| {
            // reqwest's own message repeats the URL and every layer; the
            // innermost cause says what went wrong.
            let mut cause: &dyn std::error::Error = &e;
            while let Some(next) = cause.source() {
                cause = next;
            }
            let what = if e.is_timeout() {
                format!("no answer within {} s", timeout.as_secs())
            } else {
                cause.to_string()
            };
            Unreachable(format!("cannot reach the Deco at {}: {what}", self.base))
        })?;
        let status = res.status();
        if status.is_redirection() {
            let to = res
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .unwrap_or("?");
            bail!("the Deco redirects to {to}; set router.url to that address");
        }
        if status.is_server_error() {
            return Err(Unreachable(format!("the Deco answered HTTP {status}")).into());
        }
        if !status.is_success() {
            bail!("the Deco answered HTTP {status}");
        }
        Ok(res)
    }

    /// Plain JSON call before login; returns `result`.
    async fn plain(&self, form: &str) -> anyhow::Result<Value> {
        let url = format!(
            "{}/cgi-bin/luci/;stok=/login?form={form}&operation=read",
            self.base
        );
        let body = json!({"operation": "read"}).to_string();
        let res = self.post(&url, None, body, TIMEOUT).await?;
        let value = json_body(res)
            .await
            .with_context(|| format!("the Deco's answer to login?form={form} is not JSON"))?;
        result(value)
    }

    async fn login(&self) -> anyhow::Result<Session> {
        let keys = self.plain("keys").await?;
        let auth = self.plain("auth").await?;
        let key_pair = |v: &Value, field: &str| -> anyhow::Result<RsaKey> {
            let pair = v[field]
                .as_array()
                .filter(|a| a.len() >= 2)
                .ok_or_else(|| anyhow!("the Deco sent no {field} key"))?;
            RsaKey::from_hex(
                pair[0].as_str().unwrap_or_default(),
                pair[1].as_str().unwrap_or_default(),
            )
        };
        let pwd_key = key_pair(&keys, "password")?;
        let sign_key = key_pair(&auth, "key")?;
        let seq = match &auth["seq"] {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.parse().ok(),
            _ => None,
        }
        .ok_or_else(|| anyhow!("the Deco sent no sequence number"))?;

        let mut session = Session {
            stok: String::new(),
            sysauth: None,
            cipher: Cipher::random(),
            sign_key,
            seq,
            hash: login_hash(&self.username, &self.password),
        };
        let payload = json!({
            "operation": "login",
            "params": {"password": pwd_key.encrypt(self.password.as_bytes())},
        });
        let url = format!("{}/cgi-bin/luci/;stok=/login?form=login", self.base);
        let res = self
            .post(&url, None, envelope(&session, &payload), TIMEOUT)
            .await?;
        let sysauth = res
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                let v = v.trim_start().strip_prefix("sysauth=")?;
                Some(v.split(';').next().unwrap_or_default().to_string())
            });
        let value = json_body(res)
            .await
            .context("the Deco's login answer is not JSON")?;
        let result = decode(&session, value).map_err(|e| match e.downcast::<ApiError>() {
            Ok(api) => anyhow!("Deco login failed (wrong password?): {api}"),
            Err(e) => e.context("Deco login failed"),
        })?;
        session.stok = result["stok"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Deco login failed: no session token in the answer"))?
            .to_string();
        session.sysauth = sysauth;
        tracing::info!("logged in to the Deco at {}", self.base);
        Ok(session)
    }

    async fn call_with(
        &self,
        session: &Session,
        path: &str,
        payload: &Value,
        timeout: Duration,
    ) -> anyhow::Result<Value> {
        let url = format!("{}/cgi-bin/luci/;stok={}/{path}", self.base, session.stok);
        let res = self
            .post(
                &url,
                session.sysauth.as_deref(),
                envelope(session, payload),
                timeout,
            )
            .await?;
        let value = json_body(res)
            .await
            .with_context(|| format!("the Deco's answer to {path} is not JSON"))?;
        decode(session, value)
    }

    /// Calls `path` with the current session, logging in first if there is
    /// none. If the session has expired (or another login replaced it), logs
    /// in again and retries once.
    async fn call(&self, path: &str, payload: &Value, timeout: Duration) -> anyhow::Result<Value> {
        let mut guard = self.session.lock().await;
        if guard.is_none() {
            *guard = Some(self.login().await?);
        }
        let session = guard.as_ref().expect("logged in");
        match self.call_with(session, path, payload, timeout).await {
            Ok(v) => Ok(v),
            Err(err) if session_problem(&err) => {
                tracing::debug!("Deco call {path} failed, logging in again: {err:#}");
                *guard = None;
                let session = self.login().await?;
                let v = self.call_with(&session, path, payload, timeout).await;
                *guard = Some(session);
                v
            }
            Err(err) => Err(err),
        }
    }

    /// Calls `path` (e.g. `admin/client?form=client_list`) with `payload`
    /// and returns the decrypted `result`, for looking at what a form
    /// answers (see `examples/deco_call.rs`). Use it only for forms that read.
    pub async fn read_raw(&self, path: &str, payload: &Value) -> anyhow::Result<Value> {
        self.call(path, payload, CLIENT_LIST_TIMEOUT).await
    }

    async fn clients(&self) -> anyhow::Result<Vec<RouterClient>> {
        let result = self
            .call(
                "admin/client?form=client_list",
                &json!({"operation": "read", "params": {"device_mac": "default"}}),
                CLIENT_LIST_TIMEOUT,
            )
            .await?;
        let list = result["client_list"]
            .as_array()
            .ok_or_else(|| anyhow!("the Deco's client list is missing"))?;
        Ok(parse_each("client", list, parse_client))
    }

    /// The MACs of the online clients, from the traffic statistics. On some
    /// meshes the client list hangs (and fails with HTTP 502 after a minute)
    /// while this answers quickly; it has no names or addresses.
    async fn online_macs(&self) -> anyhow::Result<Vec<String>> {
        let result = self
            .call(
                "admin/client?form=traffic_stat",
                &json!({"operation": "list", "params": {"device_mac": "default"}}),
                TRAFFIC_STAT_TIMEOUT,
            )
            .await?;
        parse_traffic_stat(&result)
    }

    /// The mesh units; `None` if the firmware does not list them.
    async fn units(&self) -> anyhow::Result<Option<Vec<RouterNode>>> {
        let result = match self
            .call(
                "admin/device?form=device_list",
                &json!({"operation": "read"}),
                TIMEOUT,
            )
            .await
        {
            Ok(r) => r,
            Err(err) if is_unsupported(&err) => {
                tracing::debug!("this Deco does not list its units: {err:#}");
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let list = result["device_list"]
            .as_array()
            .ok_or_else(|| anyhow!("the Deco's unit list is missing"))?;
        Ok(Some(parse_each("unit", list, parse_unit)))
    }

    /// Which unit each client is connected to (client MAC -> unit MAC), from
    /// the client list of each unit. Stops at the first unit that fails.
    async fn unit_clients(&self, units: &[RouterNode]) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for unit in units {
            let dashed = unit.mac.replace(':', "-").to_ascii_uppercase();
            let result = self
                .call(
                    "admin/client?form=client_list",
                    &json!({"operation": "read", "params": {"device_mac": dashed}}),
                    UNIT_CLIENTS_TIMEOUT,
                )
                .await;
            match result {
                Ok(r) => {
                    for c in r["client_list"].as_array().into_iter().flatten() {
                        if let Some(mac) = c["mac"].as_str().and_then(mac::normalize) {
                            out.insert(mac, unit.mac.clone());
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!("Deco: clients of unit {} unreadable: {err:#}", unit.mac);
                    break;
                }
            }
        }
        out
    }

    /// `None` if the firmware has no reservations in its local API.
    async fn reservations(&self) -> anyhow::Result<Option<Vec<Reservation>>> {
        let result = match self
            .call(
                "admin/client?form=addr_reservation",
                &json!({"operation": "getlist"}),
                TIMEOUT,
            )
            .await
        {
            Ok(r) => r,
            Err(err) if is_unsupported(&err) => {
                tracing::debug!("this Deco does not list address reservations: {err:#}");
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        let list = result["reservation_list"]
            .as_array()
            .ok_or_else(|| anyhow!("the Deco's reservation list is missing"))?;
        Ok(Some(parse_each("reservation", list, |r| {
            Some(Reservation {
                mac: mac::normalize(r["mac"].as_str()?)?,
                ip: r["ip"].as_str().and_then(|s| s.parse().ok()),
            })
        })))
    }
}

impl RouterIntegration for Deco {
    fn kind(&self) -> &'static str {
        "deco"
    }

    fn poll(&self) -> BoxFuture<'_, anyhow::Result<RouterSnapshot>> {
        Box::pin(async move {
            // Reservations first: they answer quickly, and some units hang on
            // the client list. Either part is used on its own.
            let mut problems = Vec::new();
            let reserved = self.reservations().await;
            let (mut clients, online_macs) = match self.clients().await {
                Ok(c) => (Some(c), None),
                Err(e) => {
                    // Presence from the traffic statistics instead.
                    let online = self.online_macs().await;
                    match online {
                        Ok(macs) => {
                            problems.push(format!(
                                "client list: {e:#} (online clients taken from the traffic statistics)"
                            ));
                            (None, Some(macs))
                        }
                        Err(t) if matches!(reserved, Ok(Some(_))) => {
                            problems.push(format!("client list: {e:#}"));
                            problems.push(format!("traffic statistics: {t:#}"));
                            (None, None)
                        }
                        // Nothing could be read; the client list error says the most.
                        Err(t) => {
                            tracing::debug!("Deco traffic statistics failed too: {t:#}");
                            if let Err(r) = reserved {
                                tracing::debug!("Deco reservations failed too: {r:#}");
                            }
                            return Err(e);
                        }
                    }
                }
            };
            let reservations = reserved.unwrap_or_else(|e| {
                problems.push(format!("reservations: {e:#}"));
                None
            });
            // The units, and which one each client is on (only worth asking
            // when the client list answers: the per-unit lists are the same
            // call).
            let nodes = match self.units().await {
                Ok(units) => units,
                Err(e) => {
                    problems.push(format!("units: {e:#}"));
                    None
                }
            };
            if let (Some(clients), Some(units)) = (clients.as_mut(), nodes.as_deref()) {
                let on_unit = self.unit_clients(units).await;
                for c in clients {
                    c.access_point = on_unit.get(&c.mac).cloned();
                }
            }
            Ok(RouterSnapshot {
                clients,
                reservations,
                nodes,
                online_macs,
                problems,
            })
        })
    }
}

async fn json_body(res: reqwest::Response) -> anyhow::Result<Value> {
    let bytes = res.bytes().await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// The request body: `sign=<hex>&data=<base64, URL-encoded>`.
fn envelope(session: &Session, payload: &Value) -> String {
    let data = session.cipher.encrypt(payload.to_string().as_bytes());
    let sign = session
        .cipher
        .sign(&session.sign_key, &session.hash, session.seq, &data);
    let data: String = url::form_urlencoded::byte_serialize(data.as_bytes()).collect();
    format!("sign={sign}&data={data}")
}

/// Decrypts an answer (`{"data": "<base64>"}`; some calls answer in plain
/// JSON) and returns its `result`.
fn decode(session: &Session, value: Value) -> anyhow::Result<Value> {
    match value.get("data").and_then(Value::as_str) {
        Some(data) => {
            let plain = session.cipher.decrypt(data)?;
            let inner: Value = serde_json::from_slice(&plain)
                .context("the Deco's decrypted answer is not JSON")?;
            result(inner)
        }
        None => result(value),
    }
}

/// `result` of `{"error_code": 0, "result": ...}`, or the error.
fn result(mut value: Value) -> anyhow::Result<Value> {
    let code = match &value["error_code"] {
        Value::Number(n) => n.as_i64().unwrap_or(-1),
        Value::String(s) => s.parse().unwrap_or(-1),
        Value::Null => bail!("unexpected answer from the Deco (no error_code)"),
        _ => -1,
    };
    if code != 0 {
        return Err(ApiError {
            code,
            msg: value["msg"].as_str().map(str::to_string),
        }
        .into());
    }
    Ok(value["result"].take())
}

/// Parses each entry of a list. An entry `parse` rejects (no usable MAC) is
/// logged and skipped; the others still count.
fn parse_each<T>(what: &str, list: &[Value], parse: impl Fn(&Value) -> Option<T>) -> Vec<T> {
    list.iter()
        .filter_map(|v| {
            let parsed = parse(v);
            if parsed.is_none() {
                tracing::debug!("Deco: skipped a {what} without a usable MAC: {v}");
            }
            parsed
        })
        .collect()
}

fn parse_client(v: &Value) -> Option<RouterClient> {
    let mac = mac::normalize(v["mac"].as_str()?)?;
    let ip = v["ip"]
        .as_str()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_unspecified());
    let name = v["name"]
        .as_str()
        .map(decode_name)
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty() && mac::normalize(n).as_deref() != Some(mac.as_str()));
    let online = truthy(&v["online"]);
    let mut raw = v.clone();
    if let Some(n) = v["name"].as_str() {
        raw["name"] = Value::String(decode_name(n));
    }
    Some(RouterClient {
        mac,
        ip,
        name,
        online,
        connection: v["connection_type"].as_str().and_then(connection),
        client_type: text(&v["client_type"]),
        access_point: None,
        raw,
    })
}

fn parse_unit(v: &Value) -> Option<RouterNode> {
    let mac = mac::normalize(v["mac"].as_str()?)?;
    // `custom_nickname` (base64) is what the app shows once a unit is
    // renamed; `nickname` is its room preset, e.g. `master_bedroom`.
    let name = v["custom_nickname"]
        .as_str()
        .map(decode_name)
        .and_then(|n| text(&Value::String(n)))
        .or_else(|| text(&v["nickname"]).map(|n| n.replace('_', " ")));
    let mut raw = v.clone();
    if let Some(n) = v["custom_nickname"].as_str() {
        raw["custom_nickname"] = Value::String(decode_name(n));
    }
    Some(RouterNode {
        mac,
        name,
        model: text(&v["device_model"]),
        role: v["role"].as_str().map(|r| match r {
            "master" => "main".to_string(),
            "slave" => "satellite".to_string(),
            other => other.to_string(),
        }),
        ip: v["device_ip"].as_str().and_then(|s| s.parse().ok()),
        firmware: text(&v["software_ver"]),
        hardware: text(&v["hardware_ver"]),
        online: v["inet_status"].as_str() == Some("online"),
        // A list on satellites, e.g. `["wired"]` or `["band5"]`.
        backhaul: v["connection_type"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().and_then(connection))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty()),
        raw,
    })
}

/// The MACs in a traffic statistics answer:
/// `{"client_list_speed": [{"mac": "AA-BB-..", "down_speed": 0, "up_speed": 0}]}`.
fn parse_traffic_stat(result: &Value) -> anyhow::Result<Vec<String>> {
    let list = result["client_list_speed"]
        .as_array()
        .ok_or_else(|| anyhow!("the Deco's traffic statistics have no client list"))?;
    let mut macs: Vec<String> = list
        .iter()
        .filter_map(|c| mac::normalize(c["mac"].as_str()?))
        .collect();
    macs.sort();
    macs.dedup();
    Ok(macs)
}

/// Error 1, "no such callback": the firmware lacks the form.
fn is_unsupported(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<ApiError>(),
        Some(ApiError { code: 1, .. })
    )
}

/// `band5` -> `5 GHz`; `None` for `UNKNOWN`.
fn connection(raw: &str) -> Option<String> {
    Some(
        match raw {
            "wired" => "wired",
            "wireless" => "wireless",
            "band2_4" => "2.4 GHz",
            r if r.starts_with("band5") => "5 GHz",
            r if r.starts_with("band60") => "60 GHz",
            r if r.starts_with("band6") => "6 GHz",
            _ => return None,
        }
        .to_string(),
    )
}

fn text(v: &Value) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
        .map(str::to_string)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => s == "true" || s == "1",
        Value::Number(n) => n.as_i64() == Some(1),
        _ => false,
    }
}

/// Names come base64-encoded; fall back to the raw text if they are not.
fn decode_name(raw: &str) -> String {
    STANDARD
        .decode(raw)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| !s.chars().any(char::is_control))
        .unwrap_or_else(|| raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clients() {
        let c = parse_client(&json!({
            "mac": "AA-BB-CC-DD-EE-01",
            "ip": "192.168.68.20",
            "name": STANDARD.encode("Living room TV"),
            "online": true,
        }))
        .unwrap();
        assert_eq!(c.mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(c.ip, Some("192.168.68.20".parse().unwrap()));
        assert_eq!(c.name.as_deref(), Some("Living room TV"));
        assert!(c.online);

        let c = parse_client(
            &json!({"mac": "aa:bb:cc:dd:ee:02", "ip": "0.0.0.0", "name": "", "online": false}),
        )
        .unwrap();
        assert_eq!((c.ip, c.name, c.online), (None, None, false));

        // A name that is just the MAC is no name.
        let c = parse_client(
            &json!({"mac": "aa:bb:cc:dd:ee:03", "name": STANDARD.encode("AA-BB-CC-DD-EE-03")}),
        )
        .unwrap();
        assert_eq!(c.name, None);
        assert!(parse_client(&json!({"mac": "nope"})).is_none());
    }

    #[test]
    fn a_bad_entry_skips_only_itself() {
        let list = [
            json!({"mac": "aa:bb:cc:dd:ee:01", "name": STANDARD.encode("Laptop")}),
            json!({"mac": "nope"}),
            json!("not even an object"),
            json!({"mac": 42}),
            json!({"mac": "aa:bb:cc:dd:ee:02", "ip": "not an ip", "online": "maybe"}),
        ];
        let macs: Vec<String> = parse_each("client", &list, parse_client)
            .into_iter()
            .map(|c| c.mac)
            .collect();
        assert_eq!(macs, ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]);
    }

    #[test]
    fn parses_traffic_stat() {
        // As a 3-unit mesh answers (MACs made up).
        let macs = parse_traffic_stat(&json!({"client_list_speed": [
            {"down_speed": 84, "mac": "30-E3-A4-00-00-01", "up_speed": 52},
            {"down_speed": 0, "mac": "34-2E-B7-00-00-02", "up_speed": 0},
            {"down_speed": 1, "mac": "30-E3-A4-00-00-01", "up_speed": 0},
            {"down_speed": 1, "mac": "not a mac", "up_speed": 0},
        ]}))
        .unwrap();
        assert_eq!(macs, vec!["30:e3:a4:00:00:01", "34:2e:b7:00:00:02"]);
        assert_eq!(
            parse_traffic_stat(&json!({"client_list_speed": []})).unwrap(),
            Vec::<String>::new()
        );
        assert!(parse_traffic_stat(&json!({"other": []})).is_err());
    }

    #[test]
    fn names_fall_back_to_raw_text() {
        assert_eq!(decode_name("TWFjQm9vaw=="), "MacBook");
        assert_eq!(decode_name("Kitchen speaker"), "Kitchen speaker");
    }

    #[test]
    fn error_codes() {
        assert_eq!(
            result(json!({"error_code": 0, "result": {"a": 1}})).unwrap(),
            json!({"a": 1})
        );
        let err = result(json!({"error_code": -40401, "msg": "invalid args"})).unwrap_err();
        let api = err.downcast::<ApiError>().unwrap();
        assert_eq!(api.code, -40401);
        assert_eq!(api.msg.as_deref(), Some("invalid args"));
        assert!(result(json!({"error_code": "0", "result": []})).is_ok());
        assert!(result(json!({"oops": true})).is_err());
    }
}

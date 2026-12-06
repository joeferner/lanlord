//! A made-up network for UI tests: built only with the `fake-network` cargo
//! feature, and used only when `fake_network.enabled` is set
//! (`LANLORD_FAKE_NETWORK__ENABLED=true`).
//!
//! Sweeps then ask [`FakeNetwork`] who answers instead of sending ARP
//! requests; everything after that is the real code: devices are added,
//! come online, go offline and change address, and events and alerts follow.
//! With `fake_network.router` a fake router is polled along with each sweep,
//! as a real one would be (names, online clients, reservations, failures).
//! Nothing goes out on the network: the probes, the passive listeners
//! (ARP, DHCP, mDNS, SSDP) and the periodic sweeps are off. Sweeps run at
//! startup, from the Rescan button, and from `POST /fake-network/sweep`.
//!
//! Tests change the network over HTTP, without logging in:
//! - `GET /fake-network`: the network as it is.
//! - `PUT /fake-network`: replace it (a [`FakeState`] as JSON).
//! - `POST /fake-network/sweep`: sweep now and answer when it is done, with
//!   the sweep's summary.

use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use futures_util::future::BoxFuture;
use ipnetwork::Ipv4Network;
use serde::{Deserialize, Serialize};

use crate::{
    db::SeenHost,
    mac,
    router::{Reservation, RouterClient, RouterIntegration, RouterSnapshot},
    scan::{ScanNowError, Scanner, net},
};

/// How long `POST /fake-network/sweep` waits for its sweep.
const SWEEP_TIMEOUT: Duration = Duration::from_secs(30);

/// `fake_network` in the configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FakeNetworkConfig {
    /// Sweep the fake network instead of the real one.
    pub enabled: bool,
    /// Poll a fake router along with each sweep.
    pub router: bool,
}

/// The fake network: who answers sweeps, and what the router says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FakeState {
    /// The subnet swept. Hosts outside it do not answer.
    pub cidr: Ipv4Network,
    /// This machine: it answers every sweep, as it does on a real network.
    pub own_mac: String,
    pub own_ip: Ipv4Addr,
    /// Hosts that answer sweeps. A MAC listed twice answers for both addresses.
    pub hosts: Vec<FakeHost>,
    /// What the router says (with `fake_network.router`).
    pub router: FakeRouter,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            cidr: "192.168.1.0/24".parse().unwrap(),
            own_mac: "02:00:00:00:00:01".into(),
            own_ip: Ipv4Addr::new(192, 168, 1, 2),
            hosts: Vec::new(),
            router: FakeRouter::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeHost {
    pub mac: String,
    pub ip: Ipv4Addr,
    /// It sleeps through broadcasts (a Wi-Fi device in power save): it
    /// answers only the requests sent to its own MAC, which a sweep sends
    /// to devices that were online and did not answer the broadcasts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub misses_broadcasts: bool,
    /// The DHCP host name (option 12) it sends, as if its DHCP request had
    /// been heard just before the sweep (with an iOS parameter list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_hostname: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FakeRouter {
    /// The client list.
    pub clients: Vec<FakeClient>,
    /// DHCP reservations; `null` if the router cannot list them.
    pub reservations: Option<Vec<FakeHost>>,
    /// Polls fail with this message.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeClient {
    pub mac: String,
    #[serde(default)]
    pub ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "online")]
    pub online: bool,
    /// `wired`, `2.4 GHz`, `5 GHz`, ...
    #[serde(default)]
    pub connection: Option<String>,
    /// MAC of the mesh unit a Wi-Fi client is connected to.
    #[serde(default)]
    pub access_point: Option<String>,
}

fn online() -> bool {
    true
}

impl FakeState {
    /// Normalizes the MACs; says which one is not a MAC.
    fn normalized(mut self) -> Result<Self, String> {
        let norm = |m: &mut String| {
            *m = mac::normalize(m).ok_or_else(|| format!("not a MAC address: {m}"))?;
            Ok::<_, String>(())
        };
        norm(&mut self.own_mac)?;
        for h in &mut self.hosts {
            norm(&mut h.mac)?;
        }
        for c in &mut self.router.clients {
            norm(&mut c.mac)?;
            if let Some(ap) = &mut c.access_point {
                norm(ap)?;
            }
        }
        for r in self.router.reservations.iter_mut().flatten() {
            norm(&mut r.mac)?;
        }
        Ok(self)
    }
}

/// Handle to the fake network; cheap to clone.
#[derive(Clone, Default)]
pub struct FakeNetwork {
    state: Arc<Mutex<FakeState>>,
}

/// What one fake sweep found.
pub struct FakeSweep {
    pub cidr: Ipv4Network,
    pub own_mac: String,
    /// This machine and the hosts in the subnet.
    pub hosts: Vec<SeenHost>,
    /// As for a real sweep: hosts that missed the broadcasts and were
    /// asked again, and how many of them answered.
    pub retried: u32,
    pub recovered: u32,
    /// The DHCP requests of the hosts that answered and send a host name.
    pub dhcp: Vec<crate::dhcp::packet::ClientMessage>,
}

impl FakeNetwork {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> FakeState {
        self.state.lock().unwrap().clone()
    }

    /// Who answers a sweep now. `expected` are the hosts (MAC and
    /// address) that were online, which the sweep asks again by unicast if
    /// they miss the broadcasts: a host that misses broadcasts answers only
    /// if it is listed at its address.
    pub fn sweep(&self, expected: &[(String, String)]) -> FakeSweep {
        let s = self.state();
        let in_subnet = || s.hosts.iter().filter(|h| net::is_host(s.cidr, h.ip));
        let broadcast: Vec<&FakeHost> = in_subnet().filter(|h| !h.misses_broadcasts).collect();
        let heard = |mac: &str| mac == s.own_mac || broadcast.iter().any(|h| h.mac == mac);
        let mut asked: Vec<&(String, String)> = Vec::new();
        for e in expected {
            if !heard(&e.0) && !asked.iter().any(|a| a.0 == e.0) {
                asked.push(e);
            }
        }
        let answered: Vec<&FakeHost> = in_subnet()
            .filter(|h| h.misses_broadcasts)
            .filter(|h| {
                asked
                    .iter()
                    .any(|(mac, ip)| *mac == h.mac && *ip == h.ip.to_string())
            })
            .collect();
        let recovered = asked
            .iter()
            .filter(|(mac, _)| answered.iter().any(|h| h.mac == *mac))
            .count();
        let dhcp = broadcast
            .iter()
            .chain(&answered)
            .filter_map(|h| {
                Some(crate::dhcp::packet::ClientMessage {
                    mac: h.mac.clone(),
                    message_type: 3,
                    hostname: Some(h.dhcp_hostname.clone()?),
                    parameter_list: Some(vec![1, 121, 3, 6, 15, 108, 114, 119, 252]),
                    option_codes: vec![53, 55, 57, 61, 50, 51, 12],
                    requested_ip: Some(h.ip),
                    ..Default::default()
                })
            })
            .collect();
        let hosts = std::iter::once(SeenHost {
            mac: s.own_mac.clone(),
            ip: s.own_ip.to_string(),
        })
        .chain(broadcast.iter().chain(&answered).map(|h| SeenHost {
            mac: h.mac.clone(),
            ip: h.ip.to_string(),
        }))
        .collect();
        FakeSweep {
            cidr: s.cidr,
            own_mac: s.own_mac.clone(),
            hosts,
            retried: asked.len() as u32,
            recovered: recovered as u32,
            dhcp,
        }
    }

    /// The fake router, to configure as the router integration.
    pub fn router(&self) -> Arc<dyn RouterIntegration> {
        Arc::new(self.clone())
    }

    /// The test endpoints (see the module docs). Not behind login.
    pub fn routes(&self, scanner: Scanner) -> Router {
        Router::new()
            .route("/fake-network", get(get_state).put(put_state))
            .route("/fake-network/sweep", post(sweep_now))
            .with_state((self.clone(), scanner))
    }
}

impl RouterIntegration for FakeNetwork {
    fn kind(&self) -> &'static str {
        "fake"
    }

    fn poll(&self) -> BoxFuture<'_, anyhow::Result<RouterSnapshot>> {
        let r = self.state().router;
        Box::pin(async move {
            if let Some(err) = r.error {
                anyhow::bail!(err);
            }
            Ok(RouterSnapshot {
                clients: Some(
                    r.clients
                        .into_iter()
                        .map(|c| RouterClient {
                            raw: serde_json::to_value(&c).unwrap_or_default(),
                            mac: c.mac,
                            ip: c.ip,
                            name: c.name,
                            online: c.online,
                            connection: c.connection,
                            client_type: None,
                            access_point: c.access_point,
                        })
                        .collect(),
                ),
                reservations: r.reservations.map(|list| {
                    list.into_iter()
                        .map(|h| Reservation {
                            mac: h.mac,
                            ip: Some(h.ip),
                        })
                        .collect()
                }),
                nodes: None,
                online_macs: None,
                problems: Vec::new(),
            })
        })
    }
}

type Ctx = State<(FakeNetwork, Scanner)>;

async fn get_state(State((fake, _)): Ctx) -> Json<FakeState> {
    Json(fake.state())
}

async fn put_state(State((fake, _)): Ctx, Json(state): Json<FakeState>) -> Response {
    match state.normalized() {
        Ok(state) => {
            *fake.state.lock().unwrap() = state;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(why) => (StatusCode::BAD_REQUEST, why).into_response(),
    }
}

/// Starts a sweep (after one that is running) and answers with its summary
/// once it is done.
async fn sweep_now(State((_, scanner)): Ctx) -> Response {
    let deadline = tokio::time::Instant::now() + SWEEP_TIMEOUT;
    let tick = || tokio::time::sleep(Duration::from_millis(20));
    let requested = Utc::now();
    loop {
        match scanner.scan_now() {
            Ok(()) => break,
            Err(ScanNowError::AlreadyRunning) if tokio::time::Instant::now() < deadline => {
                tick().await
            }
            Err(err) => return (StatusCode::CONFLICT, err.to_string()).into_response(),
        }
    }
    // Done when no sweep runs and the last one started after the request
    // (the startup sweep may still be queued ahead of this one).
    loop {
        let status = scanner.status();
        if !status.running
            && let Some(last) = status.last_scan.filter(|s| s.started_at >= requested)
        {
            return Json(last).into_response();
        }
        if tokio::time::Instant::now() >= deadline {
            return (StatusCode::GATEWAY_TIMEOUT, "the sweep did not finish").into_response();
        }
        tick().await;
    }
}

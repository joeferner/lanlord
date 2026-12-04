//! Spotting DHCP servers that do not belong on the network.
//!
//! A second DHCP server (a router plugged in by its LAN port, a forgotten
//! Pi-hole or a misconfigured container) hands out wrong addresses,
//! gateways or DNS servers. Servers are seen in two ways: in their replies
//! (OFFER, ACK, NAK) when these are broadcast or sent to a relay agent, and
//! in a client's REQUEST, which names the server whose offer it accepts
//! (option 54). Replies sent straight to a client are not seen on a
//! switched network, but its REQUEST is.
//!
//! Trusted servers are those in the `dhcp_trusted_servers` setting or, while
//! that is empty, the default gateway. Any other server in the scanned
//! subnet is alerted on once (and recorded as a `dhcp_server` event on the
//! device it is). Servers outside the subnet answer through a relay agent and
//! are not this network's business.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use chrono::Utc;
use ipnetwork::Ipv4Network;

use super::packet::Message;
use crate::{
    alerts::{Alerter, DhcpServerAlert},
    db::{Db, DhcpServerSeen},
    live::{Live, Topic},
    scan::net,
};

/// One server serving one client is written at most this often.
const REWRITE_AFTER: Duration = Duration::from_secs(600);

/// A DHCP server seen serving a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSighting {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub client_mac: String,
    /// The address it gave (or the client asked it for).
    pub client_ip: Option<Ipv4Addr>,
}

/// The server a message shows: a server's reply, or a client's REQUEST
/// naming the server it chose.
pub fn server_sighting(m: &Message) -> Option<ServerSighting> {
    const REQUEST: u8 = 3;
    match m {
        Message::Client(c) if c.message_type == REQUEST => Some(ServerSighting {
            ip: c.server_id?,
            mac: None,
            client_mac: c.mac.clone(),
            client_ip: c.requested_ip,
        }),
        Message::Client(_) => None,
        Message::Server(s) => Some(ServerSighting {
            ip: s.server_ip,
            mac: s.server_mac.clone(),
            client_mac: s.client_mac.clone(),
            client_ip: s.client_ip,
        }),
    }
}

/// Records the servers seen and alerts on untrusted ones.
pub struct ServerWatch {
    db: Db,
    alerter: Alerter,
    live: Live,
    /// The interface listened on: its default gateway is trusted while the
    /// setting is empty.
    interface: String,
    cidr: Ipv4Network,
    /// (server, client) -> when last written.
    recent: HashMap<(Ipv4Addr, String), Instant>,
}

impl ServerWatch {
    pub fn new(db: Db, alerter: Alerter, live: Live, interface: String, cidr: Ipv4Network) -> Self {
        Self {
            db,
            alerter,
            live,
            interface,
            cidr,
            recent: HashMap::new(),
        }
    }

    pub async fn seen(&mut self, s: &ServerSighting) -> anyhow::Result<()> {
        let gateway = net::default_gateway(&self.interface);
        self.seen_with_gateway(s, gateway).await
    }

    /// [`Self::seen`] with the default gateway given (tests).
    pub async fn seen_with_gateway(
        &mut self,
        s: &ServerSighting,
        gateway: Option<Ipv4Addr>,
    ) -> anyhow::Result<()> {
        if !net::is_host(self.cidr, s.ip) {
            return Ok(());
        }
        let key = (s.ip, s.client_mac.clone());
        if self
            .recent
            .get(&key)
            .is_some_and(|at| at.elapsed() < REWRITE_AFTER)
        {
            return Ok(());
        }
        if self.recent.len() > 10_000 {
            self.recent.clear();
        }
        self.recent.insert(key, Instant::now());

        let ip = s.ip.to_string();
        let client_ip = s.client_ip.map(|ip| ip.to_string());
        let now = Utc::now();
        self.db
            .record_dhcp_server(
                &DhcpServerSeen {
                    ip: &ip,
                    mac: s.mac.as_deref(),
                    client_mac: &s.client_mac,
                    client_ip: client_ip.as_deref(),
                },
                now,
            )
            .await?;
        self.live.notify(&[Topic::DhcpServers]);

        let settings = self.db.settings().await?;
        if settings.dhcp_trusted_servers.is_empty() && gateway.is_none() {
            tracing::debug!(
                "DHCP: server {ip} seen; no gateway and no trusted servers to judge it by"
            );
            return Ok(());
        }
        if settings.dhcp_server_trust(s.ip, gateway).is_some() {
            return Ok(());
        }
        let detail = match &client_ip {
            Some(c) => format!("gave {c} to {}", s.client_mac),
            None => format!("answered {}", s.client_mac),
        };
        if self.db.mark_dhcp_server_alerted(&ip, now, &detail).await? {
            tracing::warn!(server = ip, mac = s.mac, "DHCP: unknown server {detail}");
            self.alerter.dhcp_server(DhcpServerAlert {
                ip,
                mac: s.mac.clone(),
                client_mac: s.client_mac.clone(),
                client_ip,
            });
            self.live.notify(&[Topic::DhcpServers, Topic::Events]);
        }
        Ok(())
    }
}

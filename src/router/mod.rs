//! Router integrations: read the router's view of the network.
//!
//! A router that is also the DHCP server knows every client's name, its
//! online state and the address reservations. lanlord polls it on every
//! sweep (see `scan`) and uses that to
//! - count online clients as seen (an extra presence signal, e.g. for phones
//!   that sleep through ARP requests),
//! - fill in device names (never over a name the user set),
//! - set the Static IP flag from DHCP reservations (never over the user's choice).
//!
//! Integrations are read-only.
//!
//! # Adding a router
//!
//! 1. Implement [`RouterIntegration`] in a new module (see [`deco`]).
//! 2. Add a [`RouterKind`] variant and build it in [`from_config`].
//! 3. Document its settings in the README and the Helm chart.

pub mod deco;

use std::{net::Ipv4Addr, sync::Arc};

use futures_util::future::BoxFuture;

use crate::config::{RouterConfig, RouterKind};

/// A client in the router's client list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterClient {
    /// Normalized MAC (lowercase, colon-separated).
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    /// The name the router shows for the client, if any.
    pub name: Option<String>,
    /// Connected right now.
    pub online: bool,
    /// `wired`, `2.4 GHz`, `5 GHz`, `6 GHz` or `wireless`.
    pub connection: Option<String>,
    /// The router's own label for the client, e.g. `phone`.
    pub client_type: Option<String>,
    /// Normalized MAC of the mesh unit the client is connected to.
    pub access_point: Option<String>,
    /// The entry as the router sent it (names decoded).
    pub raw: serde_json::Value,
}

/// One of the router's own units (a mesh node).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterNode {
    /// Normalized MAC.
    pub mac: String,
    pub name: Option<String>,
    pub model: Option<String>,
    /// `main` (the gateway) or `satellite`.
    pub role: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub firmware: Option<String>,
    pub hardware: Option<String>,
    /// Its internet connection works.
    pub online: bool,
    /// How a satellite reaches the mesh: `wired`, `5 GHz`, ...
    pub backhaul: Option<String>,
    pub raw: serde_json::Value,
}

/// A DHCP address reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// Normalized MAC.
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
}

/// What one poll of the router returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterSnapshot {
    /// `None` if the router could not list them (see `problems`).
    pub clients: Option<Vec<RouterClient>>,
    /// DHCP address reservations. `None` if the router could not list them
    /// (unsupported, or the call failed): static IP flags are then left
    /// alone.
    pub reservations: Option<Vec<Reservation>>,
    /// The router's units; `None` if it could not list them (or has none).
    pub nodes: Option<Vec<RouterNode>>,
    /// Parts that failed while others worked, e.g. `client list: timed out`.
    pub problems: Vec<String>,
}

impl RouterSnapshot {
    /// The names the router gives: its client names, and its units' names
    /// after `unit_prefix` (e.g. `Deco Basement`). (normalized MAC, name).
    pub fn names(&self, unit_prefix: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .clients
            .iter()
            .flatten()
            .filter_map(|c| Some((c.mac.clone(), c.name.clone()?)))
            .collect();
        for n in self.nodes.iter().flatten() {
            if let Some(name) = &n.name
                && !out.iter().any(|(m, _)| *m == n.mac)
            {
                out.push((n.mac.clone(), format!("{unit_prefix} {name}")));
            }
        }
        out
    }

    /// MACs with a reservation.
    pub fn reserved_macs(&self) -> Option<Vec<String>> {
        self.reservations
            .as_ref()
            .map(|r| r.iter().map(|r| r.mac.clone()).collect())
    }
}

/// Reads clients and reservations from a router.
pub trait RouterIntegration: Send + Sync {
    /// Short name for logs, metrics and the UI, e.g. `deco`.
    fn kind(&self) -> &'static str;

    /// Fetches the current client list, reservations and units. Implementations keep
    /// their login session between polls and log in again when it expires.
    /// A part that fails is reported in `problems`; the poll fails only if
    /// nothing could be read.
    fn poll(&self) -> BoxFuture<'_, anyhow::Result<RouterSnapshot>>;
}

/// The integration the configuration asks for; `None` if there is none.
pub fn from_config(cfg: &RouterConfig) -> anyhow::Result<Option<Arc<dyn RouterIntegration>>> {
    cfg.validate()?;
    Ok(match cfg.kind {
        RouterKind::None => None,
        RouterKind::Deco => Some(Arc::new(deco::Deco::new(cfg)?)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_clients_and_units() {
        let snap = RouterSnapshot {
            clients: Some(vec![
                RouterClient {
                    mac: "aa:00:00:00:00:01".into(),
                    name: Some("Printer".into()),
                    ..Default::default()
                },
                RouterClient {
                    mac: "aa:00:00:00:00:02".into(),
                    ..Default::default()
                },
                RouterClient {
                    mac: "50:d4:f7:00:00:02".into(),
                    name: Some("Listed as a client".into()),
                    ..Default::default()
                },
            ]),
            nodes: Some(vec![
                RouterNode {
                    mac: "50:d4:f7:00:00:01".into(),
                    name: Some("Basement".into()),
                    ..Default::default()
                },
                RouterNode {
                    mac: "50:d4:f7:00:00:02".into(),
                    name: Some("Attic".into()),
                    ..Default::default()
                },
                RouterNode {
                    mac: "50:d4:f7:00:00:03".into(),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        let pair = |m: &str, n: &str| (m.to_string(), n.to_string());
        assert_eq!(
            snap.names("Deco"),
            vec![
                pair("aa:00:00:00:00:01", "Printer"),
                pair("50:d4:f7:00:00:02", "Listed as a client"),
                pair("50:d4:f7:00:00:01", "Deco Basement"),
            ]
        );
    }
}

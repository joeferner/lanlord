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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterClient {
    /// Normalized MAC (lowercase, colon-separated).
    pub mac: String,
    pub ip: Option<Ipv4Addr>,
    /// The name the router shows for the client, if any.
    pub name: Option<String>,
    /// Connected right now.
    pub online: bool,
}

/// What one poll of the router returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterSnapshot {
    /// `None` if the router could not list them (see `problems`).
    pub clients: Option<Vec<RouterClient>>,
    /// Normalized MACs with a DHCP address reservation. `None` if the router
    /// could not list them (unsupported, or the call failed): static IP flags
    /// are then left alone.
    pub reserved_macs: Option<Vec<String>>,
    /// Parts that failed while others worked, e.g. `client list: timed out`.
    pub problems: Vec<String>,
}

/// Reads clients and reservations from a router.
pub trait RouterIntegration: Send + Sync {
    /// Short name for logs, metrics and the UI, e.g. `deco`.
    fn kind(&self) -> &'static str;

    /// Fetches the current client list and reservations. Implementations keep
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

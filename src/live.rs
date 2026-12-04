//! Change notifications for open web UIs (Server-Sent Events).
//!
//! Whatever changes data (the scanner, retention pruning, API writes) calls
//! [`Live::notify`] with the topics that changed. `GET /api/v1/stream` relays
//! them to browsers, which then refetch only that data. Messages carry no
//! data themselves, so a missed one costs at most a refetch.

use serde::Serialize;
use tokio::sync::{broadcast, watch};
use utoipa::ToSchema;

/// A kind of data that changed. Clients refetch what they show of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    /// Devices (presence, IPs, names, ...).
    Devices,
    /// Device history (`/events`).
    Events,
    /// Scanner status (`/scan`).
    Scan,
    Settings,
    Locations,
    Tags,
    /// API tokens (`/tokens`).
    Tokens,
    /// Alert channels (`/alerts/channels`).
    Alerts,
    /// DHCP servers seen (`/dhcp/servers`).
    DhcpServers,
}

impl Topic {
    pub const ALL: &[Topic] = &[
        Topic::Devices,
        Topic::Events,
        Topic::Scan,
        Topic::Settings,
        Topic::Locations,
        Topic::Tags,
        Topic::Tokens,
        Topic::Alerts,
        Topic::DhcpServers,
    ];
}

/// The `data` of a `change` event on `/api/v1/stream`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Change {
    pub topics: Vec<Topic>,
}

/// Handle to the notification channel; cheap to clone.
#[derive(Clone)]
pub struct Live {
    changes: broadcast::Sender<Vec<Topic>>,
    shutdown: watch::Sender<bool>,
}

impl Default for Live {
    fn default() -> Self {
        Self::new()
    }
}

impl Live {
    pub fn new() -> Self {
        // A slow client that falls this far behind gets a full refresh instead.
        let (changes, _) = broadcast::channel(64);
        let (shutdown, _) = watch::channel(false);
        Self { changes, shutdown }
    }

    /// Tells connected clients that these topics changed.
    pub fn notify(&self, topics: &[Topic]) {
        // An error only means nobody is listening.
        let _ = self.changes.send(topics.to_vec());
    }

    /// A new listener: the change messages, and a flag that turns `true` when
    /// the server shuts down.
    pub fn subscribe(&self) -> (broadcast::Receiver<Vec<Topic>>, watch::Receiver<bool>) {
        (self.changes.subscribe(), self.shutdown.subscribe())
    }

    /// Ends all open streams, so graceful shutdown does not wait for browsers
    /// to disconnect.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }
}

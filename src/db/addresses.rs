//! What the address map reads: who holds each address, and the router's
//! DHCP reservations.

use chrono::{DateTime, Utc};

use super::{Db, with_pool};

/// An address a device holds (`device_ips`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AddressHolder {
    pub ip: String,
    pub device_id: i64,
    /// When the device was last seen at it; `null` for one entered by hand.
    pub last_seen: Option<DateTime<Utc>>,
}

/// A DHCP reservation on the router.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Reservation {
    pub ip: String,
    pub mac: String,
    /// The device with that MAC, if lanlord knows it.
    pub device_id: Option<i64>,
}

impl Db {
    /// Every address a device holds; an offline device keeps the ones it
    /// was last seen at until another device takes them.
    pub async fn address_holders(&self) -> sqlx::Result<Vec<AddressHolder>> {
        with_pool!(self, p => {
            sqlx::query_as("SELECT ip, device_id, last_seen FROM device_ips")
                .fetch_all(p)
                .await
        })
    }

    /// The router's DHCP reservations, as of its latest poll.
    pub async fn router_reservations(&self) -> sqlx::Result<Vec<Reservation>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT c.reserved_ip AS ip, c.mac, m.device_id FROM router_clients c \
                 LEFT JOIN device_macs m ON m.mac = c.mac WHERE c.reserved_ip IS NOT NULL",
            )
            .fetch_all(p)
            .await
        })
    }
}

//! Results of active probes: the latest run of each probe per device.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};
use crate::device_type::DeviceType;

/// What a probe found out about a device. Every field is optional: a probe
/// fills in what it can.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProbeFields {
    /// Operating system guess, e.g. `Linux 5.x`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Host name the device reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    /// The kind of device the answers suggest, e.g. `printer`; feeds the
    /// type guess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_hint: Option<DeviceType>,
    /// Open ports and the services on them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<OpenPort>,
    /// Other things the probe read, in its order, e.g. an SNMP location.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<ProbeDetail>,
}

/// One labeled value a probe read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProbeDetail {
    #[schema(example = "Location")]
    pub label: String,
    #[schema(example = "Office closet")]
    pub value: String,
}

impl ProbeDetail {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// An open port a probe found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OpenPort {
    #[schema(example = 22)]
    pub port: u16,
    /// `tcp` or `udp`.
    #[schema(example = "tcp")]
    pub protocol: String,
    /// Service name, e.g. `ssh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "ssh")]
    pub service: Option<String>,
    /// Product and version, e.g. `OpenSSH 9.6`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "OpenSSH 9.6")]
    pub product: Option<String>,
}

impl OpenPort {
    /// `22/tcp (ssh, OpenSSH 9.6)`, `8080/tcp`.
    pub fn describe(&self) -> String {
        let about: Vec<&str> = [self.service.as_deref(), self.product.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if about.is_empty() {
            format!("{}/{}", self.port, self.protocol)
        } else {
            format!("{}/{} ({})", self.port, self.protocol, about.join(", "))
        }
    }

    fn same_port(&self, other: &OpenPort) -> bool {
        self.port == other.port && self.protocol == other.protocol
    }
}

/// The ports open in `after` and not in `before` (`port_opened`), then those
/// open in `before` and not in `after` (`port_closed`). Ports are compared by
/// number and protocol: a new product version on the same port is no change.
fn port_changes<'a>(
    before: &'a [OpenPort],
    after: &'a [OpenPort],
) -> Vec<(&'static str, &'a OpenPort)> {
    let opened = after
        .iter()
        .filter(|a| !before.iter().any(|b| b.same_port(a)))
        .map(|p| ("port_opened", p));
    let closed = before
        .iter()
        .filter(|b| !after.iter().any(|a| a.same_port(b)))
        .map(|p| ("port_closed", p));
    opened.chain(closed).collect()
}

/// The latest run of one probe against a device.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProbeResult {
    /// Which probe, e.g. `nmap`.
    #[schema(example = "nmap")]
    pub probe: String,
    /// The address that was probed.
    #[schema(example = "192.168.1.20")]
    pub ip: String,
    pub ran_at: DateTime<Utc>,
    /// Why the run failed; `null` if it worked.
    pub error: Option<String>,
    /// The probe's output as it came, for inspection.
    pub raw: Option<String>,
    /// What was parsed out of the output; empty if the run failed.
    pub fields: ProbeFields,
}

#[derive(sqlx::FromRow)]
struct Row {
    probe: String,
    ip: String,
    ran_at: DateTime<Utc>,
    error: Option<String>,
    raw: Option<String>,
    fields: Option<String>,
}

impl From<Row> for ProbeResult {
    fn from(r: Row) -> Self {
        let fields = r
            .fields
            .as_deref()
            .and_then(|f| {
                serde_json::from_str(f)
                    .inspect_err(|err| {
                        tracing::warn!(probe = r.probe, "unreadable probe fields: {err}")
                    })
                    .ok()
            })
            .unwrap_or_default();
        Self {
            probe: r.probe,
            ip: r.ip,
            ran_at: r.ran_at,
            error: r.error,
            raw: r.raw,
            fields,
        }
    }
}

/// The largest raw output stored; longer output is cut off.
pub const MAX_RAW: usize = 256 * 1024;

impl Db {
    /// Stores a probe run, replacing the previous run of the same probe. A
    /// failed run keeps the previous run's output and fields, so one timeout
    /// does not lose what an earlier run found.
    ///
    /// A run that worked is compared with the last one that worked: each
    /// port open now and not then is recorded as a `port_opened` event, each
    /// one open then and not now as `port_closed`. The first run that works
    /// only sets what later runs are compared with. Returns how many ports
    /// opened or closed.
    pub async fn record_probe_result(
        &self,
        device_id: i64,
        probe: &str,
        ip: &str,
        result: &Result<(String, ProbeFields), String>,
        at: DateTime<Utc>,
    ) -> sqlx::Result<usize> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let mut changes = 0;
            match result {
                Ok((raw, fields)) => {
                    let before: Option<Option<String>> = sqlx::query_scalar(
                        "SELECT fields FROM probe_results WHERE device_id = $1 AND probe = $2",
                    )
                    .bind(device_id)
                    .bind(probe)
                    .fetch_optional(&mut *tx)
                    .await?;
                    let before = before.flatten().and_then(|f| {
                        serde_json::from_str::<ProbeFields>(&f)
                            .inspect_err(|err| tracing::warn!(probe, "unreadable probe fields: {err}"))
                            .ok()
                    });
                    if let Some(before) = before {
                        for (kind, port) in port_changes(&before.ports, &fields.ports) {
                            sqlx::query(
                                "INSERT INTO device_events (device_id, kind, at, ip, detail) \
                                 VALUES ($1, $2, $3, $4, $5)",
                            )
                            .bind(device_id)
                            .bind(kind)
                            .bind(at)
                            .bind(ip)
                            .bind(super::text(&port.describe()).as_ref())
                            .execute(&mut *tx)
                            .await?;
                            changes += 1;
                        }
                    }
                    let raw = super::text(truncate(raw, MAX_RAW));
                    let fields = serde_json::to_string(fields).expect("probe fields serialize");
                    sqlx::query(
                        "INSERT INTO probe_results (device_id, probe, ip, ran_at, error, raw, fields) \
                         VALUES ($1, $2, $3, $4, NULL, $5, $6) \
                         ON CONFLICT (device_id, probe) DO UPDATE SET ip = excluded.ip, \
                         ran_at = excluded.ran_at, error = NULL, raw = excluded.raw, fields = excluded.fields",
                    )
                    .bind(device_id)
                    .bind(probe)
                    .bind(ip)
                    .bind(at)
                    .bind(raw.as_ref())
                    .bind(fields)
                    .execute(&mut *tx)
                    .await?;
                }
                Err(err) => {
                    sqlx::query(
                        "INSERT INTO probe_results (device_id, probe, ip, ran_at, error) \
                         VALUES ($1, $2, $3, $4, $5) \
                         ON CONFLICT (device_id, probe) DO UPDATE SET ip = excluded.ip, \
                         ran_at = excluded.ran_at, error = excluded.error",
                    )
                    .bind(device_id)
                    .bind(probe)
                    .bind(ip)
                    .bind(at)
                    .bind(super::text(err).as_ref())
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await?;
            Ok::<_, sqlx::Error>(changes)
        })
    }

    /// The latest run of each probe against a device, by probe name.
    pub async fn probe_results(&self, device_id: i64) -> sqlx::Result<Vec<ProbeResult>> {
        let rows: Vec<Row> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT probe, ip, ran_at, error, raw, fields FROM probe_results \
                 WHERE device_id = $1 ORDER BY probe",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?
        });
        Ok(rows.into_iter().map(ProbeResult::from).collect())
    }
}

/// Probes in the order their fields count: what a device says about itself
/// (SNMP) before what is guessed from how it answers (nmap). Others come
/// after these, by name.
const PROBE_PRIORITY: &[&str] = &["snmp", "nmap"];

fn priority(probe: &str) -> usize {
    PROBE_PRIORITY
        .iter()
        .position(|p| *p == probe)
        .unwrap_or(PROBE_PRIORITY.len())
}

/// What a device's probes report, for the device list: per field, from the
/// first probe (in [`PROBE_PRIORITY`] order) that has it.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeSummary {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub os: Option<String>,
    pub type_hint: Option<DeviceType>,
}

impl Db {
    /// Makes `name` the `source` name candidate of the device (on the MAC
    /// it was seen with last), or removes the candidate if `None`, then
    /// refreshes the device's automatic name.
    pub async fn set_probe_name(
        &self,
        device_id: i64,
        source: &str,
        name: Option<&str>,
    ) -> sqlx::Result<()> {
        let now = Utc::now();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            sqlx::query(
                "DELETE FROM mac_names WHERE source = $1 \
                 AND mac IN (SELECT mac FROM device_macs WHERE device_id = $2)",
            )
            .bind(source)
            .bind(device_id)
            .execute(&mut *tx)
            .await?;
            if let Some(name) = name {
                let mac: Option<String> = sqlx::query_scalar(
                    "SELECT mac FROM device_macs WHERE device_id = $1 \
                     ORDER BY last_seen IS NULL, last_seen DESC, mac LIMIT 1",
                )
                .bind(device_id)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(mac) = mac {
                    sqlx::query(
                        "INSERT INTO mac_names (mac, source, name, updated_at) VALUES ($1, $2, $3, $4)",
                    )
                    .bind(mac)
                    .bind(source)
                    .bind(super::text(name).as_ref())
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await
        })?;
        self.refresh_auto_names(Some(device_id)).await.map(|_| ())
    }

    /// The probes that have a result (failed or not) for the device, from
    /// `since` or later if given.
    pub async fn probes_run(
        &self,
        device_id: i64,
        since: Option<DateTime<Utc>>,
    ) -> sqlx::Result<Vec<String>> {
        with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT probe FROM probe_results WHERE device_id = $1 \
                 AND ($2 IS NULL OR ran_at >= $2) ORDER BY probe",
            )
            .bind(device_id)
            .bind(since)
            .fetch_all(p)
            .await
        })
    }

    /// Online devices with an address that have no result yet for at
    /// least one of `probes` (never probed, or probed before a probe was
    /// added), oldest first. A failed run counts as a result.
    pub async fn devices_missing_probes(&self, probes: &[&str]) -> sqlx::Result<Vec<i64>> {
        if probes.is_empty() {
            return Ok(Vec::new());
        }
        let (online, done): (Vec<i64>, Vec<(i64, String)>) = with_pool!(self, p => {
            let online = sqlx::query_scalar(
                "SELECT id FROM devices WHERE online AND NOT ignored AND ip IS NOT NULL ORDER BY id",
            )
            .fetch_all(p)
            .await?;
            let done = sqlx::query_as("SELECT device_id, probe FROM probe_results")
                .fetch_all(p)
                .await?;
            (online, done)
        });
        let done: std::collections::HashSet<(i64, String)> = done.into_iter().collect();
        Ok(online
            .into_iter()
            .filter(|&id| probes.iter().any(|p| !done.contains(&(id, p.to_string()))))
            .collect())
    }

    /// Online devices with an address whose latest run (failed or not) of
    /// at least one of `probes` is from before `before`, the longest
    /// waiting first.
    pub async fn devices_with_stale_probes(
        &self,
        probes: &[&str],
        before: DateTime<Utc>,
    ) -> sqlx::Result<Vec<i64>> {
        if probes.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<(i64, String, DateTime<Utc>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT r.device_id, r.probe, r.ran_at FROM probe_results r \
                 JOIN devices d ON d.id = r.device_id \
                 WHERE d.online AND d.ip IS NOT NULL AND r.ran_at < $1 \
                 ORDER BY r.ran_at, r.device_id",
            )
            .bind(before)
            .fetch_all(p)
            .await?
        });
        let mut seen = std::collections::HashSet::new();
        Ok(rows
            .into_iter()
            .filter(|(id, probe, _)| probes.contains(&probe.as_str()) && seen.insert(*id))
            .map(|(id, _, _)| id)
            .collect())
    }

    /// Manufacturer, model, OS and type hint per device (`only`: one
    /// device) from its probes' latest fields.
    pub(crate) async fn probe_summaries(
        &self,
        only: Option<i64>,
    ) -> sqlx::Result<std::collections::HashMap<i64, ProbeSummary>> {
        let mut rows: Vec<(i64, String, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT device_id, probe, fields FROM probe_results \
                 WHERE fields IS NOT NULL AND ($1 IS NULL OR device_id = $1) ORDER BY device_id, probe",
            )
            .bind(only)
            .fetch_all(p)
            .await?
        });
        rows.sort_by_key(|r| (r.0, priority(&r.1)));
        let mut out: std::collections::HashMap<i64, ProbeSummary> = Default::default();
        for (device_id, probe, fields) in rows {
            let Some(f) = fields.and_then(|f| {
                serde_json::from_str::<ProbeFields>(&f)
                    .inspect_err(|err| tracing::warn!(probe, "unreadable probe fields: {err}"))
                    .ok()
            }) else {
                continue;
            };
            let s = out.entry(device_id).or_default();
            s.manufacturer = s.manufacturer.take().or(f.manufacturer);
            s.model = s.model.take().or(f.model);
            s.os = s.os.take().or(f.os);
            s.type_hint = s.type_hint.or(f.type_hint);
        }
        Ok(out)
    }
}

/// The first `max` bytes of `s`, cut at a character boundary.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_at_char_boundaries() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abc", 2), "ab");
        assert_eq!(truncate("aé", 2), "a");
    }

    fn port(port: u16, service: Option<&str>, product: Option<&str>) -> OpenPort {
        OpenPort {
            port,
            protocol: "tcp".into(),
            service: service.map(Into::into),
            product: product.map(Into::into),
        }
    }

    #[test]
    fn describes_ports() {
        assert_eq!(port(8080, None, None).describe(), "8080/tcp");
        assert_eq!(port(22, Some("ssh"), None).describe(), "22/tcp (ssh)");
        assert_eq!(
            port(22, Some("ssh"), Some("OpenSSH 9.6")).describe(),
            "22/tcp (ssh, OpenSSH 9.6)"
        );
    }

    #[test]
    fn port_changes_compare_number_and_protocol() {
        let before = [
            port(22, Some("ssh"), Some("OpenSSH 9.6")),
            port(23, Some("telnet"), None),
        ];
        let mut udp = port(23, None, None);
        udp.protocol = "udp".into();
        let after = [
            port(22, Some("ssh"), Some("OpenSSH 9.7")),
            udp.clone(),
            port(8080, None, None),
        ];
        let changes: Vec<(&str, String)> = port_changes(&before, &after)
            .into_iter()
            .map(|(k, p)| (k, p.describe()))
            .collect();
        assert_eq!(
            changes,
            [
                ("port_opened", "23/udp".to_string()),
                ("port_opened", "8080/tcp".to_string()),
                ("port_closed", "23/tcp (telnet)".to_string()),
            ]
        );
        assert!(port_changes(&before, &before).is_empty());
    }

    #[test]
    fn fields_leave_out_what_is_unknown() {
        let f = ProbeFields {
            os: Some("Linux".into()),
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&f).unwrap(), r#"{"os":"Linux"}"#);
        assert_eq!(
            serde_json::from_str::<ProbeFields>("{}").unwrap(),
            ProbeFields::default()
        );
    }
}

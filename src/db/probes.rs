//! Results of active probes: the latest run of each probe per device.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Db, with_pool};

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
    /// Open ports and the services on them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<OpenPort>,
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
    pub async fn record_probe_result(
        &self,
        device_id: i64,
        probe: &str,
        ip: &str,
        result: &Result<(String, ProbeFields), String>,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        with_pool!(self, p => {
            match result {
                Ok((raw, fields)) => {
                    let raw = truncate(raw, MAX_RAW);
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
                    .bind(raw)
                    .bind(fields)
                    .execute(p)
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
                    .bind(err)
                    .execute(p)
                    .await?;
                }
            }
            Ok::<_, sqlx::Error>(())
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

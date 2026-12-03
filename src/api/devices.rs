use std::net::IpAddr;

use axum::{
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::AppState;
use std::sync::Arc;

use super::{
    ErrorBody, clean,
    error::{ApiError, ApiResult, Json, Path, Query},
    nullable,
};
use crate::{
    db::{
        Db, Device, DeviceChanges, DhcpClient, MdnsDetails, NewDevice, RouterDetails, Settings,
        UpnpDevice,
    },
    device_type::{self, DeviceType},
    mac,
    oui::Oui,
};

/// Fills in what is derived rather than stored: the vendor from the MACs and
/// the guessed device type (also from what the device reports over UPnP and
/// mDNS).
fn enrich(oui: &Oui, mut device: Device) -> Device {
    device.vendor = device
        .macs
        .iter()
        .find_map(|m| oui.lookup(m))
        .map(str::to_string);
    device.random_mac = device.macs.iter().any(|m| mac::is_locally_administered(m));
    device.device_type_inferred = device_type::infer_full(
        device.name.as_deref(),
        device.model.as_deref(),
        device.upnp_device_type.as_deref(),
        &[device.mdns_type_hint, device.os_type_hint],
        &[device.vendor.as_deref(), device.manufacturer.as_deref()],
    );
    device.device_type = device.device_type_user.or(device.device_type_inferred);
    device
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_devices, create_device))
        .routes(routes!(export_devices_csv))
        .routes(routes!(get_device, update_device, delete_device))
        .routes(routes!(get_device_upnp))
        .routes(routes!(get_device_mdns))
        .routes(routes!(get_device_router))
        .routes(routes!(get_device_dhcp))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PresenceFilter {
    Online,
    Offline,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeviceQuery {
    /// Only online or only offline devices.
    #[param(inline)]
    status: Option<PresenceFilter>,
    /// Only devices in this location.
    location_id: Option<i64>,
    /// Only known (`true`) or only unknown (`false`) devices.
    known: Option<bool>,
    /// Only devices with this tag (ignoring case).
    tag: Option<String>,
    /// Only devices with (`true`) or without (`false`) a random/private MAC.
    random_mac: Option<bool>,
    /// Only devices with (`true`) or without (`false`) a location.
    has_location: Option<bool>,
    /// Only devices whose name, IP, MAC, vendor, manufacturer, model,
    /// location, tags or comments contain this text (ignoring case).
    q: Option<String>,
}

impl DeviceQuery {
    fn matches(&self, d: &Device) -> bool {
        let tag = self.tag.as_deref().map(|t| t.trim().to_lowercase());
        let q = self
            .q
            .as_deref()
            .map(|q| q.trim().to_lowercase())
            .filter(|q| !q.is_empty());
        self.status
            .is_none_or(|s| d.online == (s == PresenceFilter::Online))
            && self.location_id.is_none_or(|l| d.location_id == Some(l))
            && self
                .has_location
                .is_none_or(|h| d.location_id.is_some() == h)
            && self.known.is_none_or(|k| d.known == k)
            && self.random_mac.is_none_or(|r| d.random_mac == r)
            && tag.is_none_or(|t| d.tags.iter().any(|dt| dt.to_lowercase() == t))
            && q.is_none_or(|q| {
                [
                    &d.name,
                    &d.ip,
                    &d.comments,
                    &d.location_name,
                    &d.vendor,
                    &d.manufacturer,
                    &d.model,
                ]
                .into_iter()
                .flatten()
                .chain(&d.macs)
                .chain(&d.tags)
                .any(|v| v.to_lowercase().contains(&q))
            })
    }
}

/// The devices that match `q`, enriched.
async fn filtered_devices(db: &Db, oui: &Oui, q: &DeviceQuery) -> ApiResult<Vec<Device>> {
    Ok(db
        .list_devices()
        .await?
        .into_iter()
        .map(|d| enrich(oui, d))
        .filter(|d| q.matches(d))
        .collect())
}

/// List devices
#[utoipa::path(
    get,
    path = "/devices",
    tag = "devices",
    params(DeviceQuery),
    responses(
        (status = 200, body = Vec<Device>),
        (status = 400, body = ErrorBody),
    ),
)]
async fn list_devices(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<Json<Vec<Device>>> {
    Ok(Json(filtered_devices(&db, &oui, &q).await?))
}

/// Export devices as CSV
///
/// The devices that match the same filters as the device list, one per row
/// with a header row. Lists (MACs, tags) are joined with `; `; times are
/// RFC 3339 in UTC. Text that a spreadsheet would read as a formula is
/// prefixed with `'`.
#[utoipa::path(
    get,
    path = "/devices.csv",
    tag = "devices",
    params(DeviceQuery),
    responses(
        (status = 200, content_type = "text/csv", body = String),
        (status = 400, body = ErrorBody),
    ),
)]
async fn export_devices_csv(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<impl IntoResponse> {
    let devices = filtered_devices(&db, &oui, &q).await?;
    let body = devices_csv(&devices).map_err(|e| ApiError::Internal(e.into()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"devices.csv\"",
            ),
        ],
        body,
    ))
}

const CSV_HEADER: [&str; 15] = [
    "name",
    "macs",
    "ip",
    "vendor",
    "type",
    "os",
    "location",
    "tags",
    "comments",
    "static_ip",
    "watched",
    "known",
    "online",
    "first_seen",
    "last_seen",
];

fn devices_csv(devices: &[Device]) -> Result<Vec<u8>, csv::Error> {
    // Hostnames and names come from devices on the network: keep a cell
    // from being run as a formula when the file is opened in a spreadsheet.
    fn text(s: Option<&str>) -> String {
        match s {
            Some(s) if s.starts_with(['=', '+', '-', '@', '\t', '\r']) => format!("'{s}"),
            Some(s) => s.to_string(),
            None => String::new(),
        }
    }
    fn time(t: Option<DateTime<Utc>>) -> String {
        t.map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true))
            .unwrap_or_default()
    }
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(CSV_HEADER)?;
    for d in devices {
        w.write_record([
            text(d.name.as_deref()),
            d.macs.join("; "),
            text(d.ip.as_deref()),
            text(d.vendor.as_deref()),
            d.device_type
                .map(|t| t.as_str())
                .unwrap_or_default()
                .to_string(),
            text(d.os.as_deref()),
            text(d.location_name.as_deref()),
            text(Some(&d.tags.join("; "))),
            text(d.comments.as_deref()),
            d.static_ip.to_string(),
            d.watched.to_string(),
            d.known.to_string(),
            d.online.to_string(),
            time(d.first_seen),
            time(d.last_seen),
        ])?;
    }
    w.into_inner().map_err(|e| e.into_error().into())
}

/// Get a device
#[utoipa::path(
    get,
    path = "/devices/{id}",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = Device),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Device>> {
    db.get_device(id)
        .await?
        .map(|d| Json(enrich(&oui, d)))
        .ok_or_else(|| not_found(id))
}

/// UPnP details of a device
///
/// The UPnP root devices the device announced over SSDP, with what their
/// descriptions say (name, manufacturer, model) and the description itself.
/// Empty if it announced none.
#[utoipa::path(
    get,
    path = "/devices/{id}/upnp",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = Vec<UpnpDevice>),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device_upnp(
    State(db): State<Db>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<UpnpDevice>>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(db.upnp_devices(id).await?))
}

/// mDNS details of a device
///
/// The host names and DNS-SD services (Bonjour) the device announced, with
/// their TXT records. Empty lists if it announced none.
#[utoipa::path(
    get,
    path = "/devices/{id}/mdns",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = MdnsDetails),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device_mdns(
    State(db): State<Db>,
    Path(id): Path<i64>,
) -> ApiResult<Json<MdnsDetails>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(db.mdns_details(id).await?))
}

/// Router details of a device
///
/// What the router (e.g. a Deco mesh) reported about the device in its
/// latest poll: its name there, how and where it is connected, its address
/// reservation, and, for the router's own units, model, role and firmware.
#[utoipa::path(
    get,
    path = "/devices/{id}/router",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = RouterDetails),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device_router(
    State(db): State<Db>,
    Path(id): Path<i64>,
) -> ApiResult<Json<RouterDetails>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(db.router_details(id).await?))
}

/// DHCP details of a device
///
/// The DHCP messages its MACs broadcast (latest per MAC): host name, vendor
/// class, parameter request list (its fingerprint) and the operating system
/// guessed from them. Empty if none was seen.
#[utoipa::path(
    get,
    path = "/devices/{id}/dhcp",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = Vec<DhcpClient>),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device_dhcp(
    State(db): State<Db>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<DhcpClient>>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(db.dhcp_clients(id).await?))
}

/// A device added by hand, e.g. one that is rarely online.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDevice {
    #[schema(example = "Living room speaker")]
    name: Option<String>,
    /// One or more MAC addresses (any common notation).
    #[schema(example = json!(["aa:bb:cc:dd:ee:ff"]))]
    macs: Vec<String>,
    #[schema(example = "192.168.1.20")]
    ip: Option<String>,
    location_id: Option<i64>,
    comments: Option<String>,
    /// The address is reserved for this device. `true` marks it as set by
    /// you; `false` (the default) leaves it to the router integration.
    #[serde(default)]
    static_ip: bool,
    #[serde(default)]
    watched: bool,
    /// Minutes the device may be offline before a down alert (watched
    /// devices); omit or `null` to use the `alert_down_grace_minutes` setting.
    #[schema(minimum = 0, maximum = 10080)]
    alert_grace_minutes: Option<u32>,
    /// Whether you recognize the device. Defaults to `true` for devices added by hand.
    #[serde(default = "default_true")]
    known: bool,
    /// Tag names; unknown tags are created.
    #[serde(default)]
    #[schema(example = json!(["IoT"]))]
    tags: Vec<String>,
    /// Kind of device; omit or `null` to detect it automatically.
    device_type: Option<DeviceType>,
}

fn default_true() -> bool {
    true
}

/// Add a device
#[utoipa::path(
    post,
    path = "/devices",
    tag = "devices",
    request_body = CreateDevice,
    responses(
        (status = 201, body = Device),
        (status = 400, body = ErrorBody),
        (status = 409, description = "A MAC already belongs to another device", body = ErrorBody),
    ),
)]
async fn create_device(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Json(req): Json<CreateDevice>,
) -> ApiResult<(StatusCode, Json<Device>)> {
    if req.macs.is_empty() {
        return Err(ApiError::BadRequest(
            "at least one MAC address is required".into(),
        ));
    }
    let mut macs = req
        .macs
        .iter()
        .map(|m| {
            mac::normalize(m)
                .ok_or_else(|| ApiError::BadRequest(format!("invalid MAC address: {m}")))
        })
        .collect::<ApiResult<Vec<_>>>()?;
    macs.sort();
    macs.dedup();

    let ip = clean(req.ip);
    if let Some(ip) = &ip {
        ip.parse::<IpAddr>()
            .map_err(|_| ApiError::BadRequest(format!("invalid IP address: {ip}")))?;
    }
    if let Some(id) = req.location_id {
        check_location(&db, id).await?;
    }
    let name = clean(req.name);
    let tags = validate_tags(req.tags)?;
    check_grace(req.alert_grace_minutes)?;
    let device = db
        .create_device(NewDevice {
            name_source: name.as_ref().map(|_| "user".into()),
            name,
            location_id: req.location_id,
            comments: clean(req.comments),
            macs,
            ip,
            static_ip: req.static_ip,
            static_ip_source: req.static_ip.then(|| "user".into()),
            watched: req.watched,
            alert_grace_minutes: req.alert_grace_minutes,
            known: req.known,
            tags,
            device_type: req.device_type,
        })
        .await
        .map_err(|e| match ApiError::from(e) {
            ApiError::Conflict(_) => {
                ApiError::Conflict("a MAC address already belongs to another device".into())
            }
            other => other,
        })?;
    Ok((StatusCode::CREATED, Json(enrich(&oui, device))))
}

/// Changes to a device. Omitted fields are left as they are; `null` clears a field.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateDevice {
    /// Setting a name marks it as user-set, so automatic sources never
    /// overwrite it. `null` or `""` clears it and lets automatic names fill in again.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>, example = "Office printer")]
    name: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i64>)]
    location_id: Option<Option<i64>>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    comments: Option<Option<String>>,
    /// Setting it marks it as user-set, so the router integration never
    /// changes it. `null` hands it back to the router (DHCP reservations),
    /// which sets it at its next poll.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<bool>)]
    static_ip: Option<Option<bool>>,
    watched: Option<bool>,
    /// Minutes the device may be offline before a down alert; `null` uses
    /// the `alert_down_grace_minutes` setting.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<u32>, minimum = 0, maximum = 10080)]
    alert_grace_minutes: Option<Option<u32>>,
    /// Mark the device as recognized (or not).
    known: Option<bool>,
    /// Replaces the device's tags; unknown tags are created, tags no device
    /// uses any more are deleted.
    #[schema(example = json!(["IoT", "family"]))]
    tags: Option<Vec<String>>,
    /// Kind of device; `null` switches back to automatic detection.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<DeviceType>)]
    device_type: Option<Option<DeviceType>>,
}

/// Update a device
#[utoipa::path(
    patch,
    path = "/devices/{id}",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    request_body = UpdateDevice,
    responses(
        (status = 200, body = Device),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
)]
async fn update_device(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateDevice>,
) -> ApiResult<Json<Device>> {
    let current = db.get_device(id).await?.ok_or_else(|| not_found(id))?;
    let mut changes = DeviceChanges::from(&current);

    if let Some(name) = req.name {
        changes.name = clean(name);
        changes.name_source = changes.name.as_ref().map(|_| "user".into());
    }
    if let Some(location_id) = req.location_id {
        if let Some(lid) = location_id {
            check_location(&db, lid).await?;
        }
        changes.location_id = location_id;
    }
    if let Some(comments) = req.comments {
        changes.comments = clean(comments);
    }
    if let Some(v) = req.static_ip {
        changes.static_ip = v.unwrap_or(false);
        changes.static_ip_source = v.map(|_| "user".into());
    }
    if let Some(v) = req.watched {
        changes.watched = v;
    }
    if let Some(v) = req.alert_grace_minutes {
        check_grace(v)?;
        changes.alert_grace_minutes = v;
    }
    if let Some(v) = req.known {
        changes.known = v;
    }
    if let Some(tags) = req.tags {
        changes.tags = validate_tags(tags)?;
    }
    if let Some(kind) = req.device_type {
        changes.device_type = kind;
    }

    db.update_device(id, changes)
        .await?
        .map(|d| Json(enrich(&oui, d)))
        .ok_or_else(|| not_found(id))
}

/// Delete a device
///
/// Removes the device, its MACs and its history. If it is still on the
/// network it shows up again as a new device.
#[utoipa::path(
    delete,
    path = "/devices/{id}",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, body = ErrorBody),
    ),
)]
async fn delete_device(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if db.delete_device(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

const MAX_TAGS: usize = 50;
const MAX_TAG_LEN: usize = 50;

/// Trims tag names and drops blanks and duplicates (ignoring case, first
/// spelling wins).
pub(super) fn validate_tags(tags: Vec<String>) -> ApiResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags {
        let tag = tag.trim();
        if tag.is_empty() || out.iter().any(|t| t.to_lowercase() == tag.to_lowercase()) {
            continue;
        }
        if tag.chars().count() > MAX_TAG_LEN {
            return Err(ApiError::BadRequest(format!(
                "tag \"{tag}\" is longer than {MAX_TAG_LEN} characters"
            )));
        }
        out.push(tag.to_string());
    }
    if out.len() > MAX_TAGS {
        return Err(ApiError::BadRequest(format!(
            "a device can have at most {MAX_TAGS} tags"
        )));
    }
    Ok(out)
}

fn check_grace(minutes: Option<u32>) -> ApiResult<()> {
    let range = Settings::GRACE_RANGE;
    match minutes {
        Some(m) if !range.contains(&m) => Err(ApiError::BadRequest(format!(
            "alert_grace_minutes must be between {} and {}",
            range.start(),
            range.end()
        ))),
        _ => Ok(()),
    }
}

async fn check_location(db: &Db, id: i64) -> ApiResult<()> {
    if db.location_exists(id).await? {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!(
            "location {id} does not exist"
        )))
    }
}

fn not_found(id: i64) -> ApiError {
    ApiError::NotFound(format!("device {id} not found"))
}

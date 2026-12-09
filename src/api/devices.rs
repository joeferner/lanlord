use std::net::IpAddr;

use axum::{
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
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
    alerts::Alerter,
    db::{
        BulkDeviceChanges, Db, Device, DeviceChanges, DhcpClient, MdnsDetails, NewDevice,
        ProbeResult, RouterDetails, Settings, UpnpDevice,
    },
    device_type::DeviceType,
    mac,
    oui::Oui,
    probe::{ProbeState, Prober, RescanError},
    wake::{WakeError, Waker},
};

/// See [`Device::enrich`].
pub(super) fn enrich(oui: &Oui, device: Device) -> Device {
    device.enrich(oui)
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_devices, create_device))
        .routes(routes!(export_devices_csv))
        .routes(routes!(bulk_update_devices))
        .routes(routes!(bulk_delete_devices))
        .routes(routes!(get_device, update_device, delete_device))
        .routes(routes!(get_device_upnp))
        .routes(routes!(get_device_mdns))
        .routes(routes!(get_device_router))
        .routes(routes!(get_device_dhcp))
        .routes(routes!(get_connected_devices))
        .routes(routes!(get_device_probes))
        .routes(routes!(rescan_device))
        .routes(routes!(wake_device))
        .routes(routes!(merge_device))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum PresenceFilter {
    Online,
    Offline,
}

/// Where a device is: on the IP network, or a Z-Wave node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum NetworkFilter {
    /// Not a Z-Wave node: found on the network, or added by hand.
    Lan,
    /// A Z-Wave node from Z-Wave JS UI.
    Zwave,
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeviceQuery {
    /// Only online or only offline devices. Devices without a MAC or Z-Wave
    /// node (added by hand, e.g. an unmanaged switch) are never online or
    /// offline: they are left out of both.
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
    /// Only devices last seen more than this many days ago. Devices never
    /// seen (added by hand) are left out.
    not_seen_days: Option<u32>,
    /// Only devices connected to this device (a switch, router or access
    /// point).
    connected_to_id: Option<i64>,
    /// Only devices from this vendor (ignoring case): the MAC vendor, or the
    /// manufacturer the device reports when the MAC has none.
    vendor: Option<String>,
    /// Only devices of this kind (`device_type`).
    #[param(inline)]
    device_type: Option<DeviceType>,
    /// Only Z-Wave nodes (`zwave`) or only other devices (`lan`).
    #[param(inline)]
    network: Option<NetworkFilter>,
    /// Only devices whose name, IP, MAC, vendor, manufacturer, model,
    /// location, tags or comments contain this text (ignoring case). Part of
    /// a MAC matches in any notation: `AA-BB-CC`, `aabb.cc` or `aa:bb:cc`.
    q: Option<String>,
    /// `true`: only the devices hidden by the ignore list. They are left
    /// out otherwise.
    ignored: Option<bool>,
}

impl DeviceQuery {
    fn matches(&self, d: &Device, now: DateTime<Utc>) -> bool {
        let tag = self.tag.as_deref().map(|t| t.trim().to_lowercase());
        let vendor = self.vendor.as_deref().map(|v| v.trim().to_lowercase());
        let seen_before = self
            .not_seen_days
            .map(|days| now - chrono::Duration::days(days.into()));
        let q = self
            .q
            .as_deref()
            .map(|q| q.trim().to_lowercase())
            .filter(|q| !q.is_empty());
        d.ignored == self.ignored.unwrap_or(false)
            && self
                .status
                .is_none_or(|s| d.tracked() && d.online == (s == PresenceFilter::Online))
            && self.location_id.is_none_or(|l| d.location_id == Some(l))
            && self
                .has_location
                .is_none_or(|h| d.location_id.is_some() == h)
            && self.known.is_none_or(|k| d.known == k)
            && self.random_mac.is_none_or(|r| d.random_mac == r)
            && tag.is_none_or(|t| d.tags.iter().any(|dt| dt.to_lowercase() == t))
            && seen_before.is_none_or(|before| d.last_seen.is_some_and(|seen| seen < before))
            && self
                .connected_to_id
                .is_none_or(|c| d.connected_to_id == Some(c))
            && vendor.is_none_or(|v| {
                d.vendor
                    .as_ref()
                    .or(d.manufacturer.as_ref())
                    .is_some_and(|dv| dv.to_lowercase() == v)
            })
            && self.device_type.is_none_or(|t| d.device_type == Some(t))
            && self
                .network
                .is_none_or(|n| d.zwave.is_some() == (n == NetworkFilter::Zwave))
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
                    || mac_search(&q)
                        .is_some_and(|hex| d.macs.iter().any(|m| m.replace(':', "").contains(&hex)))
            })
    }
}

/// The hex digits of a search that looks like (part of) a MAC in any
/// notation, `AA-BB-CC`, `aabb.ccdd` or `AABBCC`, to match MACs whatever
/// their separators. It needs a separator or at least 6 digits, so that
/// words such as `cafe` or `bed` still only match as text, and digits and
/// dots alone are an IP address search.
fn mac_search(q: &str) -> Option<String> {
    if q.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let hex: String = q
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    let separated = hex.len() != q.len();
    (hex.len() >= 2 && hex.chars().all(|c| c.is_ascii_hexdigit()) && (separated || hex.len() >= 6))
        .then(|| hex.to_ascii_lowercase())
}

/// The devices that match `q`, enriched.
async fn filtered_devices(db: &Db, oui: &Oui, q: &DeviceQuery) -> ApiResult<Vec<Device>> {
    let now = Utc::now();
    Ok(db
        .list_devices()
        .await?
        .into_iter()
        .map(|d| enrich(oui, d))
        .filter(|d| q.matches(d, now))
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

const CSV_HEADER: [&str; 18] = [
    "name",
    "macs",
    "ip",
    "vendor",
    "type",
    "os",
    "location",
    "connected_to",
    "connected_port",
    "tags",
    "comments",
    "web_url",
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
            text(d.connected_to_name.as_deref()),
            text(d.connected_port.as_deref()),
            text(Some(&d.tags.join("; "))),
            text(d.comments.as_deref()),
            text(d.web_url.as_deref()),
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

/// A device's active probes: where it is in the queue and what they found.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceProbes {
    /// Where the device is in the probe queue.
    pub state: ProbeState,
    /// The probes this server can run, e.g. `nmap`, whether or not they are
    /// turned off (`disabled_probes`). Empty if none can: a rescan then only
    /// reads UPnP descriptions again.
    #[schema(example = json!(["nmap"]))]
    pub available: Vec<String>,
    /// Whether a rescan can be asked for: `false` if scanning is disabled in
    /// the configuration, or there is nothing to do (no probe that can run
    /// is turned on, and SSDP is off).
    pub rescan_enabled: bool,
    /// The latest run of each probe, by probe name.
    pub results: Vec<ProbeResult>,
}

async fn device_probes(db: &Db, prober: &Prober, id: i64) -> ApiResult<DeviceProbes> {
    let settings = db.settings().await?;
    Ok(DeviceProbes {
        state: prober.state(id),
        available: prober.probe_names().into_iter().map(String::from).collect(),
        rescan_enabled: prober.enabled() && rescan_has_work(prober, &settings),
        results: db.probe_results(id).await?,
    })
}

/// Whether a rescan would do anything: run probes or refetch UPnP descriptions.
fn rescan_has_work(prober: &Prober, settings: &Settings) -> bool {
    !prober.enabled_probe_names(settings).is_empty() || settings.ssdp_enabled
}

/// Active probes of a device
///
/// Whether the device is waiting for or being probed, and the latest result
/// of each probe (nmap, SNMP, ...) with its raw output.
#[utoipa::path(
    get,
    path = "/devices/{id}/probes",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = DeviceProbes),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_device_probes(
    State(db): State<Db>,
    State(prober): State<Prober>,
    Path(id): Path<i64>,
) -> ApiResult<Json<DeviceProbes>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(device_probes(&db, &prober, id).await?))
}

/// Rescan a device
///
/// Queues the device for its active probes (those not in `disabled_probes`)
/// and fetches its UPnP descriptions again (unless `ssdp_enabled` is
/// off), ahead of newly found devices. Probes run one device at a time, so
/// this returns at once: poll `GET /devices/{id}/probes` until `state` is
/// `idle`. A device already waiting is not queued twice.
#[utoipa::path(
    post,
    path = "/devices/{id}/rescan",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 202, description = "Queued", body = DeviceProbes),
        (status = 404, body = ErrorBody),
        (status = 409, description = "The device has no IP address, there is nothing to do (probing and SSDP are off), or scanning is disabled", body = ErrorBody),
    ),
)]
async fn rescan_device(
    State(db): State<Db>,
    State(prober): State<Prober>,
    Path(id): Path<i64>,
) -> ApiResult<(StatusCode, Json<DeviceProbes>)> {
    let device = db.get_device(id).await?.ok_or_else(|| not_found(id))?;
    if device.ip.is_none() {
        return Err(ApiError::Conflict(
            "the device has no IP address to probe".into(),
        ));
    }
    if !rescan_has_work(&prober, &db.settings().await?) {
        return Err(ApiError::Conflict(
            "nothing to rescan: every active probe and UPnP (SSDP) are turned off in the settings"
                .into(),
        ));
    }
    prober.rescan(id).map_err(|e| match e {
        RescanError::Disabled => ApiError::Conflict(e.to_string()),
    })?;
    Ok((
        StatusCode::ACCEPTED,
        Json(device_probes(&db, &prober, id).await?),
    ))
}

/// Where a Wake-on-LAN packet went.
#[derive(Debug, Serialize, ToSchema)]
pub struct WakeSent {
    /// The broadcast address and port the packets were sent to.
    #[schema(example = "192.168.1.255:9")]
    pub sent_to: String,
    /// The MACs a magic packet was sent for: all of the device's.
    pub macs: Vec<String>,
}

/// Wake a device
///
/// Sends a Wake-on-LAN magic packet for each of the device's MACs as a UDP
/// broadcast to port 9 on the scanned subnet. The device must have
/// Wake-on-LAN turned on (in its BIOS or network settings) and be on the
/// same network segment; there is no answer, so whether it woke shows only
/// when it next comes online.
#[utoipa::path(
    post,
    path = "/devices/{id}/wake",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, description = "Sent", body = WakeSent),
        (status = 404, body = ErrorBody),
        (status = 409, description = "The device has no MAC address, or the network interface or subnet cannot be found", body = ErrorBody),
    ),
)]
async fn wake_device(
    State(db): State<Db>,
    State(waker): State<Waker>,
    Path(id): Path<i64>,
) -> ApiResult<Json<WakeSent>> {
    let device = db.get_device(id).await?.ok_or_else(|| not_found(id))?;
    if device.macs.is_empty() {
        return Err(ApiError::Conflict(
            "the device has no MAC address to wake".into(),
        ));
    }
    let to = waker.wake(&device.macs).await.map_err(|e| match e {
        WakeError::NoNetwork(_) => ApiError::Conflict(e.to_string()),
        WakeError::BadMac(_) | WakeError::Send(_) => ApiError::Internal(e.into()),
    })?;
    tracing::info!(device = id, macs = ?device.macs, %to, "sent Wake-on-LAN packet");
    Ok(Json(WakeSent {
        sent_to: to.to_string(),
        macs: device.macs,
    }))
}

/// A device added by hand, e.g. one that is rarely online.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDevice {
    #[schema(example = "Living room speaker")]
    name: Option<String>,
    /// MAC addresses (any common notation). May be empty for a device that
    /// is never seen on the network, e.g. an unmanaged switch: it then needs
    /// a name, has no IP, is never online or offline and cannot be watched.
    #[serde(default)]
    #[schema(example = json!(["aa:bb:cc:dd:ee:ff"]))]
    macs: Vec<String>,
    #[schema(example = "192.168.1.20")]
    ip: Option<String>,
    location_id: Option<i64>,
    /// The device this one is plugged into or connected to (a switch,
    /// router or access point). Marks the link as set by you.
    connected_to_id: Option<i64>,
    /// Port on that device, free text, e.g. `3`. Needs `connected_to_id`.
    #[schema(example = "3")]
    connected_port: Option<String>,
    comments: Option<String>,
    /// The device's own web UI, shown as a link. `http://` is added if no
    /// scheme is given; only `http` and `https` are accepted.
    #[schema(example = "https://nas.lan:5001/")]
    web_url: Option<String>,
    /// The address is reserved for this device. `true` marks it as set by
    /// you; `false` (the default) leaves it to the router integration.
    #[serde(default)]
    static_ip: bool,
    #[serde(default)]
    watched: bool,
    /// Publish its presence over MQTT (see `GET /mqtt`).
    #[serde(default)]
    mqtt_publish: bool,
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
    if macs.is_empty() {
        if clean(req.name.clone()).is_none() {
            return Err(ApiError::BadRequest(
                "a device without a MAC address needs a name".into(),
            ));
        }
        if ip.is_some() {
            return Err(ApiError::BadRequest(
                "a device without a MAC address cannot have an IP address".into(),
            ));
        }
        if req.watched {
            return Err(ApiError::BadRequest(NO_MAC_WATCH.into()));
        }
    }
    if let Some(id) = req.location_id {
        check_location(&db, id).await?;
    }
    let connected_port = check_port(req.connected_port)?;
    if connected_port.is_some() && req.connected_to_id.is_none() {
        return Err(ApiError::BadRequest(NO_PORT_WITHOUT_LINK.into()));
    }
    if let Some(parent) = req.connected_to_id {
        check_connection(&db, None, parent).await?;
    }
    let name = clean(req.name);
    let tags = validate_tags(req.tags)?;
    let web_url = check_web_url(req.web_url)?;
    check_grace(req.alert_grace_minutes)?;
    let device = db
        .create_device(NewDevice {
            name_source: name.as_ref().map(|_| "user".into()),
            name,
            location_id: req.location_id,
            connected_to_id: req.connected_to_id,
            connected_port,
            connected_source: req.connected_to_id.map(|_| "user".into()),
            comments: clean(req.comments),
            web_url,
            macs,
            ip,
            static_ip: req.static_ip,
            static_ip_source: req.static_ip.then(|| "user".into()),
            watched: req.watched,
            mqtt_publish: req.mqtt_publish,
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
    /// The device this one is plugged into or connected to (a switch,
    /// router or access point). Setting it marks the link as set by you, so
    /// the router integration never changes it, and clears the port unless
    /// `connected_port` is given too. `null` clears the link and its port
    /// and hands it back to the router integration, which fills in Wi-Fi
    /// clients at its next poll.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i64>)]
    connected_to_id: Option<Option<i64>>,
    /// Port on the device it is connected to, free text, e.g. `3`; `null`
    /// or `""` clears it. Needs a link; setting it marks the link as set by you.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>, example = "3")]
    connected_port: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    comments: Option<Option<String>>,
    /// The device's own web UI, shown as a link; `null` or `""` clears it.
    /// `http://` is added if no scheme is given; only `http` and `https`
    /// are accepted.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>, example = "https://nas.lan:5001/")]
    web_url: Option<Option<String>>,
    /// Setting it marks it as user-set, so the router integration never
    /// changes it. `null` hands it back to the router (DHCP reservations),
    /// which sets it at its next poll.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<bool>)]
    static_ip: Option<Option<bool>>,
    watched: Option<bool>,
    /// Publish its presence over MQTT, for presence detection elsewhere
    /// (Home Assistant and others; see `GET /mqtt`).
    mqtt_publish: Option<bool>,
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
        if changes.name.is_none() && !current.tracked() {
            return Err(ApiError::BadRequest(
                "a device without a MAC address needs a name".into(),
            ));
        }
        changes.name_source = changes.name.as_ref().map(|_| "user".into());
    }
    if let Some(location_id) = req.location_id {
        if let Some(lid) = location_id {
            check_location(&db, lid).await?;
        }
        changes.location_id = location_id;
    }
    if let Some(parent) = req.connected_to_id {
        if let Some(pid) = parent {
            if current.connected_to_id != Some(pid) {
                check_connection(&db, Some(id), pid).await?;
                changes.connected_port = None;
            }
            changes.connected_source = Some("user".into());
        } else {
            changes.connected_port = None;
            changes.connected_source = None;
        }
        changes.connected_to_id = parent;
    }
    if let Some(port) = req.connected_port {
        let port = check_port(port)?;
        if port.is_some() && changes.connected_to_id.is_none() {
            return Err(ApiError::BadRequest(NO_PORT_WITHOUT_LINK.into()));
        }
        if changes.connected_to_id.is_some() {
            changes.connected_source = Some("user".into());
        }
        changes.connected_port = port;
    }
    if let Some(comments) = req.comments {
        changes.comments = clean(comments);
    }
    if let Some(url) = req.web_url {
        changes.web_url = check_web_url(url)?;
    }
    if let Some(v) = req.static_ip {
        changes.static_ip = v.unwrap_or(false);
        changes.static_ip_source = v.map(|_| "user".into());
    }
    if let Some(v) = req.watched {
        if v && !current.watched && !current.tracked() {
            return Err(ApiError::BadRequest(NO_MAC_WATCH.into()));
        }
        changes.watched = v;
    }
    if let Some(v) = req.mqtt_publish {
        changes.mqtt_publish = v;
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
/// network it shows up again as a new device. Refused while other devices
/// are connected to it: move them first.
#[utoipa::path(
    delete,
    path = "/devices/{id}",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, body = ErrorBody),
        (status = 409, description = "Other devices are connected to it", body = ErrorBody),
    ),
)]
async fn delete_device(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let children = db.connected_device_names(id).await?;
    if !children.is_empty() {
        let names: Vec<String> = children
            .iter()
            .map(|(cid, name)| name.clone().unwrap_or_else(|| format!("device {cid}")))
            .collect();
        return Err(ApiError::Conflict(format!(
            "{} connected to this device ({}); move {} to another device first",
            if names.len() == 1 {
                "1 device is".to_string()
            } else {
                format!("{} devices are", names.len())
            },
            names.join(", "),
            if names.len() == 1 { "it" } else { "them" },
        )));
    }
    if db.delete_device(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

/// Most devices one bulk request may name.
const MAX_BULK_IDS: usize = 5000;

fn check_bulk_ids(ids: &[i64]) -> ApiResult<()> {
    if ids.is_empty() {
        return Err(ApiError::BadRequest("no devices given".into()));
    }
    if ids.len() > MAX_BULK_IDS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_BULK_IDS} devices at once"
        )));
    }
    Ok(())
}

/// The same changes for many devices. Omitted fields are left as they are;
/// `null` clears a field.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkUpdateDevices {
    /// The devices to change (at most 5000).
    #[schema(example = json!([12, 15]))]
    ids: Vec<i64>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<i64>)]
    location_id: Option<Option<i64>>,
    known: Option<bool>,
    /// Devices without a MAC cannot be watched: they are skipped.
    watched: Option<bool>,
    /// Kind of device; `null` switches back to automatic detection.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<DeviceType>)]
    device_type: Option<Option<DeviceType>>,
    /// Tags added to each device, keeping its other tags; unknown tags are created.
    #[serde(default)]
    #[schema(example = json!(["IoT"]))]
    add_tags: Vec<String>,
    /// Tags removed from each device (ignoring case); tags no device uses
    /// any more are deleted.
    #[serde(default)]
    remove_tags: Vec<String>,
}

/// A device a bulk request left out, or a change it left out for that device.
#[derive(Debug, Serialize, ToSchema)]
pub struct BulkSkipped {
    id: i64,
    #[schema(example = "no MAC address to watch")]
    reason: String,
}

/// Result of a bulk update.
#[derive(Debug, Serialize, ToSchema)]
pub struct BulkUpdateResult {
    /// Number of devices changed.
    updated: usize,
    /// Devices not found, and changes not made on a device (it is still
    /// counted in `updated` if other changes were).
    skipped: Vec<BulkSkipped>,
}

/// Result of a bulk delete.
#[derive(Debug, Serialize, ToSchema)]
pub struct BulkDeleteResult {
    /// Number of devices deleted.
    deleted: usize,
    /// Devices not found or kept.
    skipped: Vec<BulkSkipped>,
}

/// Which devices to delete.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BulkDeleteDevices {
    /// The devices to delete (at most 5000).
    #[schema(example = json!([12, 15]))]
    ids: Vec<i64>,
}

/// Update many devices
///
/// Sets location, known, watched or type, and adds or removes tags, on
/// every device given, in one go. Invalid input changes nothing; a device
/// that does not exist, or a change that does not apply to one device, is
/// listed in `skipped` and the rest still apply.
#[utoipa::path(
    post,
    path = "/devices/bulk-update",
    tag = "devices",
    request_body = BulkUpdateDevices,
    responses(
        (status = 200, body = BulkUpdateResult),
        (status = 400, body = ErrorBody),
    ),
)]
async fn bulk_update_devices(
    State(db): State<Db>,
    Json(req): Json<BulkUpdateDevices>,
) -> ApiResult<Json<BulkUpdateResult>> {
    check_bulk_ids(&req.ids)?;
    if let Some(Some(lid)) = req.location_id {
        check_location(&db, lid).await?;
    }
    let changes = BulkDeviceChanges {
        location_id: req.location_id,
        known: req.known,
        watched: req.watched,
        device_type: req.device_type,
        add_tags: validate_tags(req.add_tags)?,
        remove_tags: validate_tags(req.remove_tags)?,
    };
    let mut ids = req.ids;
    ids.sort_unstable();
    ids.dedup();
    let out = db.bulk_update_devices(&ids, &changes, MAX_TAGS).await?;
    let mut skipped: Vec<BulkSkipped> = Vec::new();
    let mut skip = |list: Vec<i64>, reason: &str| {
        skipped.extend(list.into_iter().map(|id| BulkSkipped {
            id,
            reason: reason.into(),
        }));
    };
    skip(out.missing, "not found");
    skip(out.no_mac, NO_MAC_WATCH);
    skip(
        out.too_many_tags,
        &format!("tags not added: more than {MAX_TAGS} tags"),
    );
    skipped.sort_by_key(|s| s.id);
    Ok(Json(BulkUpdateResult {
        updated: out.updated.len(),
        skipped,
    }))
}

/// Delete many devices
///
/// Removes the devices, their MACs and their history in one go. Devices
/// still on the network show up again as new. A device that other devices
/// are connected to is deleted only if they are deleted too; otherwise it
/// is listed in `skipped`.
#[utoipa::path(
    post,
    path = "/devices/bulk-delete",
    tag = "devices",
    request_body = BulkDeleteDevices,
    responses(
        (status = 200, body = BulkDeleteResult),
        (status = 400, body = ErrorBody),
    ),
)]
async fn bulk_delete_devices(
    State(db): State<Db>,
    Json(req): Json<BulkDeleteDevices>,
) -> ApiResult<Json<BulkDeleteResult>> {
    check_bulk_ids(&req.ids)?;
    let out = db.bulk_delete_devices(&req.ids).await?;
    let mut skipped: Vec<BulkSkipped> = out
        .missing
        .into_iter()
        .map(|id| BulkSkipped {
            id,
            reason: "not found".into(),
        })
        .collect();
    skipped.extend(
        out.has_connected
            .into_iter()
            .map(|(id, names)| BulkSkipped {
                id,
                reason: format!("devices are connected to it: {}", names.join(", ")),
            }),
    );
    skipped.sort_by_key(|s| s.id);
    Ok(Json(BulkDeleteResult {
        deleted: out.deleted.len(),
        skipped,
    }))
}

/// Which device to merge.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MergeDevice {
    /// The device merged into this one and then deleted, e.g. the same phone
    /// seen again under a new private MAC.
    source_id: i64,
}

/// Merge a device into this one
///
/// Moves the source device's MACs, history and tags to this device, then
/// deletes the source. What is known per MAC (automatic names, router,
/// UPnP, mDNS and DHCP details) moves with its MAC, and devices connected
/// to the source are connected to this one. Probe results are kept from
/// whichever device ran each probe last. This device keeps its own name,
/// location, comments, type, known and watched flags, grace period and
/// link; the source's are dropped. Presence is combined: online if either
/// is, and the IP of the one seen last. A `merged` event records it. A
/// down alert sent for either device is followed by a "back up" alert once
/// this device is online (right away if it is) and watched.
///
/// Merges are never automatic and cannot be undone: a wrong merge mixes
/// two devices' history.
#[utoipa::path(
    post,
    path = "/devices/{id}/merge",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID: the device that stays")),
    request_body = MergeDevice,
    responses(
        (status = 200, description = "The merged device", body = Device),
        (status = 400, description = "The source is this device or does not exist", body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
)]
async fn merge_device(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    State(alerter): State<Alerter>,
    Path(id): Path<i64>,
    Json(req): Json<MergeDevice>,
) -> ApiResult<Json<Device>> {
    if req.source_id == id {
        return Err(ApiError::BadRequest(
            "a device cannot be merged into itself".into(),
        ));
    }
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    if db.get_device(req.source_id).await?.is_none() {
        return Err(ApiError::BadRequest(format!(
            "device {} does not exist",
            req.source_id
        )));
    }
    let merged = db
        .merge_devices(id, req.source_id)
        .await?
        .ok_or_else(|| not_found(id))?;
    // A down alert the merge carried over may be answered now.
    alerter.check();
    Ok(Json(enrich(&oui, merged)))
}

/// List the devices connected to a device
///
/// The devices whose `connected_to_id` is this device, by port (numbers in
/// numeric order) and then name.
#[utoipa::path(
    get,
    path = "/devices/{id}/connected",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = Vec<Device>),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_connected_devices(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<Device>>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    let mut devices: Vec<Device> = db
        .list_devices()
        .await?
        .into_iter()
        .filter(|d| d.connected_to_id == Some(id) && !d.ignored)
        .map(|d| enrich(&oui, d))
        .collect();
    devices.sort_by_cached_key(|d| {
        (
            port_sort_key(d.connected_port.as_deref()),
            d.name.as_deref().map(str::to_lowercase),
            d.id,
        )
    });
    Ok(Json(devices))
}

/// Sorts ports with a number first, by that number (`2` before `10`), then
/// the others as text, then devices without a port.
fn port_sort_key(port: Option<&str>) -> (u8, u64, String) {
    let Some(port) = port else {
        return (2, 0, String::new());
    };
    let digits: String = port
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    match digits.parse::<u64>() {
        Ok(n) => (0, n, port.to_lowercase()),
        Err(_) => (1, 0, port.to_lowercase()),
    }
}

pub(super) const NO_MAC_WATCH: &str = "a device without a MAC address cannot be watched";
const NO_PORT_WITHOUT_LINK: &str = "set connected_to_id to give a port";
const MAX_PORT_LEN: usize = 50;
/// How far up the chain of links a loop is looked for.
const MAX_LINK_DEPTH: usize = 32;

const MAX_WEB_URL_LEN: usize = 2048;

/// A device's web UI link: trimmed, `http://` added when there is no
/// scheme, and only `http` or `https`, so the link can never run script
/// (`javascript:`) when clicked. Empty clears it.
pub(super) fn check_web_url(url: Option<String>) -> ApiResult<Option<String>> {
    let Some(url) = clean(url) else {
        return Ok(None);
    };
    if url.chars().count() > MAX_WEB_URL_LEN {
        return Err(ApiError::BadRequest(format!(
            "web_url is longer than {MAX_WEB_URL_LEN} characters"
        )));
    }
    let url = if url.contains("://") {
        url
    } else {
        format!("http://{url}")
    };
    match url::Url::parse(&url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host().is_some() => Ok(Some(url)),
        _ => Err(ApiError::BadRequest(format!(
            "web_url is not an http or https URL: {url}"
        ))),
    }
}

pub(super) fn check_port(port: Option<String>) -> ApiResult<Option<String>> {
    let port = clean(port);
    if port
        .as_ref()
        .is_some_and(|p| p.chars().count() > MAX_PORT_LEN)
    {
        return Err(ApiError::BadRequest(format!(
            "connected_port is longer than {MAX_PORT_LEN} characters"
        )));
    }
    Ok(port)
}

/// Checks that device `id` (`None`: a device being created) may be
/// connected to `parent`: it exists, is not the device itself, and the
/// link makes no loop.
pub(super) async fn check_connection(db: &Db, id: Option<i64>, parent: i64) -> ApiResult<()> {
    if id == Some(parent) {
        return Err(ApiError::BadRequest(
            "a device cannot be connected to itself".into(),
        ));
    }
    if db.get_device(parent).await?.is_none() {
        return Err(ApiError::BadRequest(format!(
            "device {parent} does not exist"
        )));
    }
    let Some(id) = id else { return Ok(()) };
    let mut next = db.connected_to_of(parent).await?;
    for _ in 0..MAX_LINK_DEPTH {
        match next {
            Some(n) if n == id => {
                return Err(ApiError::BadRequest(format!(
                    "device {parent} is connected (directly or not) to this device; that would make a loop"
                )));
            }
            Some(n) => next = db.connected_to_of(n).await?,
            None => return Ok(()),
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::mac_search;

    #[test]
    fn searches_that_look_like_macs() {
        assert_eq!(mac_search("aa-bb-cc").as_deref(), Some("aabbcc"));
        assert_eq!(mac_search("aabb.ccdd").as_deref(), Some("aabbccdd"));
        assert_eq!(mac_search("aabbcc").as_deref(), Some("aabbcc"));
        assert_eq!(mac_search("aa:b").as_deref(), Some("aab"));
        // Words that happen to be hex stay text.
        assert_eq!(mac_search("cafe"), None);
        assert_eq!(mac_search("bed"), None);
        assert_eq!(mac_search("printer"), None);
        assert_eq!(mac_search("192.168.1.5"), None);
        assert_eq!(mac_search("192.168"), None);
        assert_eq!(
            mac_search("123456"),
            None,
            "digits alone: an address search"
        );
        assert_eq!(mac_search("-"), None);
    }
}

//! Alert channels: where alerts are sent. Which alerts are sent at all is in
//! the runtime settings (`alert_*`).

use axum::{Extension, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody, clean,
    error::{ApiError, ApiResult, Json, Path},
    nullable,
};
use crate::{
    alerts::{
        Alerter, ChannelHeader, ChannelKind, EmailSettings, http_client, parse_ca_cert,
        validate_template,
    },
    auth::{Principal, Role},
    db::{
        AlertChannelFields, AlertChannelRow, Db, ScopeEntry, ScopeKind, StoredEmail, StoredHeaders,
    },
};

const MAX_NAME_LEN: usize = 100;
const MAX_CA_CERT_LEN: usize = 64 * 1024;
/// Entries in each of a channel's `only` and `except` lists.
const MAX_SCOPE_ENTRIES: usize = 200;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_channels, create_channel))
        .routes(routes!(update_channel, delete_channel))
        .routes(routes!(test_channel))
        .routes(routes!(test_unsaved_channel))
        .routes(routes!(device_channels))
}

/// Which devices a channel gets alerts about. It applies to alerts about a
/// known device: watched devices going down or up, address changes and
/// opened ports. New-device and DHCP-server alerts are not filtered by it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelDevices {
    /// Only devices matching one of these; `null`: every device. An empty
    /// list matches nothing (e.g. once every tag in it was deleted).
    pub only: Option<Vec<ScopeItem>>,
    /// Devices matching one of these get no alerts here, even if `only`
    /// lists them.
    pub except: Vec<ScopeItem>,
}

/// A tag, location or device in a channel's device list.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScopeItem {
    pub kind: ScopeKind,
    pub id: i64,
    /// The tag's or location's name, or the device's name or IP.
    #[schema(example = "kids")]
    pub name: Option<String>,
}

/// Which devices a channel gets alerts about; see `ChannelDevices`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelDevicesInput {
    /// Only devices matching one of these; omit or `null` for every device.
    #[serde(default)]
    only: Option<Vec<ScopeRef>>,
    /// Devices matching one of these get no alerts here.
    #[serde(default)]
    except: Vec<ScopeRef>,
}

/// A tag, location or device, by ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopeRef {
    kind: ScopeKind,
    id: i64,
}

impl ChannelDevices {
    fn of(row: &AlertChannelRow) -> Self {
        let items = |exclude: bool| {
            row.scope
                .iter()
                .filter(|e| e.exclude == exclude)
                .map(|e| ScopeItem {
                    kind: e.kind,
                    id: e.id,
                    name: e.name.clone(),
                })
                .collect::<Vec<_>>()
        };
        Self {
            only: row.devices_only.then(|| items(false)),
            except: items(true),
        }
    }
}

/// Checks that what the lists name exists, and drops repeats. Returns
/// `devices_only` and the entries to store.
async fn resolve_devices(
    db: &Db,
    input: ChannelDevicesInput,
) -> ApiResult<(bool, Vec<ScopeEntry>)> {
    let devices_only = input.only.is_some();
    let mut entries: Vec<ScopeEntry> = Vec::new();
    for (exclude, list) in [
        (false, input.only.unwrap_or_default()),
        (true, input.except),
    ] {
        if list.len() > MAX_SCOPE_ENTRIES {
            return Err(ApiError::BadRequest(format!(
                "a channel's device list holds at most {MAX_SCOPE_ENTRIES} entries"
            )));
        }
        for r in list {
            if entries
                .iter()
                .any(|e| e.exclude == exclude && e.kind == r.kind && e.id == r.id)
            {
                continue;
            }
            let exists = match r.kind {
                ScopeKind::Tag => db.get_tag(r.id).await?.is_some(),
                ScopeKind::Location => db.location_exists(r.id).await?,
                ScopeKind::Device => db.get_device(r.id).await?.is_some(),
            };
            if !exists {
                let kind = match r.kind {
                    ScopeKind::Tag => "tag",
                    ScopeKind::Location => "location",
                    ScopeKind::Device => "device",
                };
                return Err(ApiError::BadRequest(format!("{kind} {} not found", r.id)));
            }
            entries.push(ScopeEntry {
                kind: r.kind,
                id: r.id,
                exclude,
                name: None,
            });
        }
    }
    Ok((devices_only, entries))
}

/// Where alerts are sent. The token and header values are never returned.
#[derive(Debug, Serialize, ToSchema)]
pub struct AlertChannel {
    pub id: i64,
    #[schema(example = "Phone")]
    pub name: String,
    pub kind: ChannelKind,
    /// Disabled channels get no alerts (test messages still work).
    pub enabled: bool,
    /// Server URL. For email, `smtp://host:port`, from `email`.
    #[schema(example = "https://ntfy.sh")]
    pub url: String,
    /// ntfy topic; `null` for other kinds.
    #[schema(example = "lanlord-alerts")]
    pub topic: Option<String>,
    /// Whether a token is stored.
    pub has_token: bool,
    /// Names of the extra HTTP headers sent; their values are not returned.
    #[schema(example = json!(["P-Access-Token-Id", "P-Access-Token"]))]
    pub headers: Vec<String>,
    /// `false`: any TLS certificate is accepted (self-signed, expired, wrong name).
    pub tls_verify: bool,
    /// PEM certificate(s) of a CA trusted besides the system's.
    pub ca_cert: Option<String>,
    /// Webhook: the request body, with placeholders such as `{ip}`; `null`:
    /// the default JSON body.
    #[schema(example = json!(r#"{"text": "{title} at {ip}"}"#))]
    pub body_template: Option<String>,
    /// Email: the SMTP server and addresses; `null` for other kinds. The
    /// password is the token.
    pub email: Option<EmailSettings>,
    /// Gets new-device alerts.
    pub new_devices: bool,
    /// Gets down/up alerts of watched devices.
    pub watched_devices: bool,
    /// Gets alerts about DHCP servers that are not trusted.
    pub dhcp_servers: bool,
    /// Gets alerts when a device with a static IP changes address.
    pub ip_changes: bool,
    /// Gets alerts when a probe finds ports newly open on a device.
    pub open_ports: bool,
    /// Gets alerts when lanlord cannot reach an integration (Z-Wave JS UI),
    /// and when it is back.
    pub integrations: bool,
    /// Which devices it gets alerts about.
    pub devices: ChannelDevices,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl TryFrom<AlertChannelRow> for AlertChannel {
    type Error = ApiError;

    fn try_from(row: AlertChannelRow) -> ApiResult<Self> {
        let kind = ChannelKind::parse(&row.kind).ok_or_else(|| {
            anyhow::anyhow!("alert channel {} has unknown kind {:?}", row.id, row.kind)
        })?;
        let devices = ChannelDevices::of(&row);
        Ok(Self {
            id: row.id,
            name: row.name,
            kind,
            enabled: row.enabled,
            url: row.url,
            topic: row.topic,
            has_token: row.token.is_some(),
            headers: row.headers.0.into_iter().map(|h| h.name).collect(),
            tls_verify: row.tls_verify,
            ca_cert: row.ca_cert,
            body_template: row.body_template,
            email: row.email.0,
            new_devices: row.new_devices,
            watched_devices: row.watched_devices,
            dhcp_servers: row.dhcp_servers,
            ip_changes: row.ip_changes,
            open_ports: row.open_ports,
            integrations: row.integrations,
            devices,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAlertChannel {
    #[schema(example = "Phone")]
    name: String,
    kind: ChannelKind,
    /// Server URL, e.g. `https://ntfy.sh` or your Gotify server. Not used
    /// for email (the server is in `email`).
    #[schema(example = "https://ntfy.sh")]
    #[serde(default)]
    url: String,
    /// ntfy topic (required for ntfy).
    #[schema(example = "lanlord-alerts")]
    topic: Option<String>,
    /// ntfy access token (optional), Gotify application token (required),
    /// webhook signing secret (optional) or SMTP password (optional).
    token: Option<String>,
    /// Extra HTTP headers, e.g. for a reverse proxy in front of the server.
    #[serde(default)]
    headers: Vec<HeaderInput>,
    /// `false`: accept any TLS certificate.
    #[serde(default = "default_true")]
    tls_verify: bool,
    /// PEM certificate(s) of a CA to trust besides the system's.
    ca_cert: Option<String>,
    /// Webhook: the request body, with placeholders such as `{ip}`. Omit for
    /// the default JSON body.
    body_template: Option<String>,
    /// Email: the SMTP server and addresses (required for email).
    email: Option<EmailSettings>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    new_devices: bool,
    #[serde(default = "default_true")]
    watched_devices: bool,
    #[serde(default = "default_true")]
    dhcp_servers: bool,
    #[serde(default = "default_true")]
    ip_changes: bool,
    #[serde(default = "default_true")]
    open_ports: bool,
    #[serde(default = "default_true")]
    integrations: bool,
    /// Which devices it gets alerts about; omit for every device.
    #[serde(default)]
    devices: ChannelDevicesInput,
}

fn default_true() -> bool {
    true
}

/// An extra HTTP header sent with every request to the server.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeaderInput {
    #[schema(example = "P-Access-Token")]
    name: String,
    /// Omit (or `null`) to keep the value stored for this name.
    value: Option<String>,
}

/// The headers to store: values left out are taken from `stored`.
fn resolve_headers(
    input: Vec<HeaderInput>,
    stored: &[ChannelHeader],
) -> ApiResult<Vec<ChannelHeader>> {
    input
        .into_iter()
        .map(|h| {
            let name = h.name.trim().to_string();
            let value = match h.value {
                Some(v) => v,
                None => stored
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(&name))
                    .map(|s| s.value.clone())
                    .ok_or_else(|| {
                        ApiError::BadRequest(format!("the {name} header needs a value"))
                    })?,
            };
            Ok(ChannelHeader { name, value })
        })
        .collect()
}

/// Changes to a channel. Omitted fields are left as they are.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateAlertChannel {
    name: Option<String>,
    kind: Option<ChannelKind>,
    url: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    topic: Option<Option<String>>,
    /// Omit to keep the stored token; `null` or `""` removes it.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    token: Option<Option<String>>,
    /// Omit to keep the headers; a list replaces them (an entry without a
    /// value keeps that header's stored value).
    headers: Option<Vec<HeaderInput>>,
    tls_verify: Option<bool>,
    /// `null` or `""` removes it.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    ca_cert: Option<Option<String>>,
    /// `null` or `""` removes it.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    body_template: Option<Option<String>>,
    /// Email: replaces the SMTP server and addresses.
    email: Option<EmailSettings>,
    enabled: Option<bool>,
    new_devices: Option<bool>,
    watched_devices: Option<bool>,
    dhcp_servers: Option<bool>,
    ip_changes: Option<bool>,
    open_ports: Option<bool>,
    integrations: Option<bool>,
    /// Replaces which devices it gets alerts about.
    devices: Option<ChannelDevicesInput>,
}

/// A channel to try before saving it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestAlertChannel {
    /// The channel being edited, if any: its stored token is used when
    /// `token` is omitted.
    id: Option<i64>,
    #[schema(example = "Phone")]
    name: String,
    kind: ChannelKind,
    #[schema(example = "https://ntfy.sh")]
    #[serde(default)]
    url: String,
    #[schema(example = "lanlord-alerts")]
    topic: Option<String>,
    /// Omit to use the stored token of channel `id`; `null` or `""`: none.
    #[serde(default, deserialize_with = "nullable")]
    #[schema(value_type = Option<String>)]
    token: Option<Option<String>>,
    /// A header without a value takes the one stored in channel `id`.
    #[serde(default)]
    headers: Vec<HeaderInput>,
    #[serde(default = "default_true")]
    tls_verify: bool,
    ca_cert: Option<String>,
    body_template: Option<String>,
    email: Option<EmailSettings>,
}

/// Channels hold secrets (tokens, and ntfy topics are often secret too), so
/// only admins see them.
fn ensure_admin(user: &Principal) -> ApiResult<()> {
    if user.role < Role::Admin {
        return Err(ApiError::Forbidden("this requires the admin role".into()));
    }
    Ok(())
}

/// Trims and checks the fields; returns them ready to store.
fn validate(mut f: AlertChannelFields) -> ApiResult<AlertChannelFields> {
    f.name = f.name.trim().to_string();
    if f.name.is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    if f.name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "name is longer than {MAX_NAME_LEN} characters"
        )));
    }
    f.topic = clean(f.topic);
    f.token = clean(f.token);
    let kind = ChannelKind::parse(&f.kind).expect("kind comes from ChannelKind");
    if kind == ChannelKind::Email {
        let email = f.email.as_mut().ok_or_else(|| {
            ApiError::BadRequest(
                "an email channel needs its settings: SMTP server, From and To".into(),
            )
        })?;
        email
            .validate(f.token.is_some())
            .map_err(ApiError::BadRequest)?;
        f.url = smtp_url(email);
    } else {
        f.email = None;
        f.url = f.url.trim().to_string();
        let url = url::Url::parse(&f.url)
            .map_err(|_| ApiError::BadRequest(format!("invalid URL: {}", f.url)))?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err(ApiError::BadRequest(
                "the URL must be http(s)://host…".into(),
            ));
        }
    }
    if kind != ChannelKind::Ntfy {
        f.topic = None;
    }
    f.body_template = clean(f.body_template);
    if kind != ChannelKind::Webhook {
        f.body_template = None;
    }
    if let Some(t) = &f.body_template {
        validate_template(t).map_err(ApiError::BadRequest)?;
    }
    kind.validate(f.topic.as_deref(), f.token.as_deref())
        .map_err(ApiError::BadRequest)?;
    for h in &mut f.headers {
        h.name = h.name.trim().to_string();
        h.value = h.value.trim().to_string();
    }
    kind.validate_headers(&f.headers)
        .map_err(ApiError::BadRequest)?;
    f.ca_cert = clean(f.ca_cert);
    if let Some(pem) = &f.ca_cert {
        if pem.len() > MAX_CA_CERT_LEN {
            return Err(ApiError::BadRequest(format!(
                "the CA certificate is larger than {} KiB",
                MAX_CA_CERT_LEN / 1024
            )));
        }
        parse_ca_cert(pem).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        // Parsing only finds the PEM blocks; building checks the certificates.
        http_client(f.tls_verify, Some(pem)).map_err(|_| {
            ApiError::BadRequest("the CA certificate is not a valid X.509 certificate".into())
        })?;
    }
    Ok(f)
}

/// The URL shown for an email channel: `smtp://host:port`.
fn smtp_url(e: &EmailSettings) -> String {
    let host = if e.host.contains(':') {
        format!("[{}]", e.host)
    } else {
        e.host.clone()
    };
    let port = e.port.unwrap_or_else(|| e.security.default_port());
    format!("smtp://{host}:{port}")
}

/// List alert channels
///
/// Needs the admin role.
#[utoipa::path(
    get,
    path = "/alerts/channels",
    tag = "alerts",
    responses((status = 200, body = Vec<AlertChannel>)),
)]
async fn list_channels(
    State(db): State<Db>,
    Extension(user): Extension<Principal>,
) -> ApiResult<Json<Vec<AlertChannel>>> {
    ensure_admin(&user)?;
    let rows = db.list_alert_channels().await?;
    Ok(Json(
        rows.into_iter()
            .map(AlertChannel::try_from)
            .collect::<ApiResult<_>>()?,
    ))
}

/// Add an alert channel
#[utoipa::path(
    post,
    path = "/alerts/channels",
    tag = "alerts",
    request_body = CreateAlertChannel,
    responses(
        (status = 201, body = AlertChannel),
        (status = 400, body = ErrorBody),
    ),
)]
async fn create_channel(
    State(db): State<Db>,
    Json(req): Json<CreateAlertChannel>,
) -> ApiResult<(StatusCode, Json<AlertChannel>)> {
    let (devices_only, scope) = resolve_devices(&db, req.devices).await?;
    let fields = validate(AlertChannelFields {
        name: req.name,
        kind: req.kind.as_str().into(),
        enabled: req.enabled,
        url: req.url,
        topic: req.topic,
        token: req.token,
        headers: resolve_headers(req.headers, &[])?,
        tls_verify: req.tls_verify,
        ca_cert: req.ca_cert,
        body_template: req.body_template,
        email: req.email,
        new_devices: req.new_devices,
        watched_devices: req.watched_devices,
        dhcp_servers: req.dhcp_servers,
        ip_changes: req.ip_changes,
        open_ports: req.open_ports,
        integrations: req.integrations,
        devices_only,
        scope,
    })?;
    let row = db.create_alert_channel(&fields).await?;
    Ok((StatusCode::CREATED, Json(row.try_into()?)))
}

/// Update an alert channel
#[utoipa::path(
    patch,
    path = "/alerts/channels/{id}",
    tag = "alerts",
    params(("id" = i64, Path, description = "Channel ID")),
    request_body = UpdateAlertChannel,
    responses(
        (status = 200, body = AlertChannel),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
)]
async fn update_channel(
    State(db): State<Db>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateAlertChannel>,
) -> ApiResult<Json<AlertChannel>> {
    let current = db
        .get_alert_channel(id)
        .await?
        .ok_or_else(|| not_found(id))?;
    let mut f = AlertChannelFields::from(&current);
    if let Some(v) = req.name {
        f.name = v;
    }
    if let Some(v) = req.kind {
        f.kind = v.as_str().into();
    }
    if let Some(v) = req.url {
        f.url = v;
    }
    if let Some(v) = req.topic {
        f.topic = v;
    }
    if let Some(v) = req.token {
        f.token = v;
    }
    if let Some(v) = req.headers {
        f.headers = resolve_headers(v, &current.headers.0)?;
    }
    if let Some(v) = req.tls_verify {
        f.tls_verify = v;
    }
    if let Some(v) = req.ca_cert {
        f.ca_cert = v;
    }
    if let Some(v) = req.body_template {
        f.body_template = v;
    }
    if let Some(v) = req.email {
        f.email = Some(v);
    }
    if let Some(v) = req.enabled {
        f.enabled = v;
    }
    if let Some(v) = req.new_devices {
        f.new_devices = v;
    }
    if let Some(v) = req.watched_devices {
        f.watched_devices = v;
    }
    if let Some(v) = req.dhcp_servers {
        f.dhcp_servers = v;
    }
    if let Some(v) = req.ip_changes {
        f.ip_changes = v;
    }
    if let Some(v) = req.open_ports {
        f.open_ports = v;
    }
    if let Some(v) = req.integrations {
        f.integrations = v;
    }
    if let Some(v) = req.devices {
        (f.devices_only, f.scope) = resolve_devices(&db, v).await?;
    }
    let f = validate(f)?;
    let row = db
        .update_alert_channel(id, &f)
        .await?
        .ok_or_else(|| not_found(id))?;
    Ok(Json(row.try_into()?))
}

/// Delete an alert channel
#[utoipa::path(
    delete,
    path = "/alerts/channels/{id}",
    tag = "alerts",
    params(("id" = i64, Path, description = "Channel ID")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, body = ErrorBody),
    ),
)]
async fn delete_channel(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    if db.delete_alert_channel(id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found(id))
    }
}

/// Send a test alert
///
/// Sends a test message to the channel now, even if it is disabled.
#[utoipa::path(
    post,
    path = "/alerts/channels/{id}/test",
    tag = "alerts",
    params(("id" = i64, Path, description = "Channel ID")),
    responses(
        (status = 204, description = "Sent"),
        (status = 404, body = ErrorBody),
        (status = 502, description = "The notification service failed", body = ErrorBody),
    ),
)]
async fn test_channel(
    State(db): State<Db>,
    State(alerter): State<Alerter>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let channel = db
        .get_alert_channel(id)
        .await?
        .ok_or_else(|| not_found(id))?;
    alerter
        .dispatcher()
        .send_test(&channel)
        .await
        .map_err(|err| ApiError::BadGateway(format!("sending failed: {err:#}")))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Try a channel's settings
///
/// Sends a test message with settings that are not saved yet, e.g. from the
/// form adding or editing a channel. Nothing is stored.
#[utoipa::path(
    post,
    path = "/alerts/channels/test",
    tag = "alerts",
    request_body = TestAlertChannel,
    responses(
        (status = 204, description = "Sent"),
        (status = 400, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 502, description = "The notification service failed", body = ErrorBody),
    ),
)]
async fn test_unsaved_channel(
    State(db): State<Db>,
    State(alerter): State<Alerter>,
    Extension(user): Extension<Principal>,
    Json(req): Json<TestAlertChannel>,
) -> ApiResult<StatusCode> {
    ensure_admin(&user)?;
    let stored = match req.id {
        Some(id) => Some(
            db.get_alert_channel(id)
                .await?
                .ok_or_else(|| not_found(id))?,
        ),
        None => None,
    };
    let token = match req.token {
        Some(t) => t,
        None => stored.as_ref().and_then(|c| c.token.clone()),
    };
    let stored_headers = stored.map(|c| c.headers.0).unwrap_or_default();
    let f = validate(AlertChannelFields {
        name: req.name,
        kind: req.kind.as_str().into(),
        enabled: true,
        url: req.url,
        topic: req.topic,
        token,
        headers: resolve_headers(req.headers, &stored_headers)?,
        tls_verify: req.tls_verify,
        ca_cert: req.ca_cert,
        body_template: req.body_template,
        email: req.email,
        new_devices: true,
        watched_devices: true,
        dhcp_servers: true,
        ip_changes: true,
        open_ports: true,
        integrations: true,
        devices_only: false,
        scope: Vec::new(),
    })?;
    let now = Utc::now();
    let channel = AlertChannelRow {
        id: req.id.unwrap_or(0),
        name: f.name,
        kind: f.kind,
        enabled: true,
        url: f.url,
        topic: f.topic,
        token: f.token,
        headers: StoredHeaders(f.headers),
        tls_verify: f.tls_verify,
        ca_cert: f.ca_cert,
        body_template: f.body_template,
        email: StoredEmail(f.email),
        new_devices: true,
        watched_devices: true,
        dhcp_servers: true,
        ip_changes: true,
        open_ports: true,
        integrations: true,
        devices_only: false,
        scope: Vec::new(),
        created_at: now,
        updated_at: now,
    };
    alerter
        .dispatcher()
        .send_test(&channel)
        .await
        .map_err(|err| ApiError::BadGateway(format!("sending failed: {err:#}")))?;
    Ok(StatusCode::NO_CONTENT)
}

/// A channel that gets a device's alerts.
#[derive(Debug, Serialize, ToSchema)]
pub struct DeviceChannel {
    pub id: i64,
    #[schema(example = "Phone")]
    pub name: String,
    pub kind: ChannelKind,
}

/// Channels that get a device's down/up alerts
///
/// The enabled channels that take watched devices' down/up alerts and whose
/// device list includes this device. Needs the admin role.
#[utoipa::path(
    get,
    path = "/devices/{id}/alert-channels",
    tag = "alerts",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = Vec<DeviceChannel>),
        (status = 404, body = ErrorBody),
    ),
)]
async fn device_channels(
    State(db): State<Db>,
    Extension(user): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Vec<DeviceChannel>>> {
    ensure_admin(&user)?;
    let device = db
        .get_device(id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("device {id} not found")))?;
    let mut out = Vec::new();
    for c in db.list_alert_channels().await? {
        if !(c.enabled && c.watched_devices && c.takes_device(&device)) {
            continue;
        }
        let Some(kind) = ChannelKind::parse(&c.kind) else {
            continue;
        };
        out.push(DeviceChannel {
            id: c.id,
            name: c.name,
            kind,
        });
    }
    Ok(Json(out))
}

fn not_found(id: i64) -> ApiError {
    ApiError::NotFound(format!("alert channel {id} not found"))
}

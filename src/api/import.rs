//! Importing devices from CSV, in the format of the export
//! (`GET /devices.csv`): to bring names, MACs, locations and tags over from
//! another tool, or to edit many devices in a spreadsheet.
//!
//! Rows match devices by MAC; a row without a MAC matches a device without
//! one by name. An empty cell leaves a field as it is, and a value equal to
//! what the device shows (its name, type, link) is no change, so importing
//! an unedited export changes nothing and automatic names stay automatic.
//! A preview comes first: nothing is written without `apply=true`.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    devices::{NO_MAC_WATCH, check_connection, check_port, check_web_url, enrich, validate_tags},
    error::{ApiError, ApiResult, Json, Query},
};
use crate::{
    db::{Db, Device, DeviceChanges, NewDevice},
    device_type::DeviceType,
    mac,
    oui::Oui,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(import_devices))
}

/// Most rows one import takes.
const MAX_ROWS: usize = 5_000;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ImportQuery {
    /// Write the changes. Without it (the default) nothing is written: the
    /// answer is a preview of what an import would do.
    #[serde(default)]
    apply: bool,
}

/// What an import did, or would do.
#[derive(Debug, Serialize, ToSchema)]
pub struct ImportReport {
    /// Whether the changes were written (`apply=true`).
    pub applied: bool,
    /// Rows that add a device.
    pub created: u32,
    /// Rows that change a device.
    pub updated: u32,
    /// Rows whose device already looks like that.
    pub unchanged: u32,
    /// Rows that cannot be imported; see their `error`.
    pub failed: u32,
    /// Locations that do not exist yet; they are created.
    pub new_locations: Vec<String>,
    /// Columns that are not imported: ones lanlord finds out itself
    /// (`vendor`, `os`, `online`, `first_seen`, `last_seen`) and unknown ones.
    pub ignored_columns: Vec<String>,
    /// Every row with data, in file order.
    pub rows: Vec<ImportRow>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportRow {
    /// Line in the file (the header is line 1).
    pub line: u64,
    pub action: ImportAction,
    /// The matched device, or the new one once applied.
    pub device_id: Option<i64>,
    /// The device's name after the import.
    pub name: Option<String>,
    /// The MACs in the row, normalized.
    pub macs: Vec<String>,
    pub changes: Vec<FieldChange>,
    /// Why the row is not imported (`action` is `error`).
    pub error: Option<String>,
    /// Parts of the row that are left out, e.g. a `connected_to` name that
    /// matches no device.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImportAction {
    Create,
    Update,
    Unchanged,
    Error,
}

/// A field the row changes, as text: `from` is `null` for a new device or
/// an empty field.
#[derive(Debug, Serialize, ToSchema)]
pub struct FieldChange {
    pub field: String,
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Import devices from CSV
///
/// Takes a CSV file with a header row, in the format of `GET /devices.csv`.
/// Columns are found by name (any order, case ignored; `mac` works for
/// `macs`, `tag` for `tags`); `name` or `macs` is needed. Imported:
/// `name`, `macs`, `ip` (new devices only), `type`, `location` (by name,
/// created if missing), `connected_to` (by device name, including devices
/// the file adds), `connected_port`, `tags`, `comments`, `web_url`,
/// `static_ip`, `watched` and `known`. Lists are split on `;` or `,`; booleans are
/// `true`/`false`, `yes`/`no` or `1`/`0`.
///
/// A row matches the device that has its MACs, or else adds one; a row
/// without a MAC matches a device without one by name. MACs the matched
/// device does not have are not added (merge devices for that). An empty
/// cell leaves the field as it is; tags replace the device's tags.
///
/// Without `apply=true` nothing is written and the answer is a preview.
/// When applied, rows with errors are skipped and the others imported.
#[utoipa::path(
    post,
    path = "/devices/import",
    tag = "devices",
    params(ImportQuery),
    request_body(content = String, content_type = "text/csv"),
    responses(
        (status = 200, body = ImportReport),
        (status = 400, description = "Not a CSV file with a `name` or `macs` column, or too many rows", body = ErrorBody),
    ),
)]
async fn import_devices(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Query(q): Query<ImportQuery>,
    body: String,
) -> ApiResult<Json<ImportReport>> {
    let devices: Vec<Device> = db
        .list_devices()
        .await?
        .into_iter()
        .map(|d| enrich(&oui, d))
        .collect();
    let locations: Vec<(i64, String)> = db
        .list_locations()
        .await?
        .into_iter()
        .map(|l| (l.id, l.name))
        .collect();
    let mut plan = plan(&body, &devices, &locations)?;
    if q.apply {
        apply(&db, &mut plan).await?;
    }
    Ok(Json(plan.report(q.apply)))
}

/// The columns, by what they hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Col {
    Name,
    Macs,
    Ip,
    Type,
    Location,
    ConnectedTo,
    ConnectedPort,
    Tags,
    Comments,
    WebUrl,
    StaticIp,
    Watched,
    Known,
}

fn column(header: &str) -> Option<Col> {
    Some(match header.trim().to_ascii_lowercase().as_str() {
        "name" => Col::Name,
        "macs" | "mac" => Col::Macs,
        "ip" => Col::Ip,
        "type" => Col::Type,
        "location" => Col::Location,
        "connected_to" => Col::ConnectedTo,
        "connected_port" => Col::ConnectedPort,
        "tags" | "tag" => Col::Tags,
        "comments" => Col::Comments,
        "web_url" => Col::WebUrl,
        "static_ip" => Col::StaticIp,
        "watched" => Col::Watched,
        "known" => Col::Known,
        _ => return None,
    })
}

enum Kind {
    Create,
    Update(Box<Device>),
    /// An error row: nothing to write.
    Skip,
}

/// A location by id, or one to create.
#[derive(Debug, Clone)]
enum LocationRef {
    Id(i64),
    New(String),
}

/// A device to connect to: an existing one, or one a row adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceRef {
    Id(i64),
    Row(usize),
}

/// What a row sets; `None` leaves a field as it is.
#[derive(Default)]
struct Edit {
    name: Option<String>,
    ip: Option<String>,
    device_type: Option<DeviceType>,
    location: Option<LocationRef>,
    tags: Option<Vec<String>>,
    comments: Option<String>,
    web_url: Option<String>,
    static_ip: Option<bool>,
    watched: Option<bool>,
    known: Option<bool>,
    /// The `connected_to` cell, resolved to [`Edit::link`] once all rows
    /// are read.
    link_name: Option<String>,
    link: Option<DeviceRef>,
    port: Option<String>,
}

struct Planned {
    row: ImportRow,
    kind: Kind,
    edit: Edit,
}

struct Plan {
    rows: Vec<Planned>,
    new_locations: Vec<String>,
    ignored_columns: Vec<String>,
}

impl Plan {
    fn report(self, applied: bool) -> ImportReport {
        let count = |a| self.rows.iter().filter(|p| p.row.action == a).count() as u32;
        ImportReport {
            applied,
            created: count(ImportAction::Create),
            updated: count(ImportAction::Update),
            unchanged: count(ImportAction::Unchanged),
            failed: count(ImportAction::Error),
            new_locations: self.new_locations,
            ignored_columns: self.ignored_columns,
            rows: self.rows.into_iter().map(|p| p.row).collect(),
        }
    }
}

/// The line a record starting at byte `at` is on. The reader puts a record
/// after blank lines at the first of them, so those are skipped.
fn line_at(csv: &str, at: usize) -> u64 {
    let (before, rest) = csv.as_bytes().split_at(at.min(csv.len()));
    let blank = rest.iter().take_while(|b| matches!(b, b'\r' | b'\n'));
    let newlines = |bytes: &mut dyn Iterator<Item = &u8>| bytes.filter(|b| **b == b'\n').count();
    1 + (newlines(&mut before.iter()) + newlines(&mut blank.into_iter())) as u64
}

/// Undoes the export's guard against spreadsheet formulas: `'=x` is `=x`.
fn unescape(cell: &str) -> &str {
    match cell.strip_prefix('\'') {
        Some(rest) if rest.starts_with(['=', '+', '-', '@']) => rest,
        _ => cell,
    }
}

fn split_list(cell: &str) -> impl Iterator<Item = &str> {
    cell.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_bool(cell: &str) -> Option<bool> {
    match cell.to_ascii_lowercase().as_str() {
        "true" | "yes" | "y" | "1" => Some(true),
        "false" | "no" | "n" | "0" => Some(false),
        _ => None,
    }
}

fn same(a: Option<&str>, b: Option<&str>) -> bool {
    a.map(str::to_lowercase) == b.map(str::to_lowercase)
}

/// Reads the file and works out what each row would change.
fn plan(csv: &str, devices: &[Device], locations: &[(i64, String)]) -> ApiResult<Plan> {
    let csv = csv.trim_start_matches('\u{feff}');
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(csv.as_bytes());
    let headers = reader
        .headers()
        .map_err(|e| ApiError::BadRequest(format!("cannot read the header row: {e}")))?
        .clone();
    let cols: Vec<Option<Col>> = headers.iter().map(column).collect();
    if !cols
        .iter()
        .any(|c| matches!(c, Some(Col::Name | Col::Macs)))
    {
        return Err(ApiError::BadRequest(
            "the file needs a header row with a name or macs column, like the export's".into(),
        ));
    }
    let ignored_columns = headers
        .iter()
        .zip(&cols)
        .filter(|(h, c)| c.is_none() && !h.is_empty())
        .map(|(h, _)| h.to_string())
        .collect();

    let by_mac: HashMap<&str, &Device> = devices
        .iter()
        .flat_map(|d| d.macs.iter().map(move |m| (m.as_str(), d)))
        .collect();
    let mut plan = Plan {
        rows: Vec::new(),
        new_locations: Vec::new(),
        ignored_columns,
    };
    // Which row took a MAC or a device, to catch a file that names one twice.
    let mut mac_rows: HashMap<String, u64> = HashMap::new();
    let mut device_rows: HashMap<i64, u64> = HashMap::new();

    for record in reader.records() {
        let record =
            record.map_err(|e| ApiError::BadRequest(format!("cannot read the file: {e}")))?;
        let line = record
            .position()
            .map_or(0, |p| line_at(csv, p.byte() as usize));
        let mut cells: HashMap<Col, &str> = HashMap::new();
        for (col, cell) in cols.iter().zip(record.iter()) {
            if let Some(col) = col {
                let cell = unescape(cell);
                if !cell.is_empty() {
                    cells.entry(*col).or_insert(cell);
                }
            }
        }
        if cells.is_empty() {
            continue; // a blank line
        }
        if plan.rows.len() == MAX_ROWS {
            return Err(ApiError::BadRequest(format!(
                "the file has more than {MAX_ROWS} rows"
            )));
        }
        let mut row = ImportRow {
            line,
            action: ImportAction::Error,
            device_id: None,
            name: cells.get(&Col::Name).map(|s| s.to_string()),
            macs: Vec::new(),
            changes: Vec::new(),
            error: None,
            warnings: Vec::new(),
        };
        match plan_row(
            &cells,
            &mut row,
            devices,
            &by_mac,
            locations,
            &mut mac_rows,
            &mut device_rows,
        ) {
            Ok((kind, edit)) => {
                row.action = match (&kind, row.changes.is_empty()) {
                    (Kind::Create, _) => ImportAction::Create,
                    (_, true) => ImportAction::Unchanged,
                    _ => ImportAction::Update,
                };
                plan.rows.push(Planned { row, kind, edit });
            }
            Err(err) => {
                row.error = Some(err);
                row.changes.clear();
                plan.rows.push(Planned {
                    row,
                    kind: Kind::Skip,
                    edit: Edit::default(),
                });
            }
        }
    }
    resolve_links(&mut plan, devices);
    // Locations to create: those of rows that can be imported.
    for p in &plan.rows {
        if let Some(LocationRef::New(name)) = &p.edit.location
            && p.row.action != ImportAction::Error
            && !plan.new_locations.iter().any(|n| same(Some(n), Some(name)))
        {
            plan.new_locations.push(name.clone());
        }
    }
    Ok(plan)
}

/// What one row would change; `Err` with the reason it cannot be imported.
#[allow(clippy::too_many_arguments)]
fn plan_row(
    cells: &HashMap<Col, &str>,
    row: &mut ImportRow,
    devices: &[Device],
    by_mac: &HashMap<&str, &Device>,
    locations: &[(i64, String)],
    mac_rows: &mut HashMap<String, u64>,
    device_rows: &mut HashMap<i64, u64>,
) -> Result<(Kind, Edit), String> {
    let cell = |c: Col| cells.get(&c).copied();
    let mut macs = Vec::new();
    for m in cell(Col::Macs).map(split_list).into_iter().flatten() {
        let m = mac::normalize(m).ok_or_else(|| format!("{m} is not a MAC address"))?;
        if !macs.contains(&m) {
            macs.push(m);
        }
    }
    row.macs = macs.clone();
    for m in &macs {
        if let Some(line) = mac_rows.get(m) {
            return Err(format!("{m} is also on line {line}"));
        }
    }
    for m in &macs {
        mac_rows.insert(m.clone(), row.line);
    }

    // The device the row is about.
    let mut matched: Vec<&Device> = Vec::new();
    for m in &macs {
        if let Some(d) = by_mac.get(m.as_str())
            && !matched.iter().any(|x| x.id == d.id)
        {
            matched.push(d);
        }
    }
    let current: Option<&Device> = match matched.as_slice() {
        [] if macs.is_empty() => {
            let name = cell(Col::Name).ok_or("the row has neither a name nor a MAC")?;
            let same_name: Vec<&Device> = devices
                .iter()
                .filter(|d| d.macs.is_empty() && same(d.name.as_deref(), Some(name)))
                .collect();
            match same_name.as_slice() {
                [] => None,
                [d] => Some(d),
                _ => {
                    return Err(format!(
                        "several devices without a MAC are named {name}; give each a unique name first"
                    ));
                }
            }
        }
        [] => None,
        [d] => Some(d),
        _ => {
            let names: Vec<String> = matched.iter().map(|d| display(d)).collect();
            return Err(format!(
                "its MACs belong to different devices ({}); merge them first",
                names.join(", ")
            ));
        }
    };
    if let Some(d) = current {
        if let Some(line) = device_rows.insert(d.id, row.line) {
            return Err(format!("{} is also on line {line}", display(d)));
        }
        row.device_id = Some(d.id);
        row.name = d.name.clone();
        let extra: Vec<&str> = macs
            .iter()
            .filter(|m| !d.macs.contains(m))
            .map(String::as_str)
            .collect();
        if !extra.is_empty() {
            row.warnings.push(format!(
                "{} not added to the device (merge devices to join MACs)",
                extra.join(", ")
            ));
        }
    }

    let mut edit = Edit::default();
    let mut change = |field: &str, from: Option<String>, to: Option<String>| {
        row.changes.push(FieldChange {
            field: field.into(),
            from,
            to,
        });
    };

    if let Some(name) = cell(Col::Name)
        && current.is_none_or(|d| d.name.as_deref() != Some(name))
    {
        change(
            "name",
            current.and_then(|d| d.name.clone()),
            Some(name.into()),
        );
        edit.name = Some(name.into());
    }
    if let Some(ip) = cell(Col::Ip)
        && current.is_none()
    {
        ip.parse::<IpAddr>()
            .map_err(|_| format!("{ip} is not an IP address"))?;
        if macs.is_empty() {
            return Err("a device without a MAC address cannot have an IP address".into());
        }
        change("ip", None, Some(ip.into()));
        edit.ip = Some(ip.into());
    }
    if let Some(t) = cell(Col::Type) {
        let kind = DeviceType::parse(&t.to_ascii_lowercase().replace([' ', '-'], "_"))
            .ok_or_else(|| format!("{t} is not a device type"))?;
        if current.is_none_or(|d| d.device_type != Some(kind)) {
            change(
                "type",
                current
                    .and_then(|d| d.device_type)
                    .map(|t| t.as_str().into()),
                Some(kind.as_str().into()),
            );
            edit.device_type = Some(kind);
        }
    }
    if let Some(loc) = cell(Col::Location)
        && current.is_none_or(|d| !same(d.location_name.as_deref(), Some(loc)))
    {
        let existing = locations.iter().find(|(_, n)| same(Some(n), Some(loc)));
        edit.location = Some(match existing {
            Some((id, _)) => LocationRef::Id(*id),
            None => LocationRef::New(loc.to_string()),
        });
        change(
            "location",
            current.and_then(|d| d.location_name.clone()),
            Some(existing.map_or(loc, |(_, n)| n.as_str()).into()),
        );
    }
    if let Some(tags) = cell(Col::Tags) {
        let tags = validate_tags(split_list(tags).map(String::from).collect())
            .map_err(|e| e.to_string())?;
        let lower = |v: &[String]| {
            let mut v: Vec<String> = v.iter().map(|t| t.to_lowercase()).collect();
            v.sort();
            v
        };
        if current.is_none_or(|d| lower(&d.tags) != lower(&tags)) {
            change(
                "tags",
                current
                    .filter(|d| !d.tags.is_empty())
                    .map(|d| d.tags.join("; ")),
                Some(tags.join("; ")),
            );
            edit.tags = Some(tags);
        }
    }
    if let Some(c) = cell(Col::Comments)
        && current.is_none_or(|d| d.comments.as_deref() != Some(c))
    {
        change(
            "comments",
            current.and_then(|d| d.comments.clone()),
            Some(c.into()),
        );
        edit.comments = Some(c.into());
    }
    if let Some(u) = cell(Col::WebUrl)
        && let Some(u) = check_web_url(Some(u.into())).map_err(|e| e.to_string())?
        && current.is_none_or(|d| d.web_url.as_deref() != Some(&u))
    {
        change(
            "web_url",
            current.and_then(|d| d.web_url.clone()),
            Some(u.clone()),
        );
        edit.web_url = Some(u);
    }
    for (col, field) in [
        (Col::StaticIp, "static_ip"),
        (Col::Watched, "watched"),
        (Col::Known, "known"),
    ] {
        let Some(v) = cell(col) else { continue };
        let v = parse_bool(v).ok_or_else(|| format!("{field}: {v} is not true or false"))?;
        let now = current.map(|d| match col {
            Col::StaticIp => d.static_ip,
            Col::Watched => d.watched,
            _ => d.known,
        });
        if now == Some(v) {
            continue;
        }
        if col == Col::Watched && v && macs.is_empty() && current.is_none_or(|d| d.macs.is_empty())
        {
            return Err(NO_MAC_WATCH.into());
        }
        change(field, now.map(|b| b.to_string()), Some(v.to_string()));
        match col {
            Col::StaticIp => edit.static_ip = Some(v),
            Col::Watched => edit.watched = Some(v),
            _ => edit.known = Some(v),
        }
    }
    if current.is_none() && macs.is_empty() && edit.name.is_none() {
        return Err("a device without a MAC address needs a name".into());
    }
    if let Some(to) = cell(Col::ConnectedTo)
        && current.is_none_or(|d| !same(d.connected_to_name.as_deref(), Some(to)))
    {
        edit.link_name = Some(to.into());
    }
    if let Some(port) = cell(Col::ConnectedPort)
        && current.is_none_or(|d| d.connected_port.as_deref() != Some(port))
    {
        edit.port = check_port(Some(port.into())).map_err(|e| e.to_string())?;
    }
    let kind = match current {
        Some(d) => Kind::Update(Box::new(d.clone())),
        None => Kind::Create,
    };
    Ok((kind, edit))
}

fn display(d: &Device) -> String {
    d.name.clone().unwrap_or_else(|| format!("device {}", d.id))
}

/// Turns `connected_to` names into devices: one with that name after the
/// import (renames in the file count), or one the file adds. A name that
/// matches no device or several is left out with a warning.
fn resolve_links(plan: &mut Plan, devices: &[Device]) {
    let mut names: Vec<(String, DeviceRef)> = Vec::new();
    let renamed: HashMap<i64, &str> = plan
        .rows
        .iter()
        .filter_map(|p| match (&p.kind, &p.edit.name) {
            (Kind::Update(d), Some(n)) => Some((d.id, n.as_str())),
            _ => None,
        })
        .collect();
    for d in devices {
        if let Some(n) = renamed.get(&d.id).copied().or(d.name.as_deref()) {
            names.push((n.to_lowercase(), DeviceRef::Id(d.id)));
        }
    }
    for (i, p) in plan.rows.iter().enumerate() {
        if let (Kind::Create, Some(n)) = (&p.kind, &p.edit.name) {
            names.push((n.to_lowercase(), DeviceRef::Row(i)));
        }
    }
    for i in 0..plan.rows.len() {
        let p = &mut plan.rows[i];
        let current = match &p.kind {
            Kind::Update(d) => Some(d.as_ref()),
            Kind::Create | Kind::Skip => None,
        };
        if p.row.action == ImportAction::Error {
            continue;
        }
        if let Some(to) = p.edit.link_name.take() {
            let wanted = to.to_lowercase();
            let found: Vec<DeviceRef> = names
                .iter()
                .filter(|(n, _)| *n == wanted)
                .map(|(_, r)| *r)
                .collect();
            let this = match p.row.device_id {
                Some(id) => DeviceRef::Id(id),
                None => DeviceRef::Row(i),
            };
            match found.as_slice() {
                [r] if *r == this => p
                    .row
                    .warnings
                    .push("connected_to: a device cannot be connected to itself".into()),
                [r] => {
                    p.edit.link = Some(*r);
                    p.row.changes.push(FieldChange {
                        field: "connected_to".into(),
                        from: current.and_then(|d| d.connected_to_name.clone()),
                        to: Some(to),
                    });
                }
                [] => p
                    .row
                    .warnings
                    .push(format!("connected_to: no device is named {to}")),
                _ => p.row.warnings.push(format!(
                    "connected_to: several devices are named {to}; set the link on the device page"
                )),
            }
        }
        if p.edit.port.is_some() {
            let linked =
                p.edit.link.is_some() || current.is_some_and(|d| d.connected_to_id.is_some());
            if linked {
                p.row.changes.push(FieldChange {
                    field: "connected_port".into(),
                    from: current.and_then(|d| d.connected_port.clone()),
                    to: p.edit.port.clone(),
                });
            } else {
                p.edit.port = None;
                p.row
                    .warnings
                    .push("connected_port: the device is not connected to anything".into());
            }
        }
        // A row that only sets a link was taken as unchanged.
        if p.row.action == ImportAction::Unchanged && !p.row.changes.is_empty() {
            p.row.action = ImportAction::Update;
        }
    }
}

/// Writes the plan: new locations, then each row's device, then the links
/// (which can point at devices added by later rows). A row that fails
/// becomes an error row; the others go on.
async fn apply(db: &Db, plan: &mut Plan) -> ApiResult<()> {
    let mut location_ids: HashMap<String, i64> = HashMap::new();
    for name in &plan.new_locations {
        let loc = db.create_location(name).await?;
        location_ids.insert(name.to_lowercase(), loc.id);
    }
    let location = |r: &LocationRef| match r {
        LocationRef::Id(id) => Some(*id),
        LocationRef::New(name) => location_ids.get(&name.to_lowercase()).copied(),
    };

    let mut ids: Vec<Option<i64>> = vec![None; plan.rows.len()];
    for (i, p) in plan.rows.iter_mut().enumerate() {
        if matches!(p.row.action, ImportAction::Unchanged | ImportAction::Error) {
            continue;
        }
        let e = &p.edit;
        let result = match &p.kind {
            Kind::Skip => continue,
            Kind::Create => {
                let static_ip = e.static_ip.unwrap_or(false);
                db.create_device(NewDevice {
                    name_source: e.name.as_ref().map(|_| "user".into()),
                    name: e.name.clone(),
                    location_id: e.location.as_ref().and_then(location),
                    connected_to_id: None,
                    connected_port: None,
                    connected_source: None,
                    comments: e.comments.clone(),
                    web_url: e.web_url.clone(),
                    macs: p.row.macs.clone(),
                    tags: e.tags.clone().unwrap_or_default(),
                    ip: e.ip.clone(),
                    static_ip,
                    static_ip_source: static_ip.then(|| "user".into()),
                    watched: e.watched.unwrap_or(false),
                    mqtt_publish: false,
                    alert_grace_minutes: None,
                    known: e.known.unwrap_or(true),
                    device_type: e.device_type,
                })
                .await
                .map(Some)
            }
            Kind::Update(d) => {
                let mut c = DeviceChanges::from(d.as_ref());
                if let Some(n) = &e.name {
                    c.name = Some(n.clone());
                    c.name_source = Some("user".into());
                }
                if let Some(l) = &e.location {
                    c.location_id = location(l);
                }
                if let Some(t) = &e.tags {
                    c.tags = t.clone();
                }
                if let Some(v) = &e.comments {
                    c.comments = Some(v.clone());
                }
                if let Some(v) = &e.web_url {
                    c.web_url = Some(v.clone());
                }
                if let Some(v) = e.static_ip {
                    c.static_ip = v;
                    c.static_ip_source = Some("user".into());
                }
                if let Some(v) = e.watched {
                    c.watched = v;
                }
                if let Some(v) = e.known {
                    c.known = v;
                }
                if let Some(v) = e.device_type {
                    c.device_type = Some(v);
                }
                db.update_device(d.id, c).await
            }
        };
        match result {
            Ok(Some(d)) => {
                ids[i] = Some(d.id);
                p.row.device_id = Some(d.id);
                p.row.name = d.name;
            }
            Ok(None) => fail(&mut p.row, "the device was deleted meanwhile".into()),
            Err(err) => fail(&mut p.row, ApiError::from(err).to_string()),
        }
    }

    for i in 0..plan.rows.len() {
        let (Some(id), link, port) = (
            ids[i],
            plan.rows[i].edit.link,
            plan.rows[i].edit.port.clone(),
        ) else {
            continue;
        };
        if link.is_none() && port.is_none() {
            continue;
        }
        let parent = match link {
            Some(DeviceRef::Id(pid)) => Some(pid),
            Some(DeviceRef::Row(r)) => ids[r],
            None => None,
        };
        if link.is_some() && parent.is_none() {
            plan.rows[i]
                .row
                .warnings
                .push("connected_to: that device's row was not imported".into());
            continue;
        }
        if let Err(err) = set_link(db, id, parent, port).await {
            plan.rows[i]
                .row
                .warnings
                .push(format!("connected_to: {err}"));
        }
    }
    Ok(())
}

/// Connects device `id` to `parent` (if given) on `port`, as set by you.
async fn set_link(db: &Db, id: i64, parent: Option<i64>, port: Option<String>) -> ApiResult<()> {
    let current = db
        .get_device(id)
        .await?
        .ok_or_else(|| ApiError::NotFound("the device was deleted meanwhile".into()))?;
    let mut c = DeviceChanges::from(&current);
    if let Some(pid) = parent {
        check_connection(db, Some(id), pid).await?;
        c.connected_to_id = Some(pid);
        c.connected_port = port;
    } else {
        c.connected_port = port;
    }
    c.connected_source = Some("user".into());
    db.update_device(id, c).await?;
    Ok(())
}

fn fail(row: &mut ImportRow, error: String) {
    row.action = ImportAction::Error;
    row.error = Some(error);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(unescape("'=1+1"), "=1+1");
        assert_eq!(unescape("'quoted'"), "'quoted'");
        assert_eq!(split_list("a; b,c ;;").collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(parse_bool("Yes"), Some(true));
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool("maybe"), None);
        assert_eq!(column(" MAC "), Some(Col::Macs));
        assert_eq!(column("vendor"), None);
    }
}

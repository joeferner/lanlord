//! MCP (Model Context Protocol) endpoint at `/mcp`, so AI assistants can look
//! devices up and label them.
//!
//! Streamable HTTP transport, stateless: each POST carries one JSON-RPC
//! message and gets a JSON answer (no SSE streams, no sessions). The tools
//! call the REST API internally as the caller, so they get the same
//! validation, role checks and live updates as the web UI.
//!
//! Only API tokens (and auth mode `none`) are accepted, never the login
//! cookie: a cookie would let other sites' pages call the endpoint.

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{State, rejection::JsonRejection},
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use crate::{
    api::ApiError,
    auth::{Principal, Role, Via},
    device_type::DeviceType,
};

/// Newest first; a client asking for another version gets the newest.
const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
/// Largest REST answer a tool reads.
const MAX_BODY: usize = 16 << 20;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

const INSTRUCTIONS: &str = "lanlord monitors the devices on a home network. To identify a device, \
read its evidence (get_device_evidence): the MAC vendor, DHCP hostname and vendor class, mDNS \
services, UPnP descriptions, active probe results (open ports, OS guesses) and what the \
router reports. Names set by a person have \
name_source \"user\"; leave those alone unless asked.";

/// The `/mcp` route. `api` is the REST router (`/api/v1`) the tools call.
pub fn router(api: Router) -> Router {
    // GET (a server-sent event stream) and DELETE (ending a session) are
    // answered 405: this server offers neither.
    Router::new().route("/mcp", post(handle)).with_state(api)
}

async fn handle(
    State(api): State<Router>,
    principal: Option<Extension<Principal>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Response {
    let Some(Extension(principal)) = principal else {
        return ApiError::Unauthorized.into_response();
    };
    if matches!(principal.via, Via::Session | Via::Proxy) {
        return ApiError::Forbidden("use an API token (Authorization: Bearer ...)".into())
            .into_response();
    }
    let msg = match body {
        Ok(Json(msg)) => msg,
        Err(rejection) => {
            let res = rpc_error(Value::Null, PARSE_ERROR, &rejection.body_text());
            return (StatusCode::BAD_REQUEST, res).into_response();
        }
    };
    let Some(msg) = msg.as_object() else {
        let res = rpc_error(
            Value::Null,
            INVALID_REQUEST,
            "expected one JSON-RPC message",
        );
        return (StatusCode::BAD_REQUEST, res).into_response();
    };
    // Notifications and responses (to requests this server never sends) need no answer.
    let (Some(id), Some(method)) = (msg.get("id"), msg.get("method").and_then(Value::as_str))
    else {
        return StatusCode::ACCEPTED.into_response();
    };
    let id = id.clone();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(principal.role) })),
        "tools/call" => call_tool(&api, &principal, &params).await,
        _ => Err((METHOD_NOT_FOUND, format!("unknown method {method}"))),
    };
    match result {
        Ok(result) => Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response(),
        Err((code, message)) => rpc_error(id, code, &message).into_response(),
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    }))
}

fn initialize(params: &Value) -> Value {
    let requested = params["protocolVersion"].as_str();
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|v| Some(**v) == requested)
        .unwrap_or(&PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "lanlord", "version": env!("CARGO_PKG_VERSION") },
        "instructions": INSTRUCTIONS,
    })
}

/// The tools this role may use.
fn tools(role: Role) -> Vec<Value> {
    // null hands the type back to automatic detection.
    let device_types: Vec<Value> = std::iter::once(Value::Null)
        .chain(DeviceType::ALL.iter().map(|t| json!(t.as_str())))
        .collect();
    let read_only = json!({ "readOnlyHint": true, "openWorldHint": false });
    let mut tools = vec![
        json!({
            "name": "list_devices",
            "title": "List devices",
            "description": "Devices seen on the network, with vendor, model, OS, device type, IP, \
                MACs, location and presence, ordered by ID. A page at a time: `total` says how many \
                match, and `next_offset` (null on the last page) continues the list. Narrow large \
                networks down with the filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["online", "offline"] },
                    "known": { "type": "boolean", "description": "Only devices marked as recognized (true) or not (false)." },
                    "random_mac": { "type": "boolean", "description": "Only devices with (true) or without (false) a random/private MAC." },
                    "tag": { "type": "string" },
                    "location_id": { "type": "integer" },
                    "has_location": { "type": "boolean", "description": "Only devices with (true) or without (false) a location." },
                    "not_seen_days": { "type": "integer", "minimum": 0, "description": "Only devices last seen more than this many days ago (never-seen devices are left out)." },
                    "connected_to_id": { "type": "integer", "description": "Only devices connected to this switch, router or access point." },
                    "vendor": { "type": "string", "description": "Only devices from this vendor (ignoring case): the MAC vendor, or else the manufacturer the device reports." },
                    "device_type": { "enum": device_types[1..], "description": "Only devices of this kind." },
                    "q": { "type": "string", "description": "Only devices whose name, IP, MAC, vendor, manufacturer, model, location, tags or comments contain this text (ignoring case). Part of a MAC matches in any notation (AA-BB-CC, aabb.cc, aa:bb:cc)." },
                    "unnamed": { "type": "boolean", "description": "true: only devices whose name no person has set (name_source is not \"user\")." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "next_offset of the previous page." },
                },
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "get_device_evidence",
            "title": "Device evidence",
            "description": "Everything known about one device, to identify it: the device, its \
                DHCP requests (hostname, vendor class, OS fingerprint), mDNS hosts and services, \
                UPnP descriptions, the latest active probe results (open ports, OS guess) and \
                the router's view of it.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "integer", "description": "Device ID" } },
                "required": ["id"],
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_events",
            "title": "List events",
            "description": "What happened on the network, newest first: new devices, devices going \
                online or offline, IP changes, devices merged, unknown DHCP servers, ports opened or \
                closed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "integer", "description": "Only this device's events." },
                    "kind": { "type": "string", "enum": ["new", "online", "offline", "ip_change", "merged", "dhcp_server", "port_opened", "port_closed"] },
                    "since": { "type": "string", "format": "date-time" },
                    "before": { "type": "integer", "description": "next_before of the previous page." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                },
                "additionalProperties": false,
            },
            "annotations": read_only,
        }),
        json!({
            "name": "list_locations",
            "title": "List locations",
            "description": "Places devices can be assigned to, with their IDs.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": read_only,
        }),
        json!({
            "name": "list_addresses",
            "title": "List addresses",
            "description": "The address map of the scanned subnet, to pick an IP for a device set \
                up by hand: the subnet, gateway and DHCP pools, a suggested free address (outside \
                the pools, not held, reserved or ignored), and every address lanlord knows \
                something about, with the device holding it (online or when last seen there), \
                the router's DHCP reservation for it, and whether it is ignored. Addresses not \
                listed are free as far as lanlord knows.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": read_only,
        }),
    ];
    if role >= Role::Admin {
        tools.push(json!({
            "name": "update_device",
            "title": "Update device",
            "description": "Changes a device. Omitted fields stay as they are; null clears a field \
                (a cleared name or device type goes back to automatic detection). A name set \
                here is never overwritten by automatic sources.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "integer", "description": "Device ID" },
                    "name": { "type": ["string", "null"] },
                    "device_type": { "enum": device_types },
                    "location_id": { "type": ["integer", "null"], "description": "From list_locations." },
                    "connected_to_id": { "type": ["integer", "null"], "description": "ID of the switch, router or access point (from list_devices) this device is plugged into or connected to over Wi-Fi. Changing it clears the port unless connected_port is given too; null clears the link so the router fills in Wi-Fi again." },
                    "connected_port": { "type": ["string", "null"], "description": "Port on that device, free text, e.g. \"3\"." },
                    "comments": { "type": ["string", "null"] },
                    "web_url": { "type": ["string", "null"], "description": "The device's own web UI, an http or https URL, e.g. \"https://nas.lan:5001/\"." },
                    "known": { "type": "boolean", "description": "Mark the device as recognized." },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "Replaces all of the device's tags." },
                },
                "required": ["id"],
                "additionalProperties": false,
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false,
            },
        }));
    }
    tools
}

/// Runs a tool. Unknown tools are a protocol error; a tool that fails (bad
/// arguments, missing device, role too low) answers with `isError`.
async fn call_tool(api: &Router, who: &Principal, params: &Value) -> Result<Value, (i64, String)> {
    let Some(name) = params["name"].as_str() else {
        return Err((INVALID_PARAMS, "missing tool name".into()));
    };
    let args = match &params["arguments"] {
        Value::Null => Map::new(),
        Value::Object(args) => args.clone(),
        _ => return Err((INVALID_PARAMS, "arguments must be an object".into())),
    };
    let outcome = match name {
        "list_devices" => list_devices(api, who, args).await,
        "get_device_evidence" => device_evidence(api, who, &args).await,
        "list_events" => list_events(api, who, args).await,
        "list_locations" => get(api, who, "/api/v1/locations")
            .await
            .map(|locations| json!({ "locations": locations })),
        "list_addresses" => get(api, who, "/api/v1/addresses").await,
        "update_device" => update_device(api, who, args).await,
        _ => return Err((INVALID_PARAMS, format!("unknown tool {name}"))),
    };
    let (text, is_error) = match outcome {
        Ok(value) => (value.to_string(), false),
        Err(message) => (message, true),
    };
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    }))
}

/// Devices per `list_devices` page unless the model asks for another number:
/// a whole large network would not fit in its context.
const DEVICE_PAGE: u64 = 200;
const MAX_DEVICE_PAGE: u64 = 1000;

async fn list_devices(api: &Router, who: &Principal, mut args: Map<String, Value>) -> ToolResult {
    let unnamed = match args.remove("unnamed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => b,
        Some(_) => return Err("unnamed must be true or false".into()),
    };
    let count = |name: &str, args: &mut Map<String, Value>| match args.remove(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{name} must be a whole number of at least 0")),
    };
    let limit = count("limit", &mut args)?.unwrap_or(DEVICE_PAGE);
    if !(1..=MAX_DEVICE_PAGE).contains(&limit) {
        return Err(format!("limit must be between 1 and {MAX_DEVICE_PAGE}"));
    }
    let offset = count("offset", &mut args)?.unwrap_or(0);
    let query = query_string(&args)?;
    let devices = get(api, who, &format!("/api/v1/devices{query}")).await?;
    let mut devices = match devices {
        Value::Array(list) => list,
        other => return Err(format!("unexpected answer: {other}")),
    };
    if unnamed {
        devices.retain(|d| d["name_source"] != "user");
    }
    devices.sort_by_key(|d| d["id"].as_i64());
    let total = devices.len() as u64;
    let page: Vec<Value> = devices
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .collect();
    let next = offset + page.len() as u64;
    Ok(json!({
        "devices": page,
        "total": total,
        "next_offset": (next < total).then_some(next),
    }))
}

async fn device_evidence(api: &Router, who: &Principal, args: &Map<String, Value>) -> ToolResult {
    let id = device_id(args)?;
    let base = format!("/api/v1/devices/{id}");
    let device = get(api, who, &base).await?;
    let mut evidence = json!({ "device": device });
    for part in ["dhcp", "mdns", "upnp", "router", "probes"] {
        evidence[part] = match get(api, who, &format!("{base}/{part}")).await {
            Ok(value) => value,
            Err(message) => json!({ "error": message }),
        };
    }
    // The raw description XML repeats what was parsed out of it, at length.
    if let Some(roots) = evidence["upnp"].as_array_mut() {
        for root in roots.iter_mut().filter_map(Value::as_object_mut) {
            root.remove("description");
        }
    }
    // Same for the probes' raw output.
    if let Some(results) = evidence["probes"]["results"].as_array_mut() {
        for result in results.iter_mut().filter_map(Value::as_object_mut) {
            result.remove("raw");
        }
    }
    Ok(evidence)
}

async fn list_events(api: &Router, who: &Principal, mut args: Map<String, Value>) -> ToolResult {
    let path = match args.remove("device_id") {
        None | Some(Value::Null) => "/api/v1/events".to_string(),
        Some(id) => {
            let id = id.as_i64().ok_or("device_id must be an integer")?;
            format!("/api/v1/devices/{id}/events")
        }
    };
    let query = query_string(&args)?;
    get(api, who, &format!("{path}{query}")).await
}

async fn update_device(api: &Router, who: &Principal, mut args: Map<String, Value>) -> ToolResult {
    let id = device_id(&args)?;
    args.remove("id");
    let path = format!("/api/v1/devices/{id}");
    send(api, who, Method::PATCH, &path, Some(Value::Object(args))).await
}

/// What a tool answers, or why it failed (shown to the model).
type ToolResult = Result<Value, String>;

fn device_id(args: &Map<String, Value>) -> Result<i64, String> {
    args.get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| "id must be a device ID (an integer)".into())
}

/// `?a=1&b=x` from scalar arguments (the API checks their values).
fn query_string(args: &Map<String, Value>) -> Result<String, String> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in args {
        match value {
            Value::Null => {}
            Value::String(s) => {
                query.append_pair(key, s);
            }
            Value::Bool(_) | Value::Number(_) => {
                query.append_pair(key, &value.to_string());
            }
            _ => return Err(format!("{key} must be a single value")),
        }
    }
    let query = query.finish();
    Ok(if query.is_empty() {
        query
    } else {
        format!("?{query}")
    })
}

async fn get(api: &Router, who: &Principal, path: &str) -> ToolResult {
    send(api, who, Method::GET, path, None).await
}

/// Calls the REST API as `who`. A failed call gives the API's error message.
async fn send(
    api: &Router,
    who: &Principal,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> ToolResult {
    let mut req = Request::builder().method(method).uri(path);
    let body = match body {
        Some(value) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let mut req = req.body(body).map_err(|e| e.to_string())?;
    req.extensions_mut().insert(who.clone());
    let Ok(res) = api.clone().oneshot(req).await;
    let status = res.status();
    let bytes = to_bytes(res.into_body(), MAX_BODY)
        .await
        .map_err(|e| format!("reading the answer failed: {e}"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    if status.is_success() {
        Ok(value)
    } else {
        let message = value["message"].as_str().map_or_else(
            || format!("{status}: {value}"),
            |m| format!("{status}: {m}"),
        );
        Err(message)
    }
}

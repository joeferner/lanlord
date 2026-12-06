use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json},
};
use crate::{
    db::Db,
    merge_rules::{self, MAX_RULES},
    merge_suggest::Signal,
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_merge_rules, set_merge_rules))
}

/// A device's auto-merge rules, and the names a rule can be made from.
#[derive(Debug, Serialize, ToSchema)]
pub struct MergeRules {
    /// New devices whose MACs are all random and that send one of these
    /// names (as their DHCP or mDNS host name, ignoring case and punctuation)
    /// are merged into this device.
    pub rules: Vec<MergeRule>,
    /// Specific names this device sent itself (DHCP and mDNS host names).
    /// Generic ones such as `iPhone` are left out: they cannot be rules.
    pub seen: Vec<SeenName>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MergeRule {
    #[schema(example = "Sams-iPhone")]
    pub name: String,
    /// Other devices with a rule for the same name. While there are any,
    /// none of them is merged into by it.
    pub shared_with: Vec<RuleOwner>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleOwner {
    pub id: i64,
    pub name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeenName {
    #[schema(example = "Sams-iPhone")]
    pub name: String,
    /// `dhcp` or `mdns`.
    pub signal: Signal,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetMergeRules {
    /// The rule names; replaces the device's rules. Empty removes them.
    pub names: Vec<String>,
}

fn not_found(id: i64) -> ApiError {
    ApiError::NotFound(format!("device {id} not found"))
}

async fn load(db: &Db, id: i64) -> ApiResult<MergeRules> {
    let shared = db.merge_rules_shared(id).await?;
    let rules = db
        .merge_rules(id)
        .await?
        .into_iter()
        .map(|name| {
            let key = merge_rules::key(&name);
            MergeRule {
                shared_with: shared
                    .iter()
                    .filter(|s| s.key == key)
                    .map(|s| RuleOwner {
                        id: s.device_id,
                        name: s.device_name.clone(),
                    })
                    .collect(),
                name,
            }
        })
        .collect();
    let seen = db
        .merge_rule_names_seen(id)
        .await?
        .into_iter()
        .map(|(signal, name)| SeenName { name, signal })
        .collect();
    Ok(MergeRules { rules, seen })
}

/// Get a device's merge rules
///
/// Opt-in auto-merge: a new device (first seen in the last few minutes)
/// whose MACs are all random and that sends a rule's name is merged into
/// this device, unless this device is online, rules on other devices match
/// too, or their operating systems differ. Router names never count.
#[utoipa::path(
    get,
    path = "/devices/{id}/merge-rules",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    responses(
        (status = 200, body = MergeRules),
        (status = 404, body = ErrorBody),
    ),
)]
async fn get_merge_rules(State(db): State<Db>, Path(id): Path<i64>) -> ApiResult<Json<MergeRules>> {
    if db.get_device(id).await?.is_none() {
        return Err(not_found(id));
    }
    Ok(Json(load(&db, id).await?))
}

/// Set a device's merge rules
///
/// Replaces the device's rules. Generic names (`iPhone`, `android-…`,
/// `Galaxy-S23`) are refused: many devices send them.
#[utoipa::path(
    put,
    path = "/devices/{id}/merge-rules",
    tag = "devices",
    params(("id" = i64, Path, description = "Device ID")),
    request_body = SetMergeRules,
    responses(
        (status = 200, body = MergeRules),
        (status = 400, description = "A name is generic, empty or too long, or too many", body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
)]
async fn set_merge_rules(
    State(db): State<Db>,
    Path(id): Path<i64>,
    Json(req): Json<SetMergeRules>,
) -> ApiResult<Json<MergeRules>> {
    let mut names: Vec<String> = Vec::new();
    for name in &req.names {
        let name = merge_rules::validate_name(name).map_err(ApiError::BadRequest)?;
        let key = merge_rules::key(&name);
        if !names.iter().any(|n| merge_rules::key(n) == key) {
            names.push(name);
        }
    }
    if names.len() > MAX_RULES {
        return Err(ApiError::BadRequest(format!(
            "a device can have at most {MAX_RULES} merge rules"
        )));
    }
    if !db.set_merge_rules(id, &names).await? {
        return Err(not_found(id));
    }
    Ok(Json(load(&db, id).await?))
}

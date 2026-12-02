use axum::{Extension, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json, Path},
};
use crate::{
    auth::{self, Principal, Role, Via},
    db::{ApiTokenRow, Db, NewApiToken},
};

const MAX_NAME_LEN: usize = 100;
const MAX_DAYS: u32 = 3650;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_tokens, create_token))
        .routes(routes!(delete_token))
}

/// An API token (without the secret, which is shown only at creation).
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiToken {
    pub id: i64,
    #[schema(example = "Home Assistant")]
    pub name: String,
    /// The token's first characters, to tell tokens apart.
    #[schema(example = "lanlord_Xy3q")]
    pub prefix: String,
    /// `viewer` tokens can only read; `admin` tokens can also change things.
    pub role: Role,
    /// Who created it; `null` in auth mode `none`.
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    /// `null`: never expires.
    pub expires_at: Option<DateTime<Utc>>,
    /// Last request made with it (updated at most once a minute).
    pub last_used_at: Option<DateTime<Utc>>,
}

/// A token that was just created, with its secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedApiToken {
    /// Send as `Authorization: Bearer <token>`. Shown only now: it cannot be
    /// read back later.
    #[schema(example = "lanlord_Xy3q…")]
    pub token: String,
    #[serde(flatten)]
    pub info: ApiToken,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateApiToken {
    /// What the token is for.
    #[schema(example = "Home Assistant")]
    pub name: String,
    pub role: Role,
    /// Days until it stops working; omit or `null` for never.
    #[schema(minimum = 1, maximum = 3650, example = 365)]
    pub expires_in_days: Option<u32>,
}

impl TryFrom<ApiTokenRow> for ApiToken {
    type Error = ApiError;

    fn try_from(row: ApiTokenRow) -> ApiResult<Self> {
        let role = Role::parse(&row.role).ok_or_else(|| {
            anyhow::anyhow!("API token {} has unknown role {:?}", row.id, row.role)
        })?;
        Ok(Self {
            id: row.id,
            name: row.name,
            prefix: row.prefix,
            role,
            created_by: row.created_by,
            created_at: row.created_at,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
        })
    }
}

/// Tokens are managed by admins in the browser. A token cannot see or create
/// tokens, so a leaked one cannot be used to mint replacements.
fn ensure_can_manage(user: &Principal) -> ApiResult<()> {
    if user.role < Role::Admin {
        return Err(ApiError::Forbidden("this requires the admin role".into()));
    }
    if matches!(user.via, Via::Token(_)) {
        return Err(ApiError::Forbidden(
            "API tokens cannot manage API tokens; log in instead".into(),
        ));
    }
    Ok(())
}

/// List API tokens
///
/// Needs an admin login (not a token).
#[utoipa::path(
    get,
    path = "/tokens",
    tag = "tokens",
    responses((status = 200, body = Vec<ApiToken>)),
)]
async fn list_tokens(
    State(db): State<Db>,
    Extension(user): Extension<Principal>,
) -> ApiResult<Json<Vec<ApiToken>>> {
    ensure_can_manage(&user)?;
    let tokens = db.list_api_tokens().await?;
    Ok(Json(
        tokens
            .into_iter()
            .map(ApiToken::try_from)
            .collect::<ApiResult<_>>()?,
    ))
}

/// Create an API token
///
/// The response holds the token; it is not shown again. Needs an admin login
/// (not a token).
#[utoipa::path(
    post,
    path = "/tokens",
    tag = "tokens",
    request_body = CreateApiToken,
    responses(
        (status = 201, body = CreatedApiToken),
        (status = 400, body = ErrorBody),
    ),
)]
async fn create_token(
    State(db): State<Db>,
    Extension(user): Extension<Principal>,
    Json(req): Json<CreateApiToken>,
) -> ApiResult<(StatusCode, Json<CreatedApiToken>)> {
    ensure_can_manage(&user)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("name must not be empty".into()));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "name is longer than {MAX_NAME_LEN} characters"
        )));
    }
    let expires_at = match req.expires_in_days {
        None => None,
        Some(days @ 1..=MAX_DAYS) => Some(Utc::now() + chrono::Duration::days(days.into())),
        Some(_) => {
            return Err(ApiError::BadRequest(format!(
                "expires_in_days must be between 1 and {MAX_DAYS}"
            )));
        }
    };
    let (token, hash, prefix) = auth::new_api_token();
    let row = db
        .create_api_token(&NewApiToken {
            name,
            token_hash: &hash,
            prefix: &prefix,
            role: req.role.as_str(),
            created_by: user.name.as_deref(),
            expires_at,
        })
        .await?;
    tracing::info!(name, role = req.role.as_str(), by = ?user.name, "API token created");
    Ok((
        StatusCode::CREATED,
        Json(CreatedApiToken {
            token,
            info: row.try_into()?,
        }),
    ))
}

/// Revoke an API token
///
/// It stops working immediately. Needs an admin login (not a token).
#[utoipa::path(
    delete,
    path = "/tokens/{id}",
    tag = "tokens",
    params(("id" = i64, Path, description = "Token ID")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, body = ErrorBody),
    ),
)]
async fn delete_token(
    State(db): State<Db>,
    Extension(user): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    ensure_can_manage(&user)?;
    if db.delete_api_token(id).await? {
        tracing::info!(id, by = ?user.name, "API token revoked");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound(format!("API token {id} not found")))
    }
}

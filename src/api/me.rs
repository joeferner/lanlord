use axum::{Extension, extract::State};
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{AppState, error::Json};
use crate::{
    auth::{Auth, Principal, Role},
    config::AuthMode,
};

/// The caller.
#[derive(Serialize, ToSchema)]
pub struct Me {
    /// `none`: no login, everyone is an admin. `oidc`: logged in with the
    /// OpenID Connect provider; log out with a `POST` to `/auth/logout`.
    pub auth_mode: AuthMode,
    /// Display name; `null` in auth mode `none`.
    #[schema(example = "Jane Doe")]
    pub name: Option<String>,
    pub email: Option<String>,
    pub role: Role,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_me))
}

/// Current user
///
/// Who is logged in and their role. Answers 401 when nobody is: send the
/// browser to `/auth/login?return_to=<path>`.
#[utoipa::path(
    get,
    path = "/me",
    tag = "system",
    responses((status = 200, body = Me)),
)]
async fn get_me(State(auth): State<Auth>, Extension(user): Extension<Principal>) -> Json<Me> {
    Json(Me {
        auth_mode: auth.mode(),
        name: user.name,
        email: user.email,
        role: user.role,
    })
}

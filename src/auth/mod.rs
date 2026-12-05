//! Authentication and authorization.
//!
//! Two modes (`auth.mode`):
//! - `none`: everyone is an admin. For development or behind an auth proxy.
//! - `oidc`: users log in with an OpenID Connect provider (see [`oidc`]); the
//!   provider's groups claim decides their role. A login is a server-side
//!   session: the cookie holds a random token, the database its hash.
//!
//! In mode `oidc`, scripts and integrations call the API with an API token
//! instead (`Authorization: Bearer <token>`), created by an admin with the
//! admin or viewer role. Tokens are stored hashed, like sessions.
//!
//! [`authenticate`] runs for every request and attaches the caller's
//! [`Principal`], if any. The API then needs a viewer for reads and an admin
//! for writes ([`require_role`]); web UI pages redirect to the login.

mod oidc;

use std::{sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use cookie::{Cookie, SameSite};

use crate::base_path::BasePath;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::{
    api::ApiError,
    config::{AuthConfig, AuthMode},
    db::{Db, Session},
};

pub use oidc::router;

pub const SESSION_COOKIE: &str = "lanlord_session";
/// API tokens start with this, so they are easy to recognize (and to find
/// with secret scanners).
pub const TOKEN_PREFIX: &str = "lanlord_";
/// How often a token's `last_used_at` is updated at most.
const TOUCH_AFTER: chrono::Duration = chrono::Duration::minutes(1);
/// A session is extended at most this often, to save database writes.
const EXTEND_AFTER: chrono::Duration = chrono::Duration::hours(1);

/// What a user may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read-only.
    Viewer,
    /// Can change devices, locations, tags and settings.
    Admin,
}

impl Role {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Admin => "admin",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Role::Viewer),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

/// The caller of a request.
#[derive(Debug, Clone)]
pub struct Principal {
    /// `None` in auth mode `none`.
    pub name: Option<String>,
    pub email: Option<String>,
    pub role: Role,
    pub via: Via,
}

/// How the caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Auth mode `none`.
    Anonymous,
    /// A login session (browser cookie).
    Session,
    /// An API token, by ID.
    Token(i64),
}

/// Authentication state shared by the handlers.
#[derive(Clone)]
pub struct Auth(Arc<Inner>);

struct Inner {
    mode: AuthMode,
    db: Option<Db>,
    oidc: Option<oidc::Oidc>,
}

impl Auth {
    /// Auth mode `none`: every request is an admin's.
    pub fn none() -> Self {
        Self(Arc::new(Inner {
            mode: AuthMode::None,
            db: None,
            oidc: None,
        }))
    }

    /// Builds the configured mode. The OIDC provider is contacted on the first
    /// login, so lanlord starts even while the provider is down.
    pub fn new(config: &AuthConfig, db: Db) -> anyhow::Result<Self> {
        match config.mode {
            AuthMode::None => Ok(Self::none()),
            AuthMode::Oidc => Ok(Self(Arc::new(Inner {
                mode: AuthMode::Oidc,
                oidc: Some(oidc::Oidc::new(config.oidc.clone())?),
                db: Some(db),
            }))),
        }
    }

    pub fn mode(&self) -> AuthMode {
        self.0.mode
    }

    fn oidc(&self) -> Option<&oidc::Oidc> {
        self.0.oidc.as_ref()
    }

    fn db(&self) -> &Db {
        self.0.db.as_ref().expect("oidc mode has a database")
    }

    /// Deletes expired sessions at startup and then every hour.
    pub fn start_pruning(&self) {
        if self.mode() == AuthMode::None {
            return;
        }
        let db = self.db().clone();
        tokio::spawn(async move {
            loop {
                match db.prune_sessions(Utc::now()).await {
                    Ok(0) => {}
                    Ok(n) => tracing::debug!(deleted = n, "pruned expired sessions"),
                    Err(err) => tracing::warn!("pruning expired sessions failed: {err}"),
                }
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
    }

    /// Starts a session for a user who just logged in; returns its cookie.
    async fn create_session(
        &self,
        session: Session,
        base: &BasePath,
    ) -> sqlx::Result<Cookie<'static>> {
        let token = random_token();
        self.db()
            .create_session(&hash_token(&token), &session)
            .await?;
        Ok(self.session_cookie(token, base))
    }

    /// Ends the session of this request, if there is one; returns it.
    async fn end_session(&self, headers: &HeaderMap) -> sqlx::Result<Option<Session>> {
        match session_token(headers) {
            Some(token) => self.db().delete_session(&hash_token(&token)).await,
            None => Ok(None),
        }
    }

    /// The session cookie, for the pages under `base` only (other apps on the
    /// same host do not get it).
    fn session_cookie(&self, token: String, base: &BasePath) -> Cookie<'static> {
        let ttl = self.oidc().expect("oidc mode").session_ttl();
        Cookie::build((SESSION_COOKIE, token))
            .path(base.cookie_path())
            .http_only(true)
            .secure(self.secure_cookies())
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::seconds(ttl.num_seconds()))
            .build()
    }

    fn removal_cookie(&self, base: &BasePath) -> Cookie<'static> {
        Cookie::build((SESSION_COOKIE, ""))
            .path(base.cookie_path())
            .http_only(true)
            .secure(self.secure_cookies())
            .same_site(SameSite::Lax)
            .max_age(cookie::time::Duration::ZERO)
            .build()
    }

    /// Cookies are `Secure` when lanlord is served over HTTPS.
    fn secure_cookies(&self) -> bool {
        self.oidc()
            .is_some_and(|o| o.public_url().scheme() == "https")
    }

    /// Looks up the caller. Returns a new cookie when the session was extended.
    async fn principal(
        &self,
        headers: &HeaderMap,
        base: &BasePath,
    ) -> sqlx::Result<(Option<Principal>, Option<Cookie<'static>>)> {
        if self.mode() == AuthMode::None {
            let admin = Principal {
                name: None,
                email: None,
                role: Role::Admin,
                via: Via::Anonymous,
            };
            return Ok((Some(admin), None));
        }
        // A request with a token is judged by the token alone, never the cookie.
        if let Some(token) = bearer_token(headers) {
            return Ok((self.token_principal(token).await?, None));
        }
        let Some(token) = session_token(headers) else {
            return Ok((None, None));
        };
        let hash = hash_token(&token);
        let now = Utc::now();
        let Some(session) = self.db().get_session(&hash, now).await? else {
            return Ok((None, None));
        };
        let Some(role) = Role::parse(&session.role) else {
            return Ok((None, None));
        };
        // Sliding expiry: activity keeps the login alive.
        let ttl = self.oidc().expect("oidc mode").session_ttl();
        let mut cookie = None;
        if session.expires_at < now + ttl - EXTEND_AFTER {
            self.db().extend_session(&hash, now + ttl).await?;
            cookie = Some(self.session_cookie(token, base));
        }
        let principal = Principal {
            name: session.name,
            email: session.email,
            role,
            via: Via::Session,
        };
        Ok((Some(principal), cookie))
    }

    async fn token_principal(&self, token: &str) -> sqlx::Result<Option<Principal>> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let now = Utc::now();
        let Some(row) = self.db().find_api_token(&hash_token(token), now).await? else {
            return Ok(None);
        };
        let Some(role) = Role::parse(&row.role) else {
            return Ok(None);
        };
        if row.last_used_at.is_none_or(|t| t < now - TOUCH_AFTER) {
            self.db().touch_api_token(row.id, now).await?;
        }
        Ok(Some(Principal {
            name: Some(format!("API token \"{}\"", row.name)),
            email: None,
            role,
            via: Via::Token(row.id),
        }))
    }

    /// Whether an unsafe request comes from lanlord's own pages. Browsers send
    /// `Origin` on cross-origin requests; one from another site (even a
    /// same-site subdomain the `SameSite` cookie lets through) is refused.
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        let Some(oidc) = self.oidc() else {
            return true;
        };
        match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            None => true,
            Some(origin) => origin == oidc.public_url().origin().ascii_serialization(),
        }
    }
}

/// Resolves the caller of every request and stores it as an extension.
pub async fn authenticate(State(auth): State<Auth>, mut req: Request, next: Next) -> Response {
    let base = req
        .extensions()
        .get::<BasePath>()
        .cloned()
        .unwrap_or_default();
    let (principal, cookie) = match auth.principal(req.headers(), &base).await {
        Ok(found) => found,
        Err(err) => return ApiError::Internal(err.into()).into_response(),
    };
    if let Some(principal) = principal {
        req.extensions_mut().insert(principal);
    }
    let mut res = next.run(req).await;
    if let Some(cookie) = cookie
        && let Ok(value) = HeaderValue::from_str(&cookie.to_string())
    {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    res
}

/// For the API: reading needs a viewer, everything else an admin.
pub async fn require_role(State(auth): State<Auth>, req: Request, next: Next) -> Response {
    let read = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let Some(principal) = req.extensions().get::<Principal>() else {
        return ApiError::Unauthorized.into_response();
    };
    if !read && principal.role < Role::Admin {
        return ApiError::Forbidden("this requires the admin role".into()).into_response();
    }
    // Only cookies are sent by browsers on their own; a token is not (no CSRF).
    if !read && principal.via == Via::Session && !auth.same_origin(req.headers()) {
        return ApiError::Forbidden("cross-origin request refused".into()).into_response();
    }
    next.run(req).await
}

/// The token of an `Authorization: Bearer <token>` header.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// A new API token: `(token, hash to store, prefix to show)`.
pub(crate) fn new_api_token() -> (String, String, String) {
    let token = format!("{TOKEN_PREFIX}{}", random_token());
    let hash = hash_token(&token);
    let prefix = token[..TOKEN_PREFIX.len() + 4].to_string();
    (token, hash, prefix)
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|c| c.name() == SESSION_COOKIE)
        .map(|c| c.value().to_string())
}

/// 256 random bits, URL-safe.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random number generator");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_and_hashed() {
        let (a, b) = (random_token(), random_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert_eq!(hash_token(&a), hash_token(&a));
        assert_ne!(hash_token(&a), a);
    }

    #[test]
    fn reads_bearer_tokens() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "Bearer lanlord_x ".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("lanlord_x"));
        headers.insert(header::AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);

        let (token, hash, prefix) = new_api_token();
        assert!(token.starts_with("lanlord_") && token.starts_with(&prefix));
        assert_eq!(prefix.len(), 12);
        assert_eq!(hash, hash_token(&token));
    }

    #[test]
    fn finds_the_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "a=1; lanlord_session=tok; b=2".parse().unwrap(),
        );
        assert_eq!(session_token(&headers).as_deref(), Some("tok"));
        headers.insert(header::COOKIE, "other=1".parse().unwrap());
        assert_eq!(session_token(&headers), None);
    }
}

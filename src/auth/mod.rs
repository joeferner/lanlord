//! Authentication and authorization.
//!
//! Three modes (`auth.mode`):
//! - `none`: everyone is an admin. For development or trusted networks.
//! - `oidc`: users log in with an OpenID Connect provider (see [`oidc`]); the
//!   provider's groups claim decides their role. A login is a server-side
//!   session: the cookie holds a random token, the database its hash.
//! - `proxy`: a forward-auth proxy logs users in and names them and their
//!   groups in request headers, believed only from trusted addresses (see
//!   [`proxy`]).
//!
//! In modes `oidc` and `proxy`, scripts and integrations call the API with an API token
//! instead (`Authorization: Bearer <token>`), created by an admin with the
//! admin or viewer role. Tokens are stored hashed, like sessions.
//!
//! [`authenticate`] runs for every request and attaches the caller's
//! [`Principal`], if any. The API then needs a viewer for reads and an admin
//! for writes ([`require_role`]); web UI pages redirect to the login.

mod oidc;
mod proxy;

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{ConnectInfo, Request, State, connect_info::MockConnectInfo},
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
pub use proxy::Refusal;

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
    /// Named by the forward-auth proxy (auth mode `proxy`).
    Proxy,
}

impl Via {
    /// Whether the browser sends the credentials on its own (a cookie, the
    /// proxy's cookie), so that another site could make it send a request.
    fn ambient(self) -> bool {
        matches!(self, Via::Session | Via::Proxy)
    }
}

/// Authentication state shared by the handlers.
#[derive(Clone)]
pub struct Auth(Arc<Inner>);

struct Inner {
    mode: AuthMode,
    db: Option<Db>,
    oidc: Option<oidc::Oidc>,
    proxy: Option<proxy::Proxy>,
}

impl Auth {
    /// Auth mode `none`: every request is an admin's.
    pub fn none() -> Self {
        Self(Arc::new(Inner {
            mode: AuthMode::None,
            db: None,
            oidc: None,
            proxy: None,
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
                proxy: None,
                db: Some(db),
            }))),
            AuthMode::Proxy => Ok(Self(Arc::new(Inner {
                mode: AuthMode::Proxy,
                oidc: None,
                proxy: Some(proxy::Proxy::new(config.proxy.clone())?),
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

    fn proxy(&self) -> Option<&proxy::Proxy> {
        self.0.proxy.as_ref()
    }

    fn db(&self) -> &Db {
        self.0
            .db
            .as_ref()
            .expect("modes with login have a database")
    }

    /// Whether the web UI offers to log out: always with OIDC, with a proxy
    /// only when its logout URL is configured.
    pub fn can_log_out(&self) -> bool {
        match self.mode() {
            AuthMode::None => false,
            AuthMode::Oidc => true,
            AuthMode::Proxy => self.proxy().and_then(proxy::Proxy::logout_url).is_some(),
        }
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

    /// Looks up the caller of a request from `peer`. Returns a new cookie
    /// when the session was extended, and in mode `proxy` why nobody is
    /// logged in.
    async fn principal(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        base: &BasePath,
    ) -> sqlx::Result<Caller> {
        if self.mode() == AuthMode::None {
            let admin = Principal {
                name: None,
                email: None,
                role: Role::Admin,
                via: Via::Anonymous,
            };
            return Ok(Caller::found(admin));
        }
        // A request with a token is judged by the token alone, never the
        // cookie or the proxy's headers.
        if let Some(token) = bearer_token(headers) {
            return Ok(Caller {
                principal: self.token_principal(token).await?,
                ..Caller::default()
            });
        }
        if let Some(proxy) = self.proxy() {
            return Ok(match proxy.principal(headers, peer) {
                Ok(p) => Caller::found(p),
                Err(refusal) => Caller {
                    refusal: Some(refusal),
                    ..Caller::default()
                },
            });
        }
        let Some(token) = session_token(headers) else {
            return Ok(Caller::default());
        };
        let hash = hash_token(&token);
        let now = Utc::now();
        let Some(session) = self.db().get_session(&hash, now).await? else {
            return Ok(Caller::default());
        };
        let Some(role) = Role::parse(&session.role) else {
            return Ok(Caller::default());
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
        Ok(Caller {
            principal: Some(principal),
            cookie,
            refusal: None,
        })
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
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if let Some(oidc) = self.oidc() {
            return match origin {
                None => true,
                Some(origin) => origin == oidc.public_url().origin().ascii_serialization(),
            };
        }
        if self.proxy().is_none() {
            return true;
        }
        // lanlord does not know its public URL in mode `proxy`. Browsers say
        // where a request comes from in `Sec-Fetch-Site`; older ones are held
        // to the host the proxy forwards.
        if let Some(site) = headers.get("sec-fetch-site") {
            return matches!(site.as_bytes(), b"same-origin" | b"none");
        }
        let Some(origin) = origin else {
            return true;
        };
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim);
        let origin_host = url::Url::parse(origin).ok().and_then(|u| {
            let host = u.host_str()?.to_string();
            Some(match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        });
        matches!((origin_host, host), (Some(o), Some(h)) if o.eq_ignore_ascii_case(h))
    }
}

/// Who sent a request, as [`Auth::principal`] found out.
#[derive(Default)]
struct Caller {
    principal: Option<Principal>,
    /// A new session cookie, when the session was extended.
    cookie: Option<Cookie<'static>>,
    /// Mode `proxy`: why nobody is logged in.
    refusal: Option<Refusal>,
}

impl Caller {
    fn found(principal: Principal) -> Self {
        Self {
            principal: Some(principal),
            ..Self::default()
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
    let peer = peer_addr(&req);
    let Caller {
        principal,
        cookie,
        refusal,
    } = match auth.principal(req.headers(), peer, &base).await {
        Ok(found) => found,
        Err(err) => return ApiError::Internal(err.into()).into_response(),
    };
    if let Some(principal) = principal {
        req.extensions_mut().insert(principal);
    }
    if let Some(refusal) = refusal {
        req.extensions_mut().insert(refusal);
    }
    let mut res = next.run(req).await;
    if let Some(cookie) = cookie
        && let Ok(value) = HeaderValue::from_str(&cookie.to_string())
    {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    res
}

/// The address the connection comes from: `ConnectInfo`, or the
/// `MockConnectInfo` tests set (as the `ConnectInfo` extractor reads it).
fn peer_addr(req: &Request) -> Option<IpAddr> {
    let ext = req.extensions();
    ext.get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .or_else(|| ext.get::<MockConnectInfo<SocketAddr>>().map(|m| m.0))
        .map(|addr| addr.ip())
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
    if !read && principal.via.ambient() && !auth.same_origin(req.headers()) {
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
    fn proxy_mode_refuses_cross_site_writes() {
        let auth = Auth(Arc::new(Inner {
            mode: AuthMode::Proxy,
            db: None,
            oidc: None,
            proxy: Some(
                proxy::Proxy::new(crate::config::ProxyAuthConfig {
                    trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
                    ..Default::default()
                })
                .unwrap(),
            ),
        }));
        let ok = |pairs: &[(&'static str, &str)]| {
            let headers: HeaderMap = pairs
                .iter()
                .map(|(k, v)| (header::HeaderName::from_static(k), v.parse().unwrap()))
                .collect();
            auth.same_origin(&headers)
        };
        // Browsers that send Sec-Fetch-Site are judged by it alone.
        assert!(ok(&[
            ("sec-fetch-site", "same-origin"),
            ("origin", "https://x")
        ]));
        assert!(!ok(&[("sec-fetch-site", "cross-site")]));
        assert!(!ok(&[("sec-fetch-site", "same-site")]));
        // Older ones by Origin against the forwarded host.
        assert!(ok(&[]));
        assert!(ok(&[
            ("origin", "https://lan.example.com"),
            ("host", "lan.example.com")
        ]));
        assert!(ok(&[
            ("origin", "https://lan.example.com:8443"),
            ("host", "10.0.0.5:8686"),
            ("x-forwarded-host", "lan.example.com:8443"),
        ]));
        assert!(!ok(&[
            ("origin", "https://evil.example"),
            ("host", "lan.example.com")
        ]));
        assert!(!ok(&[("origin", "null"), ("host", "lan.example.com")]));
        assert!(!ok(&[("origin", "https://lan.example.com")]));
        assert!(!auth.can_log_out());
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

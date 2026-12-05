//! OpenID Connect login: Authorization Code flow with PKCE.
//!
//! - `GET /auth/login?return_to=/path` sends the browser to the provider.
//! - `GET /auth/callback` takes the provider's answer, checks the ID token,
//!   maps the groups claim to a role and starts a session.
//! - `POST /auth/logout` ends the session and, if the provider supports
//!   RP-initiated logout, the provider's session too.
//!
//! The provider is discovered on first use and re-discovered hourly (or when an
//! ID token fails to verify), so lanlord starts while the provider is down and
//! picks up rotated signing keys.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Context;
use axum::{
    Extension, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use cookie::{Cookie, SameSite};
use openidconnect::{
    AccessToken, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndSessionUrl,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, IssuerUrl, LogoutRequest, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, PostLogoutRedirectUrl,
    ProviderMetadataWithLogout, RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreIdToken},
    reqwest,
};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use super::{Auth, Principal, Refusal, Role};
use crate::base_path::BasePath;
use crate::{
    config::{AuthMode, OidcConfig},
    db::Session,
};

const LOGIN_COOKIE: &str = "lanlord_login";
/// How long a user has to complete the login at the provider.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(600);
/// Pending logins kept at most (protects memory from login floods).
const MAX_PENDING: usize = 10_000;
const REDISCOVER_AFTER: Duration = Duration::from_secs(3600);

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub(super) struct Oidc {
    config: OidcConfig,
    redirect_url: RedirectUrl,
    /// lanlord's base URL (the redirect URL's origin).
    public_url: Url,
    http: reqwest::Client,
    provider: tokio::sync::Mutex<Option<(Instant, Arc<Provider>)>>,
    /// Logins started at the provider, by `state`.
    pending: Mutex<HashMap<String, PendingLogin>>,
}

struct Provider {
    client: Client,
    end_session: Option<EndSessionUrl>,
    userinfo: Option<Url>,
}

struct PendingLogin {
    verifier: PkceCodeVerifier,
    nonce: Nonce,
    return_to: String,
    started: Instant,
}

impl Oidc {
    pub(super) fn new(config: OidcConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let redirect_url = RedirectUrl::new(config.redirect_url.clone())
            .context("invalid auth.oidc.redirect_url")?;
        let public_url = redirect_url.url().join("/")?;
        let http = reqwest::Client::builder()
            // Following redirects would let a provider point us anywhere (SSRF).
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            config,
            redirect_url,
            public_url,
            http,
            provider: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub(super) fn public_url(&self) -> &Url {
        &self.public_url
    }

    pub(super) fn session_ttl(&self) -> chrono::Duration {
        chrono::Duration::days(self.config.session_days.into())
    }

    /// The discovered provider; `refresh` forces a new discovery.
    async fn provider(&self, refresh: bool) -> anyhow::Result<Arc<Provider>> {
        let mut cached = self.provider.lock().await;
        if let Some((at, provider)) = cached.as_ref()
            && !refresh
            && at.elapsed() < REDISCOVER_AFTER
        {
            return Ok(provider.clone());
        }
        let issuer = IssuerUrl::new(self.config.issuer_url.clone())?;
        let metadata = ProviderMetadataWithLogout::discover_async(issuer, &self.http)
            .await
            .with_context(|| format!("OIDC discovery at {} failed", self.config.issuer_url))?;
        let end_session = metadata.additional_metadata().end_session_endpoint.clone();
        let userinfo = metadata.userinfo_endpoint().map(|u| u.url().clone());
        let secret = Some(&self.config.client_secret)
            .filter(|s| !s.is_empty())
            .map(|s| ClientSecret::new(s.clone()));
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.config.client_id.clone()),
            secret,
        )
        .set_redirect_uri(self.redirect_url.clone());
        let provider = Arc::new(Provider {
            client,
            end_session,
            userinfo,
        });
        *cached = Some((Instant::now(), provider.clone()));
        tracing::info!(issuer = %self.config.issuer_url, "OIDC provider discovered");
        Ok(provider)
    }

    fn start_login(&self, state: &CsrfToken, login: PendingLogin) {
        let mut pending = self.pending.lock().expect("not poisoned");
        pending.retain(|_, l| l.started.elapsed() < LOGIN_TIMEOUT);
        if pending.len() >= MAX_PENDING {
            // Under a flood, drop the oldest half rather than refuse everyone.
            let mut ages: Vec<_> = pending.values().map(|l| l.started).collect();
            ages.sort();
            let cutoff = ages[ages.len() / 2];
            pending.retain(|_, l| l.started > cutoff);
        }
        pending.insert(state.secret().clone(), login);
    }

    fn finish_login(&self, state: &str) -> Option<PendingLogin> {
        let mut pending = self.pending.lock().expect("not poisoned");
        pending
            .remove(state)
            .filter(|l| l.started.elapsed() < LOGIN_TIMEOUT)
    }

    /// Maps the user's groups to a role; `None` means no access.
    fn role(&self, groups: &[String]) -> Option<Role> {
        let member = |group: &str| groups.iter().any(|g| g == group.trim());
        let viewer_group = self.config.viewer_group.trim();
        if member(&self.config.admin_group) {
            Some(Role::Admin)
        } else if viewer_group.is_empty() || member(viewer_group) {
            Some(Role::Viewer)
        } else {
            None
        }
    }

    /// The provider's logout URL for this ID token, if it has one.
    fn logout_url(&self, provider: &Provider, id_token: Option<&str>) -> Option<Url> {
        let endpoint = provider.end_session.clone()?;
        let mut req = LogoutRequest::from(endpoint)
            .set_client_id(ClientId::new(self.config.client_id.clone()));
        if let Some(token) = id_token.and_then(|t| t.parse::<CoreIdToken>().ok()) {
            req = req.set_id_token_hint(&token);
        }
        if let Ok(url) = PostLogoutRedirectUrl::new(self.config.post_logout_redirect_url.clone()) {
            req = req.set_post_logout_redirect_uri(url);
        }
        Some(req.http_get_url())
    }

    /// Fetches the userinfo claims, for a groups claim missing from the ID token.
    async fn userinfo(
        &self,
        provider: &Provider,
        token: &AccessToken,
        subject: &str,
    ) -> anyhow::Result<Option<Value>> {
        let Some(url) = provider.userinfo.clone() else {
            return Ok(None);
        };
        let body = self
            .http
            .get(url)
            .bearer_auth(token.secret())
            .header(header::ACCEPT, "application/json")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        // A signed (JWT) userinfo response is not supported; ignore it.
        let Ok(claims) = serde_json::from_slice::<Value>(&body) else {
            return Ok(None);
        };
        anyhow::ensure!(
            claims.get("sub").and_then(Value::as_str) == Some(subject),
            "userinfo is for another subject"
        );
        Ok(Some(claims))
    }
}

/// The `/auth/*` routes.
pub fn router(auth: Auth) -> Router {
    Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .route("/auth/logged-out", get(logged_out))
        .with_state(auth)
}

#[derive(Deserialize)]
struct LoginParams {
    return_to: Option<String>,
}

async fn login(
    State(auth): State<Auth>,
    base: BasePath,
    user: Option<Extension<Principal>>,
    refusal: Option<Extension<Refusal>>,
    Query(params): Query<LoginParams>,
) -> Response {
    let return_to = safe_return_to(params.return_to.as_deref(), &base);
    // The proxy logs users in before the request reaches lanlord: either it
    // did, or there is nothing lanlord can do but say why not.
    if auth.mode() == AuthMode::Proxy {
        if user.is_some() {
            return Redirect::to(&return_to).into_response();
        }
        let why = refusal.map_or_else(
            || "The login proxy did not name a user.".to_string(),
            |Extension(r)| r.0,
        );
        return page(
            &base,
            StatusCode::FORBIDDEN,
            "Not logged in",
            &why,
            Some(("Try again", &return_to)),
        );
    }
    let Some(oidc) = auth.oidc() else {
        return Redirect::to(&return_to).into_response();
    };
    let provider = match oidc.provider(false).await {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!("{err:#}");
            return page(
                &base,
                StatusCode::BAD_GATEWAY,
                "Login unavailable",
                "The login provider cannot be reached. Try again in a moment.",
                Some(("Try again", &base.url("/auth/login"))),
            );
        }
    };
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = provider
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge);
    for scope in &oidc.config.scopes {
        if scope != "openid" {
            req = req.add_scope(Scope::new(scope.clone()));
        }
    }
    let (url, state, nonce) = req.url();
    oidc.start_login(
        &state,
        PendingLogin {
            verifier,
            nonce,
            return_to,
            started: Instant::now(),
        },
    );
    // Binds the login to this browser: the callback must come with the cookie.
    let cookie = Cookie::build((LOGIN_COOKIE, state.secret().clone()))
        .path(base.url("/auth"))
        .http_only(true)
        .secure(auth.secure_cookies())
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::seconds(
            LOGIN_TIMEOUT.as_secs() as i64
        ))
        .build();
    with_cookies(Redirect::to(url.as_str()), [cookie])
}

#[derive(Deserialize)]
struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(
    State(auth): State<Auth>,
    base: BasePath,
    headers: HeaderMap,
    Query(params): Query<CallbackParams>,
) -> Response {
    let Some(oidc) = auth.oidc() else {
        return Redirect::to(&base.url("/")).into_response();
    };
    let clear_login = Cookie::build((LOGIN_COOKIE, ""))
        .path(base.url("/auth"))
        .max_age(cookie::time::Duration::ZERO)
        .build();
    let login = base.url("/auth/login");
    let retry = Some(("Try again", login.as_str()));
    if let Some(error) = params.error {
        let detail = params.error_description.unwrap_or(error);
        tracing::warn!("login refused by the provider: {detail}");
        let msg = format!("The login provider refused the login: {detail}");
        return with_cookies(
            page(&base, StatusCode::FORBIDDEN, "Login failed", &msg, retry),
            [clear_login],
        );
    }
    let (Some(code), Some(state)) = (params.code, params.state) else {
        return page(
            &base,
            StatusCode::BAD_REQUEST,
            "Login failed",
            "The login response is incomplete.",
            retry,
        );
    };
    let cookie_state = cookie_value(&headers, LOGIN_COOKIE);
    let pending = (cookie_state.as_deref() == Some(state.as_str()))
        .then(|| oidc.finish_login(&state))
        .flatten();
    let Some(pending) = pending else {
        return with_cookies(
            page(
                &base,
                StatusCode::BAD_REQUEST,
                "Login expired",
                "This login was started in another browser or took too long.",
                retry,
            ),
            [clear_login],
        );
    };

    match complete_login(&auth, oidc, code, pending, &base).await {
        Ok(LoginOutcome::Session(cookie, return_to)) => {
            with_cookies(Redirect::to(&return_to), [cookie, clear_login])
        }
        Ok(LoginOutcome::Denied { name, logout_url }) => {
            let viewer = oidc.config.viewer_group.trim();
            let groups = if viewer.is_empty() {
                format!("the {} group", oidc.config.admin_group)
            } else {
                format!("the {} or {} group", oidc.config.admin_group, viewer)
            };
            let msg = format!(
                "{name} is signed in but not a member of {groups}. Ask an administrator for access."
            );
            let link = logout_url
                .as_ref()
                .map(|u| ("Sign in as someone else", u.as_str()));
            with_cookies(
                page(&base, StatusCode::FORBIDDEN, "Access denied", &msg, link),
                [clear_login],
            )
        }
        Err(err) => {
            tracing::warn!("login failed: {err:#}");
            with_cookies(
                page(
                    &base,
                    StatusCode::BAD_GATEWAY,
                    "Login failed",
                    "The login could not be completed. See the server log for details.",
                    retry,
                ),
                [clear_login],
            )
        }
    }
}

enum LoginOutcome {
    Session(Cookie<'static>, String),
    Denied {
        name: String,
        logout_url: Option<Url>,
    },
}

async fn complete_login(
    auth: &Auth,
    oidc: &Oidc,
    code: String,
    pending: PendingLogin,
    base: &BasePath,
) -> anyhow::Result<LoginOutcome> {
    let mut provider = oidc.provider(false).await?;
    let tokens = provider
        .client
        .exchange_code(AuthorizationCode::new(code))?
        .set_pkce_verifier(pending.verifier)
        .request_async(&oidc.http)
        .await
        .map_err(|e| anyhow::anyhow!("token request failed: {e:?}"))?;
    let id_token = tokens
        .id_token()
        .context("the provider returned no ID token")?;
    // The signing keys may have rotated: re-discover once before giving up.
    let verified = id_token
        .claims(&provider.client.id_token_verifier(), &pending.nonce)
        .map(|c| c.subject().to_string());
    let subject = match verified {
        Ok(subject) => subject,
        Err(first) => {
            provider = oidc.provider(true).await?;
            id_token
                .claims(&provider.client.id_token_verifier(), &pending.nonce)
                .map_err(|_| first)
                .context("invalid ID token")?
                .subject()
                .to_string()
        }
    };
    // Verified above; read every claim, including non-standard ones.
    let id_token_str = id_token.to_string();
    let claims = jwt_payload(&id_token_str)?;

    let mut groups = claim_strings(&claims, &oidc.config.groups_claim);
    let mut info = None;
    if groups.is_none() {
        info = oidc
            .userinfo(&provider, tokens.access_token(), &subject)
            .await
            .context("userinfo request failed")?;
        groups = info
            .as_ref()
            .and_then(|i| claim_strings(i, &oidc.config.groups_claim));
    }
    let lookup = |key: &str| -> Option<String> {
        [Some(&claims), info.as_ref()]
            .into_iter()
            .flatten()
            .find_map(|c| c.get(key).and_then(Value::as_str))
            .map(str::to_string)
    };
    let email = lookup("email");
    let name = lookup("name")
        .or_else(|| lookup("preferred_username"))
        .or_else(|| email.clone());
    let who = name.clone().unwrap_or_else(|| subject.clone());

    let groups = groups.unwrap_or_default();
    let Some(role) = oidc.role(&groups) else {
        tracing::info!(user = %who, ?groups, "login denied: no lanlord group");
        return Ok(LoginOutcome::Denied {
            name: who,
            logout_url: oidc.logout_url(&provider, Some(&id_token_str)),
        });
    };

    let now = Utc::now();
    let cookie = auth
        .create_session(
            Session {
                subject,
                name,
                email,
                role: role.as_str().into(),
                id_token: Some(id_token_str),
                created_at: now,
                expires_at: now + oidc.session_ttl(),
            },
            base,
        )
        .await?;
    tracing::info!(user = %who, role = role.as_str(), "logged in");
    Ok(LoginOutcome::Session(cookie, pending.return_to))
}

async fn logout(State(auth): State<Auth>, base: BasePath, headers: HeaderMap) -> Response {
    if let Some(proxy) = auth.proxy() {
        let target = proxy
            .logout_url()
            .map_or_else(|| base.url("/"), String::from);
        return Redirect::to(&target).into_response();
    }
    let Some(oidc) = auth.oidc() else {
        return Redirect::to(&base.url("/")).into_response();
    };
    let session = match auth.end_session(&headers).await {
        Ok(s) => s,
        Err(err) => return crate::api::ApiError::Internal(err.into()).into_response(),
    };
    let removal = auth.removal_cookie(&base);
    // Without a session there is nothing to end at the provider.
    let provider_logout = match &session {
        Some(s) => match oidc.provider(false).await {
            Ok(p) => oidc.logout_url(&p, s.id_token.as_deref()),
            Err(err) => {
                tracing::warn!("{err:#}");
                None
            }
        },
        None => None,
    };
    let target = provider_logout.map_or_else(|| base.url("/auth/logged-out"), String::from);
    with_cookies(Redirect::to(&target), [removal])
}

async fn logged_out(State(auth): State<Auth>, base: BasePath) -> Response {
    if auth.mode() != AuthMode::Oidc {
        return Redirect::to(&base.url("/")).into_response();
    }
    page(
        &base,
        StatusCode::OK,
        "Logged out",
        "You have logged out of lanlord.",
        Some(("Log in again", &base.url("/auth/login"))),
    )
}

/// Only paths on this site, so the login cannot redirect elsewhere. The
/// paths are the browser's, under `base`.
fn safe_return_to(value: Option<&str>, base: &BasePath) -> String {
    match value {
        Some(v)
            if v.starts_with('/')
                && !v.starts_with("//")
                && !v.starts_with("/\\")
                && !v.starts_with(&base.url("/auth/"))
                && !v.chars().any(char::is_control) =>
        {
            v.to_string()
        }
        _ => base.url("/"),
    }
}

/// The payload of a JWT whose signature has been checked.
fn jwt_payload(jwt: &str) -> anyhow::Result<Value> {
    let payload = jwt.split('.').nth(1).context("malformed ID token")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .context("malformed ID token")?;
    serde_json::from_slice(&bytes).context("malformed ID token")
}

/// A claim as a list of strings: a JSON array of strings or a single string.
/// `path` is a claim name, or a dotted path into nested objects
/// (`realm_access.roles`). `None` if the claim is missing.
fn claim_strings(claims: &Value, path: &str) -> Option<Vec<String>> {
    // A claim name may itself contain dots (e.g. a URL), so try it whole first.
    let value = claims
        .get(path)
        .or_else(|| path.split('.').try_fold(claims, |v, key| v.get(key)))?;
    match value {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|i| i.as_str().map(str::to_string))
                .collect(),
        ),
        _ => None,
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|c| c.name() == name)
        .map(|c| c.value().to_string())
}

fn with_cookies<const N: usize>(res: impl IntoResponse, cookies: [Cookie<'static>; N]) -> Response {
    let mut res = res.into_response();
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
            res.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    res
}

/// A minimal standalone page for login results.
fn page(
    base: &BasePath,
    status: StatusCode,
    title: &str,
    message: &str,
    link: Option<(&str, &str)>,
) -> Response {
    let link = link
        .map(|(text, href)| format!("<p><a href=\"{}\">{}</a></p>", escape(href), escape(text)))
        .unwrap_or_default();
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} · lanlord</title><link rel=\"icon\" href=\"{favicon}\">\
         <style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#222}}\
         @media(prefers-color-scheme:dark){{body{{background:#111;color:#eee}}a{{color:#8ab4f8}}}}</style>\
         </head><body><h1>{title}</h1><p>{message}</p>{link}</body></html>",
        title = escape(title),
        message = escape(message),
        favicon = escape(&base.url("/favicon.svg")),
    );
    (status, [(header::CACHE_CONTROL, "no-store")], Html(html)).into_response()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn oidc(viewer_group: &str) -> Oidc {
        Oidc::new(OidcConfig {
            issuer_url: "https://id.example.com/".into(),
            client_id: "lanlord".into(),
            redirect_url: "https://lanlord.example.com/auth/callback".into(),
            viewer_group: viewer_group.into(),
            ..OidcConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn maps_groups_to_roles() {
        let o = oidc("lanlord-viewers");
        let g = |gs: &[&str]| gs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            o.role(&g(&["lanlord-admins", "lanlord-viewers"])),
            Some(Role::Admin)
        );
        assert_eq!(o.role(&g(&["lanlord-viewers"])), Some(Role::Viewer));
        assert_eq!(o.role(&g(&["other"])), None);
        assert_eq!(o.role(&[]), None);
        assert_eq!(o.role(&g(&["Lanlord-Admins"])), None, "case-sensitive");

        let open = oidc("");
        assert_eq!(open.role(&[]), Some(Role::Viewer));
        assert_eq!(open.role(&g(&["lanlord-admins"])), Some(Role::Admin));
        assert_eq!(o.public_url().as_str(), "https://lanlord.example.com/");
    }

    #[test]
    fn reads_group_claims() {
        let claims = json!({
            "groups": ["a", "b", 3],
            "role": "admin",
            "realm_access": {"roles": ["x"]},
            "https://example.com/groups": ["u"],
        });
        assert_eq!(
            claim_strings(&claims, "groups"),
            Some(vec!["a".into(), "b".into()])
        );
        assert_eq!(claim_strings(&claims, "role"), Some(vec!["admin".into()]));
        assert_eq!(
            claim_strings(&claims, "realm_access.roles"),
            Some(vec!["x".into()])
        );
        assert_eq!(
            claim_strings(&claims, "https://example.com/groups"),
            Some(vec!["u".into()])
        );
        assert_eq!(claim_strings(&claims, "missing"), None);
        assert_eq!(claim_strings(&claims, "realm_access"), None);
    }

    #[test]
    fn return_to_stays_on_site() {
        let root = BasePath::default();
        let safe = |v| safe_return_to(v, &root);
        assert_eq!(safe(Some("/devices/3?x=1")), "/devices/3?x=1");
        assert_eq!(safe(Some("//evil.example")), "/");
        assert_eq!(safe(Some("/\\evil.example")), "/");
        assert_eq!(safe(Some("https://evil.example")), "/");
        assert_eq!(safe(Some("/auth/login")), "/");
        assert_eq!(safe(None), "/");

        let base = BasePath::parse("/lanlord").unwrap();
        let safe = |v| safe_return_to(v, &base);
        assert_eq!(safe(Some("/lanlord/devices/3")), "/lanlord/devices/3");
        assert_eq!(safe(Some("/lanlord/auth/login")), "/lanlord/");
        assert_eq!(safe(Some("//evil.example")), "/lanlord/");
        assert_eq!(safe(None), "/lanlord/");
    }
}

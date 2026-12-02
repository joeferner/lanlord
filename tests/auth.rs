//! Auth mode `oidc` end to end, against a fake OpenID Connect provider served
//! on localhost. The provider signs ID tokens with HS256 (the client secret),
//! so no key pair is needed.

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};

use axum::{
    Form, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;

use lanlord::{
    api::AppState,
    auth::Auth,
    config::{AuthConfig, AuthMode, OidcConfig},
    db::Db,
    live::Live,
    metrics::Metrics,
    oui::Oui,
    scan::Scanner,
    web,
};

const SECRET: &str = "test-client-secret-that-is-long-enough-for-hs256";
const PUBLIC_URL: &str = "https://lanlord.example.com";

static OUI: LazyLock<Arc<Oui>> = LazyLock::new(|| Arc::new(Oui::bundled()));

/// What the fake provider says about the user who logs in.
#[derive(Clone, Default)]
struct Grant {
    id_token_claims: Value,
    userinfo_claims: Option<Value>,
    nonce: String,
    challenge: String,
}

#[derive(Clone)]
struct Provider {
    base: String,
    /// Codes handed out, by code.
    grants: Arc<Mutex<HashMap<String, Grant>>>,
    /// Access token -> userinfo claims.
    userinfo: Arc<Mutex<HashMap<String, Value>>>,
}

async fn start_provider() -> Provider {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let provider = Provider {
        base: base.clone(),
        grants: Default::default(),
        userinfo: Default::default(),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(|| async { axum::Json(json!({"keys": []})) }))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(provider.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    provider
}

async fn discovery(State(p): State<Provider>) -> axum::Json<Value> {
    let b = &p.base;
    axum::Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/authorize"),
        "token_endpoint": format!("{b}/token"),
        "userinfo_endpoint": format!("{b}/userinfo"),
        "end_session_endpoint": format!("{b}/logout"),
        "jwks_uri": format!("{b}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256"],
    }))
}

async fn token(
    State(p): State<Provider>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<axum::Json<Value>, StatusCode> {
    let grant = p
        .grants
        .lock()
        .unwrap()
        .remove(&form["code"])
        .ok_or(StatusCode::BAD_REQUEST)?;
    // PKCE: the verifier must match the challenge sent to /authorize.
    let verifier = form.get("code_verifier").ok_or(StatusCode::BAD_REQUEST)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if challenge != grant.challenge {
        return Err(StatusCode::BAD_REQUEST);
    }
    let now = chrono::Utc::now().timestamp();
    let mut claims = json!({
        "iss": p.base, "aud": "lanlord", "sub": "user-1",
        "iat": now, "exp": now + 300, "nonce": grant.nonce,
    });
    for (k, v) in grant.id_token_claims.as_object().unwrap() {
        claims[k] = v.clone();
    }
    let id_token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
    )
    .unwrap();
    let access = format!("at-{}", form["code"]);
    if let Some(info) = grant.userinfo_claims {
        p.userinfo.lock().unwrap().insert(access.clone(), info);
    }
    Ok(axum::Json(json!({
        "access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": id_token,
    })))
}

async fn userinfo(
    State(p): State<Provider>,
    headers: HeaderMap,
) -> Result<axum::Json<Value>, StatusCode> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    p.userinfo
        .lock()
        .unwrap()
        .get(auth)
        .cloned()
        .map(axum::Json)
        .ok_or(StatusCode::UNAUTHORIZED)
}

struct TestApp {
    app: Router,
    provider: Provider,
}

async fn app(viewer_group: &str) -> TestApp {
    let provider = start_provider().await;
    let db = match std::env::var("LANLORD_TEST_DATABASE_URL").ok() {
        Some(url) => {
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        None => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    };
    let config = AuthConfig {
        mode: AuthMode::Oidc,
        oidc: OidcConfig {
            issuer_url: provider.base.clone(),
            client_id: "lanlord".into(),
            client_secret: SECRET.into(),
            redirect_url: format!("{PUBLIC_URL}/auth/callback"),
            post_logout_redirect_url: format!("{PUBLIC_URL}/"),
            viewer_group: viewer_group.into(),
            ..OidcConfig::default()
        },
    };
    let auth = Auth::new(&config, db.clone()).unwrap();
    let app = web::router(AppState {
        db,
        scanner: Scanner::disabled(),
        oui: OUI.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth,
    });
    TestApp { app, provider }
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Res {
    fn location(&self) -> &str {
        self.headers[header::LOCATION].to_str().unwrap()
    }

    /// `name=value` of a Set-Cookie header.
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(|c| c.split(';').next().unwrap().to_string())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
) -> Res {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    if let Some(o) = origin {
        req = req.header(header::ORIGIN, o);
    }
    let mut body = Body::empty();
    if method == "POST" && uri.starts_with("/api/") {
        req = req.header(header::CONTENT_TYPE, "application/json");
        body = Body::from(json!({"name": "Office"}).to_string());
    }
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    Res {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into(),
    }
}

/// Runs the login; the provider answers with these claims. Returns the
/// callback's response.
async fn login(
    t: &TestApp,
    return_to: &str,
    id_token_claims: Value,
    userinfo: Option<Value>,
) -> Res {
    let res = call(
        &t.app,
        "GET",
        &format!("/auth/login?return_to={return_to}"),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    let login_cookie = res.cookie("lanlord_login").expect("login cookie");
    let authorize = Url::parse(res.location()).unwrap();
    assert!(
        authorize
            .as_str()
            .starts_with(&format!("{}/authorize", t.provider.base))
    );
    let q: HashMap<_, _> = authorize.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], "lanlord");
    assert_eq!(q["redirect_uri"], format!("{PUBLIC_URL}/auth/callback"));
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["scope"], "openid profile email");

    let code = format!("code-{}", q["state"]);
    t.provider.grants.lock().unwrap().insert(
        code.clone(),
        Grant {
            id_token_claims,
            userinfo_claims: userinfo,
            nonce: q["nonce"].clone(),
            challenge: q["code_challenge"].clone(),
        },
    );
    call(
        &t.app,
        "GET",
        &format!("/auth/callback?code={code}&state={}", q["state"]),
        Some(&login_cookie),
        None,
    )
    .await
}

#[tokio::test]
async fn admin_logs_in_and_out() {
    let t = app("lanlord-viewers").await;

    // Not logged in: API refuses, the UI sends the browser to the login.
    let res = call(&t.app, "GET", "/api/v1/me", None, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.json()["error"], "unauthorized");
    let res = call(&t.app, "GET", "/devices/3?x=1", None, None).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(
        res.location(),
        "/auth/login?return_to=%2Fdevices%2F3%3Fx%3D1"
    );
    // Probes, metrics and the API docs stay open.
    for path in [
        "/healthz",
        "/readyz",
        "/metrics",
        "/api/openapi.json",
        "/api/docs",
    ] {
        let res = call(&t.app, "GET", path, None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{path}");
    }

    let res = login(
        &t,
        "/devices/3",
        json!({"name": "Ada", "email": "ada@example.com", "groups": ["lanlord-admins", "x"]}),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.location(), "/devices/3");
    let set_cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("lanlord_session="))
        .unwrap()
        .to_string();
    assert!(
        set_cookie.contains("HttpOnly") && set_cookie.contains("Secure"),
        "{set_cookie}"
    );
    assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
    let session = res.cookie("lanlord_session").unwrap();

    let res = call(&t.app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.json(),
        json!({"auth_mode": "oidc", "name": "Ada", "email": "ada@example.com", "role": "admin"})
    );
    let res = call(
        &t.app,
        "POST",
        "/api/v1/locations",
        Some(&session),
        Some(PUBLIC_URL),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    // A page of another site may not write, even with the cookie.
    let res = call(
        &t.app,
        "POST",
        "/api/v1/locations",
        Some(&session),
        Some("https://evil.example.com"),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = call(&t.app, "GET", "/", Some(&session), None).await;
    assert_ne!(res.status, StatusCode::SEE_OTHER);

    // Logout ends the session here and at the provider.
    let res = call(&t.app, "POST", "/auth/logout", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    let logout = Url::parse(res.location()).unwrap();
    assert!(
        logout
            .as_str()
            .starts_with(&format!("{}/logout", t.provider.base))
    );
    let q: HashMap<_, _> = logout.query_pairs().into_owned().collect();
    assert!(q.contains_key("id_token_hint"));
    assert_eq!(q["post_logout_redirect_uri"], format!("{PUBLIC_URL}/"));
    assert_eq!(
        res.cookie("lanlord_session").as_deref(),
        Some("lanlord_session=")
    );
    let res = call(&t.app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Logging out again (no session) lands on lanlord's own page.
    let res = call(&t.app, "POST", "/auth/logout", Some(&session), None).await;
    assert_eq!(res.location(), "/auth/logged-out");
}

#[tokio::test]
async fn viewer_is_read_only() {
    let t = app("lanlord-viewers").await;
    let res = login(
        &t,
        "/",
        json!({"preferred_username": "bob", "groups": "lanlord-viewers"}),
        None,
    )
    .await;
    let session = res.cookie("lanlord_session").expect("session");

    let res = call(&t.app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(res.json()["role"], "viewer");
    assert_eq!(res.json()["name"], "bob");
    let res = call(&t.app, "GET", "/api/v1/devices", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::OK);
    let res = call(&t.app, "POST", "/api/v1/locations", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.json()["error"], "forbidden");
}

#[tokio::test]
async fn user_without_group_is_denied() {
    let t = app("lanlord-viewers").await;
    let res = login(&t, "/", json!({"name": "Eve", "groups": ["staff"]}), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(
        res.body.contains("Eve is signed in but not a member"),
        "{}",
        res.body
    );
    assert!(res.cookie("lanlord_session").is_none());
}

#[tokio::test]
async fn empty_viewer_group_admits_everyone() {
    let t = app("").await;
    let res = login(&t, "/", json!({"groups": []}), None).await;
    let session = res.cookie("lanlord_session").expect("session");
    let res = call(&t.app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(res.json()["role"], "viewer");
    assert_eq!(res.json()["name"], Value::Null);
}

#[tokio::test]
async fn groups_from_userinfo() {
    let t = app("lanlord-viewers").await;
    let info = json!({"sub": "user-1", "name": "Ada", "groups": ["lanlord-admins"]});
    let res = login(&t, "/", json!({}), Some(info)).await;
    let session = res.cookie("lanlord_session").expect("session");
    let res = call(&t.app, "GET", "/api/v1/me", Some(&session), None).await;
    assert_eq!(res.json()["role"], "admin");
    assert_eq!(res.json()["name"], "Ada");
}

#[tokio::test]
async fn callback_needs_the_login_cookie() {
    let t = app("lanlord-viewers").await;
    let res = call(&t.app, "GET", "/auth/login", None, None).await;
    let authorize = Url::parse(res.location()).unwrap();
    let state = authorize
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    // Same state, but from a browser that did not start this login.
    let res = call(
        &t.app,
        "GET",
        &format!("/auth/callback?code=x&state={state}"),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = call(
        &t.app,
        "GET",
        "/auth/callback?error=access_denied&error_description=nope",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("nope"));
}

#[tokio::test]
async fn mode_none_is_admin() {
    let db = Db::connect_with("sqlite::memory:", 1).await.unwrap();
    let app = web::router(AppState {
        db,
        scanner: Scanner::disabled(),
        oui: OUI.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth: Auth::none(),
    });
    let res = call(&app, "GET", "/api/v1/me", None, None).await;
    assert_eq!(
        res.json(),
        json!({"auth_mode": "none", "name": null, "email": null, "role": "admin"})
    );
    let res = call(&app, "GET", "/auth/login?return_to=/events", None, None).await;
    assert_eq!(res.location(), "/events");
}

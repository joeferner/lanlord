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
    alerts::Alerter,
    api::AppState,
    auth::Auth,
    base_path::BasePath,
    config::{AuthConfig, AuthMode, OidcConfig, ProxyAuthConfig},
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
    db: Db,
    /// The `base_path` it is served under; empty at the root.
    prefix: String,
}

async fn app(viewer_group: &str) -> TestApp {
    app_under(viewer_group, "").await
}

/// The app served under `prefix` (see `lanlord::base_path`).
async fn app_under(viewer_group: &str, prefix: &str) -> TestApp {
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
        proxy: ProxyAuthConfig::default(),
    };
    let auth = Auth::new(&config, db.clone()).unwrap();
    let base = BasePath::parse(prefix).unwrap();
    let app = web::router_with_base(
        AppState {
            db: db.clone(),
            scanner: Scanner::disabled(),
            oui: OUI.clone(),
            live: Live::new(),
            metrics: Metrics::new(),
            auth,
            alerter: Alerter::without_task(db.clone(), OUI.clone(), Metrics::new()),
            prober: lanlord::probe::Prober::disabled(),
            health: lanlord::health::Health::new(),
            waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
            mqtt: lanlord::mqtt::Mqtt::disabled(),
        },
        &base,
    );
    let app = lanlord::base_path::serve_under(base, app);
    TestApp {
        app,
        provider,
        db,
        prefix: prefix.into(),
    }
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
    let mut headers = vec![];
    if let Some(c) = cookie {
        headers.push(("cookie", c));
    }
    if let Some(o) = origin {
        headers.push(("origin", o));
    }
    let body = (method == "POST" && uri.starts_with("/api/")).then(|| json!({"name": "Office"}));
    send(app, method, uri, &headers, body).await
}

/// A request with these headers and, if given, a JSON body.
async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    json_body: Option<Value>,
) -> Res {
    let mut req = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let mut body = Body::empty();
    if let Some(v) = json_body {
        req = req.header(header::CONTENT_TYPE, "application/json");
        body = Body::from(v.to_string());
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
        &format!("{}/auth/login?return_to={return_to}", t.prefix),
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
        &format!(
            "{}/auth/callback?code={code}&state={}",
            t.prefix, q["state"]
        ),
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
        json!({"auth_mode": "oidc", "can_log_out": true, "name": "Ada", "email": "ada@example.com", "role": "admin"})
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
async fn serves_under_a_path_prefix() {
    let t = app_under("lanlord-viewers", "/lanlord").await;

    let res = call(&t.app, "GET", "/lanlord/devices/3", None, None).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER);
    assert_eq!(
        res.location(),
        "/lanlord/auth/login?return_to=%2Flanlord%2Fdevices%2F3"
    );
    let res = call(&t.app, "GET", "/lanlord/auth/login", None, None).await;
    let login_cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("lanlord_login="))
        .unwrap();
    assert!(
        login_cookie.contains("Path=/lanlord/auth"),
        "{login_cookie}"
    );

    let res = login(
        &t,
        "/lanlord/devices/3",
        json!({"name": "Ada", "groups": ["lanlord-admins"]}),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.body);
    assert_eq!(res.location(), "/lanlord/devices/3");
    let set_cookie = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("lanlord_session="))
        .unwrap();
    assert!(set_cookie.contains("Path=/lanlord;"), "{set_cookie}");
    let session = res.cookie("lanlord_session").unwrap();

    // With the prefix (a proxy that passes it on) and without (one that
    // strips it, or a probe that reaches the pod directly).
    for path in ["/lanlord/api/v1/me", "/api/v1/me"] {
        let res = call(&t.app, "GET", path, Some(&session), None).await;
        assert_eq!(res.status, StatusCode::OK, "{path}");
    }
    for path in ["/lanlord/healthz", "/healthz"] {
        let res = call(&t.app, "GET", path, None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{path}");
    }
    // Only whole path segments are the prefix.
    let res = call(&t.app, "GET", "/lanlords/api/v1/me", Some(&session), None).await;
    assert!(
        !res.body.contains("auth_mode"),
        "the API answered: {}",
        res.body
    );

    // The API docs send their requests under the prefix.
    let res = call(&t.app, "GET", "/lanlord/api/openapi.json", None, None).await;
    assert_eq!(res.json()["servers"], json!([{"url": "/lanlord"}]));

    // The web UI page (or the hint shown without a frontend build) points
    // under the prefix too.
    let res = call(&t.app, "GET", "/lanlord/devices/3", Some(&session), None).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(
        res.body.contains("<base href=\"/lanlord/\"") || res.body.contains("\"/lanlord/api/docs\""),
        "{}",
        res.body
    );

    let res = call(&t.app, "POST", "/lanlord/auth/logout", Some(&session), None).await;
    let removal = res
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("lanlord_session="))
        .unwrap();
    assert!(removal.contains("Path=/lanlord;"), "{removal}");
    let res = call(&t.app, "POST", "/lanlord/auth/logout", None, None).await;
    assert_eq!(res.location(), "/lanlord/auth/logged-out");
    let res = call(&t.app, "GET", "/lanlord/auth/logged-out", None, None).await;
    assert!(
        res.body.contains("href=\"/lanlord/auth/login\""),
        "{}",
        res.body
    );
    assert!(
        res.body.contains("href=\"/lanlord/favicon.svg\""),
        "{}",
        res.body
    );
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
        db: db.clone(),
        scanner: Scanner::disabled(),
        oui: OUI.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth: Auth::none(),
        alerter: Alerter::without_task(db.clone(), OUI.clone(), Metrics::new()),
        prober: lanlord::probe::Prober::disabled(),
        health: lanlord::health::Health::new(),
        waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
        mqtt: lanlord::mqtt::Mqtt::disabled(),
    });
    let res = call(&app, "GET", "/api/v1/me", None, None).await;
    assert_eq!(
        res.json(),
        json!({"auth_mode": "none", "can_log_out": false, "name": null, "email": null, "role": "admin"})
    );
    let res = call(&app, "GET", "/auth/login?return_to=/events", None, None).await;
    assert_eq!(res.location(), "/events");
}

/// Logs in an admin; returns the session cookie (`name=value`).
async fn admin_session(t: &TestApp) -> String {
    let res = login(
        t,
        "/",
        json!({"name": "Ada", "groups": ["lanlord-admins"]}),
        None,
    )
    .await;
    res.cookie("lanlord_session").expect("session")
}

async fn create_token(t: &TestApp, session: &str, body: Value) -> Res {
    send(
        &t.app,
        "POST",
        "/api/v1/tokens",
        &[("cookie", session)],
        Some(body),
    )
    .await
}

#[tokio::test]
async fn api_tokens() {
    let t = app("lanlord-viewers").await;
    let session = admin_session(&t).await;

    let res = create_token(
        &t,
        &session,
        json!({"name": " Home Assistant ", "role": "viewer"}),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    let created = res.json();
    let viewer_token = created["token"].as_str().unwrap().to_string();
    assert!(viewer_token.starts_with("lanlord_"));
    assert!(viewer_token.starts_with(created["prefix"].as_str().unwrap()));
    assert_eq!(created["name"], "Home Assistant");
    assert_eq!(created["role"], "viewer");
    assert_eq!(created["created_by"], "Ada");
    assert_eq!(created["expires_at"], Value::Null);
    assert_eq!(created["last_used_at"], Value::Null);
    let viewer_auth = format!("Bearer {viewer_token}");
    let viewer = [("authorization", viewer_auth.as_str())];

    // A viewer token reads, but cannot write.
    let res = send(&t.app, "GET", "/api/v1/devices", &viewer, None).await;
    assert_eq!(res.status, StatusCode::OK);
    let res = send(&t.app, "GET", "/api/v1/me", &viewer, None).await;
    assert_eq!(res.json()["name"], "API token \"Home Assistant\"");
    assert_eq!(res.json()["role"], "viewer");
    let res = send(
        &t.app,
        "POST",
        "/api/v1/locations",
        &viewer,
        Some(json!({"name": "A"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // An admin token writes, from anywhere (tokens are not sent by browsers on their own).
    let res = create_token(
        &t,
        &session,
        json!({"name": "script", "role": "admin", "expires_in_days": 30}),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    assert_ne!(res.json()["expires_at"], Value::Null);
    let admin_auth = format!("Bearer {}", res.json()["token"].as_str().unwrap());
    let admin = [
        ("authorization", admin_auth.as_str()),
        ("origin", "https://elsewhere.example"),
    ];
    let res = send(
        &t.app,
        "POST",
        "/api/v1/locations",
        &admin,
        Some(json!({"name": "A"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);

    // Tokens cannot manage tokens, not even admin ones.
    let res = send(&t.app, "GET", "/api/v1/tokens", &admin, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = send(
        &t.app,
        "POST",
        "/api/v1/tokens",
        &admin,
        Some(json!({"name": "x", "role": "admin"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // The list never contains the secret; use is recorded.
    let res = call(&t.app, "GET", "/api/v1/tokens", Some(&session), None).await;
    let list = res.json();
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["name"], "script", "newest first");
    assert!(list[0].get("token").is_none());
    assert_ne!(list[1]["last_used_at"], Value::Null);

    // A bad token is refused even with a valid session cookie.
    let res = send(
        &t.app,
        "GET",
        "/api/v1/me",
        &[
            ("authorization", "Bearer lanlord_wrong"),
            ("cookie", &session),
        ],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Revoked tokens stop working.
    let id = list[1]["id"].as_i64().unwrap();
    let res = call(
        &t.app,
        "DELETE",
        &format!("/api/v1/tokens/{id}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = send(&t.app, "GET", "/api/v1/devices", &viewer, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = call(
        &t.app,
        "DELETE",
        &format!("/api/v1/tokens/{id}"),
        Some(&session),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn api_token_validation_and_expiry() {
    let t = app("lanlord-viewers").await;
    let session = admin_session(&t).await;
    for body in [
        json!({"name": "  ", "role": "viewer"}),
        json!({"name": "x", "role": "owner"}),
        json!({"name": "x", "role": "viewer", "expires_in_days": 0}),
        json!({"name": "x".repeat(101), "role": "viewer"}),
    ] {
        let res = create_token(&t, &session, body.clone()).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}");
    }

    // An expired token is refused.
    t.db.create_api_token(&lanlord::db::NewApiToken {
        name: "old",
        token_hash: &URL_SAFE_NO_PAD.encode(Sha256::digest(b"lanlord_expired")),
        prefix: "lanlord_expi",
        role: "admin",
        created_by: None,
        expires_at: Some(chrono::Utc::now() - chrono::Duration::days(1)),
    })
    .await
    .unwrap();
    let res = send(
        &t.app,
        "GET",
        "/api/v1/me",
        &[("authorization", "Bearer lanlord_expired")],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    // Viewers cannot see tokens.
    let res = login(&t, "/", json!({"groups": ["lanlord-viewers"]}), None).await;
    let viewer = res.cookie("lanlord_session").unwrap();
    let res = call(&t.app, "GET", "/api/v1/tokens", Some(&viewer), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    // Nor alert channels (they hold tokens and secret topics).
    let res = call(
        &t.app,
        "GET",
        "/api/v1/alerts/channels",
        Some(&viewer),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mcp_needs_a_token_and_follows_its_role() {
    let t = app("lanlord-viewers").await;
    let session = admin_session(&t).await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

    let res = send(&t.app, "POST", "/mcp", &[], Some(list.clone())).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    // Not with the login cookie: other sites' pages could use it.
    let res = send(
        &t.app,
        "POST",
        "/mcp",
        &[("cookie", &session)],
        Some(list.clone()),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let res = create_token(&t, &session, json!({"name": "claude", "role": "viewer"})).await;
    let auth = format!("Bearer {}", res.json()["token"].as_str().unwrap());
    let viewer = [("authorization", auth.as_str())];
    let res = send(&t.app, "POST", "/mcp", &viewer, Some(list)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let tools = res.json()["result"]["tools"].clone();
    assert!(
        tools
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["name"] != "update_device"),
        "viewers are not offered writes"
    );

    let res = send(
        &t.app,
        "POST",
        "/api/v1/devices",
        &[("cookie", &session), ("origin", PUBLIC_URL)],
        Some(json!({"macs": ["aa:bb:cc:dd:ee:01"]})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    let id = res.json()["id"].clone();
    let call = |name: &str, args: Value| {
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": name, "arguments": args}})
    };
    let res = send(
        &t.app,
        "POST",
        "/mcp",
        &viewer,
        Some(call("list_devices", json!({}))),
    )
    .await;
    assert_eq!(res.json()["result"]["isError"], false, "{}", res.body);
    let res = send(
        &t.app,
        "POST",
        "/mcp",
        &viewer,
        Some(call("update_device", json!({"id": id, "name": "x"}))),
    )
    .await;
    let result = &res.json()["result"];
    assert_eq!(result["isError"], true);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("admin")
    );
}

/// The app in auth mode `proxy`, trusting `10.42.0.0/16`; every request
/// comes from `peer`.
async fn proxy_app(peer: &str) -> (Router, Db) {
    let db = Db::connect_with("sqlite::memory:", 1).await.unwrap();
    let config = AuthConfig {
        mode: AuthMode::Proxy,
        oidc: OidcConfig::default(),
        proxy: ProxyAuthConfig {
            trusted_proxies: vec!["10.42.0.0/16".parse().unwrap()],
            logout_url: "https://auth.example.com/logout".into(),
            ..ProxyAuthConfig::default()
        },
    };
    let app = proxy_app_with(&config, &db, peer);
    (app, db)
}

fn proxy_app_with(config: &AuthConfig, db: &Db, peer: &str) -> Router {
    let auth = Auth::new(config, db.clone()).unwrap();
    let base = BasePath::default();
    let app = web::router_with_base(
        AppState {
            db: db.clone(),
            scanner: Scanner::disabled(),
            oui: OUI.clone(),
            live: Live::new(),
            metrics: Metrics::new(),
            auth,
            alerter: Alerter::without_task(db.clone(), OUI.clone(), Metrics::new()),
            prober: lanlord::probe::Prober::disabled(),
            health: lanlord::health::Health::new(),
            waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
            mqtt: lanlord::mqtt::Mqtt::disabled(),
        },
        &base,
    );
    let peer: std::net::SocketAddr = peer.parse().unwrap();
    lanlord::base_path::serve_under(base, app)
        .layer(axum::extract::connect_info::MockConnectInfo(peer))
}

const ADMIN: [(&str, &str); 4] = [
    ("remote-user", "ada"),
    ("remote-name", "Ada Lovelace"),
    ("remote-email", "ada@example.com"),
    ("remote-groups", "staff,lanlord-admins"),
];
const VIEWER: [(&str, &str); 2] = [("remote-user", "bob"), ("remote-groups", "lanlord-viewers")];

#[tokio::test]
async fn proxy_mode_trusts_headers_from_the_proxy() {
    let (app, _db) = proxy_app("10.42.3.4:51000").await;

    let res = send(&app, "GET", "/api/v1/me", &ADMIN, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(
        res.json(),
        json!({"auth_mode": "proxy", "can_log_out": true, "name": "Ada Lovelace",
               "email": "ada@example.com", "role": "admin"})
    );
    let res = send(&app, "GET", "/", &ADMIN, None).await;
    assert_eq!(res.status, StatusCode::OK);
    let res = send(&app, "GET", "/auth/login?return_to=/events", &ADMIN, None).await;
    assert_eq!(res.location(), "/events");

    // Writes: an admin may, from lanlord's own pages only.
    let office = || Some(json!({"name": "Office"}));
    let same = [ADMIN.as_slice(), &[("sec-fetch-site", "same-origin")]].concat();
    let res = send(&app, "POST", "/api/v1/locations", &same, office()).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    let cross = [ADMIN.as_slice(), &[("sec-fetch-site", "cross-site")]].concat();
    let res = send(&app, "POST", "/api/v1/locations", &cross, office()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    let res = send(&app, "POST", "/api/v1/locations", &VIEWER, office()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
    let res = send(&app, "GET", "/api/v1/locations", &VIEWER, None).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()[0]["name"], "Office");

    // Neither group, or no user at all.
    let res = send(
        &app,
        "GET",
        "/api/v1/me",
        &[("remote-user", "eve"), ("remote-groups", "staff")],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = send(
        &app,
        "GET",
        "/auth/login",
        &[("remote-user", "eve"), ("remote-groups", "staff")],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(
        res.body
            .contains("eve is not in the lanlord-admins or lanlord-viewers group"),
        "{}",
        res.body
    );
    let res = send(&app, "GET", "/auth/login", &[], None).await;
    assert!(
        res.body.contains("did not send the remote-user header"),
        "{}",
        res.body
    );

    // Logging out is the proxy's business.
    let res = send(&app, "POST", "/auth/logout", &ADMIN, None).await;
    assert_eq!(res.location(), "https://auth.example.com/logout");

    // A browser's login is not an MCP client.
    let res = send(&app, "POST", "/mcp", &ADMIN, Some(json!({}))).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.body);
}

#[tokio::test]
async fn proxy_mode_ignores_headers_from_elsewhere() {
    let (proxy, db) = proxy_app("10.42.3.4:51000").await;
    // The same server, reached directly (it runs with hostNetwork).
    let config = AuthConfig {
        mode: AuthMode::Proxy,
        oidc: OidcConfig::default(),
        proxy: ProxyAuthConfig {
            trusted_proxies: vec!["10.42.0.0/16".parse().unwrap()],
            ..ProxyAuthConfig::default()
        },
    };
    let direct = proxy_app_with(&config, &db, "192.168.1.50:40000");

    let res = send(&direct, "GET", "/api/v1/me", &ADMIN, None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = send(
        &direct,
        "POST",
        "/api/v1/locations",
        &ADMIN,
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = send(&direct, "GET", "/devices", &ADMIN, None).await;
    assert_eq!(res.location(), "/auth/login?return_to=%2Fdevices");
    let res = send(&direct, "GET", "/auth/login", &ADMIN, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("192.168.1.50"), "{}", res.body);
    let res = send(&direct, "GET", "/healthz", &[], None).await;
    assert_eq!(res.status, StatusCode::OK);

    // API tokens work from anywhere, and are managed through the proxy.
    let res = send(
        &proxy,
        "POST",
        "/api/v1/tokens",
        &ADMIN,
        Some(json!({"name": "script", "role": "viewer"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.body);
    assert_eq!(res.json()["created_by"], "Ada Lovelace");
    let bearer = format!("Bearer {}", res.json()["token"].as_str().unwrap());
    let res = send(
        &direct,
        "GET",
        "/api/v1/me",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["role"], "viewer");
    assert_eq!(res.json()["can_log_out"], false);
}

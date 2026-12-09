//! Infrastructure configuration.
//!
//! Sources, later ones override earlier ones:
//! 1. built-in defaults (the app runs with zero configuration)
//! 2. an optional TOML file (`--config` / `LANLORD_CONFIG`)
//! 3. environment variables prefixed with `LANLORD_`; nested keys use `__`
//!    (e.g. `LANLORD_AUTH__MODE=none`).
//!
//! Runtime settings (scan interval, alert rules, ...) live in the database and
//! are edited in the UI; they do not belong here.

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::Context;
use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address and port the HTTP server listens on. The pod runs with
    /// `hostNetwork`, so pick a port that is free on the node.
    pub listen: SocketAddr,
    /// Path prefix when served behind a reverse proxy under a path, such as
    /// `/lanlord`; empty when served at the root. See [`crate::base_path`].
    #[serde(default)]
    pub base_path: String,
    /// sqlx database URL: `sqlite://path?mode=rwc` or `postgres://user:pass@host/db`.
    pub database_url: String,
    /// Postgres password, kept out of the URL (e.g. from a Secret a Postgres
    /// operator manages). Needs no URL escaping and overrides a password in
    /// the URL. Ignored with SQLite.
    #[serde(default)]
    pub database_password: Secret,
    /// lanlord's address as people open it, e.g. `http://lanlord.lan:8686`
    /// (with the base path, if any). When set, alerts and MQTT link to device
    /// pages. Empty: no links.
    #[serde(default)]
    pub public_url: String,
    pub auth: AuthConfig,
    pub scan: ScanConfig,
    pub oui: OuiConfig,
    /// Optional router integration (names, static IPs, presence).
    #[serde(default)]
    pub router: RouterConfig,
    /// The SNMP probe (an active probe; see the `disabled_probes` setting).
    #[serde(default)]
    pub snmp: SnmpConfig,
    /// The nmap probe (an active probe; see the `disabled_probes` setting).
    #[serde(default)]
    pub nmap: NmapConfig,
    /// Publishing device presence over MQTT (and Home Assistant discovery).
    #[serde(default)]
    pub mqtt: MqttConfig,
    /// Z-Wave devices from Z-Wave JS UI (or another zwave-js-server).
    #[serde(default)]
    pub zwave: ZwaveConfig,
    /// A made-up network instead of the real one, for UI tests. Only in
    /// builds with the `fake-network` feature.
    #[cfg(feature = "fake-network")]
    #[serde(default)]
    pub fake_network: crate::fake::FakeNetworkConfig,
}

/// The nmap probe: open ports, the services on them and an OS guess
/// (`nmap -O -sV`). Needs the `nmap` program.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NmapConfig {
    /// Run the probe.
    pub enabled: bool,
    /// The nmap program: a path, or a name looked up on the `PATH`.
    pub path: PathBuf,
}

impl Default for NmapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "nmap".into(),
        }
    }
}

/// The SNMP probe: asks devices for their system description, name and,
/// for printers, model (SNMP v2c, UDP port 161).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SnmpConfig {
    /// Run the probe.
    pub enabled: bool,
    /// Read community. Most devices that answer at all answer to `public`.
    pub community: Secret,
}

impl Default for SnmpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            community: Secret::new("public"),
        }
    }
}

/// Publishing the presence of devices over MQTT, for Home Assistant (through
/// MQTT discovery) and anything else that reads MQTT. Off while `host` is empty.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MqttConfig {
    /// Broker host name or address; empty turns MQTT off.
    pub host: String,
    /// Broker port: usually 1883, or 8883 with TLS.
    pub port: u16,
    pub username: String,
    pub password: Secret,
    /// Connect with TLS.
    pub tls: bool,
    /// With TLS: a PEM file with the CA certificate(s) to check the broker's
    /// certificate against, for a broker with a private CA. Without it the
    /// public web roots are used.
    pub ca_file: Option<PathBuf>,
    /// MQTT client ID; must differ between lanlord instances on one broker.
    pub client_id: String,
    /// First level of lanlord's own topics: `<topic_prefix>/status`,
    /// `<topic_prefix>/device/<id>/state`, ...
    pub topic_prefix: String,
    /// Announce published devices to Home Assistant (MQTT discovery).
    pub discovery: bool,
    /// Home Assistant's discovery prefix.
    pub discovery_prefix: String,
    /// Deprecated: use the top-level `public_url`, which this is a fallback
    /// for. After loading it holds the top-level value.
    pub public_url: String,
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 1883,
            username: String::new(),
            password: Secret::default(),
            tls: false,
            ca_file: None,
            client_id: "lanlord".into(),
            topic_prefix: "lanlord".into(),
            discovery: true,
            discovery_prefix: "homeassistant".into(),
            public_url: String::new(),
        }
    }
}

impl MqttConfig {
    pub fn enabled(&self) -> bool {
        !self.host.trim().is_empty()
    }

    fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        anyhow::ensure!(self.port != 0, "mqtt.port must not be 0");
        anyhow::ensure!(
            !self.client_id.trim().is_empty(),
            "mqtt.client_id must not be empty"
        );
        for (key, prefix) in [
            ("mqtt.topic_prefix", &self.topic_prefix),
            ("mqtt.discovery_prefix", &self.discovery_prefix),
        ] {
            anyhow::ensure!(
                !prefix.is_empty()
                    && !prefix.starts_with('/')
                    && !prefix.ends_with('/')
                    && !prefix.contains(['+', '#', '\0']),
                "{key} must be a topic without wildcards or leading/trailing slashes, e.g. \"lanlord\""
            );
        }
        if let Some(ca) = &self.ca_file {
            anyhow::ensure!(ca.exists(), "mqtt.ca_file {} not found", ca.display());
        }
        Ok(())
    }
}

/// Z-Wave devices from Z-Wave JS UI: lanlord connects to its WebSocket
/// server (zwave-js-server, the one Home Assistant uses) and lists every
/// node as a device. Read-only, apart from pinging nodes. Off while `url` is
/// empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ZwaveConfig {
    /// The WebSocket server, e.g. `ws://zwave-js-ui.lan:3000`; empty turns
    /// it off. Without a scheme `ws://` is assumed.
    pub url: String,
}

impl ZwaveConfig {
    pub fn enabled(&self) -> bool {
        !self.url.trim().is_empty()
    }

    /// The URL to connect to, with `ws://` if it has no scheme.
    pub fn ws_url(&self) -> String {
        let url = self.url.trim();
        if url.contains("://") {
            url.to_string()
        } else {
            format!("ws://{url}")
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        let url = url::Url::parse(&self.ws_url())
            .with_context(|| format!("zwave.url {:?} is not a URL", self.url))?;
        anyhow::ensure!(
            url.scheme() == "ws",
            "zwave.url must be a ws:// URL such as ws://zwave-js-ui.lan:3000 (wss:// is not supported)"
        );
        anyhow::ensure!(
            url.host_str().is_some_and(|h| !h.is_empty()),
            "zwave.url {:?} has no host",
            self.url
        );
        Ok(())
    }
}

/// A secret value. `Debug` hides it, so a logged config never shows it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() { "\"\"" } else { "\"***\"" })
    }
}

/// MAC vendor lookup. A snapshot of the IEEE registry is built in.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OuiConfig {
    /// Newer IEEE OUI CSV files (`oui.csv`, `mam.csv`, `oui36.csv` from
    /// standards-oui.ieee.org): one file, or a directory of `*.csv` files.
    /// Added on top of the built-in snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Router integration: lanlord reads the router's client list (names, online
/// state) and DHCP reservations on every sweep. Read-only. Off by default.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RouterConfig {
    pub kind: RouterKind,
    /// The router's web address, e.g. `https://192.168.68.1`. Without a
    /// scheme `https://` is assumed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Login user name. The Deco ignores it for the login itself but signs
    /// requests with it; leave it at `admin`.
    pub username: String,
    /// Router admin password (for a Deco: the local admin password, which is
    /// the one of the TP-Link account that set it up).
    #[serde(skip_serializing_if = "Secret::is_empty")]
    pub password: Secret,
    /// Check the router's TLS certificate. Routers serve self-signed
    /// certificates, so this is off by default.
    pub tls_verify: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            kind: RouterKind::None,
            url: String::new(),
            username: "admin".into(),
            password: Secret::default(),
            tls_verify: false,
        }
    }
}

impl RouterConfig {
    /// The URL with a scheme and without a trailing `/`.
    pub fn base_url(&self) -> String {
        let url = self.url.trim().trim_end_matches('/');
        if url.contains("://") {
            url.to_string()
        } else {
            format!("https://{url}")
        }
    }

    /// Checks the values the configured kind needs; returns a message for the operator.
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        if self.kind == RouterKind::None {
            return Ok(());
        }
        ensure!(
            !self.url.trim().is_empty(),
            "router.url must be set when router.kind is {}",
            self.kind.as_str()
        );
        let url = url::Url::parse(&self.base_url()).context("router.url is not a valid URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "router.url must be an http(s) URL"
        );
        ensure!(
            !self.password.is_empty(),
            "router.password must be set when router.kind is {}",
            self.kind.as_str()
        );
        Ok(())
    }
}

/// Supported routers. To add one, see `src/router/mod.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouterKind {
    /// No router integration.
    None,
    /// TP-Link Deco mesh in router mode (the Deco is the DHCP server).
    Deco,
}

impl RouterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Deco => "deco",
        }
    }
}

/// Which network to scan. The interval and offline threshold are runtime
/// settings (database), not configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanConfig {
    /// Run the periodic ARP sweep. Needs raw-socket rights (`CAP_NET_RAW`).
    pub enabled: bool,
    /// Interface to scan on. Default: the interface of the default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Subnet to sweep, e.g. `192.168.1.0/24`. Default: the interface's IPv4 subnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<ipnetwork::Ipv4Network>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub mode: AuthMode,
    /// Settings for `mode = "oidc"`; ignored otherwise.
    #[serde(default)]
    pub oidc: OidcConfig,
    /// Settings for `mode = "proxy"`; ignored otherwise.
    #[serde(default)]
    pub proxy: ProxyAuthConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// No authentication: for local development or behind an auth proxy.
    /// Everyone is an admin.
    None,
    /// Log in with an OpenID Connect provider; roles come from a groups claim.
    Oidc,
    /// A forward-auth proxy (Authelia, Authentik, oauth2-proxy, ...) logs the
    /// user in and passes who it is in request headers.
    Proxy,
}

/// OpenID Connect login (Authorization Code flow with PKCE).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OidcConfig {
    /// Issuer URL; `/.well-known/openid-configuration` is fetched from it.
    /// Authentik: `https://authentik.example.com/application/o/<slug>/`.
    pub issuer_url: String,
    pub client_id: String,
    /// Client secret of a confidential client. Leave empty for a public client.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_secret: String,
    /// lanlord's public URL followed by `/auth/callback`, e.g.
    /// `https://lanlord.example.com/auth/callback`. Register it with the provider.
    pub redirect_url: String,
    /// Where the provider sends the browser after logout, e.g.
    /// `https://lanlord.example.com/`. Must be registered with the provider.
    /// Empty: the provider shows its own logged-out page.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub post_logout_redirect_url: String,
    /// Scopes to request. `openid` is always requested.
    pub scopes: Vec<String>,
    /// Claim holding the user's groups (a list or a single string). A dotted
    /// path reaches nested claims, e.g. `realm_access.roles`. Looked up in the
    /// ID token, then at the userinfo endpoint.
    pub groups_claim: String,
    /// Members of this group are admins: they can change everything.
    pub admin_group: String,
    /// Members of this group are viewers: read-only. Empty: every user the
    /// provider authenticates is at least a viewer. Users in neither group are
    /// refused.
    pub viewer_group: String,
    /// Days a login lasts without activity. Each visit extends it.
    pub session_days: u32,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            redirect_url: String::new(),
            post_logout_redirect_url: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".into(),
            admin_group: "lanlord-admins".into(),
            viewer_group: "lanlord-viewers".into(),
            session_days: 7,
        }
    }
}

impl OidcConfig {
    /// Checks the values needed for OIDC; returns a message for the operator.
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        let url = |name: &str, value: &str| -> anyhow::Result<url::Url> {
            ensure!(
                !value.is_empty(),
                "auth.oidc.{name} must be set when auth.mode is oidc"
            );
            let url = url::Url::parse(value)
                .with_context(|| format!("auth.oidc.{name} is not a valid URL"))?;
            ensure!(
                matches!(url.scheme(), "http" | "https"),
                "auth.oidc.{name} must be an http(s) URL"
            );
            Ok(url)
        };
        url("issuer_url", &self.issuer_url)?;
        url("redirect_url", &self.redirect_url)?;
        if !self.post_logout_redirect_url.is_empty() {
            url("post_logout_redirect_url", &self.post_logout_redirect_url)?;
        }
        ensure!(
            !self.client_id.is_empty(),
            "auth.oidc.client_id must be set when auth.mode is oidc"
        );
        ensure!(
            !self.groups_claim.trim().is_empty(),
            "auth.oidc.groups_claim must not be empty"
        );
        ensure!(
            !self.admin_group.trim().is_empty(),
            "auth.oidc.admin_group must not be empty"
        );
        ensure!(
            (1..=365).contains(&self.session_days),
            "auth.oidc.session_days must be between 1 and 365"
        );
        Ok(())
    }
}

/// Trusted-header ("forward auth") login: a reverse proxy authenticates the
/// user and names them in request headers. lanlord believes those headers only
/// on connections from `trusted_proxies`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyAuthConfig {
    /// Addresses the proxy connects from, e.g. `10.42.0.0/16` for a
    /// Kubernetes pod network or `127.0.0.1/32` for a proxy on the same host.
    /// A list, or a comma-separated string (handy in an environment
    /// variable). Requests from anywhere else are not logged in, whatever
    /// headers they carry.
    #[serde(deserialize_with = "networks")]
    pub trusted_proxies: Vec<ipnetwork::IpNetwork>,
    /// Header with the user's login name. Requests from the proxy without it
    /// are not logged in.
    pub user_header: String,
    /// Header with the display name; the login name when missing.
    pub name_header: String,
    pub email_header: String,
    /// Header with the user's groups, separated by `,` (Authelia) or `|`
    /// (Authentik).
    pub groups_header: String,
    /// Members of this group are admins: they can change everything.
    pub admin_group: String,
    /// Members of this group are viewers: read-only. Empty: every user the
    /// proxy lets through is at least a viewer. Users in neither group are
    /// refused.
    pub viewer_group: String,
    /// The proxy's logout URL, e.g. `https://auth.example.com/logout`.
    /// Empty: the web UI has no Log out item.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub logout_url: String,
}

impl Default for ProxyAuthConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: vec![],
            user_header: "Remote-User".into(),
            name_header: "Remote-Name".into(),
            email_header: "Remote-Email".into(),
            groups_header: "Remote-Groups".into(),
            admin_group: "lanlord-admins".into(),
            viewer_group: "lanlord-viewers".into(),
            logout_url: String::new(),
        }
    }
}

impl ProxyAuthConfig {
    /// Checks the values needed for proxy login; returns a message for the
    /// operator.
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        ensure!(
            !self.trusted_proxies.is_empty(),
            "auth.proxy.trusted_proxies must list the proxy's addresses when auth.mode is proxy"
        );
        if let Some(net) = self.trusted_proxies.iter().find(|n| n.prefix() == 0) {
            anyhow::bail!(
                "auth.proxy.trusted_proxies must not contain {net}: anyone could send the \
                 login headers"
            );
        }
        for (name, value) in [
            ("user_header", &self.user_header),
            ("name_header", &self.name_header),
            ("email_header", &self.email_header),
            ("groups_header", &self.groups_header),
        ] {
            axum::http::HeaderName::try_from(value.trim())
                .with_context(|| format!("auth.proxy.{name} is not a valid header name"))?;
        }
        ensure!(
            !self.admin_group.trim().is_empty(),
            "auth.proxy.admin_group must not be empty"
        );
        if !self.logout_url.is_empty() {
            let url = url::Url::parse(&self.logout_url)
                .context("auth.proxy.logout_url is not a valid URL")?;
            ensure!(
                matches!(url.scheme(), "http" | "https"),
                "auth.proxy.logout_url must be an http(s) URL"
            );
        }
        Ok(())
    }
}

/// A list of networks, or one string of them separated by commas.
fn networks<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Vec<ipnetwork::IpNetwork>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Networks {
        List(Vec<String>),
        One(String),
    }
    let items = match Networks::deserialize(de)? {
        Networks::List(list) => list,
        Networks::One(s) => s.split(',').map(String::from).collect(),
    };
    items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse()
                .map_err(|e| serde::de::Error::custom(format!("{s:?}: {e}")))
        })
        .collect()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8686)),
            base_path: String::new(),
            database_url: "sqlite://lanlord.db?mode=rwc".into(),
            database_password: Secret::default(),
            public_url: String::new(),
            auth: AuthConfig {
                mode: AuthMode::None,
                oidc: OidcConfig::default(),
                proxy: ProxyAuthConfig::default(),
            },
            scan: ScanConfig {
                enabled: true,
                interface: None,
                cidr: None,
            },
            oui: OuiConfig::default(),
            router: RouterConfig::default(),
            snmp: SnmpConfig::default(),
            nmap: NmapConfig::default(),
            mqtt: MqttConfig::default(),
            zwave: ZwaveConfig::default(),
            #[cfg(feature = "fake-network")]
            fake_network: Default::default(),
        }
    }
}

impl Config {
    pub fn load(file: Option<&Path>) -> anyhow::Result<Self> {
        let mut figment = Figment::from(Serialized::defaults(Config::default()));
        if let Some(file) = file {
            anyhow::ensure!(file.exists(), "config file {} not found", file.display());
            figment = figment.merge(Toml::file(file));
        }
        let mut config: Self = figment
            // LANLORD_CONFIG names the file; LANLORD_TEST_DATABASE_URL is for the test suite.
            .merge(
                Env::prefixed("LANLORD_")
                    .ignore(&["config", "test_database_url"])
                    .filter(|key| !is_service_link(key.as_str()))
                    .split("__"),
            )
            .extract()
            .context("invalid configuration")?;
        let base = config.base_path()?;
        if config.auth.mode == AuthMode::Oidc {
            config.auth.oidc.validate()?;
            let callback = base.url("/auth/callback");
            if let Ok(url) = url::Url::parse(&config.auth.oidc.redirect_url)
                && url.path() != callback
            {
                tracing::warn!(
                    "auth.oidc.redirect_url ends in {}, not {callback}: logins come back to \
                     the wrong place unless a proxy rewrites it",
                    url.path()
                );
            }
        }
        if config.auth.mode == AuthMode::Proxy {
            config.auth.proxy.validate()?;
        }
        config.resolve_public_url()?;
        config.router.validate()?;
        config.mqtt.validate()?;
        config.zwave.validate()?;
        Ok(config)
    }

    /// Takes `public_url` from the deprecated `mqtt.public_url` if only that
    /// is set, checks it and drops a trailing slash. Afterwards both hold it.
    fn resolve_public_url(&mut self) -> anyhow::Result<()> {
        let mut key = "public_url";
        if self.public_url.trim().is_empty() && !self.mqtt.public_url.trim().is_empty() {
            tracing::warn!("mqtt.public_url is deprecated: set public_url instead");
            self.public_url = self.mqtt.public_url.clone();
            key = "mqtt.public_url";
        }
        let trimmed = self.public_url.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            let url =
                url::Url::parse(trimmed).with_context(|| format!("{key} is not a valid URL"))?;
            anyhow::ensure!(
                matches!(url.scheme(), "http" | "https"),
                "{key} must be an http:// or https:// URL"
            );
        }
        self.public_url = trimmed.to_string();
        self.mqtt.public_url = self.public_url.clone();
        Ok(())
    }

    /// The validated [`Config::base_path`].
    pub fn base_path(&self) -> anyhow::Result<crate::base_path::BasePath> {
        crate::base_path::BasePath::parse(&self.base_path).map_err(anyhow::Error::msg)
    }
}

/// Whether `key` (a `LANLORD_` variable with the prefix removed) was set by the
/// platform rather than the user: Kubernetes service links for a Service named
/// `lanlord` (`LANLORD_PORT_8686_TCP`, `LANLORD_SERVICE_HOST`, ...) or Docker
/// legacy links (`--link lanlord:lanlord`). No lanlord setting has these names.
fn is_service_link(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == "port" || key.starts_with("port_") || key.starts_with("service_")
}

#[cfg(test)]
// figment's `Jail` API returns its (large) error type; nothing to fix on our side.
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_env_override() {
        figment::Jail::expect_with(|jail| {
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.listen.port(), 8686);
            assert_eq!(cfg.auth.mode, AuthMode::None);
            assert!(cfg.scan.enabled);
            assert_eq!(cfg.scan.interface, None);
            assert_eq!(cfg.scan.cidr, None);
            assert_eq!(cfg.oui.path, None);
            assert!(cfg.database_password.is_empty());

            jail.create_file(
                "lanlord.toml",
                "listen = \"127.0.0.1:9000\"\n[auth]\nmode = \"none\"\n[scan]\ninterface = \"eth0\"\n",
            )?;
            jail.set_env("LANLORD_DATABASE_URL", "postgres://localhost/lanlord");
            jail.set_env("LANLORD_DATABASE_PASSWORD", "p@ss:w/rd%");
            jail.set_env("LANLORD_SCAN__CIDR", "10.1.0.0/22");
            jail.set_env("LANLORD_OUI__PATH", "/data/oui");
            let cfg = Config::load(Some(Path::new("lanlord.toml"))).unwrap();
            assert_eq!(cfg.listen, "127.0.0.1:9000".parse().unwrap());
            assert_eq!(cfg.database_url, "postgres://localhost/lanlord");
            assert_eq!(cfg.database_password.expose(), "p@ss:w/rd%");
            assert!(
                !format!("{cfg:?}").contains("p@ss"),
                "Debug output shows the password"
            );
            assert_eq!(cfg.scan.interface.as_deref(), Some("eth0"));
            assert_eq!(cfg.scan.cidr, Some("10.1.0.0/22".parse().unwrap()));
            assert_eq!(cfg.oui.path, Some(PathBuf::from("/data/oui")));
            Ok(())
        });
    }

    #[test]
    fn oidc_config() {
        figment::Jail::expect_with(|jail| {
            jail.set_env("LANLORD_AUTH__MODE", "oidc");
            jail.set_env(
                "LANLORD_AUTH__OIDC__ISSUER_URL",
                "https://id.example.com/app/",
            );
            assert!(
                Config::load(None).is_err(),
                "client_id and redirect_url missing"
            );

            jail.set_env("LANLORD_AUTH__OIDC__CLIENT_ID", "lanlord");
            jail.set_env(
                "LANLORD_AUTH__OIDC__REDIRECT_URL",
                "https://lanlord.example.com/auth/callback",
            );
            jail.set_env("LANLORD_AUTH__OIDC__VIEWER_GROUP", "");
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.auth.mode, AuthMode::Oidc);
            assert_eq!(cfg.auth.oidc.client_id, "lanlord");
            assert_eq!(cfg.auth.oidc.client_secret, "");
            assert_eq!(cfg.auth.oidc.groups_claim, "groups");
            assert_eq!(cfg.auth.oidc.admin_group, "lanlord-admins");
            assert_eq!(cfg.auth.oidc.viewer_group, "");
            assert_eq!(cfg.auth.oidc.session_days, 7);

            jail.set_env("LANLORD_AUTH__OIDC__REDIRECT_URL", "not a url");
            assert!(Config::load(None).is_err());
            Ok(())
        });
    }

    #[test]
    fn proxy_config() {
        figment::Jail::expect_with(|jail| {
            jail.set_env("LANLORD_AUTH__MODE", "proxy");
            assert!(Config::load(None).is_err(), "trusted_proxies missing");

            jail.set_env(
                "LANLORD_AUTH__PROXY__TRUSTED_PROXIES",
                "10.42.0.0/16, 127.0.0.1/32,::1/128",
            );
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.auth.mode, AuthMode::Proxy);
            let p = &cfg.auth.proxy;
            assert_eq!(
                p.trusted_proxies,
                vec![
                    "10.42.0.0/16".parse().unwrap(),
                    "127.0.0.1/32".parse().unwrap(),
                    "::1/128".parse().unwrap()
                ]
            );
            assert_eq!(p.user_header, "Remote-User");
            assert_eq!(p.groups_header, "Remote-Groups");
            assert_eq!(p.admin_group, "lanlord-admins");
            assert_eq!(p.logout_url, "");

            jail.create_file(
                "lanlord.toml",
                "[auth.proxy]\ntrusted_proxies = [\"172.16.0.0/12\"]\ngroups_header = \"X-authentik-groups\"\n",
            )?;
            jail.clear_env();
            jail.set_env("LANLORD_AUTH__MODE", "proxy");
            let cfg = Config::load(Some(Path::new("lanlord.toml"))).unwrap();
            assert_eq!(
                cfg.auth.proxy.trusted_proxies,
                vec!["172.16.0.0/12".parse().unwrap()]
            );
            assert_eq!(cfg.auth.proxy.groups_header, "X-authentik-groups");

            jail.set_env("LANLORD_AUTH__PROXY__TRUSTED_PROXIES", "0.0.0.0/0");
            assert!(Config::load(None).is_err(), "everyone trusted");
            jail.set_env("LANLORD_AUTH__PROXY__TRUSTED_PROXIES", "10.0.0.0/8");
            jail.set_env("LANLORD_AUTH__PROXY__USER_HEADER", "Remote User");
            assert!(Config::load(None).is_err(), "bad header name");
            jail.set_env("LANLORD_AUTH__PROXY__USER_HEADER", "X-Forwarded-User");
            jail.set_env("LANLORD_AUTH__PROXY__LOGOUT_URL", "/logout");
            assert!(Config::load(None).is_err(), "relative logout URL");
            Ok(())
        });
    }

    #[test]
    fn mqtt_config() {
        figment::Jail::expect_with(|jail| {
            let cfg = Config::load(None).unwrap();
            assert!(!cfg.mqtt.enabled());
            assert_eq!(cfg.mqtt.port, 1883);
            assert!(cfg.mqtt.discovery);

            jail.set_env("LANLORD_MQTT__HOST", "mqtt.lan");
            jail.set_env("LANLORD_MQTT__USERNAME", "lanlord");
            jail.set_env("LANLORD_MQTT__PASSWORD", "hunter2");
            jail.set_env("LANLORD_MQTT__DISCOVERY", "false");
            let cfg = Config::load(None).unwrap();
            assert!(cfg.mqtt.enabled());
            assert_eq!(cfg.mqtt.password.expose(), "hunter2");
            assert!(!cfg.mqtt.discovery);
            assert!(!format!("{cfg:?}").contains("hunter2"));

            jail.set_env("LANLORD_MQTT__TOPIC_PREFIX", "home/#");
            assert!(Config::load(None).is_err(), "wildcard in the prefix");
            jail.set_env("LANLORD_MQTT__TOPIC_PREFIX", "home/lanlord");
            jail.set_env("LANLORD_MQTT__PUBLIC_URL", "lanlord.lan");
            assert!(Config::load(None).is_err(), "not a URL");
            jail.set_env("LANLORD_MQTT__PUBLIC_URL", "http://lanlord.lan:8686");
            assert!(Config::load(None).is_ok());
            Ok(())
        });
    }

    #[test]
    fn router_config() {
        figment::Jail::expect_with(|jail| {
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.router.kind, RouterKind::None);
            assert_eq!(cfg.router.username, "admin");

            jail.set_env("LANLORD_ROUTER__KIND", "deco");
            jail.set_env("LANLORD_ROUTER__URL", "192.168.68.1/");
            assert!(Config::load(None).is_err(), "password missing");

            jail.set_env("LANLORD_ROUTER__PASSWORD", "hunter2");
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.router.kind, RouterKind::Deco);
            assert_eq!(cfg.router.base_url(), "https://192.168.68.1");
            assert!(!cfg.router.tls_verify);
            assert!(!format!("{cfg:?}").contains("hunter2"));

            jail.set_env("LANLORD_ROUTER__URL", "ftp://192.168.68.1");
            assert!(Config::load(None).is_err());
            Ok(())
        });
    }

    #[test]
    fn snmp_config() {
        figment::Jail::expect_with(|jail| {
            let cfg = Config::load(None).unwrap();
            assert!(cfg.snmp.enabled);
            assert_eq!(cfg.snmp.community.expose(), "public");

            jail.set_env("LANLORD_SNMP__COMMUNITY", "s3cret");
            jail.set_env("LANLORD_SNMP__ENABLED", "false");
            let cfg = Config::load(None).unwrap();
            assert!(!cfg.snmp.enabled);
            assert_eq!(cfg.snmp.community.expose(), "s3cret");
            assert!(!format!("{cfg:?}").contains("s3cret"));
            Ok(())
        });
    }

    #[test]
    fn nmap_config() {
        figment::Jail::expect_with(|jail| {
            let cfg = Config::load(None).unwrap();
            assert!(cfg.nmap.enabled);
            assert_eq!(cfg.nmap.path, Path::new("nmap"));

            jail.set_env("LANLORD_NMAP__PATH", "/opt/nmap/bin/nmap");
            jail.set_env("LANLORD_NMAP__ENABLED", "false");
            let cfg = Config::load(None).unwrap();
            assert!(!cfg.nmap.enabled);
            assert_eq!(cfg.nmap.path, Path::new("/opt/nmap/bin/nmap"));
            Ok(())
        });
    }

    #[test]
    fn rejects_unknown_keys() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("lanlord.toml", "lisen = \"127.0.0.1:9000\"\n")?;
            assert!(Config::load(Some(Path::new("lanlord.toml"))).is_err());

            jail.create_file("lanlord.toml", "")?;
            jail.set_env("LANLORD_SCAN__CDIR", "192.168.1.0/24");
            assert!(Config::load(Some(Path::new("lanlord.toml"))).is_err());
            Ok(())
        });
    }

    #[test]
    fn ignores_service_link_variables() {
        figment::Jail::expect_with(|jail| {
            // What Kubernetes injects for a Service named `lanlord`, and Docker for `--link lanlord:lanlord`.
            jail.set_env("LANLORD_PORT", "tcp://10.152.183.5:8686");
            jail.set_env("LANLORD_PORT_8686_TCP", "tcp://10.152.183.5:8686");
            jail.set_env("LANLORD_PORT_8686_TCP_PROTO", "tcp");
            jail.set_env("LANLORD_PORT_8686_TCP_PORT", "8686");
            jail.set_env("LANLORD_PORT_8686_TCP_ADDR", "10.152.183.5");
            jail.set_env("LANLORD_SERVICE_HOST", "10.152.183.5");
            jail.set_env("LANLORD_SERVICE_PORT", "8686");
            jail.set_env("LANLORD_SERVICE_PORT_HTTP", "8686");
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.listen.port(), 8686);
            Ok(())
        });
    }

    #[test]
    fn public_url_falls_back_to_mqtt() {
        figment::Jail::expect_with(|jail| {
            assert_eq!(Config::load(None).unwrap().public_url, "");

            jail.set_env("LANLORD_MQTT__PUBLIC_URL", "http://old.lan:8686/");
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.public_url, "http://old.lan:8686");
            assert_eq!(cfg.mqtt.public_url, "http://old.lan:8686");

            jail.set_env("LANLORD_PUBLIC_URL", "https://lanlord.example.com/lan/");
            let cfg = Config::load(None).unwrap();
            assert_eq!(cfg.public_url, "https://lanlord.example.com/lan");
            assert_eq!(cfg.mqtt.public_url, "https://lanlord.example.com/lan");

            jail.set_env("LANLORD_PUBLIC_URL", "ftp://lanlord.lan");
            let err = Config::load(None).unwrap_err().to_string();
            assert!(err.contains("public_url must be an http"), "{err}");
            Ok(())
        });
    }
}

//! Notification channels. Each kind implements [`Notifier`]; to add one,
//! implement it, add a [`ChannelKind`] variant and map it in
//! [`ChannelKind::notifier`].

use std::time::Duration;

use futures_util::future::BoxFuture;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use super::{
    Message, Priority,
    email::Email,
    webhook::{self, Webhook},
};
use crate::db::AlertChannelRow;

/// Sends alert messages somewhere.
pub trait Notifier: Send + Sync {
    /// `link` is the full address of the page the message is about, opened
    /// when the notification is tapped.
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>>;
}

/// Kinds of alert channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChannelKind {
    /// [ntfy](https://ntfy.sh): needs `url` and `topic`; `token` (an access
    /// token) if the topic is protected.
    Ntfy,
    /// [Gotify](https://gotify.net): needs `url` and `token` (an application token).
    Gotify,
    /// A generic webhook: POSTs each alert to `url`, as JSON with what it is
    /// about, or as `body_template` with its placeholders filled in. With
    /// `token`, each request is signed with it (`X-Lanlord-Signature`).
    Webhook,
    /// Email over SMTP: needs `email` (server, From and To addresses);
    /// `token` is the SMTP password, if the server wants a login.
    Email,
}

impl ChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ntfy => "ntfy",
            Self::Gotify => "gotify",
            Self::Webhook => "webhook",
            Self::Email => "email",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ntfy" => Some(Self::Ntfy),
            "gotify" => Some(Self::Gotify),
            "webhook" => Some(Self::Webhook),
            "email" => Some(Self::Email),
            _ => None,
        }
    }

    /// Checks the kind-specific fields; returns a message for the user.
    pub fn validate(self, topic: Option<&str>, token: Option<&str>) -> Result<(), String> {
        match self {
            Self::Ntfy => {
                let topic = topic.ok_or("an ntfy channel needs a topic")?;
                // ntfy's own rule for topic names.
                if topic.len() > 64
                    || !topic
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err("an ntfy topic has up to 64 letters, digits, `-` and `_`".into());
                }
            }
            Self::Gotify => {
                token.ok_or("a Gotify channel needs an application token")?;
            }
            // The token (the signing secret) and the template are optional.
            Self::Webhook => {}
            // Checked with its settings (`EmailSettings::validate`).
            Self::Email => {}
        }
        Ok(())
    }

    /// The header the token is sent in.
    fn token_header(self) -> &'static str {
        match self {
            Self::Ntfy => "authorization",
            Self::Gotify => "x-gotify-key",
            Self::Webhook => webhook::SIGNATURE_HEADER,
            // Sends no HTTP headers at all.
            Self::Email => "authorization",
        }
    }

    /// The notifier for a channel of this kind. `validate`,
    /// `validate_headers` and, for email, `EmailSettings::validate` must
    /// have passed.
    pub fn notifier(self, c: &AlertChannelRow) -> anyhow::Result<Box<dyn Notifier>> {
        let base = c.url.trim_end_matches('/').to_string();
        let token = c.token.clone();
        let headers = c
            .headers
            .0
            .iter()
            .filter_map(|h| Some((h.name.parse().ok()?, h.value.parse().ok()?)))
            .collect();
        Ok(match self {
            Self::Ntfy => Box::new(Ntfy {
                base,
                topic: c.topic.clone().unwrap_or_default(),
                token,
                headers,
            }),
            Self::Gotify => Box::new(Gotify {
                base,
                token: token.unwrap_or_default(),
                headers,
            }),
            // The URL as given: a trailing slash can matter to the receiver.
            Self::Webhook => Box::new(Webhook {
                url: c.url.clone(),
                secret: token,
                template: c.body_template.clone(),
                headers,
            }),
            Self::Email => {
                let settings = c
                    .email
                    .0
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("the email channel has no settings"))?;
                Box::new(Email::new(
                    settings,
                    token.as_deref(),
                    c.tls_verify,
                    c.ca_cert.as_deref(),
                ))
            }
        })
    }

    /// Checks extra headers; returns a message for the user. Headers lanlord
    /// sets itself (including the one carrying the token) cannot be set.
    pub fn validate_headers(self, headers: &[ChannelHeader]) -> Result<(), String> {
        const RESERVED: &[&str] = &[
            "content-type",
            "content-length",
            "host",
            "connection",
            "transfer-encoding",
            webhook::EVENT_HEADER,
        ];
        if self == Self::Email && !headers.is_empty() {
            return Err("an email channel sends no HTTP headers".into());
        }
        if headers.len() > MAX_HEADERS {
            return Err(format!("at most {MAX_HEADERS} extra headers"));
        }
        let mut seen = Vec::new();
        for h in headers {
            let name = HeaderName::from_bytes(h.name.as_bytes())
                .map_err(|_| format!("invalid header name {:?}", h.name))?;
            if RESERVED.contains(&name.as_str()) || name.as_str() == self.token_header() {
                return Err(format!("the {} header is set by lanlord", h.name));
            }
            if seen.contains(&name) {
                return Err(format!("the {} header is given twice", h.name));
            }
            if h.value.is_empty() || h.value.len() > MAX_HEADER_VALUE_LEN {
                return Err(format!(
                    "the {} header needs a value of up to {MAX_HEADER_VALUE_LEN} characters",
                    h.name
                ));
            }
            HeaderValue::from_str(&h.value).map_err(|_| {
                format!("the {} header has characters a header cannot hold", h.name)
            })?;
            seen.push(name);
        }
        Ok(())
    }
}

const MAX_HEADERS: usize = 10;
const MAX_HEADER_VALUE_LEN: usize = 4096;

/// An extra HTTP header sent with every request of a channel, e.g. the access
/// token of a reverse proxy in front of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelHeader {
    pub name: String,
    pub value: String,
}

/// How long a notification service gets to answer.
const TIMEOUT: Duration = Duration::from_secs(15);

/// An HTTP client for notification services. `tls_verify` off accepts any
/// certificate; `ca_cert` (PEM, one or more certificates) is trusted besides
/// the system's roots.
pub fn http_client(tls_verify: bool, ca_cert: Option<&str>) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .danger_accept_invalid_certs(!tls_verify);
    if let Some(pem) = ca_cert {
        for cert in parse_ca_cert(pem)? {
            b = b.add_root_certificate(cert);
        }
    }
    Ok(b.build()?)
}

/// Parses PEM certificates; an error says what is wrong for the user.
pub fn parse_ca_cert(pem: &str) -> anyhow::Result<Vec<reqwest::Certificate>> {
    let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
        .map_err(|_| anyhow::anyhow!("the CA certificate is not valid PEM"))?;
    if certs.is_empty() {
        anyhow::bail!("the CA certificate holds no -----BEGIN CERTIFICATE----- block");
    }
    Ok(certs)
}

pub(super) fn add_headers(
    mut req: reqwest::RequestBuilder,
    headers: &[(HeaderName, HeaderValue)],
) -> reqwest::RequestBuilder {
    for (name, value) in headers {
        req = req.header(name, value);
    }
    req
}

/// Publishes to an ntfy topic (JSON publishing to the server root).
struct Ntfy {
    base: String,
    topic: String,
    token: Option<String>,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl Notifier for Ntfy {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let priority = match msg.priority {
                Priority::Low => 2,
                Priority::Default => 3,
                Priority::High => 4,
            };
            let mut body = json!({
                "topic": self.topic,
                "title": msg.title,
                "message": msg.body,
                "priority": priority,
                "tags": msg.tags,
            });
            if let Some(link) = link {
                body["click"] = json!(link);
                body["actions"] =
                    json!([{ "action": "view", "label": "Open in lanlord", "url": link }]);
            }
            let mut req = add_headers(http.post(format!("{}/", self.base)), &self.headers)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string());
            if let Some(token) = &self.token {
                req = req.bearer_auth(token);
            }
            check(req.send().await?).await
        })
    }
}

/// Posts to a Gotify server's `/message` endpoint.
struct Gotify {
    base: String,
    token: String,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl Notifier for Gotify {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let priority = match msg.priority {
                Priority::Low => 2,
                Priority::Default => 5,
                Priority::High => 8,
            };
            let mut body = json!({
                "title": msg.title,
                "message": msg.body,
                "priority": priority,
            });
            if let Some(link) = link {
                body["extras"] = json!({ "client::notification": { "click": { "url": link } } });
            }
            let res = add_headers(http.post(format!("{}/message", self.base)), &self.headers)
                .header("X-Gotify-Key", &self.token)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
                .send()
                .await?;
            check(res).await
        })
    }
}

/// Turns an error status into an error with (the start of) the server's answer.
pub(super) async fn check(res: reqwest::Response) -> anyhow::Result<()> {
    let status = res.status();
    if status.is_success() {
        return Ok(());
    }
    let text = res.text().await.unwrap_or_default();
    let text: String = text.trim().chars().take(200).collect();
    if text.is_empty() {
        anyhow::bail!("server answered {status}");
    }
    anyhow::bail!("server answered {status}: {text}")
}

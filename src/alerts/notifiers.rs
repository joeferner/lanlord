//! Notification channels. Each kind implements [`Notifier`]; to add one,
//! implement it, add a [`ChannelKind`] variant and map it in
//! [`ChannelKind::notifier`].

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use super::{Message, Priority};

/// Sends alert messages somewhere.
pub trait Notifier: Send + Sync {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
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
}

impl ChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ntfy => "ntfy",
            Self::Gotify => "gotify",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ntfy" => Some(Self::Ntfy),
            "gotify" => Some(Self::Gotify),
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
        }
        Ok(())
    }

    /// The notifier for a channel of this kind. `validate` must have passed.
    pub fn notifier(
        self,
        url: &str,
        topic: Option<&str>,
        token: Option<&str>,
    ) -> Box<dyn Notifier> {
        let base = url.trim_end_matches('/').to_string();
        let token = token.map(str::to_string);
        match self {
            Self::Ntfy => Box::new(Ntfy {
                base,
                topic: topic.unwrap_or_default().to_string(),
                token,
            }),
            Self::Gotify => Box::new(Gotify {
                base,
                token: token.unwrap_or_default(),
            }),
        }
    }
}

/// Publishes to an ntfy topic (JSON publishing to the server root).
struct Ntfy {
    base: String,
    topic: String,
    token: Option<String>,
}

impl Notifier for Ntfy {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let priority = match msg.priority {
                Priority::Low => 2,
                Priority::Default => 3,
                Priority::High => 4,
            };
            let body = json!({
                "topic": self.topic,
                "title": msg.title,
                "message": msg.body,
                "priority": priority,
                "tags": msg.tags,
            });
            let mut req = http
                .post(format!("{}/", self.base))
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
}

impl Notifier for Gotify {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let priority = match msg.priority {
                Priority::Low => 2,
                Priority::Default => 5,
                Priority::High => 8,
            };
            let body = json!({
                "title": msg.title,
                "message": msg.body,
                "priority": priority,
            });
            let res = http
                .post(format!("{}/message", self.base))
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
async fn check(res: reqwest::Response) -> anyhow::Result<()> {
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

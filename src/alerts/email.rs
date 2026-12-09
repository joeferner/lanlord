//! The email channel: sends each alert as a plain-text mail over SMTP.
//!
//! - **Server**: `host` and `port`, with STARTTLS (587), implicit TLS (465)
//!   or no encryption (25; also for a local bridge such as ProtonMail
//!   Bridge). The channel's `tls_verify` and `ca_cert` apply as they do to
//!   HTTPS.
//! - **Login**: with a password (the channel's `token`), as `username`, or
//!   the From address when that is empty.
//! - **Mail**: the alert's title is the subject; the body is the alert's
//!   text and the link to lanlord. It goes to every recipient at once, with
//!   a `Date` header (strict servers bounce mail without one). High-priority
//!   alerts are marked `Importance: high`.
//!
//! Each step of the conversation gets [`TIMEOUT`]; a server that does not
//! answer fails with a hint about the port and encryption, which is the
//! usual cause.

use std::time::Duration;

use futures_util::future::BoxFuture;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{
        Mailbox,
        header::{ContentType, HeaderName, HeaderValue},
    },
    transport::smtp::{
        authentication::Credentials,
        client::{Certificate, Tls, TlsParameters},
    },
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Message, Priority, notifiers::Notifier};

/// How long the server gets to answer each step.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Most recipients of one channel.
const MAX_RECIPIENTS: usize = 20;
/// Longest host name or address, in bytes.
const MAX_FIELD_LEN: usize = 254;
/// The sender's display name when the From address has none.
const FROM_NAME: &str = "lanlord";

/// How the connection to the SMTP server is encrypted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SmtpSecurity {
    /// Connect in plain text, then upgrade with STARTTLS; fail if the server
    /// does not offer it. Usually port 587.
    #[default]
    Starttls,
    /// TLS from the start (implicit TLS, SMTPS). Usually port 465.
    Tls,
    /// No encryption. Only for a server on this machine or network, such as
    /// ProtonMail Bridge or a relay on port 25.
    None,
}

impl SmtpSecurity {
    /// The usual port for this kind of connection.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Starttls => 587,
            Self::Tls => 465,
            Self::None => 25,
        }
    }
}

/// An email channel's settings. The password is the channel's `token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EmailSettings {
    /// The SMTP server's host name or IP address.
    #[schema(example = "smtp.gmail.com")]
    pub host: String,
    /// The server's port; leave out for the usual one (587 for STARTTLS, 465
    /// for TLS, 25 without encryption). Always set in answers.
    #[serde(default)]
    #[schema(example = 587)]
    pub port: Option<u16>,
    #[serde(default)]
    pub security: SmtpSecurity,
    /// The login name, if it differs from the From address. Used only with
    /// a password.
    #[serde(default)]
    #[schema(example = "me@gmail.com")]
    pub username: Option<String>,
    /// The sender: an address, or a name and address. A bare address is sent
    /// with the name "lanlord".
    #[schema(example = "me@gmail.com")]
    pub from: String,
    /// The recipients (at least one, at most 20). Each gets the same mail,
    /// with all of them in `To`.
    #[schema(example = json!(["me@example.com", "partner@example.com"]))]
    pub to: Vec<String>,
}

impl EmailSettings {
    /// Trims and checks the settings, and fills in the port. `password`
    /// says whether the channel has a password. Returns a message for the
    /// user.
    pub fn validate(&mut self, password: bool) -> Result<(), String> {
        self.host = self.host.trim().to_string();
        if self.host.is_empty() {
            return Err("an email channel needs an SMTP server".into());
        }
        if self.host.contains("://") {
            return Err(
                "the SMTP server is a host name such as smtp.gmail.com, without smtp://".into(),
            );
        }
        if self.host.len() > MAX_FIELD_LEN
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@'))
        {
            return Err(format!("{:?} is not a host name", self.host));
        }
        // `host:port`, but not an IPv6 address.
        if self.host.contains(':') && self.host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("put the SMTP server's port in the port field".into());
        }
        match self.port {
            Some(0) => return Err("the SMTP port must be between 1 and 65535".into()),
            Some(_) => {}
            None => self.port = Some(self.security.default_port()),
        }

        self.from = self.from.trim().to_string();
        if self.from.is_empty() {
            return Err("an email channel needs a From address".into());
        }
        mailbox(&self.from, "From address")?;

        let mut to: Vec<String> = Vec::new();
        for addr in self.to.iter().map(|a| a.trim()).filter(|a| !a.is_empty()) {
            mailbox(addr, "recipient")?;
            if !to.iter().any(|t| t == addr) {
                to.push(addr.to_string());
            }
        }
        if to.is_empty() {
            return Err("an email channel needs at least one recipient".into());
        }
        if to.len() > MAX_RECIPIENTS {
            return Err(format!("at most {MAX_RECIPIENTS} recipients"));
        }
        self.to = to;

        self.username = self
            .username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string);
        if let Some(u) = &self.username {
            if u.len() > MAX_FIELD_LEN {
                return Err("the SMTP username is too long".into());
            }
            if !password {
                return Err("an SMTP username needs a password".into());
            }
        }
        Ok(())
    }

    fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.security.default_port())
    }
}

/// Parses an address (`a@b.example` or `Name <a@b.example>`); `what` names
/// it in the error.
fn mailbox(s: &str, what: &str) -> Result<Mailbox, String> {
    if s.len() > MAX_FIELD_LEN * 2 {
        return Err(format!("the {what} is too long"));
    }
    s.parse()
        .map_err(|_| format!("the {what} {s:?} is not an email address"))
}

/// Sends alerts by email. Built from a channel whose settings passed
/// [`EmailSettings::validate`].
pub(super) struct Email {
    pub settings: EmailSettings,
    pub password: Option<String>,
    pub tls_verify: bool,
    pub ca_cert: Option<String>,
    pub timeout: Duration,
}

impl Email {
    pub fn new(
        settings: EmailSettings,
        password: Option<&str>,
        tls_verify: bool,
        ca_cert: Option<&str>,
    ) -> Self {
        Self {
            settings,
            password: password.map(str::to_string),
            tls_verify,
            ca_cert: ca_cert.map(str::to_string),
            timeout: TIMEOUT,
        }
    }

    /// The mail for an alert.
    fn mail(&self, msg: &Message, link: Option<&str>) -> anyhow::Result<lettre::Message> {
        let mut from = mailbox(&self.settings.from, "From address").map_err(anyhow::Error::msg)?;
        if from.name.is_none() {
            from.name = Some(FROM_NAME.into());
        }
        let mut b = lettre::Message::builder()
            .from(from)
            .subject(msg.title.as_str())
            .date_now()
            .header(ContentType::TEXT_PLAIN);
        for to in &self.settings.to {
            b = b.to(mailbox(to, "recipient").map_err(anyhow::Error::msg)?);
        }
        if msg.priority == Priority::High {
            b = b.raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Importance"),
                "high".into(),
            ));
        }
        let mut body = msg.body.clone();
        if let Some(link) = link {
            body.push_str(&format!("\n\nOpen in lanlord: {link}"));
        }
        body.push('\n');
        Ok(b.body(body)?)
    }

    fn transport(&self) -> anyhow::Result<AsyncSmtpTransport<Tokio1Executor>> {
        let s = &self.settings;
        let tls = || -> anyhow::Result<TlsParameters> {
            let mut b = TlsParameters::builder(s.host.clone())
                .dangerous_accept_invalid_certs(!self.tls_verify);
            if let Some(pem) = &self.ca_cert {
                b = b.add_root_certificate(Certificate::from_pem(pem.as_bytes())?);
            }
            Ok(b.build_rustls()?)
        };
        let tls = match s.security {
            SmtpSecurity::Starttls => Tls::Required(tls()?),
            SmtpSecurity::Tls => Tls::Wrapper(tls()?),
            SmtpSecurity::None => Tls::None,
        };
        let mut t = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&s.host)
            .port(s.port())
            .tls(tls)
            .timeout(Some(self.timeout));
        if let Some(password) = &self.password {
            let user = match &s.username {
                Some(u) => u.clone(),
                None => login_of(&s.from)?,
            };
            t = t.credentials(Credentials::new(user, password.clone()));
        }
        Ok(t.build())
    }
}

/// The login name for a From address: the address without the name.
fn login_of(from: &str) -> anyhow::Result<String> {
    let mb = mailbox(from, "From address").map_err(anyhow::Error::msg)?;
    Ok(mb.email.to_string())
}

impl Notifier for Email {
    fn send<'a>(
        &'a self,
        _http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let mail = self.mail(msg, link)?;
            let transport = self.transport()?;
            let server = format!("{}:{}", self.settings.host, self.settings.port());
            // Each step has its own timeout; this bounds the whole exchange.
            let result = tokio::time::timeout(self.timeout * 4, transport.send(mail)).await;
            match result {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) if e.is_timeout() => Err(self.no_answer(&server)),
                Ok(Err(e)) => Err(anyhow::Error::new(e).context(format!("SMTP server {server}"))),
                Err(_) => Err(self.no_answer(&server)),
            }
        })
    }
}

impl Email {
    /// The error for a server that did not answer in time: usually the
    /// encryption does not match the port.
    fn no_answer(&self, server: &str) -> anyhow::Error {
        anyhow::anyhow!(
            "SMTP server {server} did not answer within {} s; check the port and the encryption \
             (587 is usually STARTTLS, 465 TLS)",
            self.timeout.as_secs_f32()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Event;

    fn settings() -> EmailSettings {
        EmailSettings {
            host: " smtp.example.com ".into(),
            port: None,
            security: SmtpSecurity::Starttls,
            username: Some(" ".into()),
            from: "alerts@example.com".into(),
            to: vec![
                "me@example.com".into(),
                " ".into(),
                "Partner <partner@example.com>".into(),
                "me@example.com".into(),
            ],
        }
    }

    fn message(priority: Priority) -> Message {
        Message {
            title: "Down: Kid's \"tablet\" — Wohnzimmer".into(),
            body: "MAC: aa:00:00:00:00:01\nIP: 10.0.0.7".into(),
            priority,
            tags: vec![],
            link: None,
            event: Event::DeviceDown,
            devices: vec![],
            dhcp_server: None,
        }
    }

    #[test]
    fn validate_cleans_up() {
        let mut s = settings();
        s.validate(false).unwrap();
        assert_eq!(s.host, "smtp.example.com");
        assert_eq!(s.port, Some(587));
        assert_eq!(s.username, None);
        assert_eq!(s.to, ["me@example.com", "Partner <partner@example.com>"]);

        let mut s = settings();
        s.security = SmtpSecurity::Tls;
        s.validate(false).unwrap();
        assert_eq!(s.port, Some(465));
        let mut s = settings();
        s.port = Some(2525);
        s.validate(false).unwrap();
        assert_eq!(s.port, Some(2525));
        let mut s = settings();
        s.host = "fd00::25".into();
        s.validate(false).unwrap();
    }

    #[test]
    fn validate_refuses() {
        type Change = fn(&mut EmailSettings);
        let cases: &[(Change, &str)] = &[
            (|s| s.host = "".into(), "SMTP server"),
            (
                |s| s.host = "smtp://smtp.example.com".into(),
                "without smtp://",
            ),
            (|s| s.host = "smtp.example.com:587".into(), "port field"),
            (|s| s.host = "smtp example".into(), "not a host name"),
            (|s| s.port = Some(0), "between 1 and 65535"),
            (|s| s.from = " ".into(), "From address"),
            (|s| s.from = "lanlord".into(), "not an email address"),
            (|s| s.to = vec![" ".into()], "at least one recipient"),
            (
                |s| s.to = vec!["a@b.example, c@d.example".into()],
                "not an email address",
            ),
            (
                |s| s.to = (0..21).map(|i| format!("u{i}@example.com")).collect(),
                "at most 20",
            ),
            (|s| s.username = Some("me".into()), "needs a password"),
        ];
        for (change, expected) in cases {
            let mut s = settings();
            change(&mut s);
            let err = s.validate(false).unwrap_err();
            assert!(err.contains(expected), "{s:?}: {err}");
        }
        let mut s = settings();
        s.username = Some("me".into());
        s.validate(true).unwrap();
    }

    #[test]
    fn mail_has_what_strict_servers_and_readers_need() {
        let mut s = settings();
        s.validate(false).unwrap();
        let email = Email::new(s, None, true, None);
        let raw = String::from_utf8(
            email
                .mail(
                    &message(Priority::High),
                    Some("https://lanlord.lan/devices/7"),
                )
                .unwrap()
                .formatted(),
        )
        .unwrap();
        assert!(raw.contains("\r\nDate: "), "{raw}");
        assert!(
            raw.contains("From: lanlord <alerts@example.com>\r\n"),
            "{raw}"
        );
        assert!(
            raw.contains("To: me@example.com, Partner <partner@example.com>\r\n"),
            "{raw}"
        );
        assert!(raw.contains("Importance: high\r\n"), "{raw}");
        assert!(
            raw.contains("Content-Type: text/plain; charset=utf-8"),
            "{raw}"
        );
        // Non-ASCII words of the subject are encoded.
        assert!(
            raw.contains("Subject: Down: Kid's \"tablet\" =?utf-8?b?4oCU?= Wohnzimmer\r\n"),
            "{raw}"
        );
        assert!(
            raw.contains("Open in lanlord: https://lanlord.lan/devices/7"),
            "{raw}"
        );

        let raw = String::from_utf8(
            email
                .mail(&message(Priority::Default), None)
                .unwrap()
                .formatted(),
        )
        .unwrap();
        assert!(!raw.contains("Importance"), "{raw}");
        assert!(!raw.contains("Open in lanlord"), "{raw}");
    }

    #[test]
    fn login_is_the_from_address() {
        assert_eq!(
            login_of("lanlord <me@example.com>").unwrap(),
            "me@example.com"
        );
    }

    #[tokio::test]
    async fn a_server_that_never_answers_times_out_with_a_hint() {
        // Accepts the connection but never greets, as an implicit-TLS port
        // does to a client waiting for a plain-text greeting.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let mut s = settings();
        s.host = "127.0.0.1".into();
        s.port = Some(port);
        s.validate(false).unwrap();
        let mut email = Email::new(s, None, true, None);
        email.timeout = Duration::from_millis(200);
        let http = reqwest::Client::new();
        let err = email
            .send(&http, &message(Priority::Default), None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!("127.0.0.1:{port} did not answer")),
            "{err}"
        );
        assert!(err.contains("587 is usually STARTTLS"), "{err}");
    }
}

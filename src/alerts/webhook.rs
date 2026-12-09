//! The generic webhook channel: POSTs each alert to a URL, as JSON with what
//! the alert is about, or as a body the user wrote with placeholders.
//!
//! - **Default body**: a JSON object with the event, title, message,
//!   priority, link, time, the devices the alert is about and, for an
//!   unknown DHCP server, the server ([`Payload`]).
//! - **Template**: the user's text, with placeholders such as `{ip}` filled
//!   in. If the template is JSON (an object or array, read with every
//!   placeholder empty), it is sent as `application/json` and each value is
//!   escaped for a JSON string, so placeholders belong inside quotes:
//!   `{"text": "{title} at {ip}"}`. Anything else goes as `text/plain`, with
//!   the values as they are.
//! - **Signature**: with a secret, `X-Lanlord-Signature: sha256=<hex>` is the
//!   HMAC-SHA256 of the exact bytes sent, so a receiver can check it against
//!   the raw body.
//!
//! Every request also says the event in `X-Lanlord-Event`.

use chrono::{DateTime, Utc};
use futures_util::future::BoxFuture;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use serde::Serialize;
use sha2::Sha256;

use super::{
    Message, Priority,
    notifiers::{Notifier, add_headers, check},
    payload::{AlertDevice, DhcpServerInfo},
};

/// The header carrying the signature.
pub const SIGNATURE_HEADER: &str = "x-lanlord-signature";
/// The header carrying the event.
pub const EVENT_HEADER: &str = "x-lanlord-event";

/// Longest template, in bytes.
const MAX_TEMPLATE_LEN: usize = 16 * 1024;

/// The placeholders a template can use, with what they stand for. Device
/// placeholders are of the first device the alert is about, and empty when
/// there is none (a test message) or it is not known.
pub const PLACEHOLDERS: &[(&str, &str)] = &[
    (
        "event",
        "new_device, device_down, device_up, dhcp_server, ip_change, open_ports, integration_down, integration_up or test",
    ),
    ("title", "the alert's title"),
    ("message", "the alert's text"),
    ("priority", "low, default or high"),
    ("link", "the page in lanlord (needs the public URL setting)"),
    ("time", "when it was sent (RFC 3339, UTC)"),
    ("device_id", "the device's ID in lanlord"),
    ("name", "the device's name, else its vendor and MAC"),
    ("ip", "the device's IP address"),
    ("mac", "the device's first MAC address"),
    ("vendor", "the vendor of the device's MAC"),
];

/// Checks a template; returns a message for the user.
pub fn validate_template(template: &str) -> Result<(), String> {
    if template.len() > MAX_TEMPLATE_LEN {
        return Err(format!(
            "the body template is longer than {} KiB",
            MAX_TEMPLATE_LEN / 1024
        ));
    }
    if template.contains('\0') {
        return Err("the body template holds a NUL character".into());
    }
    let mut unknown = Vec::new();
    render(template, |name| {
        if !PLACEHOLDERS.iter().any(|(n, _)| *n == name) && !unknown.contains(&name.to_string()) {
            unknown.push(name.to_string());
        }
        String::new()
    });
    if !unknown.is_empty() {
        let known: Vec<String> = PLACEHOLDERS
            .iter()
            .map(|(n, _)| format!("{{{n}}}"))
            .collect();
        let unknown: Vec<String> = unknown.iter().map(|n| format!("{{{n}}}")).collect();
        return Err(format!(
            "unknown placeholder {} in the body template; known: {}",
            unknown.join(", "),
            known.join(", ")
        ));
    }
    Ok(())
}

/// Replaces each `{name}` (lowercase letters and `_`) with `value(name)`.
/// Other braces, such as JSON's, are left alone.
fn render(template: &str, mut value: impl FnMut(&str) -> String) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let len = after
            .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
            .unwrap_or(after.len());
        if len > 0 && after[len..].starts_with('}') {
            out.push_str(&value(&after[..len]));
            rest = &after[len + 1..];
        } else {
            out.push('{');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Whether the template is JSON: an object or an array once every
/// placeholder is empty.
fn is_json(template: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(&render(template, |_| String::new()))
        .is_ok_and(|v| v.is_object() || v.is_array())
}

/// The value as it goes between the quotes of a JSON string.
fn json_escape(value: &str) -> String {
    let quoted = serde_json::Value::from(value).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

fn priority_str(p: Priority) -> &'static str {
    match p {
        Priority::Low => "low",
        Priority::Default => "default",
        Priority::High => "high",
    }
}

/// The default body.
#[derive(Debug, Serialize)]
struct Payload<'a> {
    event: &'static str,
    title: &'a str,
    message: &'a str,
    priority: &'static str,
    /// The page in lanlord; `null` without the public URL setting.
    link: Option<&'a str>,
    time: DateTime<Utc>,
    devices: &'a [AlertDevice],
    #[serde(skip_serializing_if = "Option::is_none")]
    dhcp_server: Option<&'a DhcpServerInfo>,
}

/// The body and its content type.
fn body(
    template: Option<&str>,
    msg: &Message,
    link: Option<&str>,
    time: DateTime<Utc>,
) -> (Vec<u8>, &'static str) {
    let Some(template) = template else {
        let payload = Payload {
            event: msg.event.as_str(),
            title: &msg.title,
            message: &msg.body,
            priority: priority_str(msg.priority),
            link,
            time,
            devices: &msg.devices,
            dhcp_server: msg.dhcp_server.as_ref(),
        };
        let body = serde_json::to_vec(&payload).expect("payload serializes");
        return (body, "application/json");
    };
    let json = is_json(template);
    let device = msg.devices.first();
    let text = render(template, |name| {
        let value = match name {
            "event" => msg.event.as_str().to_string(),
            "title" => msg.title.clone(),
            "message" => msg.body.clone(),
            "priority" => priority_str(msg.priority).to_string(),
            "link" => link.unwrap_or_default().to_string(),
            "time" => time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "device_id" => device.map(|d| d.id.to_string()).unwrap_or_default(),
            "name" => device.map(|d| d.label.clone()).unwrap_or_default(),
            "ip" => device.and_then(|d| d.ip.clone()).unwrap_or_default(),
            "mac" => device
                .and_then(|d| d.macs.first().cloned())
                .unwrap_or_default(),
            "vendor" => device.and_then(|d| d.vendor.clone()).unwrap_or_default(),
            // Checked when the channel was saved; kept as written otherwise.
            other => format!("{{{other}}}"),
        };
        if json { json_escape(&value) } else { value }
    });
    let content_type = if json {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    (text.into_bytes(), content_type)
}

/// `sha256=<hex>` of the HMAC-SHA256 of `body` with `secret`.
fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes keys of any length");
    mac.update(body);
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={hex}")
}

/// POSTs alerts to a URL.
pub(super) struct Webhook {
    pub url: String,
    /// Signs each request with it.
    pub secret: Option<String>,
    pub template: Option<String>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl Notifier for Webhook {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let (body, content_type) = body(self.template.as_deref(), msg, link, Utc::now());
            let mut req = add_headers(http.post(&self.url), &self.headers)
                .header(CONTENT_TYPE, content_type)
                .header(EVENT_HEADER, msg.event.as_str());
            if let Some(secret) = &self.secret {
                req = req.header(SIGNATURE_HEADER, signature(secret, &body));
            }
            check(req.body(body).send().await?).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Event;

    fn msg() -> Message {
        Message {
            title: "New device: \"Kid's\" tablet".into(),
            body: "MAC: aa:bb:cc:dd:ee:ff\nIP: 192.168.1.20".into(),
            priority: Priority::High,
            tags: vec![],
            link: Some("/devices/7".into()),
            event: Event::NewDevice,
            devices: vec![AlertDevice {
                id: 7,
                name: Some("\"Kid's\" tablet".into()),
                label: "\"Kid's\" tablet".into(),
                ip: Some("192.168.1.20".into()),
                ips: vec!["192.168.1.20".into()],
                macs: vec!["aa:bb:cc:dd:ee:ff".into()],
                vendor: Some("Acme".into()),
                manufacturer: None,
                model: None,
                os: None,
                device_type: None,
                location: None,
                connected_to: None,
                connected_port: None,
                known: false,
                watched: false,
                last_seen: None,
                previous_ip: None,
                new_ports: vec![],
            }],
            dhcp_server: None,
        }
    }

    fn time() -> DateTime<Utc> {
        "2026-12-09T10:00:00Z".parse().unwrap()
    }

    #[test]
    fn placeholders_are_checked() {
        assert!(validate_template("{title} at {ip}").is_ok());
        assert!(validate_template(r#"{"a": {"b": "{name}"}, "c": {}}"#).is_ok());
        let err = validate_template("{ip_address} {mac} {nope}").unwrap_err();
        assert!(err.contains("{ip_address}, {nope}"), "{err}");
        assert!(validate_template(&"x".repeat(MAX_TEMPLATE_LEN + 1)).is_err());
    }

    #[test]
    fn default_body_is_structured_json() {
        let (body, ct) = body(None, &msg(), Some("https://lan/devices/7"), time());
        assert_eq!(ct, "application/json");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["event"], "new_device");
        assert_eq!(v["priority"], "high");
        assert_eq!(v["link"], "https://lan/devices/7");
        assert_eq!(v["time"], "2026-12-09T10:00:00Z");
        assert_eq!(v["devices"][0]["id"], 7);
        assert_eq!(v["devices"][0]["ip"], "192.168.1.20");
        assert_eq!(v["devices"][0]["macs"][0], "aa:bb:cc:dd:ee:ff");
        assert!(v["devices"][0].get("previous_ip").is_none());
        assert!(v.get("dhcp_server").is_none());
    }

    #[test]
    fn json_templates_escape_values() {
        let t = r#"{"text": "{title}\n{message}", "ip": "{ip}", "id": "{device_id}", "x": "{}"}"#;
        let (body, ct) = body(Some(t), &msg(), None, time());
        assert_eq!(ct, "application/json");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["text"],
            "New device: \"Kid's\" tablet\nMAC: aa:bb:cc:dd:ee:ff\nIP: 192.168.1.20"
        );
        assert_eq!(v["ip"], "192.168.1.20");
        assert_eq!(v["id"], "7");
        assert_eq!(v["x"], "{}");
    }

    #[test]
    fn text_templates_are_sent_as_written() {
        let (body, ct) = body(Some("{name} ({vendor}) {link}."), &msg(), None, time());
        assert_eq!(ct, "text/plain; charset=utf-8");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "\"Kid's\" tablet (Acme) ."
        );
        // A lone placeholder is not JSON, even though `""` would be.
        assert_eq!(body_ct("{message}"), "text/plain; charset=utf-8");
    }

    fn body_ct(t: &str) -> &'static str {
        body(Some(t), &msg(), None, time()).1
    }

    #[test]
    fn signature_is_github_style_hmac() {
        // RFC 4231 test case 2.
        assert_eq!(
            signature("Jefe", b"what do ya want for nothing?"),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}

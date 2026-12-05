//! Auth mode `proxy`: a forward-auth proxy (Authelia, Authentik,
//! oauth2-proxy, ...) logs the user in and names them in request headers.
//!
//! The headers are believed only on connections from the configured
//! `trusted_proxies`: lanlord often runs with `hostNetwork` and can be
//! reached without going through the proxy, and anyone can send a
//! `Remote-User` header. No session is kept; every request is judged by its
//! own headers.

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderName};

use super::{Principal, Role, Via};
use crate::config::ProxyAuthConfig;

pub(super) struct Proxy {
    config: ProxyAuthConfig,
    user: HeaderName,
    name: HeaderName,
    email: HeaderName,
    groups: HeaderName,
}

/// Why a request was not logged in; shown on the login page so that a
/// misconfigured proxy is easy to spot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl Proxy {
    pub(super) fn new(config: ProxyAuthConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let header = |s: &str| HeaderName::try_from(s.trim()).map_err(anyhow::Error::from);
        Ok(Self {
            user: header(&config.user_header)?,
            name: header(&config.name_header)?,
            email: header(&config.email_header)?,
            groups: header(&config.groups_header)?,
            config,
        })
    }

    pub(super) fn logout_url(&self) -> Option<&str> {
        Some(self.config.logout_url.as_str()).filter(|u| !u.is_empty())
    }

    /// Whether `peer` (the address the connection comes from) is the proxy.
    pub(super) fn trusts(&self, peer: Option<IpAddr>) -> bool {
        peer.is_some_and(|ip| {
            let ip = ip.to_canonical();
            self.config.trusted_proxies.iter().any(|n| n.contains(ip))
        })
    }

    /// The user the proxy names, if the request comes from the proxy.
    pub(super) fn principal(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<Principal, Refusal> {
        if !self.trusts(peer) {
            let from = peer.map_or_else(|| "an unknown address".into(), |ip| ip.to_string());
            if headers.contains_key(&self.user) {
                tracing::debug!("ignoring {} from {from}: not a trusted proxy", self.user);
            }
            return Err(Refusal(format!(
                "The request came from {from}, which is not in auth.proxy.trusted_proxies. \
                 Open lanlord through the login proxy."
            )));
        }
        let Some(user) = text(headers, &self.user) else {
            return Err(Refusal(format!(
                "The proxy did not send the {} header. Check that it authenticates this \
                 path and forwards that header.",
                self.user
            )));
        };
        let groups = groups(text(headers, &self.groups).as_deref().unwrap_or(""));
        let Some(role) = self.role(&groups) else {
            let viewer = self.config.viewer_group.trim();
            let needed = if viewer.is_empty() {
                format!("the {} group", self.config.admin_group.trim())
            } else {
                format!("the {} or {viewer} group", self.config.admin_group.trim())
            };
            return Err(Refusal(format!(
                "{user} is not in {needed} (the proxy sent {}: {}).",
                self.groups,
                if groups.is_empty() {
                    "nothing".into()
                } else {
                    groups.join(", ")
                }
            )));
        };
        Ok(Principal {
            name: Some(text(headers, &self.name).unwrap_or_else(|| user.clone())),
            email: text(headers, &self.email),
            role,
            via: Via::Proxy,
        })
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
}

/// A header's value, trimmed; `None` when missing, empty or not text.
fn text(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// Groups separated by `,` (Authelia, oauth2-proxy) or `|` (Authentik).
fn groups(value: &str) -> Vec<String> {
    value
        .split([',', '|'])
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(viewer_group: &str) -> Proxy {
        Proxy::new(ProxyAuthConfig {
            trusted_proxies: vec!["10.42.0.0/16".parse().unwrap(), "::1/128".parse().unwrap()],
            viewer_group: viewer_group.into(),
            ..ProxyAuthConfig::default()
        })
        .unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (HeaderName::try_from(*k).unwrap(), v.parse().unwrap()))
            .collect()
    }

    const PROXY: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 42, 1, 7)));

    #[test]
    fn trusts_only_the_proxy() {
        let p = proxy("lanlord-viewers");
        assert!(p.trusts(PROXY));
        assert!(p.trusts(Some("::1".parse().unwrap())));
        // An IPv4 client on a dual-stack socket.
        assert!(p.trusts(Some("::ffff:10.42.0.1".parse().unwrap())));
        assert!(!p.trusts(Some("10.43.0.1".parse().unwrap())));
        assert!(!p.trusts(None));

        let h = headers(&[
            ("remote-user", "mallory"),
            ("remote-groups", "lanlord-admins"),
        ]);
        let refused = p.principal(&h, Some("192.168.1.50".parse().unwrap()));
        assert!(refused.unwrap_err().0.contains("192.168.1.50"));
        assert!(p.principal(&h, None).is_err());
    }

    #[test]
    fn reads_the_user() {
        let p = proxy("lanlord-viewers");
        let h = headers(&[
            ("Remote-User", " ada "),
            ("Remote-Name", "Ada Lovelace"),
            ("Remote-Email", "ada@example.com"),
            ("Remote-Groups", "staff,lanlord-admins"),
        ]);
        let user = p.principal(&h, PROXY).unwrap();
        assert_eq!(user.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(user.email.as_deref(), Some("ada@example.com"));
        assert_eq!(user.role, Role::Admin);
        assert_eq!(user.via, Via::Proxy);

        // Authentik's separator; the login name when there is no display name.
        let h = headers(&[
            ("remote-user", "bob"),
            ("remote-groups", "staff|lanlord-viewers"),
        ]);
        let user = p.principal(&h, PROXY).unwrap();
        assert_eq!(user.name.as_deref(), Some("bob"));
        assert_eq!(user.email, None);
        assert_eq!(user.role, Role::Viewer);
    }

    #[test]
    fn refuses_without_user_or_group() {
        let p = proxy("lanlord-viewers");
        let err = p.principal(&headers(&[]), PROXY).unwrap_err();
        assert!(err.0.contains("remote-user"), "{err:?}");
        let err = p
            .principal(&headers(&[("remote-user", " ")]), PROXY)
            .unwrap_err();
        assert!(err.0.contains("remote-user"), "{err:?}");
        let err = p
            .principal(
                &headers(&[("remote-user", "eve"), ("remote-groups", "staff")]),
                PROXY,
            )
            .unwrap_err();
        assert!(
            err.0.contains("lanlord-admins or lanlord-viewers"),
            "{err:?}"
        );
        assert!(err.0.contains("staff"), "{err:?}");

        // Without a viewer group everyone the proxy lets through may look.
        let open = proxy("");
        let user = open
            .principal(&headers(&[("remote-user", "eve")]), PROXY)
            .unwrap();
        assert_eq!(user.role, Role::Viewer);
    }

    #[test]
    fn splits_groups() {
        assert_eq!(groups(""), Vec::<String>::new());
        assert_eq!(groups("a, b,,c"), ["a", "b", "c"]);
        assert_eq!(groups("a|b"), ["a", "b"]);
    }
}

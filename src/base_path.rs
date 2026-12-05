//! Serving under a path prefix behind a reverse proxy (`base_path`, e.g.
//! `/lanlord`).
//!
//! [`serve_under`] wraps the app: a request whose path starts with the prefix
//! has it removed before routing, so the routes stay at `/api`, `/auth`, ...
//! A request without it is served as is. That way a proxy that strips the
//! prefix and one that passes it on both work, and health probes that reach
//! the pod directly keep using `/healthz`.
//!
//! Every request carries the [`BasePath`] as an extension. Whatever the
//! server sends the browser to (redirects, cookie paths, links in its own
//! pages, the web UI's `<base href>`) starts with it, since the browser sees
//! the proxy's URLs.

use std::convert::Infallible;

use axum::{
    Router,
    extract::{FromRequestParts, Request},
    http::{Uri, request::Parts, uri::PathAndQuery},
    middleware::{self, Next},
    response::Response,
};

/// The path prefix: empty (served at the root) or `/a/b`, without a
/// trailing slash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BasePath(String);

impl BasePath {
    /// Reads a configured prefix: `""`, `"/"`, `"/lanlord"` or
    /// `"/lanlord/"`; a missing leading slash is added.
    pub fn parse(value: &str) -> Result<Self, String> {
        let trimmed = value.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let ok = trimmed.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        });
        if !ok {
            return Err(format!(
                "base_path {value:?} must be a URL path such as /lanlord (letters, digits, \
                 `-`, `.`, `_` and `~` between slashes)"
            ));
        }
        Ok(Self(format!("/{trimmed}")))
    }

    /// The prefix as configured: `""` or `/lanlord`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `path` (starting with `/`) as the browser sees it:
    /// `/auth/login` → `/lanlord/auth/login`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }

    /// The path cookies are scoped to: the prefix, or `/`.
    pub fn cookie_path(&self) -> String {
        if self.0.is_empty() {
            "/".into()
        } else {
            self.0.clone()
        }
    }

    /// `path` without the prefix, or `None` if it does not start with it.
    /// The prefix alone is `/`.
    fn strip<'a>(&self, path: &'a str) -> Option<&'a str> {
        if self.0.is_empty() {
            return None;
        }
        match path.strip_prefix(&self.0)? {
            "" => Some("/"),
            rest if rest.starts_with('/') => Some(rest),
            _ => None,
        }
    }
}

/// The request's base path; empty for a request that did not go through
/// [`serve_under`] (tests).
impl<S: Send + Sync> FromRequestParts<S> for BasePath {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(parts.extensions.get::<Self>().cloned().unwrap_or_default())
    }
}

/// Serves `app` under `base` as well as at the root (see the module docs).
pub fn serve_under(base: BasePath, app: Router) -> Router {
    // The outer router only has a fallback, so its layer runs before the
    // inner router picks a route.
    Router::new()
        .fallback_service(app)
        .layer(middleware::from_fn(move |req, next| {
            strip_prefix(base.clone(), req, next)
        }))
}

async fn strip_prefix(base: BasePath, mut req: Request, next: Next) -> Response {
    if let Some(path) = base.strip(req.uri().path()) {
        let path_and_query = match req.uri().query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        };
        let mut parts = req.uri().clone().into_parts();
        parts.path_and_query = PathAndQuery::try_from(path_and_query).ok();
        if let Ok(uri) = Uri::from_parts(parts) {
            *req.uri_mut() = uri;
        }
    }
    req.extensions_mut().insert(base);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prefixes() {
        let p = |s: &str| BasePath::parse(s).map(|b| b.0);
        assert_eq!(p(""), Ok("".into()));
        assert_eq!(p("/"), Ok("".into()));
        assert_eq!(p("/lanlord"), Ok("/lanlord".into()));
        assert_eq!(p("lanlord/"), Ok("/lanlord".into()));
        assert_eq!(p("/tools/lan-lord_2"), Ok("/tools/lan-lord_2".into()));
        assert!(p("/a//b").is_err());
        assert!(p("/a/../b").is_err());
        assert!(p("/a b").is_err());
        assert!(p("/a?b").is_err());
        assert!(p("https://x/a").is_err());
    }

    #[test]
    fn strips_only_whole_segments() {
        let base = BasePath::parse("/lanlord").unwrap();
        assert_eq!(base.strip("/lanlord/api/v1/info"), Some("/api/v1/info"));
        assert_eq!(base.strip("/lanlord/"), Some("/"));
        assert_eq!(base.strip("/lanlord"), Some("/"));
        assert_eq!(base.strip("/lanlords"), None);
        assert_eq!(base.strip("/api/v1/info"), None);
        assert_eq!(BasePath::default().strip("/lanlord/x"), None);
        assert_eq!(base.url("/auth/login"), "/lanlord/auth/login");
        assert_eq!(BasePath::default().url("/"), "/");
    }
}

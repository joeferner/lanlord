//! Infrastructure configuration.
//!
//! Sources, later ones override earlier ones:
//! 1. built-in defaults (the app runs with zero configuration)
//! 2. an optional TOML file (`--config` / `NETSCAN_CONFIG`)
//! 3. environment variables prefixed with `NETSCAN_`; nested keys use `__`
//!    (e.g. `NETSCAN_AUTH__MODE=none`).
//!
//! Runtime settings (scan interval, alert rules, ...) live in the database and
//! are edited in the UI; they do not belong here.

use std::{net::SocketAddr, path::Path};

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
    /// sqlx database URL: `sqlite://path?mode=rwc` or `postgres://user:pass@host/db`.
    pub database_url: String,
    pub auth: AuthConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub mode: AuthMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// No authentication: for local development or behind an auth proxy.
    None,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8686)),
            database_url: "sqlite://netscan.db?mode=rwc".into(),
            auth: AuthConfig {
                mode: AuthMode::None,
            },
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
        figment
            .merge(Env::prefixed("NETSCAN_").split("__").ignore(&["config"]))
            .extract()
            .context("invalid configuration")
    }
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

            jail.create_file(
                "netscan.toml",
                "listen = \"127.0.0.1:9000\"\n[auth]\nmode = \"none\"\n",
            )?;
            jail.set_env("NETSCAN_DATABASE_URL", "postgres://localhost/netscan");
            let cfg = Config::load(Some(Path::new("netscan.toml"))).unwrap();
            assert_eq!(cfg.listen, "127.0.0.1:9000".parse().unwrap());
            assert_eq!(cfg.database_url, "postgres://localhost/netscan");
            Ok(())
        });
    }

    #[test]
    fn rejects_unknown_keys() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("netscan.toml", "lisen = \"127.0.0.1:9000\"\n")?;
            assert!(Config::load(Some(Path::new("netscan.toml"))).is_err());
            Ok(())
        });
    }
}

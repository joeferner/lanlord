//! Makes one call to the Deco's local API and prints the decrypted answer,
//! to see what a form returns. Uses the router settings lanlord uses
//! (`LANLORD_ROUTER__*`, or a config file in `LANLORD_CONFIG`).
//!
//! Only call forms that read: this sends whatever payload it is given.
//! Like any login, it logs out a browser on the Deco's web page.
//!
//! Usage (from the project root, with the router settings in `.env`):
//!
//! ```sh
//! set -a; . ./.env; set +a
//! cargo run --example deco_call -- 'admin/client?form=traffic_stat' \
//!     '{"operation": "list", "params": {"device_mac": "default"}}'
//! ```

use anyhow::Context;
use lanlord::{config::Config, router::deco::Deco};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(path), Some(payload)) = (args.next(), args.next()) else {
        anyhow::bail!("usage: deco_call <path, e.g. admin/client?form=client_list> <JSON payload>");
    };
    let payload: serde_json::Value =
        serde_json::from_str(&payload).context("the payload is not JSON")?;
    let file = std::env::var_os("LANLORD_CONFIG").map(std::path::PathBuf::from);
    let cfg = Config::load(file.as_deref())?;
    let deco = Deco::new(&cfg.router)?;
    let result = deco.read_raw(&path, &payload).await?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

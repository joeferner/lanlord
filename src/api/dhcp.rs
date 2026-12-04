use axum::extract::State;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState,
    error::{ApiResult, Json},
};
use crate::{
    db::{Db, DhcpServer},
    scan::{Scanner, net},
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_dhcp_servers))
}

/// DHCP servers seen
///
/// Every DHCP server seen answering clients (or chosen by one), by address,
/// with whether it is trusted. Servers not seen for the history period are
/// forgotten.
#[utoipa::path(
    get,
    path = "/dhcp/servers",
    tag = "dhcp",
    responses((status = 200, body = Vec<DhcpServer>)),
)]
async fn list_dhcp_servers(
    State(db): State<Db>,
    State(scanner): State<Scanner>,
) -> ApiResult<Json<Vec<DhcpServer>>> {
    let settings = db.settings().await?;
    let gateway = scanner
        .status()
        .interface
        .and_then(|iface| net::default_gateway(&iface));
    let mut servers = db.dhcp_servers().await?;
    for s in &mut servers {
        s.trusted =
            s.ip.parse()
                .ok()
                .and_then(|ip| settings.dhcp_server_trust(ip, gateway))
                .map(str::to_string);
    }
    Ok(Json(servers))
}

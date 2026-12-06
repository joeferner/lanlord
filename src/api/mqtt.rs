use axum::extract::State;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{AppState, error::Json};
use crate::mqtt::{Mqtt, MqttStatus};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_mqtt))
}

/// MQTT status
///
/// Whether a broker is configured (`mqtt.host` in the configuration) and
/// connected, and how many devices are published. Devices are published when
/// their `mqtt_publish` is set: `<topic_prefix>/device/<id>/state` (`online`
/// / `offline`) and `.../attributes` (JSON), plus a Home Assistant discovery
/// config when `discovery` is on.
#[utoipa::path(
    get,
    path = "/mqtt",
    tag = "system",
    responses((status = 200, body = MqttStatus)),
)]
async fn get_mqtt(State(mqtt): State<Mqtt>) -> Json<MqttStatus> {
    Json(mqtt.status())
}

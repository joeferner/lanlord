import type { MqttStatus } from "@/api/client";

/** One line on the MQTT connection: not set up, connected (and how many devices), or why not. */
export function mqttStatusText(s: MqttStatus | undefined): string {
  if (!s) return "Checking…";
  if (!s.configured) return "Not set up. Add a broker to lanlord's configuration to publish devices.";
  if (!s.connected) return `Not connected to ${s.broker}${s.error ? `: ${s.error}` : ""}`;
  const devices = `${s.published} device${s.published === 1 ? "" : "s"} published`;
  return `Connected to ${s.broker}${s.tls ? " (TLS)" : ""} · ${devices} · Home Assistant discovery ${s.discovery ? "on" : "off"}`;
}

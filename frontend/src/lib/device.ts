import type { Device } from "@/api/client";

/**
 * Whether lanlord follows the device's presence: it has a MAC that sweeps can find, or it is a Z-Wave node.
 * Others (added by hand, e.g. an unmanaged switch) are never online or offline.
 */
export const isTracked = (d: Device) => d.macs.length > 0 || d.zwave != null;

/** Z-Wave JS's status of a node, for people. */
export const zwaveStatusLabels: Record<NonNullable<Device["zwave"]>["status"], string> = {
  alive: "Alive",
  dead: "Dead",
  asleep: "Asleep",
  awake: "Awake",
  unknown: "Unknown",
};

/** How a Z-Wave node is powered and listens, e.g. "Mains (always listening)". */
export function zwavePower(z: NonNullable<Device["zwave"]>): string {
  if (z.is_controller) return "Controller";
  if (z.listening) return "Mains (always listening)";
  if (z.frequent_listening) return `Wakes every ${z.frequent_listening === "yes" ? "second or so" : z.frequent_listening}`;
  return "Battery (sleeps)";
}

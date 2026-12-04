import type { Device, DeviceEvent } from "./api/client";

export type PresenceState = "online" | "offline" | "unseen";
export type Segment = { state: PresenceState; start: number; end: number };

/**
 * Splits `[start, end]` into online/offline stretches from a device's events.
 * "unseen" is before the scanner first saw the device.
 *
 * Offline events are stamped with the last sighting, so an offline stretch
 * starts when the device actually left.
 */
export function presenceSegments(device: Device, events: DeviceEvent[], start: number, end: number): Segment[] {
  const firstSeen = device.first_seen ? new Date(device.first_seen).getTime() : null;
  if (firstSeen === null) return [{ state: "unseen", start, end }];

  const changes = events
    .filter((e) => e.kind === "new" || e.kind === "online" || e.kind === "offline")
    .map((e) => ({ kind: e.kind, at: new Date(e.at).getTime(), id: e.id }))
    .filter((e) => e.at <= end)
    .sort((a, b) => a.at - b.at || a.id - b.id);

  // The state at `start` follows from the first change after it.
  let state: PresenceState;
  const first = changes.find((c) => c.at >= start);
  if (firstSeen > start) state = "unseen";
  else if (!first) state = device.online ? "online" : "offline";
  else state = first.kind === "offline" ? "online" : first.kind === "online" ? "offline" : "unseen";

  const segments: Segment[] = [];
  let cursor = start;
  const push = (to: number) => {
    if (to <= cursor) return;
    const last = segments.at(-1);
    if (last && last.state === state) last.end = to;
    else segments.push({ state, start: cursor, end: to });
    cursor = to;
  };

  for (const c of changes) {
    if (c.at < start) continue;
    push(c.at);
    state = c.kind === "offline" ? "offline" : "online";
  }
  // A device seen without a "new"/"online" event in the window (e.g. its
  // history was pruned) is shown from its first sighting.
  if (state === "unseen" && firstSeen <= end) {
    push(Math.max(firstSeen, cursor));
    state = device.online ? "online" : "offline";
  }
  push(end);
  return segments;
}

/** Share of the observed (not "unseen") time the device was online, 0–1. */
export function uptime(segments: Segment[]): number | null {
  let online = 0;
  let observed = 0;
  for (const s of segments) {
    if (s.state === "unseen") continue;
    observed += s.end - s.start;
    if (s.state === "online") online += s.end - s.start;
  }
  return observed > 0 ? online / observed : null;
}

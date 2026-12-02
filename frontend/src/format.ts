import type { Device } from "./api/client";

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
const units: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 24 * 3600],
  ["month", 30 * 24 * 3600],
  ["day", 24 * 3600],
  ["hour", 3600],
  ["minute", 60],
];

/** "5 minutes ago", "yesterday", ... */
export function timeAgo(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const seconds = (new Date(iso).getTime() - now) / 1000;
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return rtf.format(Math.round(seconds / size), unit);
  }
  return "just now";
}

export function fullDate(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleString() : "";
}

/** Sort key for IPv4 addresses so that .10 sorts after .9. */
export function ipSortKey(ip: string | null | undefined): number {
  if (!ip) return Number.MAX_SAFE_INTEGER;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return Number.MAX_SAFE_INTEGER - 1;
  return parts.reduce((acc, p) => acc * 256 + p, 0);
}

export function displayName(d: Device): string {
  return d.name ?? d.ip ?? d.macs[0] ?? `Device ${d.id}`;
}

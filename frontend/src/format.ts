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
  return d.name ?? d.ip ?? d.macs[0] ?? (d.zwave ? `Z-Wave node ${d.zwave.node_id}` : `Device ${d.id}`);
}

/** "Today", "Yesterday" or e.g. "Monday, Dec 1". */
export function dayLabel(iso: string, now = new Date()): string {
  const d = new Date(iso);
  const days = Math.round((startOfDay(now) - startOfDay(d)) / 86_400_000);
  if (days === 0) return "Today";
  if (days === 1) return "Yesterday";
  return d.toLocaleDateString(undefined, {
    weekday: "long",
    month: "short",
    day: "numeric",
    year: d.getFullYear() === now.getFullYear() ? undefined : "numeric",
  });
}

export function startOfDay(d: Date): number {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}

export function timeOfDay(iso: string): string {
  return new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

/** "2d 4h", "3h 12m", "45m", "<1m". */
export function duration(ms: number): string {
  const minutes = Math.floor(ms / 60_000);
  if (minutes < 1) return "<1m";
  const d = Math.floor(minutes / 1440);
  const h = Math.floor((minutes % 1440) / 60);
  const m = minutes % 60;
  if (d > 0) return h ? `${d}d ${h}h` : `${d}d`;
  if (h > 0) return m ? `${h}h ${m}m` : `${h}h`;
  return `${m}m`;
}

/**
 * Random/private MAC (locally administered: second hex digit 2, 6, A or E).
 * Mirrors `mac::is_locally_administered` on the server.
 */
export function isRandomMac(mac: string): boolean {
  const digit = parseInt(mac.replace(/[^0-9a-f]/gi, "")[1] ?? "0", 16);
  return (digit & 0x2) !== 0;
}

export const flappingHint =
  "Flapping: it went offline several times lately, like a phone that dozes off. Down alerts wait until it stops.";

/** What heard an offline device between sweeps (`heard_via`), for people. */
export function heardViaLabel(via: string): string {
  return via === "mdns" ? "mDNS" : via.toUpperCase();
}

/** Tooltip for an offline device heard between sweeps at `at` by `via`. */
export function asleepHint(via: string, at: string | null | undefined): string {
  return (
    `Heard via ${heardViaLabel(via)} at ${fullDate(at)}, but not answering sweeps: probably asleep and waking briefly, ` +
    "e.g. to renew its DHCP lease. It counts as online again once it is still heard a couple of minutes later, " +
    "or when a sweep finds it."
  );
}

export const randomMacHint =
  "Random/private MAC: phones and laptops change it for privacy, so this device may show up again as a new one.";

/** `nas.lan:5001/admin` for `https://nas.lan:5001/admin/`: the URL without its scheme and trailing slash. */
export function shortUrl(url: string): string {
  return url.replace(/^https?:\/\//i, "").replace(/\/$/, "");
}

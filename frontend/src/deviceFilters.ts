import type { Device, DeviceType } from "@/api/client";
import { deviceTypes } from "@/deviceTypes";
import { displayName } from "@/format";

/** The filters of the Filters dialog. `null` means "any". */
export interface DeviceFilters {
  /** Last seen more than this many days ago. */
  notSeenDays: number | null;
  /** Connected to this device (a switch, router or access point). */
  connectedTo: number | null;
  /** The vendor shown in the list: the MAC vendor, or else the reported manufacturer. */
  vendor: string | null;
  type: DeviceType | null;
  tag: string | null;
  /** Z-Wave nodes, or the other devices. */
  network: Network | null;
}

export type Network = "lan" | "zwave";

const networks: Record<Network, string> = { lan: "IP network", zwave: "Z-Wave" };

export const noFilters: DeviceFilters = { notSeenDays: null, connectedTo: null, vendor: null, type: null, tag: null, network: null };

/** URL parameters of the device list, e.g. `?not_seen=30&type=phone`. */
const keys = {
  notSeenDays: "not_seen",
  connectedTo: "connected_to",
  vendor: "vendor",
  type: "type",
  tag: "tag",
  network: "network",
} as const satisfies Record<keyof DeviceFilters, string>;

const positiveInt = (v: string | null) => {
  const n = v === null ? NaN : Number(v);
  return Number.isInteger(n) && n > 0 ? n : null;
};

export function filtersFromParams(p: URLSearchParams): DeviceFilters {
  const type = p.get(keys.type);
  const network = p.get(keys.network);
  return {
    notSeenDays: positiveInt(p.get(keys.notSeenDays)),
    connectedTo: positiveInt(p.get(keys.connectedTo)),
    vendor: p.get(keys.vendor) || null,
    type: type && type in deviceTypes ? (type as DeviceType) : null,
    tag: p.get(keys.tag) || null,
    network: network && network in networks ? (network as Network) : null,
  };
}

/** Writes `f` into a copy of `p`, leaving its other parameters as they are. */
export function filtersToParams(p: URLSearchParams, f: DeviceFilters): URLSearchParams {
  const next = new URLSearchParams(p);
  for (const [field, key] of Object.entries(keys) as [keyof DeviceFilters, string][]) {
    const v = f[field];
    if (v === null) next.delete(key);
    else next.set(key, String(v));
  }
  return next;
}

/** The same filters as the API's `GET /devices` parameters, for the CSV export. */
export function filtersToApiParams(f: DeviceFilters, into: URLSearchParams) {
  if (f.notSeenDays !== null) into.set("not_seen_days", String(f.notSeenDays));
  if (f.connectedTo !== null) into.set("connected_to_id", String(f.connectedTo));
  if (f.vendor !== null) into.set("vendor", f.vendor);
  if (f.type !== null) into.set("device_type", f.type);
  if (f.tag !== null) into.set("tag", f.tag);
  if (f.network !== null) into.set("network", f.network);
}

export const activeFilterCount = (f: DeviceFilters) => Object.values(f).filter((v) => v !== null).length;

export const vendorOf = (d: Device) => d.vendor ?? d.manufacturer ?? null;

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

const DAY_MS = 86_400_000;

/** Whether `d` passes `f`; matches the server's filters. */
export function matchesFilters(d: Device, f: DeviceFilters, now: number): boolean {
  if (f.notSeenDays !== null && !(d.last_seen && Date.parse(d.last_seen) < now - f.notSeenDays * DAY_MS)) return false;
  if (f.connectedTo !== null && d.connected_to_id !== f.connectedTo) return false;
  if (f.vendor !== null) {
    const v = vendorOf(d);
    if (!v || !same(v, f.vendor)) return false;
  }
  if (f.type !== null && d.device_type !== f.type) return false;
  if (f.tag !== null && !d.tags.some((t) => same(t, f.tag!))) return false;
  if (f.network !== null && (d.zwave != null) !== (f.network === "zwave")) return false;
  return true;
}

/** A choice in one of the dialog's drop-downs: its value, label, and how many devices have it. */
export interface FilterOption {
  value: string;
  label: string;
  count: number;
}

const byLabel = (a: FilterOption, b: FilterOption) =>
  a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: "base" });

/** Counts devices per key; the first label seen for a key wins. */
function tally(devices: Device[], key: (d: Device) => [value: string, label: string][]): FilterOption[] {
  const options = new Map<string, FilterOption>();
  for (const d of devices) {
    for (const [value, label] of key(d)) {
      const o = options.get(value.toLowerCase());
      if (o) o.count++;
      else options.set(value.toLowerCase(), { value, label, count: 1 });
    }
  }
  return [...options.values()];
}

/** The choices for each drop-down: only values some device has. */
export function filterOptions(devices: Device[]) {
  const byId = new Map(devices.map((d) => [d.id, d]));
  const typeOrder = Object.keys(deviceTypes);
  return {
    connectedTo: tally(devices, (d) => {
      if (d.connected_to_id == null) return [];
      const target = byId.get(d.connected_to_id);
      const label = target ? displayName(target) : (d.connected_to_name ?? `Device ${d.connected_to_id}`);
      return [[String(d.connected_to_id), label]];
    }).sort(byLabel),
    vendor: tally(devices, (d) => {
      const v = vendorOf(d);
      return v ? [[v, v]] : [];
    }).sort(byLabel),
    type: tally(devices, (d) => (d.device_type ? [[d.device_type, deviceTypes[d.device_type].label]] : [])).sort(
      (a, b) => typeOrder.indexOf(a.value) - typeOrder.indexOf(b.value),
    ),
    tag: tally(devices, (d) => d.tags.map((t) => [t, t])).sort(byLabel),
    network: tally(devices, (d) => {
      const n: Network = d.zwave ? "zwave" : "lan";
      return [[n, networks[n]]];
    }),
  };
}

import { useMemo, useState } from "react";
import { Link } from "react-router";
import type { Device } from "@/api/client";
import { useDevices, useScanStatus } from "@/api/hooks";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { displayName } from "@/format";
import { intToIp, ipToInt, parseAddressWithMask, prefixToMask, type Subnet } from "@/lib/ipv4";

/** Subnet calculator: network, broadcast, host range and mask of an address with a prefix or mask. Runs in the browser. */
export function SubnetsPage() {
  const scan = useScanStatus();
  const scanned = scan.data?.cidr ?? "";
  const [value, setValue] = useState(scanned);
  const [prefilled, setPrefilled] = useState(scanned);
  if (prefilled !== scanned && value === prefilled) {
    // The scanned subnet arrived (or changed) and the field still holds the old one: follow it.
    setPrefilled(scanned);
    setValue(scanned);
  }
  const parsed = useMemo(() => parseAddressWithMask(value), [value]);

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,32rem)_minmax(0,28rem)]">
      <section className="space-y-4 rounded-xl border bg-card p-4 shadow-xs sm:p-6" aria-label="Subnet calculator">
        <div className="space-y-2">
          <Label htmlFor="subnet-input">Address and prefix or mask</Label>
          <Input
            id="subnet-input"
            className="font-mono"
            placeholder="192.168.1.10/22 or 10.0.0.0 255.255.255.0"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={value.trim() !== "" && "error" in parsed}
          />
          {scanned && value !== scanned && (
            <button type="button" className="text-xs text-muted-foreground hover:underline" onClick={() => setValue(scanned)}>
              Use the scanned subnet ({scanned})
            </button>
          )}
        </div>
        {"error" in parsed ? (
          <p className={value.trim() ? "text-sm text-destructive" : "text-sm text-muted-foreground"}>{parsed.error}</p>
        ) : (
          <Results ip={parsed.ip} subnet={parsed.subnet} />
        )}
      </section>
      {"subnet" in parsed && <DevicesInside subnet={parsed.subnet} />}
    </div>
  );
}

function Results({ ip, subnet }: { ip: number; subnet: Subnet }) {
  const { network, prefix, size } = subnet;
  const broadcast = network + size - 1;
  // A /31 is a point-to-point link with two hosts and a /32 a single host (RFC 3021): no network or broadcast address.
  const pointToPoint = prefix >= 31;
  const first = pointToPoint ? network : network + 1;
  const last = pointToPoint ? broadcast : broadcast - 1;
  const hosts = pointToPoint ? size : size - 2;
  const mask = prefixToMask(prefix);
  const rows: [string, string, boolean][] = [
    ["Address", intToIp(ip), true],
    ["Network", `${intToIp(network)}/${prefix}`, true],
    ["Broadcast", pointToPoint ? "None" : intToIp(broadcast), !pointToPoint],
    ["First host", intToIp(first), true],
    ["Last host", intToIp(last), true],
    ["Hosts", hosts.toLocaleString(), false],
    ["Addresses", size.toLocaleString(), false],
    ["Mask", intToIp(mask), true],
    ["Wildcard", intToIp(2 ** 32 - 1 - mask), true],
  ];
  return (
    <dl className="grid grid-cols-[auto_1fr] items-center gap-x-6 gap-y-1 text-sm" aria-label="Results">
      {rows.map(([label, v, copy]) => (
        <div key={label} className="contents">
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="flex min-h-8 items-center gap-1 font-mono">
            {v}
            {copy && <CopyButton value={v} label={`Copy ${label.toLowerCase()}`} />}
          </dd>
        </div>
      ))}
      {size > 1 && ip >= first && ip <= last && (
        <p className="col-span-2 pt-1 text-xs text-muted-foreground">
          {intToIp(ip)} is host {(ip - first + 1).toLocaleString()} of {hosts.toLocaleString()}.
        </p>
      )}
    </dl>
  );
}

/** The tracked devices with an address inside the subnet, sorted by that address. */
function DevicesInside({ subnet }: { subnet: Subnet }) {
  const { data, isPending, error } = useDevices();
  const inside = useMemo(() => {
    const end = subnet.network + subnet.size;
    const found: { device: Device; ip: number }[] = [];
    for (const device of data ?? []) {
      if (device.ignored) continue;
      const ips = device.ips.length > 0 ? device.ips : device.ip ? [device.ip] : [];
      const hit = ips.map(ipToInt).find((n): n is number => n !== null && n >= subnet.network && n < end);
      if (hit !== undefined) found.push({ device, ip: hit });
    }
    return found.sort((a, b) => a.ip - b.ip);
  }, [data, subnet]);

  return (
    <section className="rounded-xl border bg-card p-4 shadow-xs sm:p-6" aria-label="Devices in this subnet">
      <h2 className="text-sm font-medium">
        Devices in this subnet{!isPending && !error && <span className="text-muted-foreground"> · {inside.length}</span>}
      </h2>
      {isPending ? (
        <p className="mt-2 text-sm text-muted-foreground">Loading devices…</p>
      ) : error ? (
        <p className="mt-2 text-sm text-destructive">Could not load devices: {error.message}</p>
      ) : inside.length === 0 ? (
        <p className="mt-2 text-sm text-muted-foreground">No tracked device has an address in this range.</p>
      ) : (
        <ul className="mt-3 max-h-[32rem] divide-y overflow-y-auto text-sm">
          {inside.map(({ device, ip }) => (
            <li key={device.id} className="flex items-center gap-3 py-1.5">
              <span className="w-32 shrink-0 font-mono">{intToIp(ip)}</span>
              <Link to={`/devices/${device.id}`} className="flex min-w-0 items-center gap-1.5 hover:underline">
                <DeviceTypeIcon type={device.device_type} />
                <span className="truncate">{device.name ?? device.macs[0] ?? displayName(device)}</span>
              </Link>
              <span className={device.online ? "ml-auto text-xs text-emerald-600 dark:text-emerald-400" : "ml-auto text-xs text-muted-foreground"}>
                {device.online ? "Online" : "Offline"}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

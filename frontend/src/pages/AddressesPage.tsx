import { useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router";
import type { AddressEntry, AddressMap } from "@/api/client";
import { handled, useAddresses, useCanEdit, useUpdateSettings } from "@/api/hooks";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { fullDate, timeAgo } from "@/format";
import { useNow } from "@/hooks/useNow";
import { intToIp, ipToInt, isNetworkOrBroadcast, parseCidr, parseRange, type Range, type Subnet } from "@/lib/ipv4";
import { cn } from "@/lib/utils";

/** A device seen at an address within this many days still counts as using it. */
const RECENT_DAYS = 7;
/** Subnets with more /24 blocks than this show only the blocks with something in them. */
const MAX_FULL_BLOCKS = 4;

type State = "online" | "recent" | "reserved" | "stale" | "gateway" | "ignored" | "pool" | "free" | "network";

const states: Record<State, { label: string; cell: string; legend?: string }> = {
  online: { label: "In use", cell: "bg-emerald-500 text-white dark:bg-emerald-600" },
  recent: { label: `Seen in the last ${RECENT_DAYS} days`, cell: "bg-amber-400 text-amber-950" },
  reserved: { label: "Reserved or fixed", cell: "bg-sky-500 text-white dark:bg-sky-600" },
  stale: {
    label: `Not seen for over ${RECENT_DAYS} days`,
    cell: "bg-slate-300 text-slate-700 dark:bg-slate-600 dark:text-slate-100",
  },
  gateway: { label: "Gateway", cell: "bg-violet-500 text-white dark:bg-violet-600" },
  ignored: { label: "Ignored", cell: "bg-muted text-muted-foreground/60 line-through" },
  pool: { label: "Free, in the DHCP pool", cell: "border border-dashed border-sky-500/70 bg-card text-muted-foreground" },
  free: { label: "Free", cell: "border bg-card text-muted-foreground hover:bg-muted" },
  network: { label: "Network or broadcast address", cell: "text-muted-foreground/40" },
};

const legendOrder: State[] = ["online", "recent", "stale", "reserved", "gateway", "free", "pool", "ignored"];

interface Cell {
  n: number;
  ip: string;
  state: State;
  entry?: AddressEntry;
  inPool: boolean;
  /** Reserved on the router or marked as fixed, whatever its presence. */
  fixed: boolean;
}

function classify(n: number, subnet: Subnet, map: AddressMap, entry: AddressEntry | undefined, pools: Range[], now: number): Cell {
  const ip = intToIp(n);
  const inPool = pools.some((p) => n >= p.start && n <= p.end);
  const fixed = !!entry?.reservation || !!entry?.device?.static_ip;
  const cell = { n, ip, entry, inPool, fixed };
  if (isNetworkOrBroadcast(subnet, n)) return { ...cell, state: "network" };
  if (ip === map.gateway) return { ...cell, state: "gateway" };
  if (entry?.ignored) return { ...cell, state: "ignored" };
  const d = entry?.device;
  if (d?.online) return { ...cell, state: "online" };
  const seen = entry?.last_seen ? new Date(entry.last_seen).getTime() : null;
  const recent = seen !== null && now - seen < RECENT_DAYS * 86_400_000;
  if (d && recent) return { ...cell, state: "recent" };
  if (fixed) return { ...cell, state: "reserved" };
  if (d) return { ...cell, state: "stale" };
  return { ...cell, state: inPool ? "pool" : "free" };
}

export function AddressesPage() {
  const { data, isPending, error } = useAddresses();
  if (isPending) return <p className="py-8 text-center text-sm text-muted-foreground">Loading addresses…</p>;
  if (error) {
    return <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive">Could not load addresses: {error.message}</p>;
  }
  const subnet = data.cidr ? parseCidr(data.cidr) : null;
  if (!subnet) {
    return (
      <div className="rounded-xl border bg-card p-6 text-center text-sm text-muted-foreground shadow-xs">
        The address map appears after the first scan, once lanlord knows which subnet it is on.
      </div>
    );
  }
  return <AddressMapView map={data} subnet={subnet} />;
}

function AddressMapView({ map, subnet }: { map: AddressMap; subnet: Subnet }) {
  const now = useNow();
  const [selected, setSelected] = useState<string | null>(null);
  const pools = useMemo(() => map.dhcp_pools.map(parseRange).filter((r): r is Range => r !== null), [map.dhcp_pools]);

  const { blocks, hiddenBlocks, outside, counts, fixed, cells } = useMemo(() => {
    const byIp = new Map(map.addresses.map((e) => [e.ip, e]));
    const outside = map.addresses.filter((e) => {
      const n = ipToInt(e.ip);
      return n === null || n < subnet.network || n >= subnet.network + subnet.size;
    });
    const counts: Partial<Record<State, number>> = {};
    const cells = new Map<string, Cell>();
    const blocks: { start: number; cells: Cell[] }[] = [];
    let hiddenBlocks = 0;
    let fixed = 0;
    const blockSize = Math.min(256, subnet.size);
    const sparse = subnet.size / blockSize > MAX_FULL_BLOCKS;
    for (let start = subnet.network; start < subnet.network + subnet.size; start += blockSize) {
      const end = start + blockSize - 1;
      const busy =
        map.addresses.some((e) => {
          const n = ipToInt(e.ip);
          return n !== null && n >= start && n <= end;
        }) || pools.some((p) => p.start <= end && p.end >= start);
      if (sparse && !busy) {
        hiddenBlocks++;
        // Hidden blocks are all free, apart from their network and broadcast addresses.
        for (let n = start; n <= end; n++) {
          if (!isNetworkOrBroadcast(subnet, n)) counts.free = (counts.free ?? 0) + 1;
        }
        continue;
      }
      const block: Cell[] = [];
      for (let n = start; n <= end; n++) {
        const cell = classify(n, subnet, map, byIp.get(intToIp(n)), pools, now);
        counts[cell.state] = (counts[cell.state] ?? 0) + 1;
        if (cell.fixed) fixed++;
        cells.set(cell.ip, cell);
        block.push(cell);
      }
      blocks.push({ start, cells: block });
    }
    return { blocks, hiddenBlocks, outside, counts, fixed, cells };
  }, [map, subnet, pools, now]);

  const current = selected ? cells.get(selected) : undefined;

  return (
    <div className="space-y-4">
      {/* Phones: suggestion, map, details. Wider: the map on the left, the rest beside it. */}
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,44rem)_20rem] lg:grid-rows-[auto_1fr]">
        <div className="lg:col-start-2 lg:row-start-1">
          <Suggestion map={map} onSelect={setSelected} />
        </div>
        <section
          className="space-y-4 rounded-xl border bg-card p-4 shadow-xs sm:p-6 lg:col-start-1 lg:row-span-2 lg:row-start-1"
          aria-label="Address map"
        >
          <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 text-sm">
            <span>
              <span className="text-muted-foreground">Subnet </span>
              <span className="font-mono font-medium">{map.cidr}</span>
            </span>
            {map.gateway && (
              <span>
                <span className="text-muted-foreground">Gateway </span>
                <span className="font-mono">{map.gateway}</span>
              </span>
            )}
            <span className="text-muted-foreground">
              {counts.online ?? 0} in use · {(counts.recent ?? 0) + (counts.stale ?? 0)} offline · {fixed} reserved or fixed
              · {(counts.free ?? 0) + (counts.pool ?? 0)} free
            </span>
          </div>
          <Legend />
          {blocks.map((b) => (
            <Block key={b.start} cells={b.cells} selected={selected} onSelect={setSelected} />
          ))}
          {hiddenBlocks > 0 && (
            <p className="text-xs text-muted-foreground">
              {hiddenBlocks} more /24 {hiddenBlocks === 1 ? "block" : "blocks"} with nothing in them {hiddenBlocks === 1 ? "is" : "are"}{" "}
              not shown.
            </p>
          )}
        </section>
        <aside className="space-y-4 lg:col-start-2 lg:row-start-2">
          <section className="rounded-xl border bg-card p-4 shadow-xs" aria-label="Selected address">
            {current ? (
              <CellDetails cell={current} now={now} />
            ) : (
              <p className="text-sm text-muted-foreground">Select an address to see who has it.</p>
            )}
          </section>
          <PoolEditor pools={map.dhcp_pools} />
        </aside>
      </div>
      {outside.length > 0 && <OutsideList entries={outside} now={now} />}
    </div>
  );
}

function Legend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-muted-foreground">
      {legendOrder.map((s) => (
        <li key={s} className="flex items-center gap-1.5">
          <span className={cn("inline-block size-3 rounded-sm", states[s].cell)} aria-hidden />
          {states[s].label}
        </li>
      ))}
      <li className="flex items-center gap-1.5">
        <span className="inline-block size-3 rounded-sm bg-emerald-500 ring-2 ring-sky-500 ring-inset" aria-hidden />
        Ring: reserved or fixed
      </li>
    </ul>
  );
}

function Block({ cells, selected, onSelect }: { cells: Cell[]; selected: string | null; onSelect: (ip: string) => void }) {
  const first = cells[0]!;
  const last = cells[cells.length - 1]!;
  return (
    <div>
      <h2 className="mb-1.5 font-mono text-xs text-muted-foreground">
        {first.ip} – {last.ip}
      </h2>
      <div className="grid grid-cols-16 gap-0.5 sm:gap-1">
        {cells.map((c) => (
          <button
            key={c.n}
            type="button"
            disabled={c.state === "network"}
            onClick={() => onSelect(c.ip)}
            title={cellTitle(c)}
            aria-label={cellTitle(c)}
            aria-pressed={selected === c.ip}
            className={cn(
              "flex aspect-square items-center justify-center rounded-sm text-[9px] tabular-nums transition-colors sm:text-[11px]",
              states[c.state].cell,
              c.fixed && c.state !== "reserved" && "ring-2 ring-sky-500 ring-inset",
              selected === c.ip && "outline-2 outline-offset-1 outline-foreground",
            )}
          >
            {c.n % 256}
          </button>
        ))}
      </div>
    </div>
  );
}

function cellTitle(c: Cell): string {
  const who = c.entry?.device ? deviceLabel(c.entry.device) : c.entry?.reservation ? `reserved for ${reservationLabel(c.entry.reservation)}` : null;
  return [c.ip, states[c.state].label, who].filter(Boolean).join(" · ");
}

function deviceLabel(d: NonNullable<AddressEntry["device"]>): string {
  return d.name ?? d.mac ?? `Device ${d.id}`;
}

function reservationLabel(r: NonNullable<AddressEntry["reservation"]>): string {
  return r.device_name ?? r.mac;
}

function Suggestion({ map, onSelect }: { map: AddressMap; onSelect: (ip: string) => void }) {
  return (
    <section className="rounded-xl border bg-card p-4 shadow-xs" aria-label="Suggested address">
      <h2 className="text-sm font-medium">Free address for a new device</h2>
      {map.suggested ? (
        <div className="mt-2 flex items-center gap-1">
          <button type="button" className="font-mono text-lg font-semibold hover:underline" onClick={() => onSelect(map.suggested!)}>
            {map.suggested}
          </button>
          <CopyButton value={map.suggested} label="Copy address" />
        </div>
      ) : (
        <p className="mt-2 text-sm text-muted-foreground">No address is free outside the DHCP pool.</p>
      )}
      <p className="mt-2 text-xs text-muted-foreground">
        The first address no device has been seen at, that is not reserved{map.dhcp_pools.length > 0 ? " and lies outside the DHCP pool" : ""}.
        {map.dhcp_pools.length === 0 && " Set the DHCP pool below so it is not one the router hands out."}
      </p>
    </section>
  );
}

function CellDetails({ cell, now }: { cell: Cell; now: number }) {
  const { entry } = cell;
  const d = entry?.device;
  const r = entry?.reservation;
  return (
    <div className="space-y-2 text-sm">
      <div className="flex items-center gap-1">
        <span className="font-mono text-base font-semibold">{cell.ip}</span>
        <CopyButton value={cell.ip} label="Copy address" />
        <span className={cn("ml-auto inline-block size-3 rounded-sm", states[cell.state].cell)} aria-hidden />
      </div>
      <p className="text-muted-foreground">{states[cell.state].label}</p>
      {d && (
        <div className="space-y-0.5">
          <Link to={`/devices/${d.id}`} className="flex items-center gap-1.5 font-medium hover:underline">
            <DeviceTypeIcon type={d.device_type} />
            {deviceLabel(d)}
          </Link>
          <p className="text-xs text-muted-foreground">
            {d.online ? "Online now" : entry?.last_seen ? <span title={fullDate(entry.last_seen)}>Last seen here {timeAgo(entry.last_seen, now)}</span> : "Entered by hand"}
            {d.static_ip && " · fixed address"}
          </p>
        </div>
      )}
      {r && (
        <p className="text-xs text-muted-foreground">
          Reserved on the router for{" "}
          {r.device_id ? (
            <Link to={`/devices/${r.device_id}`} className="text-foreground hover:underline">
              {reservationLabel(r)}
            </Link>
          ) : (
            <span className="font-mono">{r.mac}</span>
          )}
          {d && r.device_id !== d.id && " (held by another device)"}
        </p>
      )}
      {cell.inPool && <p className="text-xs text-muted-foreground">Inside the DHCP pool: the router can hand it out.</p>}
      {!entry && !cell.inPool && cell.state === "free" && (
        <p className="text-xs text-muted-foreground">No device has been seen here and it is not reserved.</p>
      )}
    </div>
  );
}

function PoolEditor({ pools }: { pools: string[] }) {
  const canEdit = useCanEdit();
  const update = useUpdateSettings();
  const saved = pools.join(", ");
  const [value, setValue] = useState(saved);
  const [prev, setPrev] = useState(saved);
  if (prev !== saved) {
    // Saved elsewhere (or just now): show what the server stored.
    setPrev(saved);
    setValue(saved);
  }
  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    await update.mutateAsync({ dhcp_pools: value.replace(/\s*-\s*/g, "-").split(/[\s,]+/).filter(Boolean) });
  });

  if (!canEdit) {
    return (
      <section className="rounded-xl border bg-card p-4 text-sm shadow-xs" aria-label="DHCP pool">
        <h2 className="font-medium">DHCP pool</h2>
        <p className="mt-1 font-mono text-xs text-muted-foreground">{saved || "Not set"}</p>
      </section>
    );
  }
  return (
    <form onSubmit={submit} className="space-y-2 rounded-xl border bg-card p-4 shadow-xs" aria-label="DHCP pool">
      <Label htmlFor="dhcp-pools">DHCP pool</Label>
      <div className="flex gap-2">
        <Input
          id="dhcp-pools"
          className="font-mono text-sm"
          placeholder="192.168.1.100-192.168.1.199"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <Button type="submit" variant="outline" disabled={update.isPending || value === saved}>
          Save
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        The range your router hands addresses out from, as set on the router. A range, a subnet such as 192.168.1.128/25, or
        several separated by commas.
      </p>
      {update.error && <p className="text-xs text-destructive">{update.error.message}</p>}
    </form>
  );
}

function OutsideList({ entries, now }: { entries: AddressEntry[]; now: number }) {
  return (
    <section className="rounded-xl border bg-card p-4 shadow-xs sm:p-6" aria-label="Outside the subnet">
      <h2 className="text-sm font-medium">Outside the scanned subnet</h2>
      <p className="mt-1 text-xs text-muted-foreground">Addresses entered by hand, or held since lanlord scanned another subnet.</p>
      <ul className="mt-3 divide-y text-sm">
        {entries.map((e) => (
          <li key={e.ip} className="flex items-center gap-3 py-1.5">
            <span className="w-32 shrink-0 font-mono">{e.ip}</span>
            {e.device ? (
              <Link to={`/devices/${e.device.id}`} className="flex min-w-0 items-center gap-1.5 hover:underline">
                <DeviceTypeIcon type={e.device.device_type} />
                <span className="truncate">{deviceLabel(e.device)}</span>
              </Link>
            ) : e.reservation ? (
              <span className="text-muted-foreground">Reserved for {reservationLabel(e.reservation)}</span>
            ) : (
              <span className="text-muted-foreground">Ignored</span>
            )}
            {e.last_seen && <span className="ml-auto shrink-0 text-xs text-muted-foreground">{timeAgo(e.last_seen, now)}</span>}
          </li>
        ))}
      </ul>
    </section>
  );
}

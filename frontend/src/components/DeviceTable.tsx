import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useWindowVirtualizer } from "@tanstack/react-virtual";
import { Activity, ArrowDown, ArrowUp, CircleHelp, CornerDownRight, EthernetPort, Eye, Merge, Pin, Shuffle, Wifi } from "lucide-react";
import type { Device } from "@/api/client";
import { displayName, flappingHint, fullDate, ipSortKey, randomMacHint, timeAgo } from "@/format";
import { cn } from "@/lib/utils";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { useNow } from "@/hooks/useNow";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

type SortKey = "status" | "name" | "ip" | "where" | "last_seen";

/** Missing values sort last. */
const last = "￿";

const sorters: Record<SortKey, (a: Device, b: Device) => number> = {
  // Online, then offline, then devices without a MAC (never either).
  status: (a, b) => statusRank(a) - statusRank(b),
  name: (a, b) => displayName(a).localeCompare(displayName(b), undefined, { sensitivity: "base" }),
  ip: (a, b) => ipSortKey(a.ip) - ipSortKey(b.ip),
  where: (a, b) =>
    (a.location_name ?? last).localeCompare(b.location_name ?? last, undefined, { sensitivity: "base" }) ||
    (a.connected_to_name ?? last).localeCompare(b.connected_to_name ?? last, undefined, { sensitivity: "base" }) ||
    (a.connected_port ?? last).localeCompare(b.connected_port ?? last, undefined, { numeric: true }),
  // Newest first.
  last_seen: (a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""),
};

/** An unknown device counts as new for this long after it was first seen (or added by hand). */
const NEW_FOR_MS = 24 * 3600 * 1000;

/**
 * Whether the user has not marked the device as known: "New" while it is recent, then a quieter
 * question mark, so a device that has been around for days does not keep claiming to be new.
 */
function UnknownMarker({ d, now }: { d: Device; now: number }) {
  if (d.known) return null;
  const since = d.first_seen ?? d.created_at;
  if (now - new Date(since).getTime() < NEW_FOR_MS) {
    return (
      <Badge
        variant="secondary"
        className="bg-amber-100 text-amber-800 dark:bg-amber-400/15 dark:text-amber-300"
        title={`First seen ${timeAgo(since, now)}; not marked as known`}
      >
        New
      </Badge>
    );
  }
  return (
    <CircleHelp className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" aria-label="Not marked as known">
      <title>Not marked as known</title>
    </CircleHelp>
  );
}

function statusRank(d: Device): number {
  if (d.macs.length === 0) return 2;
  return d.online ? 0 : 1;
}

/** Each cell is two lines: the main value, and a smaller muted one under it. */
function TwoLines({ top, bottom }: { top: ReactNode; bottom: ReactNode }) {
  return (
    <div className="min-w-0 space-y-0.5">
      <div className="flex h-5 min-w-0 items-center gap-1.5">{top}</div>
      <div className="flex h-4 min-w-0 items-center gap-1 text-xs text-muted-foreground">{bottom}</div>
    </div>
  );
}

/**
 * "Closet switch · port 3", or "Deco Office · Wi-Fi" for a link the router set. A link set by hand
 * without a port could be either, so it gets a plain arrow.
 */
function ConnectedTo({ d }: { d: Device }) {
  if (d.connected_to_id == null) return <span>—</span>;
  const wifi = d.connected_source === "router";
  const [Icon, label] = wifi ? [Wifi, "Wi-Fi"] : d.connected_port ? [EthernetPort, "Wired"] : [CornerDownRight, "Connected to"];
  const detail = wifi ? "Wi-Fi" : d.connected_port ? `port ${d.connected_port}` : null;
  return (
    <>
      <Icon className="size-3 shrink-0" aria-label={label} />
      <span className="truncate text-foreground/80">{d.connected_to_name ?? `Device ${d.connected_to_id}`}</span>
      {detail && <span className="shrink-0">· {detail}</span>}
    </>
  );
}

/**
 * Above this many rows only those near the viewport are rendered: thousands of rows take seconds to render. Below it
 * every row is, so that find-in-page works on a home network.
 */
const VIRTUALIZE_ABOVE = 300;
/** A row's usual height (two lines of text), until it is measured. */
const ROW_ESTIMATE = 57;

export function DeviceTable({
  devices,
  selectedId,
  onSelect,
  suggested,
}: {
  devices: Device[];
  /** Devices with a merge suggestion: maybe another device under a new MAC. */
  suggested?: ReadonlySet<number>;
  selectedId: number | null;
  onSelect: (d: Device) => void;
}) {
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "ip", desc: false });
  // Ticks so "New" turns into the question mark without a reload.
  const now = useNow();

  const rows = useMemo(() => {
    const sorted = [...devices].sort((a, b) => sorters[sort.key](a, b) || sorters.ip(a, b));
    return sort.desc ? sorted.reverse() : sorted;
  }, [devices, sort]);

  // The page scrolls, not the table: the virtualizer needs where the rows start on the page.
  const body = useRef<HTMLTableSectionElement>(null);
  const [scrollMargin, setScrollMargin] = useState(0);
  useLayoutEffect(() => {
    const el = body.current;
    if (!el) return;
    const update = () => setScrollMargin(el.getBoundingClientRect().top + window.scrollY);
    update();
    // Banners above the table come and go.
    const observer = new ResizeObserver(update);
    observer.observe(document.body);
    return () => observer.disconnect();
  }, []);
  const virtual = rows.length > VIRTUALIZE_ABOVE;
  const virtualizer = useWindowVirtualizer({
    count: rows.length,
    estimateSize: () => ROW_ESTIMATE,
    overscan: 15,
    scrollMargin,
    enabled: virtual,
  });
  const items = virtual ? virtualizer.getVirtualItems() : null;
  const first = items?.[0];
  const last = items?.[items.length - 1];
  const padTop = first ? first.start - scrollMargin : 0;
  const padBottom = last ? virtualizer.getTotalSize() - (last.end - scrollMargin) : 0;
  const shown = items ? items.map((i) => ({ d: rows[i.index], index: i.index })) : rows.map((d, index) => ({ d, index }));

  const header = (key: SortKey, label: string, className = "") => (
    <TableHead
      className={className}
      aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : undefined}
    >
      <button
        type="button"
        className="inline-flex items-center gap-1 rounded-sm hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
        onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : false }))}
      >
        {label || <span className="sr-only">Status</span>}
        {sort.key === key && (sort.desc ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
      </button>
    </TableHead>
  );

  return (
    <div className="rounded-xl border bg-card shadow-xs">
      <Table>
        <TableHeader>
          <TableRow className="text-xs hover:bg-transparent">
            {header("status", "", "w-10 pl-4")}
            {header("name", "Device")}
            {header("ip", "Address")}
            {header("where", "Where")}
            <TableHead>Tags</TableHead>
            {header("last_seen", "Seen", "pr-4")}
          </TableRow>
        </TableHeader>
        <TableBody ref={body}>
          {padTop > 0 && <Spacer height={padTop} />}
          {shown.map(({ d, index }) => {
            const vendor = d.vendor ?? d.manufacturer;
            const subtitle = [vendor ?? (d.random_mac ? "Random MAC" : null), d.model, d.comments].filter(Boolean).join(" · ");
            return (
              <TableRow
                key={d.id}
                data-index={index}
                ref={virtual ? virtualizer.measureElement : undefined}
                tabIndex={0}
                aria-selected={selectedId === d.id}
                onClick={() => onSelect(d)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(d);
                  }
                }}
                className={cn(
                  "group cursor-pointer focus-visible:bg-muted/50 focus-visible:outline-none",
                  selectedId === d.id && "bg-primary/5 hover:bg-primary/10",
                )}
              >
                <TableCell className="pl-4">
                  {d.macs.length === 0 ? (
                    // Added by hand without a MAC (e.g. an unmanaged switch): never online or offline.
                    <span title="No MAC address: never seen on the network" className="text-muted-foreground">
                      —
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5">
                      <span
                        title={d.online ? "Online" : "Offline"}
                        className={cn(
                          "block size-2.5 rounded-full",
                          d.online ? "bg-emerald-500 shadow-[0_0_0_3px] shadow-emerald-500/20" : "bg-muted-foreground/30",
                        )}
                      />
                      <span className="sr-only">{d.online ? "Online" : "Offline"}</span>
                      {d.flapping && (
                        <Activity className="size-3 text-amber-600 dark:text-amber-400" aria-label="Flapping">
                          <title>{flappingHint}</title>
                        </Activity>
                      )}
                    </span>
                  )}
                </TableCell>

                <TableCell>
                  <div className="flex items-center gap-2.5">
                    <DeviceTypeIcon type={d.device_type} />
                    <TwoLines
                      top={
                        <>
                          <span className={d.name ? "truncate font-medium" : "text-muted-foreground italic"}>{d.name ?? "Unnamed"}</span>
                          {d.watched && <Eye className="size-3.5 shrink-0 text-primary" aria-label="Watched" />}
                          <UnknownMarker d={d} now={now} />
                          {suggested?.has(d.id) && (
                            <Merge className="size-3.5 shrink-0 text-sky-600 dark:text-sky-400" aria-label="Maybe another device">
                              <title>Maybe another device under a new private MAC: see its page</title>
                            </Merge>
                          )}
                        </>
                      }
                      bottom={
                        <span className="max-w-72 truncate" title={subtitle || undefined}>
                          {subtitle || "—"}
                        </span>
                      }
                    />
                  </div>
                </TableCell>

                <TableCell>
                  <TwoLines
                    top={
                      <span className="inline-flex items-center gap-1 font-mono text-xs">
                        {d.ip ?? <span className="text-muted-foreground">—</span>}
                        {d.ips.length > 1 && (
                          <span
                            className="text-muted-foreground"
                            title={d.ips.filter((ip) => ip !== d.ip).join(", ")}
                            aria-label={`Also ${d.ips.filter((ip) => ip !== d.ip).join(", ")}`}
                          >
                            +{d.ips.length - 1}
                          </span>
                        )}
                        {d.static_ip && <Pin className="size-3 text-muted-foreground" aria-label="Static IP" />}
                        {d.ip && <CopyButton value={d.ip} label="Copy IP address" className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100" />}
                      </span>
                    }
                    bottom={
                      d.macs[0] ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[11px]">
                          {d.macs[0]}
                          {d.macs.length > 1 && <span className="font-sans">+{d.macs.length - 1}</span>}
                          {d.random_mac && (
                            <Shuffle className="size-3 text-amber-600 dark:text-amber-400" aria-label="Random MAC">
                              <title>{randomMacHint}</title>
                            </Shuffle>
                          )}
                          <CopyButton value={d.macs[0]} label="Copy MAC address" className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100" />
                        </span>
                      ) : (
                        <span>No MAC · added by hand</span>
                      )
                    }
                  />
                </TableCell>

                <TableCell className="max-w-72">
                  <TwoLines
                    top={d.location_name ?? <span className="text-muted-foreground">No location</span>}
                    bottom={<ConnectedTo d={d} />}
                  />
                </TableCell>

                <TableCell>
                  <div className="flex max-w-56 flex-wrap gap-1">
                    {d.tags.map((t) => (
                      <Badge key={t} variant="secondary">
                        {t}
                      </Badge>
                    ))}
                  </div>
                </TableCell>

                <TableCell className="pr-4">
                  <TwoLines
                    top={
                      <span className={d.online ? undefined : "text-muted-foreground"} title={fullDate(d.last_seen)}>
                        {d.last_seen ? timeAgo(d.last_seen) : "—"}
                      </span>
                    }
                    bottom={
                      d.first_seen ? (
                        <span title={fullDate(d.first_seen)}>first {timeAgo(d.first_seen)}</span>
                      ) : (
                        <span title={fullDate(d.created_at)}>added {timeAgo(d.created_at)}</span>
                      )
                    }
                  />
                </TableCell>
              </TableRow>
            );
          })}
          {padBottom > 0 && <Spacer height={padBottom} />}
        </TableBody>
      </Table>
    </div>
  );
}

/** Stands in for the rows above or below the rendered ones. */
function Spacer({ height }: { height: number }) {
  return (
    <tr aria-hidden="true" style={{ height }}>
      <td colSpan={6} className="p-0" />
    </tr>
  );
}

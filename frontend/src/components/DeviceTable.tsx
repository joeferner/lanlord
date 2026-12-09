import { useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode, type RefObject } from "react";
import { useWindowVirtualizer } from "@tanstack/react-virtual";
import { Activity, ArrowDown, ArrowUp, CircleHelp, CornerDownRight, EthernetPort, Eye, Merge, Pin, Shuffle, Wifi } from "lucide-react";
import type { Device } from "@/api/client";
import { displayName, flappingHint, fullDate, ipSortKey, randomMacHint, timeAgo } from "@/format";
import { cn } from "@/lib/utils";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { WebUiLink } from "@/components/WebUiLink";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import { useNow } from "@/hooks/useNow";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { isTracked } from "@/lib/device";

type SortKey = "status" | "name" | "ip" | "where" | "last_seen";

/** The compact list's sort menu. */
const sortLabels: Record<SortKey, string> = {
  ip: "Address",
  name: "Name",
  status: "Status",
  where: "Location",
  last_seen: "Last seen",
};

/** Below this width the table becomes a list of two-line entries. */
const COMPACT_QUERY = "(max-width: 899px)";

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
  if (!isTracked(d)) return 2;
  return d.online ? 0 : 1;
}

/** Online/offline dot, and the flapping mark; a dash for a device without a MAC or Z-Wave node. */
function StatusDot({ d }: { d: Device }) {
  if (!isTracked(d)) {
    // Added by hand without a MAC (e.g. an unmanaged switch): never online or offline.
    return (
      <span title="No MAC address: never seen on the network" className="text-muted-foreground">
        —
      </span>
    );
  }
  return (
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
  );
}

/** The name and its marks: watched, not known, maybe another device. */
function NameWithMarkers({ d, now, suggested }: { d: Device; now: number; suggested: boolean }) {
  return (
    <>
      <span className={d.name ? "truncate font-medium" : "text-muted-foreground italic"}>{d.name ?? "Unnamed"}</span>
      {d.watched && <Eye className="size-3.5 shrink-0 text-primary" aria-label="Watched" />}
      <UnknownMarker d={d} now={now} />
      {d.web_url && <WebUiLink url={d.web_url} className="-my-1 shrink-0" />}
      {suggested && (
        <Merge className="size-3.5 shrink-0 text-sky-600 dark:text-sky-400" aria-label="Maybe another device">
          <title>Maybe another device under a new private MAC: see its page</title>
        </Merge>
      )}
    </>
  );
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
  selection = null,
  onSelectionChange,
}: {
  devices: Device[];
  /** Devices with a merge suggestion: maybe another device under a new MAC. */
  suggested?: ReadonlySet<number>;
  selectedId: number | null;
  onSelect: (d: Device) => void;
  /**
   * The ticked devices while selecting several, or `null` when not: then
   * there are no checkboxes and a click opens the device.
   */
  selection?: ReadonlySet<number> | null;
  /**
   * Called with the new ticked set. Without it devices cannot be selected.
   * Ctrl/Cmd- or Shift-click calls it while `selection` is `null`, to start selecting.
   */
  onSelectionChange?: (ids: Set<number>) => void;
}) {
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "ip", desc: false });
  // Ticks so "New" turns into the question mark without a reload.
  const now = useNow();

  const rows = useMemo(() => {
    const sorted = [...devices].sort((a, b) => sorters[sort.key](a, b) || sorters.ip(a, b));
    return sort.desc ? sorted.reverse() : sorted;
  }, [devices, sort]);

  // The page scrolls, not the table: the virtualizer needs where the rows start on the page.
  const compact = useMediaQuery(COMPACT_QUERY);
  const body = useRef<HTMLElement>(null);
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
  }, [compact]);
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

  // Where a Shift-click range starts: the last device ticked or unticked.
  const anchor = useRef<number | null>(null);
  const selecting = selection !== null;
  const toggle = (d: Device, range: boolean) => {
    if (!onSelectionChange) return;
    const next = new Set(selection ?? []);
    const from = anchor.current === null ? -1 : rows.findIndex((r) => r.id === anchor.current);
    if (range && from >= 0) {
      const to = rows.findIndex((r) => r.id === d.id);
      // The range takes the state of the device clicked last.
      const on = !next.has(d.id);
      for (const r of rows.slice(Math.min(from, to), Math.max(from, to) + 1)) {
        if (on) next.add(r.id);
        else next.delete(r.id);
      }
    } else if (next.has(d.id)) next.delete(d.id);
    else next.add(d.id);
    anchor.current = d.id;
    onSelectionChange(next);
  };
  const allTicked = selecting && rows.length > 0 && rows.every((d) => selection.has(d.id));
  const someTicked = selecting && !allTicked && rows.some((d) => selection.has(d.id));
  const tickAll = () => onSelectionChange?.(allTicked ? new Set() : new Set(rows.map((d) => d.id)));

  const select = (d: Device) => ({
    tabIndex: 0,
    onClick: (e: MouseEvent) => {
      if (selecting) toggle(d, e.shiftKey);
      else if (onSelectionChange && (e.ctrlKey || e.metaKey || e.shiftKey)) {
        anchor.current = null;
        toggle(d, false);
      } else onSelect(d);
    },
    // Shift-click would also select the text in between.
    onMouseDown: (e: MouseEvent) => {
      if (e.shiftKey && onSelectionChange) e.preventDefault();
    },
    onKeyDown: (e: KeyboardEvent) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (selecting) toggle(d, e.shiftKey);
        else onSelect(d);
      }
    },
  });
  // Shows the row's state; the row itself is what is clicked or pressed.
  const tick = (d: Device) => (
    <Checkbox checked={selection?.has(d.id) ?? false} tabIndex={-1} aria-hidden className="pointer-events-none" />
  );

  if (compact) {
    return (
      <div className="rounded-xl border bg-card shadow-xs">
        <div className="flex items-center gap-2 border-b px-4 py-2 text-xs text-muted-foreground">
          <span>Sort by</span>
          <Select items={sortLabels} value={sort.key} onValueChange={(v) => v && setSort({ key: v as SortKey, desc: false })}>
            <SelectTrigger aria-label="Sort by" size="sm" className="min-w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(sortLabels) as SortKey[]).map((k) => (
                <SelectItem key={k} value={k}>
                  {sortLabels[k]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={sort.desc ? "Sorted descending; sort ascending" : "Sorted ascending; sort descending"}
            onClick={() => setSort((s) => ({ ...s, desc: !s.desc }))}
          >
            {sort.desc ? <ArrowUp /> : <ArrowDown />}
          </Button>
          {selecting && (
            <Checkbox
              className="mr-1 ml-auto"
              checked={allTicked}
              indeterminate={someTicked}
              onCheckedChange={tickAll}
              aria-label={allTicked ? "Clear selection" : `Select all ${rows.length} devices`}
            />
          )}
        </div>
        <ul ref={body as RefObject<HTMLUListElement>} aria-label="Devices" className="divide-y">
          {padTop > 0 && <li aria-hidden="true" style={{ height: padTop }} />}
          {shown.map(({ d, index }) => {
            const vendor = d.vendor ?? d.manufacturer ?? (d.random_mac ? "Random MAC" : null);
            const second = [vendor, d.location_name].filter(Boolean).join(" · ");
            return (
              <li key={d.id} data-index={index} ref={virtual ? virtualizer.measureElement : undefined}>
                <div
                  role="button"
                  {...select(d)}
                  aria-selected={selecting ? selection.has(d.id) : selectedId === d.id}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 px-4 py-2.5 hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none",
                    (selecting ? selection.has(d.id) : selectedId === d.id) && "bg-primary/5",
                  )}
                >
                  {selecting && <span className="mt-0.5 shrink-0">{tick(d)}</span>}
                  <span className="mt-1.5 w-2.5 shrink-0">
                    <StatusDot d={d} />
                  </span>
                  <DeviceTypeIcon type={d.device_type} />
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <NameWithMarkers d={d} now={now} suggested={!!suggested?.has(d.id)} />
                      <span className="ml-auto shrink-0 pl-2 font-mono text-xs">
                        {d.ip ?? (d.zwave ? <span className="font-sans text-muted-foreground">Z-Wave</span> : <span className="text-muted-foreground">—</span>)}
                        {d.ips.length > 1 && <span className="text-muted-foreground"> +{d.ips.length - 1}</span>}
                      </span>
                    </div>
                    <div className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
                      <span className="truncate">{second || "—"}</span>
                      <span className="ml-auto shrink-0" title={fullDate(d.last_seen)}>
                        {d.last_seen ? timeAgo(d.last_seen) : "never seen"}
                      </span>
                    </div>
                    {d.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-1">
                        {d.tags.map((t) => (
                          <Badge key={t} variant="secondary">
                            {t}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
          {padBottom > 0 && <li aria-hidden="true" style={{ height: padBottom }} />}
        </ul>
      </div>
    );
  }

  const columns = selecting ? 7 : 6;
  return (
    <div className="rounded-xl border bg-card shadow-xs">
      <Table>
        <TableHeader>
          <TableRow className="text-xs hover:bg-transparent">
            {selecting && (
              <TableHead className="w-8 pl-4">
                <Checkbox
                  checked={allTicked}
                  indeterminate={someTicked}
                  onCheckedChange={tickAll}
                  aria-label={allTicked ? "Clear selection" : `Select all ${rows.length} devices`}
                />
              </TableHead>
            )}
            {header("status", "", selecting ? "w-10" : "w-10 pl-4")}
            {header("name", "Device")}
            {header("ip", "Address")}
            {header("where", "Where")}
            <TableHead>Tags</TableHead>
            {header("last_seen", "Seen", "pr-4")}
          </TableRow>
        </TableHeader>
        <TableBody ref={body as RefObject<HTMLTableSectionElement>}>
          {padTop > 0 && <Spacer height={padTop} columns={columns} />}
          {shown.map(({ d, index }) => {
            const vendor = d.vendor ?? d.manufacturer;
            const subtitle = [vendor ?? (d.random_mac ? "Random MAC" : null), d.model, d.comments].filter(Boolean).join(" · ");
            return (
              <TableRow
                key={d.id}
                data-index={index}
                ref={virtual ? virtualizer.measureElement : undefined}
                {...select(d)}
                aria-selected={selecting ? selection.has(d.id) : undefined}
                className={cn(
                  "group cursor-pointer focus-visible:bg-muted/50 focus-visible:outline-none",
                  (selecting ? selection.has(d.id) : selectedId === d.id) && "bg-primary/5 hover:bg-primary/10",
                )}
              >
                {selecting && <TableCell className="pl-4">{tick(d)}</TableCell>}
                <TableCell className={selecting ? undefined : "pl-4"}>
                  <StatusDot d={d} />
                </TableCell>

                <TableCell>
                  <div className="flex items-center gap-2.5">
                    <DeviceTypeIcon type={d.device_type} />
                    <TwoLines
                      top={<NameWithMarkers d={d} now={now} suggested={!!suggested?.has(d.id)} />}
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
                      ) : d.zwave ? (
                        <span title={`Z-Wave network ${d.zwave.home_id}`}>
                          Z-Wave node {d.zwave.node_id}
                          {d.zwave.protocol === "long_range" && " · Long Range"}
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
          {padBottom > 0 && <Spacer height={padBottom} columns={columns} />}
        </TableBody>
      </Table>
    </div>
  );
}

/** Stands in for the rows above or below the rendered ones. */
function Spacer({ height, columns }: { height: number; columns: number }) {
  return (
    <tr aria-hidden="true" style={{ height }}>
      <td colSpan={columns} className="p-0" />
    </tr>
  );
}

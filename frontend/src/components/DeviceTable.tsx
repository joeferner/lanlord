import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Check, Eye, Pin, Shuffle } from "lucide-react";
import type { Device } from "@/api/client";
import { displayName, fullDate, ipSortKey, randomMacHint, timeAgo } from "@/format";
import { cn } from "@/lib/utils";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

type SortKey = "status" | "name" | "ip" | "vendor" | "location" | "known" | "first_seen" | "last_seen";

const sorters: Record<SortKey, (a: Device, b: Device) => number> = {
  status: (a, b) => Number(b.online) - Number(a.online),
  name: (a, b) => displayName(a).localeCompare(displayName(b), undefined, { sensitivity: "base" }),
  ip: (a, b) => ipSortKey(a.ip) - ipSortKey(b.ip),
  vendor: (a, b) => (a.vendor ?? a.manufacturer ?? "\uffff").localeCompare(b.vendor ?? b.manufacturer ?? "\uffff", undefined, { sensitivity: "base" }),
  location: (a, b) => (a.location_name ?? "￿").localeCompare(b.location_name ?? "￿"),
  // Unknown devices first.
  known: (a, b) => Number(a.known) - Number(b.known),
  // Newest first.
  first_seen: (a, b) => (b.first_seen ?? "").localeCompare(a.first_seen ?? ""),
  last_seen: (a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""),
};

export function DeviceTable({
  devices,
  selectedId,
  onSelect,
}: {
  devices: Device[];
  selectedId: number | null;
  onSelect: (d: Device) => void;
}) {
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "ip", desc: false });

  const rows = useMemo(() => {
    const sorted = [...devices].sort((a, b) => sorters[sort.key](a, b) || sorters.ip(a, b));
    return sort.desc ? sorted.reverse() : sorted;
  }, [devices, sort]);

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
            {header("name", "Name")}
            {header("ip", "IP address")}
            <TableHead>MAC</TableHead>
            {header("vendor", "Vendor")}
            {header("location", "Location")}
            <TableHead>Tags</TableHead>
            {header("known", "Known")}
            {header("first_seen", "First seen")}
            {header("last_seen", "Last seen", "pr-4")}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((d) => (
            <TableRow
              key={d.id}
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
                  <>
                    <span
                      title={d.online ? "Online" : "Offline"}
                      className={cn(
                        "block size-2.5 rounded-full",
                        d.online ? "bg-emerald-500 shadow-[0_0_0_3px] shadow-emerald-500/20" : "bg-muted-foreground/30",
                      )}
                    />
                    <span className="sr-only">{d.online ? "Online" : "Offline"}</span>
                  </>
                )}
              </TableCell>
              <TableCell>
                <div className="flex items-center gap-2.5">
                  <DeviceTypeIcon type={d.device_type} />
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className={d.name ? "font-medium" : "text-muted-foreground italic"}>{d.name ?? "Unnamed"}</span>
                      {d.watched && <Eye className="size-3.5 text-primary" aria-label="Watched" />}
                    </div>
                    {d.comments && <div className="max-w-xs truncate text-xs text-muted-foreground">{d.comments}</div>}
                  </div>
                </div>
              </TableCell>
              <TableCell className="font-mono text-xs">
                <span className="inline-flex items-center gap-1">
                  {d.ip ?? <span className="text-muted-foreground">—</span>}
                  {d.static_ip && <Pin className="size-3 text-muted-foreground" aria-label="Static IP" />}
                  {d.ip && <CopyButton value={d.ip} label="Copy IP address" className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100" />}
                </span>
              </TableCell>
              <TableCell className="font-mono text-xs text-muted-foreground">
                <span className="inline-flex items-center gap-1">
                  {d.macs[0]}
                  {d.macs.length > 1 && <span>+{d.macs.length - 1}</span>}
                  {d.random_mac && (
                    <Shuffle className="size-3 text-amber-600 dark:text-amber-400" aria-label="Random MAC">
                      <title>{randomMacHint}</title>
                    </Shuffle>
                  )}
                  {d.macs[0] && <CopyButton value={d.macs[0]} label="Copy MAC address" className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100" />}
                </span>
              </TableCell>
              <TableCell className="max-w-44 truncate text-muted-foreground" title={[d.vendor ?? d.manufacturer, d.model].filter(Boolean).join(" · ") || undefined}>
                {d.vendor ?? d.manufacturer ?? (d.random_mac ? <span className="italic">Random MAC</span> : "—")}
              </TableCell>
              <TableCell>{d.location_name ?? <span className="text-muted-foreground">—</span>}</TableCell>
              <TableCell>
                <div className="flex max-w-56 flex-wrap gap-1">
                  {d.tags.map((t) => (
                    <Badge key={t} variant="secondary">
                      {t}
                    </Badge>
                  ))}
                </div>
              </TableCell>
              <TableCell>
                {d.known && <Check className="size-4 text-muted-foreground" aria-label="Known" />}
              </TableCell>
              <TableCell className="text-muted-foreground" title={fullDate(d.first_seen)}>
                {timeAgo(d.first_seen)}
              </TableCell>
              <TableCell className="pr-4 text-muted-foreground" title={fullDate(d.last_seen)}>
                {timeAgo(d.last_seen)}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

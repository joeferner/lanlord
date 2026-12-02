import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { ArrowLeft, Check, Eye, Pencil, Pin, Shuffle } from "lucide-react";
import { ApiError, type Device, type DeviceEvent, type UpnpDevice } from "@/api/client";
import { useAllDeviceEvents, useCanEdit, useDevice, useDeviceEvents, useDeviceUpnp, useSettings } from "@/api/hooks";
import { DeviceSheet } from "@/components/DeviceSheet";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { deviceTypes } from "@/deviceTypes";
import { EventList } from "@/components/EventList";
import { PresenceBar } from "@/components/PresenceBar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { duration, fullDate, isRandomMac, randomMacHint, timeAgo } from "@/format";
import { useNow } from "@/hooks/useNow";
import { presenceSegments, uptime } from "@/presence";
import { cn } from "@/lib/utils";

export function DevicePage() {
  const id = Number(useParams().id);
  const device = useDevice(id);

  if (device.isPending) return <p className="py-12 text-center text-sm text-muted-foreground">Loading…</p>;
  if (device.error) {
    const missing = device.error instanceof ApiError && device.error.status === 404;
    return (
      <div className="space-y-4">
        <BackLink />
        <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive">
          {missing ? "This device does not exist (any more)." : `Could not load the device: ${device.error.message}`}
        </p>
      </div>
    );
  }
  return <DeviceDetail device={device.data} />;
}

function BackLink() {
  return (
    <Link to="/" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
      <ArrowLeft className="size-4" /> Devices
    </Link>
  );
}

function DeviceDetail({ device }: { device: Device }) {
  const navigate = useNavigate();
  const [editing, setEditing] = useState(false);
  const canEdit = useCanEdit();

  return (
    <div className="space-y-4">
      <BackLink />

      <div className="flex flex-wrap items-center gap-3">
        <span className="relative grid size-11 place-items-center rounded-xl bg-muted">
          <DeviceTypeIcon type={device.device_type ?? "other"} className="size-5 text-foreground" />
          <span
            title={device.online ? "Online" : "Offline"}
            className={cn(
              "absolute -right-0.5 -bottom-0.5 size-3 rounded-full ring-2 ring-background",
              device.online ? "bg-emerald-500" : "bg-muted-foreground/40",
            )}
          />
        </span>
        <div className="min-w-0">
          <h1 className={cn("text-xl font-semibold tracking-tight", !device.name && "text-muted-foreground italic")}>
            {device.name ?? "Unnamed device"}
          </h1>
          <p className="text-sm text-muted-foreground">
            {device.online ? "Online" : `Offline · last seen ${timeAgo(device.last_seen)}`}
            {device.location_name && <> · {device.location_name}</>}
          </p>
        </div>
        {canEdit && (
          <Button variant="outline" className="ml-auto" onClick={() => setEditing(true)}>
            <Pencil /> Edit
          </Button>
        )}
      </div>

      <div className="grid items-start gap-4 lg:grid-cols-3">
        <DetailsCard device={device} />
        <PresenceCard device={device} className="lg:col-span-2" />
        <IpHistoryCard device={device} />
        <TimelineCard device={device} className="lg:col-span-2" />
        <UpnpCard device={device} className="lg:col-span-3" />
      </div>

      <DeviceSheet open={editing} onOpenChange={setEditing} device={device} onDeleted={() => void navigate("/")} historyLink={false} />
    </div>
  );
}

function DetailsCard({ device }: { device: Device }) {
  const flags = [
    device.known && { icon: Check, label: "Known" },
    device.static_ip && { icon: Pin, label: device.static_ip_source === "router" ? "Static IP (router reservation)" : "Static IP" },
    device.watched && { icon: Eye, label: "Watched" },
  ].filter((f) => !!f);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Details</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          <Item label="IP address">
            <span className="font-mono">{device.ip ?? "—"}</span>
          </Item>
          <Item label={device.macs.length > 1 ? "MACs" : "MAC"}>
            {device.macs.map((m) => (
              <div key={m} className="flex flex-wrap items-center gap-x-2">
                <span className="font-mono">{m}</span>
                {isRandomMac(m) && (
                  <span className="inline-flex items-center gap-1 text-xs text-amber-600 dark:text-amber-400" title={randomMacHint}>
                    <Shuffle className="size-3" /> random
                  </span>
                )}
              </div>
            ))}
            {device.random_mac && (
              <p className="mt-1 text-xs text-muted-foreground">
                Phones and laptops change random MACs for privacy, so this device may show up again as a new one.
              </p>
            )}
          </Item>
          <Item label="Type">
            {device.device_type ? deviceTypes[device.device_type].label : "Unknown"}
            {device.device_type && !device.device_type_user && (
              <span className="text-muted-foreground"> (detected)</span>
            )}
          </Item>
          <Item label="Vendor">{device.vendor ?? device.manufacturer ?? "—"}</Item>
          {device.model && <Item label="Model">{device.model}</Item>}
          <Item label="Location">{device.location_name ?? "—"}</Item>
          {device.tags.length > 0 && (
            <Item label="Tags">
              <div className="flex flex-wrap gap-1">
                {device.tags.map((t) => (
                  <Badge key={t} variant="secondary">
                    {t}
                  </Badge>
                ))}
              </div>
            </Item>
          )}
          <Item label="First seen">
            <span title={fullDate(device.first_seen)}>{timeAgo(device.first_seen)}</span>
          </Item>
          <Item label="Last seen">
            <span title={fullDate(device.last_seen)}>{timeAgo(device.last_seen)}</span>
          </Item>
          {device.name && device.name_source && device.name_source !== "user" && <Item label="Name from">{device.name_source}</Item>}
          {flags.length > 0 && (
            <Item label="Flags">
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {flags.map(({ icon: Icon, label }) => (
                  <span key={label} className="inline-flex items-center gap-1">
                    <Icon className="size-3.5 text-muted-foreground" /> {label}
                  </span>
                ))}
              </div>
            </Item>
          )}
        </dl>
        {device.comments && <p className="mt-4 text-sm whitespace-pre-wrap text-muted-foreground">{device.comments}</p>}
      </CardContent>
    </Card>
  );
}

function Item({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

const ranges = { "1": "24 hours", "7": "7 days", "30": "30 days" } as const;
type Range = keyof typeof ranges;

function PresenceCard({ device, className }: { device: Device; className?: string }) {
  const [range, setRange] = useState<Range>("7");
  const days = Number(range);
  const events = useAllDeviceEvents(device.id, { days });
  const now = useNow();

  const view = useMemo(() => {
    if (!events.data) return null;
    const end = now;
    const start = end - days * 86_400_000;
    const segments = presenceSegments(device, events.data, start, end);
    return { start, end, segments, uptime: uptime(segments), partial: segments.some((s) => s.state === "unseen") };
  }, [device, events.data, days, now]);

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Presence</CardTitle>
        <CardDescription>
          {view?.uptime != null ? `Online ${formatPercent(view.uptime)} of the time${view.partial ? " since it was first seen" : ""}` : "When the device was on the network"}
        </CardDescription>
        <CardAction>
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            value={[range]}
            onValueChange={(v) => v[0] && setRange(v[0] as Range)}
            aria-label="Time range"
          >
            {(Object.keys(ranges) as Range[]).map((r) => (
              <ToggleGroupItem key={r} value={r} className="aria-pressed:bg-primary/10 aria-pressed:text-primary">
                {ranges[r]}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
        </CardAction>
      </CardHeader>
      <CardContent>
        {events.error && <p className="text-sm text-destructive">{events.error.message}</p>}
        {view ? (
          <PresenceBar segments={view.segments} start={view.start} end={view.end} />
        ) : (
          !events.error && <div className="h-8 animate-pulse rounded-md bg-muted" />
        )}
      </CardContent>
    </Card>
  );
}

function formatPercent(v: number): string {
  const pct = v * 100;
  return `${pct > 99 && pct < 100 ? pct.toFixed(1) : Math.round(pct)}%`;
}

type IpStretch = { ip: string | null; from: string | null; until: string | null };

/**
 * The device's addresses from its IP-change events: the current IP since the
 * latest change, and each previous IP until the change away from it.
 */
function ipHistory(device: Device, changes: DeviceEvent[], historyStart: number): IpStretch[] {
  const sorted = [...changes].sort((a, b) => b.at.localeCompare(a.at) || b.id - a.id);
  // Older events may have been pruned: only claim the first sighting as the
  // start when it is within the kept history.
  const firstSeen =
    device.first_seen && new Date(device.first_seen).getTime() >= historyStart ? device.first_seen : null;
  const rows: IpStretch[] = [];
  if (device.ip) rows.push({ ip: device.ip, from: sorted[0]?.at ?? firstSeen, until: null });
  sorted.forEach((c, i) => rows.push({ ip: c.previous_ip ?? null, from: sorted[i + 1]?.at ?? firstSeen, until: c.at }));
  return rows;
}

function IpHistoryCard({ device }: { device: Device }) {
  const changes = useAllDeviceEvents(device.id, { kind: "ip_change" });
  const { data: settings } = useSettings();
  const now = useNow();
  const historyStart = now - (settings?.retention_days ?? 0) * 86_400_000;
  const rows = changes.data && settings ? ipHistory(device, changes.data, historyStart) : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>IP history</CardTitle>
        <CardDescription>
          {rows && rows.length <= 1 ? "The address has not changed." : "Addresses the device has used"}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {changes.error && <p className="text-sm text-destructive">{changes.error.message}</p>}
        {rows && rows.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow className="text-xs hover:bg-transparent">
                <TableHead className="pl-0">Address</TableHead>
                <TableHead>From</TableHead>
                <TableHead className="pr-0 text-right">For</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r, i) => (
                <TableRow key={i} className="hover:bg-transparent">
                  <TableCell className="pl-0 font-mono text-xs">
                    {r.ip ?? "?"}
                    {r.until === null && <span className="ml-2 font-sans text-primary">current</span>}
                  </TableCell>
                  <TableCell className="text-muted-foreground" title={fullDate(r.from)}>
                    {r.from ? timeAgo(r.from) : "earlier"}
                  </TableCell>
                  <TableCell className="pr-0 text-right text-muted-foreground tabular-nums">
                    {r.from ? duration((r.until ? new Date(r.until).getTime() : now) - new Date(r.from).getTime()) : "—"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function TimelineCard({ device, className }: { device: Device; className?: string }) {
  const history = useDeviceEvents(device.id);
  const events = history.data?.pages.flatMap((p) => p.events) ?? [];
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Timeline</CardTitle>
        <CardDescription>Presence and address changes, newest first</CardDescription>
      </CardHeader>
      <CardContent>
        {history.isPending && <p className="text-sm text-muted-foreground">Loading…</p>}
        {history.error && <p className="text-sm text-destructive">{history.error.message}</p>}
        {history.data && events.length === 0 && (
          <p className="text-sm text-muted-foreground">No events yet. They are recorded from the next scan on.</p>
        )}
        <EventList events={events} />
        {history.hasNextPage && (
          <Button
            variant="outline"
            size="sm"
            className="mt-4"
            disabled={history.isFetchingNextPage}
            onClick={() => void history.fetchNextPage()}
          >
            {history.isFetchingNextPage ? "Loading…" : "Load older events"}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

/** `urn:schemas-upnp-org:device:MediaRenderer:1` -> `MediaRenderer`. */
function shortUpnpType(type: string): string {
  const parts = type.split(":");
  const last = parts.at(-1) ?? type;
  // The version: `1`, or `1-0` (Roku).
  return /^[\d.-]+$/.test(last) && parts.length > 1 ? parts.at(-2)! : last;
}

function UpnpCard({ device, className }: { device: Device; className?: string }) {
  const { data: roots } = useDeviceUpnp(device.id);
  if (!roots || roots.length === 0) return null;
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>UPnP</CardTitle>
        <CardDescription>What the device says about itself (SSDP announcements and device descriptions)</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-2">
        {roots.map((r) => (
          <UpnpRoot key={`${r.mac}/${r.uuid}`} root={r} />
        ))}
      </CardContent>
    </Card>
  );
}

function UpnpRoot({ root: r }: { root: UpnpDevice }) {
  const model = [r.model_name, r.model_number && !r.model_name?.includes(r.model_number) ? r.model_number : null].filter(Boolean).join(" ");
  return (
    <div className="min-w-0 space-y-2">
      <h3 className="truncate text-sm font-medium">{r.friendly_name ?? r.model_name ?? r.uuid}</h3>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        {r.device_type && (
          <Item label="Type">
            <span title={r.device_type}>{shortUpnpType(r.device_type)}</span>
          </Item>
        )}
        {r.manufacturer && <Item label="Manufacturer">{r.manufacturer}</Item>}
        {model && <Item label="Model">{model}</Item>}
        {r.model_description && r.model_description !== r.model_name && <Item label="Description">{r.model_description}</Item>}
        {r.server && (
          <Item label="Server">
            <span className="break-all">{r.server}</span>
          </Item>
        )}
        <Item label="Location">
          <span className="font-mono text-xs break-all">{r.location}</span>
        </Item>
        <Item label="Last seen">
          <span title={fullDate(r.last_seen)}>{timeAgo(r.last_seen)}</span>
        </Item>
        {r.fetched_at && (
          <Item label="Described">
            <span title={fullDate(r.fetched_at)}>{timeAgo(r.fetched_at)}</span>
          </Item>
        )}
      </dl>
      {r.fetch_error && <p className="text-xs text-amber-700 dark:text-amber-400">Description not readable: {r.fetch_error}</p>}
      {r.description && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Device description (XML)</summary>
          <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-[11px] leading-relaxed">{r.description}</pre>
        </details>
      )}
    </div>
  );
}

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Activity, ArrowLeft, Check, ExternalLink, Eye, Merge, Moon, Pencil, Pin, Power, RadioTower, RefreshCw, Shuffle, X } from "lucide-react";
import {
  ApiError,
  type Device,
  type DeviceEvent,
  type DhcpClient,
  type MergeMatch,
  type MdnsService,
  type ProbeResult,
  type UpnpDevice,
} from "@/api/client";
import {
  useAllDeviceEvents,
  useCanEdit,
  useConnectedDevices,
  useDevice,
  useDeviceDhcp,
  useDeviceEvents,
  useDeviceMdns,
  useDeviceProbes,
  useDeviceRouter,
  useDeviceUpnp,
  useDismissMergeSuggestion,
  useMergeRules,
  useMergeSuggestions,
  useRescanDevice,
  useScanStatus,
  useSetMergeRules,
  useSettings,
  useWakeDevice,
} from "@/api/hooks";
import { CopyButton } from "@/components/CopyButton";
import { DeviceSheet } from "@/components/DeviceSheet";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { deviceTypes } from "@/deviceTypes";
import { EventList } from "@/components/EventList";
import { MergeDialog } from "@/components/MergeDialog";
import { PhoneNamingHelp } from "@/components/PhoneNamingHelp";
import { ScrollFade } from "@/components/ScrollFade";
import { PresenceBar } from "@/components/PresenceBar";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { asleepHint, duration, flappingHint, fullDate, heardViaLabel, isRandomMac, randomMacHint, shortUrl, timeAgo } from "@/format";
import { useNow } from "@/hooks/useNow";
import { presenceSegments, uptime } from "@/presence";
import { cn } from "@/lib/utils";
import { probeLabel } from "@/lib/probes";
import { isTracked, zwavePower, zwaveStatusLabels } from "@/lib/device";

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
  const [merging, setMerging] = useState(false);
  // The device a merge suggestion proposes; the merge dialog opens with it picked.
  const [mergeTarget, setMergeTarget] = useState<number | undefined>(undefined);
  const canEdit = useCanEdit();
  // Added by hand without a MAC or Z-Wave node (e.g. an unmanaged switch): never seen.
  const noMac = !isTracked(device);
  // A Z-Wave node and nothing else: not on the IP network.
  const zwaveOnly = device.zwave != null && device.macs.length === 0;

  return (
    <div className="space-y-4">
      <BackLink />

      <div className="flex flex-wrap items-center gap-3">
        <span className="relative grid size-11 place-items-center rounded-xl bg-muted">
          <DeviceTypeIcon type={device.device_type ?? "other"} className="size-5 text-foreground" />
          {!noMac && (
            <span
              title={device.online ? "Online" : "Offline"}
              className={cn(
                "absolute -right-0.5 -bottom-0.5 size-3 rounded-full ring-2 ring-background",
                device.online ? "bg-emerald-500" : "bg-muted-foreground/40",
              )}
            />
          )}
        </span>
        <div className="min-w-0">
          <h1 className={cn("text-xl font-semibold tracking-tight", !device.name && "text-muted-foreground italic")}>
            {device.name ?? "Unnamed device"}
          </h1>
          <p className="text-sm text-muted-foreground">
            {noMac ? "Not on the network (no MAC)" : device.online ? "Online" : `Offline · last seen ${timeAgo(device.last_seen)}`}
            {!noMac && !device.online && device.heard_via && (
              <>
                {" · "}
                <span className="inline-flex items-center gap-1" title={asleepHint(device.heard_via, device.last_seen)}>
                  <Moon className="size-3" /> heard via {heardViaLabel(device.heard_via)}, likely asleep
                </span>
              </>
            )}
            {device.flapping && (
              <>
                {" · "}
                <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400" title={flappingHint}>
                  <Activity className="size-3" /> flapping
                </span>
              </>
            )}
            {device.location_name && <> · {device.location_name}</>}
          </p>
        </div>
        {canEdit && (
          <div className="ml-auto flex gap-2">
            {device.macs.length > 0 && <WakeButton device={device} />}
            {device.ip && <RescanButton device={device} />}
            <Button
              variant="outline"
              onClick={() => {
                setMergeTarget(undefined);
                setMerging(true);
              }}
              title="Merge this device into another one"
            >
              <Merge /> Merge into…
            </Button>
            <Button variant="outline" onClick={() => setEditing(true)}>
              <Pencil /> Edit
            </Button>
          </div>
        )}
      </div>

      <MergeSuggestions
        device={device}
        onMerge={(targetId) => {
          setMergeTarget(targetId);
          setMerging(true);
        }}
      />

      {noMac ? (
        // Nothing was ever seen of it: only what the user set, and what is connected to it.
        <div className="space-y-4">
          <DetailsCard device={device} />
          <ConnectedDevicesCard device={device} />
        </div>
      ) : zwaveOnly ? (
        // Not on the IP network: nothing to sweep, probe or hear announcing itself.
        <div className="space-y-4">
          <DetailsCard device={device} />
          <ZwaveCard device={device} />
          <PresenceCard device={device} />
          <TimelineCard device={device} />
          <ConnectedDevicesCard device={device} />
        </div>
      ) : (
        // One card per row; long lists (IP history, timeline) scroll inside their card.
        <div className="space-y-4">
          <DetailsCard device={device} />
          {device.zwave && <ZwaveCard device={device} />}
          <PresenceCard device={device} />
          <TimelineCard device={device} />
          <IpHistoryCard device={device} />
          <MergeRulesCard device={device} />
          <ConnectedDevicesCard device={device} />
          <RouterCard device={device} />
          <DhcpCard device={device} />
          <UpnpCard device={device} />
          <MdnsCard device={device} />
          <ProbesCard device={device} />
        </div>
      )}

      {/* Remounted per target, so the dialog starts with it picked. */}
      <MergeDialog
        key={mergeTarget ?? "none"}
        device={device}
        open={merging}
        onOpenChange={setMerging}
        initialTargetId={mergeTarget}
      />
      <DeviceSheet open={editing} onOpenChange={setEditing} device={device} onDeleted={() => void navigate("/")} detailsLink={false} />
    </div>
  );
}

const signalText: Record<MergeMatch["signal"], string> = {
  dhcp: "DHCP host name",
  mdns: "mDNS host name",
  router: "router name",
};

/** "Same name as X, which is offline": devices this one (all random MACs) may be under a new MAC. */
function MergeSuggestions({ device, onMerge }: { device: Device; onMerge: (targetId: number) => void }) {
  const { data = [] } = useMergeSuggestions();
  const mine = data.filter((s) => s.device_id === device.id);
  if (mine.length === 0) return null;
  return (
    <div className="space-y-2">
      {mine.map((s) => (
        <MergeSuggestionBanner key={s.target_id} device={device} targetId={s.target_id} matches={s.matches} onMerge={onMerge} />
      ))}
    </div>
  );
}

function MergeSuggestionBanner({
  device,
  targetId,
  matches,
  onMerge,
}: {
  device: Device;
  targetId: number;
  matches: MergeMatch[];
  onMerge: (targetId: number) => void;
}) {
  const { data: target } = useDevice(targetId);
  const dismiss = useDismissMergeSuggestion();
  const canEdit = useCanEdit();
  if (!target) return null;
  const name = target.name ?? "an unnamed device";
  const what = matches.map((m, i) => (
    <span key={i}>
      {i > 0 && (i === matches.length - 1 ? " and " : ", ")}
      the {signalText[m.signal]} <strong className="font-medium whitespace-nowrap text-foreground">{m.name}</strong>
    </span>
  ));
  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-3 rounded-xl border border-sky-200 bg-sky-50 px-4 py-3 text-sm dark:border-sky-900 dark:bg-sky-950/40"
    >
      <Merge className="size-4 shrink-0 text-sky-600 dark:text-sky-400" />
      <p className="min-w-0 flex-1 text-muted-foreground">
        Maybe the same device as{" "}
        <Link to={`/devices/${target.id}`} className="font-medium text-foreground underline underline-offset-2">
          {name}
        </Link>{" "}
        ({target.last_seen ? `offline, last seen ${timeAgo(target.last_seen)}` : "never seen"}) under a new private MAC: both
        go by {what}.
      </p>
      {canEdit && (
        <div className="flex gap-2">
          <Button size="sm" onClick={() => onMerge(target.id)}>
            <Merge /> Merge into {target.name ?? "it"}…
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={dismiss.isPending}
            onClick={() => dismiss.mutate({ device_id: device.id, target_id: target.id })}
            title="Do not suggest this again"
          >
            <X /> Not the same
          </Button>
        </div>
      )}
      {dismiss.error && <p className="w-full text-destructive">{dismiss.error.message}</p>}
    </div>
  );
}

/** A name as rules match it: letters and digits, lowercase (`Sam's iPhone` is `Sams-iPhone`). */
function ruleKey(name: string): string {
  return name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");
}

/**
 * Opt-in auto-merge: a new device with private MACs that sends one of these
 * names is merged into this one. Shown for devices with a private MAC, or
 * that have rules.
 */
function MergeRulesCard({ device, className }: { device: Device; className?: string }) {
  const { data, error } = useMergeRules(device.id);
  const setRules = useSetMergeRules();
  const canEdit = useCanEdit();
  const [typed, setTyped] = useState("");
  const rules = data?.rules ?? [];
  if (!data || (!device.random_mac && rules.length === 0)) {
    return error ? <p className={cn("text-sm text-destructive", className)}>{error.message}</p> : null;
  }
  const seenSignal = new Map(data.seen.map((s) => [ruleKey(s.name), s.signal]));
  const ruleKeys = new Set(rules.map((r) => ruleKey(r.name)));
  const options = [
    ...rules.map((r) => ({ name: r.name, checked: true, sharedWith: r.shared_with })),
    ...data.seen.filter((s) => !ruleKeys.has(ruleKey(s.name))).map((s) => ({ name: s.name, checked: false, sharedWith: [] })),
  ];
  const names = rules.map((r) => r.name);
  const save = (next: string[]) => setRules.mutate({ id: device.id, names: next }, { onSuccess: () => setTyped("") });
  const toggle = (name: string, on: boolean) =>
    save(on ? [...names, name] : names.filter((n) => ruleKey(n) !== ruleKey(name)));

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Auto-merge</CardTitle>
        <CardAction>
          <PhoneNamingHelp />
        </CardAction>
        <CardDescription>
          A private MAC can change, for example when a phone forgets the network or has its network settings reset. When a new
          device sends one of these names, lanlord merges it into this one automatically.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {options.length === 0 ? (
          <p className="text-muted-foreground">
            It has not sent a name of its own yet. Generic names such as <em>iPhone</em> cannot be used. Give the phone a
            name of its own (the ⓘ above shows how), or type the name it sends below.
          </p>
        ) : (
          <ul className="space-y-2">
            {options.map((o) => (
              <li key={ruleKey(o.name)}>
                <label className={cn("flex items-start gap-2.5", canEdit && "cursor-pointer")}>
                  <Checkbox
                    className="mt-0.5"
                    checked={o.checked}
                    disabled={!canEdit || setRules.isPending}
                    onCheckedChange={(v) => toggle(o.name, v)}
                  />
                  <span>
                    New devices that send <strong className="font-medium">{o.name}</strong>
                    {seenSignal.has(ruleKey(o.name)) && (
                      <span className="text-muted-foreground">
                        {" "}
                        · its {signalText[seenSignal.get(ruleKey(o.name))!]}
                      </span>
                    )}
                    {o.sharedWith.length > 0 && (
                      <span className="block text-amber-600 dark:text-amber-400">
                        Also a rule on{" "}
                        {o.sharedWith.map((d, i) => (
                          <span key={d.id}>
                            {i > 0 && ", "}
                            <Link to={`/devices/${d.id}`} className="underline underline-offset-2">
                              {d.name ?? "an unnamed device"}
                            </Link>
                          </span>
                        ))}
                        : this name merges into neither while both have it.
                      </span>
                    )}
                  </span>
                </label>
              </li>
            ))}
          </ul>
        )}
        {canEdit && (
          <form
            className="flex max-w-md gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (typed.trim()) save([...names, typed.trim()]);
            }}
          >
            <Input
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder="Another name it sends"
              aria-label="Another name it sends"
              maxLength={63}
            />
            <Button type="submit" variant="outline" disabled={!typed.trim() || setRules.isPending}>
              Add
            </Button>
          </form>
        )}
        {setRules.error && <p className="text-destructive">{setRules.error.message}</p>}
        <p className="text-xs text-muted-foreground">
          A device is merged only if lanlord first saw it in the last 10 minutes, all its MACs are private, this device is
          offline, no other device has a rule for the name, and their operating systems match. Only DHCP and mDNS host names
          count; router names do not. Every automatic merge is recorded in the timeline.
        </p>
      </CardContent>
    </Card>
  );
}

/** Queues the device for its active probes and a fresh UPnP description fetch. */
function RescanButton({ device }: { device: Device }) {
  const { data } = useDeviceProbes(device.id);
  const rescan = useRescanDevice();
  // Scanning is disabled in the configuration: rescans would be refused.
  if (data && !data.rescan_enabled) return null;
  const state = data?.state ?? "idle";
  const busy = state !== "idle" || rescan.isPending;
  return (
    <Button
      variant="outline"
      disabled={busy}
      title={rescan.error ? `Rescan failed: ${rescan.error.message}` : "Probe the device again and read its UPnP descriptions again"}
      onClick={() => rescan.mutate(device.id)}
      className={cn(rescan.error && "border-destructive text-destructive")}
    >
      <RefreshCw className={cn(state === "running" && "animate-spin")} />
      {state === "running" ? "Rescanning…" : state === "queued" ? "Queued" : "Rescan"}
    </Button>
  );
}

/** Sends a Wake-on-LAN magic packet; shows "Sent" for a few seconds after. */
function WakeButton({ device }: { device: Device }) {
  const wake = useWakeDevice();
  const [sent, setSent] = useState(false);
  useEffect(() => {
    if (!sent) return;
    const timer = setTimeout(() => setSent(false), 4_000);
    return () => clearTimeout(timer);
  }, [sent]);
  const title = wake.error
    ? `Wake failed: ${wake.error.message}`
    : sent && wake.data
      ? `Magic packet sent to ${wake.data.sent_to}. The device shows as online once the next sweep finds it.`
      : "Send a Wake-on-LAN magic packet. The device needs Wake-on-LAN turned on and must be on the scanned network.";
  return (
    <Button
      variant="outline"
      disabled={wake.isPending}
      title={title}
      onClick={() => wake.mutate(device.id, { onSuccess: () => setSent(true) })}
      className={cn(wake.error && "border-destructive text-destructive")}
    >
      {sent ? <Check /> : <Power />}
      {sent ? "Sent" : "Wake"}
    </Button>
  );
}

function DetailsCard({ device }: { device: Device }) {
  const noMac = !isTracked(device);
  const zwaveOnly = device.zwave != null && device.macs.length === 0;
  const flags = [
    device.known && { icon: Check, label: "Known" },
    device.static_ip && { icon: Pin, label: device.static_ip_source === "router" ? "Static IP (router reservation)" : "Static IP" },
    device.watched && { icon: Eye, label: "Watched" },
    device.mqtt_publish && { icon: RadioTower, label: "Published to MQTT" },
  ].filter((f) => !!f);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Details</CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-2 gap-x-6 gap-y-4 text-sm lg:grid-cols-3 xl:grid-cols-4">
          {zwaveOnly && <Field label="Z-Wave node">{device.zwave!.node_id}</Field>}
          {!zwaveOnly && <Field label={device.ips.length > 1 ? "IP addresses" : "IP address"}>
            <div className="flex flex-col items-start">
              <span className="inline-flex items-center gap-1">
                <span className="font-mono">{device.ip ?? "—"}</span>
                {device.ip && <CopyButton value={device.ip} label="Copy IP address" />}
              </span>
              {device.ips
                .filter((ip) => ip !== device.ip)
                .map((ip) => (
                  <div key={ip} className="inline-flex items-center gap-1">
                    <span className="font-mono">{ip}</span>
                    <CopyButton value={ip} label="Copy IP address" />
                  </div>
                ))}
            </div>
          </Field>}
          {device.web_url && (
            <Field label="Web UI">
              <a
                href={device.web_url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex max-w-full items-center gap-1 text-primary underline-offset-4 hover:underline"
                title={device.web_url}
              >
                <span className="truncate">{shortUrl(device.web_url)}</span>
                <ExternalLink className="size-3.5 shrink-0" />
              </a>
            </Field>
          )}
          {!zwaveOnly && <Field label={device.macs.length > 1 ? "MACs" : "MAC"} className="col-span-2 sm:col-span-1">
            {device.macs.length === 0 && "—"}
            {device.macs.map((m) => (
              <div key={m} className="flex flex-wrap items-center gap-x-2">
                <span className="inline-flex items-center gap-1">
                  <span className="font-mono">{m}</span>
                  <CopyButton value={m} label="Copy MAC address" />
                </span>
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
          </Field>}
          <Field label="Type">
            {device.device_type ? deviceTypes[device.device_type].label : "Unknown"}
            {device.device_type && !device.device_type_user && (
              <span className="text-muted-foreground"> (detected)</span>
            )}
          </Field>
          <Field label="Vendor">{device.vendor ?? device.manufacturer ?? "—"}</Field>
          {device.model && <Field label="Model">{device.model}</Field>}
          {device.os && <Field label="OS">{device.os}</Field>}
          <Field label="Location">{device.location_name ?? "—"}</Field>
          <Field label="Connected to">
            <ConnectedTo device={device} />
          </Field>
          {device.tags.length > 0 && (
            <Field label="Tags">
              <div className="flex flex-wrap gap-1">
                {device.tags.map((t) => (
                  <Badge key={t} variant="secondary">
                    {t}
                  </Badge>
                ))}
              </div>
            </Field>
          )}
          {!noMac && (
            <>
              <Field label="First seen">
                <span title={fullDate(device.first_seen)}>{timeAgo(device.first_seen)}</span>
              </Field>
              <Field label="Last seen">
                <span title={fullDate(device.last_seen)}>{timeAgo(device.last_seen)}</span>
              </Field>
            </>
          )}
          {device.name && device.name_source && device.name_source !== "user" && <Field label="Name from">{device.name_source}</Field>}
          {flags.length > 0 && (
            <Field label="Flags">
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {flags.map(({ icon: Icon, label }) => (
                  <span key={label} className="inline-flex items-center gap-1">
                    <Icon className="size-3.5 text-muted-foreground" /> {label}
                  </span>
                ))}
              </div>
            </Field>
          )}
        </dl>
        {device.comments && <p className="mt-4 text-sm whitespace-pre-wrap text-muted-foreground">{device.comments}</p>}
      </CardContent>
    </Card>
  );
}

/** "Closet switch · port 3", or "Deco Family room · Wi-Fi 2.4 GHz" for a link the router set. */
/** What Z-Wave JS UI reports about the node. */
function ZwaveCard({ device, className }: { device: Device; className?: string }) {
  const z = device.zwave;
  if (!z) return null;
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Z-Wave</CardTitle>
        <CardDescription>What Z-Wave JS UI reports about this node</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!z.present && (
          <p className="text-sm text-amber-600 dark:text-amber-400">
            This node is no longer in Z-Wave JS UI: it was removed from the Z-Wave network. Delete the device if it is gone for good.
          </p>
        )}
        <dl className="grid grid-cols-2 gap-x-6 gap-y-4 text-sm lg:grid-cols-3 xl:grid-cols-4">
          <Field label="Status">
            <span className={cn(z.status === "dead" && "text-destructive")}>{zwaveStatusLabels[z.status]}</span>
            {z.status_since && (
              <span className="text-muted-foreground" title={fullDate(z.status_since)}>
                {" "}
                · since {timeAgo(z.status_since)}
              </span>
            )}
          </Field>
          <Field label="Node">
            {z.node_id}
            {z.protocol === "long_range" && <span className="text-muted-foreground"> · Long Range</span>}
          </Field>
          <Field label="Network (home ID)">
            <span className="font-mono">{z.home_id}</span>
          </Field>
          <Field label="Power">{zwavePower(z)}</Field>
          {z.manufacturer && <Field label="Manufacturer">{z.manufacturer}</Field>}
          {z.product && <Field label="Product">{z.product}</Field>}
          {z.description && <Field label="Description">{z.description}</Field>}
          {z.firmware_version && <Field label="Firmware">{z.firmware_version}</Field>}
          <Field label="Name in Z-Wave JS UI">{z.name ?? "—"}</Field>
          <Field label="Location in Z-Wave JS UI">{z.location ?? "—"}</Field>
          <Field label="Last heard by Z-Wave JS">
            {z.last_seen ? <span title={fullDate(z.last_seen)}>{timeAgo(z.last_seen)}</span> : "—"}
          </Field>
          <Field label="Last ping">
            {z.pinged_at ? (
              <>
                <span title={fullDate(z.pinged_at)}>{timeAgo(z.pinged_at)}</span>
                <span className={cn(z.ping_ok ? "text-muted-foreground" : "text-destructive")}>
                  {z.ping_ok ? " · answered" : " · no answer"}
                </span>
              </>
            ) : z.is_controller || (!z.listening && !z.frequent_listening) ? (
              <span className="text-muted-foreground">Not pinged</span>
            ) : (
              "—"
            )}
          </Field>
        </dl>
      </CardContent>
    </Card>
  );
}

function ConnectedTo({ device }: { device: Device }) {
  const { data: router } = useDeviceRouter(device.id);
  if (device.connected_to_id == null) return <>—</>;
  const band = router?.client?.connection;
  const wifi = device.connected_source === "router" ? (band && band !== "wired" && band !== "wireless" ? `Wi-Fi ${band}` : "Wi-Fi") : null;
  return (
    <>
      <Link to={`/devices/${device.connected_to_id}`} className="text-primary underline-offset-2 hover:underline">
        {device.connected_to_name ?? `Device ${device.connected_to_id}`}
      </Link>
      {device.connected_port && <> · port {device.connected_port}</>}
      {wifi && <> · {wifi}</>}
    </>
  );
}

/** The devices plugged into or connected over Wi-Fi to this one; hidden when there are none. */
function ConnectedDevicesCard({ device, className }: { device: Device; className?: string }) {
  const { data = [], error } = useConnectedDevices(device.id);
  if (data.length === 0 && !error) return null;
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Connected devices</CardTitle>
        <CardDescription>
          {data.length} device{data.length === 1 ? "" : "s"} plugged into or connected to it over Wi-Fi
        </CardDescription>
      </CardHeader>
      <CardContent>
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {data.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Port</TableHead>
                <TableHead>Device</TableHead>
                <TableHead>IP address</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Set by</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.map((d) => (
                <TableRow key={d.id}>
                  <TableCell>{d.connected_port ?? "—"}</TableCell>
                  <TableCell>
                    <Link to={`/devices/${d.id}`} className="inline-flex items-center gap-2 hover:underline">
                      <DeviceTypeIcon type={d.device_type ?? "other"} className="size-4 text-muted-foreground" />
                      <span className={cn(!d.name && "text-muted-foreground italic")}>{d.name ?? "Unnamed device"}</span>
                    </Link>
                  </TableCell>
                  <TableCell className="font-mono">{d.ip ?? "—"}</TableCell>
                  <TableCell>
                    {d.macs.length === 0 ? (
                      <span className="text-muted-foreground">—</span>
                    ) : (
                      <span className={d.online ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"}>
                        {d.online ? "Online" : "Offline"}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{d.connected_source === "router" ? "Router (Wi-Fi)" : "You"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

/** A label above its value, for the multi-column details grid. */
function Field({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0", className)}>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 break-words">{children}</dd>
    </div>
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
        <ScrollFade className="max-h-72">
          {changes.error && <p className="text-sm text-destructive">{changes.error.message}</p>}
          {rows && rows.length > 0 && (
            <Table className="max-w-2xl">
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
        </ScrollFade>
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
        <ScrollFade className="max-h-96">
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
        </ScrollFade>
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
  const { data: roots, error } = useDeviceUpnp(device.id);
  const { data: settings } = useSettings();
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>SSDP / UPnP</CardTitle>
        <CardDescription>What the device says about itself (SSDP announcements and device descriptions)</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-2">
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {roots?.length === 0 && (
          <NothingAnnounced off={settings?.ssdp_enabled === false} setting="Ask UPnP devices who they are">
            No UPnP announcements from this device yet. TVs, streaming sticks, receivers and routers usually make them; phones
            and computers rarely do.
          </NothingAnnounced>
        )}
        {roots?.map((r) => (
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

/** Common DNS-SD service types by what they are. */
const serviceNames: Record<string, string> = {
  "_airplay._tcp": "AirPlay",
  "_raop._tcp": "AirPlay audio",
  "_googlecast._tcp": "Google Cast",
  "_googlezone._tcp": "Google Cast zone",
  "_spotify-connect._tcp": "Spotify Connect",
  "_ipp._tcp": "Printing (IPP)",
  "_ipps._tcp": "Printing (IPPS)",
  "_printer._tcp": "Printing (LPD)",
  "_pdl-datastream._tcp": "Printing (raw)",
  "_scanner._tcp": "Scanning",
  "_uscan._tcp": "Scanning (eSCL)",
  "_uscans._tcp": "Scanning (eSCL)",
  "_http._tcp": "Web",
  "_https._tcp": "Web (HTTPS)",
  "_ssh._tcp": "SSH",
  "_sftp-ssh._tcp": "SFTP",
  "_smb._tcp": "File sharing (SMB)",
  "_afpovertcp._tcp": "File sharing (AFP)",
  "_adisk._tcp": "Time Machine",
  "_rfb._tcp": "Screen sharing",
  "_workstation._tcp": "Workstation",
  "_device-info._tcp": "Device info",
  "_companion-link._tcp": "Apple companion link",
  "_hap._tcp": "HomeKit",
  "_hap._udp": "HomeKit",
  "_matter._tcp": "Matter",
  "_home-assistant._tcp": "Home Assistant",
  "_smartthings._tcp": "SmartThings",
};

function MdnsCard({ device, className }: { device: Device; className?: string }) {
  const { data, error } = useDeviceMdns(device.id);
  const { data: settings } = useSettings();
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>mDNS</CardTitle>
        <CardDescription>Host names and services the device announces (Bonjour)</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {data && data.hosts.length === 0 && data.services.length === 0 && (
          <NothingAnnounced off={settings?.mdns_enabled === false} setting="Listen to Bonjour (mDNS)">
            No host name or services from this device yet. Apple devices, Google and AirPlay speakers, printers and NAS boxes
            usually announce them.
          </NothingAnnounced>
        )}
        {data && data.hosts.length > 0 && (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
            <Item label={data.hosts.length === 1 ? "Host name" : "Host names"}>
              <div className="flex flex-wrap gap-x-3 gap-y-1">
                {data.hosts.map((h) => (
                  <span key={`${h.mac}/${h.hostname}`} className="font-mono text-xs" title={`Last seen ${fullDate(h.last_seen)}`}>
                    {h.hostname}.local
                  </span>
                ))}
              </div>
            </Item>
          </dl>
        )}
        {data && data.services.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow className="text-xs hover:bg-transparent">
                <TableHead className="pl-0">Service</TableHead>
                <TableHead>Name</TableHead>
                <TableHead>Port</TableHead>
                <TableHead className="pr-0">Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.services.map((s) => (
                <MdnsServiceRow key={`${s.mac}/${s.service}/${s.instance}`} service={s} />
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function MdnsServiceRow({ service: s }: { service: MdnsService }) {
  const txt = Object.entries(s.txt).filter(([k]) => k);
  return (
    <TableRow className="align-top hover:bg-transparent">
      <TableCell className="pl-0">
        <span title={s.service}>{serviceNames[s.service] ?? <span className="font-mono text-xs">{s.service}</span>}</span>
      </TableCell>
      <TableCell className="max-w-64 truncate" title={s.instance}>
        {s.instance}
      </TableCell>
      <TableCell className="text-muted-foreground tabular-nums">{s.port ?? "—"}</TableCell>
      <TableCell className="pr-0 whitespace-normal">
        {txt.length === 0 ? (
          <span className="text-muted-foreground">—</span>
        ) : (
          <details className="text-xs">
            <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
              {txt.length} {txt.length === 1 ? "value" : "values"}
            </summary>
            <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[11px]">
              {txt.map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-muted-foreground">{k}</dt>
                  <dd className="break-all">{v || "—"}</dd>
                </div>
              ))}
            </dl>
          </details>
        )}
      </TableCell>
    </TableRow>
  );
}

/** Results of active probes; hidden while this server has no probes and nothing was stored. */
function ProbesCard({ device, className }: { device: Device; className?: string }) {
  const { data, error } = useDeviceProbes(device.id);
  const { data: settings } = useSettings();
  if (!data && !error) return null;
  if (data && data.available.length === 0 && data.results.length === 0) return null;
  const busy = data && data.state !== "idle";
  const off = data?.available.filter((p) => settings?.disabled_probes.includes(p)) ?? [];
  const allOff = !!data && off.length === data.available.length;
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>Active probes</CardTitle>
        <CardDescription>What the device answered when lanlord asked it directly</CardDescription>
        {busy && (
          <CardAction className="text-sm text-muted-foreground">{data.state === "running" ? "Probing now…" : "Waiting for its turn…"}</CardAction>
        )}
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-2">
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {data?.results.length === 0 && !busy && (
          <NothingAnnounced off={allOff} setting="Active probes">
            Not probed yet. Probes run once when a device is first seen; Rescan runs them now.
          </NothingAnnounced>
        )}
        {off.length > 0 && !(allOff && data?.results.length === 0) && (
          <p className="text-xs text-muted-foreground md:col-span-2">
            {off.map(probeLabel).join(" and ")} {off.length === 1 ? "is" : "are"} turned off in Settings (&ldquo;Active probes&rdquo;).
          </p>
        )}
        {data?.results.map((r) => (
          <ProbeResultInfo key={r.probe} result={r} />
        ))}
      </CardContent>
    </Card>
  );
}

function ProbeResultInfo({ result: r }: { result: ProbeResult }) {
  const f = r.fields;
  const ports = f.ports ?? [];
  return (
    <div className="min-w-0 space-y-2">
      <h3 className="text-sm font-medium">{probeLabel(r.probe)}</h3>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        {f.os && <Item label="OS">{f.os}</Item>}
        {f.hostname && <Item label="Host name">{f.hostname}</Item>}
        {f.manufacturer && <Item label="Manufacturer">{f.manufacturer}</Item>}
        {f.model && <Item label="Model">{f.model}</Item>}
        {f.type_hint && <Item label="Kind">{deviceTypes[f.type_hint].label}</Item>}
        {f.details?.map((d, i) => (
          <Item key={i} label={d.label}>
            <span className="break-words whitespace-pre-wrap">{d.value}</span>
          </Item>
        ))}
        <Item label="Address">
          <span className="font-mono text-xs">{r.ip}</span>
        </Item>
        <Item label="Ran">
          <span title={fullDate(r.ran_at)}>{timeAgo(r.ran_at)}</span>
        </Item>
      </dl>
      {r.error && (
        <p className="text-xs text-amber-700 dark:text-amber-400">
          {r.raw ? "The last run failed; showing an earlier one" : "Failed"}: {r.error}
        </p>
      )}
      {ports.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow className="text-xs hover:bg-transparent">
              <TableHead className="pl-0">Port</TableHead>
              <TableHead>Service</TableHead>
              <TableHead className="pr-0">Product</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {ports.map((p) => (
              <TableRow key={`${p.protocol}/${p.port}`} className="hover:bg-transparent">
                <TableCell className="pl-0 font-mono text-xs tabular-nums">
                  {p.port}/{p.protocol}
                </TableCell>
                <TableCell>{p.service ?? <span className="text-muted-foreground">—</span>}</TableCell>
                <TableCell className="pr-0 text-muted-foreground">{p.product ?? "—"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {r.raw && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Raw output</summary>
          <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-[11px] leading-relaxed">{r.raw}</pre>
        </details>
      )}
    </div>
  );
}

/** Empty state of the discovery cards; says so if the setting is off. */
function NothingAnnounced({ off, setting, children }: { off: boolean; setting: string; children: ReactNode }) {
  return (
    <p className="text-sm text-muted-foreground md:col-span-2">
      {off ? <>Turned off in Settings (&ldquo;{setting}&rdquo;).</> : children}
    </p>
  );
}

const routerNames: Record<string, string> = { deco: "Deco" };

/** `iot_device` -> `IoT device`. */
function clientTypeLabel(t: string): string {
  const labels: Record<string, string> = { iot_device: "IoT device", pc: "Computer", entertainment: "Entertainment" };
  return labels[t] ?? t.charAt(0).toUpperCase() + t.slice(1).replaceAll("_", " ");
}

function RouterCard({ device, className }: { device: Device; className?: string }) {
  const { data, error } = useDeviceRouter(device.id);
  const { data: scan } = useScanStatus();
  const kind = scan?.router?.kind;
  const empty = data && !data.client && !data.node;
  // Nothing to say without a router integration.
  if (!kind && (!data || empty)) return null;
  const title = (kind && routerNames[kind]) ?? "Router";
  const c = data?.client;
  const n = data?.node;
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
        <CardDescription>What the router reports about this device, as of its latest poll</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-2">
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {empty && (
          <p className="text-sm text-muted-foreground md:col-span-2">
            The {title} has not reported this device. Devices outside its network, and ones only lanlord&apos;s scan sees, are
            not in its client list.
          </p>
        )}
        {n && (
          <div className="min-w-0 space-y-2">
            <h3 className="text-sm font-medium">{title} unit{n.name ? `: ${n.name}` : ""}</h3>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
              {n.model && <Item label="Model">{n.model}</Item>}
              {n.role && <Item label="Role">{n.role === "main" ? "Main unit (gateway)" : "Satellite"}</Item>}
              {n.backhaul && <Item label="Backhaul">{n.backhaul === "wired" ? "Wired" : n.backhaul}</Item>}
              <Item label="Internet">{n.online ? "Online" : <span className="text-destructive">Offline</span>}</Item>
              <Item label="Clients">{n.clients}</Item>
              {n.firmware && <Item label="Firmware">{n.firmware}</Item>}
              {n.hardware && <Item label="Hardware">{n.hardware}</Item>}
              <Item label="Reported">
                <span title={fullDate(n.updated_at)}>{timeAgo(n.updated_at)}</span>
              </Item>
            </dl>
            {n.raw && <RawJson label="Unit as reported (JSON)" json={n.raw} />}
          </div>
        )}
        {c && (
          <div className="min-w-0 space-y-2">
            {n && <h3 className="text-sm font-medium">As a client</h3>}
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
              {c.name && <Item label="Name">{c.name}</Item>}
              {c.seen_at && (
                <Item label="Status">
                  {c.online ? "Connected" : "Not connected"}
                  {c.connection && c.online && <span className="text-muted-foreground"> · {c.connection === "wired" ? "Wired" : c.connection}</span>}
                </Item>
              )}
              {c.access_point && (
                <Item label="Connected to">
                  {c.access_point_device_id ? (
                    <Link to={`/devices/${c.access_point_device_id}`} className="underline-offset-4 hover:underline">
                      {c.access_point_name ?? c.access_point}
                    </Link>
                  ) : (
                    (c.access_point_name ?? <span className="font-mono text-xs">{c.access_point}</span>)
                  )}
                </Item>
              )}
              {c.client_type && <Item label="Kind">{clientTypeLabel(c.client_type)}</Item>}
              {c.ip && (
                <Item label="Address">
                  <span className="font-mono text-xs">{c.ip}</span>
                </Item>
              )}
              <Item label="Reservation">
                {c.reserved_ip ? <span className="font-mono text-xs">{c.reserved_ip}</span> : <span className="text-muted-foreground">none</span>}
              </Item>
              {c.seen_at && (
                <Item label="Last listed">
                  <span title={fullDate(c.seen_at)}>{timeAgo(c.seen_at)}</span>
                </Item>
              )}
            </dl>
            {c.raw && <RawJson label="Client as reported (JSON)" json={c.raw} />}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function RawJson({ label, json }: { label: string; json: string }) {
  let pretty = json;
  try {
    pretty = JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    // shown as stored
  }
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-muted-foreground hover:text-foreground">{label}</summary>
      <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-[11px] leading-relaxed">{pretty}</pre>
    </details>
  );
}

/** Common DHCP option codes (RFC 2132 and later), for the fingerprint tooltip. */
const dhcpOptions: Record<number, string> = {
  1: "subnet mask",
  2: "time offset",
  3: "router",
  6: "DNS servers",
  12: "host name",
  15: "domain name",
  26: "MTU",
  28: "broadcast address",
  31: "router discovery",
  33: "static routes",
  42: "NTP servers",
  43: "vendor specific",
  44: "NetBIOS name servers",
  46: "NetBIOS node type",
  47: "NetBIOS scope",
  50: "requested address",
  51: "lease time",
  53: "message type",
  54: "server",
  55: "parameter list",
  57: "maximum message size",
  58: "renewal time",
  59: "rebinding time",
  60: "vendor class",
  61: "client ID",
  81: "FQDN",
  95: "LDAP",
  108: "IPv6-only preferred",
  114: "captive portal",
  119: "domain search",
  121: "classless routes",
  249: "classless routes (Microsoft)",
  252: "proxy auto-config",
};

function DhcpCard({ device, className }: { device: Device; className?: string }) {
  const { data: clients, error } = useDeviceDhcp(device.id);
  const { data: settings } = useSettings();
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>DHCP</CardTitle>
        <CardDescription>What the device sends when it asks for an address</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 md:grid-cols-2">
        {error && <p className="text-sm text-destructive">{error.message}</p>}
        {clients?.length === 0 && (
          <NothingAnnounced off={settings?.dhcp_enabled === false} setting="Watch DHCP requests">
            No DHCP request from this device seen yet. Devices send one when they join or reconnect; renewals go to the router
            directly and are not seen.
          </NothingAnnounced>
        )}
        {clients?.map((c) => (
          <DhcpClientInfo key={c.mac} client={c} />
        ))}
      </CardContent>
    </Card>
  );
}

function DhcpClientInfo({ client: c }: { client: DhcpClient }) {
  return (
    <dl className="grid min-w-0 grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
      {c.os && (
        <Item label="OS">
          {c.os} <span className="text-muted-foreground">(from its {c.os_basis})</span>
        </Item>
      )}
      {c.hostname && <Item label="Host name">{c.hostname}</Item>}
      {c.fqdn && c.fqdn !== c.hostname && <Item label="FQDN">{c.fqdn}</Item>}
      {c.vendor_class && (
        <Item label="Vendor class">
          <span className="font-mono text-xs">{c.vendor_class}</span>
        </Item>
      )}
      {c.parameter_list && (
        <Item label="Fingerprint">
          <span className="font-mono text-xs break-all" title="Options the client asks for, in its order">
            {c.parameter_list.split(",").map((code, i) => (
              <span key={i} title={dhcpOptions[Number(code)] ?? `option ${code}`}>
                {i > 0 && ","}
                {code}
              </span>
            ))}
          </span>
        </Item>
      )}
      {c.requested_ip && (
        <Item label="Asked for">
          <span className="font-mono text-xs">{c.requested_ip}</span>
        </Item>
      )}
      <Item label="Last message">
        {c.message_type} <span title={fullDate(c.last_seen)}>{timeAgo(c.last_seen)}</span>
        <span className="text-muted-foreground">
          {" "}
          · {c.messages} {c.messages === 1 ? "message" : "messages"} since {timeAgo(c.first_seen)}
        </span>
      </Item>
      <Item label="MAC">
        <span className="font-mono text-xs">{c.mac}</span>
      </Item>
    </dl>
  );
}

import { useState, type FormEvent } from "react";
import type { Check, Settings } from "@/api/client";
import { useMqttStatus, useProbes, useScanStatus, useSettings, useSystemChecks, useUpdateSettings, handled } from "@/api/hooks";
import { Button } from "@/components/ui/button";
import { MqttHelp } from "@/components/MqttHelp";
import { mqttStatusText } from "@/lib/mqtt";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  dialogFormClassName,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { probeInfo, probeLabel } from "@/lib/probes";
import { cn } from "@/lib/utils";

export function SettingsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data } = useSettings();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Settings</DialogTitle>
        </DialogHeader>
        {/* Remount when opened/closed so the form starts from the saved values. */}
        {data ? (
          <SettingsForm key={String(open)} settings={data} onDone={() => onOpenChange(false)} />
        ) : (
          <DialogBody>
            <SettingsDescription />
            <p className="text-sm text-muted-foreground">Loading…</p>
          </DialogBody>
        )}
      </DialogContent>
    </Dialog>
  );
}

function SettingsDescription() {
  return (
    <DialogDescription>How often the network is scanned, when devices count as offline and how long history is kept.</DialogDescription>
  );
}

function SettingsForm({ settings, onDone }: { settings: Settings; onDone: () => void }) {
  const update = useUpdateSettings();
  const { data: scan } = useScanStatus();
  const [minutes, setMinutes] = useState(String(settings.scan_interval_secs / 60));
  const [offlineAfter, setOfflineAfter] = useState(String(settings.offline_after_sweeps));
  const [retention, setRetention] = useState(String(settings.retention_days));
  const [forgetRandom, setForgetRandom] = useState(String(settings.forget_random_mac_days));
  const [ssdp, setSsdp] = useState(settings.ssdp_enabled);
  const [mdns, setMdns] = useState(settings.mdns_enabled);
  const [dhcp, setDhcp] = useState(settings.dhcp_enabled);
  const [passive, setPassive] = useState(settings.passive_presence_enabled);
  const [routerMinutes, setRouterMinutes] = useState(String(settings.router_presence_max_minutes));
  const [zwavePing, setZwavePing] = useState(String(settings.zwave_ping_minutes));
  const [zwaveAlert, setZwaveAlert] = useState(String(settings.zwave_connection_alert_minutes));
  // The Z-Wave settings only matter with the integration set up (`zwave.url`).
  const { data: checks } = useSystemChecks();
  const zwave = checks?.some((c) => c.name === "zwave") ?? false;
  const [disabledProbes, setDisabledProbes] = useState(settings.disabled_probes);
  const [refreshHours, setRefreshHours] = useState(String(settings.probe_refresh_hours));
  const [localDomains, setLocalDomains] = useState(settings.local_domains.join(" "));
  const [ignoreList, setIgnoreList] = useState(settings.ignore_list.join(" "));
  const [vendorOverrides, setVendorOverrides] = useState(settings.vendor_overrides.map((o) => `${o.prefix} ${o.vendor}`).join("\n"));

  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    await update.mutateAsync({
      scan_interval_secs: Math.round(Number(minutes) * 60),
      offline_after_sweeps: Number(offlineAfter),
      retention_days: Number(retention),
      forget_random_mac_days: Number(forgetRandom),
      ssdp_enabled: ssdp,
      mdns_enabled: mdns,
      dhcp_enabled: dhcp,
      passive_presence_enabled: passive,
      router_presence_max_minutes: Number(routerMinutes),
      zwave_ping_minutes: Number(zwavePing),
      zwave_connection_alert_minutes: Number(zwaveAlert),
      disabled_probes: disabledProbes,
      probe_refresh_hours: Number(refreshHours),
      local_domains: localDomains.split(/[\s,]+/).filter(Boolean),
      ignore_list: ignoreList.split(/[\s,]+/).filter(Boolean),
      vendor_overrides: parseVendorOverrides(vendorOverrides),
    });
    onDone();
  });

  const offlineMinutes = Number(minutes) * Number(offlineAfter);
  // The server refuses an interval shorter than a sweep; round up to the input's half-minute steps.
  const sweepSecs = scan?.estimated_sweep_secs ?? 0;
  const minMinutes = Math.max(0.5, Math.ceil(sweepSecs / 30) / 2);

  return (
    <form onSubmit={submit} className={dialogFormClassName}>
      <DialogBody className="block space-y-4">
        <SettingsDescription />
        <SystemStatus />
        <MqttSection />
        <div className="space-y-1.5">
          <Label htmlFor="interval">Scan every (minutes)</Label>
          <Input id="interval" type="number" min={minMinutes} max={1440} step={0.5} required value={minutes} onChange={(e) => setMinutes(e.target.value)} />
          {minMinutes > 0.5 && (
            <p className="text-xs text-muted-foreground">
              A scan of {scan?.cidr} takes up to about {minMinutes} minutes, so it cannot run more often than that.
            </p>
          )}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="offline">Mark offline after missed scans</Label>
          <Input id="offline" type="number" min={1} max={100} step={1} required value={offlineAfter} onChange={(e) => setOfflineAfter(e.target.value)} />
          {offlineMinutes > 0 && (
            <p className="text-xs text-muted-foreground">
              A device goes offline about {offlineMinutes} minutes after it was last seen. Phones that sleep often miss single scans.
            </p>
          )}
        </div>
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox className="mt-0.5" checked={passive} onCheckedChange={(v) => setPassive(v)} />
          <span>
            <span className="block text-sm font-medium">Notice devices between scans</span>
            <span className="block text-xs text-muted-foreground">
              Counts the ARP, DHCP, Bonjour and UPnP traffic devices send as a sighting: a device that sleeps through scans stays
              online, one that comes back shows up within a couple of minutes, and new devices appear before the next scan.
            </span>
          </span>
        </label>
        <div className="space-y-1.5">
          <Label htmlFor="router-presence">Trust the router's "online" alone for (minutes)</Label>
          <Input
            id="router-presence"
            type="number"
            min={0}
            max={10080}
            step={1}
            required
            value={routerMinutes}
            onChange={(e) => setRouterMinutes(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            Routers can keep a device "online" long after it left. A device the router lists as online, but that has not answered
            a scan or been noticed in this time (and whose router status did not just turn on), is not counted as seen. 0 always
            trusts the router.
          </p>
        </div>
        {zwave && (
          <>
            <div className="space-y-1.5">
              <Label htmlFor="zwave-ping">Ping Z-Wave devices every (minutes)</Label>
              <Input
                id="zwave-ping"
                type="number"
                min={0}
                max={1440}
                step={1}
                required
                value={zwavePing}
                onChange={(e) => setZwavePing(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                Z-Wave JS only notices that a device is gone when talking to it fails, so an unplugged switch nothing talks to
                stays alive. A ping finds it; a device that does not answer is marked dead (in Home Assistant too) until it is
                heard again. Battery devices that sleep are not pinged. 0 turns pinging off.
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="zwave-alert">Alert when Z-Wave JS UI is unreachable for (minutes)</Label>
              <Input
                id="zwave-alert"
                type="number"
                min={0}
                max={10080}
                step={1}
                required
                value={zwaveAlert}
                onChange={(e) => setZwaveAlert(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                While lanlord cannot reach Z-Wave JS UI, Z-Wave devices keep their last state. Sent to alert channels that take
                integration alerts. 0 sends none.
              </p>
            </div>
          </>
        )}
        <div className="space-y-1.5">
          <Label htmlFor="retention">Keep history for (days)</Label>
          <Input id="retention" type="number" min={1} max={3650} step={1} required value={retention} onChange={(e) => setRetention(e.target.value)} />
          <p className="text-xs text-muted-foreground">Older events (presence and IP changes) are deleted. Devices are kept.</p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="forget-random">Forget random-MAC devices offline for (days)</Label>
          <Input id="forget-random" type="number" min={0} max={3650} step={1} required value={forgetRandom} onChange={(e) => setForgetRandom(e.target.value)} />
          <p className="text-xs text-muted-foreground">
            Phones and laptops leave a device behind when they change their private MAC. Those you never named, marked or edited are
            deleted. 0 keeps them.
          </p>
        </div>
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox className="mt-0.5" checked={ssdp} onCheckedChange={(v) => setSsdp(v)} />
          <span>
            <span className="block text-sm font-medium">Ask UPnP devices who they are (SSDP)</span>
            <span className="block text-xs text-muted-foreground">
              Listens for UPnP announcements and reads the devices' descriptions: names, manufacturers and models of TVs, speakers,
              printers, …
            </span>
          </span>
        </label>
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox className="mt-0.5" checked={mdns} onCheckedChange={(v) => setMdns(v)} />
          <span>
            <span className="block text-sm font-medium">Listen to Bonjour (mDNS)</span>
            <span className="block text-xs text-muted-foreground">
              Collects the host names and services devices announce, and asks them after every scan: names of Macs, Google and
              AirPlay speakers, printers, …
            </span>
          </span>
        </label>
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox className="mt-0.5" checked={dhcp} onCheckedChange={(v) => setDhcp(v)} />
          <span>
            <span className="block text-sm font-medium">Watch DHCP requests</span>
            <span className="block text-xs text-muted-foreground">
              Reads the host name and fingerprint devices send when they join the network, to name them and guess their operating
              system.
            </span>
          </span>
        </label>
        <div className="space-y-1.5">
          <Label htmlFor="local-domains">Local domains</Label>
          <Input
            id="local-domains"
            placeholder="ferner.home"
            value={localDomains}
            onChange={(e) => setLocalDomains(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            Removed from the end of automatic names, so nas.ferner.home shows as nas. Separate several with spaces. lan, local,
            home.arpa, fritz.box and other common ones, and this server's DNS search domains, are removed anyway.
          </p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="ignore-list">Ignore</Label>
          <Input
            id="ignore-list"
            placeholder="aa:bb:cc:dd:ee:ff 172.17.0.0/16"
            value={ignoreList}
            onChange={(e) => setIgnoreList(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            MACs, addresses and subnets not to track, separated by spaces: Docker bridges, a neighbor's access point, a test range.
            Nothing new is added for them. Devices that match are hidden, with their history kept, until you remove the entry.
          </p>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="vendor-overrides">Vendor names</Label>
          <Textarea
            id="vendor-overrides"
            rows={3}
            placeholder={"BC:24:11 Proxmox VM\n52:54:00 QEMU VM"}
            className="font-mono text-xs"
            value={vendorOverrides}
            onChange={(e) => setVendorOverrides(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            One per line: a MAC prefix (2 to 12 hex digits), then the vendor to show for MACs that start with it. Ahead of the
            built-in list; also names private MACs such as Docker's 02:42.
          </p>
        </div>
        <ProbeSettings
          disabled={disabledProbes}
          onChange={setDisabledProbes}
          refreshHours={refreshHours}
          onRefreshHoursChange={setRefreshHours}
        />
        {update.error && <p className="text-sm text-destructive">{update.error.message}</p>}
      </DialogBody>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onDone}>
          Cancel
        </Button>
        <Button type="submit" disabled={update.isPending}>
          Save
        </Button>
      </DialogFooter>
    </form>
  );
}

/** One switch per active probe this server has; a probe that cannot run here says why. */
const stateText: Record<Check["state"], string> = {
  pending: "Starting",
  ok: "Works",
  limited: "Limited",
  failed: "Not working",
  off: "Off",
};

/** Whether devices can be published over MQTT; the broker is set in the configuration file. */
function MqttSection() {
  const { data } = useMqttStatus();
  return (
    <section className="space-y-1 rounded-md border p-3" aria-label="MQTT">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-medium">MQTT</h3>
        <MqttHelp />
      </div>
      <p className={cn("text-xs text-muted-foreground", data?.configured && !data.connected && "text-destructive")}>
        {mqttStatusText(data)}
      </p>
    </section>
  );
}

/** What works on this server and what does not; probes are listed with their switches below. */
function SystemStatus() {
  const { data: checks } = useSystemChecks();
  const parts = checks?.filter((c) => !c.name.startsWith("probe:"));
  if (!parts?.length) return null;
  const notes = parts.filter((c) => c.state !== "ok");
  const working = parts.filter((c) => c.state === "ok");
  return (
    <section className="space-y-2 rounded-md border p-3" aria-label="System status">
      <h3 className="text-sm font-medium">{notes.length ? "System status" : "Everything works"}</h3>
      {notes.map((c) => (
        <div key={c.name} className="text-xs">
          <span
            className={cn(
              "font-medium",
              c.state === "failed" && "text-destructive",
              c.state === "limited" && "text-amber-700 dark:text-amber-400",
            )}
          >
            {c.label}: {stateText[c.state].toLowerCase()}
          </span>
          {c.detail && <span className="block text-muted-foreground">{c.detail}</span>}
        </div>
      ))}
      {working.length > 0 && (
        <p className="text-xs text-muted-foreground" title={working.map((c) => `${c.label}: ${c.detail ?? "works"}`).join("\n")}>
          {notes.length ? "Working: " : ""}
          {working.map((c) => c.label).join(", ")}
        </p>
      )}
    </section>
  );
}

function ProbeSettings({
  disabled,
  onChange,
  refreshHours,
  onRefreshHoursChange,
}: {
  disabled: string[];
  onChange: (disabled: string[]) => void;
  refreshHours: string;
  onRefreshHoursChange: (hours: string) => void;
}) {
  const { data: probes } = useProbes();
  if (!probes?.length) return null;
  const toggle = (name: string, on: boolean) => onChange(on ? disabled.filter((n) => n !== name) : [...disabled, name]);
  return (
    <fieldset className="space-y-3">
      <legend className="text-sm font-medium">Active probes</legend>
      <p className="-mt-1 text-xs text-muted-foreground">
        Ask each device directly what it is: when it is first seen, again every few hours (below), and when you press Rescan.
        One device at a time.
      </p>
      {probes.map((p) => {
        const unavailable = p.readiness === "unavailable";
        return (
          <label key={p.name} className={cn("flex items-start gap-2.5", unavailable ? "cursor-not-allowed" : "cursor-pointer")}>
            <Checkbox
              className="mt-0.5"
              checked={!unavailable && !disabled.includes(p.name)}
              disabled={unavailable}
              onCheckedChange={(v) => toggle(p.name, v)}
            />
            <span>
              <span className={cn("block text-sm font-medium", unavailable && "text-muted-foreground")}>{probeLabel(p.name)}</span>
              {probeInfo[p.name] && <span className="block text-xs text-muted-foreground">{probeInfo[p.name].description}</span>}
              {p.problem && (
                <span className={cn("mt-1 block text-xs", unavailable ? "text-destructive" : "text-amber-700 dark:text-amber-400")}>
                  {unavailable ? "Cannot run: " : "Limited: "}
                  {p.problem}
                </span>
              )}
            </span>
          </label>
        );
      })}
      <div className="space-y-1.5">
        <Label htmlFor="probe-refresh">Probe online devices again every (hours)</Label>
        <Input
          id="probe-refresh"
          type="number"
          min={0}
          max={8760}
          step={1}
          required
          value={refreshHours}
          onChange={(e) => onRefreshHoursChange(e.target.value)}
        />
        <p className="text-xs text-muted-foreground">
          So that changes show: ports that opened or closed are recorded as events, and new open ports can be alerted on. 0
          probes a device only when it is first seen and on Rescan.
        </p>
      </div>
    </fieldset>
  );
}

/** `PREFIX Vendor name` lines; the server checks them and says which one is wrong. */
function parseVendorOverrides(text: string): Settings["vendor_overrides"] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [prefix, ...vendor] = line.split(/\s+/);
      return { prefix, vendor: vendor.join(" ") };
    });
}

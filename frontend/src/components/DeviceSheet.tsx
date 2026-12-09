import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Info as InfoIcon, Trash2 } from "lucide-react";
import type { Device, DeviceType } from "@/api/client";
import {
  useConnectedDevices,
  useCreateDevice,
  useDeleteDevice,
  useDeviceAlertChannels,
  useMqttStatus,
  useScanStatus,
  useSettings,
  useUpdateDevice,
  handled,
} from "@/api/hooks";
import { displayName, fullDate, isRandomMac, randomMacHint, timeAgo } from "@/format";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LocationSelect } from "@/components/LocationSelect";
import { ConnectedToSelect } from "@/components/ConnectedToSelect";
import { TagInput } from "@/components/TagInput";
import { DeviceTypeSelect } from "@/components/DeviceTypeSelect";
import { Button, buttonVariants } from "@/components/ui/button";
import { MqttHelp } from "@/components/MqttHelp";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { isTracked } from "@/lib/device";

/**
 * Side panel to edit a device, or to add one by hand (`device === null`).
 * The parent keeps `device` set while the panel animates closed.
 */
export function DeviceSheet({
  open,
  onOpenChange,
  device,
  onDeleted,
  detailsLink = true,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  device: Device | null;
  onDeleted?: () => void;
  /** Off on the device page itself. */
  detailsLink?: boolean;
}) {
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader className="border-b">
          <SheetTitle>{device ? "Edit device" : "Add device"}</SheetTitle>
          <SheetDescription>
            {device ? displayName(device) : "Add a device that the scanner has not found yet."}
          </SheetDescription>
        </SheetHeader>
        {/* Remount per device so the form starts from its current values. */}
        <DeviceForm key={device?.id ?? "new"} device={device} onDone={() => onOpenChange(false)} onDeleted={onDeleted} detailsLink={detailsLink} />
      </SheetContent>
    </Sheet>
  );
}

function DeviceForm({
  device,
  onDone,
  onDeleted,
  detailsLink,
}: {
  device: Device | null;
  onDone: () => void;
  onDeleted?: () => void;
  detailsLink: boolean;
}) {
  const isNew = device === null;
  const [name, setName] = useState(device?.name ?? "");
  const [locationId, setLocationId] = useState<number | null>(device?.location_id ?? null);
  const [connectedTo, setConnectedTo] = useState<number | null>(device?.connected_to_id ?? null);
  const [port, setPort] = useState(device?.connected_port ?? "");
  // Untouched: left out of the update, so a link the router set stays the router's.
  const [linkDirty, setLinkDirty] = useState(false);
  const [comments, setComments] = useState(device?.comments ?? "");
  const [webUrl, setWebUrl] = useState(device?.web_url ?? "");
  const [staticIp, setStaticIp] = useState(device?.static_ip ?? false);
  // Automatic: the router's DHCP reservations decide; any click makes it the user's choice.
  const [staticIpAuto, setStaticIpAuto] = useState(device?.static_ip_source !== "user");
  const { data: scanStatus } = useScanStatus();
  const router = scanStatus?.router ?? null;
  const [watched, setWatched] = useState(device?.watched ?? false);
  const [mqttPublish, setMqttPublish] = useState(device?.mqtt_publish ?? false);
  const { data: mqtt } = useMqttStatus();
  // Empty: the global grace period.
  const [grace, setGrace] = useState(device?.alert_grace_minutes != null ? String(device.alert_grace_minutes) : "");
  const { data: settings } = useSettings();
  // Where its down/up alerts go, as saved (the sheet is for admins, who may list channels).
  const { data: alertChannels } = useDeviceAlertChannels(device && device.watched ? device.id : null);
  // Devices added by hand are known; the API defaults to that too.
  const [known, setKnown] = useState(device?.known ?? true);
  const [tags, setTags] = useState<string[]>(device?.tags ?? []);
  const [deviceType, setDeviceType] = useState<DeviceType | null>(device?.device_type_user ?? null);
  const [macs, setMacs] = useState("");
  const [ip, setIp] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);
  // Neither on the network nor a Z-Wave node (e.g. an unmanaged switch): no IP, status or alerts.
  const noMac = isNew ? macs.trim() === "" : !isTracked(device);
  // Asked for when the delete dialog opens: a device others are connected to cannot be deleted.
  const { data: connected = [] } = useConnectedDevices(confirmDelete && device ? device.id : null);

  const create = useCreateDevice();
  const update = useUpdateDevice();
  const remove = useDeleteDevice();
  const error = create.error ?? update.error;
  const busy = create.isPending || update.isPending;

  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    const fields = {
      name: name.trim() || null,
      location_id: locationId,
      comments: comments.trim() || null,
      web_url: webUrl.trim() || null,
      watched: watched && !noMac,
      mqtt_publish: mqttPublish && !noMac,
      alert_grace_minutes: grace.trim() === "" ? null : Number(grace),
      known,
      tags,
      device_type: deviceType,
    };
    if (isNew) {
      await create.mutateAsync({
        ...fields,
        // Unchecked leaves it to the router.
        static_ip: !staticIpAuto && staticIp,
        macs: macs.split(/[\s,]+/).filter(Boolean),
        ip: noMac ? null : ip.trim() || null,
        ...(connectedTo !== null ? { connected_to_id: connectedTo, connected_port: port.trim() || null } : {}),
      });
    } else {
      // Automatic and unchanged: leave it out, so a router-set value stays the router's.
      const staticIpField = !staticIpAuto ? { static_ip: staticIp } : device.static_ip_source === "user" ? { static_ip: null } : {};
      const linkFields = linkDirty ? { connected_to_id: connectedTo, connected_port: connectedTo === null ? null : port.trim() || null } : {};
      await update.mutateAsync({ id: device.id, body: { ...fields, ...staticIpField, ...linkFields } });
    }
    onDone();
  });

  const del = handled(async () => {
    if (!device) return;
    await remove.mutateAsync(device.id);
    setConfirmDelete(false);
    onDone();
    onDeleted?.();
  });

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col">
      <div className="flex-1 space-y-5 overflow-y-auto p-4">
        {device && (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg bg-muted/60 p-3 text-xs">
            <Info label="Status">
              {noMac ? (
                <span className="text-muted-foreground" title="No MAC address or Z-Wave node: never seen">
                  —
                </span>
              ) : (
                <span className={device.online ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"}>
                  {device.online ? "Online" : "Offline"}
                </span>
              )}
            </Info>
            <Info label={device.ips.length > 1 ? "IP addresses" : "IP address"}>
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
            </Info>
            <Info label={device.macs.length > 1 ? "MACs" : "MAC"}>
              {device.macs.map((m) => (
                <div key={m} className="flex items-center gap-1">
                  <span className="font-mono">{m}</span>
                  <CopyButton value={m} label="Copy MAC address" />
                  {isRandomMac(m) && (
                    <span className="ml-1.5 text-amber-600 dark:text-amber-400" title={randomMacHint}>
                      random
                    </span>
                  )}
                </div>
              ))}
            </Info>
            <Info label="Vendor">{device.vendor ?? "—"}</Info>
            <Info label="First seen">
              <span title={fullDate(device.first_seen)}>{timeAgo(device.first_seen)}</span>
            </Info>
            <Info label="Last seen">
              <span title={fullDate(device.last_seen)}>{timeAgo(device.last_seen)}</span>
            </Info>
          </dl>
        )}

        {device && detailsLink && (
          <Link to={`/devices/${device.id}`} className={buttonVariants({ variant: "outline", className: "w-full" })}>
            <InfoIcon /> Details
          </Link>
        )}

        {isNew && (
          <>
            <Field
              label="MAC address(es)"
              htmlFor="macs"
              hint="Separate several with spaces or commas. Leave empty for a device that is never on the network, such as an unmanaged switch; it then needs a name."
            >
              <Input id="macs" className="font-mono" value={macs} onChange={(e) => setMacs(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" />
            </Field>
            {!noMac && (
              <Field label="IP address" htmlFor="ip">
                <Input id="ip" className="font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.1.20" />
              </Field>
            )}
          </>
        )}

        <Field
          label="Name"
          htmlFor="name"
          hint={
            device?.name && device.name_source !== "user"
              ? `Filled in automatically (${device.name_source}). Editing it keeps your name.`
              : "Leave empty to let automatic sources (router, mDNS, …) fill it in."
          }
        >
          <Input id="name" required={noMac} value={name} onChange={(e) => setName(e.target.value)} placeholder="Living room speaker" />
        </Field>

        <Field label="Type" htmlFor="device-type">
          <DeviceTypeSelect
            id="device-type"
            value={deviceType}
            inferred={device?.device_type_inferred ?? null}
            onChange={setDeviceType}
          />
        </Field>

        <Field label="Location" htmlFor="location">
          <LocationSelect id="location" value={locationId} onChange={setLocationId} />
        </Field>

        <Field
          label="Connected to"
          htmlFor="connected-to"
          hint={
            !linkDirty && device?.connected_source === "router"
              ? `Filled in from the router (${router?.kind ?? "router"}) for Wi-Fi. Choosing a device here keeps your choice.`
              : !linkDirty && device?.connected_source === "user" && router
                ? "Set by you. Choose “Not set” to let the router fill in Wi-Fi again."
                : "The switch, router or access point it is plugged into. Add an unmanaged switch as a device without a MAC."
          }
        >
          <div className="flex gap-2">
            <ConnectedToSelect
              id="connected-to"
              value={connectedTo}
              exclude={device?.id}
              onChange={(v) => {
                setConnectedTo(v);
                if (v === null) setPort("");
                setLinkDirty(true);
              }}
            />
            <Input
              aria-label="Port"
              className="w-24"
              placeholder="Port"
              maxLength={50}
              disabled={connectedTo === null}
              value={port}
              onChange={(e) => {
                setPort(e.target.value);
                setLinkDirty(true);
              }}
            />
          </div>
        </Field>

        <Field label="Tags" htmlFor="tags" hint="Type to pick a tag or add a new one.">
          <TagInput id="tags" value={tags} onChange={setTags} />
        </Field>

        <Field label="Web UI" htmlFor="web-url" hint="Its admin page, shown as a link. http:// is added if you leave out the scheme.">
          <Input
            id="web-url"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://192.168.1.20:8443/"
            maxLength={2048}
            value={webUrl}
            onChange={(e) => setWebUrl(e.target.value)}
          />
        </Field>

        <Field label="Comments" htmlFor="comments">
          <Textarea id="comments" className="min-h-20" value={comments} onChange={(e) => setComments(e.target.value)} />
        </Field>

        <div className="space-y-3">
          <CheckboxField checked={known} onChange={setKnown} label="Known" hint="You recognize this device. Unknown devices are flagged in the list." />
          <CheckboxField
            checked={staticIp}
            onChange={(v) => {
              setStaticIp(v);
              setStaticIpAuto(false);
            }}
            label="Static IP"
            hint={
              staticIpAuto && device?.static_ip_source === "router" ? (
                `From a DHCP reservation on the router (${router?.kind ?? "router"}).`
              ) : !staticIpAuto && router ? (
                <>
                  Set by you; the router's reservations no longer change it.{" "}
                  <button
                    type="button"
                    className="text-primary underline-offset-2 hover:underline"
                    onClick={() => {
                      setStaticIpAuto(true);
                      setStaticIp(device?.static_ip_source === "router" ? device.static_ip : false);
                    }}
                  >
                    Follow the router
                  </button>
                </>
              ) : router ? (
                "Filled in from the router's DHCP reservations."
              ) : (
                "The address is reserved for this device."
              )
            }
          />
          {!noMac && (
            <CheckboxField checked={watched} onChange={setWatched} label="Watched" hint="Send alerts when this device goes down or comes back." />
          )}
          {!noMac && (
            <div className="flex items-start justify-between gap-2">
              <CheckboxField
                checked={mqttPublish}
                onChange={setMqttPublish}
                label="Publish to MQTT"
                hint={
                  mqtt && !mqtt.configured
                    ? "Publish whether it is home, e.g. for Home Assistant. lanlord has no MQTT broker set up yet: see ⓘ."
                    : "Publish whether it is home, e.g. for Home Assistant to see who is home. Sends no alerts."
                }
              />
              <MqttHelp />
            </div>
          )}
          {watched && !noMac && (
            <div className="space-y-1.5 pl-6.5">
              <Label htmlFor="grace">Alert after offline for (minutes)</Label>
              <Input
                id="grace"
                type="number"
                min={0}
                max={10080}
                step={1}
                className="w-40"
                value={grace}
                onChange={(e) => setGrace(e.target.value)}
                placeholder={settings ? `Default (${settings.alert_down_grace_minutes})` : "Default"}
              />
              <p className="text-xs text-muted-foreground">Leave empty to use the default from Alerts.</p>
              {alertChannels &&
                (alertChannels.length ? (
                  <p className="text-xs text-muted-foreground" data-testid="alert-channels">
                    Down/up alerts go to: {alertChannels.map((c) => c.name).join(", ")}.
                  </p>
                ) : (
                  <p className="text-xs text-destructive" data-testid="alert-channels">
                    No channel gets this device's down/up alerts. Check the channels in Alerts.
                  </p>
                ))}
            </div>
          )}
        </div>

        {error && <p className="text-sm text-destructive">{error.message}</p>}
      </div>

      <SheetFooter className="flex-row border-t">
        {!isNew && (
          <Button type="button" variant="destructive" onClick={() => setConfirmDelete(true)}>
            <Trash2 /> Delete
          </Button>
        )}
        <div className="ml-auto flex gap-2">
          <Button type="button" variant="outline" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {isNew ? "Add device" : "Save"}
          </Button>
        </div>
      </SheetFooter>

      {device && (
        <ConfirmDialog
          open={confirmDelete}
          onOpenChange={(o) => {
            setConfirmDelete(o);
            if (!o) remove.reset();
          }}
          title={connected.length > 0 ? `${displayName(device)} cannot be deleted` : `Delete ${displayName(device)}?`}
          blocked={connected.length > 0}
          description={
            connected.length > 0 ? (
              <>
                {connected.length === 1 ? "A device is" : `${connected.length} devices are`} connected to it. Move{" "}
                {connected.length === 1 ? "it" : "them"} to another device first:{" "}
                {connected.map((c, i) => (
                  <span key={c.id}>
                    {i > 0 && ", "}
                    <Link to={`/devices/${c.id}`} className="text-primary underline-offset-2 hover:underline">
                      {displayName(c)}
                    </Link>
                  </span>
                ))}
                .
              </>
            ) : (
              "Its MAC addresses and history are deleted too. If it is still on the network, the next scan adds it again as a new device."
            )
          }
          onConfirm={() => del()}
          pending={remove.isPending}
          error={remove.error?.message}
        />
      )}
    </form>
  );
}

function Info({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

function Field({ label, htmlFor, hint, children }: { label: string; htmlFor: string; hint?: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={htmlFor}>{label}</Label>
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

function CheckboxField({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint: ReactNode }) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5">
      <Checkbox className="mt-0.5" checked={checked} onCheckedChange={(v) => onChange(v)} />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-muted-foreground">{hint}</span>
      </span>
    </label>
  );
}

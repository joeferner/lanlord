import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { History, Trash2 } from "lucide-react";
import type { Device, DeviceType } from "@/api/client";
import { useCreateDevice, useDeleteDevice, useScanStatus, useSettings, useUpdateDevice, handled } from "@/api/hooks";
import { displayName, fullDate, isRandomMac, randomMacHint, timeAgo } from "@/format";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LocationSelect } from "@/components/LocationSelect";
import { TagInput } from "@/components/TagInput";
import { DeviceTypeSelect } from "@/components/DeviceTypeSelect";
import { Button, buttonVariants } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";

/**
 * Side panel to edit a device, or to add one by hand (`device === null`).
 * The parent keeps `device` set while the panel animates closed.
 */
export function DeviceSheet({
  open,
  onOpenChange,
  device,
  onDeleted,
  historyLink = true,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  device: Device | null;
  onDeleted?: () => void;
  /** Off on the history page itself. */
  historyLink?: boolean;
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
        <DeviceForm key={device?.id ?? "new"} device={device} onDone={() => onOpenChange(false)} onDeleted={onDeleted} historyLink={historyLink} />
      </SheetContent>
    </Sheet>
  );
}

function DeviceForm({
  device,
  onDone,
  onDeleted,
  historyLink,
}: {
  device: Device | null;
  onDone: () => void;
  onDeleted?: () => void;
  historyLink: boolean;
}) {
  const isNew = device === null;
  const [name, setName] = useState(device?.name ?? "");
  const [locationId, setLocationId] = useState<number | null>(device?.location_id ?? null);
  const [comments, setComments] = useState(device?.comments ?? "");
  const [staticIp, setStaticIp] = useState(device?.static_ip ?? false);
  // Automatic: the router's DHCP reservations decide; any click makes it the user's choice.
  const [staticIpAuto, setStaticIpAuto] = useState(device?.static_ip_source !== "user");
  const { data: scanStatus } = useScanStatus();
  const router = scanStatus?.router ?? null;
  const [watched, setWatched] = useState(device?.watched ?? false);
  // Empty: the global grace period.
  const [grace, setGrace] = useState(device?.alert_grace_minutes != null ? String(device.alert_grace_minutes) : "");
  const { data: settings } = useSettings();
  // Devices added by hand are known; the API defaults to that too.
  const [known, setKnown] = useState(device?.known ?? true);
  const [tags, setTags] = useState<string[]>(device?.tags ?? []);
  const [deviceType, setDeviceType] = useState<DeviceType | null>(device?.device_type_user ?? null);
  const [macs, setMacs] = useState("");
  const [ip, setIp] = useState("");
  const [confirmDelete, setConfirmDelete] = useState(false);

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
      watched,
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
        ip: ip.trim() || null,
      });
    } else {
      // Automatic and unchanged: leave it out, so a router-set value stays the router's.
      const staticIpField = !staticIpAuto ? { static_ip: staticIp } : device.static_ip_source === "user" ? { static_ip: null } : {};
      await update.mutateAsync({ id: device.id, body: { ...fields, ...staticIpField } });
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
              <span className={device.online ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"}>
                {device.online ? "Online" : "Offline"}
              </span>
            </Info>
            <Info label="IP address">
              <span className="inline-flex items-center gap-1">
                <span className="font-mono">{device.ip ?? "—"}</span>
                {device.ip && <CopyButton value={device.ip} label="Copy IP address" />}
              </span>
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

        {device && historyLink && (
          <Link to={`/devices/${device.id}`} className={buttonVariants({ variant: "outline", className: "w-full" })}>
            <History /> History
          </Link>
        )}

        {isNew && (
          <>
            <Field label="MAC address(es)" htmlFor="macs" hint="Separate several with spaces or commas.">
              <Input id="macs" className="font-mono" required value={macs} onChange={(e) => setMacs(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" />
            </Field>
            <Field label="IP address" htmlFor="ip">
              <Input id="ip" className="font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.1.20" />
            </Field>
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
          <Input id="name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Living room speaker" />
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

        <Field label="Tags" htmlFor="tags" hint="Type to pick a tag or add a new one.">
          <TagInput id="tags" value={tags} onChange={setTags} />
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
          <CheckboxField checked={watched} onChange={setWatched} label="Watched" hint="Send alerts when this device goes down or comes back." />
          {watched && (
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
          title={`Delete ${displayName(device)}?`}
          description="Its MAC addresses and history are deleted too. If it is still on the network, the next scan adds it again as a new device."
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

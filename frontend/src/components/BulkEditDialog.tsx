import { useState } from "react";
import type { BulkUpdateDevices, Device, DeviceType } from "@/api/client";
import { useBulkUpdateDevices, useLocations } from "@/api/hooks";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { TagInput } from "@/components/TagInput";
import { Button } from "@/components/ui/button";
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
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Toggle } from "@/components/ui/toggle";
import { deviceTypes } from "@/deviceTypes";
import { bulkSummary, type BulkSummary } from "@/lib/bulk";
import { isTracked } from "@/lib/device";

/** The select value that leaves a field as each device has it. */
const KEEP = "keep";
/** The type select's value for automatic detection. */
const AUTO = "auto";

/** Sets location, flags, type and tags on several devices at once. */
export function BulkEditDialog({
  open,
  onOpenChange,
  devices,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The devices to change. */
  devices: Device[];
  onDone: (summary: BulkSummary) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        {/* Mounted on each open, so every field starts at "leave as is". */}
        <BulkEditForm
          devices={devices}
          onCancel={() => onOpenChange(false)}
          onDone={(s) => {
            onDone(s);
            onOpenChange(false);
          }}
        />
      </DialogContent>
    </Dialog>
  );
}

function BulkEditForm({
  devices,
  onCancel,
  onDone,
}: {
  devices: Device[];
  onCancel: () => void;
  onDone: (summary: BulkSummary) => void;
}) {
  const { data: locations = [] } = useLocations();
  const update = useBulkUpdateDevices();
  const [location, setLocation] = useState(KEEP);
  const [known, setKnown] = useState(KEEP);
  const [watched, setWatched] = useState(KEEP);
  const [type, setType] = useState(KEEP);
  const [addTags, setAddTags] = useState<string[]>([]);
  const [removeTags, setRemoveTags] = useState<string[]>([]);

  // Tags some selected device has, the ones that can be removed.
  const present = [...new Set(devices.flatMap((d) => d.tags))].sort((a, b) =>
    a.localeCompare(b, undefined, { sensitivity: "base" }),
  );

  const body: BulkUpdateDevices = { ids: devices.map((d) => d.id) };
  if (location !== KEEP) body.location_id = location === "none" ? null : Number(location);
  if (known !== KEEP) body.known = known === "yes";
  if (watched !== KEEP) body.watched = watched === "yes";
  if (type !== KEEP) body.device_type = type === AUTO ? null : (type as DeviceType);
  if (addTags.length > 0) body.add_tags = addTags;
  if (removeTags.length > 0) body.remove_tags = removeTags;
  const changes = Object.keys(body).length > 1;

  const locationItems: Record<string, string> = { [KEEP]: "Leave as is", none: "No location" };
  for (const l of locations) locationItems[String(l.id)] = l.name;
  const typeItems: Record<string, string> = { [KEEP]: "Leave as is", [AUTO]: "Automatic" };
  for (const [t, { label }] of Object.entries(deviceTypes)) typeItems[t] = label;
  const noMac = devices.filter((d) => !isTracked(d)).length;
  const n = devices.length;

  return (
    <form
      className={dialogFormClassName}
      onSubmit={(e) => {
        e.preventDefault();
        if (!changes) return;
        update.mutate(body, {
          onSuccess: (r) => onDone(bulkSummary(`Updated ${r.updated} device${r.updated === 1 ? "" : "s"}`, r.skipped, devices)),
        });
      }}
    >
      <DialogHeader>
        <DialogTitle>
          Edit {n} device{n === 1 ? "" : "s"}
        </DialogTitle>
      </DialogHeader>

      <DialogBody>
        <DialogDescription>Only the fields you change are applied; the rest stay as each device has them.</DialogDescription>
        <div className="grid gap-2">
          <Label htmlFor="bulk-location">Location</Label>
          <Select items={locationItems} value={location} onValueChange={(v) => setLocation(v ?? KEEP)}>
            <SelectTrigger id="bulk-location" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={KEEP}>Leave as is</SelectItem>
              <SelectSeparator />
              <SelectItem value="none">No location</SelectItem>
              {locations.map((l) => (
                <SelectItem key={l.id} value={String(l.id)}>
                  {l.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="grid grid-cols-2 gap-4">
          <YesNo id="bulk-known" label="Known" yes="Known" no="Unknown" value={known} onChange={setKnown} />
          <YesNo id="bulk-watched" label="Watched" yes="Watched" no="Not watched" value={watched} onChange={setWatched} />
        </div>
        {watched === "yes" && noMac > 0 && (
          <p className="-mt-2 text-xs text-muted-foreground">
            {noMac} of them {noMac === 1 ? "has" : "have"} no MAC address and cannot be watched; {noMac === 1 ? "it is" : "they are"} skipped.
          </p>
        )}

        <div className="grid gap-2">
          <Label htmlFor="bulk-type">Type</Label>
          <Select items={typeItems} value={type} onValueChange={(v) => setType(v ?? KEEP)}>
            <SelectTrigger id="bulk-type" className="w-full">
              <SelectValue>
                {(v: string) => (
                  <span className="flex items-center gap-2">
                    {v !== KEEP && v !== AUTO && <DeviceTypeIcon type={v as DeviceType} />}
                    {typeItems[v]}
                  </span>
                )}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={KEEP}>Leave as is</SelectItem>
              <SelectSeparator />
              <SelectItem value={AUTO}>Automatic</SelectItem>
              {Object.keys(deviceTypes).map((t) => (
                <SelectItem key={t} value={t}>
                  <DeviceTypeIcon type={t as DeviceType} />
                  {typeItems[t]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="grid gap-2">
          <Label htmlFor="bulk-add-tags">Add tags</Label>
          <TagInput id="bulk-add-tags" value={addTags} onChange={setAddTags} />
        </div>

        {present.length > 0 && (
          <div className="grid gap-2">
            <Label id="bulk-remove-tags">Remove tags</Label>
            <div className="flex flex-wrap gap-1.5" role="group" aria-labelledby="bulk-remove-tags">
              {present.map((t) => (
                <Toggle
                  key={t}
                  size="sm"
                  variant="outline"
                  pressed={removeTags.includes(t)}
                  onPressedChange={(on) => setRemoveTags((r) => (on ? [...r, t] : r.filter((x) => x !== t)))}
                  className="aria-pressed:border-destructive/50 aria-pressed:bg-destructive/10 aria-pressed:text-destructive aria-pressed:line-through"
                >
                  {t}
                </Toggle>
              ))}
            </div>
          </div>
        )}

        {update.error && <p className="text-sm text-destructive">{update.error.message}</p>}
      </DialogBody>

      <DialogFooter>
        <Button type="button" variant="outline" onClick={onCancel} disabled={update.isPending}>
          Cancel
        </Button>
        <Button type="submit" disabled={!changes || update.isPending}>
          {update.isPending ? "Saving…" : `Apply to ${n} device${n === 1 ? "" : "s"}`}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** "Leave as is", yes or no. */
function YesNo({
  id,
  label,
  yes,
  no,
  value,
  onChange,
}: {
  id: string;
  label: string;
  yes: string;
  no: string;
  value: string;
  onChange: (v: string) => void;
}) {
  const items: Record<string, string> = { [KEEP]: "Leave as is", yes, no };
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{label}</Label>
      <Select items={items} value={value} onValueChange={(v) => onChange(v ?? KEEP)}>
        <SelectTrigger id={id} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={KEEP}>Leave as is</SelectItem>
          <SelectSeparator />
          <SelectItem value="yes">{yes}</SelectItem>
          <SelectItem value="no">{no}</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );
}

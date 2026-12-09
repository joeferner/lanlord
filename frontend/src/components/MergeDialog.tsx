import { useState } from "react";
import { useNavigate } from "react-router";
import type { Device } from "@/api/client";
import { useDevices, useMergeDevice } from "@/api/hooks";
import { Button } from "@/components/ui/button";
import { Combobox, ComboboxContent, ComboboxEmpty, ComboboxInput, ComboboxItem, ComboboxList } from "@/components/ui/combobox";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { displayName, timeAgo } from "@/format";
import { isTracked } from "@/lib/device";

/** Options listed at most: on a large network, typing narrows the rest down. */
const MAX_OPTIONS = 50;
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** What tells two devices apart in the list: presence and first MAC. */
function hint(d: Device): string {
  const seen =
    !isTracked(d) ? "no MAC" : d.online ? "online" : d.last_seen ? `last seen ${timeAgo(d.last_seen)}` : "never seen";
  return [seen, d.macs[0]].filter(Boolean).join(" · ");
}

/**
 * Merges `device` into another device the user picks, e.g. a phone seen again
 * under a new private MAC into the device set up for it. `device` is deleted;
 * on success this goes to the device it was merged into.
 */
export function MergeDialog({
  device,
  open,
  onOpenChange,
  initialTargetId,
}: {
  device: Device;
  /** Picked when the dialog opens (a merge suggestion's device). */
  initialTargetId?: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const navigate = useNavigate();
  const { data: devices = [] } = useDevices();
  const merge = useMergeDevice();
  const [targetId, setTargetId] = useState<string | null>(initialTargetId != null ? String(initialTargetId) : null);
  const [query, setQuery] = useState("");

  const byId = new Map(devices.filter((d) => d.id !== device.id).map((d) => [String(d.id), d]));
  const q = query.trim().toLowerCase();
  const matches = [...byId.values()]
    .filter((d) => !q || [displayName(d), ...d.ips, ...d.macs].some((v) => v.toLowerCase().includes(q)))
    .sort((a, b) => collator.compare(displayName(a), displayName(b)))
    .map((d) => String(d.id));
  const items = matches.slice(0, MAX_OPTIONS);
  // The picked device stays an option when the list is cut short.
  if (targetId && !items.includes(targetId) && byId.has(targetId)) items.unshift(targetId);
  const more = matches.length - MAX_OPTIONS;
  const target = targetId ? byId.get(targetId) : undefined;

  const close = (next: boolean) => {
    if (merge.isPending) return;
    onOpenChange(next);
    if (!next) {
      setTargetId(null);
      setQuery("");
      merge.reset();
    }
  };

  const submit = async () => {
    if (!target) return;
    // Awaited rather than an onSuccess callback: the refetch after the merge
    // finds this device gone and unmounts the dialog before such a callback runs.
    try {
      const merged = await merge.mutateAsync({ id: target.id, sourceId: device.id });
      onOpenChange(false);
      void navigate(`/devices/${merged.id}`);
    } catch {
      // Shown from merge.error.
    }
  };

  const name = displayName(device);
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Merge {name} into another device</DialogTitle>
        </DialogHeader>

        <DialogBody>
          <DialogDescription>
            For a device that came back under a new MAC address, such as a phone with a private Wi-Fi address.
          </DialogDescription>
          <div className="space-y-2">
            <Label htmlFor="merge-target">Merge into</Label>
            <Combobox
              autoHighlight
              items={items}
              filter={null}
              value={targetId}
              onValueChange={(v: string | null) => setTargetId(v)}
              inputValue={query}
              onInputValueChange={setQuery}
              itemToStringLabel={(id: string) => {
                const d = byId.get(id);
                return d ? displayName(d) : "";
              }}
            >
              <ComboboxInput id="merge-target" className="w-full" placeholder="Search by name, IP or MAC" />
              <ComboboxContent>
                <ComboboxEmpty>No matching device</ComboboxEmpty>
                <ComboboxList>
                  {(id: string) => {
                    const d = byId.get(id)!;
                    return (
                      <ComboboxItem key={id} value={id}>
                        <span className="min-w-0">
                          <span className="block truncate">{displayName(d)}</span>
                          <span className="block truncate text-xs text-muted-foreground">{hint(d)}</span>
                        </span>
                      </ComboboxItem>
                    );
                  }}
                </ComboboxList>
                {more > 0 && (
                  <p className="border-t px-3 py-2 text-xs text-muted-foreground">
                    {more} more devices: type to narrow down.
                  </p>
                )}
              </ComboboxContent>
            </Combobox>
          </div>

          {target && (
            <p className="text-sm text-muted-foreground">
              {name}&apos;s MAC addresses, history and tags move to <strong className="text-foreground">{displayName(target)}</strong>,
              then {name} is deleted. {displayName(target)} keeps its own name, location, comments, type and alert settings.{" "}
              <strong className="text-foreground">This cannot be undone.</strong>
            </p>
          )}
          {merge.error && <p className="text-sm text-destructive">{merge.error.message}</p>}
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => close(false)} disabled={merge.isPending}>
            Cancel
          </Button>
          <Button variant="destructive" onClick={() => void submit()} disabled={!target || merge.isPending}>
            {merge.isPending ? "Merging…" : "Merge"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

import { useState } from "react";
import { X } from "lucide-react";
import type { Device, DeviceType } from "@/api/client";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { FilterCombobox } from "@/components/FilterCombobox";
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
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { filterOptions, noFilters, type DeviceFilters, type Network } from "@/deviceFilters";

/** The device list's extra filters; they apply when "Apply" is pressed. */
export function DeviceFiltersDialog({
  open,
  onOpenChange,
  devices,
  filters,
  onApply,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Every device, to offer only the values some device has. */
  devices: Device[];
  filters: DeviceFilters;
  onApply: (filters: DeviceFilters) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        {/* Mounted on each open, so the form starts from the filters in use. */}
        <FiltersForm
          devices={devices}
          initial={filters}
          onApply={(f) => {
            onApply(f);
            onOpenChange(false);
          }}
        />
      </DialogContent>
    </Dialog>
  );
}

function FiltersForm({
  devices,
  initial,
  onApply,
}: {
  devices: Device[];
  initial: DeviceFilters;
  onApply: (filters: DeviceFilters) => void;
}) {
  const [draft, setDraft] = useState(initial);
  const [days, setDays] = useState(initial.notSeenDays === null ? "" : String(initial.notSeenDays));
  const options = filterOptions(devices);
  const set = <K extends keyof DeviceFilters>(key: K, value: DeviceFilters[K]) => setDraft((d) => ({ ...d, [key]: value }));

  const n = Number(days);
  const daysValid = days.trim() === "" || (Number.isInteger(n) && n > 0);

  return (
    <form
      className={dialogFormClassName}
      onSubmit={(e) => {
        e.preventDefault();
        if (daysValid) onApply({ ...draft, notSeenDays: days.trim() === "" ? null : n });
      }}
    >
      <DialogHeader>
        <DialogTitle>Filters</DialogTitle>
      </DialogHeader>

      <DialogBody>
        <DialogDescription>Show only the devices that match all of these.</DialogDescription>
        <div className="grid gap-2">
          <Label htmlFor="filter-not-seen">Not seen for</Label>
          <div className="flex items-center gap-2">
            <InputGroup className="w-32">
              <InputGroupInput
                id="filter-not-seen"
                type="number"
                min={1}
                step={1}
                inputMode="numeric"
                placeholder="Any"
                value={days}
                onChange={(e) => setDays(e.target.value)}
                aria-invalid={!daysValid}
              />
              {days !== "" && (
                <InputGroupAddon align="inline-end">
                  <InputGroupButton variant="ghost" size="icon-xs" onClick={() => setDays("")} aria-label="Clear days">
                    <X />
                  </InputGroupButton>
                </InputGroupAddon>
              )}
            </InputGroup>
            <span className="text-muted-foreground">days or more</span>
          </div>
          {!daysValid && <p className="text-xs text-destructive">Enter a whole number of days, at least 1.</p>}
        </div>

        <div className="grid gap-2">
          <Label htmlFor="filter-connected-to">Connected to</Label>
          <FilterCombobox
            id="filter-connected-to"
            placeholder="Any device"
            options={options.connectedTo}
            value={draft.connectedTo === null ? null : String(draft.connectedTo)}
            onChange={(v) => set("connectedTo", v === null ? null : Number(v))}
          />
        </div>

        <div className="grid gap-2">
          <Label htmlFor="filter-vendor">Vendor</Label>
          <FilterCombobox
            id="filter-vendor"
            placeholder="Any vendor"
            options={options.vendor}
            value={draft.vendor}
            onChange={(v) => set("vendor", v)}
          />
        </div>

        <div className="grid gap-2">
          <Label htmlFor="filter-type">Type</Label>
          <FilterCombobox
            id="filter-type"
            placeholder="Any type"
            options={options.type}
            value={draft.type}
            onChange={(v) => set("type", v as DeviceType | null)}
            icon={(v) => <DeviceTypeIcon type={v as DeviceType} />}
          />
        </div>

        <div className="grid gap-2">
          <Label htmlFor="filter-tag">Tag</Label>
          <FilterCombobox
            id="filter-tag"
            placeholder="Any tag"
            options={options.tag}
            value={draft.tag}
            onChange={(v) => set("tag", v)}
          />
        </div>

        {/* Only with Z-Wave devices: otherwise every device is on the IP network. */}
        {(options.network.length > 1 || draft.network !== null) && (
          <div className="grid gap-2">
            <Label htmlFor="filter-network">Network</Label>
            <FilterCombobox
              id="filter-network"
              placeholder="Any network"
              options={options.network}
              value={draft.network}
              onChange={(v) => set("network", v as Network | null)}
            />
          </div>
        )}
      </DialogBody>

      <DialogFooter>
        <Button
          type="button"
          variant="outline"
          className="sm:mr-auto"
          onClick={() => {
            setDraft(noFilters);
            setDays("");
          }}
        >
          Clear all
        </Button>
        <Button type="submit" disabled={!daysValid}>
          Apply
        </Button>
      </DialogFooter>
    </form>
  );
}

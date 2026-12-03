import type { Device, DeviceType } from "@/api/client";
import { useDevices } from "@/api/hooks";
import { displayName } from "@/format";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";

const NONE = "none";

/** Device types a device can be connected to. */
const NETWORK_TYPES: readonly DeviceType[] = ["router", "switch", "access_point"];

/**
 * Picks the device (a router, switch or access point) another device is
 * connected to. `exclude` is the device being edited. The current value is
 * always offered, even if that device's type has changed since.
 */
export function ConnectedToSelect({
  value,
  onChange,
  exclude,
  id,
}: {
  value: number | null;
  onChange: (id: number | null) => void;
  exclude?: number;
  id?: string;
}) {
  const { data: devices = [] } = useDevices();
  const options = devices
    .filter((d) => d.id !== exclude && (d.id === value || (d.device_type != null && NETWORK_TYPES.includes(d.device_type))))
    .sort((a, b) => displayName(a).localeCompare(displayName(b), undefined, { numeric: true, sensitivity: "base" }));

  const items: Record<string, string> = { [NONE]: "Not set" };
  for (const d of options) items[String(d.id)] = displayName(d);

  return (
    <Select
      items={items}
      value={value === null ? NONE : String(value)}
      onValueChange={(v) => onChange(v === NONE || v === null ? null : Number(v))}
    >
      <SelectTrigger id={id} className="w-full">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={NONE}>Not set</SelectItem>
        {options.map((d: Device) => (
          <SelectItem key={d.id} value={String(d.id)}>
            {displayName(d)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

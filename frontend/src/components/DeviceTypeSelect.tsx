import type { DeviceType } from "@/api/client";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { deviceTypes } from "@/deviceTypes";

const AUTO = "auto";

/** Device type picker; "Automatic" (`null`) uses the detected type. */
export function DeviceTypeSelect({
  id,
  value,
  inferred,
  onChange,
}: {
  id?: string;
  value: DeviceType | null;
  /** What automatic detection found, shown next to "Automatic". */
  inferred: DeviceType | null;
  onChange: (value: DeviceType | null) => void;
}) {
  const autoLabel = inferred ? `Automatic (${deviceTypes[inferred].label})` : "Automatic";
  const items: Record<string, string> = { [AUTO]: autoLabel };
  for (const [type, { label }] of Object.entries(deviceTypes)) items[type] = label;

  const option = (v: string) => (
    <>
      <DeviceTypeIcon type={v === AUTO ? inferred : (v as DeviceType)} />
      {items[v]}
    </>
  );

  return (
    <Select items={items} value={value ?? AUTO} onValueChange={(v) => onChange(!v || v === AUTO ? null : (v as DeviceType))}>
      <SelectTrigger id={id} className="w-full">
        <SelectValue>{(v: string) => <span className="flex items-center gap-2">{option(v)}</span>}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={AUTO}>{option(AUTO)}</SelectItem>
        <SelectSeparator />
        {Object.keys(deviceTypes).map((t) => (
          <SelectItem key={t} value={t}>
            {option(t)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

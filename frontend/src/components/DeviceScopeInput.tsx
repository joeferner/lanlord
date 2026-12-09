import { useState } from "react";
import { MapPin, Monitor, Tag as TagIcon } from "lucide-react";
import type { ScopeItem, ScopeKind, ScopeRef } from "@/api/client";
import { useDevices, useLocations, useTags } from "@/api/hooks";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  useComboboxAnchor,
} from "@/components/ui/combobox";
import { displayName } from "@/format";

const kindOrder: Record<ScopeKind, number> = { tag: 0, location: 1, device: 2 };
const kindIcons = { tag: TagIcon, location: MapPin, device: Monitor };
const kindNames: Record<ScopeKind, string> = { tag: "Tag", location: "Location", device: "Device" };

/** An item's key in the combobox, e.g. `tag:3`. */
const keyOf = (r: ScopeRef) => `${r.kind}:${r.id}`;
const refOf = (key: string): ScopeRef => {
  const [kind, id] = key.split(":");
  return { kind: kind as ScopeKind, id: Number(id) };
};

/**
 * Picks tags, locations and devices for a channel's device list. `known`
 * names the entries the server returned, in case they are not loaded yet.
 */
export function DeviceScopeInput({
  id,
  value,
  onChange,
  known,
  placeholder,
  "aria-label": ariaLabel,
}: {
  id?: string;
  "aria-label"?: string;
  value: ScopeRef[];
  onChange: (refs: ScopeRef[]) => void;
  known: ScopeItem[];
  placeholder: string;
}) {
  const { data: tags = [] } = useTags();
  const { data: locations = [] } = useLocations();
  const { data: devices = [] } = useDevices();
  const [query, setQuery] = useState("");
  const anchor = useComboboxAnchor();

  const names = new Map<string, string>();
  for (const k of known) names.set(keyOf(k), k.name ?? `${kindNames[k.kind]} ${k.id}`);
  for (const t of tags) names.set(`tag:${t.id}`, t.name);
  for (const l of locations) names.set(`location:${l.id}`, l.name);
  for (const d of devices) names.set(`device:${d.id}`, displayName(d));
  const label = (key: string) => names.get(key) ?? key;

  const selected = value.map(keyOf);
  const q = query.trim().toLowerCase();
  // Selected entries are not offered again: picking one would toggle it off.
  const items = [
    ...tags.map((t) => `tag:${t.id}`),
    ...locations.map((l) => `location:${l.id}`),
    ...devices.map((d) => `device:${d.id}`),
  ].filter((key) => !selected.includes(key) && (!q || label(key).toLowerCase().includes(q)));
  // Tags and locations first: they are what most lists are made of.
  const shown = q ? items.slice(0, 50) : items.filter((k) => !k.startsWith("device:")).slice(0, 50);

  const sorted = (keys: string[]) =>
    keys
      .map(refOf)
      .sort((a, b) => kindOrder[a.kind] - kindOrder[b.kind] || label(keyOf(a)).localeCompare(label(keyOf(b))));

  return (
    <Combobox
      multiple
      autoHighlight
      items={shown}
      filter={null}
      value={selected}
      onValueChange={(keys: string[]) => {
        onChange(sorted(keys));
        setQuery("");
      }}
      inputValue={query}
      onInputValueChange={setQuery}
      itemToStringLabel={label}
    >
      <ComboboxChips ref={anchor}>
        {value.map((r) => {
          const Icon = kindIcons[r.kind];
          return (
            <ComboboxChip key={keyOf(r)} aria-label={`${kindNames[r.kind]} ${label(keyOf(r))}`}>
              <Icon className="size-3 text-muted-foreground" />
              {label(keyOf(r))}
            </ComboboxChip>
          );
        })}
        <ComboboxChipsInput id={id} aria-label={ariaLabel} placeholder={value.length ? "" : placeholder} />
      </ComboboxChips>
      <ComboboxContent anchor={anchor}>
        <ComboboxEmpty>{q ? "Nothing matches." : "Type to find a device."}</ComboboxEmpty>
        <ComboboxList>
          {(key: string) => {
            const { kind } = refOf(key);
            const Icon = kindIcons[kind];
            return (
              <ComboboxItem key={key} value={key}>
                <Icon className="text-muted-foreground" />
                <span className="truncate">{label(key)}</span>
                <span className="ml-auto text-xs text-muted-foreground">{kindNames[kind]}</span>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

import type { ReactNode } from "react";
import type { FilterOption } from "@/deviceFilters";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";

/**
 * Picks one of `options` by typing part of its label; the clear button goes
 * back to "any" (`null`). A value that is not among the options (e.g. the last
 * device with that vendor was deleted) is still shown, with a count of 0.
 */
export function FilterCombobox({
  id,
  options,
  value,
  onChange,
  placeholder,
  icon,
}: {
  id?: string;
  options: FilterOption[];
  value: string | null;
  onChange: (value: string | null) => void;
  placeholder: string;
  /** An icon before an option's label. */
  icon?: (value: string) => ReactNode;
}) {
  const items =
    value !== null && !options.some((o) => o.value === value) ? [{ value, label: value, count: 0 }, ...options] : options;
  const selected = items.find((o) => o.value === value) ?? null;

  return (
    <Combobox
      items={items}
      value={selected}
      onValueChange={(o: FilterOption | null) => onChange(o?.value ?? null)}
      itemToStringLabel={(o: FilterOption) => o.label}
      isItemEqualToValue={(a: FilterOption, b: FilterOption) => a.value === b.value}
      autoHighlight
    >
      <ComboboxInput id={id} placeholder={placeholder} showClear={selected !== null} className="w-full" />
      <ComboboxContent>
        <ComboboxEmpty>No matches</ComboboxEmpty>
        <ComboboxList>
          {(o: FilterOption) => (
            <ComboboxItem key={o.value} value={o}>
              {icon?.(o.value)}
              <span className="truncate">{o.label}</span>
              <span className="ml-auto text-xs tabular-nums text-muted-foreground">{o.count}</span>
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

import { useState } from "react";
import { Plus } from "lucide-react";
import { useTags } from "@/api/hooks";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxItem,
  ComboboxList,
  useComboboxAnchor,
} from "@/components/ui/combobox";

/** Marks the "Add …" item; its value is the prefix plus the typed text. */
const CREATE = "\u0000create:";

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/**
 * Multi-select for tags: suggests existing tags and lets you add new ones
 * (Enter, comma, or the "Add" item).
 */
export function TagInput({ id, value, onChange }: { id?: string; value: string[]; onChange: (tags: string[]) => void }) {
  const { data: tags = [] } = useTags();
  const [query, setQuery] = useState("");
  const anchor = useComboboxAnchor();

  const typed = query.trim();
  // Selected tags are not offered again: picking one would toggle it off.
  // Chips remove tags instead.
  const known = [...tags.map((t) => t.name), ...value];
  const items = tags
    .map((t) => t.name)
    .filter((name) => !value.some((v) => same(v, name)) && name.toLowerCase().includes(typed.toLowerCase()));
  if (typed && !known.some((name) => same(name, typed))) items.push(CREATE + typed);

  const add = (raw: string[]) => {
    const next: string[] = [];
    for (let tag of raw) {
      tag = tag.startsWith(CREATE) ? tag.slice(CREATE.length) : tag;
      tag = tag.trim();
      // Reuse an existing tag's spelling, as the server does.
      tag = tags.find((t) => same(t.name, tag))?.name ?? tag;
      if (tag && !next.some((n) => same(n, tag))) next.push(tag);
    }
    onChange(next);
    setQuery("");
  };

  return (
    <Combobox
      multiple
      autoHighlight
      items={items}
      filter={null}
      value={value}
      onValueChange={add}
      inputValue={query}
      onInputValueChange={setQuery}
      itemToStringLabel={(v: string) => (v.startsWith(CREATE) ? v.slice(CREATE.length) : v)}
    >
      <ComboboxChips ref={anchor}>
        {value.map((tag) => (
          <ComboboxChip key={tag}>{tag}</ComboboxChip>
        ))}
        <ComboboxChipsInput
          id={id}
          placeholder={value.length ? "" : "IoT, family, work…"}
          onKeyDown={(e) => {
            if (e.key === "," && typed) {
              e.preventDefault();
              add([...value, typed]); // add() drops duplicates
            }
          }}
        />
      </ComboboxChips>
      <ComboboxContent anchor={anchor}>
        <ComboboxList>
          {(item: string) =>
            item.startsWith(CREATE) ? (
              <ComboboxItem key={item} value={item}>
                <Plus className="text-muted-foreground" /> Add “{item.slice(CREATE.length)}”
              </ComboboxItem>
            ) : (
              <ComboboxItem key={item} value={item}>
                {item}
              </ComboboxItem>
            )
          }
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

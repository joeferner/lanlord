import { useState } from "react";
import { Plus } from "lucide-react";
import { useCreateLocation, useLocations, handled } from "@/api/hooks";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";

const NONE = "none";
const NEW = "new";

/** Location drop-down with an inline "New location…" entry. */
export function LocationSelect({
  value,
  onChange,
  id,
}: {
  value: number | null;
  onChange: (id: number | null) => void;
  id?: string;
}) {
  const { data: locations = [] } = useLocations();
  const create = useCreateLocation();
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");

  const add = handled(async () => {
    if (!name.trim()) return;
    const loc = await create.mutateAsync(name.trim());
    onChange(loc.id);
    setAdding(false);
    setName("");
  });

  if (adding) {
    return (
      <div>
        <div className="flex gap-2">
          <Input
            id={id}
            autoFocus
            placeholder="New location name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add();
              }
              if (e.key === "Escape") {
                e.stopPropagation(); // don't close the surrounding sheet
                setAdding(false);
              }
            }}
          />
          <Button type="button" onClick={() => add()} disabled={create.isPending}>
            <Plus /> Add
          </Button>
          <Button type="button" variant="outline" onClick={() => setAdding(false)}>
            Cancel
          </Button>
        </div>
        {create.error && <p className="mt-1 text-xs text-destructive">{create.error.message}</p>}
      </div>
    );
  }

  const items: Record<string, string> = { [NONE]: "No location", [NEW]: "New location…" };
  for (const l of locations) items[String(l.id)] = l.name;

  return (
    <Select
      items={items}
      value={value === null ? NONE : String(value)}
      onValueChange={(v) => {
        if (v === NEW) setAdding(true);
        else onChange(v === NONE || v === null ? null : Number(v));
      }}
    >
      <SelectTrigger id={id} className="w-full">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={NONE}>No location</SelectItem>
        {locations.map((l) => (
          <SelectItem key={l.id} value={String(l.id)}>
            {l.name}
          </SelectItem>
        ))}
        <SelectSeparator />
        <SelectItem value={NEW}>
          <Plus /> New location…
        </SelectItem>
      </SelectContent>
    </Select>
  );
}

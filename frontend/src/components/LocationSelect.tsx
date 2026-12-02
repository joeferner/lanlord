import { useState } from "react";
import { Plus } from "lucide-react";
import { useCreateLocation, useLocations } from "../api/hooks";

const NEW = "__new__";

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

  const add = async () => {
    if (!name.trim()) return;
    const loc = await create.mutateAsync(name.trim());
    onChange(loc.id);
    setAdding(false);
    setName("");
  };

  if (adding) {
    return (
      <div>
        <div className="flex gap-2">
          <input
            id={id}
            autoFocus
            className="input"
            placeholder="New location name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void add();
              }
              if (e.key === "Escape") setAdding(false);
            }}
          />
          <button type="button" className="btn-primary" onClick={() => void add()} disabled={create.isPending}>
            <Plus className="size-4" /> Add
          </button>
          <button type="button" className="btn-secondary" onClick={() => setAdding(false)}>
            Cancel
          </button>
        </div>
        {create.error && <p className="mt-1 text-xs text-red-600">{create.error.message}</p>}
      </div>
    );
  }

  return (
    <select
      id={id}
      className="input"
      value={value ?? ""}
      onChange={(e) => {
        if (e.target.value === NEW) setAdding(true);
        else onChange(e.target.value ? Number(e.target.value) : null);
      }}
    >
      <option value="">No location</option>
      {locations.map((l) => (
        <option key={l.id} value={l.id}>
          {l.name}
        </option>
      ))}
      <option value={NEW}>+ New location…</option>
    </select>
  );
}

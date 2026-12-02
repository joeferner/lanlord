import { useState } from "react";
import { Check, Pencil, Plus, Trash2, X } from "lucide-react";
import type { Location } from "../api/client";
import { useCreateLocation, useDeleteLocation, useLocations, useRenameLocation } from "../api/hooks";

export function LocationsDialog({ onClose }: { onClose: () => void }) {
  const { data: locations = [] } = useLocations();
  const create = useCreateLocation();
  const [name, setName] = useState("");

  const add = async () => {
    if (!name.trim()) return;
    await create.mutateAsync(name.trim());
    setName("");
  };

  return (
    <div className="fixed inset-0 z-30 flex items-start justify-center bg-black/30 p-4 pt-24" onClick={onClose}>
      <div
        role="dialog"
        aria-label="Locations"
        className="w-full max-w-md rounded-lg border border-zinc-200 bg-white shadow-xl dark:border-zinc-800 dark:bg-zinc-900"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-center justify-between border-b border-zinc-200 px-5 py-3 dark:border-zinc-800">
          <h2 className="font-semibold">Locations</h2>
          <button type="button" onClick={onClose} className="rounded p-1 hover:bg-zinc-100 dark:hover:bg-zinc-800" aria-label="Close">
            <X className="size-4" />
          </button>
        </header>
        <ul className="max-h-96 divide-y divide-zinc-100 overflow-y-auto dark:divide-zinc-800">
          {locations.map((l) => (
            <LocationRow key={l.id} location={l} />
          ))}
          {locations.length === 0 && <li className="px-5 py-4 text-sm text-zinc-500">No locations yet.</li>}
        </ul>
        <form
          className="flex gap-2 border-t border-zinc-200 px-5 py-3 dark:border-zinc-800"
          onSubmit={(e) => {
            e.preventDefault();
            void add();
          }}
        >
          <input className="input" placeholder="New location" value={name} onChange={(e) => setName(e.target.value)} />
          <button type="submit" className="btn-primary" disabled={create.isPending}>
            <Plus className="size-4" /> Add
          </button>
        </form>
        {create.error && <p className="px-5 pb-3 text-xs text-red-600">{create.error.message}</p>}
      </div>
    </div>
  );
}

function LocationRow({ location }: { location: Location }) {
  const rename = useRenameLocation();
  const remove = useDeleteLocation();
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(location.name);
  const error = rename.error ?? remove.error;

  const save = async () => {
    await rename.mutateAsync({ id: location.id, name });
    setEditing(false);
  };

  const del = () => {
    const devices = location.device_count === 1 ? "1 device" : `${location.device_count} devices`;
    if (location.device_count === 0 || confirm(`Delete "${location.name}"? ${devices} will have no location.`)) {
      remove.mutate(location.id);
    }
  };

  return (
    <li className="px-5 py-2">
      <div className="flex items-center gap-2">
        {editing ? (
          <>
            <input
              autoFocus
              className="input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void save();
                if (e.key === "Escape") setEditing(false);
              }}
            />
            <button type="button" className="btn-secondary" onClick={() => void save()} aria-label="Save">
              <Check className="size-4" />
            </button>
          </>
        ) : (
          <>
            <span className="flex-1 text-sm">{location.name}</span>
            <span className="text-xs text-zinc-500">{location.device_count} devices</span>
            <button type="button" className="rounded p-1.5 hover:bg-zinc-100 dark:hover:bg-zinc-800" onClick={() => setEditing(true)} aria-label="Rename">
              <Pencil className="size-3.5" />
            </button>
            <button type="button" className="rounded p-1.5 text-red-600 hover:bg-red-50 dark:hover:bg-red-950" onClick={del} aria-label="Delete">
              <Trash2 className="size-3.5" />
            </button>
          </>
        )}
      </div>
      {error && <p className="mt-1 text-xs text-red-600">{error.message}</p>}
    </li>
  );
}

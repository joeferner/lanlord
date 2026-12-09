import { useState } from "react";
import { Link } from "react-router";
import { Check, Pencil, Plus, Trash2 } from "lucide-react";
import type { Location } from "@/api/client";
import { useCreateLocation, useDeleteLocation, useLocations, useRenameLocation, handled } from "@/api/hooks";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

export function LocationsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data: locations = [] } = useLocations();
  const create = useCreateLocation();
  const [name, setName] = useState("");

  const add = handled(async () => {
    if (!name.trim()) return;
    await create.mutateAsync(name.trim());
    setName("");
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Locations</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>Places you can assign devices to.</DialogDescription>
          <ul className="-mx-4 divide-y border-y">
            {locations.map((l) => (
              <LocationRow key={l.id} location={l} onNavigate={() => onOpenChange(false)} />
            ))}
            {locations.length === 0 && <li className="px-4 py-3 text-sm text-muted-foreground">No locations yet.</li>}
          </ul>
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              add();
            }}
          >
            <Input placeholder="New location" value={name} onChange={(e) => setName(e.target.value)} />
            <Button type="submit" disabled={create.isPending}>
              <Plus /> Add
            </Button>
          </form>
          {create.error && <p className="text-xs text-destructive">{create.error.message}</p>}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

/** `onNavigate`: the device count was clicked, which shows those devices; close the dialog. */
function LocationRow({ location, onNavigate }: { location: Location; onNavigate: () => void }) {
  const rename = useRenameLocation();
  const remove = useDeleteLocation();
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(location.name);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const save = handled(async () => {
    await rename.mutateAsync({ id: location.id, name });
    setEditing(false);
  });

  const devices = location.device_count === 1 ? "1 device" : `${location.device_count} devices`;

  return (
    <li className="px-4 py-2">
      <div className="flex items-center gap-2">
        {editing ? (
          <>
            <Input
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") save();
                if (e.key === "Escape") {
                  e.stopPropagation(); // cancel the edit, keep the dialog open
                  setEditing(false);
                  setName(location.name);
                }
              }}
            />
            <Button variant="outline" size="icon" onClick={() => save()} aria-label="Save">
              <Check />
            </Button>
          </>
        ) : (
          <>
            <span className="flex-1 text-sm">{location.name}</span>
            {location.device_count > 0 ? (
              <Link
                to={`/?location=${encodeURIComponent(String(location.id))}`}
                onClick={onNavigate}
                className="text-xs text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                title="Show these devices"
              >
                {devices}
              </Link>
            ) : (
              <span className="text-xs text-muted-foreground">{devices}</span>
            )}
            <Button variant="ghost" size="icon-sm" onClick={() => setEditing(true)} aria-label={`Rename ${location.name}`}>
              <Pencil />
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-destructive hover:text-destructive"
              onClick={() => setConfirmDelete(true)}
              aria-label={`Delete ${location.name}`}
            >
              <Trash2 />
            </Button>
          </>
        )}
      </div>
      {rename.error && <p className="mt-1 text-xs text-destructive">{rename.error.message}</p>}
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={(o) => {
          setConfirmDelete(o);
          if (!o) remove.reset();
        }}
        title={`Delete "${location.name}"?`}
        description={
          location.device_count > 0
            ? `${devices} in this location will be kept, without a location.`
            : "No devices are in this location."
        }
        onConfirm={() => remove.mutate(location.id, { onSuccess: () => setConfirmDelete(false) })}
        pending={remove.isPending}
        error={remove.error?.message}
      />
    </li>
  );
}

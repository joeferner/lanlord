import { useState } from "react";
import { Link } from "react-router";
import { Check, Pencil, Trash2 } from "lucide-react";
import type { Tag } from "@/api/client";
import { useDeleteTag, useRenameTag, useTags, handled } from "@/api/hooks";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

export function TagsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data: tags = [] } = useTags();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Tags</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            Add tags to a device in its edit panel. A tag disappears when no device uses it.
          </DialogDescription>
          <ul className="-mx-4 -mb-4 divide-y border-t">
            {tags.map((t) => (
              <TagRow key={t.id} tag={t} onNavigate={() => onOpenChange(false)} />
            ))}
            {tags.length === 0 && <li className="px-4 py-3 text-sm text-muted-foreground">No tags yet.</li>}
          </ul>
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

/** `onNavigate`: the device count was clicked, which shows those devices; close the dialog. */
function TagRow({ tag, onNavigate }: { tag: Tag; onNavigate: () => void }) {
  const rename = useRenameTag();
  const remove = useDeleteTag();
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(tag.name);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const save = handled(async () => {
    await rename.mutateAsync({ id: tag.id, name });
    setEditing(false);
  });

  const devices = tag.device_count === 1 ? "1 device" : `${tag.device_count} devices`;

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
                  setName(tag.name);
                  rename.reset();
                }
              }}
            />
            <Button variant="outline" size="icon" onClick={() => save()} aria-label="Save">
              <Check />
            </Button>
          </>
        ) : (
          <>
            <span className="flex-1 text-sm">{tag.name}</span>
            {tag.device_count > 0 ? (
              <Link
                to={`/?tag=${encodeURIComponent(tag.name)}`}
                onClick={onNavigate}
                className="text-xs text-muted-foreground underline-offset-2 hover:text-primary hover:underline"
                title="Show these devices"
              >
                {devices}
              </Link>
            ) : (
              <span className="text-xs text-muted-foreground">{devices}</span>
            )}
            <Button variant="ghost" size="icon-sm" onClick={() => setEditing(true)} aria-label={`Rename ${tag.name}`}>
              <Pencil />
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              className="text-destructive hover:text-destructive"
              onClick={() => setConfirmDelete(true)}
              aria-label={`Delete ${tag.name}`}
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
        title={`Delete "${tag.name}"?`}
        description={`The tag is removed from ${devices}. The devices are kept.`}
        onConfirm={() => remove.mutate(tag.id, { onSuccess: () => setConfirmDelete(false) })}
        pending={remove.isPending}
        error={remove.error?.message}
      />
    </li>
  );
}

import { useState, type FormEvent } from "react";
import type { Settings } from "@/api/client";
import { useSettings, useUpdateSettings } from "@/api/hooks";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function SettingsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data } = useSettings();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Settings</DialogTitle>
          <DialogDescription>How often the network is scanned and when devices count as offline.</DialogDescription>
        </DialogHeader>
        {/* Remount when opened/closed so the form starts from the saved values. */}
        {data ? (
          <SettingsForm key={String(open)} settings={data} onDone={() => onOpenChange(false)} />
        ) : (
          <p className="text-sm text-muted-foreground">Loading…</p>
        )}
      </DialogContent>
    </Dialog>
  );
}

function SettingsForm({ settings, onDone }: { settings: Settings; onDone: () => void }) {
  const update = useUpdateSettings();
  const [minutes, setMinutes] = useState(String(settings.scan_interval_secs / 60));
  const [offlineAfter, setOfflineAfter] = useState(String(settings.offline_after_sweeps));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    await update.mutateAsync({
      scan_interval_secs: Math.round(Number(minutes) * 60),
      offline_after_sweeps: Number(offlineAfter),
    });
    onDone();
  };

  const offlineMinutes = Number(minutes) * Number(offlineAfter);

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="interval">Scan every (minutes)</Label>
        <Input id="interval" type="number" min={0.5} max={1440} step={0.5} required value={minutes} onChange={(e) => setMinutes(e.target.value)} />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="offline">Mark offline after missed scans</Label>
        <Input id="offline" type="number" min={1} max={100} step={1} required value={offlineAfter} onChange={(e) => setOfflineAfter(e.target.value)} />
        {offlineMinutes > 0 && (
          <p className="text-xs text-muted-foreground">
            A device goes offline about {offlineMinutes} minutes after it was last seen. Phones that sleep often miss single scans.
          </p>
        )}
      </div>
      {update.error && <p className="text-sm text-destructive">{update.error.message}</p>}
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onDone}>
          Cancel
        </Button>
        <Button type="submit" disabled={update.isPending}>
          Save
        </Button>
      </DialogFooter>
    </form>
  );
}

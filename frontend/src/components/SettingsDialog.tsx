import { useState, type FormEvent } from "react";
import { X } from "lucide-react";
import type { Settings } from "../api/client";
import { useSettings, useUpdateSettings } from "../api/hooks";

export function SettingsDialog({ onClose }: { onClose: () => void }) {
  const { data } = useSettings();
  return (
    <div className="fixed inset-0 z-30 flex items-start justify-center bg-black/30 p-4 pt-24" onClick={onClose}>
      <div
        role="dialog"
        aria-label="Settings"
        className="w-full max-w-md rounded-lg border border-zinc-200 bg-white shadow-xl dark:border-zinc-800 dark:bg-zinc-900"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-center justify-between border-b border-zinc-200 px-5 py-3 dark:border-zinc-800">
          <h2 className="font-semibold">Settings</h2>
          <button type="button" onClick={onClose} className="rounded p-1 hover:bg-zinc-100 dark:hover:bg-zinc-800" aria-label="Close">
            <X className="size-4" />
          </button>
        </header>
        {data ? <SettingsForm settings={data} onClose={onClose} /> : <p className="p-5 text-sm text-zinc-500">Loading…</p>}
      </div>
    </div>
  );
}

function SettingsForm({ settings, onClose }: { settings: Settings; onClose: () => void }) {
  const update = useUpdateSettings();
  const [minutes, setMinutes] = useState(String(settings.scan_interval_secs / 60));
  const [offlineAfter, setOfflineAfter] = useState(String(settings.offline_after_sweeps));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    await update.mutateAsync({
      scan_interval_secs: Math.round(Number(minutes) * 60),
      offline_after_sweeps: Number(offlineAfter),
    });
    onClose();
  };

  const offlineMinutes = Number(minutes) * Number(offlineAfter);

  return (
    <form onSubmit={submit}>
      <div className="space-y-4 px-5 py-4">
        <div>
          <label htmlFor="interval" className="label">
            Scan every (minutes)
          </label>
          <input id="interval" type="number" min={0.5} max={1440} step={0.5} required className="input" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
        </div>
        <div>
          <label htmlFor="offline" className="label">
            Mark offline after missed scans
          </label>
          <input id="offline" type="number" min={1} max={100} step={1} required className="input" value={offlineAfter} onChange={(e) => setOfflineAfter(e.target.value)} />
          {offlineMinutes > 0 && (
            <p className="mt-1 text-xs text-zinc-500">
              A device goes offline about {offlineMinutes} minutes after it was last seen. Phones that sleep often miss single scans.
            </p>
          )}
        </div>
        {update.error && <p className="rounded-md bg-red-50 p-2 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{update.error.message}</p>}
      </div>
      <footer className="flex justify-end gap-2 border-t border-zinc-200 px-5 py-3 dark:border-zinc-800">
        <button type="button" className="btn-secondary" onClick={onClose}>
          Cancel
        </button>
        <button type="submit" className="btn-primary" disabled={update.isPending}>
          Save
        </button>
      </footer>
    </form>
  );
}

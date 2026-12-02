import { useState, type FormEvent, type ReactNode } from "react";
import { Trash2, X } from "lucide-react";
import type { Device } from "../api/client";
import { useCreateDevice, useDeleteDevice, useUpdateDevice } from "../api/hooks";
import { fullDate, timeAgo } from "../format";
import { LocationSelect } from "./LocationSelect";

/**
 * Side panel to edit a device, or to add one by hand (`device === null`).
 * Mount it with `key={device?.id ?? "new"}` so the form resets per device.
 */
export function DeviceDrawer({ device, onClose }: { device: Device | null; onClose: () => void }) {
  const isNew = device === null;
  const [name, setName] = useState(device?.name ?? "");
  const [locationId, setLocationId] = useState<number | null>(device?.location_id ?? null);
  const [comments, setComments] = useState(device?.comments ?? "");
  const [staticIp, setStaticIp] = useState(device?.static_ip ?? false);
  const [watched, setWatched] = useState(device?.watched ?? false);
  const [macs, setMacs] = useState("");
  const [ip, setIp] = useState("");

  const create = useCreateDevice();
  const update = useUpdateDevice();
  const remove = useDeleteDevice();
  const error = create.error ?? update.error ?? remove.error;
  const busy = create.isPending || update.isPending || remove.isPending;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const fields = {
      name: name.trim() || null,
      location_id: locationId,
      comments: comments.trim() || null,
      static_ip: staticIp,
      watched,
    };
    if (isNew) {
      await create.mutateAsync({
        ...fields,
        macs: macs.split(/[\s,]+/).filter(Boolean),
        ip: ip.trim() || null,
      });
    } else {
      await update.mutateAsync({ id: device.id, body: fields });
    }
    onClose();
  };

  const del = async () => {
    if (!device || !confirm(`Delete this device? Its history is deleted too.`)) return;
    await remove.mutateAsync(device.id);
    onClose();
  };

  return (
    <aside className="fixed inset-y-0 right-0 z-20 flex w-full max-w-md flex-col border-l border-zinc-200 bg-white shadow-xl dark:border-zinc-800 dark:bg-zinc-900">
      <header className="flex items-center justify-between border-b border-zinc-200 px-5 py-3 dark:border-zinc-800">
        <h2 className="font-semibold">{isNew ? "Add device" : "Edit device"}</h2>
        <button type="button" onClick={onClose} className="rounded p-1 hover:bg-zinc-100 dark:hover:bg-zinc-800" aria-label="Close">
          <X className="size-4" />
        </button>
      </header>

      <form onSubmit={submit} className="flex flex-1 flex-col overflow-y-auto">
        <div className="space-y-4 px-5 py-4">
          {device && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-md bg-zinc-50 p-3 text-xs dark:bg-zinc-800/50">
              <Info label="Status">
                <span className={device.online ? "text-emerald-600" : "text-zinc-500"}>
                  {device.online ? "Online" : "Offline"}
                </span>
              </Info>
              <Info label="IP address">
                <span className="font-mono">{device.ip ?? "—"}</span>
              </Info>
              <Info label={device.macs.length > 1 ? "MACs" : "MAC"}>
                <span className="font-mono">{device.macs.join(", ")}</span>
              </Info>
              <Info label="First seen">
                <span title={fullDate(device.first_seen)}>{timeAgo(device.first_seen)}</span>
              </Info>
              <Info label="Last seen">
                <span title={fullDate(device.last_seen)}>{timeAgo(device.last_seen)}</span>
              </Info>
            </dl>
          )}

          {isNew && (
            <>
              <Field label="MAC address(es)" htmlFor="macs" hint="Separate several with spaces or commas.">
                <input id="macs" className="input font-mono" required value={macs} onChange={(e) => setMacs(e.target.value)} placeholder="aa:bb:cc:dd:ee:ff" />
              </Field>
              <Field label="IP address" htmlFor="ip">
                <input id="ip" className="input font-mono" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.1.20" />
              </Field>
            </>
          )}

          <Field
            label="Name"
            htmlFor="name"
            hint={
              device?.name && device.name_source !== "user"
                ? `Filled in automatically (${device.name_source}). Editing it keeps your name.`
                : "Leave empty to let automatic sources (router, mDNS, …) fill it in."
            }
          >
            <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Living room speaker" />
          </Field>

          <Field label="Location" htmlFor="location">
            <LocationSelect id="location" value={locationId} onChange={setLocationId} />
          </Field>

          <Field label="Comments" htmlFor="comments">
            <textarea id="comments" className="input min-h-20" value={comments} onChange={(e) => setComments(e.target.value)} />
          </Field>

          <div className="space-y-2">
            <Checkbox checked={staticIp} onChange={setStaticIp} label="Static IP" hint="The address is reserved for this device." />
            <Checkbox checked={watched} onChange={setWatched} label="Watched" hint="Send alerts when this device goes down or comes back." />
          </div>

          {error && <p className="rounded-md bg-red-50 p-2 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{error.message}</p>}
        </div>

        <footer className="mt-auto flex items-center gap-2 border-t border-zinc-200 px-5 py-3 dark:border-zinc-800">
          {!isNew && (
            <button type="button" className="btn-danger" onClick={() => void del()} disabled={busy}>
              <Trash2 className="size-4" /> Delete
            </button>
          )}
          <div className="ml-auto flex gap-2">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={busy}>
              {isNew ? "Add device" : "Save"}
            </button>
          </div>
        </footer>
      </form>
    </aside>
  );
}

function Info({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-zinc-500">{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

function Field({ label, htmlFor, hint, children }: { label: string; htmlFor: string; hint?: string; children: ReactNode }) {
  return (
    <div>
      <label htmlFor={htmlFor} className="label">
        {label}
      </label>
      {children}
      {hint && <p className="mt-1 text-xs text-zinc-500">{hint}</p>}
    </div>
  );
}

function Checkbox({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint: string }) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5">
      <input type="checkbox" className="mt-0.5 size-4 accent-teal-700" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-zinc-500">{hint}</span>
      </span>
    </label>
  );
}

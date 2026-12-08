import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import type { MacLookup } from "@/api/client";
import { useMacLookup } from "@/api/hooks";
import { CopyButton } from "@/components/CopyButton";
import { DeviceTypeIcon } from "@/components/DeviceTypeIcon";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

/** The most MACs one lookup takes (the API's limit). */
const MAX_MACS = 256;

/** The MACs in pasted text: separated by spaces, commas, semicolons or lines; duplicates once. */
function splitMacs(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).filter(Boolean))];
}

/** MAC / vendor lookup: the vendor of pasted MACs, whether they are random, and the device lanlord tracks with them. */
export function MacLookupPage() {
  const [text, setText] = useState("");
  const macs = useMemo(() => splitMacs(text), [text]);
  // Look up once typing pauses, not on every keystroke.
  const [debounced, setDebounced] = useState(macs);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(macs.slice(0, MAX_MACS)), 300);
    return () => clearTimeout(t);
  }, [macs]);
  const { data, error, isFetching } = useMacLookup(debounced);
  const results = debounced.length > 0 ? data : undefined;

  return (
    <div className="space-y-4">
      <section className="space-y-2 rounded-xl border bg-card p-4 shadow-xs sm:p-6" aria-label="MAC lookup">
        <Label htmlFor="mac-input">MAC addresses</Label>
        <Textarea
          id="mac-input"
          className="max-h-64 min-h-24 font-mono text-sm"
          placeholder={"aa:bb:cc:dd:ee:ff\nAA-BB-CC-DD-EE-FF\naabb.ccdd.eeff"}
          value={text}
          onChange={(e) => setText(e.target.value)}
          spellCheck={false}
          autoComplete="off"
        />
        <p className="text-xs text-muted-foreground">
          One or more, in any notation, separated by spaces, commas or lines. Vendors come from lanlord&apos;s copy of the
          IEEE registry, and from your own vendor names in Settings.
          {macs.length > MAX_MACS && ` Only the first ${MAX_MACS} are looked up.`}
        </p>
      </section>
      {error && <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive">Lookup failed: {error.message}</p>}
      {results && results.length > 0 && (
        <section
          className="overflow-x-auto rounded-xl border bg-card shadow-xs"
          aria-label="Lookup results"
          aria-busy={isFetching}
        >
          <table className="w-full text-sm">
            <thead className="border-b text-left text-xs text-muted-foreground">
              <tr>
                <th className="px-4 py-2 font-medium">MAC</th>
                <th className="px-4 py-2 font-medium">Vendor</th>
                <th className="px-4 py-2 font-medium">Kind</th>
                <th className="px-4 py-2 font-medium">Device</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {results.map((r) => (
                <ResultRow key={r.input} r={r} />
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}

function ResultRow({ r }: { r: MacLookup }) {
  if (!r.mac) {
    return (
      <tr>
        <td className="px-4 py-2 font-mono">{r.input}</td>
        <td colSpan={3} className="px-4 py-2 text-destructive">
          Not a MAC address
        </td>
      </tr>
    );
  }
  return (
    <tr>
      <td className="px-4 py-2">
        <span className="flex items-center gap-1 font-mono whitespace-nowrap">
          {r.mac}
          <CopyButton value={r.mac} label="Copy MAC" />
        </span>
      </td>
      <td className="px-4 py-2">
        {r.vendor ? (
          <>
            {r.vendor}
            {r.vendor_source === "override" && (
              <span className="block text-xs text-muted-foreground">
                Your name for it{r.registry_vendor ? `; registered to ${r.registry_vendor}` : ""}
              </span>
            )}
          </>
        ) : (
          <span className="text-muted-foreground">{r.locally_administered ? "None: not assigned by a vendor" : "Unknown"}</span>
        )}
      </td>
      <td className="px-4 py-2">{kind(r)}</td>
      <td className="px-4 py-2">
        {r.device ? (
          <Link to={`/devices/${r.device.id}`} className="flex items-center gap-1.5 hover:underline">
            <DeviceTypeIcon type={r.device.device_type} />
            <span>{r.device.name ?? r.device.ip ?? `Device ${r.device.id}`}</span>
            <span className="text-xs text-muted-foreground">
              {r.device.ignored ? "Ignored" : r.device.online ? "Online" : "Offline"}
            </span>
          </Link>
        ) : (
          <span className="text-muted-foreground">Not tracked</span>
        )}
      </td>
    </tr>
  );
}

function kind(r: MacLookup): string {
  if (r.multicast) return "Multicast or broadcast";
  if (r.locally_administered) return "Random or private (locally administered)";
  return "Assigned by the vendor";
}

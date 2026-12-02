import { useMemo, useState } from "react";
import { BookOpen, MapPin, Plus, Search, Settings as SettingsIcon } from "lucide-react";
import { useDevices, useLocations, useServerInfo } from "./api/hooks";
import { DeviceDrawer } from "./components/DeviceDrawer";
import { DeviceTable } from "./components/DeviceTable";
import { LocationsDialog } from "./components/LocationsDialog";
import { ScanStatusBar } from "./components/ScanStatusBar";
import { SettingsDialog } from "./components/SettingsDialog";

type Presence = "all" | "online" | "offline";
/** `null`: drawer closed; `"new"`: add a device; number: edit that device. */
type Drawer = null | "new" | number;

export default function App() {
  const devices = useDevices();
  const { data: locations = [] } = useLocations();
  const { data: info } = useServerInfo();

  const [presence, setPresence] = useState<Presence>("all");
  const [locationFilter, setLocationFilter] = useState("");
  const [search, setSearch] = useState("");
  const [drawer, setDrawer] = useState<Drawer>(null);
  const [showLocations, setShowLocations] = useState(false);
  const [showSettings, setShowSettings] = useState(false);

  const all = useMemo(() => devices.data ?? [], [devices.data]);
  const counts = {
    all: all.length,
    online: all.filter((d) => d.online).length,
    offline: all.filter((d) => !d.online).length,
  };

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter((d) => {
      if (presence !== "all" && d.online !== (presence === "online")) return false;
      if (locationFilter === "none" && d.location_id !== null) return false;
      if (locationFilter && locationFilter !== "none" && d.location_id !== Number(locationFilter)) return false;
      if (!q) return true;
      return [d.name, d.ip, d.comments, d.location_name, ...d.macs].some((v) => v?.toLowerCase().includes(q));
    });
  }, [all, presence, locationFilter, search]);

  const selected = typeof drawer === "number" ? (all.find((d) => d.id === drawer) ?? null) : null;

  return (
    <div className="min-h-screen">
      <header className="border-b border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-3">
          <img src="/favicon.svg" alt="" className="size-7" />
          <h1 className="text-lg font-semibold tracking-tight">netscan</h1>
          <nav className="ml-auto flex items-center gap-4 text-sm text-zinc-600 dark:text-zinc-400">
            <a href="/api/docs" className="inline-flex items-center gap-1.5 hover:text-zinc-900 dark:hover:text-zinc-100">
              <BookOpen className="size-4" /> API
            </a>
            <button type="button" onClick={() => setShowSettings(true)} className="inline-flex items-center gap-1.5 hover:text-zinc-900 dark:hover:text-zinc-100">
              <SettingsIcon className="size-4" /> Settings
            </button>
            {info && <span className="text-xs text-zinc-400">v{info.version}</span>}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-4 px-4 py-6">
        <ScanStatusBar />
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-md border border-zinc-300 bg-white p-0.5 text-sm dark:border-zinc-700 dark:bg-zinc-900">
            {(["all", "online", "offline"] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setPresence(p)}
                className={`rounded px-3 py-1 capitalize ${
                  presence === p
                    ? "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-900"
                    : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
                }`}
              >
                {p} <span className="ml-1 tabular-nums opacity-60">{counts[p]}</span>
              </button>
            ))}
          </div>

          <div className="relative min-w-56 flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-zinc-400" />
            <input
              className="input pl-8"
              placeholder="Search name, IP, MAC…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <select className="input w-auto" value={locationFilter} onChange={(e) => setLocationFilter(e.target.value)}>
            <option value="">All locations</option>
            <option value="none">No location</option>
            {locations.map((l) => (
              <option key={l.id} value={l.id}>
                {l.name}
              </option>
            ))}
          </select>

          <div className="ml-auto flex gap-2">
            <button type="button" className="btn-secondary" onClick={() => setShowLocations(true)}>
              <MapPin className="size-4" /> Locations
            </button>
            <button type="button" className="btn-primary" onClick={() => setDrawer("new")}>
              <Plus className="size-4" /> Add device
            </button>
          </div>
        </div>

        {devices.isPending && <p className="py-12 text-center text-sm text-zinc-500">Loading devices…</p>}
        {devices.error && (
          <p className="rounded-md bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">
            Could not load devices: {devices.error.message}
          </p>
        )}
        {devices.data && all.length === 0 && (
          <div className="rounded-lg border border-dashed border-zinc-300 py-16 text-center dark:border-zinc-700">
            <p className="font-medium">No devices yet</p>
            <p className="mt-1 text-sm text-zinc-500">Devices appear here once the network is scanned. You can also add one by hand.</p>
          </div>
        )}
        {all.length > 0 &&
          (visible.length > 0 ? (
            <DeviceTable devices={visible} selectedId={typeof drawer === "number" ? drawer : null} onSelect={(d) => setDrawer(d.id)} />
          ) : (
            <p className="py-12 text-center text-sm text-zinc-500">No devices match the filters.</p>
          ))}
      </main>

      {drawer !== null && (drawer === "new" || selected) && (
        <DeviceDrawer key={drawer} device={selected} onClose={() => setDrawer(null)} />
      )}
      {showLocations && <LocationsDialog onClose={() => setShowLocations(false)} />}
      {showSettings && <SettingsDialog onClose={() => setShowSettings(false)} />}
    </div>
  );
}

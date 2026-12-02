import { useMemo, useState } from "react";
import { BookOpen, MapPin, Plus, Search, Settings as SettingsIcon } from "lucide-react";
import type { Device } from "@/api/client";
import { useDevices, useLocations, useServerInfo } from "@/api/hooks";
import { DeviceSheet } from "@/components/DeviceSheet";
import { DeviceTable } from "@/components/DeviceTable";
import { LocationsDialog } from "@/components/LocationsDialog";
import { ScanStatusBar } from "@/components/ScanStatusBar";
import { SettingsDialog } from "@/components/SettingsDialog";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

type Presence = "all" | "online" | "offline";
/** What the side sheet shows; kept while it animates closed. */
type SheetTarget = { kind: "new" } | { kind: "edit"; device: Device };

export default function App() {
  const devices = useDevices();
  const { data: locations = [] } = useLocations();
  const { data: info } = useServerInfo();

  const [presence, setPresence] = useState<Presence>("all");
  const [locationFilter, setLocationFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [sheetOpen, setSheetOpen] = useState(false);
  const [sheetTarget, setSheetTarget] = useState<SheetTarget>({ kind: "new" });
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
      if (locationFilter !== "all" && locationFilter !== "none" && d.location_id !== Number(locationFilter)) return false;
      if (!q) return true;
      return [d.name, d.ip, d.comments, d.location_name, ...d.macs].some((v) => v?.toLowerCase().includes(q));
    });
  }, [all, presence, locationFilter, search]);

  // Prefer the live copy (refreshed after edits and scans); fall back to the
  // snapshot, e.g. while the sheet closes after a delete.
  const sheetDevice =
    sheetTarget.kind === "edit" ? (all.find((d) => d.id === sheetTarget.device.id) ?? sheetTarget.device) : null;

  const openSheet = (target: SheetTarget) => {
    setSheetTarget(target);
    setSheetOpen(true);
  };

  const locationItems: Record<string, string> = { all: "All locations", none: "No location" };
  for (const l of locations) locationItems[String(l.id)] = l.name;

  return (
    <div className="min-h-screen">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-3">
          <img src="/favicon.svg" alt="" className="size-7" />
          <h1 className="text-lg font-semibold tracking-tight">netscan</h1>
          <nav className="ml-auto flex items-center gap-1">
            <a href="/api/docs" className={buttonVariants({ variant: "ghost" })}>
              <BookOpen /> API
            </a>
            <Button variant="ghost" onClick={() => setShowSettings(true)}>
              <SettingsIcon /> Settings
            </Button>
            {info && <span className="ml-2 text-xs text-muted-foreground">v{info.version}</span>}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-4 px-4 py-6">
        <ScanStatusBar />

        <div className="flex flex-wrap items-center gap-3">
          <ToggleGroup
            variant="outline"
            spacing={0}
            value={[presence]}
            onValueChange={(v) => v[0] && setPresence(v[0] as Presence)}
            aria-label="Filter by status"
          >
            {(["all", "online", "offline"] as const).map((p) => (
              <ToggleGroupItem
                key={p}
                value={p}
                className="capitalize aria-pressed:bg-primary/10 aria-pressed:text-primary aria-pressed:hover:bg-primary/15"
              >
                {p} <span className="tabular-nums text-muted-foreground">{counts[p]}</span>
              </ToggleGroupItem>
            ))}
          </ToggleGroup>

          <div className="relative min-w-56 flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder="Search name, IP, MAC…"
              aria-label="Search devices"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <Select items={locationItems} value={locationFilter} onValueChange={(v) => setLocationFilter(v ?? "all")}>
            <SelectTrigger aria-label="Filter by location" className="min-w-40">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All locations</SelectItem>
              <SelectItem value="none">No location</SelectItem>
              {locations.length > 0 && <SelectSeparator />}
              {locations.map((l) => (
                <SelectItem key={l.id} value={String(l.id)}>
                  {l.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <div className="ml-auto flex gap-2">
            <Button variant="outline" onClick={() => setShowLocations(true)}>
              <MapPin /> Locations
            </Button>
            <Button onClick={() => openSheet({ kind: "new" })}>
              <Plus /> Add device
            </Button>
          </div>
        </div>

        {devices.isPending && <p className="py-12 text-center text-sm text-muted-foreground">Loading devices…</p>}
        {devices.error && (
          <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive">
            Could not load devices: {devices.error.message}
          </p>
        )}
        {devices.data && all.length === 0 && (
          <div className="rounded-xl border border-dashed py-16 text-center">
            <p className="font-medium">No devices yet</p>
            <p className="mt-1 text-sm text-muted-foreground">
              Devices appear here once the network is scanned. You can also add one by hand.
            </p>
          </div>
        )}
        {all.length > 0 &&
          (visible.length > 0 ? (
            <DeviceTable
              devices={visible}
              selectedId={sheetOpen && sheetDevice ? sheetDevice.id : null}
              onSelect={(d) => openSheet({ kind: "edit", device: d })}
            />
          ) : (
            <p className="py-12 text-center text-sm text-muted-foreground">No devices match the filters.</p>
          ))}
      </main>

      <DeviceSheet open={sheetOpen} onOpenChange={setSheetOpen} device={sheetDevice} />
      <LocationsDialog open={showLocations} onOpenChange={setShowLocations} />
      <SettingsDialog open={showSettings} onOpenChange={setShowSettings} />
    </div>
  );
}

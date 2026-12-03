import { useMemo, useState } from "react";
import { Download, MapPin, Plus, Search, Tag as TagIcon } from "lucide-react";
import type { Device } from "@/api/client";
import { useNavigate } from "react-router";
import { useCanEdit, useDevices, useLocations, useTags } from "@/api/hooks";
import { DeviceSheet } from "@/components/DeviceSheet";
import { DeviceTable } from "@/components/DeviceTable";
import { LocationsDialog } from "@/components/LocationsDialog";
import { ScanStatusBar } from "@/components/ScanStatusBar";
import { TagsDialog } from "@/components/TagsDialog";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

/** The status buttons: presence, or devices not yet marked as known. */
type Presence = "all" | "online" | "offline" | "unknown";
/** What the side sheet shows; kept while it animates closed. */
type SheetTarget = { kind: "new" } | { kind: "edit"; device: Device };

export function DevicesPage() {
  const devices = useDevices();
  const { data: locations = [] } = useLocations();
  const { data: tags = [] } = useTags();
  const canEdit = useCanEdit();
  const navigate = useNavigate();

  const [presence, setPresence] = useState<Presence>("all");
  const [locationFilter, setLocationFilter] = useState("all");
  const [tagFilter, setTagFilter] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [sheetOpen, setSheetOpen] = useState(false);
  const [sheetTarget, setSheetTarget] = useState<SheetTarget>({ kind: "new" });
  const [showLocations, setShowLocations] = useState(false);
  const [showTags, setShowTags] = useState(false);

  const all = useMemo(() => devices.data ?? [], [devices.data]);
  const counts = {
    all: all.length,
    // Devices without a MAC (added by hand, never seen) are neither: they only count under "all".
    online: all.filter((d) => d.macs.length > 0 && d.online).length,
    offline: all.filter((d) => d.macs.length > 0 && !d.online).length,
    unknown: all.filter((d) => !d.known).length,
  };

  // A filter on a tag that was renamed or deleted no longer applies.
  const activeTag = tagFilter && tags.some((t) => t.name === tagFilter) ? tagFilter : null;

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter((d) => {
      if (presence === "unknown" && d.known) return false;
      if ((presence === "online" || presence === "offline") && (d.macs.length === 0 || d.online !== (presence === "online"))) return false;
      if (locationFilter === "none" && d.location_id !== null) return false;
      if (locationFilter !== "all" && locationFilter !== "none" && d.location_id !== Number(locationFilter)) return false;
      if (activeTag && !d.tags.some((t) => t.toLowerCase() === activeTag.toLowerCase())) return false;
      if (!q) return true;
      return [d.name, d.ip, d.comments, d.location_name, d.vendor, d.manufacturer, d.model, ...d.macs, ...d.tags].some((v) => v?.toLowerCase().includes(q));
    });
  }, [all, presence, locationFilter, activeTag, search]);

  // Prefer the live copy (refreshed after edits and scans); fall back to the
  // snapshot, e.g. while the sheet closes after a delete.
  const sheetDevice =
    sheetTarget.kind === "edit" ? (all.find((d) => d.id === sheetTarget.device.id) ?? sheetTarget.device) : null;

  const openSheet = (target: SheetTarget) => {
    setSheetTarget(target);
    setSheetOpen(true);
  };

  // The same filters as `visible`, applied by the server.
  const exportParams = new URLSearchParams();
  if (presence === "unknown") exportParams.set("known", "false");
  else if (presence !== "all") exportParams.set("status", presence);
  if (locationFilter === "none") exportParams.set("has_location", "false");
  else if (locationFilter !== "all") exportParams.set("location_id", locationFilter);
  if (activeTag) exportParams.set("tag", activeTag);
  if (search.trim()) exportParams.set("q", search.trim());
  const exportQuery = exportParams.toString();
  const exportUrl = `/api/v1/devices.csv${exportQuery ? `?${exportQuery}` : ""}`;

  const locationItems: Record<string, string> = { all: "All locations", none: "No location" };
  for (const l of locations) locationItems[String(l.id)] = l.name;
  const tagItems: Record<string, string> = { all: "All tags" };
  for (const t of tags) tagItems[t.name] = t.name;

  return (
    <>
      <ScanStatusBar />

      <div className="flex flex-wrap items-center gap-3">
        <ToggleGroup
          variant="outline"
          spacing={0}
          value={[presence]}
          onValueChange={(v) => v[0] && setPresence(v[0] as Presence)}
          aria-label="Filter by status"
        >
          {(["all", "online", "offline", "unknown"] as const).map((p) => (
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
            placeholder="Search name, IP, MAC, vendor…"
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

        {tags.length > 0 && (
          <Select items={tagItems} value={activeTag ?? "all"} onValueChange={(v) => setTagFilter(v === "all" ? null : v)}>
            <SelectTrigger aria-label="Filter by tag" className="min-w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All tags</SelectItem>
              <SelectSeparator />
              {tags.map((t) => (
                <SelectItem key={t.id} value={t.name}>
                  {t.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}

        <div className="ml-auto flex gap-2">
          <a
            href={exportUrl}
            download
            className={buttonVariants({ variant: "outline" })}
            title="Download the devices shown as CSV"
          >
            <Download /> Export CSV
          </a>
          {canEdit && (
            <>
              {/* Icons only below 2xl, so the filters and buttons stay on one line on a laptop. */}
              <Button variant="outline" onClick={() => setShowTags(true)} aria-label="Tags" title="Manage tags">
                <TagIcon /> <span className="hidden 2xl:inline">Tags</span>
              </Button>
              <Button variant="outline" onClick={() => setShowLocations(true)} aria-label="Locations" title="Manage locations">
                <MapPin /> <span className="hidden 2xl:inline">Locations</span>
              </Button>
              <Button onClick={() => openSheet({ kind: "new" })}>
                <Plus /> Add device
              </Button>
            </>
          )}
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
            Devices appear here once the network is scanned.{canEdit && " You can also add one by hand."}
          </p>
        </div>
      )}
      {all.length > 0 &&
        (visible.length > 0 ? (
          <DeviceTable
            devices={visible}
            selectedId={sheetOpen && sheetDevice ? sheetDevice.id : null}
            // Viewers cannot edit: show the device's page instead.
            onSelect={(d) => (canEdit ? openSheet({ kind: "edit", device: d }) : void navigate(`/devices/${d.id}`))}
          />
        ) : (
          <p className="py-12 text-center text-sm text-muted-foreground">No devices match the filters.</p>
        ))}
      <DeviceSheet open={sheetOpen} onOpenChange={setSheetOpen} device={sheetDevice} />
      <LocationsDialog open={showLocations} onOpenChange={setShowLocations} />
      <TagsDialog open={showTags} onOpenChange={setShowTags} />
    </>
  );
}

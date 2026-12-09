import { useEffect, useMemo, useRef, useState } from "react";
import { CheckSquare, Download, ListFilter, Pencil, Plus, Search, Trash2, Upload, UserCheck, X } from "lucide-react";
import type { Device } from "@/api/client";
import { useNavigate, useSearchParams } from "react-router";
import {
  useBulkDeleteDevices,
  useBulkUpdateDevices,
  useCanEdit,
  useDevices,
  useLocations,
  useMergeSuggestions,
  useTags,
} from "@/api/hooks";
import { BulkEditDialog } from "@/components/BulkEditDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DeviceFiltersDialog } from "@/components/DeviceFiltersDialog";
import { DeviceSheet } from "@/components/DeviceSheet";
import { DeviceTable } from "@/components/DeviceTable";
import { ImportDialog } from "@/components/ImportDialog";
import { ScanStatusBar } from "@/components/ScanStatusBar";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { deviceTypes } from "@/deviceTypes";
import {
  activeFilterCount,
  filtersFromParams,
  filtersToApiParams,
  filtersToParams,
  matchesFilters,
  noFilters,
  type DeviceFilters,
} from "@/deviceFilters";
import { displayName } from "@/format";
import { useNow } from "@/hooks/useNow";
import { withBase } from "@/lib/base";
import { bulkSummary, type BulkSummary } from "@/lib/bulk";
import { isTracked } from "@/lib/device";

/** The status buttons: presence, or devices not yet marked as known. */
type Presence = "all" | "online" | "offline" | "unknown";
const presences: Presence[] = ["all", "online", "offline", "unknown"];
/** What the side sheet shows; kept while it animates closed. */
type SheetTarget = { kind: "new" } | { kind: "edit"; device: Device };

export function DevicesPage() {
  const devices = useDevices();
  const { data: suggestions } = useMergeSuggestions();
  const suggested = useMemo(() => new Set(suggestions?.map((s) => s.device_id)), [suggestions]);
  const { data: locations = [] } = useLocations();
  const { data: tags = [] } = useTags();
  const canEdit = useCanEdit();
  const navigate = useNavigate();

  // The filters live in the URL (`?status=unknown&location=3&tag=iot&q=pi`), so a filtered view can
  // be linked to (the Tags and Locations dialogs do) and bookmarked. Those of the Filters dialog are
  // in `deviceFilters.ts`.
  const [params, setParams] = useSearchParams();
  const status = params.get("status") as Presence | null;
  const presence: Presence = status && presences.includes(status) ? status : "all";
  // A location id, "none" (no location) or "all".
  const locationFilter = params.get("location") ?? "all";
  const search = params.get("q") ?? "";
  const setParam = (key: string, value: string | null) =>
    setParams(
      (p) => {
        const next = new URLSearchParams(p);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      // Typing in the search box should not add a history entry per keystroke.
      { replace: true },
    );
  const setPresence = (p: Presence) => setParam("status", p === "all" ? null : p);
  const setLocationFilter = (v: string) => setParam("location", v === "all" ? null : v);
  const setFilters = (f: DeviceFilters) => setParams((p) => filtersToParams(p, f));
  const setSearch = (v: string) => setParam("q", v || null);
  // The search box is uncontrolled: the URL updates a moment after each keystroke, and a controlled
  // input would snap back to the older value in between and drop characters. Copy the URL into it
  // only when the change came from elsewhere (a link, back/forward), not while typing.
  const searchInput = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const input = searchInput.current;
    if (input && input !== document.activeElement && input.value !== search) input.value = search;
  }, [search]);
  const [sheetOpen, setSheetOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const now = useNow();
  const [sheetTarget, setSheetTarget] = useState<SheetTarget>({ kind: "new" });
  // The ticked devices while selecting several (the checkboxes show), or null.
  const [selection, setSelection] = useState<Set<number> | null>(null);
  const [bulkEditing, setBulkEditing] = useState(false);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  // What the last bulk change did, shown in the selection bar.
  const [bulkResult, setBulkResult] = useState<BulkSummary | null>(null);
  const bulkUpdate = useBulkUpdateDevices();
  const bulkDelete = useBulkDeleteDevices();

  const all = useMemo(() => devices.data ?? [], [devices.data]);
  const counts = {
    all: all.length,
    // Devices without a MAC or Z-Wave node (added by hand, never seen) are neither: they only count under "all".
    online: all.filter((d) => isTracked(d) && d.online).length,
    offline: all.filter((d) => isTracked(d) && !d.online).length,
    unknown: all.filter((d) => !d.known).length,
  };

  const urlFilters = useMemo(() => filtersFromParams(params), [params]);
  // A filter on a tag that was renamed or deleted no longer applies.
  const activeTag = urlFilters.tag && tags.some((t) => t.name === urlFilters.tag) ? urlFilters.tag : null;
  const filters = useMemo(() => ({ ...urlFilters, tag: activeTag }), [urlFilters, activeTag]);

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all.filter((d) => {
      if (presence === "unknown" && d.known) return false;
      if ((presence === "online" || presence === "offline") && (!isTracked(d) || d.online !== (presence === "online"))) return false;
      if (locationFilter === "none" && d.location_id !== null) return false;
      if (locationFilter !== "all" && locationFilter !== "none" && d.location_id !== Number(locationFilter)) return false;
      if (!matchesFilters(d, filters, now)) return false;
      if (!q) return true;
      return [d.name, ...d.ips, d.comments, d.location_name, d.vendor, d.manufacturer, d.model, ...d.macs, ...d.tags].some((v) => v?.toLowerCase().includes(q));
    });
  }, [all, presence, locationFilter, filters, now, search]);

  // Only ticked devices that are shown count: a bulk change never touches a device a filter or a
  // scan has hidden. The table starts its next change from these, which unticks the hidden ones.
  const selected = useMemo(() => (selection ? visible.filter((d) => selection.has(d.id)) : []), [visible, selection]);
  const shownSelection = useMemo(() => (selection ? new Set(selected.map((d) => d.id)) : null), [selection, selected]);
  const changeSelection = (ids: Set<number>) => {
    setSelection(ids);
    setBulkResult(null);
  };
  const stopSelecting = () => {
    setSelection(null);
    setBulkResult(null);
  };
  // Esc leaves selection mode, unless a dialog is open (Esc closes that).
  const dialogOpen = sheetOpen || importing || filtersOpen || bulkEditing || bulkDeleting;
  useEffect(() => {
    if (!selection || dialogOpen) return;
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") stopSelecting();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [selection, dialogOpen]);
  const unknownSelected = selected.filter((d) => !d.known);
  const markKnown = () =>
    bulkUpdate.mutate(
      { ids: unknownSelected.map((d) => d.id), known: true },
      {
        onSuccess: (r) => setBulkResult(bulkSummary(`Marked ${r.updated} known`, r.skipped, selected)),
        onError: (e) => setBulkResult({ text: `Could not update: ${e.message}` }),
      },
    );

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
  filtersToApiParams(filters, exportParams);
  if (search.trim()) exportParams.set("q", search.trim());
  const exportQuery = exportParams.toString();
  const exportUrl = `${withBase("/api/v1/devices.csv")}${exportQuery ? `?${exportQuery}` : ""}`;

  const locationItems: Record<string, string> = { all: "All locations", none: "No location" };
  for (const l of locations) locationItems[String(l.id)] = l.name;

  // The Filters dialog's filters in use, each with a button that removes it.
  const connectedTo = filters.connectedTo === null ? undefined : all.find((d) => d.id === filters.connectedTo);
  const chips: { key: keyof DeviceFilters; label: string }[] = [];
  if (filters.notSeenDays !== null)
    chips.push({ key: "notSeenDays", label: `Not seen for ${filters.notSeenDays}+ day${filters.notSeenDays === 1 ? "" : "s"}` });
  if (filters.connectedTo !== null)
    chips.push({ key: "connectedTo", label: `Connected to ${connectedTo ? displayName(connectedTo) : `device ${filters.connectedTo}`}` });
  if (filters.vendor !== null) chips.push({ key: "vendor", label: `Vendor: ${filters.vendor}` });
  if (filters.type !== null) chips.push({ key: "type", label: `Type: ${deviceTypes[filters.type].label}` });
  if (filters.tag !== null) chips.push({ key: "tag", label: `Tag: ${filters.tag}` });
  if (filters.network !== null) chips.push({ key: "network", label: filters.network === "zwave" ? "Z-Wave devices" : "IP network devices" });
  const filterCount = activeFilterCount(filters);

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
            ref={searchInput}
            defaultValue={search}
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

        <Button
          variant="outline"
          onClick={() => setFiltersOpen(true)}
          aria-label={filterCount > 0 ? `Filters, ${filterCount} in use` : "Filters"}
        >
          <ListFilter /> Filters
          {filterCount > 0 && (
            <span className="rounded-full bg-primary px-1.5 text-xs leading-5 text-primary-foreground tabular-nums">
              {filterCount}
            </span>
          )}
        </Button>

        <div className="ml-auto flex gap-2">
          <a
            href={exportUrl}
            download
            className={buttonVariants({ variant: "outline" })}
            title="Download the devices shown as CSV"
            aria-label="Export CSV"
          >
            {/* Icons only on phones, so the buttons fit beside each other. */}
            <Download /> <span className="hidden sm:inline">Export CSV</span>
          </a>
          {canEdit && (
            <>
              <Button
                variant="outline"
                onClick={() => setImporting(true)}
                title="Add or update devices from a CSV file"
                aria-label="Import CSV"
              >
                <Upload /> <span className="hidden sm:inline">Import CSV</span>
              </Button>
              <Button
                variant="outline"
                aria-pressed={selection !== null}
                onClick={() => (selection ? stopSelecting() : changeSelection(new Set()))}
                title="Select several devices to edit or delete them together (or Ctrl-click a device)"
                aria-label="Select devices"
              >
                <CheckSquare /> <span className="hidden sm:inline">Select</span>
              </Button>
              <Button onClick={() => openSheet({ kind: "new" })}>
                <Plus /> Add device
              </Button>
            </>
          )}
        </div>
      </div>

      {chips.length > 0 && (
        <div className="flex flex-wrap items-center gap-2" aria-label="Filters in use">
          {chips.map((c) => (
            <span
              key={c.key}
              className="inline-flex h-7 items-center gap-1 rounded-full border bg-muted/50 pr-1 pl-3 text-xs font-medium"
            >
              {c.label}
              <Button
                variant="ghost"
                size="icon-xs"
                className="rounded-full"
                onClick={() => setFilters({ ...filters, [c.key]: null })}
                aria-label={`Remove filter: ${c.label}`}
              >
                <X />
              </Button>
            </span>
          ))}
          {chips.length > 1 && (
            <Button variant="link" size="sm" onClick={() => setFilters(noFilters)}>
              Clear filters
            </Button>
          )}
        </div>
      )}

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
            suggested={suggested}
            // Viewers cannot edit: show the device's page instead.
            onSelect={(d) => (canEdit ? openSheet({ kind: "edit", device: d }) : void navigate(`/devices/${d.id}`))}
            selection={shownSelection}
            onSelectionChange={canEdit ? changeSelection : undefined}
          />
        ) : (
          <p className="py-12 text-center text-sm text-muted-foreground">No devices match the filters.</p>
        ))}
      {selection && (
        <>
          {/* Room below the list, so the bar does not cover the last devices. */}
          <div aria-hidden="true" className="h-16" />
          <div
            role="toolbar"
            aria-label="Selected devices"
            className="fixed inset-x-0 bottom-4 z-40 mx-auto flex w-fit max-w-[calc(100vw-2rem)] flex-wrap items-center gap-2 rounded-xl border bg-popover p-2 pl-4 text-sm shadow-lg"
          >
            <span className="font-medium tabular-nums" aria-live="polite">
              {selected.length === 0 ? "Select devices" : `${selected.length} selected`}
            </span>
            {bulkResult && (
              <span className="text-muted-foreground" title={bulkResult.detail} role="status">
                {bulkResult.text}
              </span>
            )}
            <div className="flex gap-1.5">
              {unknownSelected.length > 0 && (
                <Button size="sm" variant="outline" onClick={markKnown} disabled={bulkUpdate.isPending}>
                  <UserCheck /> <span className="hidden sm:inline">Mark known</span>
                </Button>
              )}
              <Button size="sm" variant="outline" onClick={() => setBulkEditing(true)} disabled={selected.length === 0}>
                <Pencil /> Edit
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="text-destructive hover:text-destructive"
                onClick={() => {
                  bulkDelete.reset();
                  setBulkDeleting(true);
                }}
                disabled={selected.length === 0}
              >
                <Trash2 /> Delete
              </Button>
              <Button size="sm" variant="ghost" onClick={stopSelecting} aria-label="Done selecting">
                <X /> <span className="hidden sm:inline">Done</span>
              </Button>
            </div>
          </div>
          <BulkEditDialog open={bulkEditing} onOpenChange={setBulkEditing} devices={selected} onDone={setBulkResult} />
          <ConfirmDialog
            open={bulkDeleting}
            onOpenChange={setBulkDeleting}
            title={`Delete ${selected.length} device${selected.length === 1 ? "" : "s"}?`}
            description={
              <>
                {selected
                  .slice(0, 5)
                  .map((d) => displayName(d))
                  .join(", ")}
                {selected.length > 5 && ` and ${selected.length - 5} more`}. Their history is deleted too. Devices still on the
                network come back as new devices.
              </>
            }
            confirmLabel={`Delete ${selected.length}`}
            pending={bulkDelete.isPending}
            error={bulkDelete.error?.message}
            onConfirm={() =>
              bulkDelete.mutate(
                selected.map((d) => d.id),
                {
                  onSuccess: (r) => {
                    setBulkDeleting(false);
                    // The kept ones stay ticked, so the reason is easy to act on.
                    setSelection(new Set(r.skipped.map((s) => s.id)));
                    setBulkResult(bulkSummary(`Deleted ${r.deleted}`, r.skipped, selected));
                  },
                },
              )
            }
          />
        </>
      )}
      <DeviceSheet open={sheetOpen} onOpenChange={setSheetOpen} device={sheetDevice} />
      <DeviceFiltersDialog
        open={filtersOpen}
        onOpenChange={setFiltersOpen}
        devices={all}
        filters={filters}
        onApply={setFilters}
      />
      {canEdit && <ImportDialog open={importing} onOpenChange={setImporting} />}
    </>
  );
}

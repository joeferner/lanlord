import { useRef, useState } from "react";
import { Upload } from "lucide-react";
import type { ImportReport, ImportRow } from "@/api/client";
import { useImportDevices } from "@/api/hooks";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";

const actionLabels: Record<ImportRow["action"], string> = {
  create: "New",
  update: "Changed",
  unchanged: "Unchanged",
  error: "Error",
};

function plural(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

/** "3 new devices, 1 changed, 2 with errors". */
function summary(r: ImportReport, applied: boolean) {
  const parts = [
    r.created > 0 && `${plural(r.created, "device")} ${applied ? "added" : "to add"}`,
    r.updated > 0 && `${plural(r.updated, "device")} ${applied ? "changed" : "to change"}`,
    r.unchanged > 0 && `${r.unchanged} unchanged`,
    r.failed > 0 && `${plural(r.failed, "row")} with errors${applied ? " skipped" : ""}`,
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "No devices in the file";
}

/**
 * Imports devices from a CSV file in the format of the export: shows what would change first, and
 * writes only when confirmed.
 */
export function ImportDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const importer = useImportDevices();
  const [file, setFile] = useState<{ name: string; csv: string } | null>(null);
  const [showUnchanged, setShowUnchanged] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const report = importer.data;
  const applied = report?.applied ?? false;

  const close = (next: boolean) => {
    if (importer.isPending) return;
    onOpenChange(next);
    if (!next) {
      setFile(null);
      setShowUnchanged(false);
      importer.reset();
    }
  };

  const choose = async (f: File | undefined) => {
    if (!f) return;
    const csv = await f.text();
    setFile({ name: f.name, csv });
    importer.mutate({ csv, apply: false });
  };

  const rows = (report?.rows ?? []).filter((r) => showUnchanged || r.action !== "unchanged");
  const writes = report ? report.created + report.updated : 0;

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Import devices</DialogTitle>
        </DialogHeader>

        <DialogBody>
          <DialogDescription>
            A CSV file with a header row, like the export: name, macs, type, location, connected_to, connected_port, tags,
            comments, web_url, static_ip, watched and known. Rows match devices by MAC; others are added. Empty cells leave a field
            as it is. Nothing changes until you confirm.
          </DialogDescription>
          <div className="flex items-center gap-3">
            <input
              ref={input}
              type="file"
              accept=".csv,text/csv"
              className="hidden"
              onChange={(e) => {
                void choose(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
            <Button variant="outline" disabled={importer.isPending || applied} onClick={() => input.current?.click()}>
              <Upload /> {file ? "Choose another file" : "Choose a CSV file"}
            </Button>
            {file && <span className="truncate text-sm text-muted-foreground">{file.name}</span>}
          </div>

          {importer.error && <p className="text-sm text-destructive">{importer.error.message}</p>}
          {importer.isPending && <p className="text-sm text-muted-foreground">Reading the file…</p>}

          {report && !importer.isPending && (
            <div className="space-y-3 text-sm">
              <p className={cn(applied && "font-medium")}>
                {applied ? "Imported: " : ""}
                {summary(report, applied)}.
              </p>
              {report.new_locations.length > 0 && (
                <p className="text-muted-foreground">
                  {applied ? "Created" : "New"} {report.new_locations.length === 1 ? "location" : "locations"}:{" "}
                  {report.new_locations.join(", ")}
                </p>
              )}
              {report.ignored_columns.length > 0 && (
                <p className="text-muted-foreground">Columns not imported: {report.ignored_columns.join(", ")}</p>
              )}
              {report.unchanged > 0 && (
                <label className="flex items-center gap-2 text-muted-foreground">
                  <input type="checkbox" checked={showUnchanged} onChange={(e) => setShowUnchanged(e.target.checked)} />
                  Show unchanged rows
                </label>
              )}
              {rows.length > 0 && (
                <ul className="divide-y rounded-md border">
                  {rows.map((r) => (
                    <RowItem key={r.line} row={r} />
                  ))}
                </ul>
              )}
            </div>
          )}
        </DialogBody>

        <DialogFooter>
          {applied ? (
            <Button onClick={() => close(false)}>Close</Button>
          ) : (
            <>
              <Button variant="outline" onClick={() => close(false)} disabled={importer.isPending}>
                Cancel
              </Button>
              <Button
                disabled={!file || !report || writes === 0 || importer.isPending}
                onClick={() => file && importer.mutate({ csv: file.csv, apply: true })}
              >
                {writes > 0 ? `Import ${plural(writes, "device")}` : "Import"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function RowItem({ row }: { row: ImportRow }) {
  const label = row.name ?? row.macs[0] ?? "Unnamed device";
  return (
    <li className="space-y-1 px-3 py-2">
      <div className="flex items-center gap-2">
        <Badge
          variant={row.action === "error" ? "destructive" : row.action === "create" ? "default" : "secondary"}
          className="shrink-0"
        >
          {actionLabels[row.action]}
        </Badge>
        <span className="truncate font-medium">{label}</span>
        <span className="ml-auto shrink-0 text-xs text-muted-foreground">line {row.line}</span>
      </div>
      {row.error && <p className="text-destructive">{row.error}</p>}
      {row.changes.length > 0 && (
        <ul className="text-muted-foreground">
          {row.changes.map((c) => (
            <li key={c.field}>
              <span className="text-foreground">{c.field}</span>: {c.from != null && <>{c.from} → </>}
              {c.to ?? "—"}
            </li>
          ))}
        </ul>
      )}
      {row.warnings.map((w) => (
        <p key={w} className="text-amber-600 dark:text-amber-500">
          {w}
        </p>
      ))}
    </li>
  );
}

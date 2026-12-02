import { AlertTriangle, Radar, RefreshCw } from "lucide-react";
import { useCanEdit, useScanStatus, useStartScan } from "@/api/hooks";
import { fullDate, timeAgo } from "@/format";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/** Last/next sweep and a "Scan now" button; shows sweep errors as a banner. */
export function ScanStatusBar() {
  const { data: status } = useScanStatus();
  const start = useStartScan();
  const canEdit = useCanEdit();
  if (!status) return null;

  if (!status.enabled) {
    return <p className="text-xs text-muted-foreground">Scanning is disabled in the configuration.</p>;
  }

  const last = status.last_scan;
  const error = start.error?.message ?? last?.error;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <Radar className="size-3.5" />
          {status.interface && status.cidr ? (
            <span className="font-mono">
              {status.interface} · {status.cidr}
            </span>
          ) : (
            "Network not detected yet"
          )}
        </span>
        {status.running ? (
          <span>Scanning…</span>
        ) : (
          last && (
            <span title={fullDate(last.started_at)}>
              Last scan {timeAgo(last.started_at)}
              {!last.error && ` · ${last.hosts_found} hosts in ${(last.duration_ms / 1000).toFixed(1)} s`}
              {last.new_devices > 0 && ` · ${last.new_devices} new`}
            </span>
          )
        )}
        {!status.running && status.next_scan_at && (
          <span title={fullDate(status.next_scan_at)}>Next {timeAgo(status.next_scan_at)}</span>
        )}
        {canEdit && (
          <Button variant="ghost" size="xs" className="text-primary hover:text-primary" onClick={() => start.mutate()} disabled={status.running || start.isPending}>
            <RefreshCw className={status.running ? "animate-spin" : ""} /> Scan now
          </Button>
        )}
      </div>
      {error && !status.running && (
        <Alert className="border-amber-500/40 bg-amber-50 text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
          <AlertTriangle />
          <AlertTitle>Scan failed</AlertTitle>
          <AlertDescription className="text-amber-900/90 dark:text-amber-200/90">{error}</AlertDescription>
        </Alert>
      )}
    </div>
  );
}

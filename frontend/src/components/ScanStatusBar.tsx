import { AlertTriangle, Radar, RefreshCw } from "lucide-react";
import { useScanStatus, useStartScan } from "../api/hooks";
import { fullDate, timeAgo } from "../format";

/** Last/next sweep and a "Scan now" button; shows sweep errors as a banner. */
export function ScanStatusBar() {
  const { data: status } = useScanStatus();
  const start = useStartScan();
  if (!status) return null;

  if (!status.enabled) {
    return <p className="text-xs text-zinc-500">Scanning is disabled in the configuration.</p>;
  }

  const last = status.last_scan;
  const error = start.error?.message ?? last?.error;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500">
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
        <button
          type="button"
          className="inline-flex items-center gap-1 font-medium text-teal-700 hover:text-teal-900 disabled:opacity-50 dark:text-teal-400 dark:hover:text-teal-300"
          onClick={() => start.mutate()}
          disabled={status.running || start.isPending}
        >
          <RefreshCw className={`size-3.5 ${status.running ? "animate-spin" : ""}`} /> Scan now
        </button>
      </div>
      {error && !status.running && (
        <p className="flex items-start gap-2 rounded-md bg-amber-50 p-2.5 text-sm text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            <span className="font-medium">Scan failed: </span>
            {error}
          </span>
        </p>
      )}
    </div>
  );
}

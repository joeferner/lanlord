import type { BulkSkipped, Device } from "@/api/client";
import { displayName } from "@/format";

/** A line for the selection bar, with the skipped devices and why in `detail`. */
export type BulkSummary = { text: string; detail?: string };

/** What a bulk change did, for the selection bar. */
export function bulkSummary(done: string, skipped: BulkSkipped[], devices: Device[]): BulkSummary {
  if (skipped.length === 0) return { text: done };
  const name = (id: number) => {
    const d = devices.find((d) => d.id === id);
    return d ? displayName(d) : `Device ${id}`;
  };
  return {
    text: `${done} · ${skipped.length} skipped`,
    detail: skipped.map((s) => `${name(s.id)}: ${s.reason}`).join("\n"),
  };
}

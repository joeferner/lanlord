import type { Segment } from "@/presence";
import { duration, startOfDay } from "@/format";
import { cn } from "@/lib/utils";

const stateLabel = { online: "Online", offline: "Offline", unseen: "Not seen yet" };
const stateClass = {
  online: "bg-emerald-500",
  offline: "bg-muted-foreground/25",
  unseen: "bg-[repeating-linear-gradient(135deg,transparent_0_4px,var(--color-border)_4px_6px)]",
};

function when(t: number): string {
  return new Date(t).toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" });
}

/** Axis labels: every 6 hours for a day, otherwise at midnights (weekly for long ranges). */
function ticks(start: number, end: number): { at: number; label: string }[] {
  const out: { at: number; label: string }[] = [];
  const span = end - start;
  if (span <= 2 * 86_400_000) {
    const d = new Date(start);
    d.setMinutes(0, 0, 0);
    for (let t = d.getTime(); t <= end; t += 3_600_000) {
      const h = new Date(t).getHours();
      if (t > start && h % 6 === 0) {
        out.push({ at: t, label: new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) });
      }
    }
    return out;
  }
  const weekly = span > 10 * 86_400_000;
  for (let t = startOfDay(new Date(start)); t <= end; ) {
    const d = new Date(t);
    if (t > start && (!weekly || d.getDay() === 1)) {
      out.push({
        at: t,
        label: weekly
          ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
          : d.toLocaleDateString(undefined, { weekday: "short" }),
      });
    }
    d.setDate(d.getDate() + 1); // DST-safe next midnight
    t = d.getTime();
  }
  return out;
}

export function PresenceBar({ segments, start, end }: { segments: Segment[]; start: number; end: number }) {
  const pos = (t: number) => `${((t - start) / (end - start)) * 100}%`;
  // Labels too close to the ends would be cut off.
  const axis = ticks(start, end).filter((t) => {
    const f = (t.at - start) / (end - start);
    return f > 0.04 && f < 0.96;
  });
  return (
    <div>
      <div className="relative h-8 overflow-hidden rounded-md border bg-background" role="img" aria-label="Presence over time">
        {segments.map((s) => (
          <div
            key={s.start}
            className={cn("absolute inset-y-0", stateClass[s.state])}
            style={{ left: pos(s.start), width: pos(start + (s.end - s.start)) }}
            title={`${stateLabel[s.state]} · ${when(s.start)} – ${when(s.end)} (${duration(s.end - s.start)})`}
          />
        ))}
        {axis.map((t) => (
          <div key={t.at} className="pointer-events-none absolute inset-y-0 w-px bg-background/70" style={{ left: pos(t.at) }} />
        ))}
      </div>
      <div className="relative mt-1 h-4 text-[11px] text-muted-foreground">
        {axis.map((t) => (
          <span key={t.at} className="absolute -translate-x-1/2 whitespace-nowrap" style={{ left: pos(t.at) }}>
            {t.label}
          </span>
        ))}
      </div>
      <div className="mt-2 flex gap-4 text-xs text-muted-foreground">
        {(["online", "offline", "unseen"] as const)
          .filter((st) => segments.some((s) => s.state === st))
          .map((st) => (
            <span key={st} className="inline-flex items-center gap-1.5">
              <span className={cn("size-2.5 rounded-sm border", stateClass[st])} />
              {stateLabel[st]}
            </span>
          ))}
      </div>
    </div>
  );
}

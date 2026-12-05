import { useState } from "react";
import type { EventKind } from "@/api/client";
import { useEventFeed } from "@/api/hooks";
import { EventList } from "@/components/EventList";
import { Button } from "@/components/ui/button";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

type Filter = EventKind | "all";

const kindLabels: Record<EventKind, string> = {
  new: "New",
  online: "Online",
  offline: "Offline",
  ip_change: "IP changes",
  merged: "Merges",
  dhcp_server: "DHCP servers",
  port_opened: "Ports opened",
  port_closed: "Ports closed",
};

export function EventsPage() {
  const [filter, setFilter] = useState<Filter>("all");
  const feed = useEventFeed(filter === "all" ? undefined : filter);
  const events = feed.data?.pages.flatMap((p) => p.events) ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-xl font-semibold tracking-tight">Events</h1>
        <ToggleGroup
          variant="outline"
          spacing={0}
          value={[filter]}
          onValueChange={(v) => v[0] && setFilter(v[0] as Filter)}
          aria-label="Filter by kind"
        >
          {(["all", "new", "online", "offline", "ip_change", "merged", "port_opened"] as const).map((k) => (
            <ToggleGroupItem
              key={k}
              value={k}
              className="aria-pressed:bg-primary/10 aria-pressed:text-primary aria-pressed:hover:bg-primary/15"
            >
              {k === "all" ? "All" : kindLabels[k]}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>

      <div className="rounded-xl border bg-card p-4 shadow-xs sm:p-6">
        {feed.isPending && <p className="py-8 text-center text-sm text-muted-foreground">Loading events…</p>}
        {feed.error && (
          <p className="rounded-lg bg-destructive/10 p-3 text-sm text-destructive">
            Could not load events: {feed.error.message}
          </p>
        )}
        {feed.data && events.length === 0 && (
          <p className="py-8 text-center text-sm text-muted-foreground">
            {filter === "all" ? "Nothing has happened yet. Events appear after the next scan." : "No events of this kind."}
          </p>
        )}
        <EventList events={events} showDevice />
        {feed.hasNextPage && (
          <div className="mt-6 text-center">
            <Button variant="outline" disabled={feed.isFetchingNextPage} onClick={() => void feed.fetchNextPage()}>
              {feed.isFetchingNextPage ? "Loading…" : "Load older events"}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

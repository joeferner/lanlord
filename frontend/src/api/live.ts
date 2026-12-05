// Live updates: the server's Server-Sent Events stream (`/api/v1/stream`)
// says which kinds of data changed, and we refetch just those queries.
// While connected, polling drops to a slow safety net (see `usePollInterval`).
import { useEffect, useSyncExternalStore } from "react";
import { useQueryClient } from "@tanstack/react-query";
import type { components } from "./schema";
import { withBase } from "@/lib/base";

type Change = components["schemas"]["Change"];
type Topic = components["schemas"]["Topic"];

// Query keys start with the topic name (see `keys` in hooks.ts).
const queryKey = (topic: Topic) => [topic];

let connected = false;
const listeners = new Set<() => void>();
function setConnected(value: boolean) {
  if (connected === value) return;
  connected = value;
  listeners.forEach((l) => l());
}

/** Whether the live-update stream is connected. */
export function useLiveConnected(): boolean {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => connected,
  );
}

/** Polling interval for data the stream announces: slow while connected. */
export function usePollInterval(disconnectedMs: number): number {
  return useLiveConnected() ? 5 * 60_000 : disconnectedMs;
}

/** Opens the stream; mount once, near the root. */
export function useLiveUpdates() {
  const qc = useQueryClient();
  useEffect(() => {
    const source = new EventSource(withBase("/api/v1/stream"));
    source.onopen = () => {
      setConnected(true);
      // Changes announced before the stream was open are not replayed: ones
      // while it was down, and on the first open, ones since the page loaded
      // its data. Refetch what is shown.
      void qc.invalidateQueries();
    };
    // EventSource reconnects by itself after errors.
    source.onerror = () => setConnected(false);
    source.addEventListener("change", (e) => {
      const { topics } = JSON.parse((e as MessageEvent<string>).data) as Change;
      for (const topic of topics) void qc.invalidateQueries({ queryKey: queryKey(topic) });
    });
    return () => {
      source.close();
      setConnected(false);
    };
  }, [qc]);
}

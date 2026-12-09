import { useEffect, useRef } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api,
  unwrap,
  type Check,
  type CreateAlertChannel,
  type CreateApiToken,
  type CreateDevice,
  type DeviceEvent,
  type EventKind,
  type TestAlertChannel,
  type UpdateAlertChannel,
  type UpdateDevice,
  type BulkUpdateDevices,
  type UpdateSettings,
} from "./client";
import { useLiveConnected, usePollInterval } from "./live";

const keys = {
  devices: ["devices"] as const,
  locations: ["locations"] as const,
  info: ["info"] as const,
  scan: ["scan"] as const,
  settings: ["settings"] as const,
  events: ["events"] as const,
  tags: ["tags"] as const,
  me: ["me"] as const,
  tokens: ["tokens"] as const,
  alerts: ["alerts"] as const,
  dhcpServers: ["dhcp_servers"] as const,
  checks: ["system", "checks"] as const,
};

export function useDevices() {
  const poll = usePollInterval(30_000);
  return useQuery({
    queryKey: keys.devices,
    queryFn: () => unwrap(api.GET("/api/v1/devices")),
    refetchInterval: poll,
  });
}

/** Which addresses of the subnet are in use, reserved and free; under `devices`, so device changes refresh it. */
export function useAddresses() {
  const poll = usePollInterval(30_000);
  return useQuery({
    queryKey: [...keys.devices, "addresses"],
    queryFn: () => unwrap(api.GET("/api/v1/addresses")),
    refetchInterval: poll,
  });
}

/** Vendor, kind and tracked device of each MAC; under `devices`, so device changes refresh it. */
export function useMacLookup(macs: string[]) {
  return useQuery({
    queryKey: [...keys.devices, "mac-lookup", macs],
    queryFn: () => unwrap(api.GET("/api/v1/mac-lookup", { params: { query: { macs: macs.join(",") } } })),
    enabled: macs.length > 0,
    placeholderData: (prev) => prev,
  });
}

/** One device; its key is under `devices`, so list invalidations refresh it too. */
export function useDevice(id: number) {
  const poll = usePollInterval(30_000);
  return useQuery({
    queryKey: [...keys.devices, id],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}", { params: { path: { id } } })),
    refetchInterval: poll,
  });
}

/** The UPnP root devices a device announced (refetched with the devices). */
export function useDeviceUpnp(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "upnp"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/upnp", { params: { path: { id } } })),
  });
}

/** What the router reported about a device (and, for its units, the unit). */
export function useDeviceRouter(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "router"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/router", { params: { path: { id } } })),
  });
}

/** The devices connected to a device (a switch, router, …), by port. */
export function useConnectedDevices(id: number | null) {
  return useQuery({
    queryKey: [...keys.devices, id, "connected"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/connected", { params: { path: { id: id! } } })),
    enabled: id !== null,
  });
}

/** The DHCP messages a device's MACs broadcast (latest per MAC). */
export function useDeviceDhcp(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "dhcp"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/dhcp", { params: { path: { id } } })),
  });
}

/** The host names and services a device announced over mDNS. */
export function useDeviceMdns(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "mdns"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/mdns", { params: { path: { id } } })),
  });
}

/**
 * A device's active probes: queue state and latest results. Polls while the
 * device waits or is being probed, so the end shows up without live updates.
 */
export function useDeviceProbes(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "probes"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/probes", { params: { path: { id } } })),
    refetchInterval: (q) => (q.state.data && q.state.data.state !== "idle" ? 2_000 : false),
  });
}

/** Queues a device for its probes and a fresh UPnP description fetch. */
export function useRescanDevice() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => unwrap(api.POST("/api/v1/devices/{id}/rescan", { params: { path: { id } } })),
    onSuccess: (probes, id) => qc.setQueryData([...keys.devices, id, "probes"], probes),
  });
}

/** Sends a Wake-on-LAN magic packet for each of a device's MACs. */
export function useWakeDevice() {
  return useMutation({
    mutationFn: (id: number) => unwrap(api.POST("/api/v1/devices/{id}/wake", { params: { path: { id } } })),
  });
}

const PAGE_SIZE = 50;

/** The events feed, newest first, a page at a time. */
export function useEventFeed(kind?: EventKind) {
  const poll = usePollInterval(30_000);
  return useInfiniteQuery({
    queryKey: [...keys.events, "feed", kind ?? "all"],
    queryFn: ({ pageParam }) =>
      unwrap(api.GET("/api/v1/events", { params: { query: { kind, before: pageParam, limit: PAGE_SIZE } } })),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) => last.next_before ?? undefined,
    refetchInterval: poll,
  });
}

/** A device's history, newest first, a page at a time. */
export function useDeviceEvents(id: number) {
  const poll = usePollInterval(30_000);
  return useInfiniteQuery({
    queryKey: [...keys.events, "device", id],
    queryFn: ({ pageParam }) =>
      unwrap(
        api.GET("/api/v1/devices/{id}/events", {
          params: { path: { id }, query: { before: pageParam, limit: PAGE_SIZE } },
        }),
      ),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) => last.next_before ?? undefined,
    refetchInterval: poll,
  });
}

/**
 * All of a device's events of the last `days` days (or of one kind), fetched
 * page by page up to a safety cap.
 */
export function useAllDeviceEvents(id: number, opts: { days?: number; kind?: EventKind }) {
  const { days, kind } = opts;
  const poll = usePollInterval(60_000);
  return useQuery({
    queryKey: [...keys.events, "device", id, "all", days ?? "any", kind ?? "all"],
    queryFn: async () => {
      const since = days ? new Date(Date.now() - days * 86_400_000).toISOString() : undefined;
      const events: DeviceEvent[] = [];
      let before: number | undefined;
      for (let i = 0; i < 20; i++) {
        const page = await unwrap(
          api.GET("/api/v1/devices/{id}/events", {
            params: { path: { id }, query: { since, kind, before, limit: 1000 } },
          }),
        );
        events.push(...page.events);
        if (page.next_before == null) break;
        before = page.next_before;
      }
      return events;
    },
    refetchInterval: poll,
  });
}

export function useLocations() {
  return useQuery({
    queryKey: keys.locations,
    queryFn: () => unwrap(api.GET("/api/v1/locations")),
  });
}

export function useServerInfo() {
  return useQuery({
    queryKey: keys.info,
    queryFn: () => unwrap(api.GET("/api/v1/info")),
    staleTime: Infinity,
  });
}

/** The logged-in user (in auth mode `none`, an anonymous admin). */
export function useMe() {
  return useQuery({
    queryKey: keys.me,
    queryFn: () => unwrap(api.GET("/api/v1/me")),
    staleTime: Infinity,
  });
}

/** Whether the user may change things (the admin role). False while loading. */
export function useCanEdit(): boolean {
  return useMe().data?.role === "admin";
}

/** API tokens; only admins logged in with a browser may list them. */
export function useApiTokens(enabled: boolean) {
  return useQuery({
    queryKey: keys.tokens,
    queryFn: () => unwrap(api.GET("/api/v1/tokens")),
    enabled,
  });
}

/** Resolves to the new token, including its secret (shown once). */
export function useCreateApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateApiToken) => unwrap(api.POST("/api/v1/tokens", { body })),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.tokens }),
  });
}

export function useDeleteApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/tokens/{id}", { params: { path: { id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.tokens }),
  });
}

/** Alert channels (admins only). */
/** DHCP servers seen on the network, with whether each is trusted. */
export function useDhcpServers(enabled: boolean) {
  return useQuery({
    queryKey: keys.dhcpServers,
    queryFn: () => unwrap(api.GET("/api/v1/dhcp/servers")),
    enabled,
  });
}

export function useAlertChannels(enabled: boolean) {
  return useQuery({
    queryKey: keys.alerts,
    queryFn: () => unwrap(api.GET("/api/v1/alerts/channels")),
    enabled,
  });
}

/** The channels that get a device's down/up alerts (admins only); under `alerts`, so channel changes refresh it. */
export function useDeviceAlertChannels(id: number | null) {
  return useQuery({
    queryKey: [...keys.alerts, "device", id],
    queryFn: () =>
      unwrap(api.GET("/api/v1/devices/{id}/alert-channels", { params: { path: { id: id ?? 0 } } })),
    enabled: id != null,
  });
}

export function useCreateAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateAlertChannel) => unwrap(api.POST("/api/v1/alerts/channels", { body })),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.alerts }),
  });
}

export function useUpdateAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: UpdateAlertChannel }) =>
      unwrap(api.PATCH("/api/v1/alerts/channels/{id}", { params: { path: { id } }, body })),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.alerts }),
  });
}

export function useDeleteAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/alerts/channels/{id}", { params: { path: { id } } })),
    onSuccess: () => qc.invalidateQueries({ queryKey: keys.alerts }),
  });
}

/** Sends a test message; fails with the notification service's error. */
export function useTestAlertChannel() {
  return useMutation({
    mutationFn: (id: number) =>
      unwrap(api.POST("/api/v1/alerts/channels/{id}/test", { params: { path: { id } } })),
  });
}

/** Sends a test message with a channel's unsaved settings (the add/edit form). */
export function useTestUnsavedAlertChannel() {
  return useMutation({
    mutationFn: (body: TestAlertChannel) => unwrap(api.POST("/api/v1/alerts/channels/test", { body })),
  });
}

/** Device and location changes affect each other (names, device counts). */
function useInvalidateAll() {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: keys.devices }),
      qc.invalidateQueries({ queryKey: keys.locations }),
      qc.invalidateQueries({ queryKey: keys.events }),
      qc.invalidateQueries({ queryKey: keys.tags }),
    ]);
}

export function useCreateDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: CreateDevice) => unwrap(api.POST("/api/v1/devices", { body })),
    onSuccess: invalidate,
  });
}

/** Previews (`apply: false`) or runs a CSV import of devices. */
export function useImportDevices() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ csv, apply }: { csv: string; apply: boolean }) =>
      unwrap(
        api.POST("/api/v1/devices/import", {
          params: { query: { apply } },
          body: csv,
          bodySerializer: (body: string) => body,
          headers: { "Content-Type": "text/csv" },
        }),
      ),
    onSuccess: (report) => {
      if (report.applied) void invalidate();
    },
  });
}

export function useUpdateDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ id, body }: { id: number; body: UpdateDevice }) =>
      unwrap(api.PATCH("/api/v1/devices/{id}", { params: { path: { id } }, body })),
    onSuccess: invalidate,
  });
}

/** Applies the same changes to many devices; resolves to what was done and skipped. */
export function useBulkUpdateDevices() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: BulkUpdateDevices) => unwrap(api.POST("/api/v1/devices/bulk-update", { body })),
    onSuccess: invalidate,
  });
}

/** Deletes many devices; resolves to how many were deleted and which were kept. */
export function useBulkDeleteDevices() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (ids: number[]) => unwrap(api.POST("/api/v1/devices/bulk-delete", { body: { ids } })),
    onSuccess: invalidate,
  });
}

/** Merges `sourceId` into device `id`; resolves to the merged device. */
export function useMergeDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ id, sourceId }: { id: number; sourceId: number }) =>
      unwrap(api.POST("/api/v1/devices/{id}/merge", { params: { path: { id } }, body: { source_id: sourceId } })),
    onSuccess: invalidate,
  });
}

/** Devices with random MACs that may be an offline device under a new MAC (refetched with the devices). */
export function useMergeSuggestions() {
  const poll = usePollInterval(30_000);
  return useQuery({
    queryKey: [...keys.devices, "merge-suggestions"],
    queryFn: () => unwrap(api.GET("/api/v1/merge-suggestions")),
    refetchInterval: poll,
  });
}

/** "Not the same device": the suggestion is not made again. */
export function useDismissMergeSuggestion() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: { device_id: number; target_id: number }) =>
      unwrap(api.POST("/api/v1/merge-suggestions/dismiss", { body })),
    onSuccess: invalidate,
  });
}

/** A device's auto-merge rules and the specific names it sent. */
export function useMergeRules(id: number) {
  return useQuery({
    queryKey: [...keys.devices, id, "merge-rules"],
    queryFn: () => unwrap(api.GET("/api/v1/devices/{id}/merge-rules", { params: { path: { id } } })),
  });
}

/** Replaces a device's auto-merge rules. */
export function useSetMergeRules() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ id, names }: { id: number; names: string[] }) =>
      unwrap(api.PUT("/api/v1/devices/{id}/merge-rules", { params: { path: { id } }, body: { names } })),
    onSuccess: invalidate,
  });
}

export function useDeleteDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (id: number) =>
      unwrap(api.DELETE("/api/v1/devices/{id}", { params: { path: { id } } })),
    onSuccess: invalidate,
  });
}

export function useTags() {
  return useQuery({
    queryKey: keys.tags,
    queryFn: () => unwrap(api.GET("/api/v1/tags")),
  });
}

export function useRenameTag() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ id, name }: { id: number; name: string }) =>
      unwrap(api.PATCH("/api/v1/tags/{id}", { params: { path: { id } }, body: { name } })),
    onSuccess: invalidate,
  });
}

export function useDeleteTag() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (id: number) => unwrap(api.DELETE("/api/v1/tags/{id}", { params: { path: { id } } })),
    onSuccess: invalidate,
  });
}

export function useCreateLocation() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (name: string) => unwrap(api.POST("/api/v1/locations", { body: { name } })),
    onSuccess: invalidate,
  });
}

export function useRenameLocation() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: ({ id, name }: { id: number; name: string }) =>
      unwrap(api.PATCH("/api/v1/locations/{id}", { params: { path: { id } }, body: { name } })),
    onSuccess: invalidate,
  });
}

export function useDeleteLocation() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (id: number) =>
      unwrap(api.DELETE("/api/v1/locations/{id}", { params: { path: { id } } })),
    onSuccess: invalidate,
  });
}

/** Scanner status; polls quickly while a sweep runs and refreshes devices when it ends. */
export function useScanStatus() {
  const qc = useQueryClient();
  const poll = usePollInterval(15_000);
  const live = useLiveConnected();
  const query = useQuery({
    queryKey: keys.scan,
    queryFn: () => unwrap(api.GET("/api/v1/scan")),
    // Without live updates, poll fast during a sweep to notice its end.
    refetchInterval: (q) => (q.state.data?.running && !live ? 1_000 : poll),
  });
  // `null` until the first status arrives, so the initial load is not a "change".
  const lastStarted = useRef<string | undefined | null>(null);
  const loaded = query.data !== undefined;
  const started = query.data?.last_scan?.started_at;
  useEffect(() => {
    if (!loaded) return;
    if (lastStarted.current !== null && started !== lastStarted.current) {
      void qc.invalidateQueries({ queryKey: keys.devices });
      void qc.invalidateQueries({ queryKey: keys.events });
    }
    lastStarted.current = started;
  }, [loaded, started, qc]);
  return query;
}

export function useStartScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => unwrap(api.POST("/api/v1/scan")),
    onSuccess: (status) => qc.setQueryData(keys.scan, status),
  });
}

export function useSettings() {
  return useQuery({
    queryKey: keys.settings,
    queryFn: () => unwrap(api.GET("/api/v1/settings")),
  });
}

/** The active probes this server has, and whether each can run here (fixed while it runs). */
/**
 * What works on the server (raw sockets, ARP, DHCP capture, mDNS, SSDP, probes). Asks again every few seconds while a part
 * is still starting, then every minute.
 */
/** The MQTT connection (configured in lanlord's configuration file, not in Settings). */
export function useMqttStatus() {
  return useQuery({
    queryKey: ["mqtt"],
    queryFn: () => unwrap(api.GET("/api/v1/mqtt")),
    // Connecting takes a moment after startup; the published count follows edits.
    refetchInterval: 15_000,
  });
}

export function useSystemChecks() {
  return useQuery({
    queryKey: keys.checks,
    queryFn: () => unwrap(api.GET("/api/v1/system/checks")),
    refetchInterval: (q) => (q.state.data?.some((c) => c.state === "pending") ? 3_000 : 60_000),
  });
}

/** Whether a part of the server (not a probe: those have their own place in Settings) does not work fully. */
export function systemProblem(checks: Check[] | undefined): boolean {
  return !!checks?.some((c) => !c.name.startsWith("probe:") && (c.state === "failed" || c.state === "limited"));
}

export function useProbes() {
  return useQuery({
    queryKey: [...keys.settings, "probes"],
    queryFn: () => unwrap(api.GET("/api/v1/settings/probes")),
    staleTime: Infinity,
  });
}

export function useUpdateSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateSettings) => unwrap(api.PATCH("/api/v1/settings", { body })),
    onSuccess: (settings) => {
      qc.setQueryData(keys.settings, settings);
      void qc.invalidateQueries({ queryKey: keys.scan }); // next sweep time changes
      void qc.invalidateQueries({ queryKey: keys.dhcpServers }); // which are trusted
      void qc.invalidateQueries({ queryKey: [...keys.devices, "addresses"] }); // DHCP pools, ignore list
      void qc.invalidateQueries({ queryKey: [...keys.devices, "mac-lookup"] }); // vendor overrides
    },
  });
}

/**
 * Wraps an async event handler whose failures the UI already shows through the
 * mutation's `error`, so a failed request stops the handler without becoming
 * an unhandled promise rejection.
 */
export function handled<A extends unknown[]>(fn: (...args: A) => Promise<void>): (...args: A) => void {
  return (...args) => {
    fn(...args).catch(() => {});
  };
}

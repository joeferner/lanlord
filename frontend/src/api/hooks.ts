import { useEffect, useRef } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, unwrap, type CreateDevice, type UpdateDevice, type UpdateSettings } from "./client";

const keys = {
  devices: ["devices"] as const,
  locations: ["locations"] as const,
  info: ["info"] as const,
  scan: ["scan"] as const,
  settings: ["settings"] as const,
};

export function useDevices() {
  return useQuery({
    queryKey: keys.devices,
    queryFn: () => unwrap(api.GET("/api/v1/devices")),
    // Until live updates (SSE) arrive in phase 2, poll so presence stays fresh.
    refetchInterval: 30_000,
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

/** Device and location changes affect each other (names, device counts). */
function useInvalidateAll() {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: keys.devices }),
      qc.invalidateQueries({ queryKey: keys.locations }),
    ]);
}

export function useCreateDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (body: CreateDevice) => unwrap(api.POST("/api/v1/devices", { body })),
    onSuccess: invalidate,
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

export function useDeleteDevice() {
  const invalidate = useInvalidateAll();
  return useMutation({
    mutationFn: (id: number) =>
      unwrap(api.DELETE("/api/v1/devices/{id}", { params: { path: { id } } })),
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
  const query = useQuery({
    queryKey: keys.scan,
    queryFn: () => unwrap(api.GET("/api/v1/scan")),
    refetchInterval: (q) => (q.state.data?.running ? 1_000 : 15_000),
  });
  // `null` until the first status arrives, so the initial load is not a "change".
  const lastStarted = useRef<string | undefined | null>(null);
  const loaded = query.data !== undefined;
  const started = query.data?.last_scan?.started_at;
  useEffect(() => {
    if (!loaded) return;
    if (lastStarted.current !== null && started !== lastStarted.current) {
      void qc.invalidateQueries({ queryKey: keys.devices });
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

export function useUpdateSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: UpdateSettings) => unwrap(api.PATCH("/api/v1/settings", { body })),
    onSuccess: (settings) => {
      qc.setQueryData(keys.settings, settings);
      void qc.invalidateQueries({ queryKey: keys.scan }); // next sweep time changes
    },
  });
}

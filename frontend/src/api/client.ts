// Typed client for the lanlord REST API. Types come from `schema.d.ts`, which
// is generated from the backend's OpenAPI spec: run `npm run gen:api` after
// changing the API.
import createClient from "openapi-fetch";
import type { components, paths } from "./schema";
import { basePath } from "@/lib/base";

export type Device = components["schemas"]["Device"];
export type AddressMap = components["schemas"]["AddressMap"];
export type AddressEntry = components["schemas"]["AddressEntry"];
export type MacLookup = components["schemas"]["MacLookup"];
export type MergeSuggestion = components["schemas"]["MergeSuggestion"];
export type MergeMatch = components["schemas"]["MergeMatch"];
export type MergeRules = components["schemas"]["MergeRules"];
export type UpnpDevice = components["schemas"]["UpnpDevice"];
export type MdnsService = components["schemas"]["MdnsService"];
export type DhcpClient = components["schemas"]["DhcpClient"];
export type DhcpServer = components["schemas"]["DhcpServer"];
export type DeviceProbes = components["schemas"]["DeviceProbes"];
export type ProbeResult = components["schemas"]["ProbeResult"];
export type ProbeInfo = components["schemas"]["ProbeInfo"];
export type Check = components["schemas"]["Check"];
export type Location = components["schemas"]["Location"];
export type CreateDevice = components["schemas"]["CreateDevice"];
export type UpdateDevice = components["schemas"]["UpdateDevice"];
export type BulkUpdateDevices = components["schemas"]["BulkUpdateDevices"];
export type BulkSkipped = components["schemas"]["BulkSkipped"];
export type ServerInfo = components["schemas"]["ServerInfo"];
export type ScanStatus = components["schemas"]["ScanStatus"];
export type Settings = components["schemas"]["Settings"];
export type UpdateSettings = components["schemas"]["UpdateSettings"];
export type DeviceEvent = components["schemas"]["DeviceEvent"];
export type EventKind = components["schemas"]["EventKind"];
export type EventPage = components["schemas"]["EventPage"];
export type Tag = components["schemas"]["Tag"];
export type DeviceType = components["schemas"]["DeviceType"];
export type Me = components["schemas"]["Me"];
export type MqttStatus = components["schemas"]["MqttStatus"];
export type Role = components["schemas"]["Role"];
export type ApiToken = components["schemas"]["ApiToken"];
export type CreateApiToken = components["schemas"]["CreateApiToken"];
export type AlertChannel = components["schemas"]["AlertChannel"];
export type CreateAlertChannel = components["schemas"]["CreateAlertChannel"];
export type UpdateAlertChannel = components["schemas"]["UpdateAlertChannel"];
export type TestAlertChannel = components["schemas"]["TestAlertChannel"];
export type ChannelKind = components["schemas"]["ChannelKind"];
export type ChannelDevices = components["schemas"]["ChannelDevices"];
export type ScopeItem = components["schemas"]["ScopeItem"];
export type ScopeKind = components["schemas"]["ScopeKind"];
export type ScopeRef = components["schemas"]["ScopeRef"];
export type DeviceChannel = components["schemas"]["DeviceChannel"];
export type SmtpSecurity = components["schemas"]["SmtpSecurity"];
export type ImportReport = components["schemas"]["ImportReport"];
export type ImportRow = components["schemas"]["ImportRow"];
type ErrorBody = components["schemas"]["ErrorBody"];

export const api = createClient<paths>({ baseUrl: basePath });

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
  }
}

/** Returns the response data or throws an `ApiError` with the server's message. */
export async function unwrap<T>(
  call: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await call;
  if (!response.ok) {
    const body = error as Partial<ErrorBody> | undefined;
    throw new ApiError(body?.message ?? response.statusText, response.status, body?.error);
  }
  return data as T;
}

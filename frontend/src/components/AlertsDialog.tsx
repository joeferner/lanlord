import { useState, type FormEvent, type MouseEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Check, Pencil, Plus, Send, Trash2, X } from "lucide-react";
import type {
  AlertChannel,
  ChannelDevices,
  ChannelKind,
  DhcpServer,
  ScopeItem,
  ScopeRef,
  Settings,
  SmtpSecurity,
} from "@/api/client";
import {
  handled,
  useAlertChannels,
  useCreateAlertChannel,
  useDeleteAlertChannel,
  useDhcpServers,
  useSettings,
  useTestAlertChannel,
  useTestUnsavedAlertChannel,
  useUpdateAlertChannel,
  useUpdateSettings,
} from "@/api/hooks";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DeviceScopeInput } from "@/components/DeviceScopeInput";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { timeAgo } from "@/format";

const kindItems: Record<ChannelKind, string> = { ntfy: "ntfy", gotify: "Gotify", webhook: "Webhook", email: "Email" };

const securityItems: Record<SmtpSecurity, string> = { starttls: "STARTTLS", tls: "TLS", none: "None" };
/** The usual port for each kind of encryption (`SmtpSecurity::default_port`). */
const defaultPorts: Record<SmtpSecurity, number> = { starttls: 587, tls: 465, none: 25 };

/** Recipients typed one per line or separated by commas. */
function recipients(text: string) {
  return text
    .split(/[\n,]/)
    .map((a) => a.trim())
    .filter(Boolean);
}

/** A channel's device list in a line, e.g. "Only kids, Upstairs · except iot"; null for every device. */
function devicesSummary(d: ChannelDevices) {
  const names = (items: ScopeItem[]) => items.map((i) => i.name ?? `${i.kind} ${i.id}`).join(", ");
  const parts = [];
  if (d.only) parts.push(d.only.length ? `Only ${names(d.only)}` : "Only: nothing listed");
  if (d.except.length) parts.push(`${d.only ? "except" : "All devices except"} ${names(d.except)}`);
  return parts.length ? parts.join(" · ") : null;
}

const refs = (items: ScopeItem[]): ScopeRef[] => items.map(({ kind, id }) => ({ kind, id }));

/** Placeholders of a webhook's body template (`PLACEHOLDERS` in `src/alerts/webhook.rs`). */
const placeholders = ["event", "title", "message", "priority", "link", "time", "device_id", "name", "ip", "mac", "vendor"];

/**
 * An extra header in the form. `stored` is the name it had when loaded: its
 * value is stored on the server and not shown.
 */
type HeaderRow = { key: number; name: string; value: string; stored: string | null };

/**
 * The headers to send. A stored header left empty (and not renamed) is sent
 * without a value, which keeps the stored one; blank rows are dropped.
 */
function headersBody(rows: HeaderRow[]) {
  return rows
    .filter((h) => h.name.trim())
    .map((h) => {
      const name = h.name.trim();
      const keep = !h.value && h.stored !== null && h.stored.toLowerCase() === name.toLowerCase();
      return { name, value: keep ? null : h.value };
    });
}

/** When to alert, and where alerts go (admins only). */
export function AlertsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { data: settings } = useSettings();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-[676px]">
        <DialogHeader>
          <DialogTitle>Alerts</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            Get notified about new devices, about watched devices going down and coming back up, and about DHCP
            servers that don't belong.
          </DialogDescription>
          {/* Remount when opened/closed so forms start from the saved values. */}
          {settings ? (
            <RulesForm key={String(open)} settings={settings} />
          ) : (
            <p className="text-sm text-muted-foreground">Loading…</p>
          )}
          {settings && <DhcpServers settings={settings} enabled={open} />}
          <Channels key={`channels-${open}`} enabled={open} />
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

function RulesForm({ settings }: { settings: Settings }) {
  const update = useUpdateSettings();
  const [newDevices, setNewDevices] = useState(settings.alert_new_devices);
  const [ignoreRandom, setIgnoreRandom] = useState(settings.alert_ignore_random_mac);
  const [wait, setWait] = useState(String(settings.alert_new_device_wait_minutes));
  const [grace, setGrace] = useState(String(settings.alert_down_grace_minutes));
  const [flapCount, setFlapCount] = useState(String(settings.flapping_offline_count));
  const [flapHours, setFlapHours] = useState(String(settings.flapping_window_hours));
  const [saved, setSaved] = useState(false);

  const dirty =
    newDevices !== settings.alert_new_devices ||
    ignoreRandom !== settings.alert_ignore_random_mac ||
    Number(wait) !== settings.alert_new_device_wait_minutes ||
    Number(grace) !== settings.alert_down_grace_minutes ||
    Number(flapCount) !== settings.flapping_offline_count ||
    Number(flapHours) !== settings.flapping_window_hours;

  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    await update.mutateAsync({
      alert_new_devices: newDevices,
      alert_ignore_random_mac: ignoreRandom,
      alert_new_device_wait_minutes: Number(wait),
      alert_down_grace_minutes: Number(grace),
      flapping_offline_count: Number(flapCount),
      flapping_window_hours: Number(flapHours),
    });
    setSaved(true);
  });

  // Offline detection already takes a few missed scans; the grace period comes on top.
  const detectMinutes = (settings.scan_interval_secs / 60) * settings.offline_after_sweeps;

  return (
    <form onSubmit={submit} className="space-y-4">
      <SectionTitle>When to alert</SectionTitle>
      <CheckboxField
        checked={newDevices}
        onChange={(v) => {
          setNewDevices(v);
          setSaved(false);
        }}
        label="New devices"
        hint="A device joins the network for the first time."
      />
      <div className="pl-6.5">
        <CheckboxField
          checked={ignoreRandom}
          disabled={!newDevices}
          onChange={(v) => {
            setIgnoreRandom(v);
            setSaved(false);
          }}
          label="Ignore random MAC addresses"
          hint="Phones and laptops use private MACs that change now and then, so they can show up as new again."
        />
        <div className="mt-3 space-y-1.5">
          <Label htmlFor="alert-wait">Wait for details (minutes)</Label>
          <Input
            id="alert-wait"
            type="number"
            min={0}
            max={60}
            step={1}
            required
            disabled={!newDevices}
            className="w-32"
            value={wait}
            onChange={(e) => {
              setWait(e.target.value);
              setSaved(false);
            }}
          />
          <p className="text-xs text-muted-foreground">
            Up to this long, so the alert can say what the device is: its name, type and model come in after it is
            found. It goes out once the device has been probed, but not before a minute has passed. No alert if you
            mark it Known or name it meanwhile. 0 sends it at once.
          </p>
        </div>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="alert-grace">Watched devices: alert after offline for (minutes)</Label>
        <Input
          id="alert-grace"
          type="number"
          min={0}
          max={10080}
          step={1}
          required
          className="w-32"
          value={grace}
          onChange={(e) => {
            setGrace(e.target.value);
            setSaved(false);
          }}
        />
        <p className="text-xs text-muted-foreground">
          So that reboots and updates don't alert. It starts when the device is marked offline (about {detectMinutes}{" "}
          minutes after it was last seen). Mark devices as Watched in their edit panel; each can have its own grace
          period.
        </p>
      </div>
      <div className="space-y-1.5">
        <span className="text-sm font-medium">Flapping devices: hold down alerts after going offline</span>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <Input
            id="flap-count"
            aria-label="Times offline"
            type="number"
            min={0}
            max={100}
            step={1}
            required
            className="w-20"
            value={flapCount}
            onChange={(e) => {
              setFlapCount(e.target.value);
              setSaved(false);
            }}
          />
          <label htmlFor="flap-hours">times within (hours)</label>
          <Input
            id="flap-hours"
            type="number"
            min={1}
            max={168}
            step={1}
            required
            className="w-20"
            value={flapHours}
            onChange={(e) => {
              setFlapHours(e.target.value);
              setSaved(false);
            }}
          />
        </div>
        <p className="text-xs text-muted-foreground">
          Phones and tablets that doze off drop off the network now and then. A device that went offline this often is
          marked flapping, and its down alerts wait until it stops: if it stays offline, the alert goes out once the
          drops are older than the window. 0 turns this off.
        </p>
      </div>
      {update.error && <p className="text-sm text-destructive">{update.error.message}</p>}
      <div className="flex items-center justify-end gap-2">
        {saved && !dirty && (
          <span className="flex items-center gap-1 text-xs text-muted-foreground">
            <Check className="size-3.5" /> Saved
          </span>
        )}
        <Button type="submit" size="sm" disabled={!dirty || update.isPending}>
          Save
        </Button>
      </div>
    </form>
  );
}

function Channels({ enabled }: { enabled: boolean }) {
  const channels = useAlertChannels(enabled);
  // `"new"`, a channel ID being edited, or null.
  const [editing, setEditing] = useState<"new" | number | null>(null);

  return (
    <div className="space-y-3 border-t pt-4">
      <div className="flex items-center justify-between">
        <SectionTitle>Where to send them</SectionTitle>
        {editing === null && (
          <Button size="sm" variant="outline" onClick={() => setEditing("new")}>
            <Plus /> Add channel
          </Button>
        )}
      </div>
      {channels.data?.length === 0 && editing !== "new" && (
        <p className="text-sm text-muted-foreground">
          No channels yet: alerts are only logged. Add an <a href="https://ntfy.sh" className="underline">ntfy</a> topic
          or a <a href="https://gotify.net" className="underline">Gotify</a> server, send them by email, or to a webhook
          (Home Assistant, n8n, Node-RED, Signal, Matrix, …).
        </p>
      )}
      {channels.error && <p className="text-sm text-destructive">{channels.error.message}</p>}
      <ul className="space-y-2">
        {channels.data?.map((c) =>
          editing === c.id ? (
            <li key={c.id}>
              <ChannelForm channel={c} onDone={() => setEditing(null)} />
            </li>
          ) : (
            <ChannelRow key={c.id} channel={c} onEdit={editing === null ? () => setEditing(c.id) : undefined} />
          ),
        )}
      </ul>
      {editing === "new" && <ChannelForm channel={null} onDone={() => setEditing(null)} />}
    </div>
  );
}

function ChannelRow({ channel: c, onEdit }: { channel: AlertChannel; onEdit?: () => void }) {
  const test = useTestAlertChannel();
  const remove = useDeleteAlertChannel();
  const [confirm, setConfirm] = useState(false);

  return (
    <li className="rounded-lg border p-3">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="truncate text-sm font-medium">{c.name}</span>
            <Badge variant="secondary">{kindItems[c.kind]}</Badge>
            {!c.enabled && <Badge variant="outline">disabled</Badge>}
          </div>
          <p className="truncate text-xs text-muted-foreground" title={c.url}>
            {c.url}
            {c.topic && ` · topic ${c.topic}`}
            {c.email && ` · to ${c.email.to.join(", ")}`}
            {c.has_token && (c.kind === "email" ? " · password set" : " · token set")}
          </p>
          <p className="text-xs text-muted-foreground">
            {[
              c.new_devices && "New devices",
              c.watched_devices && "Watched down/up",
              c.dhcp_servers && "DHCP servers",
              c.ip_changes && "Static IP changes",
              c.open_ports && "New open ports",
              c.integrations && "Integrations unreachable",
            ]
              .filter(Boolean)
              .join(", ") ||
              "No alerts routed here"}
          </p>
          {devicesSummary(c.devices) && (
            <p
              className={
                c.devices.only?.length === 0 ? "text-xs text-destructive" : "truncate text-xs text-muted-foreground"
              }
            >
              {devicesSummary(c.devices)}
            </p>
          )}
        </div>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => test.mutate(c.id)}
          disabled={test.isPending}
          title="Send a test message"
        >
          {test.isSuccess ? <Check /> : <Send />} Test
        </Button>
        {onEdit && (
          <Button variant="ghost" size="icon-sm" onClick={onEdit} aria-label={`Edit ${c.name}`}>
            <Pencil />
          </Button>
        )}
        <Button
          variant="ghost"
          size="icon-sm"
          className="text-destructive hover:text-destructive"
          onClick={() => setConfirm(true)}
          aria-label={`Delete ${c.name}`}
        >
          <Trash2 />
        </Button>
      </div>
      {test.error && <p className="mt-1 text-xs text-destructive">{test.error.message}</p>}
      <ConfirmDialog
        open={confirm}
        onOpenChange={(o) => {
          setConfirm(o);
          if (!o) remove.reset();
        }}
        title={`Delete "${c.name}"?`}
        description="Alerts are no longer sent there."
        onConfirm={() => remove.mutate(c.id, { onSuccess: () => setConfirm(false) })}
        pending={remove.isPending}
        error={remove.error?.message}
      />
    </li>
  );
}

function ChannelForm({ channel, onDone }: { channel: AlertChannel | null; onDone: () => void }) {
  const create = useCreateAlertChannel();
  const update = useUpdateAlertChannel();
  const test = useTestUnsavedAlertChannel();
  const [kind, setKind] = useState<ChannelKind>(channel?.kind ?? "ntfy");
  const [name, setName] = useState(channel?.name ?? "");
  const [url, setUrl] = useState(channel?.url ?? "");
  const [topic, setTopic] = useState(channel?.topic ?? "");
  const [token, setToken] = useState("");
  const [removeToken, setRemoveToken] = useState(false);
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  const [newDevices, setNewDevices] = useState(channel?.new_devices ?? true);
  const [watched, setWatched] = useState(channel?.watched_devices ?? true);
  const [dhcpServers, setDhcpServers] = useState(channel?.dhcp_servers ?? true);
  const [ipChanges, setIpChanges] = useState(channel?.ip_changes ?? true);
  const [openPorts, setOpenPorts] = useState(channel?.open_ports ?? true);
  const [integrations, setIntegrations] = useState(channel?.integrations ?? true);
  const [devicesMode, setDevicesMode] = useState<"all" | "only">(channel?.devices.only ? "only" : "all");
  const [only, setOnly] = useState<ScopeRef[]>(() => refs(channel?.devices.only ?? []));
  const [except, setExcept] = useState<ScopeRef[]>(() => refs(channel?.devices.except ?? []));
  const knownScope = [...(channel?.devices.only ?? []), ...(channel?.devices.except ?? [])];
  const [headers, setHeaders] = useState<HeaderRow[]>(
    () => channel?.headers.map((name, key) => ({ key, name, value: "", stored: name })) ?? [],
  );
  const [tlsVerify, setTlsVerify] = useState(channel?.tls_verify ?? true);
  const [caCert, setCaCert] = useState(channel?.ca_cert ?? "");
  const [bodyTemplate, setBodyTemplate] = useState(channel?.body_template ?? "");
  const [smtpHost, setSmtpHost] = useState(channel?.email?.host ?? "");
  const [security, setSecurity] = useState<SmtpSecurity>(channel?.email?.security ?? "starttls");
  const [smtpPort, setSmtpPort] = useState(channel?.email?.port != null ? String(channel.email.port) : "");
  const [username, setUsername] = useState(channel?.email?.username ?? "");
  const [mailFrom, setMailFrom] = useState(channel?.email?.from ?? "");
  const [mailTo, setMailTo] = useState(channel?.email?.to.join("\n") ?? "");
  const isEmail = kind === "email";
  // The server's settings for an email channel; other kinds use the URL.
  const email = isEmail
    ? {
        host: smtpHost.trim(),
        port: smtpPort.trim() ? Number(smtpPort) : null,
        security,
        username: username.trim() || null,
        from: mailFrom.trim(),
        to: recipients(mailTo),
      }
    : null;
  const error = create.error ?? update.error;

  const submit = handled(async (e: FormEvent) => {
    e.preventDefault();
    const fields = {
      kind,
      name: name.trim(),
      url: isEmail ? "" : url.trim(),
      topic: kind === "ntfy" ? topic.trim() || null : null,
      headers: isEmail ? [] : headersBody(headers),
      tls_verify: tlsVerify,
      ca_cert: caCert.trim() || null,
      body_template: kind === "webhook" ? bodyTemplate.trim() || null : null,
      email,
      enabled,
      new_devices: newDevices,
      watched_devices: watched,
      dhcp_servers: dhcpServers,
      ip_changes: ipChanges,
      open_ports: openPorts,
      integrations,
      devices: { only: devicesMode === "only" ? only : null, except },
    };
    if (channel) {
      // An empty token field keeps the stored token.
      const tokenChange = token.trim() ? { token: token.trim() } : removeToken ? { token: null } : {};
      await update.mutateAsync({ id: channel.id, body: { ...fields, ...tokenChange } });
    } else {
      await create.mutateAsync({ ...fields, token: token.trim() || null });
    }
    onDone();
  });

  // Sends a test message with what is in the form, before it is saved.
  const sendTest = (e: MouseEvent<HTMLButtonElement>) => {
    const form = e.currentTarget.form;
    if (form && !form.reportValidity()) return;
    // An empty token field means the stored token, unless it is being removed.
    const tokenField = token.trim()
      ? { token: token.trim() }
      : channel && !removeToken
        ? {}
        : { token: null };
    test.mutate({
      id: channel?.id ?? null,
      kind,
      name: name.trim(),
      url: isEmail ? "" : url.trim(),
      topic: kind === "ntfy" ? topic.trim() || null : null,
      ...tokenField,
      headers: isEmail ? [] : headersBody(headers),
      tls_verify: tlsVerify,
      ca_cert: caCert.trim() || null,
      body_template: kind === "webhook" ? bodyTemplate.trim() || null : null,
      email,
    });
  };
  // A test result is about the settings it was sent with.
  const edited = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    test.reset();
  };

  const setHeader = (key: number, change: Partial<HeaderRow>) =>
    edited(setHeaders)(headers.map((h) => (h.key === key ? { ...h, ...change } : h)));
  const addHeader = () =>
    edited(setHeaders)([...headers, { key: Math.max(-1, ...headers.map((h) => h.key)) + 1, name: "", value: "", stored: null }]);
  // Open when something in it is set, so it is not overlooked.
  const advancedSet = (channel?.headers.length ?? 0) > 0 || !(channel?.tls_verify ?? true) || !!channel?.ca_cert;

  const hasStoredToken = channel?.has_token && !removeToken;
  const tokenLabel = {
    ntfy: "Access token (optional)",
    gotify: "Application token",
    webhook: "Signing secret (optional)",
    email: "Password (optional)",
  }[kind];
  const tokenHint = {
    ntfy: "Needed if the topic is protected.",
    gotify: "Create an application in Gotify and copy its token.",
    webhook:
      "Signs each request: X-Lanlord-Signature is sha256= and the HMAC-SHA256 of the body, so the receiver can check it came from lanlord.",
    email:
      "For Gmail and Office 365 with two-step sign-in, an app password. Leave empty if the server takes mail without a login.",
  }[kind];
  const urlPlaceholder = {
    ntfy: "https://ntfy.sh",
    gotify: "https://gotify.example.com",
    webhook: "https://homeassistant.lan/api/webhook/lanlord-alerts",
    email: "",
  }[kind];

  return (
    <form onSubmit={submit} className="space-y-3 rounded-lg border bg-muted/40 p-3">
      <div className="grid grid-cols-[8rem_1fr] gap-2">
        <Field label="Service" htmlFor="channel-kind">
          <Select items={kindItems} value={kind} onValueChange={(v) => v && edited(setKind)(v as ChannelKind)}>
            <SelectTrigger id="channel-kind" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {Object.entries(kindItems).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field label="Name" htmlFor="channel-name">
          <Input id="channel-name" required maxLength={100} value={name} onChange={(e) => edited(setName)(e.target.value)} placeholder="My phone" />
        </Field>
      </div>
      {isEmail ? (
        <>
          <div className="grid grid-cols-[1fr_7rem_6rem] gap-2">
            <Field label="SMTP server" htmlFor="channel-smtp-host">
              <Input
                id="channel-smtp-host"
                required
                maxLength={254}
                value={smtpHost}
                onChange={(e) => edited(setSmtpHost)(e.target.value)}
                placeholder="smtp.gmail.com"
              />
            </Field>
            <Field label="Encryption" htmlFor="channel-smtp-security">
              <Select
                items={securityItems}
                value={security}
                onValueChange={(v) => v && edited(setSecurity)(v as SmtpSecurity)}
              >
                <SelectTrigger id="channel-smtp-security" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(securityItems).map(([value, label]) => (
                    <SelectItem key={value} value={value}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field label="Port" htmlFor="channel-smtp-port">
              <Input
                id="channel-smtp-port"
                type="number"
                min={1}
                max={65535}
                step={1}
                value={smtpPort}
                onChange={(e) => edited(setSmtpPort)(e.target.value)}
                placeholder={String(defaultPorts[security])}
              />
            </Field>
          </div>
          <p className="-mt-1.5 text-xs text-muted-foreground">
            STARTTLS is usual on port 587 (Gmail, Office 365), TLS on 465. Choose None only for a server on your own
            network, such as ProtonMail Bridge.
          </p>
          <Field label="From" htmlFor="channel-mail-from" hint="The sender address. Usually the account you log in with.">
            <Input
              id="channel-mail-from"
              required
              value={mailFrom}
              onChange={(e) => edited(setMailFrom)(e.target.value)}
              placeholder="me@gmail.com"
            />
          </Field>
          <Field label="To" htmlFor="channel-mail-to" hint="One address per line, or separated by commas; up to 20.">
            <Textarea
              id="channel-mail-to"
              required
              rows={2}
              value={mailTo}
              onChange={(e) => edited(setMailTo)(e.target.value)}
              placeholder={"me@example.com\npartner@example.com"}
            />
          </Field>
          <Field label="Username (optional)" htmlFor="channel-smtp-user" hint="If the login is not the From address.">
            <Input
              id="channel-smtp-user"
              autoComplete="off"
              value={username}
              onChange={(e) => edited(setUsername)(e.target.value)}
            />
          </Field>
        </>
      ) : (
        <Field label={kind === "webhook" ? "Webhook URL" : "Server URL"} htmlFor="channel-url">
          <Input
            id="channel-url"
            type="url"
            required
            value={url}
            onChange={(e) => edited(setUrl)(e.target.value)}
            placeholder={urlPlaceholder}
          />
        </Field>
      )}
      {kind === "ntfy" && (
        <Field label="Topic" htmlFor="channel-topic" hint="On a public server, pick a name that is hard to guess: anyone who knows it can read the alerts.">
          <Input
            id="channel-topic"
            required
            maxLength={64}
            pattern="[A-Za-z0-9_\-]+"
            value={topic}
            onChange={(e) => edited(setTopic)(e.target.value)}
            placeholder="lanlord-alerts"
          />
        </Field>
      )}
      <Field
        label={tokenLabel}
        htmlFor="channel-token"
        hint={tokenHint}
      >
        <Input
          id="channel-token"
          type="password"
          autoComplete="off"
          required={kind === "gotify" && !hasStoredToken}
          value={token}
          onChange={(e) => edited(setToken)(e.target.value)}
          placeholder={hasStoredToken ? "Stored; leave empty to keep it" : ""}
        />
        {channel?.has_token && kind !== "gotify" && !token && (
          <CheckboxField
            checked={removeToken}
            onChange={edited(setRemoveToken)}
            label={isEmail ? "Remove the stored password" : "Remove the stored token"}
          />
        )}
      </Field>
      {kind === "webhook" && (
        <div className="space-y-1.5">
          <Label htmlFor="channel-body">Body template (optional)</Label>
          <Textarea
            id="channel-body"
            className="max-h-60 font-mono text-xs"
            spellCheck={false}
            value={bodyTemplate}
            onChange={(e) => edited(setBodyTemplate)(e.target.value)}
            placeholder={'{"message": "{title}\\n{message}", "url": "{link}"}'}
          />
          <p className="text-xs text-muted-foreground">
            Leave empty to POST JSON with the event, title, message, link and the devices it is about. Otherwise this is
            sent, with placeholders filled in:{" "}
            {placeholders.map((p, i) => (
              <span key={p}>
                {i > 0 && " "}
                <code>{`{${p}}`}</code>
              </span>
            ))}
            . Device placeholders are of the first device. If the template is JSON, it is sent as JSON and the values
            are escaped, so put placeholders inside quotes; anything else is sent as plain text.
          </p>
        </div>
      )}
      <details open={advancedSet} className="space-y-3">
        <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">
          {isEmail
            ? "TLS (for servers with their own certificate)"
            : "Headers and TLS (for servers behind a proxy or with their own certificate)"}
        </summary>
        <div className="mt-3 space-y-3">
          {!isEmail && (
            <div className="space-y-1.5">
              <Label>Extra HTTP headers</Label>
              {headers.map((h) => (
                <div key={h.key} className="grid grid-cols-[1fr_1fr_auto] gap-2">
                  <Input
                    aria-label="Header name"
                    required={!!h.value}
                    value={h.name}
                    onChange={(e) => setHeader(h.key, { name: e.target.value })}
                    placeholder="P-Access-Token"
                  />
                  <Input
                    aria-label={`Value of ${h.name || "the header"}`}
                    type="password"
                    autoComplete="off"
                    required={!!h.name.trim() && h.stored?.toLowerCase() !== h.name.trim().toLowerCase()}
                    value={h.value}
                    onChange={(e) => setHeader(h.key, { value: e.target.value })}
                    placeholder={h.stored !== null ? "Stored; leave empty to keep it" : "Value"}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove header ${h.name}`}
                    onClick={() => edited(setHeaders)(headers.filter((x) => x.key !== h.key))}
                  >
                    <X />
                  </Button>
                </div>
              ))}
              <Button type="button" variant="outline" size="sm" onClick={addHeader} disabled={headers.length >= 10}>
                <Plus /> Add header
              </Button>
              <p className="text-xs text-muted-foreground">
                Sent with every alert, e.g. the access token of a reverse proxy (Pangolin, Cloudflare Access) in front of
                the server. Values are stored like the token and not shown again.
              </p>
            </div>
          )}
          <CheckboxField
            checked={tlsVerify}
            onChange={edited(setTlsVerify)}
            label="Check the server's TLS certificate"
            hint="Turn off only if the server has a self-signed certificate you cannot add below: anyone in between could read the alerts."
          />
          <Field
            label="Trusted CA certificate (optional)"
            htmlFor="channel-ca-cert"
            hint="PEM, for a server whose certificate was issued by your own CA. Trusted besides the usual public CAs."
          >
            <Textarea
              id="channel-ca-cert"
              className="max-h-40 font-mono text-xs"
              spellCheck={false}
              value={caCert}
              onChange={(e) => edited(setCaCert)(e.target.value)}
              placeholder={"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"}
            />
          </Field>
        </div>
      </details>
      <div className="space-y-2">
        <CheckboxField checked={newDevices} onChange={setNewDevices} label="New-device alerts" />
        <CheckboxField checked={watched} onChange={setWatched} label="Watched devices down/up" />
        <CheckboxField checked={dhcpServers} onChange={setDhcpServers} label="Unknown DHCP servers" />
        <CheckboxField checked={ipChanges} onChange={setIpChanges} label="Static IP devices changing address" />
        <CheckboxField checked={openPorts} onChange={setOpenPorts} label="New open ports (from probes)" />
        <CheckboxField checked={integrations} onChange={setIntegrations} label="Integrations unreachable (Z-Wave JS UI)" />
        <CheckboxField checked={enabled} onChange={setEnabled} label="Enabled" />
      </div>
      <div className="space-y-2">
        <Label>Devices</Label>
        <ToggleGroup
          variant="outline"
          spacing={0}
          value={[devicesMode]}
          onValueChange={(v) => v[0] && setDevicesMode(v[0] as "all" | "only")}
          aria-label="Which devices"
        >
          {(["all", "only"] as const).map((m) => (
            <ToggleGroupItem
              key={m}
              value={m}
              className="aria-pressed:bg-primary/10 aria-pressed:text-primary aria-pressed:hover:bg-primary/15"
            >
              {m === "all" ? "All devices" : "Only these"}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        {devicesMode === "only" && (
          <>
            <DeviceScopeInput
              id="channel-only"
              aria-label="Only these devices"
              value={only}
              onChange={setOnly}
              known={knownScope}
              placeholder="Tags, locations or devices…"
            />
            {only.length === 0 && (
              <p className="text-xs text-destructive">Nothing listed: this channel gets no alerts about devices.</p>
            )}
          </>
        )}
        <Field label="Except" htmlFor="channel-except">
          <DeviceScopeInput
            id="channel-except"
            value={except}
            onChange={setExcept}
            known={knownScope}
            placeholder="None"
          />
        </Field>
        <p className="text-xs text-muted-foreground">
          Applies to down/up, IP-change and open-port alerts. New-device and DHCP-server alerts are not filtered: a new
          device has no tags or location yet.
        </p>
      </div>
      {error && <p className="text-sm text-destructive">{error.message}</p>}
      {test.error && <p className="text-sm text-destructive">{test.error.message}</p>}
      <div className="flex items-center justify-end gap-2">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="mr-auto"
          onClick={sendTest}
          disabled={test.isPending}
          title="Send a test message with these settings"
        >
          {test.isSuccess ? <Check /> : <Send />} {test.isPending ? "Sending…" : test.isSuccess ? "Sent" : "Send test"}
        </Button>
        <Button type="button" variant="outline" size="sm" onClick={onDone}>
          Cancel
        </Button>
        <Button type="submit" size="sm" disabled={create.isPending || update.isPending}>
          {channel ? "Save" : "Add"}
        </Button>
      </div>
    </form>
  );
}

/**
 * DHCP servers seen, and which are trusted. Trusting one keeps the servers
 * trusted now (the default gateway, while nothing is listed) and adds it.
 */
function DhcpServers({ settings, enabled }: { settings: Settings; enabled: boolean }) {
  const { data: servers } = useDhcpServers(enabled);
  const update = useUpdateSettings();
  const listed = settings.dhcp_trusted_servers;
  const setTrusted = (ips: string[]) => update.mutate({ dhcp_trusted_servers: ips });
  const trust = (s: DhcpServer) => {
    const trustedNow = (servers ?? []).filter((x) => x.trusted).map((x) => x.ip);
    setTrusted([...new Set([...listed, ...trustedNow, s.ip])]);
  };
  const untrust = (s: DhcpServer) => setTrusted(listed.filter((ip) => ip !== s.ip));

  return (
    <div className="space-y-2 border-t pt-4">
      <SectionTitle>DHCP servers</SectionTitle>
      <p className="text-xs text-muted-foreground">
        A second DHCP server can hand out wrong addresses, gateways or DNS. lanlord alerts once on any server that is not
        trusted. {listed.length === 0 ? "Until you trust one, the default gateway is the trusted server." : null}
      </p>
      {servers && servers.length === 0 && (
        <p className="text-sm text-muted-foreground">None seen yet. Servers show up when a device joins the network.</p>
      )}
      <ul className="space-y-1.5">
        {servers?.map((s) => (
          <li key={s.ip} className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border px-3 py-2 text-sm">
            <span className="font-mono">{s.ip}</span>
            {s.device_id != null ? (
              <Link to={`/devices/${s.device_id}`} className="truncate hover:underline">
                {s.device_name ?? s.mac ?? `Device ${s.device_id}`}
              </Link>
            ) : (
              s.mac && <span className="font-mono text-xs text-muted-foreground">{s.mac}</span>
            )}
            {s.trusted === "gateway" && <Badge variant="secondary">trusted: gateway</Badge>}
            {s.trusted === "setting" && <Badge variant="secondary">trusted</Badge>}
            {!s.trusted && <Badge variant="destructive">not trusted</Badge>}
            <span className="ml-auto text-xs text-muted-foreground">
              {s.clients} {s.clients === 1 ? "client" : "clients"} · seen {timeAgo(s.last_seen)}
            </span>
            {!s.trusted && (
              <Button size="sm" variant="outline" onClick={() => trust(s)} disabled={update.isPending}>
                Trust
              </Button>
            )}
            {s.trusted === "setting" && (
              <Button size="sm" variant="ghost" onClick={() => untrust(s)} disabled={update.isPending}>
                Untrust
              </Button>
            )}
          </li>
        ))}
      </ul>
      {update.error && <p className="text-sm text-destructive">{update.error.message}</p>}
    </div>
  );
}

function SectionTitle({ children }: { children: ReactNode }) {
  return <h3 className="text-sm font-semibold">{children}</h3>;
}

function Field({ label, htmlFor, hint, children }: { label: string; htmlFor: string; hint?: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={htmlFor}>{label}</Label>
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

function CheckboxField({
  checked,
  onChange,
  label,
  hint,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  hint?: string;
  disabled?: boolean;
}) {
  return (
    <label className={disabled ? "flex items-start gap-2.5 opacity-50" : "flex cursor-pointer items-start gap-2.5"}>
      <Checkbox className="mt-0.5" checked={checked} disabled={disabled} onCheckedChange={(v) => onChange(v)} />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        {hint && <span className="block text-xs text-muted-foreground">{hint}</span>}
      </span>
    </label>
  );
}

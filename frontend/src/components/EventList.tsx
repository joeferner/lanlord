import type { ReactNode } from "react";
import { Link } from "react-router";
import { ArrowRightLeft, DoorClosed, DoorOpen, Merge, ShieldAlert, Sparkles, Wifi, WifiOff, type LucideIcon } from "lucide-react";
import type { DeviceEvent, EventKind } from "@/api/client";
import { dayLabel, fullDate, timeOfDay } from "@/format";
import { cn } from "@/lib/utils";

const look: Record<EventKind, { icon: LucideIcon; className: string }> = {
  new: { icon: Sparkles, className: "bg-primary/10 text-primary" },
  online: { icon: Wifi, className: "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400" },
  offline: { icon: WifiOff, className: "bg-muted text-muted-foreground" },
  ip_change: { icon: ArrowRightLeft, className: "bg-amber-500/10 text-amber-600 dark:text-amber-400" },
  merged: { icon: Merge, className: "bg-sky-500/10 text-sky-600 dark:text-sky-400" },
  dhcp_server: { icon: ShieldAlert, className: "bg-destructive/10 text-destructive" },
  port_opened: { icon: DoorOpen, className: "bg-amber-500/10 text-amber-600 dark:text-amber-400" },
  port_closed: { icon: DoorClosed, className: "bg-muted text-muted-foreground" },
};

function describe(e: DeviceEvent): ReactNode {
  const ip = (v: string | null | undefined) => <span className="font-mono text-xs">{v ?? "?"}</span>;
  // `22/tcp (ssh, OpenSSH 9.6)`: the port in mono, the service as text.
  const port = (v: string | null | undefined) => {
    const [num, ...about] = (v ?? "?").split(" ");
    return (
      <>
        <span className="font-mono text-xs">{num}</span>
        {about.length > 0 && <> {about.join(" ")}</>}
      </>
    );
  };
  switch (e.kind) {
    // Z-Wave devices say why: their node, or Z-Wave JS's status.
    case "new":
      return e.detail ? <>joined as {e.detail}</> : <>joined the network{e.ip && <> at {ip(e.ip)}</>}</>;
    case "online":
      return (
        <>
          came online{e.ip && <> at {ip(e.ip)}</>}
          {e.detail && <> ({e.detail})</>}
        </>
      );
    case "offline":
      return <>went offline{e.detail && <> ({e.detail})</>}</>;
    case "ip_change":
      return (
        <>
          changed IP from {ip(e.previous_ip)} to {ip(e.ip)}
        </>
      );
    case "merged":
      return <>took over {e.detail ?? "another device"}</>;
    case "dhcp_server":
      return (
        <>
          answered DHCP as an unknown server at {ip(e.ip)}
          {e.detail && <> ({e.detail})</>}
        </>
      );
    case "port_opened":
      return <>opened port {port(e.detail)}</>;
    case "port_closed":
      return <>closed port {port(e.detail)}</>;
  }
}

/**
 * Events grouped by day, newest first. With `showDevice` each line starts with
 * a link to the device (the feed); otherwise the line is about one device.
 */
export function EventList({ events, showDevice = false }: { events: DeviceEvent[]; showDevice?: boolean }) {
  const groups: { day: string; events: DeviceEvent[] }[] = [];
  for (const e of events) {
    const day = dayLabel(e.at);
    if (groups.at(-1)?.day === day) groups.at(-1)!.events.push(e);
    else groups.push({ day, events: [e] });
  }

  return (
    <div className="space-y-5">
      {groups.map((g) => (
        <section key={g.day}>
          <h3 className="mb-1 text-xs font-medium text-muted-foreground">{g.day}</h3>
          <ol>
            {g.events.map((e) => {
              const { icon: Icon, className } = look[e.kind];
              const text = describe(e);
              return (
                <li key={e.id} className="flex items-center gap-3 py-1.5">
                  <span className={cn("grid size-7 shrink-0 place-items-center rounded-full", className)}>
                    <Icon className="size-3.5" />
                  </span>
                  <span className="min-w-0 flex-1 text-sm">
                    {showDevice ? (
                      <>
                        <Link to={`/devices/${e.device_id}`} className="font-medium hover:underline">
                          {e.device_name ?? (e.ip ? e.ip : `Device ${e.device_id}`)}
                        </Link>{" "}
                        {text}
                      </>
                    ) : (
                      <span className="[&::first-letter]:uppercase inline-block">{text}</span>
                    )}
                  </span>
                  <time
                    dateTime={e.at}
                    title={fullDate(e.at)}
                    className="shrink-0 text-xs tabular-nums text-muted-foreground"
                  >
                    {timeOfDay(e.at)}
                  </time>
                </li>
              );
            })}
          </ol>
        </section>
      ))}
    </div>
  );
}

import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Eye, Pin } from "lucide-react";
import type { Device } from "../api/client";
import { displayName, fullDate, ipSortKey, timeAgo } from "../format";

type SortKey = "status" | "name" | "ip" | "location" | "last_seen";

const sorters: Record<SortKey, (a: Device, b: Device) => number> = {
  status: (a, b) => Number(b.online) - Number(a.online),
  name: (a, b) => displayName(a).localeCompare(displayName(b), undefined, { sensitivity: "base" }),
  ip: (a, b) => ipSortKey(a.ip) - ipSortKey(b.ip),
  location: (a, b) => (a.location_name ?? "￿").localeCompare(b.location_name ?? "￿"),
  last_seen: (a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""),
};

export function DeviceTable({
  devices,
  selectedId,
  onSelect,
}: {
  devices: Device[];
  selectedId: number | null;
  onSelect: (d: Device) => void;
}) {
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "ip", desc: false });

  const rows = useMemo(() => {
    const sorted = [...devices].sort((a, b) => sorters[sort.key](a, b) || sorters.ip(a, b));
    return sort.desc ? sorted.reverse() : sorted;
  }, [devices, sort]);

  const header = (key: SortKey, label: string, className = "") => (
    <th className={`px-3 py-2 font-medium ${className}`}>
      <button
        type="button"
        className="inline-flex items-center gap-1 hover:text-zinc-900 dark:hover:text-zinc-100"
        onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : false }))}
      >
        {label}
        {sort.key === key &&
          (sort.desc ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
      </button>
    </th>
  );

  return (
    <div className="overflow-x-auto rounded-lg border border-zinc-200 bg-white shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-zinc-200 text-xs text-zinc-500 dark:border-zinc-800 dark:text-zinc-400">
          <tr>
            {header("status", "", "w-8")}
            {header("name", "Name")}
            {header("ip", "IP address")}
            <th className="px-3 py-2 font-medium">MAC</th>
            {header("location", "Location")}
            {header("last_seen", "Last seen")}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">
          {rows.map((d) => (
            <tr
              key={d.id}
              onClick={() => onSelect(d)}
              className={`cursor-pointer hover:bg-zinc-50 dark:hover:bg-zinc-800/60 ${
                selectedId === d.id ? "bg-teal-50 dark:bg-teal-950/40" : ""
              }`}
            >
              <td className="px-3 py-2">
                <span
                  title={d.online ? "Online" : "Offline"}
                  className={`block size-2.5 rounded-full ${
                    d.online ? "bg-emerald-500 shadow-[0_0_0_3px] shadow-emerald-500/20" : "bg-zinc-300 dark:bg-zinc-600"
                  }`}
                />
              </td>
              <td className="px-3 py-2">
                <div className="flex items-center gap-1.5">
                  <span className={d.name ? "font-medium" : "text-zinc-400 italic"}>
                    {d.name ?? "Unnamed"}
                  </span>
                  {d.watched && <Eye className="size-3.5 text-teal-600" aria-label="Watched" />}
                </div>
                {d.comments && <div className="max-w-xs truncate text-xs text-zinc-500">{d.comments}</div>}
              </td>
              <td className="px-3 py-2 font-mono text-xs whitespace-nowrap">
                <span className="inline-flex items-center gap-1">
                  {d.ip ?? <span className="text-zinc-400">—</span>}
                  {d.static_ip && <Pin className="size-3 text-zinc-400" aria-label="Static IP" />}
                </span>
              </td>
              <td className="px-3 py-2 font-mono text-xs text-zinc-600 dark:text-zinc-400">
                {d.macs[0]}
                {d.macs.length > 1 && <span className="ml-1 text-zinc-400">+{d.macs.length - 1}</span>}
              </td>
              <td className="px-3 py-2">{d.location_name ?? <span className="text-zinc-400">—</span>}</td>
              <td className="px-3 py-2 whitespace-nowrap text-zinc-600 dark:text-zinc-400" title={fullDate(d.last_seen)}>
                {timeAgo(d.last_seen)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

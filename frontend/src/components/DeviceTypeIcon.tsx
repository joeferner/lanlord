import type { DeviceType } from "@/api/client";
import { deviceTypes } from "@/deviceTypes";
import { cn } from "@/lib/utils";

/** The icon of a device type; an empty box of the same size when unknown, so columns line up. */
export function DeviceTypeIcon({ type, className }: { type: DeviceType | null | undefined; className?: string }) {
  if (!type) return <span className={cn("inline-block size-4 shrink-0", className)} aria-hidden />;
  const { icon: Icon, label } = deviceTypes[type];
  return <Icon className={cn("size-4 shrink-0 text-muted-foreground", className)} aria-label={label} role="img" />;
}

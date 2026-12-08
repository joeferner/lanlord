import { ExternalLink } from "lucide-react";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * Small icon link that opens a device's web UI in a new tab. Like
 * CopyButton, it stops the click and key events so it can sit inside a
 * clickable table row without also opening the row.
 */
export function WebUiLink({ url, className }: { url: string; className?: string }) {
  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      className={cn(buttonVariants({ variant: "ghost", size: "icon-xs" }), "text-muted-foreground hover:text-foreground", className)}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
      aria-label="Open web UI"
      title={`Open web UI: ${url}`}
    >
      <ExternalLink />
    </a>
  );
}

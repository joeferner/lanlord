import { useEffect, useState, type MouseEvent } from "react";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { copyText } from "@/lib/clipboard";
import { cn } from "@/lib/utils";

/**
 * Small icon button that copies `value`, showing a check mark for a moment
 * after. It stops the click and key events so it can sit inside a clickable
 * table row without also opening the row.
 */
export function CopyButton({ value, label, className }: { value: string; label: string; className?: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), 1500);
    return () => clearTimeout(t);
  }, [state]);

  const copy = (e: MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    copyText(value, e.currentTarget).then(
      () => setState("copied"),
      () => setState("failed"),
    );
  };

  const title = state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label;
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      className={cn("text-muted-foreground hover:text-foreground", state === "failed" && "text-destructive", className)}
      onClick={copy}
      onKeyDown={(e) => e.stopPropagation()}
      aria-label={label}
      title={title}
    >
      {state === "copied" ? <Check className="text-emerald-600 dark:text-emerald-400" /> : <Copy />}
    </Button>
  );
}

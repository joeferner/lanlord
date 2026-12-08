import { NavLink, Outlet } from "react-router";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** The tools, one tab each; a tool is a route under `/tools`. */
const tools = [
  { path: "addresses", label: "Addresses" },
  { path: "subnets", label: "Subnet calculator" },
  { path: "mac-lookup", label: "MAC lookup" },
];

const tab = cn(
  buttonVariants({ variant: "outline", size: "sm" }),
  "aria-[current=page]:bg-primary/10 aria-[current=page]:text-primary aria-[current=page]:hover:bg-primary/15",
);

export function ToolsPage() {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-xl font-semibold tracking-tight">Tools</h1>
        <nav className="flex flex-wrap gap-1" aria-label="Tools">
          {tools.map((t) => (
            <NavLink key={t.path} to={t.path} className={tab}>
              {t.label}
            </NavLink>
          ))}
        </nav>
      </div>
      <Outlet />
    </div>
  );
}

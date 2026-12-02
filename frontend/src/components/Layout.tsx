import { useState } from "react";
import { Link, Outlet, ScrollRestoration, useLocation } from "react-router";
import { Bell, BookOpen, KeyRound, LogOut, Settings as SettingsIcon } from "lucide-react";
import { useMe, useServerInfo } from "@/api/hooks";
import { useLiveConnected, useLiveUpdates } from "@/api/live";
import { AlertsDialog } from "@/components/AlertsDialog";
import { SettingsDialog } from "@/components/SettingsDialog";
import { TokensDialog } from "@/components/TokensDialog";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

const navLink = cn(
  buttonVariants({ variant: "ghost" }),
  "text-muted-foreground aria-[current=page]:bg-muted aria-[current=page]:text-foreground",
);

export function Layout() {
  const { data: info } = useServerInfo();
  const { data: me } = useMe();
  useLiveUpdates();
  const live = useLiveConnected();
  const [showSettings, setShowSettings] = useState(false);
  const [showTokens, setShowTokens] = useState(false);
  const [showAlerts, setShowAlerts] = useState(false);
  const { pathname } = useLocation();
  // A device's page belongs to "Devices".
  const section = pathname.startsWith("/events") ? "events" : "devices";

  return (
    <div className="min-h-screen">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-3">
          <Link to="/" className="flex items-center gap-3 rounded-md">
            <img src="/favicon.svg" alt="" className="size-7" />
            <span className="text-lg font-semibold tracking-tight">lanlord</span>
          </Link>
          <nav className="ml-4 flex items-center gap-1" aria-label="Main">
            <Link to="/" className={navLink} aria-current={section === "devices" ? "page" : undefined}>
              Devices
            </Link>
            <Link to="/events" className={navLink} aria-current={section === "events" ? "page" : undefined}>
              Events
            </Link>
          </nav>
          <div className="ml-auto flex items-center gap-1">
            <a href="/api/docs" className={buttonVariants({ variant: "ghost" })}>
              <BookOpen /> API
            </a>
            {me?.role === "admin" && (
              <Button variant="ghost" onClick={() => setShowTokens(true)}>
                <KeyRound /> Tokens
              </Button>
            )}
            {me?.role === "admin" && (
              <Button variant="ghost" onClick={() => setShowAlerts(true)}>
                <Bell /> Alerts
              </Button>
            )}
            {me?.role === "admin" && (
              <Button variant="ghost" onClick={() => setShowSettings(true)}>
                <SettingsIcon /> Settings
              </Button>
            )}
            {me?.auth_mode === "oidc" && (
              <>
                <span className="ml-2 flex items-center gap-2 text-sm" title={me.email ?? undefined}>
                  <span className="max-w-40 truncate">{me.name ?? "Signed in"}</span>
                  {me.role === "viewer" && <Badge variant="secondary">read-only</Badge>}
                </span>
                {/* A real form POST: the server answers with a redirect to the provider's logout. */}
                <form method="post" action="/auth/logout">
                  <Button type="submit" variant="ghost" size="icon" title="Log out" aria-label="Log out">
                    <LogOut />
                  </Button>
                </form>
              </>
            )}
            <span
              className="ml-2 inline-flex items-center gap-1.5 text-xs text-muted-foreground"
              title={live ? "Live updates connected" : "Live updates disconnected; reconnecting and refreshing periodically"}
            >
              <span className={cn("size-1.5 rounded-full", live ? "bg-emerald-500" : "bg-amber-500")} />
              {info && `v${info.version}`}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-4 px-4 py-6">
        <Outlet />
      </main>

      <SettingsDialog open={showSettings} onOpenChange={setShowSettings} />
      <TokensDialog open={showTokens} onOpenChange={setShowTokens} />
      <AlertsDialog open={showAlerts} onOpenChange={setShowAlerts} />
      <ScrollRestoration />
    </div>
  );
}

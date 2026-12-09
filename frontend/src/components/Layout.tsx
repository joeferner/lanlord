import { useRef, useState } from "react";
import { Link, Outlet, ScrollRestoration, useLocation } from "react-router";
import {
  Bell,
  BookOpen,
  KeyRound,
  LogOut,
  MapPin,
  Menu,
  Monitor,
  Moon,
  Settings as SettingsIcon,
  Sun,
  Tag as TagIcon,
} from "lucide-react";
import { systemProblem, useMe, useServerInfo, useSystemChecks } from "@/api/hooks";
import { useLiveConnected, useLiveUpdates } from "@/api/live";
import { AlertsDialog } from "@/components/AlertsDialog";
import { LocationsDialog } from "@/components/LocationsDialog";
import { SettingsDialog } from "@/components/SettingsDialog";
import { TagsDialog } from "@/components/TagsDialog";
import { TokensDialog } from "@/components/TokensDialog";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import { cn } from "@/lib/utils";
import { withBase } from "@/lib/base";
import { setTheme, useTheme, type Theme } from "@/lib/theme";

const navLink = cn(
  buttonVariants({ variant: "ghost" }),
  "text-muted-foreground aria-[current=page]:bg-muted aria-[current=page]:text-foreground",
);

export function Layout() {
  const { data: info } = useServerInfo();
  const { data: me } = useMe();
  useLiveUpdates();
  const live = useLiveConnected();
  const { data: checks } = useSystemChecks();
  const [showSettings, setShowSettings] = useState(false);
  const [showTokens, setShowTokens] = useState(false);
  const [showAlerts, setShowAlerts] = useState(false);
  const [showTags, setShowTags] = useState(false);
  const [showLocations, setShowLocations] = useState(false);
  const { pathname } = useLocation();
  const wide = useMediaQuery("(min-width: 640px)");
  // A device's page belongs to "Devices".
  const section = pathname.startsWith("/events") ? "events" : pathname.startsWith("/tools") ? "tools" : "devices";

  return (
    <div className="min-h-screen">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-7xl items-center gap-3 px-4 py-3">
          <Link to="/" className="flex items-center gap-3 rounded-md">
            <img src={withBase("/favicon.svg")} alt="" className="size-7" />
            <span className="text-lg font-semibold tracking-tight">lanlord</span>
          </Link>
          <nav className="ml-4 flex items-center gap-1" aria-label="Main">
            <Link to="/" className={navLink} aria-current={section === "devices" ? "page" : undefined}>
              Devices
            </Link>
            <Link to="/events" className={navLink} aria-current={section === "events" ? "page" : undefined}>
              Events
            </Link>
            <Link to="/tools" className={navLink} aria-current={section === "tools" ? "page" : undefined}>
              Tools
            </Link>
          </nav>
          {/* On a phone the header has no room for it: the theme is chosen in the menu. */}
          {wide && <ThemeMenu />}
          <HeaderMenu
            name={me && me.auth_mode !== "none" ? (me.name ?? "Signed in") : null}
            email={me?.email ?? null}
            readOnly={me?.auth_mode !== "none" && me?.role === "viewer"}
            canLogOut={me?.can_log_out ?? false}
            admin={me?.role === "admin"}
            version={info?.version ?? null}
            live={live}
            systemProblem={me?.role === "admin" && systemProblem(checks)}
            themeInMenu={!wide}
            open={{ tags: () => setShowTags(true), locations: () => setShowLocations(true), tokens: () => setShowTokens(true), alerts: () => setShowAlerts(true), settings: () => setShowSettings(true) }}
          />
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-4 px-4 py-6">
        <Outlet />
      </main>

      <SettingsDialog open={showSettings} onOpenChange={setShowSettings} />
      <TokensDialog open={showTokens} onOpenChange={setShowTokens} />
      <AlertsDialog open={showAlerts} onOpenChange={setShowAlerts} />
      <TagsDialog open={showTags} onOpenChange={setShowTags} />
      <LocationsDialog open={showLocations} onOpenChange={setShowLocations} />
      <ScrollRestoration />
    </div>
  );
}

const themes: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: "system", label: "System", icon: Monitor },
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
];

/** Light or dark: the OS setting unless the user picks one, which this browser remembers. */
function ThemeMenu() {
  const theme = useTheme();
  const osDark = useMediaQuery("(prefers-color-scheme: dark)");
  // The icon shows the theme in use: with "System", the OS's.
  const dark = theme === "dark" || (theme === "system" && osDark);
  const Icon = dark ? Moon : Sun;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="ghost" size="icon" className="ml-auto" aria-label="Theme" title="Theme" />}>
        <Icon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-36">
        <ThemeItems />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The theme choices, in the theme menu or (on a phone) the main menu. */
function ThemeItems() {
  const theme = useTheme();
  return (
    <DropdownMenuGroup>
      <DropdownMenuLabel>Theme</DropdownMenuLabel>
      <DropdownMenuRadioGroup value={theme} onValueChange={(v: Theme) => setTheme(v)}>
        {themes.map(({ value, label, icon: Icon }) => (
          <DropdownMenuRadioItem key={value} value={value}>
            <Icon /> {label}
          </DropdownMenuRadioItem>
        ))}
      </DropdownMenuRadioGroup>
    </DropdownMenuGroup>
  );
}

/** Everything that is not a section of the app: docs, admin setup, the account, and the version. */
function HeaderMenu({
  name,
  email,
  readOnly,
  canLogOut,
  admin,
  version,
  live,
  systemProblem,
  themeInMenu,
  open,
}: {
  /** Shown when logged in (OIDC or proxy); `null` without login. */
  name: string | null;
  email: string | null;
  readOnly: boolean;
  /** Without a logout URL a proxy's login cannot be ended from here. */
  canLogOut: boolean;
  admin: boolean;
  version: string | null;
  live: boolean;
  /** Some part of the server does not work fully: Settings says what. */
  systemProblem: boolean;
  /** No room for the theme button in the header (a phone): the theme is chosen here. */
  themeInMenu: boolean;
  open: Record<"tags" | "locations" | "tokens" | "alerts" | "settings", () => void>;
}) {
  // Logging out is a real form POST: the server answers with a redirect to the provider's (or proxy's) logout.
  const logout = useRef<HTMLFormElement>(null);
  const liveText = live ? "Live updates connected" : "Live updates disconnected; reconnecting and refreshing periodically";

  return (
    <div className={themeInMenu ? "ml-auto" : undefined}>
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="ghost" size="icon" className="relative" aria-label="Menu" />}>
          <Menu />
          {/* Only a problem needs to show without opening the menu. */}
          {(!live || systemProblem) && (
            <span
              className="absolute top-1.5 right-1.5 size-1.5 rounded-full bg-amber-500"
              title={!live ? liveText : "Something does not work: see Settings"}
            />
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          {name && (
            <>
              <DropdownMenuGroup>
                <DropdownMenuLabel className="flex items-center gap-2">
                  <span className="min-w-0">
                    <span className="block truncate font-medium text-foreground">{name}</span>
                    {email && <span className="block truncate text-xs font-normal">{email}</span>}
                  </span>
                  {readOnly && <Badge variant="secondary" className="ml-auto">read-only</Badge>}
                </DropdownMenuLabel>
              </DropdownMenuGroup>
              <DropdownMenuSeparator />
            </>
          )}
          <DropdownMenuItem render={<a href={withBase("/api/docs")} />}>
            <BookOpen /> API docs
          </DropdownMenuItem>
          {admin && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={open.tags}>
                <TagIcon /> Tags
              </DropdownMenuItem>
              <DropdownMenuItem onClick={open.locations}>
                <MapPin /> Locations
              </DropdownMenuItem>
              <DropdownMenuItem onClick={open.tokens}>
                <KeyRound /> Tokens
              </DropdownMenuItem>
              <DropdownMenuItem onClick={open.alerts}>
                <Bell /> Alerts
              </DropdownMenuItem>
              <DropdownMenuItem onClick={open.settings}>
                <SettingsIcon /> Settings
                {systemProblem && (
                  <span className="ml-auto size-1.5 rounded-full bg-amber-500" title="Something does not work: see Settings" />
                )}
              </DropdownMenuItem>
            </>
          )}
          {canLogOut && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => logout.current?.submit()}>
                <LogOut /> Log out
              </DropdownMenuItem>
            </>
          )}
          {themeInMenu && (
            <>
              <DropdownMenuSeparator />
              <ThemeItems />
            </>
          )}
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            <DropdownMenuLabel className="flex items-center gap-1.5 text-xs font-normal" title={liveText}>
              <span className={cn("size-1.5 rounded-full", live ? "bg-emerald-500" : "bg-amber-500")} />
              {live ? "Live" : "Reconnecting…"}
              {version && <span className="ml-auto tabular-nums">v{version}</span>}
            </DropdownMenuLabel>
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
      {canLogOut && <form ref={logout} method="post" action={withBase("/auth/logout")} hidden />}
    </div>
  );
}

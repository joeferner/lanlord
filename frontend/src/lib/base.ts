// The path lanlord is served under: "/" or, behind a reverse proxy, e.g.
// "/lanlord/". The server puts it in the page's <base href> (its base_path
// setting); the Vite dev server serves the page without one.
export const basePath = document.querySelector("base")?.getAttribute("href") ?? "/";

/** A server path ("/api/docs") as the browser must request it ("/lanlord/api/docs"). */
export function withBase(path: string): string {
  return basePath + path.replace(/^\//, "");
}

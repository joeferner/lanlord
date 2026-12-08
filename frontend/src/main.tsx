import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createBrowserRouter, Navigate, RouterProvider } from "react-router";
import { ApiError } from "./api/client";
import { Layout } from "./components/Layout";
import { DevicePage } from "./pages/DevicePage";
import { DevicesPage } from "./pages/DevicesPage";
import { EventsPage } from "./pages/EventsPage";
import { AddressesPage } from "./pages/AddressesPage";
import { MacLookupPage } from "./pages/MacLookupPage";
import { SubnetsPage } from "./pages/SubnetsPage";
import { ToolsPage } from "./pages/ToolsPage";
import "./index.css";
import { basePath, withBase } from "./lib/base";

// The login expired (or the user logged out in another tab): log in again and
// come back here.
let redirecting = false;
function loginOnUnauthorized(error: Error) {
  if (redirecting || !(error instanceof ApiError) || error.status !== 401) return;
  redirecting = true;
  const here = window.location.pathname + window.location.search;
  window.location.assign(`${withBase("/auth/login")}?return_to=${encodeURIComponent(here)}`);
}

const queryClient = new QueryClient({
  queryCache: new QueryCache({ onError: loginOnUnauthorized }),
  mutationCache: new MutationCache({ onError: loginOnUnauthorized }),
  defaultOptions: {
    queries: {
      // Retry network and server errors once; a 4xx (e.g. a deleted device) will not change.
      retry: (failures, error) => failures < 1 && !(error instanceof ApiError && error.status < 500),
      refetchOnWindowFocus: true,
    },
  },
});

// The server answers every non-API path with index.html, so these URLs can be
// reloaded and bookmarked.
const router = createBrowserRouter(
  [
    {
      element: <Layout />,
      children: [
        { index: true, element: <DevicesPage /> },
        { path: "events", element: <EventsPage /> },
        { path: "devices/:id", element: <DevicePage /> },
        {
          path: "tools",
          element: <ToolsPage />,
          children: [
            { index: true, element: <Navigate to="addresses" replace /> },
            { path: "addresses", element: <AddressesPage /> },
            { path: "subnets", element: <SubnetsPage /> },
            { path: "mac-lookup", element: <MacLookupPage /> },
          ],
        },
      ],
    },
  ],
  // "/lanlord", not "/lanlord/": that one would not match the page at "/lanlord".
  { basename: basePath.replace(/\/$/, "") || "/" },
);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);

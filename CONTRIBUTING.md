# Contributing to lanlord

Thanks for helping. This file covers setting up for development, running the checks CI runs, and the most common
extensions: a new router integration, a new alert channel (notifier) and a new active probe. The [README](README.md#development) has more
on running the app, the database, the dev login and the project layout.

## Development setup

The easiest setup is the VS Code devcontainer in [`.devcontainer/`](.devcontainer/) (**Dev Containers: Reopen in
Container**): it has Rust, Node, sqlx-cli, Docker with Compose and network tools. Without it you need a recent stable
Rust toolchain and Node.js 22 or newer (CI uses 24), plus Docker if you want Postgres or the dev OIDC provider.

```sh
scripts/run-dev.sh            # build, grant raw-socket rights (sudo setcap), run on :8686
scripts/run-dev-front.sh      # Vite dev server on :5173, proxies /api to the backend
```

Settings such as the router password go in a git-ignored `.env` (copy [`.env.example`](.env.example)). Plain
`cargo run` works too if you don't need the ARP sweep; set `LANLORD_SCAN__ENABLED=false` to turn it off.

## Tests and checks

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the following; run them before opening a pull
request.

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked                       # unit and integration tests on in-memory SQLite
(cd frontend && npm run lint && npm run build)
(cd frontend && npm run test:e2e)         # UI tests (see below)
helm lint --strict charts/lanlord         # if you changed the chart
```

### UI tests

[`frontend/e2e/`](frontend/e2e) holds Playwright tests that click through the real UI against a real lanlord. Run
them with `npm run test:e2e` in `frontend/`. That builds the frontend and lanlord first; the first time, also run
`npx playwright install chromium`. To run one file or test: `npx playwright test csv-import` or `-g "cancelling"`.
Add `--ui` or `--headed` to watch them.

Each test gets its own lanlord on a free port, with an empty SQLite database and no login (see
[`frontend/e2e/fixtures.ts`](frontend/e2e/fixtures.ts)). That lanlord is built with the `fake-network` cargo feature
into `target/e2e`, so it does not replace your normal debug build. It sweeps a **fake network**
([`src/fake.rs`](src/fake.rs)) instead of the real one and sends nothing out: no ARP, probes or listeners. The test
says who answers, and everything after that is the real code: devices are added, come online, go offline and change
address, and events and alerts follow. The fake network has no schedule: a sweep runs only at startup, from the
Rescan button, or when the test asks for one:

```ts
test.use({ router: true }); // also poll a fake router (names, reservations, failures)

test("...", async ({ page, network, request }) => {
  await network.sweepWith({
    hosts: [{ mac: "aa:00:00:00:00:10", ip: "192.168.1.10" }],
    router: { clients: [{ mac: "aa:00:00:00:00:10", name: "Kitchen speaker" }] },
  });
  await page.goto("/");
  // `request` calls the same lanlord, for setup or checks: request.post("/api/v1/devices", ...)
});
```

`network.sweep()` returns when the sweep is recorded. Pages pick it up through live updates, so wait for what should
appear with `expect(...).toBeVisible()`, not with timeouts. When a test fails, its report has the server's log
(`lanlord.log`) and a trace (`npx playwright show-trace <path>`). In CI they are uploaded as the `playwright-report`
artifact.

The `fake-network` feature is only for tests: never build a release with it. A build without it refuses to start when
`LANLORD_FAKE_NETWORK__*` is set.

### On Postgres

All database code is written once for SQLite and Postgres, so test both when you touch `src/db/` or migrations. Open
transactions with `p.begin_write()`, not `p.begin()`: on SQLite a transaction that reads before it writes fails
with "database is locked" when another write lands in between. The
integration tests use Postgres when `LANLORD_TEST_DATABASE_URL` is set. They **delete every row** in that database and
share it, so give them their own database (`compose.yaml` creates `lanlord_test`) and run them one at a time:

```sh
docker compose up -d postgres
LANLORD_TEST_DATABASE_URL=postgres://lanlord:lanlord@localhost:5432/lanlord_test cargo test -- --test-threads=1
```

Without the variable, `tests/database_password.rs` skips itself; everything else runs on SQLite.

New integration tests follow the same pattern: get the database from a `db()` helper like the one at the top of
[`tests/router.rs`](tests/router.rs), which picks Postgres or in-memory SQLite.

Text that comes from the network (names, banners, descriptions, router fields) goes through `db::text` or
`db::opt_text` when it is bound. Postgres rejects text containing a NUL character, and the error fails the whole
transaction, so one device's stray NUL would drop the write for every device in the batch.
[`tests/odd_text.rs`](tests/odd_text.rs) checks each writer with such text.

Schema changes need a new migration in **both** `migrations/sqlite` and `migrations/postgres`. Never edit a migration
that has been merged: sqlx checks their checksums at startup.

### Regenerating the OpenAPI spec and the frontend's API types

The OpenAPI spec is generated from the Rust code (`utoipa` annotations on the handlers and `ToSchema` types), and the
frontend's TypeScript types are generated from the spec. After changing an endpoint, a request or response type, or
an enum that appears in the API (such as `ChannelKind`), run:

```sh
cd frontend && npm run gen:api   # rewrites frontend/openapi.json and frontend/src/api/schema.d.ts
```

Commit both generated files with the Rust change. CI regenerates them and fails if they differ.

## Adding a router integration

A router integration reads the router's view of the network on every sweep: its client list (names, online state, how
each client is connected), DHCP reservations and, for mesh systems, its own units. Integrations are read-only: they
never change anything on the router. The TP-Link Deco client in [`src/router/deco/`](src/router/deco/) is the example
to follow.

### 1. Implement `RouterIntegration`

The trait and the types it returns are in [`src/router/mod.rs`](src/router/mod.rs):

```rust
pub trait RouterIntegration: Send + Sync {
    /// Short name for logs, metrics and the UI, e.g. `deco`.
    fn kind(&self) -> &'static str;
    fn poll(&self) -> BoxFuture<'_, anyhow::Result<RouterSnapshot>>;
}
```

Create `src/router/<name>/mod.rs` (or `<name>.rs`) with a struct that holds its HTTP client and any login session,
and a `new(cfg: &RouterConfig) -> anyhow::Result<Self>`. Things to get right in `poll`:

- **Keep the session between polls.** `poll` runs every sweep (every 5 minutes by default). Log in once, keep the
  token behind a `tokio::sync::Mutex`, and log in again only when the router says the session expired. The Deco
  allows one web login at a time, so logging in on every poll would keep logging the user out of the router's web
  page.
- **Report partial failures.** `RouterSnapshot` has `clients`, `reservations` and `nodes`, each an `Option`. Set a
  part to `None` if the router could not list it (or does not support it) and add a line to `problems`, such as
  `client list: timed out`. `None` means "unknown" and leaves existing data alone: for example `reservations: None`
  leaves every Static IP flag as it is, while `Some(vec![])` clears the flags the router set. Return `Err` only when
  nothing at all could be read (wrong password, router unreachable). If the client list fails but the router has a
  lighter call that says which clients are online, put their MACs in `online_macs` (the Deco uses its traffic
  statistics): they count as seen at their stored address.
- **Normalize MACs** to lowercase and colon-separated with `mac::normalize` ([`src/mac.rs`](src/mac.rs)). Everything is
  matched by MAC.
- **Fill in what you can** of `RouterClient` and `RouterNode`. `connection` is one of `wired`, `2.4 GHz`, `5 GHz`,
  `6 GHz` or `wireless`; `access_point` is the MAC of the unit a Wi-Fi client is connected to; `raw` is the entry as
  the router sent it (shown on the device page), with any encoded fields decoded.
- **Time out.** Give each call a timeout (the Deco uses 20 s, longer for its slow client list) so a hung router does
  not stall the sweep.
- **Honor `tls_verify`.** Routers usually serve self-signed certificates, so it defaults to off; build the client
  with `danger_accept_invalid_certs(!cfg.tls_verify)`.

What lanlord does with the snapshot (naming devices without overriding user names, Static IP flags, Wi-Fi links,
presence) is common code in `src/scan/` and `src/db/router.rs`. An integration only has to report what the router says.

### 2. Wire it into the configuration

- Add a variant to `RouterKind` in [`src/config.rs`](src/config.rs) and to `RouterKind::as_str`. The serde name is
  the value of `router.kind` / `LANLORD_ROUTER__KIND`.
- Build it in `router::from_config`.
- If the router needs settings other than `url`, `username`, `password` and `tls_verify`, add them to
  `RouterConfig` and check them in `RouterConfig::validate`. Keep secrets in `Secret` so they never appear in logs.

### 3. Names in the UI

The router's kind shows up in a few places that map `deco` to a display name. Add yours:

- the unit name prefix in `src/scan/mod.rs` (`Deco Basement`; other routers get `Router <unit name>`),
- `routerName` in [`frontend/src/components/ScanStatusBar.tsx`](frontend/src/components/ScanStatusBar.tsx),
- `routerNames` in [`frontend/src/pages/DevicePage.tsx`](frontend/src/pages/DevicePage.tsx).

The metric `lanlord_router_polls_total{router=...}` uses `kind()` automatically.

### 4. Test it against a fake

Don't test against a real router in CI. [`tests/router.rs`](tests/router.rs) runs the real `Deco` client against
a fake Deco: a small axum app on `127.0.0.1:0` that implements the login handshake and the few endpoints lanlord calls,
with state the test can change (for example a session token it can expire). The tests then check that:

- a poll returns the expected clients, units and reservations,
- the session is reused between polls, and an expired session leads to exactly one new login,
- a missing feature (no reservations on older firmware) gives `None` and a problem, not an error,
- a wrong password and an unreachable router are errors, and a hanging endpoint times out.

Do the same for your router: use responses captured from a real device (with the MACs, names and serials changed)
in a fake that serves them, and build the client through `router::from_config` so the configuration path is tested too.
The tests further down in that file (`router_names_never_replace_user_names`, `static_ip_from_reservations`, ...) cover
the common code and need no changes.

### 5. Document it

- README: the **Router integration** section (what is supported, quirks such as single-session logins) and the
  `router.*` rows of the configuration table.
- Helm chart: the `config.router` comments in [`charts/lanlord/values.yaml`](charts/lanlord/values.yaml) and, for
  new settings, the env vars in `templates/deployment.yaml`.
- [`.env.example`](.env.example), if it helps to show the settings.

## Adding a notifier (alert channel)

Alerts (new device, watched device down or up) go to channels that admins set up in the UI. Each channel has a
kind, and each kind has a `Notifier`. ntfy and Gotify in [`src/alerts/notifiers.rs`](src/alerts/notifiers.rs) are
the examples to follow; the webhook in [`src/alerts/webhook.rs`](src/alerts/webhook.rs) is the one for a service that
takes the alert as data, and email in [`src/alerts/email.rs`](src/alerts/email.rs) the one for a service that is not
HTTP.

### 1. Implement `Notifier`

```rust
pub trait Notifier: Send + Sync {
    fn send<'a>(
        &'a self,
        http: &'a reqwest::Client,
        msg: &'a Message,
        link: Option<&'a str>,
    ) -> BoxFuture<'a, anyhow::Result<()>>;
}
```

Add a struct with the channel's settings and implement `send`. Use the `reqwest::Client` you are given rather than
building one: it carries the channel's TLS settings (`tls_verify`, `ca_cert`). Pass every request through
`add_headers` so the channel's extra HTTP headers (e.g. a reverse proxy's access token) are sent. A `Message` has a `title`, a `body`, a `priority` (`Low`, `Default` or `High`) and `tags` (ntfy emoji
short codes; other services can ignore them). It also has the alert as data: its `event`, the `devices` it is about
and, for an unknown DHCP server, `dhcp_server`. `link` is the full address of the page the alert is about, if
`public_url` is set. Map the priority onto the service's own scale, as ntfy (2/3/4) and
Gotify (2/5/8) do. Finish with the `check` helper, which turns an error status into an error that includes the start of
the server's answer. That error is shown to the admin when they send a test message. Build the request body with
`serde_json` (or the service's own encoding), never by pasting the title or body into a string: device names can hold
quotes, markup and newlines.

### 2. Add a `ChannelKind` variant

In the same file, add a variant to `ChannelKind`. Its doc comment ends up in the API docs, so say which fields it
needs. Then extend each `match`:

- `as_str` and `parse`: the name stored in the database and used in the API. The `kind` column in `alert_channels`
  is plain text with no constraint, so no migration is needed.
- `validate`: checks the kind-specific fields and returns a message for the user, such as "a Gotify channel needs an
  application token".
- `token_header`: the header your service sends the token in, so `validate_headers` keeps users from overriding it.
- `notifier`: builds your struct from the stored channel (`AlertChannelRow`): its `url`, `topic`, `token`,
  `body_template`, extra `headers` and so on.

A channel has one `url`, an optional `topic`, an optional `token`, an optional `body_template` and extra `headers`
(all stored in the database; the token and header values are never returned by the API), plus `tls_verify` and
`ca_cert`, which every kind gets. If your service fits into those, you need no schema change. Note that `validate` in
[`src/api/alerts.rs`](src/api/alerts.rs) clears `topic` for every kind except ntfy, `body_template` for every kind
except webhook and `email` for every kind except email; change that if your kind uses them. A service that is not
HTTP, such as email, has settings of its own: they are stored as JSON in one column (`email`), and it ignores the
`reqwest::Client` it is given but honors `tls_verify` and `ca_cert` itself.
A service that needs more fields needs a migration (both databases), changes to the channel types in
`src/api/alerts.rs` and `src/db/alerts.rs`, and to the form.

The metric `lanlord_alerts_total{channel=...}` is labeled with `as_str()` automatically (update the label's doc
comment in `src/metrics.rs`).

### 3. Frontend

Run `npm run gen:api` (see above) so `ChannelKind` in the TypeScript types includes the new kind; the frontend will
not build until the next step is done. Then, in
[`frontend/src/components/AlertsDialog.tsx`](frontend/src/components/AlertsDialog.tsx):

- add the kind and its display name to `kindItems`,
- adjust the form: which fields are shown (the topic is shown only for ntfy), the token label and hint, the URL
  placeholder, and whether a token is required,
- mention the service in the empty-state text if it fits.

### 4. Test it

[`tests/alerts.rs`](tests/alerts.rs) runs a fake notification server on localhost that records each request's path,
`Authorization` and `X-Gotify-Key` headers and JSON body, and answers 500 for paths containing `fail`. Add a helper
like `ntfy()` / `gotify()` that builds a channel of your kind, and check that:

- an alert reaches the right path with the right authentication and body (title, message, priority),
- a server error surfaces as a failed send,
- the channels API rejects a channel that is missing a required field, and accepts a complete one.

Add header names to `Received` if your service authenticates another way.

### 5. Document it

Mention the service in the README (the status note lists the supported channels).

## Adding an active probe

An active probe asks a device directly what it is: nmap for open ports and an OS guess, SNMP for a model and
firmware, and so on. Probes run from the queue in [`src/probe/mod.rs`](src/probe/mod.rs), which handles when they
run (once for each new device, and on Rescan), pacing, the timeout, storing results, metrics and the
`disabled_probes` setting. A probe only has to look at one device and say what it found.

### 1. Implement `Probe`

```rust
pub trait Probe: Send + Sync {
    /// Short name for results, logs and metrics, e.g. `nmap`.
    fn name(&self) -> &'static str;
    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>>;
    /// Whether it can run on this server (default: `Ready`).
    fn readiness(&self) -> Readiness { Readiness::Ready }
}
```

Put it in `src/probe/<name>.rs`. `Target` has the device's ID, its IPv4 address and its MACs. Return a `ProbeOutput`
with:

- `raw`: the tool's output as it came (e.g. nmap's XML), shown on the device page. It is cut off after 256 KiB.
- `fields`: what you parsed out of it (`os`, `hostname`, `model`, `manufacturer`, `ports`). Leave out what you don't
  know; empty fields are not shown or serialized.

Return `Err` when the device could not be probed. The message is shown on the device page as the run's error, and
the previous run's output and fields are kept. Don't add your own overall timeout (the queue cuts a probe off after 5
minutes), but do keep the probe light: one device at a time is the only pacing there is, so don't scan every port at
full speed. If the probe runs an external program, kill the child process when the future is dropped
(`tokio::process::Command::kill_on_drop`), and check for the program once at startup rather than on every run: the
nmap probe's `NmapProbe::detect` is the example. `readiness` reports what the check found: `Limited` with a reason if
the probe runs but finds less than it could (nmap without raw sockets), and Settings shows the reason.

### 2. Register it

Add it to the list `probes()` builds in [`src/main.rs`](src/main.rs). If it cannot run here (its program is missing,
or the configuration turns it off), add an `Unavailable` with its name and the reason instead: the queue never runs it,
and Settings lists it with the reason. If it needs settings (an SNMP community, say), add them to the configuration as
described for routers above, along with an `enabled` switch. Settings turns each probe on and off by name
(`disabled_probes`), with no code of yours. Give it a name and a description for Settings and the device page in
`probeInfo` in [`frontend/src/lib/probes.ts`](frontend/src/lib/probes.ts).

### 3. Test it

Test the parsing with unit tests on captured output (with addresses and names changed). The queue itself is tested in
[`tests/probe.rs`](tests/probe.rs) with a fake probe; if your probe talks to a network service, test it against a fake
on `127.0.0.1` the way [`tests/snmp.rs`](tests/snmp.rs) (a fake SNMP agent) and `tests/router.rs` do.

The SNMP probe in [`src/probe/snmp/`](src/probe/snmp/) is the example to follow for a network protocol, the nmap
probe in [`src/probe/nmap/`](src/probe/nmap/) for an external program ([`tests/nmap.rs`](tests/nmap.rs) runs it
against a fake `nmap` script). A probe that reports `hostname` names devices only if its name is in `NAME_SOURCES`
([`src/db/router.rs`](src/db/router.rs)), at that rank; its `model`, `manufacturer`, `os` and `type_hint` fill in
what UPnP, mDNS and DHCP did not report. Where probes disagree, `PROBE_PRIORITY`
([`src/db/probes.rs`](src/db/probes.rs)) decides: put a probe that reads what the device says about itself ahead of
one that guesses.

## Pull requests

- Keep each pull request to one change, and say in the description what it changes and why.
- Include tests for new behavior, and the regenerated `openapi.json` / `schema.d.ts` if the API changed.
- Update the README and the Helm chart when you add or change a setting.
- If your change affects what the UI looks like, a screenshot helps the review. `scripts/screenshots.sh` (see the
  README) renders the made-up demo network.

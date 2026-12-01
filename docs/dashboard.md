[← Back to the README](../README.md)

# Dashboard

A password-protected htmx dashboard served on `PINGWIN_LISTEN` (default port
8080). Behind a reverse proxy, terminate TLS there and keep
`PINGWIN_ALLOW_HTTP` unset (the default).

## Dashboard login, sessions and CSRF

The dashboard is protected by one password (`PINGWIN_PASSWORD`, hashed in memory
at startup). Only `/health`, `/login`, `/favicon.ico` and `/assets/*` are reachable
without logging in.

- **Session.** A successful login sets a signed cookie
  (`pingwin_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure`
  unless `PINGWIN_ALLOW_HTTP=true`). The cookie holds the expiry time and a
  random per-session CSRF token, signed with HMAC-SHA256 using
  the session key stored in the database. The server stores no sessions, so
  **logout only clears the cookie** in the browser: a copied cookie stays valid
  until it expires (`PINGWIN_SESSION_DAYS`). Changing the password does not
  invalidate existing sessions, and there is no command to rotate the session key
  yet.
- **Expired sessions.** A normal request is redirected to `/login` (303). An htmx
  request (the 10 s polling fragments) gets `401` with `HX-Redirect: /login`.
- **CSRF.** Every state-changing request is a POST and must carry the session's
  CSRF token, either in the form field `csrf_token` or in the `X-CSRF-Token`
  header (htmx requests get the header from [`assets/pingwin.js`](../assets/pingwin.js)); otherwise 403.
  `POST /login` has no session yet, so it uses a double-submit token: `GET /login`
  sets a signed `pingwin_login` cookie and the form carries the same token.
- **Rate limiting.** At most 5 login attempts per minute per client IP, and
  50 per minute across all clients (a global budget, since this is a
  single-user app: rotating addresses does not make guessing unlimited).
  Attempts are counted when they start, in one locked step, so parallel
  requests cannot slip past the limit; a successful login, or a "busy" refusal,
  gives its attempt back. Over a limit you get `429` with `Retry-After` until the oldest attempt
  leaves the window. At most 2 password checks (argon2, ~19 MiB each) run at
  once; when both slots are busy a login gets `429` with `Retry-After: 1`. The
  limiter is in memory (lost on restart) and bounded (4096 clients; IPv6 is
  keyed by /64, IPv4-mapped IPv6 as plain IPv4). The client IP is the TCP peer
  address; **`X-Forwarded-For` is not trusted**, so behind a reverse proxy all
  users share the proxy's address and one limit. That is a known limitation; the
  alternative (trusting the header blindly) would let anyone bypass the limit by
  forging it.
- **Hardening.** Responses carry a Content-Security-Policy that only allows the
  binary's own scripts and styles, plus `nosniff`, `X-Frame-Options: DENY` and
  `Referrer-Policy: no-referrer`.

## Dashboard pages (read-only)

All pages need a session. Times are stored in UTC and shown in the `display_tz`
setting (an IANA name such as `Europe/Dublin`, default UTC; the same setting the
notifier uses). Every page says which zone it uses.

- **Overview** (`/`, refreshed every 10 s through `/fragments/overview`): one card
  per target with the state of each subject (ping, ssh, https) as colour **and**
  text (Online, Degraded, Offline, Unchecked), the failure reason while failing,
  the last check time, the last ping RTT and the next check time. A service the
  last check did not probe because the ping failed shows a grey "not checked
  (ping failed)" badge instead of its stored state, which may be out of date (the
  state machine leaves it unchanged, SOW 4.2); the next check that probes it
  brings the normal badge back. The next check
  reads "checking..." while a check runs or its time is not decided yet, and is
  tagged "re-check" when the next (or running) check is a re-check after a
  failure. A warning banner appears when both notification channels are failing
  (no alert can be delivered). One refresh reads the display time zone, one store
  read transaction for all targets, the scheduler's in-memory next-run map and the
  notifier status (a few small settings reads); nothing grows with the history.
- **Target detail** (`/targets/{id}?range=24h|7d|30d|1y`): the current states
  (same badges as the overview; "since <time>" is a tooltip and screen-reader
  text, and a "not checked" badge carries "last state X since <time>") with the last check, last RTT and next check (this block refreshes every 10 s
  through `/targets/{id}/fragments/state`; the timeline, chart, history and range
  links do not, so the range and page you are viewing never jump), a
  **status timeline** per subject (server-side SVG with a legend and a text
  summary of the share of time in each state), an **RTT chart** of the ping
  round-trip time (lost pings are red ticks, missing data is a gap), and the
  **check history**: one row per run with the trigger and, per probe, the outcome,
  failure reason, detail and RTT. The history pages with "Older checks" /
  "Newest" links. The history is not limited to the chosen range: "Older checks"
  keeps going back past the start of the range, to the first stored run. "Export
  CSV" downloads the selected range (see [CSV format](data.md#csv-format)). An unknown id gives a 404 page.
- **Events** (`/events?target=<id>&kind=<type>`): the event log, newest first,
  filterable by target and by type (state changes, notifications sent / failed /
  discarded, channel outages and recoveries, test messages, target changes). State
  changes show the subject, the old and new state and the failure reason.

## Dashboard pages (write)

Every change is a POST with the CSRF token (see [Dashboard login, sessions and
CSRF](#dashboard-login-sessions-and-csrf)); a missing or wrong token gives 403 and changes nothing.

- **Add target** (`/targets/new`, the "Add target" button on the overview) and
  **Edit** (`/targets/{id}/edit`, a button on the target page): name (unique,
  case-insensitive), host (IP address or host name), enabled, interval (in
  minutes, 5 to 10080), an SSH service with its port, an HTTPS service with port,
  optional SNI / Host name and optional `GET /`, and optional per-target retry
  delay and retry count (empty means the global setting). Each field is checked on
  the server; a bad value re-renders the form (status 422) with a message next to
  the field and keeps what was typed. Saving tells the scheduler, so a new target
  is checked within seconds and an edit applies without a restart; an edit of the
  host or of a service also triggers a check within seconds, even on a long interval. Adds, edits and
  deletes are logged as "target changes" events.
- **Delete** (`/targets/{id}/delete`): a confirmation page first; the POST from
  there deletes the target **and its history** (subjects, checks, probe results).
  The event log keeps its entries. To stop checking without losing history, untick
  "Enabled".
- **Check now**: a button on every overview card ("Check all now" above the list)
  and on the target page. On the overview it is an htmx request: the card list is
  replaced by the refreshed fragment with a one-line notice ("Check started", "a
  check is already running", "this target is paused"), no page reload. The button
  on the target page is an htmx request too: it refreshes the state block with
  the same notice (`?from=target`). Without JavaScript both are plain form posts
  that redirect back. A manual check does
  not shift the regular schedule.
- **Settings** (`/settings`): retry delay (10 to 86400 s, default 180), retry count
  (0 to 10, default 1), service timeout (1 to 60 s, default 5), retention (1 to
  3650 days, default 365), display time zone (an IANA name, empty means UTC) and
  the daily heartbeat (on/off and the `HH:MM` time in the display zone). All
  values are validated and written in one transaction; nothing needs a restart
  (the scheduler reads the retry and timeout settings at the start of each check,
  the retention job reads its value when it runs).
- **Export CSV** (`/targets/{id}/export.csv?range=24h|7d|30d|1y`): the runs of the
  selected range in the format described under [CSV format](data.md#csv-format), as a download named
  `pingwin-<target>-<range>.csv`. It is streamed one page of runs at a time, so a
  year of history does not sit in memory; an error after the download started
  aborts the connection instead of ending the file as if it were complete.

Both lists use **cursor pagination**: the "older" link carries the key of the last
row shown (`before=<time>` for the history, `before=<time>.<seq>` for events), so
new rows arriving meanwhile never shift or repeat a page.

Charts are drawn on the server as inline SVG (no JavaScript, nothing inline that the
Content-Security-Policy would block). The RTT chart reduces long ranges to at most
500 points (min / average / max per time bucket). It reads only two small fields
per check (`Store::ping_series`), at most the newest 120 000, which covers a year of
5-minute checks; the page says so when that limit applies. The y-axis is scaled to
the 99th percentile of the per-bucket maximum RTT, so one spike does not flatten the chart;
values above the axis are clipped and marked with a red triangle and a note.

Times in a repeated local hour (when daylight saving time ends) carry their UTC
offset, e.g. `2026-11-01 01:30 -04:00`; other times are shown without it.

A service that was disabled (its state row is gone) keeps its last known state until
the end of its timeline bar: the store keeps no "removed at" time.

## Notifications page

The Notifications page (`/notifications`: channel setup, test messages, the queue) is
described in [Notifications](notifications.md#the-notifications-page).

## Embedded assets

CSS and JavaScript are compiled into the binary and served under `/assets/`
(see [`assets/README.md`](../assets/README.md)). The dashboard uses **htmx 2.0.11** (`htmx.min.js`,
downloaded unchanged from unpkg, license Zero-Clause BSD).

## Look and layout

- **Logo:** a small penguin, inline SVG in the header brand and above the login form. Its colours
  are CSS classes (`lg-*`) in `pingwin.css`, so it follows light/dark mode (inline `<style>` and
  `style=` attributes are blocked by the CSP).
- **Favicon:** `/assets/logo.svg` (same penguin; it carries its own `prefers-color-scheme` rules so
  it reads on light and dark tabs) plus `/assets/favicon-32.png` as a fallback for browsers that
  ignore SVG icons. `GET /favicon.ico` serves the PNG without a session, so the browser's default
  request does not get redirected to the login page.
- **Refresh icon:** inline SVG (`currentColor`, `aria-hidden`) on the "Check now" buttons.
- **Forms:** one column on phones. On wide screens `.form-grid` lays fieldsets out side by side
  (target form: two fixed columns; settings and notifications: as many 20 rem / 24 rem columns as
  fit). `main` is at most 72 rem wide.

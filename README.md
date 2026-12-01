<p align="center">
  <img src="assets/pingwin.png" alt="pingwin: versatile pinging solution" height="320">
</p>
# pingwin

## What it is

A small, self-hosted reachability monitor for a handful of servers. It checks
each target with ICMP ping and optional SSH and HTTPS probes, records *why* a
probe failed (timeout, refused, reset during TLS handshake, ...), and sends
alerts over Telegram with email as a backup. Because it records failure reasons
per probe, it helps tell "server is down" apart from "server is unreachable
from where the monitor runs".

Ships as a single static Rust binary in a `FROM scratch` container.

**Status:** under development.

### Roadmap

1. Skeleton: config, logging, redb store with migrations, helper subcommands
2. Probes: ping, SSH, HTTPS with failure classification
3. State machine and scheduler
4. Notifications: Telegram, SMTP, failover, persistent queue
5. Dashboard (read-only): login and layout, overview, target detail, events
6. Dashboard (write): targets, settings, check now, CSV export
7. Notifications UI
8. Packaging: Dockerfile, compose example, acceptance checks, docs

## Configuration

pingwin is configured with environment variables. Everything else (targets,
schedules, notification channels) is edited in the dashboard and stored in the
database.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PINGWIN_LISTEN` | no | `0.0.0.0:8080` | Web server address (`IP:port`) |
| `PINGWIN_DATA_DIR` | no | `/data` | Directory of the database file `pingwin.redb` |
| `PINGWIN_PASSWORD` | yes | | Dashboard password in plain text (hashed with argon2 in memory at startup) |
| `PINGWIN_ALLOW_HTTP` | no | `false` | `true` serves the dashboard over plain HTTP: the session cookie loses its `Secure` flag |
| `PINGWIN_SESSION_DAYS` | no | `7` | Dashboard session lifetime in days, 1 to 365 |
| `PINGWIN_KEY_FILE` | no | `<PINGWIN_DATA_DIR>/encryption.key` | File with the key that encrypts stored secrets; created on first start |
| `PINGWIN_LOG_FORMAT` | no | `text` | `text` or `json` |
| `RUST_LOG` | no | `info` | Log level filter, e.g. `debug` or `pingwin=debug,info` |

pingwin refuses to start if the password is missing or a variable is invalid, and
names the variable in the error. Secret values are never logged. The minimal setup
is `PINGWIN_PASSWORD` alone.

### Password, session key and encryption key

Only the password is something you have to provide. The two keys are generated.

- **Password.** `PINGWIN_PASSWORD` is the plain dashboard password. It is hashed
  with argon2id once at startup and only the hash is kept in memory. In a compose
  `.env` file `$` starts a variable, so a password containing `$` must be
  single-quoted (`PINGWIN_PASSWORD='pa$word'` is taken literally) or have each `$`
  written as `$$`. With `docker run --env-file` nothing is interpolated. The password
  stays visible in the container environment (`docker inspect`,
  `/proc/<pid>/environ`), just as the old hash was; whoever can read that can
  administer the host anyway.
- **Session key.** Generated (32 random bytes) on the first start and stored in the
  database (settings key `session_secret`); later starts reuse it, so logins survive
  restarts. It is never shown or logged.
- **Encryption key.** Encrypts the stored secrets (Telegram bot token, SMTP
  password, proxy URL). It lives in the file `PINGWIN_KEY_FILE` (default
  `<PINGWIN_DATA_DIR>/encryption.key`; the compose example uses its own `/keys`
  volume, so a backup of the data volume does not contain it). The file is one
  line of base64 that decodes to 32 bytes, so it can be copied or restored by
  hand. It is created with owner-only permissions (0600) on first start, and
  **back it up**: without it the stored secrets cannot be read.

What `serve` does with the key file (`notify-config` and `notify-test` apply the
same checks but **never create a key**: with a missing file they fail with "the
encryption key file ... does not exist; start `pingwin serve` once". Run them with the
same volumes and `PINGWIN_KEY_FILE` as `serve`, e.g. `docker compose run --rm pingwin
notify-config ...`):

| Key file | Encrypted values in the database | Result |
|---|---|---|
| exists | none, or all decrypt | used |
| exists | some do not decrypt (different key) | **refuses to start** |
| missing | none | a new key is generated and written (atomically, via a temporary file), and logged (never the key) |
| missing | some | **refuses to start** |

A refusal names the key file path and both ways out:

1. Restore the original key file and start again.
2. Run `pingwin reset-secrets` (in compose: `docker compose run --rm pingwin
   reset-secrets`) and enter the secrets again. It deletes only the encrypted
   values (bot token, SMTP password, proxy URL) and prints which ones it cleared.
   Chat id, SMTP host, user, from, to and the enabled flags stay. It never
   decrypts, so it works without a valid key, and it needs `serve` to be stopped.
   The next start generates a new key file if none exists, and the channels show
   "not set" until the secrets are entered.

### Dashboard login, sessions and CSRF

The dashboard is protected by one password (`PINGWIN_PASSWORD`, hashed in memory
at startup). Only `/health`, `/login` and `/assets/*` are reachable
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
  header (htmx requests get the header from `assets/pingwin.js`); otherwise 403.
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

### Dashboard pages (read-only)

All pages need a session. Times are stored in UTC and shown in the `display_tz`
setting (an IANA name such as `Europe/Dublin`, default UTC; the same setting the
notifier uses). Every page says which zone it uses.

- **Overview** (`/`, refreshed every 10 s through `/fragments/overview`): one card
  per target with the state of each subject (ping, ssh, https) as colour **and**
  text (Online, Degraded, Offline, Unchecked), the failure reason while failing,
  the last check time, the last ping RTT and the next check time. The next check
  reads "checking..." while a check runs or its time is not decided yet, and is
  tagged "re-check" when the next (or running) check is a re-check after a
  failure. A warning banner appears when both notification channels are failing
  (no alert can be delivered). One refresh reads the display time zone, one store
  read transaction for all targets, the scheduler's in-memory next-run map and the
  notifier status (a few small settings reads); nothing grows with the history.
- **Target detail** (`/targets/{id}?range=24h|7d|30d|1y`): the current states, a
  **status timeline** per subject (server-side SVG with a legend and a text
  summary of the share of time in each state), an **RTT chart** of the ping
  round-trip time (lost pings are red ticks, missing data is a gap), and the
  **check history**: one row per run with the trigger and, per probe, the outcome,
  failure reason, detail and RTT. The history pages with "Older checks" /
  "Newest" links. The history is not limited to the chosen range: "Older checks"
  keeps going back past the start of the range, to the first stored run. "Export
  CSV" downloads the selected range (see below). An unknown id gives a 404 page.
- **Events** (`/events?target=<id>&kind=<type>`): the event log, newest first,
  filterable by target and by type (state changes, notifications sent / failed /
  discarded, channel outages and recoveries, test messages, target changes). State
  changes show the subject, the old and new state and the failure reason.

### Dashboard pages (write)

Every change is a POST with the CSRF token (see "Dashboard login, sessions and
CSRF"); a missing or wrong token gives 403 and changes nothing.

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
  on the target page is a plain form post that redirects back. A manual check does
  not shift the regular schedule.
- **Settings** (`/settings`): retry delay (10 to 86400 s, default 180), retry count
  (0 to 10, default 1), service timeout (1 to 60 s, default 5), retention (1 to
  3650 days, default 365), display time zone (an IANA name, empty means UTC) and
  the daily heartbeat (on/off and the `HH:MM` time in the display zone). All
  values are validated and written in one transaction; nothing needs a restart
  (the scheduler reads the retry and timeout settings at the start of each check,
  the retention job reads its value when it runs).
- **Export CSV** (`/targets/{id}/export.csv?range=24h|7d|30d|1y`): the runs of the
  selected range in the format described under "CSV format", as a download named
  `pingwin-<target>-<range>.csv`. It is streamed one page of runs at a time, so a
  year of history does not sit in memory; an error after the download started
  aborts the connection instead of ending the file as if it were complete.

Both lists use **cursor pagination**: the "older" link carries the key of the last
row shown (`before=<time>` for the history, `before=<time>.<seq>` for events), so
new rows arriving meanwhile never shift or repeat a page.

Charts are drawn on the server as inline SVG (no JavaScript, nothing inline that the
Content-Security-Policy would block). The RTT chart reduces long ranges to at most
500 points (min / average / max per time bucket). It reads only three small fields
per check (`Store::ping_series`), at most the newest 120 000, which covers a year of
5-minute checks; the page says so when that limit applies. The y-axis is scaled to
the 99th percentile of the per-bucket maximum RTT, so one spike does not flatten the chart;
values above the axis are clipped and marked with a red triangle and a note.

Times in a repeated local hour (when daylight saving time ends) carry their UTC
offset, e.g. `2026-11-01 01:30 -04:00`; other times are shown without it.

A service that was disabled (its state row is gone) keeps its last known state until
the end of its timeline bar: the store keeps no "removed at" time.

### Embedded assets

CSS and JavaScript are compiled into the binary and served under `/assets/`
(see `assets/README.md`). The dashboard uses **htmx 2.0.11** (`htmx.min.js`,
downloaded unchanged from unpkg, license Zero-Clause BSD).

### Healthcheck

`pingwin healthcheck` sends `GET /health` to the local server (using
`PINGWIN_LISTEN`; `0.0.0.0` / `::` are replaced by loopback) and exits 0 on
HTTP 200, 1 otherwise. The Dockerfile uses it as `HEALTHCHECK`.

### Probing a host manually

`pingwin probe` runs one check, the same way the scheduler will, and prints a
report. It needs no configuration or secrets.

```sh
pingwin probe <host> [--ssh [PORT]] [--https [PORT]] [--sni NAME] [--get] [--timeout SECS]
```

- `<host>`: IPv4 or IPv6 address, or a host name (first address the resolver
  returns). Put it before the options: `--ssh`/`--https` take an optional port.
- `--ssh`: also check SSH (default port 22): TCP connect and an `SSH-` banner.
- `--https`: also check HTTPS (default port 443): TCP connect and TLS handshake.
  `--sni` sets the TLS server name and `Host` header (default: the host);
  `--get` also sends `GET /` and shows the status code.
- `--timeout`: timeout of each service probe, 1 to 60 seconds (default 5).

Services only run if the ping succeeds; otherwise they are shown as `skipped`.
Exit code 0 if every probe succeeded, 1 otherwise.

```text
$ pingwin probe 1.1.1.1 --https --get
probing 1.1.1.1
ping   success
  detail     1.1.1.1
  replies    11 ms, 11 ms, 11 ms
https  success
  detail     1.1.1.1:443; TLSv1_3; certificate valid; GET / -> HTTP 301
  connect    12 ms
  handshake  18 ms
  cert       valid
  http       301
```

Ping needs unprivileged ICMP sockets: the sysctl `net.ipv4.ping_group_range`
must include pingwin's group (it also applies to IPv6), e.g.
`sysctl -w net.ipv4.ping_group_range="0 2147483647"` on the host or
`--sysctl net.ipv4.ping_group_range="0 2147483647"` on `docker run`. If it does
not, the ping fails with `socket_error` and a message saying so.

### Scheduler

`pingwin serve` checks every enabled target on its own interval (5 minutes to 7
days, default 1 hour), plus a random jitter of up to 10% of the interval (at most
5 minutes) so targets do not fire together.

- A new target is first checked within a few seconds.
- A failed probe starts the state machine: the subject becomes Degraded and the
  whole target is re-checked after `retry_delay` (default 3 minutes). A re-check
  **replaces** the pending regular run; after it, the regular schedule continues
  one interval later. With `retry_count` 1 (default) a second failure makes the
  subject Offline.
- "Check now" runs a check immediately and does not shift the regular schedule.
- Only one check per target runs at a time; triggers for a busy target are ignored.
- Every run is saved in one database transaction: the check, its probe results,
  the new subject states and the state-change events.
- Global settings live in the settings table (`retry_delay_secs`, `retry_count`,
  `service_timeout_secs`, capped at 60); a target can override the retry values.
- After a restart nothing is replayed. Each target's next run is derived from its
  stored subject states and its last check: a Degraded subject gives last check
  + `retry_delay`, otherwise last check + interval + jitter; a target that was
  never checked, or whose time has passed, runs within seconds, staggered by a few
  seconds per target.
- The scheduler does not send alerts. After every run it hands a `RunReport` to a
  `NotificationSink` (for now one that only logs).

## Quick start (compose)

Build the image from source (about 8 MB) and start it with the example compose
file:

```sh
docker build -t pingwin .
cp docker-compose.example.yml docker-compose.yml
cp .env.example .env
# edit .env: set PINGWIN_PASSWORD (the only required setting)
docker compose up -d
```

Then open <http://localhost:8080> (set `PINGWIN_ALLOW_HTTP=true` in `.env` if
there is no HTTPS in front). The example file sets the `ping_group_range` sysctl,
drops all capabilities, makes the root filesystem read-only (only the `/data` and
`/keys` volumes are writable) and sets `no-new-privileges`. See [Password, session
key and encryption key](#password-session-key-and-encryption-key) and [How ICMP permissions
work](#how-icmp-permissions-work).

## Configuration

pingwin is configured with environment variables. Everything else (targets,
schedules, notification channels) is edited in the dashboard and stored in the
database.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PINGWIN_LISTEN` | no | `0.0.0.0:8080` | Web server address (`IP:port`) |
| `PINGWIN_DATA_DIR` | no | `/data` | Directory of the database file `pingwin.redb` |
| `PINGWIN_PASSWORD` | yes | | Dashboard password in plain text (hashed with argon2 in memory at startup) |
| `PINGWIN_ALLOW_HTTP` | no | `false` | `true` serves the dashboard over plain HTTP: the session cookie loses its `Secure` flag |
| `PINGWIN_SESSION_DAYS` | no | `7` | Dashboard session lifetime in days, 1 to 365 |
| `PINGWIN_KEY_FILE` | no | `<PINGWIN_DATA_DIR>/encryption.key` | File with the key that encrypts stored secrets; created on first start |
| `PINGWIN_LOG_FORMAT` | no | `text` | `text` or `json` |
| `RUST_LOG` | no | `info` | Log level filter, e.g. `debug` or `pingwin=debug,info` |

pingwin refuses to start if the password is missing or a variable is invalid, and
names the variable in the error. Secret values are never logged. The minimal setup
is `PINGWIN_PASSWORD` alone.

## Password, session key and encryption key

Only the password is something you have to provide. The two keys are generated.

- **Password.** `PINGWIN_PASSWORD` is the plain dashboard password. It is hashed
  with argon2id once at startup and only the hash is kept in memory. In a compose
  `.env` file `$` starts a variable, so a password containing `$` must be
  single-quoted (`PINGWIN_PASSWORD='pa$word'` is taken literally) or have each `$`
  written as `$$`. With `docker run --env-file` nothing is interpolated. The password
  stays visible in the container environment (`docker inspect`,
  `/proc/<pid>/environ`), just as the old hash was; whoever can read that can
  administer the host anyway.
- **Session key.** Generated (32 random bytes) on the first start and stored in the
  database (settings key `session_secret`); later starts reuse it, so logins survive
  restarts. It is never shown or logged.
- **Encryption key.** Encrypts the stored secrets (Telegram bot token, SMTP
  password, proxy URL). It lives in the file `PINGWIN_KEY_FILE` (default
  `<PINGWIN_DATA_DIR>/encryption.key`; the compose example uses its own `/keys`
  volume, so a backup of the data volume does not contain it). The file is one
  line of base64 that decodes to 32 bytes, so it can be copied or restored by
  hand. It is created with owner-only permissions (0600) on first start, and
  **back it up**: without it the stored secrets cannot be read.

What `serve` does with the key file (`notify-config` and `notify-test` apply the
same checks but **never create a key**: with a missing file they fail with "the
encryption key file ... does not exist; start `pingwin serve` once". Run them with the
same volumes and `PINGWIN_KEY_FILE` as `serve`, e.g. `docker compose run --rm pingwin
notify-config ...`):

| Key file | Encrypted values in the database | Result |
|---|---|---|
| exists | none, or all decrypt | used |
| exists | some do not decrypt (different key) | **refuses to start** |
| missing | none | a new key is generated and written (atomically, via a temporary file), and logged (never the key) |
| missing | some | **refuses to start** |

A refusal names the key file path and both ways out:

1. Restore the original key file and start again.
2. Run `pingwin reset-secrets` (in compose: `docker compose run --rm pingwin
   reset-secrets`) and enter the secrets again. It deletes only the encrypted
   values (bot token, SMTP password, proxy URL) and prints which ones it cleared.
   Chat id, SMTP host, user, from, to and the enabled flags stay. It never
   decrypts, so it works without a valid key, and it needs `serve` to be stopped.
   The next start generates a new key file if none exists, and the channels show
   "not set" until the secrets are entered.

## How ICMP permissions work

pingwin sends ICMP echo requests **without** raw sockets. It opens an
unprivileged ICMP *datagram* socket (`SOCK_DGRAM`, `IPPROTO_ICMP`): the kernel
builds and parses the ICMP headers, and allows this only for processes whose group
is inside the sysctl `net.ipv4.ping_group_range` (it also covers IPv6). That is why
the container needs **no `NET_RAW` capability** and no root: the compose example
drops every capability and sets the sysctl for the container's network namespace
instead:

```yaml
sysctls:
  net.ipv4.ping_group_range: "0 2147483647"
cap_drop: [ALL]
```

With `docker run` the same is `--sysctl net.ipv4.ping_group_range="0 2147483647"
--cap-drop ALL`. If the group is not allowed, the ping fails with `socket_error`
and this message:

```text
cannot open an ICMP socket: permission denied. pingwin uses unprivileged ICMP
datagram sockets, which Linux only allows for groups listed in the sysctl
net.ipv4.ping_group_range (it also covers IPv6). Allow all groups with `sysctl -w
net.ipv4.ping_group_range="0 2147483647"` on the host, or `--sysctl
net.ipv4.ping_group_range="0 2147483647"` on `docker run`.
```

Newer Docker versions already default the sysctl to an open range inside
containers; the explicit setting keeps it working on older engines and documents
the requirement. Try it with `pingwin probe <host>` (see [Probing a host
manually](#probing-a-host-manually)).

## Notifications setup

Quick pointers: [SMTP: 465 or 587?](#smtp-setup-465-or-587) for email, and
[the command line](#notifications-from-the-command-line-temporary) to set up
Telegram (bot token and chat id) until the dashboard forms exist.

pingwin alerts through two channels. **Telegram** is the primary one, **email
(SMTP)** is the backup. Both are stored in the database (secrets encrypted, see
below) and can be enabled independently.

### How notifications are wired

`pingwin serve` connects the scheduler to the notifier like this:

```text
scheduler --RunReport--> NotifySink --(try_send)--> channel --> one consumer task
                                                                     |
                                                            Notifier::handle()
```

- The scheduler calls the sink synchronously, so the sink never blocks: it converts
  the report into one message-sized change per target, drops runs with nothing to
  report (no one went Offline or recovered), and pushes the rest into a bounded
  channel (1024 changes).
- **One consumer task** takes the changes in order and sends them (Telegram, then
  email, queue), logging errors. A slow Telegram therefore delays later alerts, not
  the checks.
- If the channel is ever full (or the consumer has died), the alert is not dropped:
  the sink writes it straight into the persistent queue and the background task
  delivers it later, marked `delayed`. It can then arrive after newer alerts.
- The notifier's **background task** (every 15 s) retries queued messages and sends
  the daily heartbeat. Its data comes from the database.
- **Shutdown order:** Ctrl-C / SIGTERM stops the web server, then the scheduler (no
  new alerts), then waits up to 15 s for the consumer to finish the alerts already
  handed over, then stops the background task. An alert that is mid-send is already
  in the queue (write-ahead), so a timeout does not lose it; changes still waiting in
  the channel at that moment would be lost, which needs a send stuck for 15 s plus a
  second alert behind it.

### What is sent

- Only a subject going **Offline**, or coming back from Offline, triggers a
  message. Degraded is logged only.
- One check run produces **one message per target** that lists all its subjects:

  ```text
  ie-node: ping OK, ssh OK, https OFFLINE (handshake_reset) since 14:02 UTC
  ie-node: ping OK, https RECOVERED after 12m (down since 14:02 UTC)
  ie-node: HOST OFFLINE (timeout) since 14:02 UTC
  ```

- If the host (ping) goes Offline, only the "HOST OFFLINE" message is sent, not
  separate service alerts.
- "since" is the time of the first failed probe of the outage. Times are shown in
  the `display_tz` setting (default `UTC`); the date is added only when it differs
  from the message's own date.

### Failover

0. The message is written to the **persistent queue first** (write-ahead), then sent.
   A crash in the middle of a send leaves it queued, and the background task delivers
   it after the restart. Delivery is therefore **at-least-once**: a crash between a
   successful send and the queue update can deliver one message twice, the second
   time marked `delayed`. A duplicate is better than a lost alert.
1. The message goes to Telegram first (10 s timeout, one retry for transient errors).
2. If Telegram fails, the same message is sent by email **immediately**, with the
   note `Telegram unreachable since <time>: <error>` (the outage itself is a data
   point: a node and the tunnel may have failed together). Telegram is marked
   `unreachable since <time>` and an event is written.
3. The message is also stored in the **persistent queue** (`notifications_v1`)
   with a status per channel (Telegram `pending`, email `delivered`).
4. A background task retries Telegram with backoff 1, 2, 4, 8, 16, then every 30
   minutes. The first message that gets through after an outage starts with
   `Telegram restored after <duration> (unreachable since <time>)`. That is the
   backlog flush, or the new alert that served as the probe, or the daily
   heartbeat, whichever comes first; the line is computed before the send (a
   successful send clears the outage) and appears exactly once, before the delayed
   rows. The queued messages follow, prefixed `[delayed (originally <time>)]`,
   oldest first. They are **merged** into as few Telegram messages as fit in 4000
   characters (each keeps its own marker) and sent about one per second, at most 5
   messages per tick (15 s); a longer backlog continues on the next tick.
5. If **both** channels fail, the message stays queued for both (email is retried
   on the same backoff) and the status reports `both_failing`, which the dashboard
   shows as a warning.

While Telegram is marked unreachable, new alerts skip the Telegram attempt and go
straight to email plus the queue; otherwise every alert would stall for up to 20 s
for nothing. When the backoff clock says a retry is due, the next new alert is used
as the probe; otherwise the background probe notices when Telegram is back.

**Rate limits (HTTP 429)** are not outages. Telegram's `retry_after` is never slept
through: the notifier records a pause (capped at 1 hour) and moves on. Until it ends,
nothing is sent to Telegram: not the flush, not a probe, not the heartbeat, and
"retry now" answers `rate limited, retry in N s`. No `ChannelDown` event is written
and no second "restored" message is sent.

**Expiry:** a message still waiting for Telegram after 7 days (and tried at least
once) is marked `failed` (with an event) and not resent, so the queue stays bounded.

**Wrong or missing encryption key:** `serve` refuses to start if stored secrets do
not decrypt with the key file, and the error names the key file and both fixes
(restore the key file, or `pingwin reset-secrets`); see [Password, session key and
encryption key](#password-session-key-and-encryption-key). As a backstop for other
code paths, a channel whose stored secrets cannot be decrypted shows `config_error`
in the status, counts as failing for `both_failing`, and a warning is logged.

**Proxy:** a proxy is used only if one is configured explicitly. The Telegram client
ignores `HTTPS_PROXY` / `ALL_PROXY` from the environment. The proxy URL is stored
encrypted like the other secrets (it may hold `user:password@`). Status output says
only `set (with credentials)`, `set` or `not set`. Credentials are never shown in logs,
errors or `Debug` output (raw and percent-encoded forms are scrubbed; credentials
shorter than 4 characters are not, since the URL itself never enters an error text).

Sending is bounded: 15 s per SMTP step and 60 s for a whole email.

Test messages ("Send test", "Test failover") go straight to one channel, bypass
failover and the queue, and are logged as events.

### Heartbeat (optional, off by default)

A daily summary over Telegram at `notify.heartbeat.time` (`HH:MM`, in `display_tz`):
every enabled target with the state of each of its subjects (`ping OK, ssh OK,
https OFFLINE`), and the number of state changes (state-change events: Online ->
Degraded counts, a repeated Degraded re-check does not) in the last 24 h, for
example:

```text
pingwin daily summary, 2026-11-30 08:00 UTC
ie-node: ping OK, ssh OK, https OFFLINE
Other: ping OK
State changes in the last 24 h: 3
```

No email
failover and no queue on purpose: if the summary stops arriving, the monitor or
its route to Telegram is in trouble.

### SMTP setup: 465 or 587?

| TLS mode | Port | What it is |
|---|---|---|
| `implicit` | 465 | TLS from the first byte (SMTPS) |
| `starttls` | 587 | Plain connect, then upgraded with `STARTTLS`; if the server does not offer it, sending fails (no fallback to plain text) |
| `none` | 25 / any | **No encryption.** For tests or a trusted LAN relay only |

Use whatever your provider documents; 587 + `starttls` is the most common.
Certificates are checked against the built-in Mozilla roots (no system store is
needed). An empty username means no authentication.

### Notifications from the command line (temporary)

```sh

# Telegram: --token - reads the token from a hidden prompt, or from stdin if piped
echo "$BOT_TOKEN" | pingwin notify-config telegram --token - --chat-id 123456789 --enable
pingwin notify-config telegram --proxy socks5h://127.0.0.1:1080   # or --no-proxy

# Email
pingwin notify-config smtp --host smtp.example.org --tls starttls --user me \
    --password - --from alerts@example.org --to me@example.org --enable

pingwin notify-config show        # settings and status; secrets only as "set"/"not set"
pingwin notify-test telegram      # or: email
```

- Options you leave out keep their saved value. Everything is validated first
  (port range, email format, proxy scheme `socks5`, `socks5h`, `http`, `https`).
- A secret given on the command line (`--token abc`) ends up in the shell history
  and in `ps` output. Pass `-` instead to read it from a prompt or stdin.
- The commands read `PINGWIN_DATA_DIR` and `PINGWIN_KEY_FILE` (same key file rules
  as `serve`) and open the database directly. redb allows one process at a time, so they only work while
  `pingwin serve` is **stopped**; otherwise they say so and exit.
- `notify-test` exits 1 and prints the exact error (`401 Unauthorized`,
  `chat not found`, `connection timed out`, `SMTP auth failed`, ...).

## Retention, CSV format and `pingwin dump`

### Retention

`serve` runs a retention job about a minute after start and then every 24 hours.
It deletes everything older than the `retention_days` setting (default 365, valid
1 to 3650; an invalid value is ignored with a warning and the default applies):

- check runs and their probe results (always together),
- notifications that are no longer waiting for delivery (every channel delivered,
  failed, discarded or not used),
- events, except the **latest state change of each subject that is older than the
  cutoff**. The SOW does not list events, but they would grow forever. The kept
  event is the one that says what state the subject was in at the cutoff, which
  the timeline needs for a range that starts there.

Never deleted: targets, current subject states, **the newest run of every target**
(however old; a disabled target keeps its last result), and notifications still
waiting for delivery, however old.

**Wall-clock guard.** If the system clock jumped far ahead, "older than
`retention_days`" would match the whole history. A run is therefore skipped, with a
warning (`system clock looks wrong`), when `now` is more than 7 days past the
previous retention run, or when at least one target is enabled but the newest stored
run is older than 2 days (the scheduler writes runs all the time). A skipped run
still records its time, so after a legitimately long downtime the next daily run
goes ahead. The "newest run per target stays" rule limits the damage in any case.
An unusable `retention_days` (not a number, `0`, `-5`, above 3650) is ignored with a
warning from the retention job.

**Compaction failures** never keep `serve` from starting: the error is logged and
pingwin starts with the uncompacted file. Attempts are counted in the database, and
after 3 failed attempts the request is dropped with a warning. (redb compaction is
crash-consistent: a kill in the middle only means a repair at the next open.)

Rows go in batches of 10,000, each in its own write transaction with a short pause
in between, so a huge first prune never holds one giant transaction and the
scheduler's writes interleave. What was deleted is logged with counts
(`retention run finished`).

**Compaction.** redb reuses freed pages, so the file stops growing after a prune,
but it does not shrink on its own. Compacting needs exclusive access to the
database (`&mut Database`), and while `serve` runs, the scheduler, notifier and
web server all share it. So the job does not compact online: when a run deleted
10,000 rows or more it sets a flag in the database, and the **next start of
`serve`** compacts the file before anything else opens it (logged as
`database file compacted`). To shrink the file sooner, restart pingwin.

### CSV format

The dashboard's per-target export and `pingwin dump` share one format: UTF-8, a
header row, one row per probe result, oldest first, commas as separators, fields
with commas, quotes or line breaks quoted (quotes doubled). Columns are only ever
appended.

```csv
time_utc,time_local,target,trigger,subject,outcome,failure_reason,detail,rtt_ms,tls_handshake_ms,ping_rtts,cert_valid,http_status
2026-11-30T19:44:35.860Z,2026-11-30T19:44:35.860+00:00,local,scheduled,ping,success,,127.0.0.1,1,,1;1;1,,
2026-11-30T19:44:35.860Z,2026-11-30T19:44:35.860+00:00,local,scheduled,ssh,failure,refused,127.0.0.1:22: connect failed: Connection refused (os error 111),,,,,
```

`time_utc` is RFC 3339 with milliseconds; `time_local` is the same instant in the
display time zone; `failure_reason` is the snake_case label (`timeout`, `refused`,
`handshake_reset`, ...); `ping_rtts` lists every echo request joined by `;` with `-`
for a lost one (`12;13;-`); `cert_valid` is `true` or `false` (HTTPS only).

**Spreadsheet formulas.** A free-text cell (`target`, `detail`, and in `pingwin dump`
also names, hosts, event and notification texts) that starts with `=`, `+`, `-` or
`@` gets a single quote `'` in front, so Excel and friends show it as text instead
of evaluating it. Numeric columns are never touched.

### `pingwin dump`

Writes everything for offline analysis (the redb file cannot be read by other
tools). Like the other admin commands it opens the database directly, so `serve`
must be stopped; otherwise it says the database is in use and exits.

```sh
pingwin dump --out ./dump                       # everything
pingwin dump --out ./dump --target web --from 2026-01-01 --to 2026-01-31
```

`--from` / `--to` take a date (UTC; `--to` includes that whole day) or an RFC 3339
time. Files: `targets.csv`, `runs.csv` (the format above, all targets in one file),
`events.csv`, and `notifications.csv` (time, per-channel status, attempts, last
error and the message text; never credentials, since the notifier scrubs them from
error texts and settings are not dumped). `--target` limits targets, runs and
events; notifications belong to no target and are always included. The name is
matched like target names are made unique (trimmed, case-insensitive).

The database must already exist (a wrong `PINGWIN_DATA_DIR` is an error, no empty
database is created). Each file is written as `<name>.tmp` and renamed at the end,
so an error never leaves a mix of old and new files; **existing files of the same
names in the output directory are replaced.**
## Dashboard

A password-protected htmx dashboard served on `PINGWIN_LISTEN` (default port
8080). Behind a reverse proxy, terminate TLS there and keep
`PINGWIN_ALLOW_HTTP` unset (the default).

### Dashboard login, sessions and CSRF

The dashboard is protected by one password (`PINGWIN_PASSWORD`, hashed in memory
at startup). Only `/health`, `/login` and `/assets/*` are reachable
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
  header (htmx requests get the header from `assets/pingwin.js`); otherwise 403.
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

### Embedded assets

CSS and JavaScript are compiled into the binary and served under `/assets/`
(see `assets/README.md`). The dashboard uses **htmx 2.0.11** (`htmx.min.js`,
downloaded unchanged from unpkg, license Zero-Clause BSD).

### Pages

_To be documented with the dashboard pages._

### Data retention and export

_To be documented with the retention and export work._

## CLI commands

`pingwin` with no subcommand runs `serve`. Everything is in the one binary, so
with Docker a command is `docker run --rm pingwin <command>`; the ones that open
the database also need `-v pingwin-data:/data`, and the ones that use the encryption
key also `-v pingwin-keys:/keys -e PINGWIN_KEY_FILE=/keys/encryption.key`. With
compose, `docker compose run --rm pingwin <command>` has all of that.

| Command | What it does |
|---|---|
| `serve` | Run the monitor and dashboard (default) |
| `healthcheck` | Exit 0 if the local server answers `/health` |
| `probe <host>` | Run one check and print a report |
| `target add / list / rm`, `history` | Manage targets, show recent checks (`serve` must be stopped) |
| `notify-config`, `notify-test` | Configure and test Telegram / email (`serve` must be stopped) |
| `reset-secrets` | Delete the stored bot token, SMTP password and proxy URL; use it when the key file is lost (`serve` must be stopped) |

### Healthcheck

`pingwin healthcheck` sends `GET /health` to the local server (using
`PINGWIN_LISTEN`; `0.0.0.0` / `::` are replaced by loopback) and exits 0 on
HTTP 200, 1 otherwise. The Dockerfile uses it as `HEALTHCHECK`.

### Probing a host manually

`pingwin probe` runs one check, the same way the scheduler will, and prints a
report. It needs no configuration or secrets.

```sh
pingwin probe <host> [--ssh [PORT]] [--https [PORT]] [--sni NAME] [--get] [--timeout SECS]
```

- `<host>`: IPv4 or IPv6 address, or a host name (first address the resolver
  returns). Put it before the options: `--ssh`/`--https` take an optional port.
- `--ssh`: also check SSH (default port 22): TCP connect and an `SSH-` banner.
- `--https`: also check HTTPS (default port 443): TCP connect and TLS handshake.
  `--sni` sets the TLS server name and `Host` header (default: the host);
  `--get` also sends `GET /` and shows the status code.
- `--timeout`: timeout of each service probe, 1 to 60 seconds (default 5).

Services only run if the ping succeeds; otherwise they are shown as `skipped`.
Exit code 0 if every probe succeeded, 1 otherwise.

```text
$ pingwin probe 1.1.1.1 --https --get
probing 1.1.1.1
ping   success
  detail     1.1.1.1
  replies    11 ms, 11 ms, 11 ms
https  success
  detail     1.1.1.1:443; TLSv1_3; certificate valid; GET / -> HTTP 301
  connect    12 ms
  handshake  18 ms
  cert       valid
  http       301
```

Ping needs unprivileged ICMP sockets: the sysctl `net.ipv4.ping_group_range`
must include pingwin's group (it also applies to IPv6), e.g.
`sysctl -w net.ipv4.ping_group_range="0 2147483647"` on the host or
`--sysctl net.ipv4.ping_group_range="0 2147483647"` on `docker run`. If it does
not, the ping fails with `socket_error` and a message saying so.

### Managing targets from the command line (temporary)

Until the dashboard (milestone 6) can do it, targets are managed with
subcommands that read `PINGWIN_DATA_DIR` (default `/data`):

```sh
pingwin target add --name N --host H [--interval 1h] [--ssh [PORT]] [--https [PORT]] [--sni NAME] [--get]
pingwin target list
pingwin target rm <name>
pingwin history <name> [--limit 20]
```

`--interval` takes `5m`, `1h`, `2d` ... (5 minutes to 7 days). `history` prints
the recent checks, newest first, with every probe's outcome, failure reason and
RTT:

```text
$ pingwin history local --limit 2
local (127.0.0.1)
2026-11-30 17:08:27 UTC  scheduled
  ping   success                      1 ms
  ssh    failure  refused
  https  failure  refused
2026-11-30 17:03:27 UTC  scheduled
  ping   success                      1 ms
  ssh    failure  refused
  https  failure  refused
```

These commands open the database file directly, and redb allows only one process
to have it open. **They only work while `pingwin serve` is stopped**; otherwise
they fail with "the database is in use by another pingwin process". A target
added this way is picked up the next time `serve` starts.

The `notify-config` and `notify-test` commands are described in
[Notifications from the command line](#notifications-from-the-command-line-temporary).

## Acceptance

`scripts/acceptance.sh` (bash with GNU date: Linux, WSL or git bash, with Docker) builds
the image and checks the deliverables:

1. `probe` gets ping replies with only the sysctl, as non-root, with
   `--cap-drop ALL`, a read-only root and `no-new-privileges` (no `cap_add`).
2. Without the sysctl the same command fails with the `ping_group_range` message.
3. The image is under 30 MB.
4. `serve` with three targets turns healthy, uses under 50 MB after about two
   minutes idle, and `docker stop` takes under 2 seconds.

The script also asserts the image runs as `10001:10001`. It covers the
image-level items of SOW §8 only. Still manual or pending: the UI items (M6/M7),
the Degraded/Offline to Telegram flow, the email failover, and "Send test".

```sh
scripts/acceptance.sh                                # build and check
SKIP_BUILD=1 IMAGE=pingwin:ci scripts/acceptance.sh  # check an existing image
PROBE_IP=192.168.1.1 scripts/acceptance.sh           # no internet: ping the gateway
```

Last local run (Docker Desktop):

| Check | Result |
|---|---|
| Ping without capabilities | pass (replies from 1.1.1.1) |
| Error without the sysctl | pass (`socket_error`, names `net.ipv4.ping_group_range`) |
| Image size | 8,447,520 bytes (8.4 MB) |
| Idle memory (3 targets, ~2 min) | 6.1 MiB |
| Healthcheck | healthy |
| `docker stop` | 0.47 s |

## Development

The monitor is Linux-only (unprivileged ICMP sockets, musl static build).
On Windows, develop in WSL:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --target x86_64-unknown-linux-musl
```

CI runs the checks, a fast-profile musl build and the Docker build. On pull
requests the musl binary is built in its own job (warm cargo cache) and the
Docker job only packages it (`docker build --target package-prebuilt`, binary
at `prebuilt/pingwin`), which takes seconds. On master Docker builds the
release image from source (full LTO). A plain `docker build .` always builds
from source. A PR that changes `Dockerfile`, `.dockerignore`, `Cargo.toml`,
`Cargo.lock`, `build.rs` or `rust-toolchain.toml` also runs that full
from-source build. A newer push to a PR cancels that PR's older run; runs on
master are never cancelled.

## Design decisions

- **Login lockout trade-off (deviates from SOW §4.6).** The SOW asks for a
  per-IP limit only; pingwin adds a global budget (50 attempts per minute across
  all clients) so that rotating addresses cannot make password guessing
  unlimited. The cost: a distributed attacker (about 10 IPv4 addresses, or one
  IPv6 /60) can keep the global budget full and block *new* logins. Existing
  sessions keep working (7 days by default), and restarting pingwin clears the
  in-memory limiter. Accepted for a single-user tool, because it bounds password
  guessing worldwide.
- **Migrations are append-only from the first deployment.** Until then the `seed`
  migration may be edited freely, since no database exists that could break. After
  that, migrations are never edited, replaced, reordered or removed, `seed` included.
- **Retention also prunes events (extends SOW §4.7), and compacts at startup.** See
  "Retention" above: events older than `retention_days` go except the latest state
  change per subject, and compaction happens at the next `serve` start because redb
  cannot compact while the database is shared.
- **Retention also prunes notifications that failed (deviates from SOW §4.7).**
  Notifications in `Failed`, `Discarded` or `NotUsed` states are deleted after
  `retention_days` like delivered ones; only notifications still waiting for
  delivery (some channel `Pending`) are kept.
- **Retention clock guard and "newest run per target stays".** A run is skipped when
  the clock is more than 7 days past the last run, or when enabled targets have no
  run from the last 2 days; and a target's newest run is never deleted. See
  "Retention" above.
- **Edition 2024** on the current stable toolchain.
- **Dependencies are added per milestone**, only when the code that needs them
  lands, to keep the build and the image small.
- **Docker build uses `rust:<version>-alpine<version>`**: Alpine is musl-native, so
  a static binary needs no cross-compilation tooling. The tag is pinned exactly,
  and `rust-toolchain.toml` is not copied into the build stage, so the image's
  toolchain is used instead of rustup downloading the latest `stable`.
- **PR Docker builds package a prebuilt binary.** A separate `musl` job builds the
  static binary with a fast profile (`lto=off`, 16 codegen units) on a warm cargo
  cache. It also runs on master to keep that cache warm, since a PR can read
  master's cache but not other PRs'. On pull requests the `docker-pr` job downloads
  that artifact and builds `--target package-prebuilt`, which only copies the binary
  into the shared `runtime-base` layout (the `data` stage, based on alpine, prepares
  the `/data` directory). Master always runs the full from-source Docker build with
  the release profile and smoke-tests the real artifact. A PR that touches the
  Dockerfile, `.dockerignore`, `Cargo.toml`, `Cargo.lock`, `build.rs` or
  `rust-toolchain.toml` also runs that from-source build, reading master's
  `docker-release` cache without writing it. Note the difference in toolchains: PR
  binaries are built with the Ubuntu runner's stable Rust plus `musl-gcc`, while
  release builds use the pinned `rust:1.100.0-alpine` image. The Dockerfile's
  `CARGO_PROFILE_RELEASE_*` build args remain only as manual knobs (default: full
  release settings); CI no longer passes them. CI also cancels a PR's superseded runs
  (never runs on master) and runs the jobs in parallel.
- **Storage is redb, not SQLite** (deviation from the original spec). Access
  patterns are simple (a target's history over a time range, small config
  tables, no joins), so an embedded key-value store is enough, and redb is pure
  Rust: no C compiler for the musl build. Turso was considered and rejected:
  `turso` 0.8.4 always compiles C (via `simsimd`) and is still beta. Versions:
  `redb` 5.0, `redb-derive` 0.2.
- **Row types are named structs with `redb-derive`**, no tuples, no serde and no
  hand-written `Value` impls. The derived type name includes every field's type,
  so a row struct changed without a migration fails to open with
  `TableTypeMismatch` instead of being misread. Table names carry a version
  (`targets_v1`).
- **Migrations are an append-only list of functions** (`store::migrations`).
  `meta.schema_version` counts the applied entries. Pending entries and the
  version bump run in one write transaction, so a failure leaves the database
  untouched. Before migrating an existing database, the file is copied to
  `pingwin.redb.bak-v<old version>`. A database written by a newer binary
  (stored version > known migrations) is refused at startup.
- **Enums are stored as `u8` codes** (`store::codes`). Codes are append-only and
  never reused; an unknown code decodes to `Unknown(code)` instead of failing,
  so an older binary can read data written by a newer one. Because `Unknown(u8)`
  is that fallback on every stored enum, the spec's initial subject state
  "Unknown" is called `SubjectState::Unchecked` in code. Probe rows also carry a
  `ProbeOutcome` (success / failure / skipped) next to the failure reason.
- **RTTs are `u16` whole milliseconds, rounded up**, so a sub-millisecond reply
  is 1 ms and 0 never appears; a lost reply is `None`. Times are `i64` Unix
  milliseconds, UTC.
- **redb calls run on `spawn_blocking`**: redb does blocking file I/O, which must
  not run on tokio's async worker threads.
- **An unknown stored state code loads as Unchecked** (`State::from_stored`), so
  the next probe decides the real state instead of guessing.
- **Degraded -> Degraded is not logged, only re-scheduled** (SOW §4.3);
  per-probe reasons are kept in probe history.
- **Subject state is persisted, and restart does not replay history.** The
  scheduler reads the stored subject states and each target's last check, then
  derives the next run: any subject Degraded gives last check + retry delay,
  otherwise last check + interval + jitter, never checked runs in a few seconds,
  and a time in the past runs now (staggered).
- **`healthcheck` speaks raw HTTP/1.1** over a `TcpStream` instead of using an
  HTTP client crate, to keep the binary small.
- **Ping uses `surge-ping` on unprivileged ICMP datagram sockets** (no
  `CAP_NET_RAW`). If the datagram socket cannot be opened, `surge-ping` tries a
  raw socket, which only works with that capability. Version: `surge-ping` 0.9.
- **ICMP errors are only partly visible.** Only a missing route, reported by
  the kernel when sending (`ENETUNREACH`, `EHOSTUNREACH`), is classified
  `unreachable`. A host that does not exist on the local subnet (failed ARP
  lookup) shows as `timeout`: the locally generated host-unreachable error is
  dropped too. ICMP "destination
  unreachable" sent back by a *router* is not delivered to an unconnected ping
  socket (Linux would need `IP_RECVERR` and the socket error queue, which
  `surge-ping` does not use), so such a host shows as `timeout`. With a raw
  socket (fallback with `CAP_NET_RAW`), those ICMP errors are seen and
  classified `unreachable`. TCP connects, unlike ping, do report ICMP
  unreachable errors (`EHOSTUNREACH`), so SSH/HTTPS probes get `unreachable`.
  A firewall that rejects TCP with icmp-port-unreachable shows as `refused`,
  because the kernel reports `ECONNREFUSED`.
- **Legacy TLS servers are `handshake_error`.** rustls refuses weak or old
  crypto (RSA keys under 2048 bit, TLS 1.0/1.1, SHA-1 signatures). Such a server
  does answer, but the probe cannot finish the handshake, so it is recorded as
  `handshake_error`. When rustls reports that it lacks something it needs, the
  detail says "TLS peer answered, but the handshake needs something rustls does
  not support (cipher suite, key exchange, key, signature algorithm or protocol
  version)", followed by rustls' own message. It says "peer", not "server": an
  alert injected by a middlebox looks identical. This is only a hint, not proof
  of an old server. A `HandshakeFailure` alert is ambiguous: it can mean no
  shared cipher suite (e.g. a server that only offers `TLS_RSA_*` or plain DHE)
  or other reasons, so it keeps the generic "TLS handshake failed: received
  fatal alert: HandshakeFailure" detail.
- **A failed name lookup is recorded on the ping subject** as `resolve_failed`;
  the services are then `skipped` like after any failed ping. A name resolves to
  the first address the system resolver returns, and that address is used for
  ping and all services of the check and written to each result's detail.
- **Service timeout covers the whole service probe** (connect + banner, or
  connect + handshake + `GET /`), not each step. It must be 1 to 60 seconds
  (`probe::ServiceTimeout` rejects anything else).
- **Probe results keep connect and TLS handshake time separately**
  (`rtt_ms` = TCP connect, `tls_handshake_ms` = handshake). How they map onto the
  stored row is decided when results are persisted (milestone 3).
- **TLS uses rustls with the `ring` crypto provider**, not the default
  `aws-lc-rs`, which needs cmake and more C tooling to build. Default features
  of `rustls` / `tokio-rustls` are off and the provider is passed explicitly to
  each config (`builder_with_provider`), so there is no global provider to
  install. Roots come from `webpki-roots`. Versions: `rustls` 0.23,
  `tokio-rustls` 0.26, `webpki-roots` 1.0; `rcgen` 0.14 for test certificates.
- **Certificates are recorded, not enforced.** A custom rustls
  `ServerCertVerifier` asks the standard webpki verifier, records the verdict
  (valid, or why not: unknown issuer, expired, name mismatch, ...) and then
  accepts. Handshake signatures are still verified normally, so the server must
  hold the certificate's key. IP targets without `--sni` use the IP address as
  the TLS server name (no SNI is sent, as TLS requires).
- **TLS handshake classification:** connection closed (EOF) or reset (RST) by
  the peer during the handshake are both `handshake_reset`; the detail says
  which. TLS protocol errors are `handshake_error` with rustls' message.
- **SSH reads lines until one starts with `SSH-`** (RFC 4253 §4.2 lets a server
  send other lines first), within the probe timeout, giving up after 32 lines or
  8 KiB; a line longer than 255 bytes counts as one line: its first 255 bytes are kept and the rest up to the newline is discarded (never matched as a banner). The success detail notes how many
  pre-banner lines were skipped. Nothing (or EOF, or only a partial `SSH-`
  prefix such as `SS`) is `no_banner`; other text without an `SSH-` line is
  `bad_banner` with the first offending line (escaped) in the detail, ending with why reading stopped: "(then the connection was closed)", "(then timed out)" or "(gave up at the line/size limit)". A reset
  before the banner is `reset_after_connect`; `EHOSTUNREACH`, `ENETUNREACH`,
  `ENETDOWN` and `EHOSTDOWN` are `unreachable`.
- **The TCP `timeout` test uses a full accept queue** (`listen(0)`, never
  `accept`): Linux then silently drops new SYNs, like a firewall. That is local
  and deterministic, unlike connecting to an unroutable address, which depending
  on the machine's routes times out or fails at once with `unreachable`.
- **Random bytes come from `getrandom`** (the OS RNG): the session key, the
  encryption key and the AEAD nonces. The password hash uses the `argon2` crate's
  defaults (argon2id, random salt from the OS RNG).
- **The state machine (`state`) is pure and clock-injected**: `step(status,
  observation, policy, now)` returns the new status plus a list of effects (log
  event, schedule re-check, notify offline, notify recovery) that the scheduler
  carries out. No I/O and no clock reads, so every rule is unit-tested with
  made-up timestamps. Notification aggregation per target is not done here.
- **Outage duration is measured from the first failed probe** (entering
  Degraded), not from entering Offline: that is when the subject became
  unreachable. Offline and recovery alerts carry both timestamps.
- **`retry_count` is the number of re-checks** after the first failure. With
  `retry_count = 0` there is nothing to wait for, so the first failure goes
  straight to Offline and notifies.
- **Any probe result while Degraded counts as the re-check**, whatever triggered
  the check (scheduled retry, regular interval or manual "check now").
- **Skipped service probes change nothing** (no state change, no effects, no
  retry used). A Degraded service whose host is down is re-evaluated in the next
  run where the ping succeeds.
- **Time zones: `jiff` with the bundled tz database.** A `FROM scratch` image has
  no `/usr/share/zoneinfo`, so jiff is built with `tzdb-bundle-always` and
  *without* its default system-zoneinfo features. Zone lookups behave the same
  on the dev machine, in CI and in the image. Times are stored as UTC
  milliseconds and converted only for display. Version: `jiff` 1.0.
- **Secrets are encrypted with XChaCha20-Poly1305** (`chacha20poly1305` 0.11, pure
  Rust) using the key from the key file. Each value gets a random 24-byte nonce and
  is stored as `v1:base64(nonce || ciphertext)` in the settings table; the `v1:`
  prefix names the format so the key or scheme can be rotated later. The settings
  key it is stored under is authenticated as associated data, so a ciphertext
  copied to another row does not decrypt. A wrong key gives a clear error. Why encrypt:
  the database file ends up in backups and `.bak-vN` copies, while the key lives in
  a separate file (see "Simplified configuration" below).
  Decrypted values are `Secret<String>` and print as `[redacted]`.
- **Simplified configuration (deviation from the original spec).** The spec had
  five required secrets/settings in the environment; now only `PINGWIN_PASSWORD` is
  required. Each change and why:
  - *Plain `PINGWIN_PASSWORD` instead of `PINGWIN_PASSWORD_HASH`.* An argon2 hash is
    full of `$`, which compose interpolates, so it had to be written `$$` and was easy
    to get wrong. A hash in the environment also protected little: whoever can read the
    environment can read the session key next to it and forge a session without
    knowing the password at all. The password is hashed in memory at startup and the
    plain text is dropped right after; the login path is unchanged. The `hash-password`
    subcommand is gone.
  - *Session key generated and stored in the database* instead of
    `PINGWIN_SESSION_SECRET`. Nobody has to invent a 32-character secret, and it
    survives restarts. Anyone who can read the database already has the data, so
    keeping the key there adds no new exposure. Trade-off: there is no env var to
    rotate it any more (a rotation command can be added later).
  - *`PINGWIN_ALLOW_HTTP` (default `false`) instead of `PINGWIN_COOKIE_SECURE`
    (default `true`).* The same switch with the safe state as the default and a name
    that says what is being allowed; setting it to `true` drops the cookie `Secure`
    flag.
  - *Encryption key in a file (`PINGWIN_KEY_FILE`) instead of
    `PINGWIN_ENCRYPTION_KEY`.* The key is generated on first start, and the compose
    example puts it on a separate volume so backups of the data volume do not carry
    the key next to the secrets it protects. A key is only ever generated when the
    database holds no encrypted values, so losing the file can never silently turn
    into a new key. The file is base64 text (not raw bytes) so it is easy to restore
    by hand. The `gen-key` subcommand is gone.
  - *Refuse to start, plus `pingwin reset-secrets`.* If stored secrets do not decrypt,
    `serve` stops with an error naming the key file and both fixes, instead of
    running with channels that quietly cannot send. The escape hatch is a command and
    not an environment flag on purpose: a flag stays set in the compose file and
    would wipe the secrets again on the next start. `reset-secrets` deletes only the
    encrypted values and never decrypts, so it works when the key is lost.
- **SMTP TLS mode `none` exists** (a deviation from the spec's two modes). It
  sends credentials and mail unencrypted and is documented as being for tests (the
  in-process test SMTP server speaks plain SMTP) and trusted LAN relays only.
  `notify-config show` prints a warning when it is set.
- **Telegram uses `reqwest` 0.13 with `rustls-no-provider` plus a preconfigured
  rustls client config** (ring provider, `webpki-roots`), the same recipe as the
  HTTPS probe, so there is no OpenSSL, no aws-lc and no dependence on a system
  certificate store. `reqwest`'s `socks` feature provides `socks5` / `socks5h`
  proxies. `cargo tree` shows no `openssl`, `native-tls` or `aws-lc`; the only
  `openssl*` crate is `openssl-probe`, a tiny pure-Rust helper that looks for
  certificate directories (pulled in by `rustls-native-certs`, unused here).
- **SMTP uses `lettre` 0.11** (tokio1, rustls with ring, `webpki-roots`).
- **The bot token never appears in errors or logs.** The Bot API puts it in the URL
  path and `reqwest` errors print URLs, so every error string is built from the
  error chain without the URL and passed through a redactor that removes the
  token and anything shaped like `/bot<...>`. A test captures `tracing` and `log`
  output and checks events, queue rows and error strings.
- **Channel health is stored as one JSON value per channel** in the settings table
  (`notify.telegram.health`, `notify.email.health`): unreachable since, last
  success, last error, retry attempt, next retry. One write per update; no schema
  change needed.
- **While Telegram is marked unreachable, new alerts do not try it again until its
  retry is due** (deviation from "try Telegram first, always"): it would delay every
  alert by up to 20 s. The background task probes Telegram with backoff (1, 2, 4, ... capped at
  30 min); the first message that gets through carries the "restored" line.
- **Queued messages are delivered even if the email copy already arrived.** The
  queue exists to give the Telegram history; a queued message whose email was
  `pending` (both channels failed) is marked `not used` once Telegram delivers it.
  Email retries stop after 12 failures (status `failed`).
- **One merged "restored" flush.** After an outage the "Telegram restored after ..."
  line and the queued messages go out as one message where they fit (4000
  characters), with a `[delayed (originally <time>)]` marker per row; the line comes
  first. Whoever sends first (flush, probe alert or heartbeat) carries it, computed
  before the send because a success clears the outage. This keeps the chat short and
  stays within Telegram's rate limits.
- **At-least-once delivery.** The alert is written to the queue before it is sent, so
  a crash can deliver one message twice (second time marked delayed), never lose it.
- **Queued Telegram messages expire after 7 days** (if tried at least once; messages
  dated in the future never expire, which tolerates a wall clock stepped backwards).
  Retry times are clamped to `now + current backoff` on every read, for the same reason.
- **A 429 is a pause, not an outage, and is never slept through.** The notifier stores
  the pause and holds back every Telegram send (flush, probe, heartbeat, "retry now")
  until it ends. **During a short pause a new alert is still emailed at once**, with a
  note that Telegram is rate limiting, and is also queued for Telegram. This is
  intended: the alert reaches the owner promptly.
- **Bounded work per tick.** One flush sends at most 5 Telegram messages and one email
  retry round at most 5 emails; the rest continues on the next 15 s tick. A new alert
  never flushes the backlog itself. So the notifier lock is held only for the channel
  timeouts (Telegram 2 x 10 s, SMTP 60 s), and the scheduler can hand alerts to the
  notifier through a channel and a consumer task without long stalls.
- **The proxy URL is stored encrypted** (`v1:`), always, whether or not it has
  credentials. Before the first deployment a plaintext value from earlier builds is
  not readable and must be entered again.
- **The heartbeat has no failover or queue** and is only sent over Telegram; a
  failed heartbeat is retried every 10 minutes the same day. It waits out a 429
  pause, and if it is the first message after an outage it carries the "Telegram
  restored" line and then triggers the backlog flush.
- **`since` in an alert is the first failed probe**, not the moment the retries ran
  out, consistent with how outage durations are measured.
- **Scheduler: one task, one next-run time per target.** A single tokio task owns
  the queue and runs a `select!` over "earliest run is due" (a sleep), a command
  channel, a `JoinSet` of the spawned check tasks (one that finishes or panics wakes
  the loop) and a reload-retry branch for targets that could not be loaded. One time
  per target means a
  re-check replaces the regular run (re-checks have priority) and no stale timer
  can fire an extra probe. No polling.
- **Changing the global `retry_delay` / `retry_count` does not re-plan pending
  re-checks.** A re-check already waiting keeps the time it was given; the new
  values apply from the next failure on. (Per-target values behave the same.)
- **Computed run times are capped against a wrong wall clock.** A next run is
  never more than interval + 5 minutes (regular) or `retry_delay` (re-check) in
  the future, so a host booted with its clock far behind cannot sleep for days.
  A warning is logged when the cap applies.
- **A check that cannot be saved (or whose task panics) does not lose a pending
  re-check:** a failed re-check is repeated after the target's effective
  `retry_delay` (its own override, else the global setting). This holds in release
  builds too, see the next entry.
- **Release builds keep panic unwinding (no `panic = "abort"`).** Each check is a
  spawned task in a `JoinSet`; a panicking probe is reported as a task error and
  only that check is lost. With `panic = "abort"` the first probe panic would kill
  the whole monitor, so the binary pays a little size for resilience.
- **`check_now` on a target whose reload is pending answers `Busy`**, not `Disabled`:
  the target is enabled but not scheduled yet because loading it failed and is
  being retried. The caller can simply try again shortly.
- **`NextRunInfo.at_ms` is optional:** `None` means a check is running and the next
  run is not known until it finishes. `running` carries the trigger of the
  in-flight check (for "re-check running" in the UI).
- **Scheduler to notifier goes through a bounded channel with a queue fallback.**
  A full channel never drops an alert and never blocks the scheduler: the alert is
  written to the persistent queue directly (`Notifier::enqueue`) and delivered by the
  background task, possibly after newer alerts. Chosen over an unbounded channel so
  a stuck notifier cannot grow memory without limit.
- **State-change events carry structured fields** (subject, from, to, reason) next
  to the readable message; per-target event reads are a filtered scan.
- **`RunReport` is the seam to notifications.** The state machine's
  `NotifyOffline` / `NotifyRecovery` effects are not acted on by the scheduler.
  After each saved run it calls `NotificationSink::run_finished(RunReport)`
  (target id and name, start time, and every subject's `Transition`). `serve` plugs
  in `NotifySink` (see "How notifications are wired"); the default `LogSink` only
  logs.
- **Subject state is stored in `subjects_v1`**, written in the same transaction as
  the check row, probe results and events (`last_reason` and `failing_since_ms`
  were added to `seed`, `next_run_ms` was removed: next-run times are in memory).
  `probe_results_v1` has `tls_handshake_ms` (HTTPS keeps the TCP connect time in
  `rtt_ms`).
- **Restart rule.** Next run = last check + `retry_delay` if any subject is
  Degraded, else last check + interval + jitter; never checked: within seconds;
  already past: now, staggered by 3 s per target. Accepted quirk: a Degraded
  *service* whose host is now Offline (service probes are skipped then) also gets
  one early re-check after a restart.
- **A manual check that finds nothing wrong cancels a pending re-check** (it would
  be pointless, and mislabelled `retry`) and the next run is one interval after
  the manual check. A manual check that fails replaces the pending time with its
  re-check. Otherwise a manual check leaves the schedule unchanged.
- **A target's deletion is atomic with the save**: `save_run` writes nothing if the
  target is gone, so a check that was in flight when the target was deleted leaves
  no rows. Order for callers: change the database first, then tell the scheduler.
- **The target CLI needs `serve` stopped** (redb's exclusive file lock); it
  detects the lock and says so. Temporary, replaced by the dashboard in
  milestone 6.
- **Time**: wall-clock Unix ms (`Clock`) for everything stored, `tokio::time::Instant`
  for sleeping. Both are injected so tests run on paused virtual time.
- **`PINGWIN_SESSION_DAYS` is an addition to the spec's variable list**: the spec
  wants a configurable session lifetime (default 7 days) but lists no variable for
  it. It accepts 1 to 365.
- **Sessions are a stateless signed cookie**, not `tower-sessions`: HMAC-SHA256
  (`hmac` 0.13, `sha2` 0.11, constant-time check) over `s1.<expiry>.<csrf token>`.
  No session table, nothing to clean up, but no server-side revocation (see
  "Dashboard login").
- **Dashboard read path (milestone 5b).** `AppState` holds the `Store`, and the
  scheduler handle and notifier as `Option`s (tests run without them; `serve`
  always sets both). The overview reads `Store::overview()` once per refresh (no
  per-target queries) plus the display time zone, the scheduler's in-memory next-run
  map and the notifier status (a few small settings reads). Every query is
  bounded: the RTT chart reads at most 120 000 ping points, the timeline at most 2 000
  events, the history 51 runs per page. The state at the start of a timeline range
  comes from the newest state change before it (a lookback over the 100 newest
  earlier events of the target; when the 2 000-event cap moves the timeline start,
  that lookup is skipped and the first change in the window gives the state); if there is none, from the
  `from_state` of the first change inside the range, else from the current state
  (a target younger than the range shows "Unchecked" for the time before its
  first state). Timeline and chart are drawn as server-side SVG styled by CSS
  classes, so the CSP needs no relaxation. The history uses plain "Older" links
  instead of htmx "load more": it works without JavaScript and keeps every page
  addressable. The event type filter is applied by the page, not the store (the
  store only filters by time and target), by scanning batches of 200 events up to
  a budget; a page can then be short and the "Older" link continues the scan.
- **Askama for templates** (`askama` 0.16, compile-time checked, no JS build
  step); htmx 2.0.11 is vendored rather than loaded from a CDN, so the dashboard
  works offline and the CSP can stay `default-src 'self'`.
- **argon2 verification runs on `spawn_blocking`** because it is deliberately
  CPU- and memory-heavy and would otherwise stall the async worker thread.
- **Login CSRF uses a signed double-submit cookie**, because no session exists yet
  to hold a token.
- **Rate limit ordering:** the limiter is consulted before the CSRF check and
  argon2, so a locked-out client costs almost nothing. It counts attempts, not
  failures, because checking first and recording the failure after the slow
  password check would let parallel requests all pass the check.
- **Duplicate cookies:** if the browser sends several cookies of the same name
  (cookie tossing), each is tried and the first valid one is used.
- **Write pages (milestone 6) go slightly beyond the SOW.** The interval is typed in
  whole minutes (5 to 10080), not in free units, to keep the form simple. Retry
  delay is limited to 10 s to 24 h and the retry count to 0 to 10 (the SOW gives no
  bounds); the store itself stays lenient when it reads settings written by hand.
  The overview also has "Check all now" (SOW section 4.4 lists "all"). The plain
  form post of "Check now" works without JavaScript and redirects back; only htmx
  requests get the fragment.
- **`tokio-stream` is a dependency of the CSV download**: it turns the channel that
  carries the CSV chunks into a response body. Pure Rust, no extra C code.

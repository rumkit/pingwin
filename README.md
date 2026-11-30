# pingwin

A small, self-hosted reachability monitor for a handful of servers. It checks
each target with ICMP ping and optional SSH and HTTPS probes, records *why* a
probe failed (timeout, refused, reset during TLS handshake, ...), and sends
alerts over Telegram with email as a backup. Because it records failure reasons
per probe, it helps tell "server is down" apart from "server is unreachable
from where the monitor runs".

Ships as a single static Rust binary in a `FROM scratch` container.

**Status:** under development.

## Roadmap

1. Skeleton: config, logging, redb store with migrations, helper subcommands
2. Probes: ping, SSH, HTTPS with failure classification
3. State machine and scheduler
4. Notifications: Telegram, SMTP, failover, persistent queue
5. Dashboard (read-only): foundation with login and layout done, data pages to follow
6. Dashboard (write): targets, settings, check now, CSV export
7. Notifications UI
8. Packaging: Dockerfile, compose example, docs

## Configuration

pingwin is configured with environment variables. Everything else (targets,
schedules, notification channels) is edited in the dashboard and stored in the
database.

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PINGWIN_LISTEN` | no | `0.0.0.0:8080` | Web server address (`IP:port`) |
| `PINGWIN_DATA_DIR` | no | `/data` | Directory of the database file `pingwin.redb` |
| `PINGWIN_PASSWORD_HASH` | yes | | argon2 hash of the dashboard password (`pingwin hash-password`) |
| `PINGWIN_SESSION_SECRET` | yes | | Key for signing session cookies, at least 32 characters (`pingwin gen-key` output works) |
| `PINGWIN_COOKIE_SECURE` | no | `true` | Set `false` to serve the dashboard over plain HTTP |
| `PINGWIN_SESSION_DAYS` | no | `7` | Dashboard session lifetime in days, 1 to 365 |
| `PINGWIN_ENCRYPTION_KEY` | yes | | Base64 of exactly 32 bytes, encrypts stored secrets (`pingwin gen-key`) |
| `PINGWIN_LOG_FORMAT` | no | `text` | `text` or `json` |
| `RUST_LOG` | no | `info` | Log level filter, e.g. `debug` or `pingwin=debug,info` |

pingwin refuses to start if a required variable is missing or invalid, and names
the variable in the error. Secret values are never logged.

### Generating the password hash and keys

```sh
docker run --rm -it pingwin hash-password   # asks twice, prints $argon2id$v=19$...
docker run --rm pingwin gen-key             # for PINGWIN_ENCRYPTION_KEY
docker run --rm pingwin gen-key             # again, for PINGWIN_SESSION_SECRET
```

`hash-password` also reads a single line from stdin when it is not a terminal
(`echo 'my password' | pingwin hash-password`).

The hash contains `$` characters. In a docker-compose file (`environment:` or
`env_file:`), compose treats `$` as variable interpolation, so write every `$`
as `$$`. In a shell, put the value in single quotes.

### Dashboard login, sessions and CSRF

The dashboard is protected by one password (the argon2 hash in
`PINGWIN_PASSWORD_HASH`). Only `/health`, `/login` and `/assets/*` are reachable
without logging in.

- **Session.** A successful login sets a signed cookie
  (`pingwin_session`: `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure`
  unless `PINGWIN_COOKIE_SECURE=false`). The cookie holds the expiry time and a
  random per-session CSRF token, signed with HMAC-SHA256 using
  `PINGWIN_SESSION_SECRET`. The server stores nothing, so **logout only clears
  the cookie** in the browser: a copied cookie stays valid until it expires.
  **Rotating `PINGWIN_SESSION_SECRET` logs everyone out** (and is the way to
  revoke sessions). The lifetime is `PINGWIN_SESSION_DAYS`.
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

## Development

The monitor is Linux-only (unprivileged ICMP sockets, musl static build).
On Windows, develop in WSL:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --target x86_64-unknown-linux-musl
```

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
- **Edition 2024** on the current stable toolchain.
- **Dependencies are added per milestone**, only when the code that needs them
  lands, to keep the build and the image small.
- **Docker build uses `rust:<version>-alpine<version>`**: Alpine is musl-native, so
  a static binary needs no cross-compilation tooling. The tag is pinned exactly,
  and `rust-toolchain.toml` is not copied into the build stage, so the image's
  toolchain is used instead of rustup downloading the latest `stable`.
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
- **`gen-key` uses `getrandom`** (the OS RNG) directly; `hash-password` uses the
  `argon2` crate's defaults (argon2id, random salt from the OS RNG).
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
- **`PINGWIN_SESSION_DAYS` is an addition to the spec's variable list**: the spec
  wants a configurable session lifetime (default 7 days) but lists no variable for
  it. It accepts 1 to 365.
- **Sessions are a stateless signed cookie**, not `tower-sessions`: HMAC-SHA256
  (`hmac` 0.13, `sha2` 0.11, constant-time check) over `s1.<expiry>.<csrf token>`.
  No session table, nothing to clean up, but no server-side revocation (see
  "Dashboard login").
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

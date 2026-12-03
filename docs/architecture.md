[← Back to the README](../README.md)

# Architecture and design decisions

How pingwin is put together, and why the non-obvious choices were made. For
building and testing, see [Development](development.md).

## Modules

| Module | Job |
|---|---|
| `config` | Environment variables, validated at startup |
| `probe` | Ping, SSH and HTTPS probes with failure classification |
| `state` | The per-subject state machine (pure, no I/O) |
| `scheduler` | When each target is checked; runs checks and saves results |
| `notify` | Telegram and email, failover, the persistent queue, the heartbeat |
| `store` | The redb database; the only module that touches it |
| `web` | The axum + htmx dashboard |

## Probes

- **Ping uses unprivileged ICMP datagram sockets** (`surge-ping`), so no
  `CAP_NET_RAW` is needed (see [ICMP permissions](icmp-permissions.md)). If the
  datagram socket cannot be opened, `surge-ping` tries a raw socket, which only
  works with that capability.
- **ICMP errors are only partly visible.** A missing route reported by the kernel
  when sending (`ENETUNREACH`, `EHOSTUNREACH`) is classified `unreachable`. ICMP
  "destination unreachable" from a router, or a failed ARP lookup on the local
  subnet, is not delivered to an unconnected ping socket (that would need
  `IP_RECVERR` and the socket error queue), so such a host shows as `timeout`. TCP
  connects do see those errors, so SSH and HTTPS probes report `unreachable`. A
  firewall that rejects TCP with icmp-port-unreachable shows as `refused`.
- **A name resolves to the first address** the system resolver returns; that
  address is used for ping and all services of the check and written to each
  result's detail. A failed lookup is `resolve_failed` on the ping subject.
- **The service timeout covers the whole service probe** (connect + banner, or
  connect + handshake + `GET /`), 1 to 60 seconds. Connect and TLS handshake times
  are kept separately (`rtt_ms`, `tls_handshake_ms`).
- **SSH reads lines until one starts with `SSH-`** (RFC 4253 §4.2 lets a server
  send other lines first), giving up after 32 lines or 8 KiB. Nothing, EOF or a
  partial `SSH-` is `no_banner`; other text is `bad_banner` with the first
  offending line (escaped) and why reading stopped. A reset before the banner is
  `reset_after_connect`.
- **TLS uses rustls with the `ring` provider**, not the default `aws-lc-rs`
  (which needs cmake and more C tooling). The provider is passed to each config
  explicitly, so there is no global provider to install. Roots come from
  `webpki-roots`, so no system certificate store is needed.
- **Certificates are recorded, not enforced.** A custom verifier asks the
  standard webpki verifier, records the verdict (valid, or why not) and accepts.
  Handshake signatures are still verified, so the server must hold the
  certificate's key. Recording *why* a probe failed is the point of the tool, and
  an expired certificate should not hide whether the server answers.
- **TLS failures:** the connection closed or reset by the peer during the
  handshake is `handshake_reset` (the detail says which); protocol errors are
  `handshake_error` with rustls' message. rustls refuses weak or old crypto (TLS
  1.0/1.1, RSA under 2048 bit, SHA-1 signatures), so such servers also give
  `handshake_error`, and the detail says the *peer* asked for something rustls
  does not support: an alert injected by a middlebox looks the same.

## State machine and scheduler

- **`state` is pure and clock-injected.** `step(status, observation, policy,
  now)` returns the new status and a list of effects (log an event, schedule a
  re-check, notify). It reads no clock and does no I/O, so every transition is
  unit-tested with made-up timestamps. The scheduler carries out the effects.
- **`retry_count` is the number of re-checks** after the first failure; with 0 the
  first failure goes straight to Offline. Any probe result while Degraded counts
  as the re-check, whatever triggered the check. Degraded to Degraded is not
  logged; per-probe reasons are in the check history.
- **Skipped service probes change nothing** (no state change, no retry used). A
  Degraded service whose host is down is re-evaluated when the ping works again.
- **Outages are measured from the first failed probe** (entering Degraded), not
  from entering Offline: that is when the subject became unreachable. Alerts carry
  both times.
- **One scheduler task, one next-run time per target.** A single tokio task owns
  the queue and `select!`s over "earliest run is due", a command channel and a
  `JoinSet` of running checks. One time per target means a re-check replaces the
  regular run and no stale timer can fire an extra probe. No polling.
- **Restarts do not replay history.** Subject states are stored; the next run is
  derived from them and the last check (see [How checks
  run](dashboard.md#how-checks-run)).
- **Computed run times are capped** at interval + 5 minutes (or `retry_delay`) in
  the future, so a host booted with its clock far behind cannot sleep for days.
- **Every run is saved in one write transaction**: the check, its probe results,
  the new subject states and the state-change events. If the target was deleted
  meanwhile, nothing is written.
- **A check that cannot be saved, or whose task panics, keeps its re-check**: it
  is retried after the target's `retry_delay`. Release builds keep panic
  unwinding (no `panic = "abort"`), so one panicking probe loses one check, not
  the whole monitor.
- **Time:** wall-clock Unix milliseconds for everything stored,
  `tokio::time::Instant` for sleeping. Both are injected, so tests run on paused
  virtual time. Display time zones come from `jiff` with the **bundled** tz
  database, because a `FROM scratch` image has no `/usr/share/zoneinfo`.

## Notifications

```text
scheduler --RunReport--> NotifySink --(unbounded channel)--> consumer task --> Notifier
```

- **The scheduler never blocks on alerts.** After each saved run it hands a
  `RunReport` to the sink, which turns it into at most one message per target and
  pushes it into an unbounded channel (a change is a few hundred bytes, at most one
  per target and run). One consumer task sends them in order, so a slow Telegram
  delays later alerts, not the checks.
- **At-least-once delivery.** An alert is written to the persistent queue before
  it is sent, so a crash can deliver a message twice (the second time marked
  delayed), never lose it.
- **While Telegram is unreachable, new alerts skip it** until its backoff says a
  retry is due; otherwise every alert would wait up to 20 s for nothing. A
  background task (every 15 s) retries with backoff and sends the heartbeat.
- **A Telegram 429 is handled as an ordinary outage**, only worded differently:
  failover to email, queue, normal backoff. For one owner and a few alerts a day a
  rate limit is rare, so it does not get its own pause logic.
- **Bounded work per tick:** at most 5 Telegram messages and 5 emails per round,
  sent one per second (Telegram's per-chat limit), so the notifier lock is held
  only for the channel timeouts.
- **Formatting without injection.** Messages are built once with invisible bold
  markers and stored like that in the queue. When sent, Telegram gets everything
  HTML-escaped with the markers turned into `<b>...</b>`; email gets the markers
  removed. Names and error texts can never inject a tag, and truncation happens
  before the HTML is built, so a cut never splits a tag or an entity.
- **The bot token never appears in errors or logs.** The Bot API puts it in the
  URL path and `reqwest` errors print URLs, so error texts are built without the
  URL and passed through a redactor. Proxy credentials are scrubbed the same way.
- **Channel health** (unreachable since, last error, backoff) is one JSON value per
  channel in the settings table: one write per update, no schema change.
- **Clients:** `reqwest` with `rustls-no-provider` and the same rustls config as
  the HTTPS probe (Telegram, with `socks5`/`socks5h` proxy support); `lettre` with
  rustls for SMTP. `cargo tree` shows no `openssl`, `native-tls` or `aws-lc`.

## Storage

- **redb, not SQLite.** Access patterns are simple (a target's history over a
  time range, small config tables, no joins), so an embedded key-value store is
  enough, and redb is pure Rust: no C compiler for the musl build. Turso was
  rejected: it always compiles C and is still beta.
- **Row types are named structs with `redb-derive`**, no tuples, no serde, no
  hand-written `Value` impls. The derived type name includes every field's type,
  so a row struct changed without a migration fails to open with
  `TableTypeMismatch` instead of being misread. Table names carry a version
  (`targets_v1`), and keys start with `(target_id, time_ms)` so a target's history
  is one range read.
- **Enums are stored as `u8` codes**, append-only and never reused. An unknown
  code decodes to `Unknown(code)`, so an older binary can read data written by a
  newer one (an unknown subject state loads as Unchecked, and the next probe
  decides). Because `Unknown` is taken by that fallback, the initial subject state
  is called `Unchecked`.
- **RTTs are `u16` milliseconds, rounded up**, so 0 never appears; a lost reply is
  `None`.
- **Migrations are an append-only list of functions** (`store::migrations`).
  `meta.schema_version` counts the applied entries; pending entries and the
  version bump run in one write transaction, after the file is copied to
  `pingwin.redb.bak-v<old version>`. A database from a newer binary is refused.
- **redb and argon2 run on `spawn_blocking`**: both block (file I/O, deliberately
  heavy hashing) and must not stall tokio's worker threads.
- **The file is not compacted.** redb reuses the pages a prune frees, so the file
  levels off; compaction would need exclusive access, which is not worth a restart
  dance for a handful of targets. See [Retention](data.md#retention) for what is
  pruned and the clock guard.

## Secrets and configuration

- **Only `PINGWIN_PASSWORD` is required.** It is plain text and hashed with argon2id
  in memory at startup. A hash in the environment would protect little (whoever
  can read the environment can read the data too) and argon2 hashes are full of
  `$`, which compose interpolates.
- **The session key is generated and stored in the database**, so nobody has to
  invent one and logins survive restarts.
- **Stored secrets are encrypted with XChaCha20-Poly1305** (pure Rust) using a key
  from a separate file, because the database ends up in backups and `.bak-vN`
  copies. Each value gets a random nonce and is stored as
  `v1:base64(nonce || ciphertext)`; the settings key is authenticated as
  associated data, so a ciphertext copied to another row does not decrypt. A key
  is only generated when the database holds no encrypted values, so a lost key
  file can never silently become a new key.
- **A wrong key refuses to start**, naming both fixes. The escape hatch
  `reset-secrets` is a command, not an environment flag, because a flag would stay
  in the compose file and wipe the secrets again on the next start.
- **Random bytes come from the OS** (`getrandom`). Decrypted values are
  `Secret<String>` and print as `[redacted]`.

## Dashboard

- **Sessions are a stateless signed cookie** (HMAC-SHA256 over
  `s1.<expiry>.<csrf token>`): no session table and nothing to clean up, but no
  server-side revocation.
- **Login rate limit: per IP and global.** The global budget (50 attempts per
  minute) means rotating addresses cannot make password guessing unlimited. The
  cost: a distributed attacker can keep it full and block *new* logins; existing
  sessions keep working and a restart clears the limiter. The limiter runs before
  the CSRF check and argon2, so a locked-out client costs almost nothing, and it
  counts attempts, not failures, so parallel requests cannot slip past.
- **Askama templates and vendored htmx** (2.0.11, Zero-Clause BSD): no JS build
  step, works offline, and the Content-Security-Policy stays `default-src 'self'`.
  CSS and JavaScript are compiled into the binary (see
  [`assets/README.md`](../assets/README.md)).
- **Charts are server-side SVG** styled by CSS classes, so the CSP needs no
  relaxation. Every query is bounded (at most 120 000 ping points, 2 000 timeline
  events, 51 history rows per page), and lists use cursor pagination.
- **Pages work without JavaScript**: htmx requests get fragments, plain form
  posts redirect back.
- **"Retry now" is one button for the whole queue**, because the notifier retries
  in order; a single message cannot be retried alone without a second code path.

## Build, CI and releases

- **Edition 2024** on the stable toolchain. Dependencies are added only when the
  code that needs them lands.
- **Docker builds on `rust:<version>-alpine<version>`**, which is musl-native, so a
  static binary needs no cross-compilation tooling. The tag is pinned exactly, and
  `rust-toolchain.toml` is not copied into the build stage.
- **PR Docker builds package a prebuilt binary**: a separate job builds it with a
  fast profile on a warm cargo cache, and the Docker job only copies it in (the
  `package-prebuilt` target). `master`, and PRs that touch the Dockerfile or
  dependencies, run the full from-source release build.
- **`healthcheck` speaks raw HTTP/1.1** over a `TcpStream` to keep the binary
  small.
- **Releases are tag-driven** and publish to GHCR with the workflow's own
  `GITHUB_TOKEN`: the tested image is pushed as is (no second build), amd64 only.
  The compose example pins the minor tag (`:0.1`), so patch releases arrive with
  `docker compose pull` and a new minor version never by surprise.

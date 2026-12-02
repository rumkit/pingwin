[← Back to the README](../README.md)

# Design decisions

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
- **Retention also prunes events (extends SOW §4.7).** See
  [Retention](data.md#retention): events older than `retention_days` go except the
  latest state change per subject.
- **The database file is not compacted (deviates from SOW §4.7, "then compacts the
  database file").** redb reuses the pages a prune frees, so the file levels off at
  about `retention_days` + 1 day of data plus overhead. It never shrinks, which
  matters only after lowering `retention_days` or deleting a large target. redb can
  compact only with exclusive access to the database, so an earlier version set a
  flag after a big prune and compacted at the next `serve` start, with an attempt
  counter so a failing compaction could not cause a crash loop. For a single user
  with a handful of targets that restart dance was not worth its code, and it was
  removed.
- **Retention also prunes notifications that failed (deviates from SOW §4.7).**
  Notifications in `Failed`, `Discarded` or `NotUsed` states are deleted after
  `retention_days` like delivered ones; only notifications still waiting for
  delivery (some channel `Pending`) are kept.
- **Retention clock guard and "newest run per target stays".** A run is skipped when
  the clock is more than 7 days past the last run, or when enabled targets have no
  run from the last 2 days; and a target's newest run is never deleted. See
  [Retention](data.md#retention).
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
  The Notifications form offers it as "None (clear text; trusted LAN relay only)".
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
  success, last error, outage kind (`Unreachable` or `RateLimited` with the
  `retry_after`), retry attempt, next retry. One write per update; no schema
  change needed (it is JSON, not a redb row, so the kind is a serde enum rather
  than a `u8` code; a missing field reads as `Unreachable`).
- **While Telegram is marked unreachable, new alerts do not try it again until its
  retry is due** (deviation from "try Telegram first, always"): it would delay every
  alert by up to 20 s. The background task probes Telegram with backoff (1, 2, 4, ... capped at
  30 min); the first message that gets through carries the "restored" line.
- **Queued messages are delivered even if the email copy already arrived.** The
  queue exists to give the Telegram history; a queued message whose email was
  `pending` (both channels failed) is marked `not used` once Telegram delivers it.
  Email retries stop after 12 failures (status `failed`).
- **The backlog is flushed one message per queued alert** (simplified later). After
  an outage the "Telegram restored after ..." line goes on top of the first message
  that gets through; whoever sends first (flush, probe alert or heartbeat) carries
  it, computed before the send because a success clears the outage. Each queued
  alert follows as its own message with a `[delayed (originally <time>)]` marker,
  one per second, at most 5 per 15 s tick. An earlier version merged the backlog
  into as few 4000-character messages as possible; with one owner and a few alerts
  a day a backlog is short, so the merging and its bookkeeping were removed. The
  1 s pace keeps the flush under Telegram's per-chat rate limit, and the per-tick
  cap keeps the notifier lock short.
- **At-least-once delivery.** The alert is written to the queue before it is sent, so
  a crash can deliver one message twice (second time marked delayed), never lose it.
- **Queued Telegram messages expire after 7 days** (if tried at least once; messages
  dated in the future never expire, which tolerates a wall clock stepped backwards).
  Retry times are clamped to `now + current backoff` on every read, for the same reason.
- **A Telegram 429 is an ordinary outage, only worded differently** (simplified
  later). An earlier version treated it as a pause: it stored the end of the pause
  and held back every Telegram send (flush, probe, heartbeat, "retry now") until
  then, and the client waited out short pauses inline. With one owner and a few
  alerts a day a 429 is rare, so that machinery was removed: a 429 now fails over
  to email, is queued, writes a `ChannelDown` event and uses the normal backoff.
  The reason is kept in the channel health, so the email note, the event and the
  Notifications page say "Telegram Bot API is rate limiting the bot since ... (asked
  to retry after N s)" and the recovery line says "rate limit ended after ...".
- **Bounded work per tick.** One flush sends at most 5 Telegram messages and one email
  retry round at most 5 emails; the rest continues on the next 15 s tick. A new alert
  never flushes the backlog itself. So the notifier lock is held only for the channel
  timeouts (Telegram 2 x 10 s, SMTP 60 s), and the scheduler can hand alerts to the
  notifier through a channel and a consumer task without long stalls.
- **The proxy URL is stored encrypted** (`v1:`), always, whether or not it has
  credentials. Before the first deployment a plaintext value from earlier builds is
  not readable and must be entered again.
- **The heartbeat has no failover or queue** and is only sent over Telegram; a
  failed heartbeat is retried every 10 minutes the same day. If it is the first
  message after an outage it carries the "Telegram restored" line and then
  triggers the backlog flush.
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
- **Scheduler to notifier goes through an unbounded channel** (simplified later).
  The scheduler never blocks and never drops an alert because the channel is full.
  An earlier version used a bounded channel (1024 changes) and wrote an overflowing
  alert straight into the persistent queue (`Notifier::enqueue`) so it could not be
  lost. With one owner, a handful of targets and a few alerts a day the channel
  never comes near any limit (a change is a few hundred bytes, at most one per
  target and run), so the fallback path was removed. If the consumer task has ended,
  an alert is logged as an error and dropped; that only happens at shutdown.
- **State-change events carry structured fields** (subject, from, to, reason) next
  to the readable message; per-target event reads are a filtered scan.
- **`RunReport` is the seam to notifications.** The state machine's
  `NotifyOffline` / `NotifyRecovery` effects are not acted on by the scheduler.
  After each saved run it calls `NotificationSink::run_finished(RunReport)`
  (target id and name, start time, and every subject's `Transition`). `serve` plugs
  in `NotifySink` (see [How notifications are wired](notifications.md#how-notifications-are-wired)); the default `LogSink` only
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
- **Time**: wall-clock Unix ms (`Clock`) for everything stored, `tokio::time::Instant`
  for sleeping. Both are injected so tests run on paused virtual time.
- **`PINGWIN_SESSION_DAYS` is an addition to the spec's variable list**: the spec
  wants a configurable session lifetime (default 7 days) but lists no variable for
  it. It accepts 1 to 365.
- **Sessions are a stateless signed cookie**, not `tower-sessions`: HMAC-SHA256
  (`hmac` 0.13, `sha2` 0.11, constant-time check) over `s1.<expiry>.<csrf token>`.
  No session table, nothing to clean up, but no server-side revocation (see
  [Dashboard login](dashboard.md#dashboard-login-sessions-and-csrf)).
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
  addressable. Each events page is one store read: it starts strictly before the
  `(time, seq)` cursor and applies the target and type filters while it scans the
  time-keyed log, so pages are always full and any number of events in one
  millisecond pages correctly. A rare filter scans the whole log, which is fine at
  this scale.
- **Askama for templates** (`askama` 0.16, compile-time checked, no JS build
  step); htmx 2.0.11 is vendored rather than loaded from a CDN, so the dashboard
  works offline and the CSP can stay `default-src 'self'`.
- **One stylesheet, `assets/pingwin.css`.** The base and dashboard styles were two
  files loaded on every page anyway; one file means one request and one place to
  look. The dashboard part follows the base part, so the cascade is unchanged.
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
- **Notifications UI (milestone 7) goes slightly beyond or differs from the SOW.**
  The temporary `pingwin notify-config`, `notify-test`, `target ...` and `history`
  commands are removed: the dashboard does all of it (`reset-secrets`, `dump`,
  `probe` and `healthcheck` stay). The acceptance script now adds its targets through
  the dashboard with `curl`.
  - **"Retry now" is one button for the whole queue**, not one per message: the
    notifier retries in order and ignores the backoff clock, so a single message
    cannot be retried alone without a second code path. "Discard" is per message.
  - **The proxy URL is write-only like the other secrets**, because it may contain
    `user:password@`. A secret typed into a form that fails validation is not shown
    again; the field comes back empty and has to be typed once more.
  - **"Test failover" uses the values in the email form** (saved or not), like "Send
    test", and its result is the SMTP delivery result. What the email looks like is
    checked in the tests against a mock SMTP server; the dashboard shows only whether
    delivery worked.
  - **The email form offers `none` (no encryption)** next to implicit TLS and
    STARTTLS (see the TLS mode `none` entry above).
  - The Notifications page needs the notifier, which `serve` always provides. The
    test helpers of the notifier (`with_*` builders, `queue`) are compiled for tests
    only.

## Releases

The SOW does not specify releases; this extends it.

- **Registry: GHCR** (`ghcr.io/rumkit/pingwin`), pushed with the workflow's own
  `GITHUB_TOKEN`, no extra secrets. A package pushed from a workflow starts private
  even in a public repo, so the owner makes it public once by hand.
- **Tag-driven:** pushing `vX.Y.Z` runs `.github/workflows/release.yml`. It checks
  that the tag equals the `Cargo.toml` version and that the commit is on `master`,
  builds the image from source, smoke tests it, and pushes exactly that image
  (`docker push`, no second build). Image tags are `X.Y.Z`, `X.Y` and `latest`.
- **amd64 only**, matching the single x86_64 musl build.
- **Compose example pins the minor tag** (`:0.1`): patch releases arrive with
  `docker compose pull`, a new minor version never by surprise. `latest` is avoided.
- **The binary is attached to the GitHub Release** (`pingwin-x86_64-unknown-linux-musl`
  plus a `.sha256` file), taken out of the tested image, for use without Docker.
- **Dry run:** "Run workflow" on the Release workflow builds and smoke tests but
  pushes nothing and creates no release, so the workflow can be tested without a tag.
  The release build only reads the master build cache and never writes it.
- **`seed` migration freeze** starts with the first published release (v0.1.0).

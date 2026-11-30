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
5. Dashboard (read-only)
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

### Healthcheck

`pingwin healthcheck` sends `GET /health` to the local server (using
`PINGWIN_LISTEN`; `0.0.0.0` / `::` are replaced by loopback) and exits 0 on
HTTP 200, 1 otherwise. The Dockerfile uses it as `HEALTHCHECK`.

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

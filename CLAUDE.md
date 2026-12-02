# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is
pingwin: a small self-hosted reachability monitor for a handful of servers. ICMP ping plus optional SSH and HTTPS probes, a per-subject state machine (Online / Degraded / Offline), Telegram alerts with email (SMTP) failover, and a password-protected htmx dashboard. Ships as one static musl binary in a `FROM scratch` container. Single user, low check frequency, not mission critical. Recording *why* a probe failed (timeout, refused, reset during TLS handshake, ...) matters more than uptime numbers.

User docs are in `docs/`; the reasoning behind non-obvious choices is in `docs/design-decisions.md`.

## Hard rules
- No `unwrap()`/`expect()` outside tests and startup validation. `anyhow` at the edges (main, subcommands), `thiserror` for module errors.
- No dependencies that pull in OpenSSL or need a C library at runtime. TLS is rustls only, root CAs from `webpki-roots`.
- Secrets (dashboard password, session signing key, encryption key, bot token, SMTP password, proxy URL) are never logged and never rendered in HTML. Wrap them in the `Secret` newtype.
- Prefer small, readable modules over clever abstractions, and add short doc comments for non-obvious decisions (async, sockets, state machine, storage).
- Record notable design decisions and trade-offs in `docs/design-decisions.md`.

## Workflow
- Default branch is `master`. Work on a branch, open a PR, CI must be green.
- Before each commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## Building and testing
The app is Linux-only (unprivileged ICMP DGRAM sockets, musl build). On Windows, build and test in WSL, with a target dir on the Linux filesystem (building on `/mnt/c` is very slow). Needs `build-essential musl-tools pkg-config`. CI (`.github/workflows/ci.yml`) is the source of truth: fmt, clippy, test on ubuntu-latest (with `ping_group_range` opened), then a Docker build.

Release binary: `cargo build --release --target x86_64-unknown-linux-musl`. Docker builds on `rust:*-alpine` (musl-native).

## Architecture
Modules: `config`, `probe`, `state`, `scheduler`, `notify`, `store`, `web`.

- `state` is a pure, clock-injected state machine: no I/O, time passed in. Every transition is unit-tested.
- `store` is the only module that touches the database.

## Configuration and secrets
Goal: a minimal compose file needs only `PINGWIN_PASSWORD`. Everything else has a working default.

- `PINGWIN_PASSWORD` is plain text, hashed (argon2) in memory at startup. No hash in env, no `hash-password` subcommand.
- The session signing key is generated on first start and stored in the database.
- `PINGWIN_ALLOW_HTTP` (default `false`): `true` drops the cookie `Secure` flag for plain HTTP without a TLS proxy.
- Stored secrets are encrypted with a key from `PINGWIN_KEY_FILE` (default `<data_dir>/encryption.key`; the compose example uses a separate `/keys` volume so DB backups don't carry the key). Generated on first start only if the DB holds no encrypted secrets.
- If stored secrets don't decrypt with the key, **refuse to start** and name both fixes: restore the key file, or `pingwin reset-secrets`. That command deletes only the encrypted values, needs no valid key, and is a CLI command on purpose (an env flag would linger and fire again).

## Storage (redb)
Storage is **redb 5** with **redb-derive**, not SQLite: access patterns are simple (key ranges, no joins) and redb is pure Rust. Turso was rejected: it always compiles C and is still beta.

- Row and composite-key types are named structs with `#[derive(redb_derive::Key / Value)]`. No tuples, no serde, **no hand-written `Value` impls** (redb can't detect encoding changes in those).
- Table names carry a version: `targets_v1`. Keys start with `(target_id, time_ms)` so a target's history over a time range is one range read. Times are `i64` Unix milliseconds, UTC.
- Enums are stored as `u8` codes. Codes are **append-only**: never renumber or reuse them. Unknown codes decode to `Unknown(u8)`.
- RTT is `u16` whole milliseconds, **rounded up** (so 0 never appears); a lost reply is `None`.
- redb is blocking: call it via `tokio::task::spawn_blocking` from async code.

### Migrations
- **Pre-deployment exception:** until the first published release (v0.1.0) the `seed` migration may be edited freely, because no database exists yet that could break. From that release on, the rule below applies strictly, `seed` included.
- `static MIGRATIONS: &[fn(&WriteTransaction) -> Result<(), StoreError>]`. Entries are named by what they do (`seed`, `add_https_strict`), not numbered.
- `meta.schema_version` = **number of applied migrations**. A fresh DB is 0; the latest is `MIGRATIONS.len()`. Startup runs `MIGRATIONS[current..]` and the version update in **one write transaction**.
- Up-only and **append-only** (from the first published release, v0.1.0, on): a deployed entry is never edited, replaced, reordered or removed, including `seed`. A schema change appends a new entry. A changed table gets a new name (`targets_v2`): copy and convert rows, then delete the old table. Old row structs stay in `store::schema`.
- Before running pending migrations, copy the file to `pingwin.redb.bak-v<current>`. Refuse to start if the stored version is greater than `MIGRATIONS.len()`.
- Every migration gets a test that builds the previous state and checks the converted rows.

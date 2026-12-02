# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this is
pingwin: a small self-hosted reachability monitor for a handful of servers. ICMP ping plus optional SSH and HTTPS probes, a per-subject state machine (Online / Degraded / Offline), Telegram alerts with email (SMTP) failover, and a password-protected htmx dashboard. Ships as one static musl binary in a `FROM scratch` container. Single user, low check frequency, not mission critical. Recording *why* a probe failed (timeout, refused, reset during TLS handshake, ...) matters more than uptime numbers.

The full spec is in `SOW.md` at the repo root. It is **local only** (gitignored), so it may be missing in a fresh clone; if so, ask the owner.

## Hard rules
- **Never name the country where the monitor runs**, or any country as its location, in committed files, commit messages, PR titles/descriptions or GitHub metadata. `SOW.md` names it; don't copy that. Describe it neutrally: "unreachable from the monitor's vantage point" vs "down". Check the staged diff for this before committing.
- Never commit `SOW.md`.
- No `Claude-Session:` links in commits or PRs.
- No `unwrap()`/`expect()` outside tests and startup validation. `anyhow` at the edges (main, subcommands), `thiserror` for module errors.
- No dependencies that pull in OpenSSL or need a C library at runtime. TLS is rustls only, root CAs from `webpki-roots`.
- Secrets (dashboard password, session signing key, encryption key, bot token, SMTP password, proxy URL) are never logged and never rendered in HTML. Wrap them in the `Secret` newtype.
- The owner is learning Rust and reads the code: prefer small, readable modules over clever abstractions, and add short doc comments for non-obvious decisions (async, sockets, state machine, storage).
- Record any deviation from `SOW.md` in `docs/design-decisions.md` (and update `SOW.md` locally).

## Workflow
- Default branch is `master`. Work milestone by milestone (SOW §7): branch `mN-<short-name>`, open a PR, CI must be green, then **stop for review**. Don't start the next milestone without the owner's go-ahead.
- Before each commit: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Agent commits on milestone branches are **unsigned** (the owner's GPG key needs an interactive passphrase): commit with `git -c commit.gpgsign=false commit ...`. Don't change git config. The owner squash-merges PRs on GitHub, so `master` only gets GitHub-signed squash commits.
- At the end of a milestone, give a short summary: what was done, decisions made, anything left open.

## Building and testing
The app is Linux-only (unprivileged ICMP DGRAM sockets, musl build). The dev machine is Windows; Linux builds run in WSL Ubuntu:

```sh
wsl -d Ubuntu -- bash -lc 'cd /mnt/c/Git/pingwin && CARGO_TARGET_DIR=~/.cache/pingwin-target cargo test'
```

Use a target dir on the Linux filesystem; building on `/mnt/c` is very slow. WSL needs `build-essential musl-tools pkg-config` (requires the owner's sudo). Code that isn't Linux-specific can also be checked with native Windows cargo. CI (`.github/workflows/ci.yml`) is the source of truth: fmt, clippy, test on ubuntu-latest (with `ping_group_range` opened), then a Docker build.

Release binary: `cargo build --release --target x86_64-unknown-linux-musl`. Docker builds on `rust:*-alpine` (musl-native).

## Architecture
Modules (SOW §6): `config`, `probe`, `state`, `scheduler`, `notify`, `store`, `web`.

- `state` is a pure, clock-injected state machine: no I/O, time passed in. It is unit-tested against every row of SOW §4.3.
- `store` is the only module that touches the database.

## Configuration and secrets
Goal: a minimal compose file needs only `PINGWIN_PASSWORD`. Everything else has a working default.

- `PINGWIN_PASSWORD` is plain text, hashed (argon2) in memory at startup. No hash in env, no `hash-password` subcommand.
- The session signing key is generated on first start and stored in the database.
- `PINGWIN_ALLOW_HTTP` (default `false`): `true` drops the cookie `Secure` flag for plain HTTP without a TLS proxy.
- Stored secrets are encrypted with a key from `PINGWIN_KEY_FILE` (default `<data_dir>/encryption.key`; the compose example uses a separate `/keys` volume so DB backups don't carry the key). Generated on first start only if the DB holds no encrypted secrets.
- If stored secrets don't decrypt with the key, **refuse to start** and name both fixes: restore the key file, or `pingwin reset-secrets`. That command deletes only the encrypted values, needs no valid key, and is a CLI command on purpose (an env flag would linger and fire again).

## Storage (redb)
Storage is **redb 5** with **redb-derive**. The original SOW said SQLite; it was replaced by redb because access patterns are simple (key ranges, no joins). Turso was rejected: it always compiles C and is still beta.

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

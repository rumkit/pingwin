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

1. Skeleton: config, logging, SQLite migrations, helper subcommands
2. Probes: ping, SSH, HTTPS with failure classification
3. State machine and scheduler
4. Notifications: Telegram, SMTP, failover, persistent queue
5. Dashboard (read-only)
6. Dashboard (write): targets, settings, check now, CSV export
7. Notifications UI
8. Packaging: Dockerfile, compose example, docs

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

- **Edition 2024** on the current stable toolchain.
- **Dependencies are added per milestone**, only when the code that needs them
  lands, to keep the build and the image small.
- **Docker build uses `rust:alpine`**: Alpine is musl-native, so a static binary
  needs no cross-compilation tooling.

[← Back to the README](../README.md)

# Development

## Building and checks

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

Releases are tag-driven: see [Releasing](releasing.md).

## Acceptance

[`scripts/acceptance.sh`](../scripts/acceptance.sh) (bash with GNU date: Linux, WSL or git bash, with Docker) builds
the image and checks the deliverables:

1. `probe` gets ping replies with only the sysctl, as non-root, with
   `--cap-drop ALL`, a read-only root and `no-new-privileges` (no `cap_add`).
2. Without the sysctl the same command fails with the `ping_group_range` message.
3. The image is under 30 MB.
4. `serve` turns healthy, three targets are added through the dashboard (log in, then
   POST the add-target form with the CSRF token), uses under 50 MB after about two
   minutes idle, and `docker stop` takes under 2 seconds.

The script also asserts the image runs as `10001:10001`. It covers the
image-level items of SOW §8 only. Still manual or pending: the Degraded/Offline to Telegram flow, the email failover, and the "Send test"
errors against real providers (the tests cover them with mock servers).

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

## Roadmap

1. Skeleton: config, logging, redb store with migrations, helper subcommands
2. Probes: ping, SSH, HTTPS with failure classification
3. State machine and scheduler
4. Notifications: Telegram, SMTP, failover, persistent queue
5. Dashboard (read-only): login and layout, overview, target detail, events
6. Dashboard (write): targets, settings, check now, CSV export
7. Notifications UI
8. Packaging: Dockerfile, compose example, acceptance checks, docs

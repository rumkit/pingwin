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

Releases are tag-driven: see [Releasing](#releasing) below.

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

The script also asserts the image runs as `10001:10001`. It covers
image-level checks only. Still manual or pending: the Degraded/Offline to Telegram flow, the email failover, and the "Send test"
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

## Releasing

A release is a signed tag `vX.Y.Z`. Pushing it runs the Release workflow
(`.github/workflows/release.yml`), which publishes the image to
`ghcr.io/rumkit/pingwin` (tags `X.Y.Z`, `X.Y`, `latest`; amd64 only) and creates a
GitHub Release with the static binary and its `.sha256` attached.

1. Bump `version` in `Cargo.toml` in a PR and merge it.
2. Tag the merge commit on `master` and push the tag:
   ```sh
   git tag -s vX.Y.Z -m vX.Y.Z
   git push origin vX.Y.Z
   ```
   The workflow refuses a tag that does not match the `Cargo.toml` version, a
   commit that is not on `master`, a pre-release tag (with a `-`) and a tag that
   already has a GitHub release.
3. Watch the Release workflow in the Actions tab, then check the Release page.

Release in version order: `latest` follows the most recent tag push. To redo a
failed release, delete the GitHub release, the tag and any pushed image versions,
then tag again; once the image is public, prefer the next patch version instead.

A package pushed from a workflow starts **private**: after the first release, make
it public once in the package settings on GitHub (this cannot be undone).

**Dry run:** Actions, Release, Run workflow builds and smoke tests the image but
pushes nothing and creates no release.

From the first published release on, migrations are frozen: schema changes append
new ones (see `CLAUDE.md`).

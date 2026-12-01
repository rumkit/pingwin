# syntax=docker/dockerfile:1
# Stages: build (from source) -> data (/data dir) -> runtime-base (shared layout)
# -> package-prebuilt (CI, PRs) and the final from-source image. The LAST stage is the default target, so a plain
# `docker build .` always builds the full image from source.

# --- Build stage: Alpine uses musl natively, so the binary is fully static.
# Pinned to an exact Rust + Alpine version for reproducible builds.
FROM rust:1.100.0-alpine3.24 AS build
RUN apk add --no-cache musl-dev
# Release profile knobs. Defaults are the full release settings, so a plain
# `docker build .` gives the real release binary. CI does NOT pass these any more
# (PRs use the package-prebuilt target instead); they are kept only as manual knobs,
# e.g. `--build-arg CARGO_PROFILE_RELEASE_LTO=off` for a quicker local build.
# Cargo reads these env vars over Cargo.toml.
ARG CARGO_PROFILE_RELEASE_LTO=true
ARG CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
ENV CARGO_PROFILE_RELEASE_LTO=$CARGO_PROFILE_RELEASE_LTO \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$CARGO_PROFILE_RELEASE_CODEGEN_UNITS
WORKDIR /src
# rust-toolchain.toml is deliberately not copied: it says `stable`, which would make
# rustup download whatever stable is current and defeat the pinned image above.
COPY Cargo.toml Cargo.lock ./
# Build dependencies against a dummy main first so this layer is cached and only
# changes when Cargo.toml / Cargo.lock change.
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && rm -rf src
COPY src ./src
# Askama templates and the embedded assets are read at compile time.
COPY templates ./templates
COPY assets ./assets
# touch: make sure cargo rebuilds our crate instead of reusing the dummy binary.
RUN touch src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/pingwin /pingwin

# --- Data directory stage. scratch has no mkdir/chown, so prepare /data and /keys here
# and copy them with COPY --chown. A new named volume mounted on /data (database) or
# /keys (encryption key file) copies this ownership; otherwise Docker would create
# it as root and the non-root user could not write there.
FROM alpine:3.24 AS data
RUN mkdir /data /keys && chown 10001:10001 /data /keys

# --- Shared final layout: labels, data dir, user, port, volume, healthcheck and
# entrypoint. Both image targets build on this, so they cannot drift apart.
FROM scratch AS runtime-base
LABEL org.opencontainers.image.title="pingwin"       org.opencontainers.image.description="Self-hosted reachability monitor: ICMP, SSH and HTTPS probes, Telegram and email alerts, htmx dashboard"       org.opencontainers.image.source="https://github.com/rumkit/pingwin"
COPY --from=data --chown=10001:10001 /data /data
COPY --from=data --chown=10001:10001 /keys /keys
USER 10001:10001
EXPOSE 8080
VOLUME /data
# scratch has no shell or curl, so the binary checks itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/pingwin", "healthcheck"]
ENTRYPOINT ["/pingwin"]

# --- CI target for pull requests: same layout, but the binary is built outside
# Docker (cargo cache in the CI musl job) and passed in through the build context
# as prebuilt/pingwin. Use: docker build --target package-prebuilt .
FROM runtime-base AS package-prebuilt
COPY prebuilt/pingwin /pingwin

# --- Final stage (default target, must stay LAST): the full from-source image.
FROM runtime-base
COPY --from=build /pingwin /pingwin

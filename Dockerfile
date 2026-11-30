# syntax=docker/dockerfile:1
# Stages: build (from source) -> data (/data dir) -> package-prebuilt (CI, PRs only)
# and the final from-source image. The LAST stage is the default target, so a plain
# `docker build .` always builds the full image from source.

# --- Build stage: Alpine uses musl natively, so the binary is fully static.
# Pinned to an exact Rust + Alpine version for reproducible builds.
FROM rust:1.100.0-alpine3.24 AS build
RUN apk add --no-cache musl-dev
# Release profile knobs. Defaults are the full release settings, so a plain
# `docker build .` gives the real release binary. CI overrides them on pull
# requests for a faster build. Cargo reads these env vars over Cargo.toml.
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

# --- Data directory stage. scratch has no mkdir/chown, so prepare /data here and
# copy it with COPY --chown. A new named volume mounted on /data copies this
# ownership; otherwise Docker would create it as root and the non-root user
# could not write the database.
FROM alpine:3.24 AS data
RUN mkdir /data && chown 10001:10001 /data

# --- CI-only target for pull requests: same final layout, but the binary is
# built outside Docker (cargo cache in the CI check job) and passed in through the
# build context as prebuilt/pingwin. Use: docker build --target package-prebuilt .
FROM scratch AS package-prebuilt
LABEL org.opencontainers.image.title="pingwin" \
      org.opencontainers.image.description="Self-hosted reachability monitor: ICMP, SSH and HTTPS probes, Telegram and email alerts, htmx dashboard" \
      org.opencontainers.image.source="https://github.com/rumkit/pingwin"
COPY prebuilt/pingwin /pingwin
COPY --from=data --chown=10001:10001 /data /data
USER 10001:10001
EXPOSE 8080
VOLUME /data
# scratch has no shell or curl, so the binary checks itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/pingwin", "healthcheck"]
ENTRYPOINT ["/pingwin"]

# --- Final stage (default target): nothing but the binary and the empty data directory.
FROM scratch
LABEL org.opencontainers.image.title="pingwin" \
      org.opencontainers.image.description="Self-hosted reachability monitor: ICMP, SSH and HTTPS probes, Telegram and email alerts, htmx dashboard" \
      org.opencontainers.image.source="https://github.com/rumkit/pingwin"
COPY --from=build /pingwin /pingwin
COPY --from=data --chown=10001:10001 /data /data
USER 10001:10001
EXPOSE 8080
VOLUME /data
# scratch has no shell or curl, so the binary checks itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/pingwin", "healthcheck"]
ENTRYPOINT ["/pingwin"]

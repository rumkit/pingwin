# syntax=docker/dockerfile:1
# Placeholder image; finalized in the packaging milestone.

# --- Build stage: Alpine uses musl natively, so the binary is fully static.
# Pinned to an exact Rust + Alpine version for reproducible builds.
FROM rust:1.100.0-alpine3.24 AS build
RUN apk add --no-cache musl-dev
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
# touch: make sure cargo rebuilds our crate instead of reusing the dummy binary.
RUN touch src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/pingwin /pingwin

# --- Final stage: nothing but the binary.
FROM scratch
COPY --from=build /pingwin /pingwin
USER 10001:10001
EXPOSE 8080
VOLUME /data
# scratch has no shell or curl, so the binary checks itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/pingwin", "healthcheck"]
ENTRYPOINT ["/pingwin"]

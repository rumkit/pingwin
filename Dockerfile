# syntax=docker/dockerfile:1
# Placeholder image; finalized in the packaging milestone.

# --- Build stage: Alpine uses musl natively, so the binary is fully static.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
# Build dependencies against a dummy main first so this layer is cached.
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && rm -rf src
COPY src ./src
RUN touch src/main.rs \
    && cargo build --release --target x86_64-unknown-linux-musl \
    && cp target/x86_64-unknown-linux-musl/release/pingwin /pingwin

# --- Final stage: nothing but the binary.
FROM scratch
COPY --from=build /pingwin /pingwin
USER 10001:10001
EXPOSE 8080
VOLUME /data
ENTRYPOINT ["/pingwin"]

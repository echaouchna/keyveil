# syntax=docker/dockerfile:1

# --- Stage 1: Build a static pure-Rust binary (zero OpenSSL, zero glibc runtime) ---
FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

# Cache dependency compilation
COPY Cargo.toml ./
RUN mkdir -p src/ui && \
    echo "fn main() {}" > src/main.rs && \
    echo "" > src/lib.rs && \
    echo "" > src/ui/index.html && \
    cargo build --release --locked || cargo build --release && \
    rm -rf src

# Build Keyveil
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release

# --- Stage 2: Minimal scratch runtime (~10 MB, zero shell, zero OS CVEs) ---
FROM scratch
COPY --from=builder /src/target/release/keyveil /keyveil

# Non-root UID (standard distroless nonroot)
USER 65532:65532

ENV KEYVEIL_CONFIG=/etc/keyveil/keyveil.yaml
EXPOSE 8080

ENTRYPOINT ["/keyveil"]
CMD ["serve"]

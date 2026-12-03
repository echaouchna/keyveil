# syntax=docker/dockerfile:1

# --- Stage 1: Build a static pure-Rust binary (zero OpenSSL, zero glibc runtime) ---
ARG RUST_IMAGE=rust:1-alpine
FROM ${RUST_IMAGE} AS builder
ARG FEATURES=""
ARG KEYVEIL_GIT_SHA=unknown
ENV KEYVEIL_GIT_SHA=${KEYVEIL_GIT_SHA}
RUN apk add --no-cache musl-dev
WORKDIR /src

# Cache dependency compilation
COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir -p src/ui && \
    echo "fn main() {}" > src/main.rs && \
    echo "" > src/lib.rs && \
    echo "" > src/ui/index.html && \
    echo "" > src/ui/admin.html && \
    if [ -n "$FEATURES" ]; then cargo build --locked --release --features "$FEATURES"; else cargo build --locked --release; fi && \
    rm -rf src

# Build Keyveil
COPY src ./src
RUN touch src/main.rs src/lib.rs && \
    if [ -n "$FEATURES" ]; then cargo build --locked --release --features "$FEATURES"; else cargo build --locked --release; fi

# --- Stage 2: Minimal scratch runtime (~10 MB, zero shell, minimal OS surface) ---
FROM scratch
ARG KEYVEIL_GIT_SHA=unknown
LABEL org.opencontainers.image.revision="${KEYVEIL_GIT_SHA}"
COPY --from=builder /src/target/release/keyveil /keyveil

# Non-root UID (standard distroless nonroot)
USER 65532:65532

ENV KEYVEIL_CONFIG=/etc/keyveil/keyveil.yaml
EXPOSE 8080

ENTRYPOINT ["/keyveil"]
CMD ["serve"]

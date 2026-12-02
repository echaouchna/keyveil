# Contributing to Keyveil

Thank you for contributing to Keyveil!

## Philosophy

Keyveil has **one purpose**: hide real secrets behind virtual keys and cloud service accounts,
with near-zero runtime dependencies, rock-solid security, and effortless configuration.

Before adding a feature, ask:
1. Does it keep the runtime dependency-free (no external DB, no OpenSSL, works in `FROM scratch`)?
2. Does it preserve every security invariant in [docs/security.md](docs/security.md)?
3. Is it covered by automated unit and/or integration tests?

## Development Workflow

```bash
# Run all unit & end-to-end integration tests
cargo test

# Lint strictly
cargo clippy --all-targets -- -D warnings

# Format code
cargo fmt --all

# Regenerate JSON Schema whenever src/config.rs changes
cargo run -- schema --out schema/keyveil.schema.json
```

CI checks that `schema/keyveil.schema.json` matches `src/config.rs` byte-for-byte.

## Adding a Secret Provider

Implement `SecretProvider` in `src/secrets/`, register its scheme in `SecretStore::from_config`,
add URI validation in `src/config.rs`, and add an end-to-end integration test in `tests/integration_proxy.rs`.

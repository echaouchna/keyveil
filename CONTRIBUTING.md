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

### Custom providers when embedding Keyveil as a library

Applications that embed Keyveil (for example a desktop app reading secrets from the OS keychain)
can add a provider without forking: implement `SecretProvider` and pass it to
`AppState::with_secret_providers(config, admin, vec![provider])`. The rules are:

- The scheme must match `[a-z][a-z0-9-]{0,31}` and must not be a built-in scheme
  (`gcp`, `pg`, `env`, `file`, `static`), so a custom provider can never intercept them.
- Configs are checked with `Config::validate_with_secret_schemes`, which accepts only the
  registered custom schemes. The `keyveil` CLI registers none, so its behaviour is unchanged.
- Providers are kept across `AppState::reload`.

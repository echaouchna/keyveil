# Keyveil

**Hide the real secrets. Grant virtual access to anything.**

Keyveil is a single-purpose, secret-blind HTTP reverse proxy written in pure Rust. Callers authenticate with scoped **virtual keys** or native **GCP Service Account OIDC tokens** — Keyveil magically resolves their target backend, fetches the real secret from **Google Cloud Secret Manager** (or `env://` / `file://`) into zeroized RAM, enforces method/path policy and rate limits, strips caller credentials, and injects the real credential upstream.

No database. No Redis. No OpenSSL. One ~10 MB static binary that runs anywhere: laptop, Docker `FROM scratch`, Google Cloud Run, or Kubernetes.

---

## Why Keyveil?

- **Protect AI agents & sandboxes:** Hand an agent a scoped virtual key (or rely on its Cloud Run / Vertex AI Service Account) instead of a real OpenAI, GitLab, Microsoft Graph, or Salesforce credential. Even if prompt-injected, the agent can never exfiltrate the real secret.
- **Least privilege on top of coarse API keys:** Restrict callers to specific HTTP methods (`GET` only) and path globs (`/v1/models`, `/api/v4/projects/**`) with deny-wins rules and traversal protection.
- **Per-user secret isolation:** Two callers hitting the same upstream URL automatically receive different real secrets from Secret Manager.
- **Zero-downtime secret rotation:** Rotate a secret once in Secret Manager; on upstream `401`, Keyveil invalidates the stale cache entry and transparently retries with the new version.
- **Works with any HTTP/REST/OAuth2 backend:** Supports `bearer`, custom `header`, `basic`, `query`, and **`oauth2_client_credentials`** (Microsoft Graph, SharePoint, Salesforce, SAP OData, ServiceNow, Okta) out of the box.

---

## Architecture

```
Caller (never holds real secrets)
  │  Authorization: Bearer kvk_...  (or GCP SA OIDC JWT)
  ▼
┌──────────────────────────────────────────────────────────┐
│                        Keyveil                           │
│  1. Path sanitization (blocks .., %2e, %00, \)           │
│  2. Constant-time virtual key OR RS256 Google OIDC JWKS  │
│  3. Per-caller token-bucket rate limiter                 │
│  4. Magic backend + per-caller secret & policy lookup    │
│  5. Zeroized single-flight Secret Cache (GCP SM/env/file)│
│  6. Optional OAuth2 client_credentials token exchange    │
│  7. Strip caller creds + cookies + hop-by-hop headers    │
│  8. Inject real credential · stream 2xx · scrub 4xx/5xx  │
└──────────────────────────────────────────────────────────┘
  │  Authorization: Bearer <real-secret> (pure-Rust rustls)
  ▼
Allowlisted Upstream (OpenAI · MS Graph · Salesforce · SAP · GitLab · Internal APIs)
```

---

## 60-Second Quickstart

### Option A — Zero-Config with Passkey Admin UI (30 seconds)

Every config field is optional, and the Home Page UI, Admin UI, and persistence are all **strictly opt-in**:

```bash
# Start with zero config file, opt-in UI + Passkey Admin + atomic local file store (no DB!)
keyveil serve --ui --admin --admin-file ./keyveil-state.json
```

Keyveil prints a one-time Passkey setup link to stdout. Open it, tap **Touch ID / Face ID / YubiKey**, add your first backend & virtual key in the browser, and export `keyveil.yaml` anytime.

### Option B — GitOps / Declarative YAML (Zero UI, Zero DB)

```bash
# 1. Build compact release binary (~4.5 MB, pure Rust)
cargo build --release

# 2. Scaffold starter config + virtual key (only SHA-256 hash written to YAML)
./target/release/keyveil init -o keyveil.yaml

# 3. Validate config & secret provider connectivity
DEMO_UPSTREAM_TOKEN="real-secret-never-shown-to-caller" \
  ./target/release/keyveil check -c keyveil.yaml --test-secrets

# 4. Run
DEMO_UPSTREAM_TOKEN="real-secret-never-shown-to-caller" \
  ./target/release/keyveil serve -c keyveil.yaml
```

```bash
# Pure Magic routing: caller only sends the virtual key (no URL prefix needed!)
curl -H "Authorization: Bearer kvk_..." http://localhost:8080/headers
```

---

## Key Features

| Category | Capabilities |
| --- | --- |
| **Caller Auth** | Virtual keys (`kvk_...`, constant-time SHA-256) · GCP Service Account OIDC JWT (`RS256` JWKS verification, `X-Serverless-Authorization` support) · Instant soft-disable (`enabled: false`) & UTC expiry (`expires_at`) |
| **Magic Routing** | Pure Magic 1-to-1 (zero URL changes) · Subdomain/Host · Custom `path_prefix` · `/s/<service>` · `X-Keyveil-Service` · `default_service` |
| **Secret Providers** | `gcp://` (pure-Rust GCP Secret Manager REST v1: Cloud Run Metadata Server, SA JSON key, gcloud ADC) · `env://` · `file://` · `static://` (dev) |
| **Injection Modes** | `bearer` · `header` (with prefix) · `basic` · `query` · `oauth2_client_credentials` (`body` or `basic` client auth, cached access token) |
| **Security** | `zeroize` RAM wiping · Anti-SSRF allowlist · Path traversal & double-encoding rejection · No auto-redirect following · Error-body secret scrubbing · Method + allow/deny path globs · Request size caps · Per-caller rate limits |
| **Operations** | Opt-in Home Page UI (`/_keyveil`) · Opt-in Passkey Admin UI (`/_keyveil/admin`, pure-Rust WebAuthn ES256/RS256) · Opt-in write-only secret rotation · Opt-in persistence (`memory`, `file`, `gcp_secret_manager`, or `--features db` embedded `redb`) · Draft-07 JSON Schema · Prometheus metrics · `SIGHUP` reload · Graceful `SIGTERM` drain |

---

## CLI Reference

```bash
keyveil init   [-o keyveil.yaml] [--force]                    # Scaffold config + fresh virtual key
keyveil keygen [--prefix kvk] [--name alice] [--json]         # Generate virtual key + SHA-256 hash
keyveil check  [-c keyveil.yaml] [--test-secrets]             # Validate config & test secret access
keyveil schema [--out schema/keyveil.schema.json]             # Export JSON Schema for IDEs & CI
keyveil export [-c keyveil.yaml]                              # Print clean schema-annotated YAML
keyveil serve  [-c keyveil.yaml] [--ui] [--admin] [--admin-file state.json] [--allow-secret-writes]
```

---

## Documentation

- **[Configuration Reference](docs/configuration.md)** — Full YAML guide, routing precedence, per-caller overrides, IDE JSON Schema setup.
- **[Backend Integration Recipes](docs/backends.md)** — Microsoft Graph, SharePoint, Salesforce, SAP OData, Oracle ORDS, OpenAI, Anthropic, GitLab, and notes on raw database protocols.
- **[Security Architecture](docs/security.md)** — Threat model, defense-in-depth invariants, production hardening checklist.
- **[Deployment Guide](docs/deployment.md)** — Local, Docker (`FROM scratch`), Google Cloud Run, Kubernetes / GKE, `SIGHUP` zero-downtime reload.

---

## License

[MIT](LICENSE)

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

### 1. Build (or use Docker)

```bash
cargo build --release
# Binary: ./target/release/keyveil
```

### 2. Scaffold a starter config + virtual key

```bash
keyveil init -o keyveil.yaml
```

`keyveil init` writes `keyveil.yaml` containing **only the SHA-256 hash** of your new virtual key and prints the plaintext key once for your caller.

### 3. Validate & run

```bash
DEMO_UPSTREAM_TOKEN="real-secret-never-shown-to-caller" \
  keyveil check -c keyveil.yaml --test-secrets

DEMO_UPSTREAM_TOKEN="real-secret-never-shown-to-caller" \
  keyveil serve -c keyveil.yaml
```

### 4. Call through Keyveil & open the Home Page

```bash
# Pure Magic routing: caller only sends the virtual key (no URL prefix needed!)
curl -H "Authorization: Bearer kvk_..." http://localhost:8080/headers

# Open the built-in Home Page & live telemetry console in your browser:
open http://localhost:8080/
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
| **Operations** | Embedded Home Page UI (`/_keyveil`) · Draft-07 JSON Schema (`/_keyveil/schema.json`) · Prometheus metrics (`/_keyveil/metrics`) · `/_keyveil/healthz` & `/_keyveil/readyz` · Structured JSON audit logs · `SIGHUP` hot reload · Graceful `SIGTERM` drain |

---

## CLI Reference

```bash
keyveil init   [-o keyveil.yaml] [--force]          # Scaffold config + fresh virtual key
keyveil keygen [--prefix kvk] [--name alice] [--json] # Generate virtual key + SHA-256 hash
keyveil check  [-c keyveil.yaml] [--test-secrets]   # Validate config & test secret access
keyveil schema [--out schema/keyveil.schema.json]   # Export JSON Schema for IDEs & CI
keyveil serve  [-c keyveil.yaml] [--listen 0.0.0.0:8080] # Run server (respects PORT env)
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

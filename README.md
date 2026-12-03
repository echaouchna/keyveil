<div align="center">

# Keyveil

**Hide the real secrets. Grant virtual access to anything.**

[![CI](https://github.com/echaouchna/keyveil/actions/workflows/ci.yml/badge.svg)](https://github.com/echaouchna/keyveil/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust%20%7C%20rustls-orange.svg)](Cargo.toml)
[![Runtime](https://img.shields.io/badge/Runtime-~4.7%20MB%20%7C%20Zero%20DB-emerald.svg)](Dockerfile)

A single-purpose, secret-blind HTTP reverse proxy written in pure Rust.<br>
Callers authenticate with scoped **virtual keys** or native **GCP Service Account OIDC tokens** — Keyveil magically resolves their backend, fetches the real secret from **Secret Manager** into zeroized RAM, enforces method/path policy, strips caller credentials, and injects the real secret upstream.

[Quickstart](#60-second-quickstart) · [Architecture](#architecture) · [Supported Backends](docs/backends.md) · [Configuration](docs/configuration.md) · [Security](docs/security.md) · [Deploy Anywhere](docs/deployment.md)

</div>

---

## Why Keyveil?

- **Protect AI agents & gateways (e.g. LiteLLM <-> Gemini):** Hand an agent or gateway a scoped virtual key (or its Cloud Run / Vertex AI Service Account) instead of a real Gemini, OpenAI, GitLab, Microsoft Graph, or Salesforce key. Callers never possess the underlying upstream secret, reducing credential blast radius to the caller's allowed methods, paths, and TTL.
- **Least privilege on coarse API keys:** Enforce HTTP method allowlists (`GET` only), `*`/`**` path globs, deny-wins rules, traversal rejection, expiry timestamps, and per-caller HTTP request-rate limits (`RPM`/`burst` — pair with LiteLLM/provider quotas for LLM token & spend budgets).
- **Per-user secret isolation:** Two callers hitting the same upstream URL automatically receive different real secrets from Secret Manager.
- **Zero-downtime secret rotation:** Rotate a secret once in Secret Manager; on upstream `401`, Keyveil invalidates the stale cache entry and transparently retries with the new version.
- **Zero-dependency runtime:** No Postgres, no Redis, no OpenSSL — one ~4.7 MB static binary running in `FROM scratch` on a laptop, Docker, Google Cloud Run, or Kubernetes. UI, Passkey Admin, persistence, and secret writes are all **strictly opt-in**.

---

## Architecture

### Request & Secret-Injection Pipeline

```mermaid
flowchart LR
    subgraph Callers["Untrusted Callers · Zero Real Secrets"]
        C1(["AI Agent / CLI<br/>Virtual Key kvk_..."]):::caller
        C2(["Cloud Run / GKE<br/>GCP SA OIDC JWT"]):::caller
    end

    subgraph Keyveil["Keyveil · ~4.7 MB Pure-Rust Binary"]
        direction TB
        S1["1. Path Guard<br/>Blocks .., %2e, %00, \\"]:::guard
        S2{"2. Stateless Auth<br/>Constant-Time SHA-256<br/>or RS256 Google JWKS"}:::auth
        S3["3. Magic Router & Policy<br/>Methods · Path Globs · Rate Limit"]:::core
        S4["4. Strip & Inject<br/>Drop Caller Key & Cookies<br/>Zero-Copy Stream · Scrub 4xx/5xx"]:::core
        S1 --> S2 --> S3 --> S4
    end

    subgraph Secrets["Zeroized Single-Flight Cache"]
        SM[("GCP Secret Manager<br/>pg:// · env:// · file://")]:::secret
        OA["OAuth2 Token Exchange<br/>client_credentials"]:::oauth
        SM --> OA
    end

    subgraph Upstreams["Allowlisted Upstreams · rustls"]
        U1["OpenAI / Anthropic"]:::upstream
        U2["MS Graph / SharePoint"]:::upstream
        U3["Salesforce / SAP OData"]:::upstream
        U4["GitLab / Oracle ORDS"]:::upstream
    end

    C1 --> S1
    C2 --> S1
    S3 -. "fetch / cache" .-> SM
    OA -. "short-lived Bearer" .-> S4
    SM -. "Bearer / Header / Basic / Query" .-> S4
    S4 --> U1
    S4 --> U2
    S4 --> U3
    S4 --> U4

    classDef caller fill:#d97706,stroke:#fbbf24,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef guard fill:#be123c,stroke:#fb7185,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef auth fill:#4f46e5,stroke:#818cf8,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef core fill:#0284c7,stroke:#38bdf8,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef secret fill:#7c3aed,stroke:#c4b5fd,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef oauth fill:#9333ea,stroke:#d8b4fe,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef upstream fill:#059669,stroke:#34d399,stroke-width:2px,color:#ffffff,font-weight:bold

    style Callers fill:#f59e0b,fill-opacity:0.12,stroke:#f59e0b,stroke-width:2px
    style Keyveil fill:#38bdf8,fill-opacity:0.12,stroke:#38bdf8,stroke-width:2px
    style Secrets fill:#a78bfa,fill-opacity:0.12,stroke:#a78bfa,stroke-width:2px
    style Upstreams fill:#10b981,fill-opacity:0.12,stroke:#10b981,stroke-width:2px
```

### Pure Magic Routing & Per-Caller Secret Isolation

When a caller is bound to a single service, they need **zero URL changes** — they simply point their existing SDK at Keyveil with their virtual key. Two callers hitting the exact same endpoint receive completely isolated upstream secrets and policies:

```mermaid
flowchart LR
    A(["Alice<br/>Bearer kvk_alice..."]):::alice -->|POST /v1/chat/completions| K{"Keyveil<br/>Caller -> Route -> Secret"}:::hub
    B(["Bob<br/>Bearer kvk_bob..."]):::bob -->|GET /v1/models| K
    C(["CI Service Account<br/>Bearer Google-OIDC-JWT"]):::ci -->|GET /gitlab/api/v4/projects| K

    K -->|"Inject gcp://openai-alice<br/>Allow POST /v1/chat/*"| O["api.openai.com"]:::openai
    K -->|"Inject gcp://openai-bob<br/>Allow GET /v1/models"| O
    K -->|"Inject PRIVATE-TOKEN<br/>Deny .../variables/**"| G["gitlab.example.com"]:::gitlab

    classDef alice fill:#db2777,stroke:#f472b6,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef bob fill:#d97706,stroke:#fbbf24,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef ci fill:#7c3aed,stroke:#c4b5fd,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef hub fill:#0284c7,stroke:#38bdf8,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef openai fill:#059669,stroke:#34d399,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef gitlab fill:#ea580c,stroke:#fb923c,stroke-width:2px,color:#ffffff,font-weight:bold
```

### Opt-In Passkey Admin Control Plane

Disabled by default (`admin.enabled: false`). When opted in, Keyveil serves a hardware-backed **WebAuthn Passkey** Admin UI (`/_keyveil/admin`) with pluggable persistence and optional **write-only** secret rotation:

```mermaid
%%{init: {
  'theme': 'base',
  'themeVariables': {
    'primaryColor': '#0284c7',
    'primaryTextColor': '#0f172a',
    'primaryBorderColor': '#0284c7',
    'lineColor': '#0284c7',
    'secondaryColor': '#4f46e5',
    'tertiaryColor': '#f8fafc',
    'actorBkg': '#4f46e5',
    'actorBorder': '#3730a3',
    'actorTextColor': '#ffffff',
    'actorLineColor': '#64748b',
    'signalColor': '#0369a1',
    'signalTextColor': '#0f172a',
    'labelBoxBkgColor': '#4f46e5',
    'labelBoxBorderColor': '#3730a3',
    'labelTextColor': '#ffffff',
    'loopTextColor': '#1e1b4b',
    'noteBkgColor': '#0f766e',
    'noteTextColor': '#ffffff',
    'noteBorderColor': '#0d9488',
    'activationBkgColor': '#0284c7',
    'activationBorderColor': '#0369a1',
    'sequenceNumberColor': '#ffffff'
  }
}}%%
sequenceDiagram
    autonumber
    participant Admin as Admin (Touch ID / Face ID / YubiKey)
    participant UI as Keyveil Admin (/_keyveil/admin)
    participant Store as Opt-In Store (file / GCP SM / postgres / db)
    participant SM as Secret Backend (Write-Only)

    rect rgb(238, 242, 255)
        Admin->>UI: Open one-time bootstrap link or Sign In
        UI-->>Admin: 32-byte single-use WebAuthn challenge
        Admin->>UI: Signed ES256 / RS256 Passkey assertion
        UI-->>Admin: HMAC HttpOnly SameSite=Strict cookie + CSRF token
    end

    rect rgb(245, 243, 255)
        Admin->>UI: Add Backend / Create Virtual Key / Rotate Secret (+ CSRF)
        opt admin.allow_secret_writes = true
            UI->>SM: Create / addVersion (write-only, never read back)
            Note over UI,SM: Immediately evicts cached secret URI
        end
    end

    rect rgb(236, 253, 245)
        UI->>Store: Persist config & Passkey public keys atomically
        Note over UI,Store: Atomic live hot-reload (zero dropped requests)
        UI-->>Admin: Show new Virtual Key ONCE (only SHA-256 stored)
    end
```

---

## 60-Second Quickstart

### Install — Prebuilt Binary or Docker Image (`ghcr.io`)

```bash
# Multi-arch FROM scratch Docker image (~10 MB, linux/amd64 + linux/arm64)
docker run --rm -p 8080:8080 ghcr.io/echaouchna/keyveil:latest serve --ui --admin

# With opt-in Postgres envelope-encrypted vault (pg://)
docker run --rm -p 8080:8080 ghcr.io/echaouchna/keyveil:latest-postgres serve -c /etc/keyveil/keyveil.yaml
```

Or download a static binary (Linux `x86_64`/`aarch64` musl & macOS Apple Silicon/Intel, with `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/echaouchna/keyveil/releases/latest).

### Option A — Zero-Config with Passkey Admin UI (30 seconds)

Every config field is optional, and the Home Page UI, Admin UI, persistence, and secret writes are all **strictly opt-in**:

```bash
# Start with zero config file, opt-in UI + Passkey Admin + atomic local file store (no DB!)
keyveil serve --ui --admin --admin-file ./keyveil-state.json
```

Keyveil prints a one-time Passkey setup link to stdout. Open it, tap **Touch ID / Face ID / YubiKey**, add your first backend & virtual key in the browser, and export `keyveil.yaml` anytime.

### Option B — GitOps / Declarative YAML (Zero UI, Zero DB)

```bash
# 1. Build compact release binary (~4.7 MB, pure Rust)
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
| **Injection Modes** | `bearer` · `header` (with prefix) · `basic` · `query` · `oauth2_client_credentials` (Microsoft Graph, SharePoint, Salesforce, SAP OData, Okta) |
| **Security** | Zeroized secret wrappers (`zeroize`) · Anti-SSRF allowlist · Path traversal & double-encoding rejection · All-status response header scrubbing & opt-in `3xx` rejection · `4xx`/`5xx` error-body scrubbing · Request/response-body idle timeouts · Method + allow/deny path globs · Request size caps · Per-caller RPM limits |
| **Supply Chain** | Locked `Cargo.lock` builds (`--locked`) · `cargo-audit` RustSec scan · SHA-pinned CI actions · SPDX 2.3 SBOM & SLSA provenance attestations (`gh attestation verify`) |

### LiteLLM <-> Google Gemini (`x-goog-api-key`) Recipe

LiteLLM's native Gemini provider authenticates using `x-goog-api-key`. See [`examples/keyveil.litellm-gemini.yaml`](examples/keyveil.litellm-gemini.yaml) for a turnkey, narrowly scoped configuration that:
- Accepts LiteLLM's virtual key from `x-goog-api-key` (`security.virtual_key_headers: ["x-goog-api-key"]`), strips it, and injects the real Gemini API key into `x-goog-api-key`.
- Rejects unexpected upstream `3xx` redirects (`reject_upstream_redirects: true`), scrubs echoed secrets from all response headers and `4xx`/`5xx` error bodies, and preserves active SSE streams (`streamGenerateContent?alt=sse`) while aborting stalled streams via `response_body_idle_timeout_secs`.
- Scopes access to `generateContent`, `streamGenerateContent`, `embedContent`, `countTokens`, and model listing while explicitly denying `tunedModels`, `files`, `cachedContents`, and `corpora`.

See [`docs/security.md`](docs/security.md) for the **Threat Model, Trust Boundaries & Non-Goals** and [`docs/deployment-profiles-and-runbook.md`](docs/deployment-profiles-and-runbook.md) for **Same-Host vs. Separate-Host Deployment Profiles**, **Multi-Replica Revocation Semantics**, **HTTP RPM vs. LLM Spend Budgets**, the **LiteLLM -> Keyveil -> Gemini Migration Runbook**, and **Release / Provenance Verification**.

Validate production configs with the opt-in strict policy check (`keyveil check --strict -c examples/keyveil.litellm-gemini.yaml`), and inspect any running build's source revision via `keyveil --version` or `GET /_keyveil/version` (exposes build metadata only, never config or secrets).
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

- **[Configuration Reference](docs/configuration.md)** — Full YAML guide, routing precedence, per-caller overrides, opt-in Passkey Admin & stores, IDE JSON Schema setup.
- **[Backend Integration Recipes](docs/backends.md)** — Microsoft Graph, SharePoint, Salesforce, SAP OData, Oracle ORDS, OpenAI, Anthropic, GitLab, and notes on raw database protocols.
- **[Security Architecture](docs/security.md)** — Threat model, 13 defense-in-depth invariants, production hardening checklist.
- **[Deployment Guide](docs/deployment.md)** — Local, Docker (`FROM scratch`), Google Cloud Run, Kubernetes / GKE, `SIGHUP` zero-downtime reload.

---

## License

[MIT](LICENSE)

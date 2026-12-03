<div align="center">

# Keyveil

**Your workloads already have identities. Stop giving them API keys.**

[![CI](https://github.com/echaouchna/keyveil/actions/workflows/ci.yml/badge.svg)](https://github.com/echaouchna/keyveil/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust%20%7C%20rustls-orange.svg)](Cargo.toml)
[![Default Build](https://img.shields.io/badge/Default%20Build-~4.7%20MB%20%7C%20Zero%20DB-emerald.svg)](Dockerfile)

A focused, pure-Rust credential-injecting HTTP reverse proxy.<br>
Workloads authenticate with their existing **cloud identity (GCP Service Account OIDC JWT)** or a **scoped, expiring virtual key** — Keyveil enforces HTTP method/path policy, fetches the real upstream credential from your secret store, strips the caller's token, and injects the real credential upstream over TLS/HTTP2.

[5-Minute Demo](#5-minute-demo-litellm--keyveil--gemini) · [Core vs. Optional Extras](#scope-core-vs-optional-extras) · [Architecture](#architecture) · [Keyveil vs. Alternatives](#keyveil-vs-aembit--agent-vault--envoy-credential-injector) · [Security & Threat Model](docs/security.md) · [Runbooks](docs/deployment-profiles-and-runbook.md)

</div>

---

## Three Workloads That Shouldn't Hold Real API Keys

| Workload | What the workload presents | What Keyveil enforces & injects |
| --- | --- | --- |
| **LiteLLM & LLM Gateways** | Scoped, expiring virtual key in `x-goog-api-key` (or `Authorization`) | Strips the virtual key, blocks `tunedModels` / `files` / `cachedContents` / `3xx` redirects, injects the real Gemini/OpenAI key over HTTP/2, streams SSE cleanly |
| **CI Pipelines** | Native **GCP Service Account OIDC JWT** (`RS256` verified locally via Google JWKS) or short-lived job virtual key | Zero static GitLab/SaaS tokens in CI variables; restricts jobs to specific API methods and paths (e.g. `GET` only, denying `.../variables/**`) |
| **AI Agents & Sandboxes** | Per-agent virtual key or Cloud Run / Vertex AI Service Account OIDC token | Per-caller secret isolation on shared upstreams (OpenAI, GitLab, MS Graph, SharePoint, Salesforce, SAP OData), narrow path globs, expiry timestamps, and HTTP RPM caps |

---

## Scope: Core vs. Optional Extras

Keyveil is intentionally small and single-purpose. Everything outside the core proxy is **off by default** and opt-in:

- **Core (default ~4.7 MB static `musl` binary, zero DB, zero UI):**
  1. **HTTP/1.1 + HTTP/2 reverse proxy** (`hyper` + `rustls`, zero OpenSSL, zero-copy streaming SSE, end-to-end timeouts, all-status response-header scrubbing, `4xx`/`5xx` error-body scrubbing, opt-in `3xx` redirect rejection).
  2. **Workload identity:** Native GCP Service Account OIDC JWT verification (`RS256` JWKS) and constant-time SHA-256 virtual keys with `expires_at` and instant soft-disable.
  3. **Policy & routing:** Single-service routing (zero URL prefix needed), host/prefix/header routing, `allow_methods`, `*`/`**` `allow_paths` & deny-wins `deny_paths`, traversal guard, per-caller HTTP RPM limits, and opt-in `keyveil check --strict` audit.
  4. **Secret sources & injection:** `gcp://` (GCP Secret Manager REST v1), `env://`, `file://`, OAuth2 `client_credentials` token exchange (MS Graph, SharePoint, Salesforce, SAP OData), single-flight zeroized cache, and `401` rotation retry.
- **Optional Extras (disabled unless you opt in):**
  - Embedded Home Page (`--ui` / `ui.enabled: true`)
  - Passkey-only Admin UI & write-only secret rotation (`--admin` / `admin.enabled: true`, pure-Rust WebAuthn ES256/RS256)
  - Embedded ACID state store (`--features db`, `redb`)
  - Envelope-encrypted PostgreSQL secret backend & HA state store (`--features postgres`, AES-256-GCM + AAD + external MasterKey or GCP Cloud KMS KEK)

---

## 5-Minute Demo: LiteLLM -> Keyveil -> Gemini

The fastest way to see Keyveil in action is [`examples/litellm-gemini-demo/`](examples/litellm-gemini-demo/): **Keyveil** holds `GEMINI_API_KEY`, while **LiteLLM** receives **only** a scoped, expiring virtual key (`KEYVEIL_LITELLM_VIRTUAL_KEY`).

```bash
cd examples/litellm-gemini-demo
cp .env.example .env

# 1. Generate a virtual key for LiteLLM (put the sha256 hash in keyveil.yaml and the kvk_... key + GEMINI_API_KEY in .env)
docker run --rm ghcr.io/echaouchna/keyveil:latest \
  keygen --prefix kvk_litellm --name litellm-demo

# 2. Validate strict policy (0 warnings) and start Keyveil + LiteLLM
docker run --rm -v "$PWD/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro" \
  ghcr.io/echaouchna/keyveil:latest check --strict -c /etc/keyveil/keyveil.yaml
docker compose up -d

# 3. Call Gemini through LiteLLM (streaming SSE works over HTTP/2)
curl -N http://127.0.0.1:4000/v1/chat/completions \
  -H "Authorization: Bearer sk-litellm-local-demo" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-2.5-flash","stream":true,"messages":[{"role":"user","content":"Say hello in 5 words"}]}'

# 4. Prove LiteLLM never received GEMINI_API_KEY and denied endpoints return 403
docker compose exec litellm env | grep -i gemini || echo "Confirmed: zero GEMINI_API_KEY in litellm"
curl -i http://127.0.0.1:8080/v1beta/tunedModels \
  -H "x-goog-api-key: $(grep '^KEYVEIL_LITELLM_VIRTUAL_KEY=' .env | cut -d= -f2-)"
```

> **Install without Docker Compose:** Grab a static binary (`x86_64`/`aarch64` Linux `musl`, macOS Apple Silicon/Intel, `SHA256SUMS.txt`, SPDX 2.3 SBOM, and SLSA attestations) from [GitHub Releases](https://github.com/echaouchna/keyveil/releases/latest), or run `ghcr.io/echaouchna/keyveil:latest` (`:latest-postgres` for the optional Postgres backend).

### Declarative YAML Quickstart (Zero UI, Zero DB)

```bash
keyveil init -o keyveil.yaml
keyveil check --strict -c examples/keyveil.litellm-gemini.yaml
keyveil serve -c keyveil.yaml
```

*(Optional interactive setup: `keyveil serve --ui --admin --admin-file ./keyveil-state.json` starts with zero config file and a one-time Passkey enrollment link.)*

---

## Architecture

### Request & Secret-Injection Pipeline

```mermaid
flowchart LR
    subgraph Callers["Workloads · Zero Real Upstream Secrets"]
        C1(["LiteLLM / AI Agents<br/>Scoped Virtual Key"]):::caller
        C2(["CI / Cloud Run / GKE<br/>GCP SA OIDC JWT"]):::caller
    end

    subgraph Keyveil["Keyveil · ~4.7 MB Pure-Rust Proxy"]
        direction TB
        S1["1. Path & Size Guard<br/>Blocks .., %2e, %00, \\ · Body Timeout"]:::guard
        S2{"2. Workload Identity<br/>Constant-Time SHA-256<br/>or RS256 Google JWKS"}:::auth
        S3["3. Router & Policy<br/>Methods · Path Globs · RPM Limit"]:::core
        S4["4. Strip & Inject<br/>Drop Caller Key & Host · HTTP/2<br/>Scrub Headers & 4xx/5xx · Idle Timeout"]:::core
        S1 --> S2 --> S3 --> S4
    end

    subgraph Secrets["Single-Flight Zeroized Cache"]
        SM[("GCP Secret Manager<br/>env:// · file:// · opt-in pg://")]:::secret
        OA["OAuth2 Token Exchange<br/>client_credentials"]:::oauth
        SM --> OA
    end

    subgraph Upstreams["Allowlisted HTTPS Upstreams · rustls"]
        U1["Gemini / OpenAI / Anthropic"]:::upstream
        U2["GitLab / Internal REST"]:::upstream
        U3["MS Graph / SharePoint"]:::upstream
        U4["Salesforce / SAP OData"]:::upstream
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

### Single-Service Routing & Per-Caller Secret Isolation

When a workload is bound to a single service, it needs **zero URL path changes** — point the existing SDK or gateway at Keyveil. Different callers hitting the same upstream URL receive isolated real secrets and policies:

```mermaid
flowchart LR
    A(["LiteLLM Gateway<br/>x-goog-api-key: kvk_litellm..."]):::alice -->|POST /v1beta/models/...:streamGenerateContent| K{"Keyveil<br/>Identity -> Policy -> Secret"}:::hub
    B(["CI Pipeline SA<br/>Bearer Google-OIDC-JWT"]):::ci -->|GET /gitlab/api/v4/projects| K
    C(["Coding Agent<br/>Bearer kvk_agent..."]):::bob -->|POST /v1/chat/completions| K

    K -->|"Inject gcp://gemini-prod<br/>Allow :generateContent · Deny tunedModels"| G1["generativelanguage.googleapis.com"]:::openai
    K -->|"Inject PRIVATE-TOKEN<br/>GET only · Deny .../variables/**"| G2["gitlab.example.com"]:::gitlab
    K -->|"Inject gcp://openai-agent<br/>Allow POST /v1/chat/*"| G3["api.openai.com"]:::openai

    classDef alice fill:#db2777,stroke:#f472b6,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef bob fill:#d97706,stroke:#fbbf24,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef ci fill:#7c3aed,stroke:#c4b5fd,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef hub fill:#0284c7,stroke:#38bdf8,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef openai fill:#059669,stroke:#34d399,stroke-width:2px,color:#ffffff,font-weight:bold
    classDef gitlab fill:#ea580c,stroke:#fb923c,stroke-width:2px,color:#ffffff,font-weight:bold
```

---

## Keyveil vs. Aembit / Agent Vault / Envoy Credential Injector

Choose the right tool for your architecture — Keyveil is deliberately narrower than full IAM platforms or service meshes:

| Tool | Best Fit | Trade-offs vs. Keyveil |
| --- | --- | --- |
| **Keyveil** | Self-hosted, single-binary (~4.7 MB default build) HTTP/HTTPS credential-injecting reverse proxy for **LiteLLM, CI jobs, and AI agents**, especially on GCP / Cloud Run / Kubernetes / Docker | HTTP/HTTPS only; callers point their base URL at Keyveil; GCP SA OIDC + virtual keys (not multi-cloud SPIFFE/AWS/Azure attestation yet); RPM limits are not LLM dollar budgets |
| **Agent Vault (Infisical)** | Open-source forward proxy that swaps placeholder credentials on outbound requests | **Agent Vault's strength:** works as a forward proxy with arbitrary CLIs and tools without changing base URLs. **Keyveil's edge:** native GCP workload identity (`RS256` Service Account OIDC JWT) as the caller identity, OAuth2 `client_credentials` token exchange, and per-caller HTTP method/path policy |
| **Aembit** | Enterprise workload-IAM platform with sidecar/gateway credential injection, workload attestation, and centralized policy governance | Commercial platform with a broader multi-component footprint; pick **Aembit** when you want managed enterprise workload-IAM governance across heterogeneous environments rather than a single self-hosted binary |
| **HashiCorp Vault Agent** | Orgs already operating HashiCorp Vault that want dynamic short-lived leases, PKI certs, or templated secret files | Vault Agent renders secrets to files/tmpfs that the application process still reads; Keyveil keeps the real credential out of the app's filesystem and memory without running a Vault cluster |
| **Envoy (`credential_injector` / `ext_authz`)** | Teams already running Envoy/Istio everywhere who want one L7 mesh proxy for mTLS, retries, circuit breaking, and credential injection | Requires managing Envoy/xDS/SDS/Wasm/Lua plumbing; Keyveil trades general mesh breadth for one auditable YAML file with native GCP Secret Manager, OAuth2 `client_credentials`, response-header/error scrubbing, and `keyveil check --strict` out of the box |

---

## Security, Trust Boundaries & Operations

- **Explicit Threat Model & Non-Goals:** [`docs/security.md`](docs/security.md) documents what Keyveil enforces (all-status response-header scrubbing, `4xx`/`5xx` error-body scrubbing, opt-in `3xx` redirect rejection, RFC 9113 HTTP/2 authority handling, request/response idle timeouts, locked supply chain) **and** what it does not prevent (untrusted upstreams echoing secrets in `200 OK` bodies/SSE streams, host/admin compromise, userspace zeroization boundaries, and LLM token/dollar spend caps).
- **Deployment Profiles & Migration Runbook:** [`docs/deployment-profiles-and-runbook.md`](docs/deployment-profiles-and-runbook.md) compares **Same-Host/Sidecar (Profile A)** vs. **Separate-Host/Separate-Identity (Profile B)**, explains exact multi-replica revocation timing, maps which controls still apply if LiteLLM itself is compromised, provides the step-by-step zero-secret-leak **LiteLLM -> Keyveil -> Gemini migration & rotation runbook**, and shows how to verify build revisions (`keyveil --version`, `GET /_keyveil/version`, `SHA256SUMS.txt`, SPDX 2.3 SBOM, and `gh attestation verify`).
- **Additional Docs:** [Supported Backends](docs/backends.md) · [Configuration Reference](docs/configuration.md) · [Deploy Anywhere (Docker / Cloud Run / Kubernetes)](docs/deployment.md)

---

## CLI Reference

```bash
keyveil --version                                             # Print version, git_sha, and compiled features
keyveil init   [-o keyveil.yaml] [--force]                    # Scaffold starter config + fresh virtual key
keyveil keygen [--prefix kvk] [--name litellm] [--json]       # Generate virtual key + SHA-256 hash
keyveil check  [-c keyveil.yaml] [--strict] [--test-secrets]  # Validate config, strict policy audit & secret access
keyveil schema [--out schema/keyveil.schema.json]             # Export JSON Schema for IDEs & CI
keyveil export [-c keyveil.yaml]                              # Print clean schema-annotated YAML
keyveil serve  [-c keyveil.yaml] [--ui] [--admin] [--admin-file state.json] [--allow-secret-writes]
```

---

## License

MIT — see [LICENSE](LICENSE).

# Changelog

All notable changes to Keyveil are documented in this file.

## [0.1.0] - 2026-12-02

### Added
- Secret-blind HTTP/1.1 + HTTP/2 streaming reverse proxy in pure Rust (`hyper` + `rustls`).
- **Caller authentication:**
  - Constant-time SHA-256 Virtual Keys (`kvk_...`) with optional expiry and instant soft-disable.
  - Stateless Google Cloud Service Account OIDC JWT verification against cached JWKS (`RS256`-only, exact & glob matching, `X-Serverless-Authorization` support).
- **Magic routing & per-caller overrides:**
  - Pure Magic 1-to-1 routing (zero URL prefix required), host routing, path prefix routing, `/s/<service>`, `X-Keyveil-Service`, and `default_service`.
  - Per-caller secret and injection overrides on shared backends.
  - Method allowlists, path glob allowlists (`*` and `**`), and deny-wins rules with strict traversal normalization.
- **Secret providers & caching:**
  - Pure-Rust Google Cloud Secret Manager REST v1 provider (Service Account JSON, gcloud ADC, Cloud Run/GKE Metadata Server).
  - `env://`, `file://`, and `static://` (dev) providers.
  - Zeroized RAM cache (`zeroize`) with single-flight coalescing and cooldown-guarded refresh + retry on upstream `401`.
- **Injection strategies:** `bearer`, `header` (with optional prefix), `basic`, `query`, and `oauth2_client_credentials` (Microsoft Graph, SharePoint, Salesforce, SAP OData, Okta).
- **Defense in depth:** anti-SSRF allowlisting, no auto-redirect following, error-body secret scrubbing (raw, URL-encoded, Basic-encoded), per-caller token-bucket rate limits, request body size limits, structured JSON audit logs, `SIGHUP` atomic config reload, graceful shutdown.
- **Developer experience:** CLI (`serve`, `keygen`, `check`, `schema`, `init`), generated Draft-07 JSON Schema, embedded light/dark Home Page & live telemetry console (`/_keyveil`), Prometheus metrics (`/_keyveil/metrics`), `FROM scratch` Dockerfile, Cloud Run and Kubernetes manifests.

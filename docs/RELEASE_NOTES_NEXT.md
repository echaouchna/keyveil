# Draft Release Notes — Next Release (Recommended: `v0.2.0`)

> Prepared for maintainer review. Tagging and publishing remain manual steps (`git tag v0.2.0 && git push origin v0.2.0`).

## Bug Fixes

- **Fix HTTP/2 `PROTOCOL_ERROR` with strict upstreams (Google Gemini / Google Front End):** Removed explicit `Host` header insertion in `dispatch_upstream` and prevented both `static_headers` and `inject.type: header` (at service level and caller overrides, case-insensitively) from setting `Host`. Keyveil strips inbound `Host` and lets Hyper generate HTTP/1.1 `Host` and HTTP/2 `:authority` solely from the configured upstream URI, while preserving HTTP/2 and full `rustls` TLS verification. Added offline regression tests against a strict TLS+ALPN `h2` upstream and an HTTP/1.1 upstream covering non-default ports, ordinary POSTs, and incremental SSE streaming.
- **Fix `SIGHUP` behavior with Admin `StateStore`:** Prevented `SIGHUP` from overwriting Admin-persisted services/callers with stale local YAML when `admin.enabled: true` (logs explicit guidance to restart/recreate replicas instead).
- **Fix LiteLLM demo `api_base` path:** Added `/v1beta` to `api_base` (`http://keyveil:8080/v1beta`) in `examples/litellm-gemini-demo/litellm_config.yaml` and docs, and added a real LiteLLM container E2E test plus a Docker single-file bind-mount rotation E2E test to CI.

## Security & Reliability Hardening

- **All-status response header scrubbing & redirect rejection policy:**
  - Added `security.scrub_response_headers` (default: `true`) to scrub echoed injected secrets from response headers across **all** HTTP status codes (`2xx`–`5xx`), including `302 Location`.
  - Added opt-in `security.reject_upstream_redirects` (global + per-service override, default: `false`; recommended `true` for API/LLM upstreams) to reject `3xx` redirects with `502 Bad Gateway`.
- **Complete timeout coverage:**
  - Added `server.request_body_timeout_secs` (default: `30`, per-service override) returning `408 Request Timeout` on Slow-POST uploads.
  - Added `server.response_body_idle_timeout_secs` (defaults to `request_timeout_secs`, per-service override) using a per-frame `IdleTimeoutBody` wrapper so active SSE streams stay open while stalled upstreams abort cleanly and client disconnects cancel upstream reads.
- **Opt-in strict policy check (`keyveil check --strict`):** Flags non-expiring virtual keys, missing HTTP rate limits, unrestricted methods/paths (and overly broad root wildcards), plaintext `http://` upstreams, `static://` secrets, and allowed `3xx` redirects with actionable remediation hints while keeping existing configs backward-compatible.
- **LiteLLM <-> Google Gemini (`x-goog-api-key`) recipe & tests:** Added `examples/keyveil.litellm-gemini.yaml` (passes `keyveil check --strict`) and end-to-end tests covering non-streaming, incremental SSE, denied endpoints, invalid keys, upstream error scrubbing, and credential non-forwarding.

## Supply Chain & Build Identification

- **Identifiable builds:** Embedded compile-time `version`, `git_sha`, and `features` via `build.rs`, exposed via `keyveil --version`, startup logs, `GET /_keyveil/version` (zero config or secret exposure), and OCI `org.opencontainers.image.revision` labels.
- **Reproducible builds & provenance:** Committed `Cargo.lock` (`--locked` in CI, Release, and `Dockerfile`), tested all 4 feature sets (`default`, `db`, `postgres`, `all-features`), added SHA-256-verified `cargo-audit v0.23.0` scanning (0 vulnerabilities), pinned third-party GitHub Actions to 40-char commit SHAs, added a pre-build `verify` gate in `release.yml`, and published SPDX 2.3 SBOMs + SLSA build provenance attestations.

## Documentation

- Added an explicit **Threat Model, Trust Boundaries & Non-Goals** section to `docs/security.md`.
- Added `docs/deployment-profiles-and-runbook.md` covering Same-Host vs. Separate-Host/Separate-Identity isolation profiles, exact multi-replica revocation semantics, HTTP RPM limits vs. LLM spending budgets (including compromised-LiteLLM analysis), a zero-secret-leak LiteLLM -> Keyveil -> Gemini migration/rotation/rollback runbook, and build/provenance verification instructions.

## Compatibility & Migration Notes

- **`static_headers` or `inject.type: header` containing `Host`:** Now rejected case-insensitively at configuration validation time (`Config::validate`, both service-level and caller overrides) and guarded in `inject_secret_header` because outbound authority is derived strictly from the configured upstream URI.
- **Recommended version tag:** Publish as a **new immutable tag (`v0.2.0`)** rather than reusing/moving `v0.1.0`, and pin Dokploy/Docker Compose to the verified `ghcr.io/echaouchna/keyveil@sha256:...` digest after checking `org.opencontainers.image.revision` and `GET /_keyveil/version`. See [`docs/docker-dokploy-rotation-runbook.md`](docker-dokploy-rotation-runbook.md).
- **`security.scrub_response_headers` (default `true`):** Scrubs echoed secrets from response headers across `2xx`–`5xx`.
- **`server.request_body_timeout_secs` (default `30`):** Slow request-body uploads exceeding 30s now return `408 Request Timeout` (override per service if needed).
- **`server.response_body_idle_timeout_secs` (defaults to `request_timeout_secs`):** Stalled streaming responses now abort after the idle deadline; active SSE streams with periodic chunks/heartbeats are unaffected.
- **`security.reject_upstream_redirects` (default `false`):** Backward-compatible by default; set to `true` for Gemini and other API/LLM upstreams.

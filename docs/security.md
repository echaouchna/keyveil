# Security Architecture & Threat Model

Keyveil is a **Tier-0 security boundary** because it holds access to real upstream secrets on behalf of callers. This document defines both the security controls Keyveil enforces and the explicit trust boundaries and non-goals you should account for during security reviews (e.g., SPRITE / CISO / Threat Modeling).

---

## Core Security Controls

1. **Zeroized secret wrappers in RAM:** Fetched secrets, minted OAuth2 access tokens, and envelope DEKs are wrapped in `zeroize::Zeroizing`, wiping Keyveil's owned buffers on drop, and custom `Debug` implementations redact secrets and key hashes from logs and panics. *(See "Limits of userspace zeroization" below for boundaries outside Keyveil's buffers.)*
2. **Hashed virtual keys only:** `keyveil.yaml` and state stores hold only `sha256:<hex>` digests of 256-bit CSPRNG virtual keys. Verification scans all configured digests using `subtle::ConstantTimeEq`.
3. **Strict GCP OIDC JWT verification:** Enforces `RS256` exclusively (blocking `alg: none` and `HS256` algorithm-confusion attacks), validates `iss`, `aud`, `exp`, `nbf`, and `email_verified == true`, and caches Google JWKS with rate-limited `kid` rotation refresh.
4. **Anti-SSRF & RFC 9113 HTTP/2 authority handling:** Upstream URLs are strictly allowlisted in config (`http`/`https` only, no userinfo, no fragments). Callers cannot specify an arbitrary target host. Inbound `Host` and untrusted forwarding headers (`Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Original-Url`, `X-Rewrite-Url`) are stripped, neither `static_headers` nor `inject.type: header` (service-level or caller-override) may set `Host`, and Hyper derives HTTP/1.1 `Host` and HTTP/2 `:authority` strictly from the configured upstream URI (avoiding HTTP/2 `PROTOCOL_ERROR` on strict servers such as Google Front End / Gemini).
5. **Path traversal & encoding defense:** Before routing or policy checks, Keyveil enforces `MAX_PATH_LEN` (4096 bytes), rejects `.`, `..`, `%2e`, `%252e`, `%2f`, `%00`, `\`, `%5c`, and ASCII control characters with `400 Bad Request`, collapses repeated slashes (`//`), and evaluates path globs with an iterative `O(path.len())` DP matcher (no recursive stack overflow).
6. **Virtual credential & cookie stripping:** Incoming `Authorization`, `X-Serverless-Authorization`, `X-API-Key`, `X-Keyveil-Key`, `PRIVATE-TOKEN`, configured `virtual_key_headers` (e.g., `x-goog-api-key`), `X-Keyveil-Service`, `Cookie` (by default), and RFC 9110 hop-by-hop headers are stripped before forwarding upstream. When `inject.type: query` is used, any caller-supplied query parameter colliding with `inject.param` is stripped before injecting the real secret.
7. **Redirect handling & all-status response header scrubbing:**
   - Keyveil never automatically follows `3xx` redirects.
   - When `security.scrub_response_headers: true` (default), raw, URL-encoded, and Basic-encoded forms of the injected secret are scrubbed from **all upstream response headers regardless of HTTP status code (`2xx`–`5xx`)**, including `Location`, `WWW-Authenticate`, and custom headers.
   - When `security.reject_upstream_redirects: true` (global or per-service override, recommended for API/LLM upstreams such as Gemini), any upstream `3xx` response is rejected with `502 Bad Gateway` without forwarding `Location` or body.
8. **Error-body secret scrubbing:** On `4xx`/`5xx` upstream responses (up to `scrub_max_bytes`, bounded by the response idle timeout), Keyveil scrubs raw, URL-encoded, and Basic-encoded forms of the injected credential (including minted OAuth2 access tokens). Oversized or compressed (`Content-Encoding`) `4xx`/`5xx` error bodies are replaced with a safe generic JSON error to avoid leaking uninspected echoed secrets.
9. **Non-oracle error responses:** External clients receive generic `401`/`403`/`502` responses without internal details (secret names, project IDs, or caller existence). Detailed audit reasons are emitted only to server-side structured logs.
10. **End-to-end timeouts & resource bounds:**
    - `server.max_connections` (default `1024`) bounds concurrent accepted sockets via a semaphore.
    - `server.header_read_timeout_secs` (default `15`) mitigates Slowloris header trickling.
    - `server.request_body_timeout_secs` (default `30`, overridable per service) + `max_request_body_bytes` (default `10 MiB`) bound incoming request bodies (`408` / `413`).
    - `server.request_timeout_secs` (default `120`, overridable per service) bounds upstream response-header latency (`504`).
    - `server.response_body_idle_timeout_secs` (defaults to `request_timeout_secs`, overridable per service) enforces a per-frame idle deadline on streaming response bodies: active SSE streams with periodic chunks or heartbeats remain open, stalled upstreams abort cleanly, and downstream client disconnects cancel upstream reads immediately.
    - Secret fetches are single-flight deduplicated per URI; per-caller token-bucket rate limits return `429` + `Retry-After`.
11. **Minimal container runtime & supply-chain verification:** Pure-Rust TLS (`rustls` + `ring`, no OpenSSL) compiles into a static `musl` binary running in `FROM scratch` as UID `65532` with a read-only root filesystem and dropped Linux capabilities. Builds use a committed `Cargo.lock` (`--locked`), CI runs `cargo-audit` across all feature combinations, third-party GitHub Actions are pinned to full commit SHAs, and releases publish SPDX 2.3 SBOMs + SLSA build provenance attestations.
12. **Safe Home Page & CSP:** `/_keyveil/info` is opt-in, exposes only non-sensitive metadata (no secrets, secret URIs, key hashes, or service account emails), and sets strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
13. **Passkey-Only Admin Control Plane (Opt-In):** When enabled (`admin.enabled: true`), authentication uses pure-Rust W3C WebAuthn Level 2 Passkeys (ES256 P-256 & RS256 over `ring`), bounded challenge storage (`MAX_PENDING_CHALLENGES = 256`), single-use 256-bit bootstrap token destroyed atomically only after durable persistence, `signCount` clone detection, HMAC-SHA256 `HttpOnly; SameSite=Strict` cookies, mandatory `Origin` + `X-Keyveil-CSRF` checks (including `/logout`), and strictly **write-only** opt-in secret rotation.
14. **Envelope-Encrypted PostgreSQL Vault (Opt-In `--features postgres`):** Every secret version in `keyveil_secrets` uses a fresh 256-bit CSPRNG DEK + 96-bit nonce with AES-256-GCM and AAD bound to `(secret_name, version)`, wrapped by an external KEK (`KEYVEIL_MASTER_KEY` or **GCP Cloud KMS**) never stored in Postgres, with `pg_advisory_xact_lock` transactions for multi-replica version atomicity.

---

## Threat Model, Trust Boundaries & Non-Goals

Keyveil reduces secret sprawl and enforces caller-scoped HTTP access control, **not** universal leak prevention against every adversary. Review these boundaries before deploying:

| Boundary / Risk | What Keyveil Mitigates | What Remains In Scope / Non-Goal |
| --- | --- | --- |
| **Upstream services (must be trusted)** | Scrubs response headers across *all* statuses (`2xx`–`5xx`), scrubs `4xx`/`5xx` error bodies, and can reject `3xx` redirects (`reject_upstream_redirects: true`). | `2xx`/`3xx` response bodies and SSE streams are forwarded zero-copy without full-body inspection. A malicious or compromised upstream can echo an injected credential inside a `200 OK` body. **Only allowlist trusted upstreams.** |
| **Privileged administrators & host compromise** | Separates callers from real credentials; Passkey Admin UI requires hardware-backed WebAuthn and never reads secrets back. | Anyone with root/debugger access on the Keyveil host, read access to the secret provider/KEK, or an enrolled Admin Passkey is inside the trust boundary and can modify routing or extract secrets. |
| **Virtual-key compromise / abuse** | A leaked virtual key never exposes the underlying real upstream credential and can be revoked or expired independently. | Until revoked or expired (`expires_at`), an attacker holding a valid virtual key can invoke any method and path allowed by that caller's binding. Keep `allow_methods`, `allow_paths`, `deny_paths`, and `expires_at` tight. |
| **Limits of userspace zeroization** | `zeroize::Zeroizing` wipes Keyveil's owned `SecretValue`, OAuth2 tokens, and DEKs on drop, shrinking exposure in heap dumps. | Userspace Rust code cannot deterministically wipe transient copies in `hyper` header maps, `rustls` TLS buffers, allocator freelists, or OS kernel TCP socket buffers. Protect host memory and swap accordingly. |
| **Request rate limits, token quotas & spending caps** | `rate_limit` (`requests_per_minute` / `burst`) mitigates HTTP request floods per caller. | Neither Keyveil's HTTP RPM limits nor provider token quotas (`TPM`/`RPD`) are hard dollar caps, and **alerts-only** billing budgets do not stop spending. Hard dollar stops require automated budget-triggered circuit breakers (e.g. billing Pub/Sub -> quota zeroing or billing disablement) alongside conservative per-minute quotas. |
| **Container & dependency attack surface** | `FROM scratch` + static `musl` eliminates shell, distro package, and OpenSSL CVEs; `Cargo.lock` + `cargo-audit` + SBOM/SLSA strengthen supply-chain hygiene. | The Rust binary, its locked crate dependencies, and the underlying host Linux kernel remain part of the attack surface and require timely patching. |

---

## Migration Notes (Hardening Defaults)

The hardening update introduces the following backward-compatible configuration controls:

- **`security.scrub_response_headers`** (new, default **`true`**): Scrubs echoed injected credentials from response headers across *all* status codes (`2xx`–`5xx`), including `302 Location`. Set to `false` only if an upstream intentionally reflects a non-sensitive identifier that collides with your secret value.
- **`security.reject_upstream_redirects`** (new, default **`false`**; per-service `reject_upstream_redirects`): Preserves backward compatibility for services that expect `3xx` passthrough. Set to **`true`** for API and LLM upstreams (such as Google Gemini) where redirects are unexpected.
- **`server.request_body_timeout_secs`** (new, default **`30`**; per-service `request_body_timeout_secs`): Clients that take longer than 30 seconds to upload a request body now receive `408 Request Timeout`. Increase per service for intentionally slow large uploads.
- **`server.response_body_idle_timeout_secs`** (new, default **`None` -> inherits `request_timeout_secs`**; per-service `response_body_idle_timeout_secs`): Applies a per-chunk idle deadline to streaming response bodies as well as response headers. Active SSE streams that emit chunks or keepalive comments within the window are unaffected; if an upstream has silent thinking pauses longer than `request_timeout_secs`, raise `response_body_idle_timeout_secs` on that service.

---

## Production Hardening Checklist

- [ ] Set `ui.expose_topology: false` and `ui.expose_schema: false` (or `ui.enabled: false`) on internet-facing deployments.
- [ ] Run Keyveil behind TLS (Cloud Run managed TLS, GCP HTTPS Load Balancer, or Kubernetes Ingress).
- [ ] Enable `security.reject_upstream_redirects: true` globally or on API/LLM services (like Gemini / OpenAI).
- [ ] Never use `static://` secrets in production — use `gcp://` with Workload Identity / Cloud Run Service Account or `pg://` with GCP Cloud KMS KEK.
- [ ] Grant the Keyveil runtime Service Account `roles/secretmanager.secretAccessor` **only** on the specific secrets it must inject (not project-wide).
- [ ] Configure `allow_methods`, `allow_paths`, `deny_paths`, `rate_limit`, and `expires_at` on every caller binding; enforce LLM token/spend budgets in LiteLLM and provider quotas.
- [ ] Run `keyveil check --strict -c keyveil.yaml` in CI/pre-deploy to flag non-expiring keys, broad permissions, missing HTTP rate limits, plaintext `http://` upstreams, `static://` secrets, or allowed redirects.
- [ ] Follow [`docs/deployment-profiles-and-runbook.md`](deployment-profiles-and-runbook.md) for Same-Host vs. Separate-Host isolation profiles, multi-replica revocation timing, zero-secret-leak migration/rotation, and verifying build revisions (`/_keyveil/version` + `gh attestation verify`).
- [ ] Verify release binaries and GHCR images with `SHA256SUMS.txt` and `gh attestation verify`.
- [ ] Ship structured JSON audit logs (`server.log_format: json`) to Cloud Logging / SIEM and alert on spikes in `keyveil_auth_failures_total` or `keyveil_scrubbed_responses_total`.

# Security Architecture

Keyveil is a **Tier-0 security boundary** because it holds access to real upstream secrets on behalf of callers. Every design choice prioritizes eliminating secret leakage, auth bypasses, and SSRF.

## Core Security Invariants

1. **Secrets zeroized in RAM:** Every fetched secret and OAuth2 access token is wrapped in `zeroize::Zeroizing<String>`, wiping memory on drop. Custom `Debug` implementations ensure secrets and key hashes can never appear in logs or panics.
2. **No plaintext virtual keys on disk:** `keyveil.yaml` stores only `sha256:<hex>` digests of 256-bit CSPRNG virtual keys. Verification scans all configured digests using `subtle::ConstantTimeEq`.
3. **Strict GCP OIDC JWT verification:** Enforces `RS256` exclusively (blocking `alg: none` and `HS256` algorithm-confusion attacks), validates `iss`, `aud`, `exp`, `nbf`, and `email_verified == true`, and caches Google JWKS with rate-limited `kid` rotation refresh.
4. **Anti-SSRF by construction:** Upstream URLs are strictly allowlisted in config (`http`/`https` only, no userinfo, no fragments). Callers can never specify a target host. The `Host` header is always rewritten to the upstream's canonical authority.
5. **Path traversal & encoding defense:** Before routing or policy checks, Keyveil rejects `.`, `..`, `%2e`, `%252e`, `%2f`, `%00`, `\`, `%5c`, and ASCII control characters with `400 Bad Request`, then collapses repeated slashes (`//`).
6. **Virtual credential & cookie stripping:** Incoming `Authorization`, `X-Serverless-Authorization`, `X-API-Key`, `X-Keyveil-Key`, `PRIVATE-TOKEN`, configured `virtual_key_headers`, `X-Keyveil-Service`, `Cookie` (by default), and RFC 9110 hop-by-hop headers are always stripped before forwarding upstream.
7. **No automatic redirect following:** `3xx` responses are returned directly to the caller so a compromised or misconfigured upstream cannot redirect injected credentials to an attacker-controlled host.
8. **Error-body secret scrubbing:** On `4xx`/`5xx` upstream responses (up to `scrub_max_bytes`), Keyveil scrubs raw, URL-encoded, and Basic-encoded forms of the injected credential (including minted OAuth2 access tokens) before returning the response. Oversized error bodies are replaced with a safe generic JSON error.
9. **Non-oracle error responses:** External clients receive generic `401`/`403`/`502` responses without internal details (secret names, project IDs, or caller existence). Detailed audit reasons are emitted only to server-side structured logs.
10. **Thundering-herd & DoS protection:** Request bodies are bounded by `max_request_body_bytes` (`413 Payload Too Large`); secret fetches are single-flight deduplicated per URI; upstream connections and responses enforce strict timeouts; per-caller token-bucket rate limits return `429` + `Retry-After`.
11. **Zero OS attack surface:** Pure-Rust TLS (`rustls` + `ring`, zero OpenSSL) compiles into a static binary running in `FROM scratch` as UID `65532` with a read-only root filesystem and zero Linux capabilities.
12. **Safe Home Page & CSP:** `/_keyveil/info` is opt-in, exposes only non-sensitive metadata (never secrets, secret URIs, key hashes, or service account emails), and sets strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
13. **Passkey-Only Admin Control Plane (Opt-In):** When enabled (`admin.enabled: true`), authentication uses pure-Rust W3C WebAuthn Level 2 Passkeys (ES256 P-256 & RS256 over `ring`, zero passwords), single-use 256-bit bootstrap enrollment token destroyed after first Passkey registration, `signCount` clone detection, HMAC-SHA256 `HttpOnly; SameSite=Strict` session cookies, per-session `X-Keyveil-CSRF` + `Origin` verification, and strictly **write-only** opt-in secret rotation (existing secret values can never be read back).
14. **Envelope-Encrypted PostgreSQL Vault (Opt-In `--features postgres`):** Every secret version stored in `keyveil_secrets` uses a fresh 256-bit CSPRNG DEK + 96-bit nonce with AES-256-GCM and AAD bound to `(secret_name, version)` (preventing row-swapping and ciphertext tampering). The DEK is wrapped by an external KEK (`KEYVEIL_MASTER_KEY` or **GCP Cloud KMS**) that is **never stored in Postgres** — stealing a full database dump yields zero extractable secrets.

## Production Hardening Checklist

- [ ] Set `ui.expose_topology: false` and `ui.expose_schema: false` (or `ui.enabled: false`) on internet-facing deployments.
- [ ] Run Keyveil behind TLS (Cloud Run managed TLS, GCP HTTPS Load Balancer, or Kubernetes Ingress).
- [ ] Never use `static://` secrets in production — use `gcp://` with Workload Identity / Cloud Run Service Account (zero SA JSON key files).
- [ ] Grant the Keyveil runtime Service Account `roles/secretmanager.secretAccessor` **only** on the specific secrets it must inject (not project-wide).
- [ ] Configure `allow_methods`, `allow_paths`, `deny_paths`, and `rate_limit` on every caller binding.
- [ ] Set `expires_at` on temporary virtual keys (contractors, demos, ephemeral agent runs).
- [ ] Ship structured JSON audit logs (`server.log_format: json`) to Cloud Logging / SIEM and alert on spikes in `keyveil_auth_failures_total` or `keyveil_scrubbed_responses_total`.

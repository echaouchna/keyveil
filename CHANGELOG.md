# Changelog

All notable changes to Keyveil are documented in this file.

## [Unreleased]

### Added
- Library API for embedder-registered secret providers: `AppState::with_secret_providers`,
  `SecretStore::from_config_with_providers` and `Config::validate_with_secret_schemes`.
  Custom schemes cannot shadow built-in ones and are rejected unless registered; the CLI is unchanged.
- `security.allowed_hosts`: serve only requests whose `Host` is one of the listed names
  (421 otherwise), checked before any route including `/_keyveil/*`. Defends loopback
  deployments against DNS rebinding. Empty by default, so existing configs are unaffected.
  Its "request rejected" event names the refused `host` (at most 255 characters).
- `security.no_browser_hosts`: host names a web page must never reach. A request addressed to
  one of them that carries `Origin` or `Sec-Fetch-*` (sent by browsers) gets 421, logged as
  `bad_request:browser_on_machine_host`. For names a hostile network's DNS could point at the
  machine, such as `host.docker.internal`. Empty by default.
- Virtual keys are also read from `Authorization: Basic` credentials, as the password (git and
  Terraform send `https://user:<key>@host/` URLs that way). With `inject: match_caller`, the real
  key goes upstream as Basic with the same user name. A 401 to a git client (`User-Agent: git/…`)
  carries `WWW-Authenticate: Basic`, without which git never sends the credentials in its URL;
  its "request rejected" event says `challenged = true`.
- `allow_git_fetch` on a caller binding: also allow `POST …/git-upload-pack` when
  `allow_methods` leaves POST out, so a read-only binding can clone and pull. Pushing
  (`git-receive-pack`) stays refused; `deny_paths` and `allow_paths` still apply.
- "request rejected" audit events now include `caller`, `service` and `path` when they are
  known at the point of rejection (paths truncated to 256 bytes; never query strings), and
  "proxied request" events include `peer` and `key_header` (the header the virtual key came in).
- `inject: { type: match_caller, fallback: … }`: put the real secret in the same credential header
  and scheme the caller used for its virtual key (`Authorization: Bearer|Token|ApiKey`, `x-api-key`,
  `private-token`, or a `security.virtual_key_headers` header). Callers using `x-keyveil-key` get
  the fallback, which must be `bearer` or `header` (default `bearer`); query and Basic injection
  are never chosen this way. Lets one service serve both a provider's own SDK and its
  OpenAI-compatible endpoint.
- `auth::KeyResolver`: embedders can accept keys they issue at runtime (for example a key that
  lives only as long as one process). `AppState::with_key_resolver` asks the resolver about any
  credential that matches no configured virtual key; each resolved key acts as a configured
  caller, with its services, rules and rate limit, and logs the resolver's `principal`.
- `gate::ClientGate` and `AppState::with_client_gate`: an embedder can refuse a request (403,
  reason `client_not_allowed`) based on which client sent it, after authentication. It gets a
  `gate::Client`: the client's address and its connection's number, unique and never reused,
  so the embedder can identify a connection's client once and reuse that for each request on
  it. Every request now logs its `connection`, and rejected requests their `principal` when
  known. A gate may hold a request, for example to ask a person: afterwards the request's
  credentials are checked again and the current configuration applies, so a key revoked, or a
  rule changed, in the meantime counts.
- Path rules: `prefix/**` also matches `prefix` itself, so a deny rule for everything under
  `/user/keys` covers `/user/keys` too. Percent-encoded letters, digits and `-._~` in a path are
  decoded before rules are checked and sent decoded, so `/v1/fine_%74uning` can't get past a rule
  for `/v1/fine_tuning/**`.
- The upstream connection pool keeps up to 256 idle connections per host (was 32), so bursts
  of concurrent requests don't keep opening new connections and TLS sessions.
- `meter`: optional usage metering. `AppState::with_meter` takes a `Meter` that can refuse a
  request before it is forwarded (429 `budget_exceeded`) and is told the token usage each
  response reported (OpenAI, Anthropic and Gemini formats, streamed or not). Usage is read only
  from the usage object at its documented place in the response JSON (or in each server-sent
  event), never from model output such as tool arguments. Every admitted request whose response
  starts is recorded, with its request and response sizes and whether it completed, so an
  embedder can charge an estimate when usage is missing; `Meter::release` is called once per
  admitted request however it ends, for in-flight limits. While metering is on, upstream
  responses are requested uncompressed so usage can be read.
- `proxy::serve_tls_listener`: serve the same proxy over TLS with a caller-supplied
  `rustls::ServerConfig` (HTTP/1.1 and HTTP/2 via ALPN). The handshake runs per connection with
  the header read timeout, so slow clients can't stall the accept loop.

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
- **Opt-in Passkey Admin UI & Zero-Config Setup:**
  - Every config field is optional (`keyveil serve` runs with no config file); UI, Admin UI, persistence, and secret writes are strictly opt-in (`false` / `memory` by default).
  - Pure-Rust W3C WebAuthn Level 2 Passkey engine (ES256 P-256 & RS256 over `ring` + `ciborium`, zero OpenSSL), one-time bootstrap enrollment link, `signCount` clone protection, HMAC-SHA256 `HttpOnly; SameSite=Strict` sessions, and CSRF + `Origin` enforcement.
  - Full live Admin CRUD for backends, callers, one-time virtual key generation/rotation, backup Passkey management, and `keyveil.yaml` export.
  - Opt-in pluggable persistence (`memory`, atomic `0600` `file`, serverless `gcp_secret_manager`, and `--features db` pure-Rust embedded `redb`).
  - Opt-in strictly **write-only** secret creation/rotation (`gcp` Secret Manager & restricted `file://` directory) with automatic cache eviction.
- **Developer experience:** CLI (`serve`, `keygen`, `check`, `schema`, `init`, `export`), generated Draft-07 JSON Schema, embedded light/dark Home Page (`/_keyveil`) and Passkey Admin UI (`/_keyveil/admin`), Prometheus metrics (`/_keyveil/metrics`), `FROM scratch` Dockerfile, Cloud Run and Kubernetes manifests.

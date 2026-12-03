# Deployment Profiles, Revocation Semantics & LiteLLM -> Gemini Migration Runbook

This guide covers practical deployment isolation for running Keyveil in front of trusted HTTPS upstreams (such as **LiteLLM -> Keyveil -> Google Gemini**), exact revocation behavior across replicas, cost vs. rate-limit responsibilities, safe migration/rotation, and verifying release builds.

---

## 1. Deployment Profiles & Trust Boundaries

Keyveil injects the real upstream credential by design. Response headers are scrubbed across **all** status codes (`2xx`–`5xx`), `4xx`/`5xx` error bodies are scrubbed (up to `scrub_max_bytes`), and `reject_upstream_redirects: true` blocks `3xx` redirects. However, **`2xx` response bodies and SSE streams are forwarded zero-copy without body scanning and are not guaranteed secret-free** — only configure trusted `https://` upstreams.

Choose the deployment profile that matches your threat model:

### Profile A — Same-Host / Sidecar Isolation

Keyveil runs alongside LiteLLM on the same VM or Kubernetes Pod (for example, separate containers or separate Linux UIDs where only Keyveil mounts the real upstream secret file with `0400` permissions).

| Protects Against | Does **NOT** Protect Against |
| --- | --- |
| Compromise of the LiteLLM application process (RCE inside LiteLLM, SSRF, prompt injection, plugin bugs) when running under a separate UID/container | Compromise of the **host OS / node root** or a privileged host administrator (can read locally mounted secret files or inspect Keyveil process memory) |
| Accidental credential leaks in LiteLLM debug logs, crash dumps, metrics, or exported app configs | A compromised or untrusted upstream echoing credentials inside a `200 OK` body/SSE stream |
| Unauthorized Gemini endpoints (Keyveil blocks `tunedModels`, `files`, `cachedContents`, `DELETE`, etc.) | Abuse of the stolen virtual key within its allowed methods/paths/RPM until revoked or expired |

### Profile B — Separate-Host / Separate-Identity Isolation (Recommended for Production)

Keyveil runs on a dedicated host, separate Kubernetes node pool, or standalone Cloud Run service with its **own cloud IAM identity** (e.g., a dedicated GCP Service Account holding `roles/secretmanager.secretAccessor` only on the required secrets). LiteLLM runs on a separate host/workload with **zero IAM access** to Secret Manager or the real upstream key.

| Protects Against | Does **NOT** Protect Against |
| --- | --- |
| Everything in Profile A, **plus** full root compromise of the LiteLLM host/node (attackers on the LiteLLM host still cannot read Secret Manager or Keyveil memory) | Compromise of **Keyveil's own host/runtime identity**, GCP Secret Manager / Cloud KMS admins, or an enrolled Passkey Admin |
| Secret material ever existing on disk on the application host | Untrusted upstreams echoing credentials in `200 OK` bodies/SSE streams |
| Cross-app secret exposure (each workload receives its own scoped virtual key or GCP SA OIDC binding) | Unbounded LLM token/dollar spend if upstream provider quotas are not set (see Section 3) |

---

## 2. Virtual-Key Revocation & Multi-Replica Convergence Semantics

### What Each Operation Actually Loads

| Trigger | What It Actually Loads | Effect on Peer Replicas |
| --- | --- | --- |
| **Process startup** | Reads the local YAML config file (`-c`); if `admin.enabled: true`, loads shared `StateStore` (`file`, `gcp_secret_manager`, `db`, `postgres`) which overrides `services` & `callers` | Each replica loads the latest state when it starts |
| **`SIGHUP`** | Rereads **only** the local YAML config file on its **currently mounted inode** when `admin.enabled: false`. Ignored with a warning when `admin.enabled: true` (does **not** reload shared Admin `StateStore`, and does **not** see host-replaced single-file Docker bind mounts!) | Affects only the signaled process — never refreshes peer replicas or shared Admin stores |
| **Admin API mutation (`/_keyveil/admin`)** | Persists to shared `StateStore` and atomically calls `AppState::reload()` on the **handling replica only** | Peer replicas do **not** auto-poll the shared `StateStore`; they converge only on restart/recreate |

### In-Flight Requests vs. New Requests

- Every incoming request snapshots `Arc<RuntimeState>` at request start.
- **New requests** arriving after `AppState::reload()` or container recreation immediately enforce the new configuration and reject revoked keys with `401 Unauthorized`.
- **Requests already in flight** (including long-lived SSE streams) keep their snapshotted `Arc<RuntimeState>` until they finish, hit `response_body_idle_timeout_secs`, disconnect, or drain during `SIGTERM` (`server.shutdown_timeout_secs`).

### Supported Convergence Procedure Across Replicas

1. **Docker Compose / Dokploy with single-file bind mounts:** Never rely on `SIGHUP` alone (host `mv` leaves containers pinned to the old inode). Follow [`docs/docker-dokploy-rotation-runbook.md`](docker-dokploy-rotation-runbook.md) to force-recreate **every** Keyveil container and verify the container ID changed.
2. **Multi-replica Cloud Run / Kubernetes (declarative YAML or shared Admin `StateStore`):** Roll/restart **every** serving replica so all old instances drain and terminate.
3. **Verify revocation per instance:** Send a test request with the old virtual key directly to **each** serving instance (reading the key via stdin/`curl -K -`, never CLI arguments) and confirm every instance returns `401 Unauthorized`.

### Opt-In Strict Policy Check (`keyveil check --strict`)

Before deploying or reloading a configuration, run the opt-in strict audit to catch non-expiring keys, overly broad permissions, missing HTTP rate limits, plaintext `http://` upstreams, `static://` secrets, or allowed `3xx` redirects:

```bash
keyveil check --strict -c /etc/keyveil/keyveil.yaml
```

Existing configurations remain 100% compatible when `--strict` is omitted (expiry is never silently imposed on existing installations). When `--strict` reports warnings, it prints the exact finding code and YAML remediation for each item and exits non-zero. See [`docs/docker-dokploy-rotation-runbook.md`](docker-dokploy-rotation-runbook.md#scheduled-virtual-key-expiry--renewal-procedure) for pairing `expires_at` with scheduled zero-downtime renewal.

---

## 3. Request Rate Limits, Token Quotas & Real Spending Controls

**Neither Keyveil's HTTP rate limits (`requests_per_minute` / `burst`) NOR provider token quotas (`TPM` / `RPD`) are hard dollar caps, and alerts-only Cloud Billing budgets do NOT stop spending.** A single multimodal prompt can consume tens of thousands of tokens under a low RPM cap, token pricing varies sharply across models/context lengths, and billing budget emails arrive after spend has already occurred.

| Control Layer | What It Actually Enforces | Still Applies If LiteLLM Is Compromised? |
| --- | --- | --- |
| **LiteLLM** (virtual keys, team budgets, model spend caps) | Per-user/team USD estimates, token accounting, prompt routing | **No** — controls inside LiteLLM can be bypassed if LiteLLM itself is compromised |
| **Keyveil** (`allow_methods`, `allow_paths`, `deny_paths`) | Blocks fine-tuning, file upload/exfiltration, corpora, context caching, `DELETE` | **Yes** — enforced outside LiteLLM on every request |
| **Keyveil** (`rate_limit` + `max_request_body_bytes`) | Caps HTTP request velocity (RPM/burst) and maximum single-request payload size (**not** a dollar cap) | **Yes** — bounds flood rate and per-request payload size |
| **Keyveil** (`expires_at` + revocation) | Bounds virtual-key lifetime without exposing the real Gemini key | **Yes** — revoking the virtual key cuts off LiteLLM once all replicas converge |
| **Google Cloud / Gemini API Quotas (TPM / RPD)** | Caps maximum token/request throughput per minute/day (bounds worst-case burn rate, **not** an exact dollar cap) | **Yes** — enforced by Google outside both LiteLLM and Keyveil |
| **Automated Billing Circuit Breaker** (Cloud Billing Pub/Sub budget notifications -> Cloud Function/Run that disables billing or zeroes quotas) | Automated hard stop when spend crosses a threshold (**alerts-only budgets do NOT stop spend**) | **Yes** — the only mechanism that automatically halts spend if LiteLLM is compromised |

---

## 4. Migration Runbook: LiteLLM -> Keyveil -> Gemini

Follow this sequence to migrate an existing LiteLLM -> Gemini deployment onto Keyveil **without printing secrets in shell arguments, command history, or logs**.

### Step 0 — Backup & Rollback Readiness
1. Snapshot your current LiteLLM configuration and deployment manifest/revision (store in your existing secret/config management system — do **not** copy plaintext API keys into git or world-readable `/tmp` files).
2. Note the exact rollback target: your previous LiteLLM revision ID (Cloud Run / Kubernetes / systemd backup config) and Keyveil image digest.

### Step 1 — Provision Keyveil with the Real Gemini Key
1. Store the real Gemini API key in GCP Secret Manager (e.g. `gcp://gemini-api-key`), Postgres encrypted vault (`pg://gemini-api-key`), or a `0400` root/keyveil-owned secret file (`file:///run/secrets/gemini_api_key`). Avoid passing secrets as CLI flags (`ps` visible) or printing them to stdout.
2. Generate a scoped virtual key for LiteLLM (the plaintext key prints once; copy it directly into your secret store for LiteLLM):
   ```bash
   keyveil keygen --prefix kvk_litellm --name litellm-gateway
   ```
3. Start from [`examples/keyveil.litellm-gemini.yaml`](../examples/keyveil.litellm-gemini.yaml):
   - Set `virtual_key_hash` to the generated `sha256:...` digest.
   - Set `expires_at` to a bounded rotation window (e.g., 30–90 days).
   - Keep `security.virtual_key_headers: ["x-goog-api-key"]`, `security.reject_upstream_redirects: true`, and narrow `allow_paths` / `deny_paths`.
4. Validate strict policy and secret connectivity before starting traffic:
   ```bash
   keyveil check --strict --test-secrets -c /etc/keyveil/keyveil.yaml
   ```
5. Start Keyveil and confirm build identity (no secrets or config exposed):
   ```bash
   curl -fsS http://127.0.0.1:8080/_keyveil/version
   ```

### Step 2 — Verify the Virtual-Key Path End-to-End
Keep the virtual key in an environment variable or file read via stdin/curl config (`-K -`) so it never appears in `ps` or shell history:
1. Verify non-streaming inference (`POST /v1beta/models/gemini-2.5-flash:generateContent`) returns `200 OK`.
2. Verify incremental SSE streaming (`POST /v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse`) streams chunks smoothly over HTTP/2.
3. Verify denied endpoints (`POST /v1beta/tunedModels`, `GET /v1beta/files`) return `403 Forbidden`.
4. Verify an invalid key returns `401 Unauthorized`.

### Step 3 — Cut Over LiteLLM & Remove the Original Gemini Credential
1. Update LiteLLM's Gemini model configuration to point `api_base` at Keyveil with `/v1beta` included (for example, `api_base: http://keyveil:8080/v1beta`, since LiteLLM appends `/models/<model>:generateContent` directly to `api_base`) and reference the virtual key secret (e.g. `os.environ/KEYVEIL_LITELLM_VIRTUAL_KEY`).
2. **Remove the original Gemini API key** from LiteLLM's environment variables, mounted secret volumes, and config files.
3. **Restart all LiteLLM worker processes / pods** so no in-memory worker still holds the old Gemini key.
4. Confirm live traffic flows through Keyveil (`keyveil_proxy_requests_total` increments in `/_keyveil/metrics`) and LiteLLM logs show healthy completions.

### Step 4 — Rotate & Revoke the Original Upstream Gemini Key
Because the original Gemini key previously lived inside LiteLLM's runtime (and potentially older logs or backups), treat it as exposed once cutover succeeds:
1. Create a **replacement Gemini API key** in Google Cloud Console (keep the old key active briefly during swap).
2. Write the replacement key into Keyveil's secret backend (new GCP Secret Manager version, `pg://` version, or atomic secret file swap — never via shell arguments).
3. Reload Keyveil (`SIGHUP` or wait for `cache_ttl_secs` / `retry_on_401` if revoking) and verify live LiteLLM -> Keyveil -> Gemini requests succeed with the replacement key.
4. **Delete / revoke the old Gemini API key** in Google Cloud Console and confirm traffic remains healthy.

### Step 5 — Rollback Procedure (If Needed)
- **Before Step 4 (old Gemini key still active):** Roll LiteLLM back to its previous revision/config snapshot and restart workers.
- **After Step 4 (old Gemini key revoked):** If you must bypass Keyveil temporarily, inject the *replacement* Gemini key into LiteLLM's secret store (never restore the revoked key), restart LiteLLM, and plan a fresh upstream rotation once Keyveil is restored.
- **To roll back Keyveil binary/container only:** Redeploy the previous pinned image digest (`ghcr.io/echaouchna/keyveil@sha256:...`) and verify `/_keyveil/version`.

---

## 5. Matching Release Tags, Image Digests, Revisions & Provenance

Every Keyveil binary and release container embeds its exact source revision without exposing configuration or secrets:

1. **Check the running binary or container revision:**
   ```bash
   # CLI binary
   keyveil --version
   # -> keyveil 0.1.0 (rev <12-char-git-sha>, features: default)

   # Running proxy HTTP endpoint (unauthenticated, build metadata only)
   curl -fsS http://127.0.0.1:8080/_keyveil/version
   # -> {"name":"keyveil","version":"0.1.0","git_sha":"<12-char-git-sha>","features":"default"}
   ```
2. **Match a release tag to its exact commit SHA:**
   ```bash
   git rev-list -n 1 v0.2.0
   ```
3. **Match a GHCR container image digest to its OCI revision label:**
   ```bash
   docker buildx imagetools inspect ghcr.io/echaouchna/keyveil:v0.2.0
   docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' ghcr.io/echaouchna/keyveil@sha256:<DIGEST>
   ```
   The `org.opencontainers.image.revision` label matches the full commit SHA of the tag, and `keyveil --version` / `/_keyveil/version` inside the container matches its 12-character prefix.
4. **Verify checksums and SLSA build provenance:**
   ```bash
   # Verify downloaded release archive & SPDX 2.3 SBOM checksums
   sha256sum -c SHA256SUMS.txt --ignore-missing

   # Verify GitHub SLSA v1.0 provenance attestation for a release archive or SBOM
   gh attestation verify keyveil-v0.2.0-x86_64-unknown-linux-musl.tar.gz --repo echaouchna/keyveil

   # Verify GitHub SLSA v1.0 provenance attestation for a GHCR container image digest
   gh attestation verify oci://ghcr.io/echaouchna/keyveil@sha256:<DIGEST> --repo echaouchna/keyveil
   ```

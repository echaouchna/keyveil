# Docker Compose & Dokploy Rotation Runbook (Single-File Bind Mounts)

This runbook covers safe key rotation and upgrade verification when Keyveil runs in Docker Compose or **Dokploy** with individual read-only file bind mounts (for example, `keyveil.yaml` and a host secret file such as `/run/secrets/gemini.key`).

---

## Why Single-File Bind Mounts Require Container Recreation

When Docker bind-mounts an individual file (`-v /host/path/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro` or `-v /host/path/gemini.key:/run/secrets/gemini.key:ro`), Linux binds the container path to the **inode** that existed when the container started.

If you atomically replace the file on the host (`mv file.tmp file`):
- The host filename now points to a **new inode**.
- The running Keyveil container remains pinned to the **old inode**.
- Sending `SIGHUP`, waiting for `secrets.cache_ttl_secs` to expire, triggering a `401` retry, or observing `200 OK` on `/_keyveil/readyz` **does NOT prove the new file was loaded** — Keyveil continues reading the old inode until the container is **recreated**.

> **Do NOT work around this by mounting an entire host secrets directory** merely to obtain live reload behavior. Keep minimal single-file read-only mounts (`0400`) and recreate Keyveil cleanly as documented below.

---

## Pre-Cutover: Pin & Verify the Fixed Image (`v0.2.0`, Not Reused `v0.1.0`)

Always cut and deploy a **new immutable version tag (recommended: `v0.2.0`)** rather than reusing or moving `v0.1.0`, so image digests, `SHA256SUMS.txt`, SPDX SBOMs, and SLSA provenance attestations remain unambiguous.

Before upgrading Dokploy, verify the exact image digest and embedded source revision:

```bash
TAG="v0.2.0"
IMAGE="ghcr.io/echaouchna/keyveil:${TAG}"

# 1. Resolve the immutable multi-arch manifest digest
DIGEST="$(docker buildx imagetools inspect "$IMAGE" --format '{{json .Manifest.Digest}}' | tr -d '"')"
PINNED_IMAGE="ghcr.io/echaouchna/keyveil@${DIGEST}"
echo "Pinned image: $PINNED_IMAGE"

# 2. Verify SLSA v1.0 build provenance attestation for that exact digest
gh attestation verify "oci://${PINNED_IMAGE}" --repo echaouchna/keyveil

# 3. Verify OCI revision label matches the Git release tag commit
docker pull "$PINNED_IMAGE"
TAG_COMMIT="$(git ls-remote https://github.com/echaouchna/keyveil.git "refs/tags/${TAG}^{}" "refs/tags/${TAG}" | tail -n1 | awk '{print $1}')"
IMG_REV="$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$PINNED_IMAGE")"
echo "Tag commit:     $TAG_COMMIT"
echo "Image revision: $IMG_REV"
test "$TAG_COMMIT" = "$IMG_REV" && echo "REVISION_MATCH_OK"

# 4. Verify the binary inside the container reports the matching 12-char revision
docker run --rm "$PINNED_IMAGE" --version
```

Pin Dokploy / Docker Compose to `ghcr.io/echaouchna/keyveil@sha256:...` (not `:latest`), and after deployment confirm `/_keyveil/version` returns the expected `git_sha`:

```bash
curl -fsS http://127.0.0.1:8080/_keyveil/version
# Expected: {"name":"keyveil","version":"0.2.0","git_sha":"<12-char-prefix-of-TAG_COMMIT>","features":"default"}
```

---

## Recreating Only Keyveil (Docker Compose & Dokploy)

### Docker Compose (recreates only Keyveil, preserves all volumes and peer containers)

```bash
# Record old container ID before recreating
OLD_ID="$(docker compose ps -q keyveil)"
echo "Before: $OLD_ID"

# Force-recreate ONLY keyveil (never passes -v / --volumes; leaves LiteLLM & DB untouched)
docker compose up -d --no-deps --force-recreate keyveil

# Verify a NEW container ID is running
NEW_ID="$(docker compose ps -q keyveil)"
echo "After:  $NEW_ID"
test -n "$NEW_ID" && test "$OLD_ID" != "$NEW_ID" && echo "CONTAINER_REPLACED_OK"
docker inspect --format 'id={{.Id}} started={{.State.StartedAt}}' "$NEW_ID"
```

### Dokploy (distinguishing a real container replacement from a no-op redeploy)

In Dokploy, clicking **Redeploy** when neither the image tag nor Compose spec changed can result in a **no-op** where Docker keeps the existing container and its old file-mount inodes.

Always verify container replacement explicitly on the Dokploy host:

```bash
# 1. Before triggering Dokploy redeploy, record the running Keyveil container ID
OLD_ID="$(docker ps --filter 'label=com.docker.compose.service=keyveil' --format '{{.ID}}')"
echo "Old Keyveil container: $OLD_ID"

# 2. Trigger container replacement:
#    - Prefer running `docker compose -p <dokploy-project> up -d --no-deps --force-recreate keyveil`
#      on the host, OR in Dokploy update the pinned image digest / rotation annotation and Redeploy.

# 3. Verify the container ID ACTUALLY changed (NO-GO if identical!)
NEW_ID="$(docker ps --filter 'label=com.docker.compose.service=keyveil' --format '{{.ID}}')"
echo "New Keyveil container: $NEW_ID"
test -n "$NEW_ID" && test "$OLD_ID" != "$NEW_ID" && echo "CONTAINER_REPLACED_OK"
docker inspect --format 'id={{.Id}} started={{.State.StartedAt}}' "$NEW_ID"
```

---

## Operation 1 — Rotating a Virtual Caller Key (Zero-Downtime Staged Procedure)

Keyveil allows **multiple `callers:` entries** bound to the same backend service. Staging a second caller entry lets you rotate LiteLLM's virtual key with **zero downtime** (if you instead overwrite a single caller's `virtual_key_hash` in place, expect a brief cutover window between recreating Keyveil and restarting LiteLLM).

### Step 1 — Generate the replacement virtual key
```bash
# Generates a fresh random key + sha256 hash locally without writing it to shell history
docker run --rm "$PINNED_IMAGE" keygen --prefix kvk_litellm --name litellm-gateway-v2
```
Store the plaintext `kvk_litellm_...` directly in your secret store for LiteLLM (never pass it in CLI flags or commit it to git).

### Step 2 — Stage the replacement caller alongside the old caller
Edit `keyveil.yaml` (atomically via `keyveil.yaml.tmp` -> `mv`) to **keep** `litellm-gateway-v1` and **add** `litellm-gateway-v2` with the same service binding, `allow_methods`, `allow_paths`, `deny_paths`, `rate_limit`, and a fresh `expires_at` (e.g., 30–90 days out).

Validate strict policy before touching the container:
```bash
docker run --rm -v /etc/keyveil/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro \
  "$PINNED_IMAGE" check --strict -c /etc/keyveil/keyveil.yaml
```

### Step 3 — Force-recreate Keyveil and verify new container ID
Run the Compose or Dokploy recreation procedure above and confirm `OLD_ID != NEW_ID`.

### Step 4 — Switch LiteLLM to the v2 virtual key and verify
1. Update LiteLLM's secret/environment with the v2 virtual key and restart all LiteLLM workers.
2. Verify LiteLLM requests succeed (`200 OK`) and Keyveil structured logs show `caller="litellm-gateway-v2"`.

### Step 5 — Revoke the old caller and verify `401` on EVERY serving instance
1. Remove `litellm-gateway-v1` from `keyveil.yaml` (atomically on host) and re-run `keyveil check --strict`.
2. Force-recreate **every** Keyveil container/replica and verify every container ID changed.
3. Verify the old key receives **`401 Unauthorized`** on **every** serving instance (read the key via `curl -K -` from stdin/file rather than a command-line argument):
   ```bash
   # Repeat for each serving Keyveil instance URL
   printf 'header = "x-goog-api-key: %s"\n' "$OLD_KEY_FROM_FILE" | \
     curl -s -o /dev/null -w '%{http_code}\n' -K - http://127.0.0.1:8080/v1beta/models
   # Expected: 401
   ```
   *(Note: requests already in flight on an old container drain during `SIGTERM` up to `server.shutdown_timeout_secs`; all new requests on recreated containers immediately reject the old key.)*

### Rollback (Virtual Caller Key)
- **Before Step 5 (v1 still in `keyveil.yaml`):** Repoint LiteLLM back to the v1 virtual key secret and restart LiteLLM workers.
- **After Step 5 (v1 removed):** Restore the backed-up `keyveil.yaml` containing v1, force-recreate Keyveil, verify container ID changed, and restart LiteLLM with v1 (only if v1 was not compromised).

---

## Operation 2 — Rotating an Upstream Provider Key (e.g., Gemini API Key)

### Step 1 — Create the replacement key while the old key remains valid
Create a new Gemini API key in Google Cloud Console (with identical API restrictions). Do **not** delete or revoke the old key yet.

### Step 2 — Atomically replace the host secret file preserving owner & mode
Never pass the key in command arguments (`ps` visible) or print it to stdout/logs:

```bash
SRC="/etc/keyveil/secrets/gemini.key"
BACKUP_META="$(stat -c '%a %u:%g' "$SRC")"
echo "Existing file permissions & owner: $BACKUP_META"

OWNER_UID="$(stat -c '%u' "$SRC")"
OWNER_GID="$(stat -c '%g' "$SRC")"
MODE="$(stat -c '%a' "$SRC")"

# Read replacement key silently from terminal (no echo, not in shell history or argv)
umask 077
printf 'Paste replacement provider key and press Enter: ' > /dev/tty
IFS= read -rs NEW_PROVIDER_KEY < /dev/tty
printf '\n' > /dev/tty

printf '%s' "$NEW_PROVIDER_KEY" | \
  install -m "$MODE" -o "$OWNER_UID" -g "$OWNER_GID" /dev/stdin "${SRC}.tmp"
unset NEW_PROVIDER_KEY

# Atomic swap on host (creates new inode)
mv -f "${SRC}.tmp" "$SRC"
```

### Step 3 — Force-recreate ONLY Keyveil and confirm container ID changed
Run the Compose or Dokploy recreation procedure above (`docker compose up -d --no-deps --force-recreate keyveil`) and verify `OLD_ID != NEW_ID`.

### Step 4 — Verify Keyveil is actually using the replacement key (NOT just `200 OK`)
While both the old and new provider keys are valid, a `200 OK` response alone **does NOT prove** Keyveil loaded the new key! Gather concrete evidence before revoking the old key:

1. **If the provider exposes per-key usage/telemetry** (e.g., per-key request counters, last-used timestamp, or Cloud Audit / API key metrics):
   - Send a live test request through LiteLLM -> Keyveil and confirm the **new key ID** records usage while the **old key ID** receives zero new requests.
2. **If the provider does NOT expose per-key usage** (common with Gemini Developer API keys):
   - **Evidence 1 (Container replaced):** Confirm `OLD_ID != NEW_ID` and `StartedAt` is after the host `mv` timestamp.
   - **Evidence 2 (Inode + digest convergence without printing the secret):** On the Docker host, compare the host file's inode and SHA-256 hash against the file visible inside Keyveil's mount namespace (`/proc/<pid>/root/...` works even on `FROM scratch` images with no shell):
     ```bash
     KV_PID="$(docker inspect --format '{{.State.Pid}}' "$NEW_ID")"
     HOST_INO="$(stat -c '%i' "$SRC")"
     CONT_INO="$(sudo stat -c '%i' "/proc/${KV_PID}/root/run/secrets/gemini.key")"
     HOST_SHA="$(sha256sum "$SRC" | awk '{print $1}')"
     CONT_SHA="$(sudo sha256sum "/proc/${KV_PID}/root/run/secrets/gemini.key" | awk '{print $1}')"
     test "$HOST_INO" = "$CONT_INO" && test "$HOST_SHA" = "$CONT_SHA" && echo "SECRET_MOUNT_VERIFIED_OK"
     ```
   - **Evidence 3 (Live functional test):** Confirm a non-streaming and streaming request through LiteLLM -> Keyveil returns `200 OK` after recreation (proving the new file parses cleanly and authenticates upstream).

### Step 5 — Revoke the old provider key and re-test immediately
1. Only after Step 4 passes, **revoke or delete the old Gemini API key** in Google Cloud Console (if the provider supports temporarily restricting/disabling before permanent deletion, disable first).
2. **Immediately re-test** a live LiteLLM -> Keyveil -> Gemini completion and SSE stream (`200 OK` with the old key revoked is final proof the replacement key is active).

### Rollback (Upstream Provider Key)
- **Before Step 5 (old key still valid):** Restore the previous secret file (from your encrypted backup/secret manager, preserving owner and `0400` mode via `install` + `mv`), force-recreate Keyveil, verify `OLD_ID != NEW_ID` and inode convergence, and re-test.
- **After Step 5 (old key revoked):** You cannot roll back to a revoked key. Create a fresh provider key, write it atomically via Step 2, force-recreate Keyveil, verify inode convergence, and test live traffic.

---

## Scheduled Virtual-Key Expiry & Renewal Procedure

`expires_at` is **opt-in** (existing configurations without `expires_at` continue to run unchanged unless you opt into `keyveil check --strict`). When you set `expires_at` on a caller:

1. Pick a rotation window (e.g., 30–90 days) and schedule a renewal reminder **14 days before `expires_at`**.
2. Run **Operation 1 (Staged Virtual Caller Key Rotation)** above to add `<caller>-v2` with the next `expires_at`, recreate Keyveil, switch LiteLLM, remove `<caller>-v1`, recreate Keyveil, and confirm v1 returns `401`.
3. Never rely on silent expiry without an alerting/calendar trigger — expired keys return `401 Unauthorized` immediately at the UTC timestamp in `expires_at`.

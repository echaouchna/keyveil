#!/usr/bin/env bash
# Deterministic Docker Compose integration test for single-file read-only bind-mount rotation.
#
# Verifies:
#   1. Baseline: caller A succeeds, mock upstream observes provider key A.
#   2. Config-only atomic host replacement: SIGHUP alone is INSUFFICIENT (old inode pinned);
#      `docker compose up -d --no-deps --force-recreate keyveil` changes container ID,
#      caller B succeeds, caller A gets 401, upstream still observes provider key A.
#   3. Secret-only atomic host replacement: cache TTL expiry + SIGHUP alone is INSUFFICIENT
#      (old inode pinned); force-recreate changes container ID, caller B succeeds,
#      mock upstream now observes provider key B (not A), caller A still gets 401.
#   4. Captured logs across all container lifetimes contain NONE of the 4 synthetic credentials.
set -euo pipefail

KEYVEIL_IMAGE="${KEYVEIL_IMAGE:-keyveil:ci}"
PROJECT="kvrot$$"
TMP_DIR="$(mktemp -d)"
ALL_LOGS="$TMP_DIR/all_keyveil.log"
touch "$ALL_LOGS"

cleanup() {
  docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" down --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PROVIDER_KEY_A="AIzaSySyntheticProviderKey_ALPHA_11111"
PROVIDER_KEY_B="AIzaSySyntheticProviderKey_BETA_22222"

echo "==> 1. Generating synthetic virtual keys A & B using $KEYVEIL_IMAGE"
GEN_A="$(docker run --rm "$KEYVEIL_IMAGE" keygen --prefix kvk_a --name caller-a --json)"
CALLER_A_KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key"])' <<<"$GEN_A")"
CALLER_A_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key_hash"])' <<<"$GEN_A")"

GEN_B="$(docker run --rm "$KEYVEIL_IMAGE" keygen --prefix kvk_b --name caller-b --json)"
CALLER_B_KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key"])' <<<"$GEN_B")"
CALLER_B_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key_hash"])' <<<"$GEN_B")"

write_config_atomically() {
  local caller_name="$1"
  local caller_hash="$2"
  local tmp_file="$TMP_DIR/keyveil.yaml.tmp"
  cat > "$tmp_file" <<YAML
version: "1"
server:
  listen: "0.0.0.0:8080"
  log_format: json
security:
  virtual_key_headers: ["x-goog-api-key"]
  scrub_error_responses: true
  scrub_response_headers: true
  reject_upstream_redirects: true
secrets:
  cache_ttl_secs: 1
  retry_on_401: true
services:
  gemini:
    upstream: "http://mock-upstream:9000"
    secret: "file:///run/secrets/provider.key"
    inject:
      type: header
      name: "x-goog-api-key"
      prefix: ""
callers:
  - name: "${caller_name}"
    virtual_key_hash: "${caller_hash}"
    expires_at: "2029-01-01T00:00:00Z"
    rate_limit:
      requests_per_minute: 600
      burst: 100
    services:
      - service: gemini
        allow_methods: ["POST"]
        allow_paths: ["/v1beta/models/*:generateContent"]
YAML
  chmod 0444 "$tmp_file"
  mv -f "$tmp_file" "$TMP_DIR/keyveil.yaml"
}

write_secret_atomically() {
  local val="$1"
  local tmp_file="$TMP_DIR/provider.key.tmp"
  printf '%s' "$val" > "$tmp_file"
  chmod 0444 "$tmp_file"
  mv -f "$tmp_file" "$TMP_DIR/provider.key"
}

echo "==> 2. Writing initial individual host files (caller A + provider key A)"
write_config_atomically "caller-a" "$CALLER_A_HASH"
write_secret_atomically "$PROVIDER_KEY_A"

cat > "$TMP_DIR/mock_upstream.py" <<'PY'
import http.server, json, os, sys

KEY_A = os.environ["PROVIDER_KEY_A"]
KEY_B = os.environ["PROVIDER_KEY_B"]
FORBIDDEN = [os.environ["CALLER_A_KEY"], os.environ["CALLER_B_KEY"]]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length else b""
        raw = str(self.headers) + " " + self.path
        for f in FORBIDDEN:
            if f in raw:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'{"error":"leaked_virtual_key"}')
                return

        got = self.headers.get("x-goog-api-key", "")
        if got == KEY_A:
            label = "provider_key_a"
        elif got == KEY_B:
            label = "provider_key_b"
        else:
            label = "unknown"

        body = json.dumps({"observed_provider_key": label}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("[mock-upstream] " + (fmt % args) + "\n")

http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
PY
chmod 0444 "$TMP_DIR/mock_upstream.py"

cat > "$TMP_DIR/docker-compose.yml" <<YAML
services:
  mock-upstream:
    image: python:3.12-alpine
    command: ["python3", "/mock_upstream.py"]
    environment:
      PROVIDER_KEY_A: "${PROVIDER_KEY_A}"
      PROVIDER_KEY_B: "${PROVIDER_KEY_B}"
      CALLER_A_KEY: "${CALLER_A_KEY}"
      CALLER_B_KEY: "${CALLER_B_KEY}"
    volumes:
      - ${TMP_DIR}/mock_upstream.py:/mock_upstream.py:ro
    healthcheck:
      test: ["CMD", "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/healthz')"]
      interval: 1s
      timeout: 2s
      retries: 15

  keyveil:
    image: ${KEYVEIL_IMAGE}
    command: ["serve", "-c", "/etc/keyveil/keyveil.yaml"]
    depends_on:
      mock-upstream:
        condition: service_healthy
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    volumes:
      - ${TMP_DIR}/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro
      - ${TMP_DIR}/provider.key:/run/secrets/provider.key:ro
    ports:
      - "127.0.0.1:18090:8080"
YAML

wait_ready() {
  for _ in $(seq 1 30); do
    if curl -sf http://127.0.0.1:18090/_keyveil/healthz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "Keyveil failed to become ready"
  docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" logs keyveil || true
  return 1
}

call_proxy() {
  local key="$1"
  local out_body="$TMP_DIR/resp.json"
  # Pass key via curl -K stdin (never in process argv)
  local code
  code="$(printf 'header = "x-goog-api-key: %s"\n' "$key" | \
    curl -s -o "$out_body" -w '%{http_code}' -K - -X POST \
    http://127.0.0.1:18090/v1beta/models/gemini-2.5-flash:generateContent)"
  echo "$code $(cat "$out_body")"
}

echo "==> 3. Starting stack (individual read-only file bind mounts)"
docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" up -d >/dev/null
wait_ready
ID1="$(docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" ps -q keyveil)"
echo "Container #1 ID: $ID1"

# Baseline assertions
RES_A1="$(call_proxy "$CALLER_A_KEY")"
echo "Baseline caller A: $RES_A1"
grep -q '^200 .*"provider_key_a"' <<<"$RES_A1"
RES_B1="$(call_proxy "$CALLER_B_KEY")"
echo "Baseline caller B: $RES_B1"
grep -q '^401 ' <<<"$RES_B1"

echo "==> 4. TEST A (Config-only rotation): atomically replace keyveil.yaml (caller A -> caller B)"
write_config_atomically "caller-b" "$CALLER_B_HASH"

# Send SIGHUP and prove SIGHUP alone is INSUFFICIENT on single-file Docker bind mounts
docker kill -s HUP "$ID1" >/dev/null
sleep 1
RES_A_HUP="$(call_proxy "$CALLER_A_KEY")"
RES_B_HUP="$(call_proxy "$CALLER_B_KEY")"
echo "After host mv + SIGHUP (old inode pinned): caller A=$RES_A_HUP | caller B=$RES_B_HUP"
grep -q '^200 .*"provider_key_a"' <<<"$RES_A_HUP"
grep -q '^401 ' <<<"$RES_B_HUP"

# Capture logs from Container #1 before recreating
docker logs "$ID1" >> "$ALL_LOGS" 2>&1 || true

# Force-recreate ONLY keyveil (exact runbook command, preserves peer containers & volumes)
docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" up -d --no-deps --force-recreate keyveil >/dev/null
wait_ready
ID2="$(docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" ps -q keyveil)"
echo "Container #2 ID: $ID2"
test "$ID1" != "$ID2"

RES_B2="$(call_proxy "$CALLER_B_KEY")"
RES_A2="$(call_proxy "$CALLER_A_KEY")"
echo "After config-only force-recreate: caller B=$RES_B2 | caller A=$RES_A2"
grep -q '^200 .*"provider_key_a"' <<<"$RES_B2"
grep -q '^401 ' <<<"$RES_A2"

echo "==> 5. TEST B (Secret-only rotation): atomically replace provider.key (provider key A -> B)"
write_secret_atomically "$PROVIDER_KEY_B"

# Wait past cache_ttl_secs=1 AND send SIGHUP; prove neither loads the new host inode
sleep 2
docker kill -s HUP "$ID2" >/dev/null
sleep 1
RES_B_SECRET_HUP="$(call_proxy "$CALLER_B_KEY")"
echo "After secret host mv + TTL expiry + SIGHUP (old inode pinned): $RES_B_SECRET_HUP"
grep -q '^200 .*"provider_key_a"' <<<"$RES_B_SECRET_HUP"

# Capture logs from Container #2 before recreating
docker logs "$ID2" >> "$ALL_LOGS" 2>&1 || true

# Force-recreate ONLY keyveil
docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" up -d --no-deps --force-recreate keyveil >/dev/null
wait_ready
ID3="$(docker compose -p "$PROJECT" -f "$TMP_DIR/docker-compose.yml" ps -q keyveil)"
echo "Container #3 ID: $ID3"
test "$ID2" != "$ID3"

RES_B3="$(call_proxy "$CALLER_B_KEY")"
RES_A3="$(call_proxy "$CALLER_A_KEY")"
echo "After secret-only force-recreate: caller B=$RES_B3 | caller A=$RES_A3"
grep -q '^200 .*"provider_key_b"' <<<"$RES_B3"
grep -q '^401 ' <<<"$RES_A3"

# Capture logs from Container #3
docker logs "$ID3" >> "$ALL_LOGS" 2>&1 || true

echo "==> 6. Verifying zero credential leakage in captured Keyveil logs across all 3 containers"
for secret_val in "$CALLER_A_KEY" "$CALLER_B_KEY" "$PROVIDER_KEY_A" "$PROVIDER_KEY_B"; do
  if grep -Fq "$secret_val" "$ALL_LOGS"; then
    echo "FAIL: Synthetic credential leaked into Keyveil container logs!"
    exit 1
  fi
done

echo "PASS: Docker single-file bind-mount rotation E2E verified (config-only, secret-only, SIGHUP inode proof, zero log leaks)!"

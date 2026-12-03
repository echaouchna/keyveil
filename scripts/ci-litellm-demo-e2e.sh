#!/usr/bin/env bash
# End-to-end test of examples/litellm-gemini-demo using the REAL LiteLLM container,
# Keyveil built from the current checkout, and a local mock Gemini upstream (zero real credentials).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEYVEIL_IMAGE="${KEYVEIL_IMAGE:-keyveil:e2e-ci}"
LITELLM_IMAGE="${LITELLM_IMAGE:-ghcr.io/berriai/litellm:main-stable}"
NET_NAME="keyveil-e2e-$$"
MOCK_NAME="kv-e2e-mock-$$"
KV_NAME="kv-e2e-proxy-$$"
LLM_NAME="kv-e2e-litellm-$$"
TMP_DIR="$(mktemp -d)"

cleanup() {
  docker rm -f "$LLM_NAME" "$KV_NAME" "$MOCK_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

REAL_SYNTHETIC_KEY="AIzaSySyntheticE2ERealGeminiKey_DO_NOT_USE"
LITELLM_MASTER="sk-e2e-litellm-master"

echo "==> 1. Generating synthetic virtual key using Keyveil image ($KEYVEIL_IMAGE)"
KEYGEN_JSON="$(docker run --rm "$KEYVEIL_IMAGE" keygen --prefix kvk_e2e --name litellm-demo --json)"
VIRTUAL_KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key"])' <<<"$KEYGEN_JSON")"
VIRTUAL_HASH="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual_key_hash"])' <<<"$KEYGEN_JSON")"

echo "==> 2. Preparing demo config from examples/litellm-gemini-demo/keyveil.yaml"
sed \
  -e "s|https://generativelanguage.googleapis.com|http://mock-gemini:9000|g" \
  -e "s|sha256:0000000000000000000000000000000000000000000000000000000000000001|${VIRTUAL_HASH}|g" \
  "$ROOT_DIR/examples/litellm-gemini-demo/keyveil.yaml" > "$TMP_DIR/keyveil.yaml"

echo "==> 3. Writing local mock Gemini upstream"
cat > "$TMP_DIR/mock_gemini.py" <<'PY'
import http.server, json, os, sys

REAL_KEY = os.environ["EXPECTED_REAL_KEY"]
FORBIDDEN_VK = os.environ["FORBIDDEN_VIRTUAL_KEY"]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length else b""

        # Verify virtual key was NEVER forwarded upstream
        raw_hdrs = str(self.headers) + " " + self.path
        if FORBIDDEN_VK in raw_hdrs:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"LEAKED_VIRTUAL_KEY")
            return

        # Verify real synthetic Gemini key was injected in x-goog-api-key
        if self.headers.get("x-goog-api-key") != REAL_KEY:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"MISSING_REAL_KEY")
            return

        if self.path.startswith("/v1beta/models/gemini-2.5-flash:streamGenerateContent"):
            chunk1 = json.dumps({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "stream-ok"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2, "totalTokenCount": 5},
            })
            payload = f"data: {chunk1}\n\n".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/v1beta/models/gemini-2.5-flash:generateContent":
            body = json.dumps({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "Hello from mock Gemini"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 4, "totalTokenCount": 7},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(f"UNEXPECTED_PATH:{self.path}".encode("utf-8"))

    def log_message(self, fmt, *args):
        sys.stderr.write("[mock-gemini] " + (fmt % args) + "\n")

http.server.ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
PY

echo "==> 4. Starting isolated network + mock-gemini + keyveil + REAL LiteLLM container"
docker network create "$NET_NAME" >/dev/null

docker run -d --name "$MOCK_NAME" --network "$NET_NAME" --network-alias mock-gemini \
  -e EXPECTED_REAL_KEY="$REAL_SYNTHETIC_KEY" \
  -e FORBIDDEN_VIRTUAL_KEY="$VIRTUAL_KEY" \
  -v "$TMP_DIR/mock_gemini.py:/mock_gemini.py:ro" \
  python:3.12-alpine python3 /mock_gemini.py >/dev/null

docker run -d --name "$KV_NAME" --network "$NET_NAME" --network-alias keyveil \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -e GEMINI_API_KEY="$REAL_SYNTHETIC_KEY" \
  -v "$TMP_DIR/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro" \
  -p 127.0.0.1:18080:8080 \
  "$KEYVEIL_IMAGE" serve -c /etc/keyveil/keyveil.yaml >/dev/null

docker run -d --name "$LLM_NAME" --network "$NET_NAME" \
  -e KEYVEIL_LITELLM_VIRTUAL_KEY="$VIRTUAL_KEY" \
  -e LITELLM_MASTER_KEY="$LITELLM_MASTER" \
  -v "$ROOT_DIR/examples/litellm-gemini-demo/litellm_config.yaml:/app/config.yaml:ro" \
  -p 127.0.0.1:14000:4000 \
  "$LITELLM_IMAGE" --config /app/config.yaml --port 4000 >/dev/null

echo "==> 5. Waiting for Keyveil and LiteLLM readiness..."
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18080/_keyveil/healthz >/dev/null; then break; fi
  sleep 1
done
curl -sf http://127.0.0.1:18080/_keyveil/version && echo ""

READY=0
for _ in $(seq 1 90); do
  if curl -sf http://127.0.0.1:14000/health/liveliness >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done
if [ "$READY" -ne 1 ]; then
  echo "LiteLLM failed to become ready. Logs:"
  docker logs "$LLM_NAME" || true
  exit 1
fi

echo "==> 6. Testing real LiteLLM non-streaming POST /v1/chat/completions -> Keyveil -> mock-gemini"
RESP_NONSTREAM="$(curl -fsS http://127.0.0.1:14000/v1/chat/completions \
  -H "Authorization: Bearer $LITELLM_MASTER" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-2.5-flash","messages":[{"role":"user","content":"hi"}]}')"
echo "$RESP_NONSTREAM"
grep -q "Hello from mock Gemini" <<<"$RESP_NONSTREAM"

echo "==> 7. Testing real LiteLLM streaming SSE POST /v1/chat/completions -> Keyveil -> mock-gemini"
RESP_STREAM="$(curl -fsS -N http://127.0.0.1:14000/v1/chat/completions \
  -H "Authorization: Bearer $LITELLM_MASTER" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-2.5-flash","stream":true,"messages":[{"role":"user","content":"hi"}]}')"
echo "$RESP_STREAM"
grep -q "stream-ok" <<<"$RESP_STREAM"

echo "==> 8. Verifying zero GEMINI_API_KEY inside LiteLLM container & 403 on denied endpoint"
if docker exec "$LLM_NAME" env | grep -qiE "GEMINI_API_KEY|${REAL_SYNTHETIC_KEY}"; then
  echo "FAIL: Real Gemini key found inside LiteLLM container!"
  exit 1
fi

DENIED_STATUS="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/v1beta/tunedModels -H "x-goog-api-key: $VIRTUAL_KEY")"
echo "Denied endpoint status: $DENIED_STATUS"
test "$DENIED_STATUS" = "403"

echo "PASS: Real LiteLLM -> Keyveil -> mock-gemini E2E verified!"

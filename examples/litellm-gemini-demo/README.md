# 5-Minute Demo: LiteLLM -> Keyveil -> Google Gemini

Run LiteLLM without ever giving the LiteLLM container your real Gemini API key.

## 1. Generate a virtual key for LiteLLM

```bash
cd examples/litellm-gemini-demo
cp .env.example .env

# Prints the plaintext virtual key once + its sha256 digest
docker run --rm ghcr.io/echaouchna/keyveil:latest \
  keygen --prefix kvk_litellm --name litellm-demo
```

- Paste the `sha256:...` digest into `keyveil.yaml` (`callers[0].virtual_key_hash`).
- Put the plaintext `kvk_litellm_...` into `.env` (`KEYVEIL_LITELLM_VIRTUAL_KEY`).
- Put your real Gemini API key into `.env` (`GEMINI_API_KEY`).

## 2. Validate strict policy & start the stack

```bash
docker run --rm -v "$PWD/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro" \
  ghcr.io/echaouchna/keyveil:latest check --strict -c /etc/keyveil/keyveil.yaml

docker compose up -d
```

## 3. Call Gemini through LiteLLM (non-streaming & SSE streaming)

```bash
# Non-streaming
curl -s http://127.0.0.1:4000/v1/chat/completions \
  -H "Authorization: Bearer sk-litellm-local-demo" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-2.5-flash","messages":[{"role":"user","content":"Say hello in 5 words"}]}'

# Streaming SSE
curl -N http://127.0.0.1:4000/v1/chat/completions \
  -H "Authorization: Bearer sk-litellm-local-demo" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-2.5-flash","stream":true,"messages":[{"role":"user","content":"Count 1 to 5"}]}'
```

## 4. Verify the isolation

```bash
# 1. LiteLLM container has ZERO real Gemini credentials
docker compose exec litellm env | grep -i gemini || echo "Confirmed: no GEMINI_API_KEY in litellm"

# 2. Denied Gemini endpoints return 403 Forbidden (never reach Google)
curl -i http://127.0.0.1:8080/v1beta/tunedModels \
  -H "x-goog-api-key: $(grep '^KEYVEIL_LITELLM_VIRTUAL_KEY=' .env | cut -d= -f2-)"

# 3. Inspect Keyveil's build revision (exposes zero config or secrets)
curl -s http://127.0.0.1:8080/_keyveil/version
```

> **Production note:** This demo uses same-host Docker Compose isolation (Profile A). For production deployments where you cannot trust the LiteLLM host, move Keyveil to a separate host/Cloud Run service with its own GCP Secret Manager IAM identity (Profile B) and set Google Cloud Gemini API quotas for hard token/spend caps. See [`docs/deployment-profiles-and-runbook.md`](../../docs/deployment-profiles-and-runbook.md).

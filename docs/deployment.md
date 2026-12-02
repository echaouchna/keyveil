# Deployment Guide

Keyveil is a single stateless binary with zero external runtime dependencies. It runs identically on a laptop, in Docker, on Google Cloud Run, or in Kubernetes.

---

## 1. Local Machine (macOS / Linux)

```bash
# Build a compact release binary
cargo build --release

# Scaffold config & virtual key
./target/release/keyveil init -o keyveil.yaml

# Validate config + secret providers
./target/release/keyveil check -c keyveil.yaml --test-secrets

# Serve
./target/release/keyveil serve -c keyveil.yaml --listen 127.0.0.1:8080
```

### Zero-Downtime Hot Reload (Unix)

Edit `keyveil.yaml` and send `SIGHUP`:

```bash
kill -HUP <pid>
```

Keyveil parses and validates the new file first; if invalid, the previous configuration stays active with zero downtime.

---

## 2. Docker (`FROM scratch`, ~10 MB)

```bash
docker build -t keyveil:latest .

docker run --rm -p 8080:8080 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -v "$PWD/keyveil.yaml:/etc/keyveil/keyveil.yaml:ro" \
  -e KEYVEIL_CONFIG=/etc/keyveil/keyveil.yaml \
  keyveil:latest
```

Or run the instant local demo:

```bash
docker compose up --build
```

---

## 3. Google Cloud Run (Recommended for GCP)

Keyveil automatically:
- Binds to `0.0.0.0:$PORT` when the Cloud Run `PORT` environment variable is set.
- Acquires Google OAuth2 tokens for `gcp://` secrets directly from the Cloud Run Metadata Server (no JSON key files needed).
- Accepts caller GCP Service Account OIDC tokens on both `Authorization` and `X-Serverless-Authorization`.
- Drains active requests cleanly on `SIGTERM`.

### Setup Steps

1. Create a dedicated runtime Service Account:
   ```bash
   gcloud iam service-accounts create keyveil-runtime \
     --display-name="Keyveil Reverse Proxy"
   ```
2. Grant `roles/secretmanager.secretAccessor` only on the required secrets (plus `keyveil-config`):
   ```bash
   gcloud secrets add-iam-policy-binding my-api-secret \
     --member="serviceAccount:keyveil-runtime@${PROJECT_ID}.iam.gserviceaccount.com" \
     --role="roles/secretmanager.secretAccessor"
   ```
3. Store `keyveil.yaml` in Secret Manager (`keyveil-config`) and deploy:
   ```bash
   PROJECT_ID=my-proj REGION=europe-west1 ./deploy/cloud-run/deploy.sh
   ```
   Or apply the Knative manifest in `deploy/cloud-run/service.yaml`.

---

## 4. Kubernetes / GKE

Manifests are provided in `deploy/kubernetes/`:
- `deployment.yaml`: non-root UID `65532`, read-only root filesystem, `drop: ["ALL"]`, readiness (`/_keyveil/readyz`) and liveness (`/_keyveil/healthz`) probes, Prometheus scrape annotations (`/_keyveil/metrics`).
- `service.yaml`: internal `ClusterIP` service.

On GKE with Workload Identity, annotate the Kubernetes `ServiceAccount` with `iam.gke.io/gcp-service-account: keyveil-runtime@PROJECT.iam.gserviceaccount.com` so `gcp://` secrets resolve automatically via the metadata server.

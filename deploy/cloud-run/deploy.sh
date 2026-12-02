#!/usr/bin/env bash
set -euo pipefail

# Minimal helper to deploy Keyveil to Google Cloud Run with Secret Manager access.
# Usage: PROJECT_ID=my-proj REGION=europe-west1 IMAGE=... ./deploy/cloud-run/deploy.sh

: "${PROJECT_ID:?Set PROJECT_ID}"
: "${REGION:=europe-west1}"
: "${SERVICE_NAME:=keyveil}"
: "${SERVICE_ACCOUNT:=keyveil-runtime@${PROJECT_ID}.iam.gserviceaccount.com}"
: "${CONFIG_SECRET:=keyveil-config}"
: "${IMAGE:=${REGION}-docker.pkg.dev/${PROJECT_ID}/keyveil/keyveil:latest}"

echo "Deploying ${SERVICE_NAME} to Cloud Run (${PROJECT_ID} / ${REGION})..."
gcloud run deploy "${SERVICE_NAME}" \
  --project "${PROJECT_ID}" \
  --region "${REGION}" \
  --image "${IMAGE}" \
  --service-account "${SERVICE_ACCOUNT}" \
  --set-secrets "/etc/keyveil/keyveil.yaml=${CONFIG_SECRET}:latest" \
  --set-env-vars "KEYVEIL_CONFIG=/etc/keyveil/keyveil.yaml,RUST_LOG=info" \
  --cpu 1 \
  --memory 128Mi \
  --concurrency 250 \
  --timeout 180 \
  --allow-unauthenticated

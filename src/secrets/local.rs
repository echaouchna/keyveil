use async_trait::async_trait;

use crate::error::KeyveilError;
use crate::secrets::{SecretProvider, SecretValue};

/// Reads secrets from process environment variables (`env://MY_API_KEY`).
pub struct EnvSecretProvider;

#[async_trait]
impl SecretProvider for EnvSecretProvider {
    fn scheme(&self) -> &'static str {
        "env"
    }

    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
        let var_name = reference.trim();
        let val = std::env::var(var_name).map_err(|_| {
            KeyveilError::SecretProvider(format!("environment variable '{var_name}' is not set"))
        })?;
        Ok(SecretValue::new(
            val.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
}

/// Reads secrets from mounted files (`file:///run/secrets/api_key`), ideal for Kubernetes CSI & Docker secrets.
pub struct FileSecretProvider;

#[async_trait]
impl SecretProvider for FileSecretProvider {
    fn scheme(&self) -> &'static str {
        "file"
    }

    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
        let raw = tokio::fs::read_to_string(reference).await.map_err(|e| {
            KeyveilError::SecretProvider(format!("failed to read secret file '{reference}': {e}"))
        })?;
        Ok(SecretValue::new(
            raw.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
}

/// Inline static secret (`static://demo-secret`), strictly intended for local development and testing.
pub struct StaticSecretProvider;

#[async_trait]
impl SecretProvider for StaticSecretProvider {
    fn scheme(&self) -> &'static str {
        "static"
    }

    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
        Ok(SecretValue::new(reference.to_string()))
    }
}

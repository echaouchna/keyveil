use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::{EnvelopeKekConfig, GcpSecretProviderConfig};
use crate::error::KeyveilError;
use crate::http_client::{build_http_client, HttpClient};
use crate::secrets::gcp::GcpSecretManagerProvider;
use crate::secrets::SecretValue;

const DEK_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Encrypted secret payload stored in Postgres (contains ZERO plaintext and ZERO raw keys).
#[derive(Debug, Clone)]
pub struct EnvelopeCiphertext {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub dek_nonce: Vec<u8>,
    pub kek_id: String,
}

/// External Key Encryption Key (KEK) wrapper. The KEK never lives in Postgres.
#[async_trait]
pub trait KeyEncryptor: Send + Sync {
    async fn wrap_dek(
        &self,
        dek: &[u8; DEK_LEN],
        dek_aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, String), KeyveilError>;

    async fn unwrap_dek(
        &self,
        wrapped_dek: &[u8],
        dek_nonce: &[u8],
        kek_id: &str,
        dek_aad: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_LEN]>, KeyveilError>;
}

/// Generate a cryptographically random 256-bit master key formatted as standard base64.
pub fn generate_master_key_b64() -> String {
    let mut buf = Zeroizing::new([0u8; DEK_LEN]);
    OsRng.fill_bytes(&mut *buf);
    STANDARD.encode(*buf)
}

/// Parse a 256-bit master key from base64, base64url, or 64-char hex into zeroized RAM.
pub fn parse_master_key(raw: &str) -> Result<Zeroizing<[u8; DEK_LEN]>, KeyveilError> {
    let trimmed = raw.trim();
    let decoded = if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(trimmed)
            .map_err(|e| KeyveilError::Config(format!("invalid hex master key: {e}")))?
    } else {
        STANDARD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|e| {
                KeyveilError::Config(format!(
                    "invalid master key (expected 32-byte base64 or 64-char hex): {e}"
                ))
            })?
    };

    if decoded.len() != DEK_LEN {
        return Err(KeyveilError::Config(format!(
            "master key must be exactly 32 bytes (256 bits), got {} bytes",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; DEK_LEN]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Build the configured KEK encryptor (`master_key_env` or `gcp_kms`).
pub fn build_key_encryptor(
    kek_cfg: &EnvelopeKekConfig,
    gcp_cfg: &GcpSecretProviderConfig,
) -> Result<Arc<dyn KeyEncryptor>, KeyveilError> {
    match kek_cfg {
        EnvelopeKekConfig::MasterKeyEnv {
            env,
            kek_id,
            previous_envs,
        } => {
            let active_raw = std::env::var(env).map_err(|_| {
                KeyveilError::Config(format!(
                    "envelope master key env var '{env}' is not set (generate one with `keyveil master-keygen`)"
                ))
            })?;
            let active_key = parse_master_key(&active_raw)?;
            let mut keys = HashMap::new();
            keys.insert(kek_id.clone(), active_key);

            for (old_id, old_env) in previous_envs {
                if let Ok(val) = std::env::var(old_env) {
                    keys.insert(old_id.clone(), parse_master_key(&val)?);
                }
            }
            Ok(Arc::new(EnvMasterKeyEncryptor {
                active_kek_id: kek_id.clone(),
                keys,
            }))
        }
        EnvelopeKekConfig::GcpKms {
            key_resource,
            api_endpoint,
        } => Ok(Arc::new(GcpKmsKeyEncryptor {
            key_resource: key_resource.clone(),
            api_endpoint: api_endpoint.trim_end_matches('/').to_string(),
            gcp_auth: GcpSecretManagerProvider::new(gcp_cfg.clone()),
            client: build_http_client(Duration::from_secs(10)),
        })),
    }
}

/// Encrypt a secret value using per-version random 256-bit DEK + AES-256-GCM + AAD binding.
pub async fn seal_secret(
    encryptor: &dyn KeyEncryptor,
    secret_name: &str,
    version: i32,
    plaintext: &str,
) -> Result<EnvelopeCiphertext, KeyveilError> {
    // 1. Fresh random 256-bit DEK & 96-bit nonce
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut *dek);
    OsRng.fill_bytes(&mut nonce_bytes);

    // 2. Encrypt plaintext with AES-256-GCM bound to (secret_name, version) AAD
    let secret_aad = format!("keyveil:secret:v1:{secret_name}:{version}");
    let ciphertext = aes256_gcm_seal(
        &dek,
        &nonce_bytes,
        secret_aad.as_bytes(),
        plaintext.as_bytes(),
    )?;

    // 3. Wrap the DEK with the external KEK bound to DEK AAD
    let dek_aad = format!("keyveil:dek:v1:{secret_name}:{version}");
    let (wrapped_dek, dek_nonce, kek_id) = encryptor.wrap_dek(&dek, dek_aad.as_bytes()).await?;

    Ok(EnvelopeCiphertext {
        ciphertext,
        nonce: nonce_bytes.to_vec(),
        wrapped_dek,
        dek_nonce,
        kek_id,
    })
}

/// Decrypt an envelope-encrypted secret payload into zeroized RAM, verifying both DEK and secret AAD.
pub async fn open_secret(
    encryptor: &dyn KeyEncryptor,
    secret_name: &str,
    version: i32,
    env: &EnvelopeCiphertext,
) -> Result<SecretValue, KeyveilError> {
    if env.nonce.len() != NONCE_LEN {
        return Err(KeyveilError::SecretProvider(
            "corrupted secret nonce length".to_string(),
        ));
    }

    // 1. Unwrap DEK with external KEK (verifying DEK AAD -> blocks row-swapping!)
    let dek_aad = format!("keyveil:dek:v1:{secret_name}:{version}");
    let dek = encryptor
        .unwrap_dek(
            &env.wrapped_dek,
            &env.dek_nonce,
            &env.kek_id,
            dek_aad.as_bytes(),
        )
        .await?;

    // 2. Decrypt secret ciphertext (verifying secret AAD & GCM tag)
    let secret_aad = format!("keyveil:secret:v1:{secret_name}:{version}");
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&env.nonce);

    let plaintext_bytes = Zeroizing::new(aes256_gcm_open(
        &dek,
        &nonce_arr,
        secret_aad.as_bytes(),
        &env.ciphertext,
    )?);

    let text = String::from_utf8(plaintext_bytes.to_vec()).map_err(|_| {
        KeyveilError::SecretProvider("decrypted secret is not valid UTF-8".to_string())
    })?;
    Ok(SecretValue::new(text))
}

/// Local / self-hosted KEK encryptor backed by 256-bit key(s) in environment variables.
pub struct EnvMasterKeyEncryptor {
    active_kek_id: String,
    keys: HashMap<String, Zeroizing<[u8; DEK_LEN]>>,
}

impl EnvMasterKeyEncryptor {
    pub fn from_raw_key(kek_id: String, key: Zeroizing<[u8; DEK_LEN]>) -> Self {
        let mut keys = HashMap::new();
        keys.insert(kek_id.clone(), key);
        Self {
            active_kek_id: kek_id,
            keys,
        }
    }

    pub fn add_previous_key(&mut self, kek_id: String, key: Zeroizing<[u8; DEK_LEN]>) {
        self.keys.insert(kek_id, key);
    }
}

#[async_trait]
impl KeyEncryptor for EnvMasterKeyEncryptor {
    async fn wrap_dek(
        &self,
        dek: &[u8; DEK_LEN],
        dek_aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, String), KeyveilError> {
        let kek = self
            .keys
            .get(&self.active_kek_id)
            .ok_or_else(|| KeyveilError::SecretProvider("active master KEK missing".to_string()))?;
        let mut dek_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut dek_nonce);

        let wrapped = aes256_gcm_seal(kek, &dek_nonce, dek_aad, dek)?;
        Ok((wrapped, dek_nonce.to_vec(), self.active_kek_id.clone()))
    }

    async fn unwrap_dek(
        &self,
        wrapped_dek: &[u8],
        dek_nonce: &[u8],
        kek_id: &str,
        dek_aad: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_LEN]>, KeyveilError> {
        let kek = self.keys.get(kek_id).ok_or_else(|| {
            KeyveilError::SecretProvider(format!(
                "unknown master kek_id '{kek_id}' (configure it in previous_envs during rotation)"
            ))
        })?;
        if dek_nonce.len() != NONCE_LEN {
            return Err(KeyveilError::SecretProvider(
                "corrupted DEK nonce length".to_string(),
            ));
        }
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(dek_nonce);

        let raw = Zeroizing::new(aes256_gcm_open(kek, &nonce_arr, dek_aad, wrapped_dek)?);
        if raw.len() != DEK_LEN {
            return Err(KeyveilError::SecretProvider(
                "unwrapped DEK has invalid length".to_string(),
            ));
        }
        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        dek.copy_from_slice(&raw);
        Ok(dek)
    }
}

/// Pure-Rust Google Cloud KMS KEK encryptor (REST v1 over rustls; root key never leaves HSM).
pub struct GcpKmsKeyEncryptor {
    key_resource: String,
    api_endpoint: String,
    gcp_auth: GcpSecretManagerProvider,
    client: HttpClient<Full<Bytes>>,
}

#[async_trait]
impl KeyEncryptor for GcpKmsKeyEncryptor {
    async fn wrap_dek(
        &self,
        dek: &[u8; DEK_LEN],
        dek_aad: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, String), KeyveilError> {
        let token = self.gcp_auth.access_token().await?;
        let url = format!("{}/v1/{}:encrypt", self.api_endpoint, self.key_resource);
        let body = serde_json::json!({
            "plaintext": STANDARD.encode(dek),
            "additionalAuthenticatedData": STANDARD.encode(dek_aad),
        })
        .to_string();

        let req = Request::builder()
            .method("POST")
            .uri(&url)
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| KeyveilError::SecretProvider(format!("KMS encrypt build error: {e}")))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(req))
            .await
            .map_err(|_| KeyveilError::SecretProvider("GCP KMS encrypt timed out".to_string()))?
            .map_err(|e| KeyveilError::SecretProvider(format!("GCP KMS encrypt failed: {e}")))?;

        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("KMS body error: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP KMS encrypt returned HTTP {status}"
            )));
        }
        let parsed: KmsEncryptResp = serde_json::from_slice(&bytes)
            .map_err(|e| KeyveilError::SecretProvider(format!("invalid KMS encrypt JSON: {e}")))?;

        let wrapped = STANDARD.decode(&parsed.ciphertext).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid KMS ciphertext b64: {e}"))
        })?;
        let kek_id = parsed.name.unwrap_or_else(|| self.key_resource.clone());
        Ok((wrapped, Vec::new(), kek_id))
    }

    async fn unwrap_dek(
        &self,
        wrapped_dek: &[u8],
        _dek_nonce: &[u8],
        _kek_id: &str,
        dek_aad: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_LEN]>, KeyveilError> {
        let token = self.gcp_auth.access_token().await?;
        let url = format!("{}/v1/{}:decrypt", self.api_endpoint, self.key_resource);
        let body = serde_json::json!({
            "ciphertext": STANDARD.encode(wrapped_dek),
            "additionalAuthenticatedData": STANDARD.encode(dek_aad),
        })
        .to_string();

        let req = Request::builder()
            .method("POST")
            .uri(&url)
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| KeyveilError::SecretProvider(format!("KMS decrypt build error: {e}")))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(req))
            .await
            .map_err(|_| KeyveilError::SecretProvider("GCP KMS decrypt timed out".to_string()))?
            .map_err(|e| KeyveilError::SecretProvider(format!("GCP KMS decrypt failed: {e}")))?;

        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("KMS body error: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP KMS decrypt returned HTTP {status}"
            )));
        }
        let parsed: KmsDecryptResp = serde_json::from_slice(&bytes)
            .map_err(|e| KeyveilError::SecretProvider(format!("invalid KMS decrypt JSON: {e}")))?;

        let raw = Zeroizing::new(STANDARD.decode(&parsed.plaintext).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid KMS plaintext b64: {e}"))
        })?);
        if raw.len() != DEK_LEN {
            return Err(KeyveilError::SecretProvider(
                "KMS unwrapped DEK has invalid length".to_string(),
            ));
        }
        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        dek.copy_from_slice(&raw);
        Ok(dek)
    }
}

#[derive(Deserialize)]
struct KmsEncryptResp {
    ciphertext: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct KmsDecryptResp {
    plaintext: String,
}

fn aes256_gcm_seal(
    key_bytes: &[u8; DEK_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, KeyveilError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| KeyveilError::SecretProvider("invalid AES-256-GCM key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);

    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| KeyveilError::SecretProvider("AES-256-GCM encryption failed".to_string()))?;
    Ok(in_out)
}

fn aes256_gcm_open(
    key_bytes: &[u8; DEK_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, KeyveilError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| KeyveilError::SecretProvider("invalid AES-256-GCM key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);

    let mut in_out = ciphertext.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| {
            KeyveilError::SecretProvider(
                "AES-256-GCM decryption failed (wrong KEK, tampered ciphertext, or swapped row AAD)"
                    .to_string(),
            )
        })?;
    Ok(plain.to_vec())
}

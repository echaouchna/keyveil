use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::config::GcpSecretProviderConfig;
use crate::error::KeyveilError;
use crate::http_client::{build_http_client, HttpClient};
use crate::secrets::{SecretProvider, SecretValue};

const GCP_CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

struct CachedToken {
    access_token: Zeroizing<String>,
    expires_at: Instant,
}

/// Pure-Rust Google Cloud Secret Manager provider (REST v1 over rustls, zero gRPC/OpenSSL).
///
/// Authentication resolution order:
/// 1. `secrets.gcp.credentials_file` or `GOOGLE_APPLICATION_CREDENTIALS` env var
///    (supports both `service_account` JSON keys and `authorized_user` ADC files)
/// 2. Local gcloud ADC (`~/.config/gcloud/application_default_credentials.json`)
/// 3. GCP Metadata Server (automatic on Cloud Run, GKE Workload Identity, Compute Engine)
pub struct GcpSecretManagerProvider {
    config: GcpSecretProviderConfig,
    client: HttpClient<Full<Bytes>>,
    token_cache: Mutex<Option<CachedToken>>,
}

impl GcpSecretManagerProvider {
    pub fn new(config: GcpSecretProviderConfig) -> Self {
        Self {
            config,
            client: build_http_client(Duration::from_secs(10)),
            token_cache: Mutex::new(None),
        }
    }

    /// Resolve a `gcp://` reference (without version) into `(project, secret_id)`.
    pub fn resolve_project_and_secret(
        &self,
        reference: &str,
    ) -> Result<(String, String), KeyveilError> {
        let trimmed = reference.trim_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            return Err(KeyveilError::SecretProvider(format!(
                "invalid GCP secret reference '{reference}'"
            )));
        }
        if trimmed.starts_with("projects/") {
            let parts: Vec<&str> = trimmed.split('/').collect();
            match parts.as_slice() {
                ["projects", project, "secrets", secret]
                | ["projects", project, "secrets", secret, "versions", _] => {
                    validate_gcp_segment(project, "project")?;
                    validate_gcp_segment(secret, "secret")?;
                    Ok(((*project).to_string(), (*secret).to_string()))
                }
                _ => Err(KeyveilError::SecretProvider(format!(
                    "malformed GCP secret resource path '{reference}'"
                ))),
            }
        } else {
            let project = self.config.default_project.as_deref().ok_or_else(|| {
                KeyveilError::SecretProvider(format!(
                    "shorthand GCP secret '{reference}' requires secrets.gcp.default_project"
                ))
            })?;
            let secret = trimmed.split(':').next().unwrap_or(trimmed);
            validate_gcp_segment(project, "project")?;
            validate_gcp_segment(secret, "secret")?;
            Ok((project.to_string(), secret.to_string()))
        }
    }

    /// Create the secret in GCP Secret Manager if it does not exist yet, then add a new secret version.
    /// Returns the created version resource name (never logs or returns the plaintext).
    pub async fn put_secret_version(
        &self,
        reference: &str,
        plaintext: &[u8],
    ) -> Result<String, KeyveilError> {
        let (project, secret_id) = self.resolve_project_and_secret(reference)?;
        let token = self.access_token().await?;
        let base = self.config.api_endpoint.trim_end_matches('/');

        // 1. Ensure secret container exists (409 Conflict = already exists -> OK)
        let create_url = format!("{base}/v1/projects/{project}/secrets?secretId={secret_id}");
        let create_body = serde_json::json!({
            "replication": { "automatic": {} }
        })
        .to_string();
        let create_req = Request::builder()
            .method("POST")
            .uri(&create_url)
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(create_body)))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("create secret request build error: {e}"))
            })?;

        let create_resp =
            tokio::time::timeout(Duration::from_secs(15), self.client.request(create_req))
                .await
                .map_err(|_| {
                    KeyveilError::SecretProvider("GCP Secret Manager create timed out".to_string())
                })?
                .map_err(|e| {
                    KeyveilError::SecretProvider(format!("GCP Secret Manager create failed: {e}"))
                })?;

        let c_status = create_resp.status();
        if !c_status.is_success() && c_status != http::StatusCode::CONFLICT {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP Secret Manager create returned HTTP {c_status} for '{project}/{secret_id}'"
            )));
        }

        // 2. Add new version with base64-encoded payload
        let add_url = format!("{base}/v1/projects/{project}/secrets/{secret_id}:addVersion");
        let add_body = serde_json::json!({
            "payload": { "data": STANDARD.encode(plaintext) }
        })
        .to_string();
        let add_req = Request::builder()
            .method("POST")
            .uri(&add_url)
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(add_body)))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("addVersion request build error: {e}"))
            })?;

        let add_resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(add_req))
            .await
            .map_err(|_| {
                KeyveilError::SecretProvider("GCP Secret Manager addVersion timed out".to_string())
            })?
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("GCP Secret Manager addVersion failed: {e}"))
            })?;

        let a_status = add_resp.status();
        let body = add_resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("addVersion body read error: {e}")))?
            .to_bytes();

        if !a_status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP Secret Manager addVersion returned HTTP {a_status} for '{project}/{secret_id}'"
            )));
        }

        let name = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(String::from))
            .unwrap_or_else(|| format!("projects/{project}/secrets/{secret_id}/versions/latest"));
        Ok(name)
    }

    /// Resolve a `gcp://` reference into a canonical Secret Manager resource path:
    /// `projects/{project}/secrets/{secret}/versions/{version}`.
    pub fn resolve_resource_path(&self, reference: &str) -> Result<String, KeyveilError> {
        let trimmed = reference.trim_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            return Err(KeyveilError::SecretProvider(format!(
                "invalid GCP secret reference '{reference}'"
            )));
        }

        if trimmed.starts_with("projects/") {
            let parts: Vec<&str> = trimmed.split('/').collect();
            match parts.as_slice() {
                ["projects", project, "secrets", secret] => {
                    validate_gcp_segment(project, "project")?;
                    validate_gcp_segment(secret, "secret")?;
                    Ok(format!(
                        "projects/{project}/secrets/{secret}/versions/latest"
                    ))
                }
                ["projects", project, "secrets", secret, "versions", version] => {
                    validate_gcp_segment(project, "project")?;
                    validate_gcp_segment(secret, "secret")?;
                    validate_gcp_segment(version, "version")?;
                    Ok(format!(
                        "projects/{project}/secrets/{secret}/versions/{version}"
                    ))
                }
                _ => Err(KeyveilError::SecretProvider(format!(
                    "malformed GCP secret resource path '{reference}'"
                ))),
            }
        } else {
            let project = self.config.default_project.as_deref().ok_or_else(|| {
                KeyveilError::SecretProvider(format!(
                    "shorthand GCP secret '{reference}' requires secrets.gcp.default_project"
                ))
            })?;
            let (secret, version) = match trimmed.split_once(':') {
                Some((s, v)) => (s, v),
                None => (trimmed, "latest"),
            };
            validate_gcp_segment(project, "project")?;
            validate_gcp_segment(secret, "secret")?;
            validate_gcp_segment(version, "version")?;
            Ok(format!(
                "projects/{project}/secrets/{secret}/versions/{version}"
            ))
        }
    }

    /// Acquire a cached GCP OAuth2 access token (used by Secret Manager and Cloud KMS).
    pub async fn access_token(&self) -> Result<Zeroizing<String>, KeyveilError> {
        let mut guard = self.token_cache.lock().await;
        if let Some(ref cached) = *guard {
            if cached.expires_at > Instant::now() + TOKEN_REFRESH_MARGIN {
                return Ok(cached.access_token.clone());
            }
        }

        let (token, ttl_secs) = self.fetch_fresh_access_token().await?;
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs.max(60));
        *guard = Some(CachedToken {
            access_token: token.clone(),
            expires_at,
        });
        Ok(token)
    }

    async fn fetch_fresh_access_token(&self) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        // 1. Explicit credentials file or GOOGLE_APPLICATION_CREDENTIALS
        if let Some(path) = self
            .config
            .credentials_file
            .clone()
            .or_else(|| std::env::var("GOOGLE_APPLICATION_CREDENTIALS").ok())
        {
            return self.token_from_credentials_file(&PathBuf::from(path)).await;
        }

        // 2. Local gcloud Application Default Credentials (instant filesystem check)
        if let Some(adc_path) = default_gcloud_adc_path() {
            if adc_path.is_file() {
                return self.token_from_credentials_file(&adc_path).await;
            }
        }

        // 3. GCP Metadata Server (Cloud Run, GKE Workload Identity, GCE)
        self.token_from_metadata_server().await
    }

    async fn token_from_credentials_file(
        &self,
        path: &PathBuf,
    ) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        let raw = tokio::fs::read_to_string(path).await.map_err(|e| {
            KeyveilError::SecretProvider(format!(
                "failed to read GCP credentials file '{}': {e}",
                path.display()
            ))
        })?;
        let creds: GcpCredentialsJson = serde_json::from_str(&raw).map_err(|e| {
            KeyveilError::SecretProvider(format!(
                "failed to parse GCP credentials file '{}': {e}",
                path.display()
            ))
        })?;

        match creds {
            GcpCredentialsJson::ServiceAccount {
                client_email,
                private_key,
                token_uri,
            } => {
                let token_url =
                    if self.config.token_endpoint != "https://oauth2.googleapis.com/token" {
                        self.config.token_endpoint.clone()
                    } else {
                        token_uri.unwrap_or_else(|| self.config.token_endpoint.clone())
                    };
                self.exchange_service_account_jwt(&client_email, &private_key, &token_url)
                    .await
            }
            GcpCredentialsJson::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
            } => {
                self.exchange_refresh_token(
                    &client_id,
                    &client_secret,
                    &refresh_token,
                    &self.config.token_endpoint,
                )
                .await
            }
        }
    }

    async fn exchange_service_account_jwt(
        &self,
        client_email: &str,
        private_key_pem: &str,
        token_url: &str,
    ) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        let now = chrono::Utc::now().timestamp();
        let claims = ServiceAccountJwtClaims {
            iss: client_email,
            sub: client_email,
            scope: GCP_CLOUD_PLATFORM_SCOPE,
            aud: token_url,
            iat: now,
            exp: now + 3600,
        };

        let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid GCP service account private key: {e}"))
        })?;
        let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("failed to sign GCP JWT assertion: {e}"))
            })?;

        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();

        self.post_token_form(token_url, form_body).await
    }

    async fn exchange_refresh_token(
        &self,
        client_id: &str,
        client_secret: &str,
        refresh_token: &str,
        token_url: &str,
    ) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", client_id)
            .append_pair("client_secret", client_secret)
            .append_pair("refresh_token", refresh_token)
            .finish();

        self.post_token_form(token_url, form_body).await
    }

    async fn post_token_form(
        &self,
        token_url: &str,
        form_body: String,
    ) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        let req = Request::builder()
            .method("POST")
            .uri(token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(form_body)))
            .map_err(|e| KeyveilError::SecretProvider(format!("token request build error: {e}")))?;

        let resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(req))
            .await
            .map_err(|_| KeyveilError::SecretProvider("GCP token exchange timed out".to_string()))?
            .map_err(|e| KeyveilError::SecretProvider(format!("GCP token exchange failed: {e}")))?;

        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("token body read failed: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP OAuth2 token endpoint returned HTTP {status}"
            )));
        }

        let parsed: OAuthTokenResponse = serde_json::from_slice(&body).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid GCP OAuth2 token response: {e}"))
        })?;

        Ok((
            Zeroizing::new(parsed.access_token),
            parsed.expires_in.unwrap_or(3600),
        ))
    }

    async fn token_from_metadata_server(&self) -> Result<(Zeroizing<String>, u64), KeyveilError> {
        let url = format!(
            "{}/computeMetadata/v1/instance/service-accounts/default/token",
            self.config.metadata_endpoint.trim_end_matches('/')
        );
        let req = Request::builder()
            .method("GET")
            .uri(&url)
            .header("Metadata-Flavor", "Google")
            .body(Full::new(Bytes::new()))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("metadata request build error: {e}"))
            })?;

        let resp = tokio::time::timeout(Duration::from_secs(5), self.client.request(req))
            .await
            .map_err(|_| {
                KeyveilError::SecretProvider(
                    "GCP metadata server unreachable (set credentials_file or GOOGLE_APPLICATION_CREDENTIALS for local use)".to_string(),
                )
            })?
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("GCP metadata server request failed: {e}"))
            })?;

        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("metadata body read error: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP metadata server returned HTTP {status}"
            )));
        }

        let parsed: OAuthTokenResponse = serde_json::from_slice(&body).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid GCP metadata token response: {e}"))
        })?;

        Ok((
            Zeroizing::new(parsed.access_token),
            parsed.expires_in.unwrap_or(300),
        ))
    }
}

#[async_trait]
impl SecretProvider for GcpSecretManagerProvider {
    fn scheme(&self) -> &'static str {
        "gcp"
    }

    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
        let resource_path = self.resolve_resource_path(reference)?;
        let token = self.access_token().await?;

        let url = format!(
            "{}/v1/{}:access",
            self.config.api_endpoint.trim_end_matches('/'),
            resource_path
        );

        let req = Request::builder()
            .method("GET")
            .uri(&url)
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("accept", "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("failed to build Secret Manager request: {e}"))
            })?;

        let resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(req))
            .await
            .map_err(|_| {
                KeyveilError::SecretProvider("GCP Secret Manager request timed out".to_string())
            })?
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("GCP Secret Manager request failed: {e}"))
            })?;

        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("Secret Manager body read failed: {e}"))
            })?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "GCP Secret Manager returned HTTP {status} for '{resource_path}'"
            )));
        }

        let parsed: AccessSecretVersionResponse = serde_json::from_slice(&body).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid Secret Manager response JSON: {e}"))
        })?;

        let decoded_bytes = STANDARD
            .decode(&parsed.payload.data)
            .or_else(|_| STANDARD_NO_PAD.decode(&parsed.payload.data))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!(
                    "failed to base64-decode Secret Manager payload: {e}"
                ))
            })?;

        let secret_str = String::from_utf8(decoded_bytes).map_err(|_| {
            KeyveilError::SecretProvider(format!(
                "secret '{resource_path}' payload is not valid UTF-8"
            ))
        })?;

        Ok(SecretValue::new(
            secret_str.trim_end_matches(['\r', '\n']).to_string(),
        ))
    }
}

fn validate_gcp_segment(seg: &str, label: &str) -> Result<(), KeyveilError> {
    if seg.is_empty()
        || !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(KeyveilError::SecretProvider(format!(
            "invalid GCP {label} identifier '{seg}'"
        )));
    }
    Ok(())
}

fn default_gcloud_adc_path() -> Option<PathBuf> {
    if let Ok(cfg_dir) = std::env::var("CLOUDSDK_CONFIG") {
        return Some(PathBuf::from(cfg_dir).join("application_default_credentials.json"));
    }
    std::env::var("HOME")
        .ok()
        .map(|home| PathBuf::from(home).join(".config/gcloud/application_default_credentials.json"))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum GcpCredentialsJson {
    ServiceAccount {
        client_email: String,
        private_key: String,
        #[serde(default)]
        token_uri: Option<String>,
    },
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
    },
}

#[derive(Serialize)]
struct ServiceAccountJwtClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct AccessSecretVersionResponse {
    payload: SecretPayload,
}

#[derive(Deserialize)]
struct SecretPayload {
    data: String,
}

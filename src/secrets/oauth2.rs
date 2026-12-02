use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::config::OAuth2ClientAuth;
use crate::error::KeyveilError;
use crate::http_client::{build_http_client, HttpClient};
use crate::secrets::SecretValue;

const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

struct CachedOAuthToken {
    access_token: SecretValue,
    fetched_at: Instant,
    expires_at: Instant,
}

/// Zeroized, single-flight cached OAuth2 `client_credentials` token manager.
/// Supports Microsoft Graph / SharePoint (Entra ID), Salesforce, SAP BTP, Okta, Auth0, etc.
pub struct OAuth2TokenCache {
    client: HttpClient<Full<Bytes>>,
    cache: RwLock<HashMap<String, CachedOAuthToken>>,
    inflight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    refresh_cooldown: Duration,
}

impl OAuth2TokenCache {
    pub fn new(connect_timeout: Duration, refresh_cooldown: Duration) -> Self {
        Self {
            client: build_http_client(connect_timeout),
            cache: RwLock::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            refresh_cooldown,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_access_token(
        &self,
        token_url: &str,
        client_id: &str,
        client_secret: &SecretValue,
        scope: Option<&str>,
        auth_method: OAuth2ClientAuth,
        extra_params: &BTreeMap<String, String>,
    ) -> Result<SecretValue, KeyveilError> {
        let cache_key = build_cache_key(
            token_url,
            client_id,
            client_secret.expose(),
            scope,
            extra_params,
        );
        let now = Instant::now();

        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(&cache_key) {
                if entry.expires_at > now + TOKEN_REFRESH_MARGIN {
                    return Ok(entry.access_token.clone());
                }
            }
        }

        let lock = {
            let mut map = self.inflight.lock().await;
            map.entry(cache_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _flight = lock.lock().await;

        let now = Instant::now();
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(&cache_key) {
                if entry.expires_at > now + TOKEN_REFRESH_MARGIN {
                    return Ok(entry.access_token.clone());
                }
            }
        }

        let (token, ttl_secs) = self
            .fetch_token(
                token_url,
                client_id,
                client_secret,
                scope,
                auth_method,
                extra_params,
            )
            .await?;

        let now = Instant::now();
        let ttl = Duration::from_secs(ttl_secs.max(30));
        {
            let mut guard = self.cache.write().await;
            guard.insert(
                cache_key,
                CachedOAuthToken {
                    access_token: token.clone(),
                    fetched_at: now,
                    expires_at: now + ttl,
                },
            );
        }

        Ok(token)
    }

    pub async fn invalidate_if_eligible(
        &self,
        token_url: &str,
        client_id: &str,
        client_secret: &SecretValue,
        scope: Option<&str>,
        extra_params: &BTreeMap<String, String>,
    ) -> bool {
        let cache_key = build_cache_key(
            token_url,
            client_id,
            client_secret.expose(),
            scope,
            extra_params,
        );
        let mut guard = self.cache.write().await;
        if let Some(entry) = guard.get(&cache_key) {
            if entry.fetched_at.elapsed() >= self.refresh_cooldown {
                guard.remove(&cache_key);
                return true;
            }
        }
        false
    }

    async fn fetch_token(
        &self,
        token_url: &str,
        client_id: &str,
        client_secret: &SecretValue,
        scope: Option<&str>,
        auth_method: OAuth2ClientAuth,
        extra_params: &BTreeMap<String, String>,
    ) -> Result<(SecretValue, u64), KeyveilError> {
        let body_str = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "client_credentials");
            if matches!(auth_method, OAuth2ClientAuth::Body) {
                form.append_pair("client_id", client_id);
                form.append_pair("client_secret", client_secret.expose());
            }
            if let Some(s) = scope {
                if !s.trim().is_empty() {
                    form.append_pair("scope", s);
                }
            }
            for (k, v) in extra_params {
                form.append_pair(k, v);
            }
            form.finish()
        };

        let mut req_builder = Request::builder()
            .method("POST")
            .uri(token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json");

        if matches!(auth_method, OAuth2ClientAuth::Basic) {
            let encoded = STANDARD.encode(format!("{client_id}:{}", client_secret.expose()));
            req_builder = req_builder.header("authorization", format!("Basic {encoded}"));
        }

        let req = req_builder
            .body(Full::new(Bytes::from(body_str)))
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("oauth2 request build error: {e}"))
            })?;

        let resp = tokio::time::timeout(Duration::from_secs(15), self.client.request(req))
            .await
            .map_err(|_| {
                KeyveilError::SecretProvider("oauth2 token exchange timed out".to_string())
            })?
            .map_err(|e| {
                KeyveilError::SecretProvider(format!("oauth2 token exchange failed: {e}"))
            })?;

        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| KeyveilError::SecretProvider(format!("oauth2 body read error: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(KeyveilError::SecretProvider(format!(
                "oauth2 token endpoint returned HTTP {status}"
            )));
        }

        let parsed: TokenResponse = serde_json::from_slice(&body).map_err(|e| {
            KeyveilError::SecretProvider(format!("invalid oauth2 token response JSON: {e}"))
        })?;

        Ok((
            SecretValue::new(parsed.access_token),
            parsed.expires_in.unwrap_or(3600),
        ))
    }
}

/// Hash the cache key so `client_secret` never sits as a plaintext HashMap key in RAM.
fn build_cache_key(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    extra_params: &BTreeMap<String, String>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token_url.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(client_secret.as_bytes());
    hasher.update(b"\0");
    if let Some(s) = scope {
        hasher.update(s.as_bytes());
    }
    for (k, v) in extra_params {
        hasher.update(b"\0");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
    }
    hex::encode(hasher.finalize())
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

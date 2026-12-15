use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Full};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

use crate::config::{CallerConfig, OidcConfig};
use crate::error::ProxyError;
use crate::http_client::{build_http_client, HttpClient};
use crate::policy::glob_match;

/// Generate a cryptographically random virtual key and its `sha256:...` digest.
pub fn generate_virtual_key(prefix: &str) -> (String, String) {
    let mut id_bytes = [0u8; 4];
    let mut secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut id_bytes);
    OsRng.fill_bytes(&mut secret_bytes);

    let clean_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let p = if clean_prefix.is_empty() {
        "kvk"
    } else {
        clean_prefix.as_str()
    };

    let key = format!(
        "{p}_{}_{}",
        hex::encode(id_bytes),
        URL_SAFE_NO_PAD.encode(secret_bytes)
    );
    let hash = hash_virtual_key(&key);
    (key, hash)
}

/// Compute canonical `sha256:<lowercase-hex>` hash of a virtual key.
pub fn hash_virtual_key(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

/// Keys an embedder issues while running (for example short-lived keys for one process),
/// checked after the virtual keys in the configuration. Each stands for a configured caller and
/// gets exactly that caller's services, rules and rate limit.
pub trait KeyResolver: Send + Sync {
    /// The caller `key` stands for, or `None` if it isn't a key this resolver issued. `peer` is
    /// the client's address. Called with every credential a request carries that matched no
    /// configured key, so it must be fast and must not block.
    fn resolve(&self, key: &str, peer: SocketAddr) -> Option<ResolvedKey>;
}

/// What a [`KeyResolver`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKey {
    /// Name of a configured caller.
    pub caller: String,
    /// Logged as the request's `principal`, to tell this key's requests apart from the
    /// caller's own key (e.g. `"run 12"`). Never put the key itself here.
    pub principal: String,
}

/// How the caller authenticated on this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    VirtualKey,
    GcpServiceAccountOidc,
}

/// Authenticated caller context attached to an incoming request.
#[derive(Debug, Clone)]
pub struct AuthenticatedCaller {
    pub caller_index: usize,
    pub name: String,
    pub method: AuthMethod,
    pub principal: String,
    /// Where the matching virtual key was found, if it was in a standard credential header
    /// (used by `inject: match_caller`).
    pub key_source: Option<KeySource>,
}

/// A standard credential header a virtual key arrived in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySource {
    /// Lowercase header name, e.g. `authorization` or `x-goog-api-key`.
    pub header: String,
    /// Literal text before the key, e.g. `"Bearer "`; empty for raw values. `"Basic "` when the
    /// key was the password of HTTP Basic credentials (see `username`).
    pub prefix: String,
    /// The user name sent with the key in Basic credentials (`Authorization: Basic
    /// base64(user:key)`, as git sends `https://user:key@host/` URLs). Not a secret.
    pub username: Option<String>,
}

struct CompiledVirtualKey {
    caller_index: usize,
    digest: [u8; 32],
}

struct CompiledSaRule {
    caller_index: usize,
    pattern: String,
    is_exact: bool,
}

struct CachedJwks {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Instant,
    expires_at: Instant,
}

/// Stateless authenticator supporting virtual keys (constant-time SHA-256) and GCP SA OIDC JWTs.
pub struct Authenticator {
    callers: Vec<CallerConfig>,
    virtual_keys: Vec<CompiledVirtualKey>,
    sa_rules: Vec<CompiledSaRule>,
    oidc: OidcConfig,
    extra_vk_headers: Vec<String>,
    jwks_cache: RwLock<Option<CachedJwks>>,
    http_client: HttpClient<Full<Bytes>>,
}

impl Authenticator {
    pub fn new(
        callers: Vec<CallerConfig>,
        oidc: OidcConfig,
        extra_vk_headers: Vec<String>,
    ) -> Self {
        let mut virtual_keys = Vec::new();
        let mut sa_rules = Vec::new();

        for (idx, caller) in callers.iter().enumerate() {
            if let Some(ref hash_str) = caller.virtual_key_hash {
                if let Some(hex_part) = hash_str.strip_prefix("sha256:") {
                    if let Ok(bytes) = hex::decode(hex_part) {
                        if bytes.len() == 32 {
                            let mut digest = [0u8; 32];
                            digest.copy_from_slice(&bytes);
                            virtual_keys.push(CompiledVirtualKey {
                                caller_index: idx,
                                digest,
                            });
                        }
                    }
                }
            }
            if let Some(ref sa) = caller.gcp_service_account {
                let pattern = sa.to_ascii_lowercase();
                let is_exact = !pattern.contains('*') && !pattern.contains('?');
                sa_rules.push(CompiledSaRule {
                    caller_index: idx,
                    pattern,
                    is_exact,
                });
            }
        }

        // Exact SA matches are evaluated before wildcard globs
        sa_rules.sort_by_key(|r| !r.is_exact);

        Self {
            callers,
            virtual_keys,
            sa_rules,
            oidc,
            extra_vk_headers: extra_vk_headers
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            jwks_cache: RwLock::new(None),
            http_client: build_http_client(Duration::from_secs(10)),
        }
    }

    pub fn caller(&self, idx: usize) -> &CallerConfig {
        &self.callers[idx]
    }

    /// Check whether the request carries any proxy credential header (used to distinguish
    /// browser visits to the Home Page on `GET /` from proxied API calls).
    pub fn has_credentials(&self, headers: &HeaderMap) -> bool {
        !self.extract_tokens(headers).is_empty()
    }

    /// Authenticate an incoming request using either a virtual key or a GCP SA OIDC JWT.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedCaller, ProxyError> {
        self.authenticate_with(headers, None).await
    }

    /// Like [`Authenticator::authenticate`], also accepting keys issued by `resolver`
    /// (with the client's address).
    pub async fn authenticate_with(
        &self,
        headers: &HeaderMap,
        resolver: Option<(&dyn KeyResolver, SocketAddr)>,
    ) -> Result<AuthenticatedCaller, ProxyError> {
        let tokens = self.extract_tokens(headers);
        if tokens.is_empty() {
            return Err(ProxyError::Unauthorized("missing_credentials"));
        }

        // 1. Try virtual key matching first (constant-time across all configured hashes)
        for (token, source) in &tokens {
            if let Some(idx) = self.match_virtual_key(token) {
                let caller = &self.callers[idx];
                check_caller_active(caller)?;
                return Ok(AuthenticatedCaller {
                    caller_index: idx,
                    name: caller.name.clone(),
                    method: AuthMethod::VirtualKey,
                    principal: caller.name.clone(),
                    key_source: source.clone(),
                });
            }
        }

        // 1b. Keys the embedder issued at runtime, for one of the configured callers.
        if let Some((resolver, peer)) = resolver {
            for (token, source) in &tokens {
                let Some(found) = resolver.resolve(token, peer) else {
                    continue;
                };
                let Some(idx) = self.callers.iter().position(|c| c.name == found.caller) else {
                    return Err(ProxyError::Unauthorized("invalid_credentials"));
                };
                let caller = &self.callers[idx];
                check_caller_active(caller)?;
                return Ok(AuthenticatedCaller {
                    caller_index: idx,
                    name: caller.name.clone(),
                    method: AuthMethod::VirtualKey,
                    principal: found.principal,
                    key_source: source.clone(),
                });
            }
        }

        // 2. If any caller uses GCP SA OIDC and a token looks like a JWT, verify against JWKS
        if !self.sa_rules.is_empty() {
            for (token, _) in &tokens {
                if looks_like_jwt(token) {
                    let email = self.verify_gcp_oidc_jwt(token).await?;
                    if let Some(idx) = self.match_service_account(&email) {
                        let caller = &self.callers[idx];
                        check_caller_active(caller)?;
                        return Ok(AuthenticatedCaller {
                            caller_index: idx,
                            name: caller.name.clone(),
                            method: AuthMethod::GcpServiceAccountOidc,
                            principal: email,
                            key_source: None,
                        });
                    }
                    return Err(ProxyError::Forbidden("service_account_not_authorized"));
                }
            }
        }

        Err(ProxyError::Unauthorized("invalid_credentials"))
    }

    /// Candidate credentials with where each came from (`None` for Keyveil-only headers).
    fn extract_tokens(&self, headers: &HeaderMap) -> Vec<(String, Option<KeySource>)> {
        let mut out = Vec::new();

        // Authorization: Bearer <token> or raw token
        for header_name in ["authorization", "x-serverless-authorization"] {
            let standard = header_name == "authorization";
            if let Some(val) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
                let trimmed = val.trim();
                // Basic credentials: the key is the password, as git and Terraform send a
                // `https://user:key@host/` URL. Only the standard header.
                if standard {
                    if let Some((user, key)) = basic_credentials(trimmed) {
                        out.push((
                            key,
                            Some(KeySource {
                                header: header_name.to_string(),
                                prefix: "Basic ".to_string(),
                                username: Some(user),
                            }),
                        ));
                        continue;
                    }
                }
                let (prefix, tok) = if let Some(t) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                {
                    ("Bearer ", t)
                } else if let Some(t) = trimmed.strip_prefix("Token ") {
                    ("Token ", t)
                } else if let Some(t) = trimmed.strip_prefix("ApiKey ") {
                    ("ApiKey ", t)
                } else if !trimmed.contains(' ') {
                    ("", trimmed)
                } else {
                    continue;
                };
                let t = tok.trim();
                if !t.is_empty() {
                    let source = standard.then(|| KeySource {
                        header: header_name.to_string(),
                        prefix: prefix.to_string(),
                        username: None,
                    });
                    out.push((t.to_string(), source));
                }
            }
        }

        // Standard API key headers (x-api-key, private-token, api-key) + configured custom headers
        for name in ["x-api-key", "x-keyveil-key", "private-token"]
            .into_iter()
            .chain(self.extra_vk_headers.iter().map(String::as_str))
        {
            if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
                let t = val.trim();
                if !t.is_empty() {
                    let source = (name != "x-keyveil-key").then(|| KeySource {
                        header: name.to_ascii_lowercase(),
                        prefix: String::new(),
                        username: None,
                    });
                    out.push((t.to_string(), source));
                }
            }
        }

        out
    }

    /// Constant-time scan across all configured virtual key SHA-256 digests.
    fn match_virtual_key(&self, candidate: &str) -> Option<usize> {
        if self.virtual_keys.is_empty() {
            return None;
        }
        let candidate_digest: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        let mut matched: Option<usize> = None;
        for entry in &self.virtual_keys {
            if bool::from(entry.digest.ct_eq(&candidate_digest)) {
                matched = Some(entry.caller_index);
            }
        }
        matched
    }

    fn match_service_account(&self, email: &str) -> Option<usize> {
        let lower = email.to_ascii_lowercase();
        for rule in &self.sa_rules {
            if rule.is_exact {
                if rule.pattern == lower {
                    return Some(rule.caller_index);
                }
            } else if glob_match(&rule.pattern, &lower) {
                return Some(rule.caller_index);
            }
        }
        None
    }

    async fn verify_gcp_oidc_jwt(&self, token: &str) -> Result<String, ProxyError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|_| ProxyError::Unauthorized("malformed_jwt_header"))?;

        // Strictly allow RS256 only (blocks alg:none and HS256 confusion attacks)
        if header.alg != Algorithm::RS256 {
            return Err(ProxyError::Unauthorized("disallowed_jwt_algorithm"));
        }

        let kid = header
            .kid
            .ok_or(ProxyError::Unauthorized("missing_jwt_kid"))?;

        let decoding_key = self.get_jwk_for_kid(&kid).await?;

        let audience = self
            .oidc
            .audience
            .as_deref()
            .ok_or(ProxyError::Unauthorized("oidc_not_configured"))?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[audience]);
        let issuers: Vec<&str> = self.oidc.issuers.iter().map(String::as_str).collect();
        validation.set_issuer(&issuers);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.leeway = 30;

        let token_data =
            jsonwebtoken::decode::<GoogleOidcClaims>(token, &decoding_key, &validation)
                .map_err(|_| ProxyError::Unauthorized("jwt_verification_failed"))?;

        let claims = token_data.claims;
        if claims.email_verified != Some(true) {
            return Err(ProxyError::Unauthorized("jwt_email_not_verified"));
        }

        let email = claims
            .email
            .filter(|e| !e.trim().is_empty())
            .ok_or(ProxyError::Unauthorized("jwt_missing_email"))?;

        Ok(email)
    }

    async fn get_jwk_for_kid(&self, kid: &str) -> Result<DecodingKey, ProxyError> {
        let now = Instant::now();
        {
            let guard = self.jwks_cache.read().await;
            if let Some(ref cache) = *guard {
                if cache.expires_at > now {
                    if let Some(key) = cache.keys.get(kid) {
                        return Ok(key.clone());
                    }
                    // Rate-limit refreshes on unknown kid to prevent JWKS DoS
                    if cache.fetched_at.elapsed() < Duration::from_secs(10) {
                        return Err(ProxyError::Unauthorized("unknown_jwt_kid"));
                    }
                }
            }
        }

        let fresh = self.fetch_jwks().await?;
        let found = fresh.keys.get(kid).cloned();
        {
            let mut guard = self.jwks_cache.write().await;
            *guard = Some(fresh);
        }

        found.ok_or(ProxyError::Unauthorized("unknown_jwt_kid"))
    }

    async fn fetch_jwks(&self) -> Result<CachedJwks, ProxyError> {
        let req = Request::builder()
            .method("GET")
            .uri(&self.oidc.jwks_url)
            .header("accept", "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|_| ProxyError::Unauthorized("jwks_request_build_error"))?;

        let resp = tokio::time::timeout(Duration::from_secs(10), self.http_client.request(req))
            .await
            .map_err(|_| ProxyError::Unauthorized("jwks_fetch_timeout"))?
            .map_err(|_| ProxyError::Unauthorized("jwks_fetch_failed"))?;

        if !resp.status().is_success() {
            return Err(ProxyError::Unauthorized("jwks_http_error"));
        }

        let max_age = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_max_age)
            .unwrap_or(self.oidc.jwks_cache_ttl_secs)
            .clamp(30, 86_400);

        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|_| ProxyError::Unauthorized("jwks_read_error"))?
            .to_bytes();

        let doc: JwksDocument = serde_json::from_slice(&body)
            .map_err(|_| ProxyError::Unauthorized("jwks_parse_error"))?;

        let mut keys = HashMap::new();
        for jwk in doc.keys {
            if jwk.kty == "RSA" {
                if let (Some(kid), Some(n), Some(e)) = (jwk.kid, jwk.n, jwk.e) {
                    if let Ok(dk) = DecodingKey::from_rsa_components(&n, &e) {
                        keys.insert(kid, dk);
                    }
                }
            }
        }

        let now = Instant::now();
        Ok(CachedJwks {
            keys,
            fetched_at: now,
            expires_at: now + Duration::from_secs(max_age),
        })
    }
}

fn check_caller_active(caller: &CallerConfig) -> Result<(), ProxyError> {
    if !caller.enabled {
        return Err(ProxyError::Forbidden("caller_disabled"));
    }
    if let Some(exp) = caller.expires_at {
        if Utc::now() >= exp {
            return Err(ProxyError::Unauthorized("caller_expired"));
        }
    }
    Ok(())
}

fn looks_like_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None) => !a.is_empty() && !b.is_empty() && !c.is_empty(),
        _ => false,
    }
}

/// `Basic base64(user:password)` with a non-empty password: (user, password). Bounded: a key is
/// short, and anything longer isn't one.
fn basic_credentials(value: &str) -> Option<(String, String)> {
    const MAX: usize = 1024;
    let encoded = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?
        .trim();
    if encoded.is_empty() || encoded.len() > MAX {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, password) = text.split_once(':')?;
    if password.is_empty()
        || password.chars().any(char::is_control)
        || user.chars().any(char::is_control)
    {
        return None;
    }
    Some((user.to_string(), password.to_string()))
}

fn parse_max_age(header: &str) -> Option<u64> {
    for part in header.split(',') {
        let p = part.trim();
        if let Some(val) = p
            .strip_prefix("max-age=")
            .or_else(|| p.strip_prefix("MAX-AGE="))
        {
            if let Ok(secs) = val.trim().parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

#[derive(Deserialize)]
struct GoogleOidcClaims {
    email: Option<String>,
    email_verified: Option<bool>,
}

#[derive(Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

#[derive(Deserialize)]
struct JwkKey {
    kty: String,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

/// Shareable Arc alias for `Authenticator`.
pub type SharedAuthenticator = Arc<Authenticator>;

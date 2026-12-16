use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::KeyveilError;

/// Top-level Keyveil configuration. Every field is optional and defaults to secure, minimal settings.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Configuration schema version (currently `"1"`).
    #[serde(default = "default_version")]
    pub version: String,

    /// HTTP listener, timeouts, limits, and shutdown behavior.
    #[serde(default)]
    pub server: ServerConfig,

    /// Security hardening options (secret scrubbing, header stripping, body caps).
    #[serde(default)]
    pub security: SecurityConfig,

    /// Embedded Home Page & diagnostic endpoints (`/_keyveil/*`). Opt-in (`enabled: false` by default).
    #[serde(default)]
    pub ui: UiConfig,

    /// Passkey-protected Admin UI & control plane (`/_keyveil/admin`). Opt-in (`enabled: false` by default).
    #[serde(default)]
    pub admin: AdminConfig,

    /// OIDC verification settings for GCP Service Account identity tokens.
    #[serde(default)]
    pub oidc: OidcConfig,

    /// Secret cache & provider settings (GCP Secret Manager, env, file, static).
    #[serde(default)]
    pub secrets: SecretsConfig,

    /// Upstream backend services that Keyveil can proxy to.
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,

    /// Authorized callers (virtual keys and/or GCP service accounts) and their bindings.
    #[serde(default)]
    pub callers: Vec<CallerConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: default_version(),
            server: ServerConfig::default(),
            security: SecurityConfig::default(),
            ui: UiConfig::default(),
            admin: AdminConfig::default(),
            oidc: OidcConfig::default(),
            secrets: SecretsConfig::default(),
            services: BTreeMap::new(),
            callers: Vec::new(),
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("version", &self.version)
            .field("server", &self.server)
            .field("security", &self.security)
            .field("ui", &self.ui)
            .field("admin", &self.admin)
            .field("oidc", &self.oidc)
            .field("secrets", &self.secrets)
            .field("services_count", &self.services.len())
            .field("callers_count", &self.callers.len())
            .finish()
    }
}

fn default_version() -> String {
    "1".to_string()
}

/// HTTP server listener and timeout configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Bind address in `host:port` form. Overridden by `--listen` or `PORT` env var (Cloud Run).
    #[serde(default = "default_listen")]
    pub listen: String,

    /// TCP/TLS connect timeout to upstream backends, in seconds.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,

    /// End-to-end upstream response header timeout, in seconds (default: 120).
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,

    /// Deadline in seconds to read the incoming client request body (Slow-POST defense; default: 30).
    #[serde(default = "default_request_body_timeout_secs")]
    pub request_body_timeout_secs: u64,

    /// Maximum idle gap in seconds between upstream response body chunks/frames.
    /// Defaults to `request_timeout_secs` when omitted. Legitimate SSE streams stay alive as long as
    /// chunks or heartbeats arrive within this window; stalled upstreams abort cleanly.
    #[serde(default)]
    pub response_body_idle_timeout_secs: Option<u64>,

    /// Maximum time to drain in-flight requests on SIGTERM/SIGINT, in seconds.
    #[serde(default = "default_shutdown_timeout_secs")]
    pub shutdown_timeout_secs: u64,

    /// HTTP/1 request header read timeout in seconds (Slowloris defense; default: 15).
    #[serde(default = "default_header_read_timeout_secs")]
    pub header_read_timeout_secs: u64,

    /// Maximum concurrent incoming TCP connections accepted simultaneously (default: 1024).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Structured log format: `"json"` (default, ideal for Cloud Run / prod) or `"pretty"`.
    #[serde(default = "default_log_format")]
    pub log_format: LogFormat,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            connect_timeout_secs: default_connect_timeout_secs(),
            request_timeout_secs: default_request_timeout_secs(),
            request_body_timeout_secs: default_request_body_timeout_secs(),
            response_body_idle_timeout_secs: None,
            shutdown_timeout_secs: default_shutdown_timeout_secs(),
            header_read_timeout_secs: default_header_read_timeout_secs(),
            max_connections: default_max_connections(),
            log_format: default_log_format(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

fn default_listen() -> String {
    "0.0.0.0:8080".to_string()
}
fn default_connect_timeout_secs() -> u64 {
    10
}
fn default_request_timeout_secs() -> u64 {
    120
}
fn default_request_body_timeout_secs() -> u64 {
    30
}
fn default_shutdown_timeout_secs() -> u64 {
    15
}
fn default_header_read_timeout_secs() -> u64 {
    15
}
fn default_max_connections() -> usize {
    1024
}
fn default_log_format() -> LogFormat {
    LogFormat::Json
}

/// Global security hardening knobs.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Maximum incoming request body size in bytes (default: 10 MiB).
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: usize,

    /// Scrub the real injected secret if an upstream echoes it back in a 4xx/5xx error body (default: true).
    #[serde(default = "default_true")]
    pub scrub_error_responses: bool,

    /// Scrub the real injected secret from ALL upstream response headers regardless of HTTP status code (2xx-5xx),
    /// including `Location`, `WWW-Authenticate`, and custom headers (default: true).
    #[serde(default = "default_true")]
    pub scrub_response_headers: bool,

    /// Reject upstream 3xx redirect responses with `502 Bad Gateway` instead of forwarding `Location`
    /// (default: false; recommended `true` for API/LLM upstreams).
    #[serde(default)]
    pub reject_upstream_redirects: bool,

    /// Maximum error response body size (bytes) buffered for secret scrubbing (default: 64 KiB).
    #[serde(default = "default_scrub_max_bytes")]
    pub scrub_max_bytes: usize,

    /// Strip incoming `Cookie` headers before forwarding upstream (default: true).
    #[serde(default = "default_true")]
    pub strip_cookies: bool,

    /// Additional caller header names to read virtual keys from (besides `Authorization` and `X-API-Key`).
    #[serde(default)]
    pub virtual_key_headers: Vec<String>,

    /// Header name callers can send to explicitly pick a service (default: `X-Keyveil-Service`).
    #[serde(default = "default_service_header")]
    pub service_header: String,

    /// Allow `/s/<service>/...` automatic path prefix routing (default: true).
    #[serde(default = "default_true")]
    pub enable_path_routing: bool,

    /// If set, only requests whose `Host` (without port) is one of these names are served;
    /// others get 421. Defends a loopback-only proxy against DNS rebinding from web pages,
    /// e.g. `["127.0.0.1", "localhost", "::1"]`. Empty (default) accepts any host.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,

    /// Host names a web page must never reach: a request addressed to one of them that carries
    /// `Origin` or `Sec-Fetch-*` (sent by browsers) gets 421. For names a hostile network's DNS
    /// could point at this machine, such as the ones containers use to reach it.
    #[serde(default)]
    pub no_browser_hosts: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_request_body_bytes: default_max_request_body_bytes(),
            scrub_error_responses: true,
            scrub_response_headers: true,
            reject_upstream_redirects: false,
            scrub_max_bytes: default_scrub_max_bytes(),
            strip_cookies: true,
            virtual_key_headers: Vec::new(),
            service_header: default_service_header(),
            enable_path_routing: true,
            allowed_hosts: Vec::new(),
            no_browser_hosts: Vec::new(),
        }
    }
}

fn default_max_request_body_bytes() -> usize {
    10 * 1024 * 1024
}
fn default_scrub_max_bytes() -> usize {
    64 * 1024
}
fn default_true() -> bool {
    true
}
fn default_service_header() -> String {
    "x-keyveil-service".to_string()
}

/// Embedded Home Page and diagnostic endpoint settings. Strictly opt-in by default.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UiConfig {
    /// Serve the embedded Home Page at `/_keyveil` and unauthenticated `GET /` (default: false, opt-in).
    #[serde(default)]
    pub enabled: bool,

    /// Expose non-sensitive topology metadata (service names, upstream hosts, auth counts) at `/_keyveil/info` (default: false, opt-in).
    /// Secret values, secret URIs, virtual key hashes, and caller emails are NEVER exposed.
    #[serde(default)]
    pub expose_topology: bool,

    /// Expose Prometheus metrics at `/_keyveil/metrics` (default: true).
    #[serde(default = "default_true")]
    pub expose_metrics: bool,

    /// Expose JSON Schema at `/_keyveil/schema.json` (default: false, opt-in).
    #[serde(default)]
    pub expose_schema: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            expose_topology: false,
            expose_metrics: true,
            expose_schema: false,
        }
    }
}

/// Passkey-protected Admin UI & control plane configuration. Strictly opt-in by default.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Enable the Passkey-protected Admin UI & API at `/_keyveil/admin` (default: false, opt-in).
    #[serde(default)]
    pub enabled: bool,

    /// WebAuthn Relying Party ID (domain without scheme/port, e.g. `"localhost"` or `"keyveil.example.com"`).
    #[serde(default = "default_rp_id")]
    pub rp_id: String,

    /// WebAuthn Relying Party display name shown in browser Passkey prompts.
    #[serde(default = "default_rp_name")]
    pub rp_name: String,

    /// Expected browser origin for WebAuthn & CSRF checks (e.g. `"https://keyveil.example.com"` or `"http://localhost:8080"`).
    /// When omitted, defaults to `"http://localhost:<port>"` for `localhost` or `"https://<rp_id>"`.
    #[serde(default)]
    pub origin: Option<String>,

    /// Admin session cookie lifetime in seconds (default: 3600 = 1 hour).
    #[serde(default = "default_admin_session_ttl_secs")]
    pub session_ttl_secs: u64,

    /// Require biometric / PIN user verification (`UV` flag) on Passkey assertions (default: true).
    #[serde(default = "default_true")]
    pub require_user_verification: bool,

    /// Opt-in: allow authenticated admins to create or rotate real secrets in secret backends (write-only; secrets can NEVER be read back).
    /// Default: false (keeps Keyveil strictly read-only toward secret providers).
    #[serde(default)]
    pub allow_secret_writes: bool,

    /// Directory allowed for writing `file://` secrets when `allow_secret_writes: true` (optional).
    #[serde(default)]
    pub writable_secrets_dir: Option<String>,

    /// Persistence backend for Admin UI state (services, callers, registered passkeys).
    /// Defaults to `memory` (zero database, zero disk writes).
    #[serde(default)]
    pub store: AdminStoreConfig,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rp_id: default_rp_id(),
            rp_name: default_rp_name(),
            origin: None,
            session_ttl_secs: default_admin_session_ttl_secs(),
            require_user_verification: true,
            allow_secret_writes: false,
            writable_secrets_dir: None,
            store: AdminStoreConfig::Memory,
        }
    }
}

fn default_rp_id() -> String {
    "localhost".to_string()
}
fn default_rp_name() -> String {
    "Keyveil Admin".to_string()
}
fn default_admin_session_ttl_secs() -> u64 {
    3600
}

/// Opt-in state persistence backend for the Admin UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminStoreConfig {
    /// Ephemeral in-memory state (default — zero database, zero disk writes).
    #[default]
    Memory,

    /// Atomic JSON state file on local disk / Docker volume / Kubernetes PVC (`0600` permissions, zero DB).
    File {
        /// File path where Keyveil persists managed services, callers, and passkeys.
        path: String,
    },

    /// Versioned GCP Secret Manager secret (serverless Cloud Run persistence with zero database).
    GcpSecretManager {
        /// Secret name (uses `secrets.gcp.default_project`) or full `projects/<p>/secrets/<name>`.
        secret: String,
    },

    /// Opt-in pure-Rust embedded ACID database (`redb`). Requires building Keyveil with `--features db`.
    Db {
        /// Path to the embedded database file (e.g. `/var/lib/keyveil/keyveil.db`).
        path: String,
    },

    /// Opt-in PostgreSQL HA state store (uses `secrets.postgres`). Requires `--features postgres`.
    Postgres,
}

/// OIDC / JWT verification settings for GCP Service Account authentication.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Expected `aud` claim on incoming GCP OIDC identity tokens (e.g. `https://keyveil.example.com`).
    /// Required when any caller uses `gcp_service_account`.
    #[serde(default)]
    pub audience: Option<String>,

    /// Allowed JWT issuers (defaults to Google's issuers: `https://accounts.google.com` and `accounts.google.com`).
    #[serde(default = "default_google_issuers")]
    pub issuers: Vec<String>,

    /// JWKS endpoint URL (defaults to `https://www.googleapis.com/oauth2/v3/certs`).
    #[serde(default = "default_google_jwks_url")]
    pub jwks_url: String,

    /// Fallback JWKS cache TTL in seconds when the server doesn't send `Cache-Control` (default: 3600).
    #[serde(default = "default_jwks_cache_ttl_secs")]
    pub jwks_cache_ttl_secs: u64,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            audience: None,
            issuers: default_google_issuers(),
            jwks_url: default_google_jwks_url(),
            jwks_cache_ttl_secs: default_jwks_cache_ttl_secs(),
        }
    }
}

fn default_google_issuers() -> Vec<String> {
    vec![
        "https://accounts.google.com".to_string(),
        "accounts.google.com".to_string(),
    ]
}

fn default_google_jwks_url() -> String {
    "https://www.googleapis.com/oauth2/v3/certs".to_string()
}

fn default_jwks_cache_ttl_secs() -> u64 {
    3600
}

/// Secret cache & provider configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// In-memory secret cache TTL in seconds (default: 300). Secrets are zeroized on drop.
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,

    /// Minimum seconds between forced cache invalidations triggered by upstream `401` responses (default: 10).
    #[serde(default = "default_refresh_cooldown_secs")]
    pub refresh_cooldown_secs: u64,

    /// Retry an idempotent/buffered request once after refreshing a secret on upstream `401` (default: true).
    #[serde(default = "default_true")]
    pub retry_on_401: bool,

    /// Google Cloud Secret Manager settings.
    #[serde(default)]
    pub gcp: GcpSecretProviderConfig,

    /// Opt-in PostgreSQL envelope-encrypted secret backend (`pg://`) and HA state store.
    /// Requires compiling Keyveil with `--features postgres`.
    #[serde(default)]
    pub postgres: Option<PostgresSecretConfig>,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            cache_ttl_secs: default_cache_ttl_secs(),
            refresh_cooldown_secs: default_refresh_cooldown_secs(),
            retry_on_401: true,
            gcp: GcpSecretProviderConfig::default(),
            postgres: None,
        }
    }
}

/// Opt-in PostgreSQL encrypted secret backend configuration (`pg://`).
///
/// Every secret version is encrypted with a fresh random 256-bit DEK using AES-256-GCM
/// with context-bound AAD (`name` + `version`), and the DEK is wrapped by an external KEK
/// (env master key or GCP Cloud KMS) that is NEVER stored in Postgres.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PostgresSecretConfig {
    /// Environment variable holding the PostgreSQL connection string (default: `"KEYVEIL_POSTGRES_URL"`).
    /// Preferred over inline `url` so database credentials never live in YAML.
    #[serde(default = "default_pg_url_env")]
    pub url_env: String,

    /// Optional inline PostgreSQL URL (strictly for local dev/testing; prefer `url_env` in production).
    #[serde(default)]
    pub url: Option<String>,

    /// TLS verification mode for PostgreSQL (`"require"` by default using pure-Rust rustls; `"disable"` for local dev only).
    #[serde(default)]
    pub ssl_mode: PostgresSslMode,

    /// External Key Encryption Key (KEK) used to wrap per-secret DEKs. NEVER stored in Postgres.
    #[serde(default)]
    pub kek: EnvelopeKekConfig,
}

impl fmt::Debug for PostgresSecretConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresSecretConfig")
            .field("url_env", &self.url_env)
            .field("has_inline_url", &self.url.is_some())
            .field("ssl_mode", &self.ssl_mode)
            .field("kek", &self.kek)
            .finish()
    }
}

fn default_pg_url_env() -> String {
    "KEYVEIL_POSTGRES_URL".to_string()
}

/// TLS mode for the opt-in PostgreSQL connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PostgresSslMode {
    /// Mandatory TLS using pure-Rust rustls + webpki root CAs (default).
    #[default]
    Require,
    /// Plaintext TCP (strictly for local loopback / Docker dev containers).
    Disable,
}

/// External Key Encryption Key (KEK) strategy for Postgres envelope encryption.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnvelopeKekConfig {
    /// 256-bit master key loaded from an environment variable (32-byte base64/base64url or 64-char hex).
    /// Generate one with `keyveil master-keygen`. Never stored in Postgres.
    MasterKeyEnv {
        /// Environment variable name holding the active 256-bit KEK (default: `"KEYVEIL_MASTER_KEY"`).
        #[serde(default = "default_master_key_env")]
        env: String,
        /// Logical identifier stored alongside wrapped DEKs to support zero-downtime key rotation (default: `"env-v1"`).
        #[serde(default = "default_master_kek_id")]
        kek_id: String,
        /// Optional previous `kek_id=ENV_VAR` mappings for decrypting older versions during KEK rotation.
        #[serde(default)]
        previous_envs: BTreeMap<String, String>,
    },

    /// Google Cloud KMS CryptoKey (REST v1 over rustls). The root key NEVER leaves Google HSM hardware.
    GcpKms {
        /// Full CryptoKey resource name: `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
        key_resource: String,
        /// Override Cloud KMS API endpoint (defaults to `https://cloudkms.googleapis.com`).
        #[serde(default = "default_gcp_kms_endpoint")]
        api_endpoint: String,
    },
}

impl Default for EnvelopeKekConfig {
    fn default() -> Self {
        Self::MasterKeyEnv {
            env: default_master_key_env(),
            kek_id: default_master_kek_id(),
            previous_envs: BTreeMap::new(),
        }
    }
}

fn default_master_key_env() -> String {
    "KEYVEIL_MASTER_KEY".to_string()
}
fn default_master_kek_id() -> String {
    "env-v1".to_string()
}
fn default_gcp_kms_endpoint() -> String {
    "https://cloudkms.googleapis.com".to_string()
}

fn default_cache_ttl_secs() -> u64 {
    300
}
fn default_refresh_cooldown_secs() -> u64 {
    10
}

/// Google Cloud Secret Manager provider configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GcpSecretProviderConfig {
    /// Default GCP project ID used for shorthand secret URIs like `gcp://my-secret`.
    #[serde(default)]
    pub default_project: Option<String>,

    /// Path to a GCP Service Account JSON key file.
    /// When omitted, Keyveil uses `GOOGLE_APPLICATION_CREDENTIALS`, then GCE/Cloud Run/GKE metadata server, then local `gcloud` ADC.
    #[serde(default)]
    pub credentials_file: Option<String>,

    /// Override the Secret Manager API base URL (defaults to `https://secretmanager.googleapis.com`).
    /// Useful for Private Service Connect endpoints or testing.
    #[serde(default = "default_gcp_sm_endpoint")]
    pub api_endpoint: String,

    /// Override the GCP Metadata Server base URL (defaults to `http://metadata.google.internal`).
    #[serde(default = "default_gcp_metadata_endpoint")]
    pub metadata_endpoint: String,

    /// Override the OAuth2 token endpoint (defaults to `https://oauth2.googleapis.com/token`).
    #[serde(default = "default_gcp_token_endpoint")]
    pub token_endpoint: String,
}

impl Default for GcpSecretProviderConfig {
    fn default() -> Self {
        Self {
            default_project: None,
            credentials_file: None,
            api_endpoint: default_gcp_sm_endpoint(),
            metadata_endpoint: default_gcp_metadata_endpoint(),
            token_endpoint: default_gcp_token_endpoint(),
        }
    }
}

fn default_gcp_sm_endpoint() -> String {
    "https://secretmanager.googleapis.com".to_string()
}
fn default_gcp_metadata_endpoint() -> String {
    "http://metadata.google.internal".to_string()
}
fn default_gcp_token_endpoint() -> String {
    "https://oauth2.googleapis.com/token".to_string()
}

/// Configuration for a single upstream backend service.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Human-readable description shown on the Home Page (optional).
    #[serde(default)]
    pub description: Option<String>,

    /// Upstream base URL (`https://api.openai.com` or `http://internal-svc:8000`). Must not contain userinfo or fragments.
    pub upstream: String,

    /// Default secret URI for this service (`gcp://...`, `env://...`, `file://...`, or `static://...` for dev).
    /// May be omitted if every caller binding overrides `secret` individually.
    #[serde(default)]
    pub secret: Option<String>,

    /// How the resolved secret is injected into upstream requests.
    pub inject: InjectConfig,

    /// Optional explicit path prefix that routes to this service (e.g. `"/openai"`). Stripped before forwarding unless `strip_prefix: false`.
    #[serde(default)]
    pub path_prefix: Option<String>,

    /// Strip `path_prefix` (or `/s/<service>`) before forwarding to the upstream (default: true).
    #[serde(default = "default_true")]
    pub strip_prefix: bool,

    /// Optional `Host` header values that automatically route to this service (e.g. `["openai.proxy.internal"]`).
    #[serde(default)]
    pub hosts: Vec<String>,

    /// Optional static headers added to every request forwarded to this upstream (e.g. `anthropic-version: 2023-06-01`).
    #[serde(default)]
    pub static_headers: BTreeMap<String, String>,

    /// Optional per-service request body size limit override in bytes.
    #[serde(default)]
    pub max_request_body_bytes: Option<usize>,

    /// Optional per-service upstream response-header timeout override in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,

    /// Optional per-service incoming request-body read timeout override in seconds.
    #[serde(default)]
    pub request_body_timeout_secs: Option<u64>,

    /// Optional per-service upstream response-body inter-chunk idle timeout override in seconds.
    #[serde(default)]
    pub response_body_idle_timeout_secs: Option<u64>,

    /// Optional per-service override of `security.reject_upstream_redirects`.
    #[serde(default)]
    pub reject_upstream_redirects: Option<bool>,
}

impl fmt::Debug for ServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceConfig")
            .field("upstream", &self.upstream)
            .field("has_secret", &self.secret.is_some())
            .field("inject", &self.inject)
            .field("path_prefix", &self.path_prefix)
            .field("hosts", &self.hosts)
            .finish()
    }
}

/// Strategy for injecting the real secret into the upstream HTTP request.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InjectConfig {
    /// Sets `Authorization: Bearer <secret>`.
    Bearer,

    /// Sets `<name>: <prefix><secret>` (e.g. `PRIVATE-TOKEN: <secret>` or `Authorization: Token <secret>`).
    Header {
        /// HTTP header name to inject.
        name: String,
        /// Optional literal prefix prepended to the secret (e.g. `"Token "` or `"ApiKey "`).
        #[serde(default)]
        prefix: String,
    },

    /// Sets `Authorization: Basic base64(<username>:<secret>)`.
    /// If `username` is omitted, the secret itself is expected to be `user:pass`.
    Basic {
        /// Optional static username; when set, encodes `<username>:<secret>`.
        #[serde(default)]
        username: Option<String>,
    },

    /// Appends `?<param>=<secret>` to the upstream query string (URL-encoded, never logged).
    Query {
        /// Query parameter name (e.g. `"api_key"` or `"key"`).
        param: String,
    },

    /// Sends the secret the same way the caller sent its virtual key, so one service works for
    /// clients that authenticate differently (e.g. a native SDK using `x-goog-api-key` and an
    /// OpenAI-compatible client using `Authorization: Bearer` against the same API):
    /// - `Authorization: Bearer|Token|ApiKey <key>` -> `Authorization` with the same scheme;
    /// - `x-api-key`, `private-token` or a `security.virtual_key_headers` header -> that header.
    ///
    /// Keyveil-only headers (`x-keyveil-key`, `x-serverless-authorization`) and GCP OIDC callers
    /// use `fallback` (`bearer` or `header` only; default `bearer`). The secret is only ever put in
    /// one of these credential headers, never in the query string or an arbitrary header.
    MatchCaller {
        #[serde(default)]
        fallback: Option<Box<InjectConfig>>,
    },

    /// Exchanges the fetched secret (`client_secret`) for a cached OAuth2 `access_token` using
    /// `grant_type=client_credentials` and injects `Authorization: Bearer <access_token>`.
    /// Ideal for Microsoft Graph, SharePoint, Salesforce, SAP BTP/OData, ServiceNow, Okta, etc.
    Oauth2ClientCredentials {
        /// OAuth2 token endpoint URL (e.g. `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`).
        token_url: String,
        /// OAuth2 client ID (application ID).
        client_id: String,
        /// Optional OAuth2 scope (e.g. `"https://graph.microsoft.com/.default"`).
        #[serde(default)]
        scope: Option<String>,
        /// How client credentials are sent to `token_url`: `"body"` (default, Entra ID / Salesforce) or `"basic"` (SAP / Okta).
        #[serde(default)]
        auth_method: OAuth2ClientAuth,
        /// Optional extra form parameters (e.g. `audience`, `resource`).
        #[serde(default)]
        extra_params: BTreeMap<String, String>,
    },
}

/// Client authentication method when calling an OAuth2 token endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OAuth2ClientAuth {
    /// Send `client_id` and `client_secret` in the `application/x-www-form-urlencoded` body (default).
    #[default]
    Body,
    /// Send `Authorization: Basic base64(client_id:client_secret)`.
    Basic,
}

/// Authorized caller identity and its service permissions.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallerConfig {
    /// Unique human-readable caller identifier used in audit logs and metrics (e.g. `"coding-agent"`, `"alice"`).
    pub name: String,

    /// Whether this caller is enabled (default: true). Set to `false` for instant soft-revocation.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Optional UTC expiration timestamp (RFC 3339, e.g. `"2027-01-01T00:00:00Z"`). Requests after this time are rejected.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,

    /// SHA-256 hash of a virtual key (`sha256:<64 hex chars>`), generated via `keyveil keygen`.
    #[serde(default)]
    pub virtual_key_hash: Option<String>,

    /// GCP Service Account email (exact or glob, e.g. `"agent@my-proj.iam.gserviceaccount.com"` or `"*@my-proj.iam.gserviceaccount.com"`).
    /// Authenticated via Google OIDC ID token in `Authorization: Bearer <jwt>`.
    #[serde(default)]
    pub gcp_service_account: Option<String>,

    /// Optional default service when the caller has access to multiple services and the request specifies no prefix/host/header.
    /// Note: when `services` has exactly 1 entry, that service is chosen automatically ("pure magic" mode).
    #[serde(default)]
    pub default_service: Option<String>,

    /// Services this caller may access, with optional per-caller secret override and method/path policies.
    pub services: Vec<ServiceBinding>,

    /// Optional per-caller rate limit.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
}

impl fmt::Debug for CallerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerConfig")
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("expires_at", &self.expires_at)
            .field("has_virtual_key", &self.virtual_key_hash.is_some())
            .field("has_gcp_sa", &self.gcp_service_account.is_some())
            .field("services_count", &self.services.len())
            .finish()
    }
}

/// Grants a caller access to a specific upstream service, with optional secret override and policy rules.
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceBinding {
    /// Name of a service defined under top-level `services`.
    pub service: String,

    /// Optional per-caller secret URI override (e.g. `gcp://openai-team-a` instead of the service default).
    #[serde(default)]
    pub secret: Option<String>,

    /// Optional per-caller injection strategy override.
    #[serde(default)]
    pub inject: Option<InjectConfig>,

    /// Allowed HTTP methods (e.g. `["GET", "POST"]`). Empty means all methods are allowed.
    #[serde(default)]
    pub allow_methods: Vec<String>,

    /// Allowed normalized path globs (e.g. `["/v1/chat/completions", "/v1/models/**"]`). Empty means all paths are allowed.
    #[serde(default)]
    pub allow_paths: Vec<String>,

    /// Denied normalized path globs evaluated BEFORE `allow_paths` (e.g. `["/v1/admin/**"]`).
    #[serde(default)]
    pub deny_paths: Vec<String>,

    /// Also allow `POST …/git-upload-pack` when `allow_methods` leaves POST out: git fetches
    /// (clone, pull) with that request, which only reads. Pushing (`git-receive-pack`) stays
    /// refused. `deny_paths` and `allow_paths` still apply.
    #[serde(default)]
    pub allow_git_fetch: bool,
}

impl fmt::Debug for ServiceBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceBinding")
            .field("service", &self.service)
            .field("has_secret_override", &self.secret.is_some())
            .field("allow_methods", &self.allow_methods)
            .field("allow_paths", &self.allow_paths)
            .field("deny_paths", &self.deny_paths)
            .field("allow_git_fetch", &self.allow_git_fetch)
            .finish()
    }
}

/// Token-bucket rate limit configuration per caller.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained requests allowed per minute.
    pub requests_per_minute: u32,

    /// Maximum short burst capacity (defaults to `max(1, requests_per_minute / 6)` if omitted).
    #[serde(default)]
    pub burst: Option<u32>,
}

impl Config {
    /// Load and validate a configuration file (YAML or JSON).
    pub fn from_file(path: &Path) -> Result<Self, KeyveilError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            KeyveilError::Config(format!("failed to read '{}': {e}", path.display()))
        })?;
        Self::from_yaml_str(&raw)
    }

    /// Parse and validate configuration from a YAML (or JSON) string.
    pub fn from_yaml_str(raw: &str) -> Result<Self, KeyveilError> {
        let cfg: Config = serde_yaml_ng::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serialize this configuration back to clean YAML with a JSON Schema directive header.
    pub fn to_yaml_string(&self) -> Result<String, KeyveilError> {
        let body = serde_yaml_ng::to_string(self)?;
        Ok(format!(
            "# yaml-language-server: $schema=./schema/keyveil.schema.json\n{body}"
        ))
    }

    /// Generate the JSON Schema for `Config` (guaranteed to match the Rust types).
    pub fn json_schema_string() -> Result<String, KeyveilError> {
        let schema = schemars::schema_for!(Config);
        Ok(serde_json::to_string_pretty(&schema)?)
    }

    /// Comprehensive semantic validation to catch misconfigurations before serving traffic.
    ///
    /// Only the built-in secret URI schemes (see [`BUILTIN_SECRET_SCHEMES`]) are accepted.
    pub fn validate(&self) -> Result<(), KeyveilError> {
        self.validate_with_secret_schemes(&[])
    }

    /// Like [`Config::validate`], but additionally accepts secret URIs using the given custom
    /// schemes. Embedders pass the schemes of the custom `SecretProvider`s they registered
    /// (e.g. `["keychain"]`); every other unknown scheme is still rejected.
    pub fn validate_with_secret_schemes(&self, extra_schemes: &[&str]) -> Result<(), KeyveilError> {
        for scheme in extra_schemes {
            validate_custom_secret_scheme(scheme)?;
        }
        for (field, h) in self
            .security
            .allowed_hosts
            .iter()
            .map(|h| ("allowed_hosts", h))
            .chain(
                self.security
                    .no_browser_hosts
                    .iter()
                    .map(|h| ("no_browser_hosts", h)),
            )
        {
            if h.is_empty()
                || h.len() > 253
                || h.chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '/')
            {
                return Err(KeyveilError::Config(format!(
                    "security.{field} entry '{h}' must be a bare host name or IP address"
                )));
            }
        }
        if self.version != "1" {
            return Err(KeyveilError::Config(format!(
                "unsupported config version '{}'; expected \"1\"",
                self.version
            )));
        }

        if self.server.connect_timeout_secs == 0
            || self.server.request_timeout_secs == 0
            || self.server.request_body_timeout_secs == 0
            || self.server.response_body_idle_timeout_secs == Some(0)
            || self.server.header_read_timeout_secs == 0
            || self.server.max_connections == 0
        {
            return Err(KeyveilError::Config(
                "server timeouts and max_connections must be greater than 0".to_string(),
            ));
        }

        if self.security.max_request_body_bytes == 0 {
            return Err(KeyveilError::Config(
                "security.max_request_body_bytes must be greater than 0".to_string(),
            ));
        }

        // Validate services
        let mut seen_prefixes = HashSet::new();
        let mut seen_hosts = HashSet::new();
        let mut uses_gcp_secrets = false;
        let mut uses_pg_secrets = false;

        for (name, svc) in &self.services {
            validate_service_name(name)?;
            validate_upstream_url(name, &svc.upstream)?;
            validate_inject(name, &svc.inject)?;

            if let Some(ref uri) = svc.secret {
                validate_secret_uri_with_schemes(
                    uri,
                    self.secrets.gcp.default_project.as_deref(),
                    extra_schemes,
                )?;
                if uri.starts_with("gcp://") {
                    uses_gcp_secrets = true;
                }
                if uri.starts_with("pg://") {
                    uses_pg_secrets = true;
                }
            }

            if svc.timeout_secs == Some(0)
                || svc.request_body_timeout_secs == Some(0)
                || svc.response_body_idle_timeout_secs == Some(0)
            {
                return Err(KeyveilError::Config(format!(
                    "service '{name}' timeout overrides must be greater than 0"
                )));
            }
            for hdr_name in svc.static_headers.keys() {
                if hdr_name.eq_ignore_ascii_case("host") {
                    return Err(KeyveilError::Config(format!(
                        "service '{name}' static_headers must not set 'Host'; outbound authority is derived solely from the configured upstream URI"
                    )));
                }
            }
            if let Some(ref prefix) = svc.path_prefix {
                if !prefix.starts_with('/') || prefix == "/" || prefix.starts_with("/_keyveil") {
                    return Err(KeyveilError::Config(format!(
                        "service '{name}': path_prefix '{prefix}' must start with '/', cannot be '/', and cannot start with '/_keyveil'"
                    )));
                }
                let norm = prefix.trim_end_matches('/').to_string();
                if !seen_prefixes.insert(norm.clone()) {
                    return Err(KeyveilError::Config(format!(
                        "duplicate path_prefix '{norm}' across services"
                    )));
                }
            }

            for host in &svc.hosts {
                let h = host.to_ascii_lowercase();
                if h.is_empty() || h.contains('/') || h.contains(' ') {
                    return Err(KeyveilError::Config(format!(
                        "service '{name}': invalid host '{host}'"
                    )));
                }
                if !seen_hosts.insert(h.clone()) {
                    return Err(KeyveilError::Config(format!(
                        "duplicate host '{h}' across services"
                    )));
                }
            }

            for header_name in svc.static_headers.keys() {
                http::header::HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| {
                    KeyveilError::Config(format!(
                        "service '{name}': invalid static header name '{header_name}'"
                    ))
                })?;
            }
        }

        // Validate callers
        let mut seen_callers = HashSet::new();
        let mut seen_key_hashes = HashSet::new();
        let mut has_gcp_sa_caller = false;

        for caller in &self.callers {
            if caller.name.trim().is_empty() {
                return Err(KeyveilError::Config(
                    "caller name cannot be empty".to_string(),
                ));
            }
            if !seen_callers.insert(caller.name.clone()) {
                return Err(KeyveilError::Config(format!(
                    "duplicate caller name '{}'",
                    caller.name
                )));
            }

            if caller.virtual_key_hash.is_none() && caller.gcp_service_account.is_none() {
                return Err(KeyveilError::Config(format!(
                    "caller '{}': must specify virtual_key_hash and/or gcp_service_account",
                    caller.name
                )));
            }

            if let Some(ref hash) = caller.virtual_key_hash {
                let normalized = validate_sha256_hash(&caller.name, hash)?;
                if !seen_key_hashes.insert(normalized) {
                    return Err(KeyveilError::Config(format!(
                        "duplicate virtual_key_hash detected on caller '{}'",
                        caller.name
                    )));
                }
            }

            if let Some(ref sa) = caller.gcp_service_account {
                if !sa.contains('@') || sa.contains(' ') {
                    return Err(KeyveilError::Config(format!(
                        "caller '{}': invalid gcp_service_account '{sa}'",
                        caller.name
                    )));
                }
                has_gcp_sa_caller = true;
            }

            if caller.services.is_empty() {
                return Err(KeyveilError::Config(format!(
                    "caller '{}': must bind at least one service",
                    caller.name
                )));
            }

            let mut bound_services = HashSet::new();
            for binding in &caller.services {
                let svc = self.services.get(&binding.service).ok_or_else(|| {
                    KeyveilError::Config(format!(
                        "caller '{}': references unknown service '{}'",
                        caller.name, binding.service
                    ))
                })?;

                if !bound_services.insert(binding.service.clone()) {
                    return Err(KeyveilError::Config(format!(
                        "caller '{}': duplicate binding for service '{}'",
                        caller.name, binding.service
                    )));
                }

                // Either the binding or the service must define a secret
                match (&binding.secret, &svc.secret) {
                    (Some(uri), _) => {
                        validate_secret_uri_with_schemes(
                            uri,
                            self.secrets.gcp.default_project.as_deref(),
                            extra_schemes,
                        )?;
                        if uri.starts_with("gcp://") {
                            uses_gcp_secrets = true;
                        }
                        if uri.starts_with("pg://") {
                            uses_pg_secrets = true;
                        }
                    }
                    (None, Some(_)) => {}
                    (None, None) => {
                        return Err(KeyveilError::Config(format!(
                            "caller '{}', service '{}': neither the service nor the caller binding specifies a secret",
                            caller.name, binding.service
                        )));
                    }
                }

                if let Some(ref inject) = binding.inject {
                    validate_inject(&binding.service, inject)?;
                }

                for m in &binding.allow_methods {
                    if http::Method::from_bytes(m.to_ascii_uppercase().as_bytes()).is_err() {
                        return Err(KeyveilError::Config(format!(
                            "caller '{}', service '{}': invalid HTTP method '{m}'",
                            caller.name, binding.service
                        )));
                    }
                }
            }

            if let Some(ref def_svc) = caller.default_service {
                if !bound_services.contains(def_svc) {
                    return Err(KeyveilError::Config(format!(
                        "caller '{}': default_service '{def_svc}' is not in its bound services",
                        caller.name
                    )));
                }
            }

            if let Some(ref rl) = caller.rate_limit {
                if rl.requests_per_minute == 0 {
                    return Err(KeyveilError::Config(format!(
                        "caller '{}': rate_limit.requests_per_minute must be > 0",
                        caller.name
                    )));
                }
                if let Some(0) = rl.burst {
                    return Err(KeyveilError::Config(format!(
                        "caller '{}': rate_limit.burst must be > 0",
                        caller.name
                    )));
                }
            }
        }

        if has_gcp_sa_caller {
            if self
                .oidc
                .audience
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(KeyveilError::Config(
                    "oidc.audience must be set when any caller uses gcp_service_account"
                        .to_string(),
                ));
            }
            Url::parse(&self.oidc.jwks_url).map_err(|e| {
                KeyveilError::Config(format!(
                    "invalid oidc.jwks_url '{}': {e}",
                    self.oidc.jwks_url
                ))
            })?;
        }

        if uses_gcp_secrets || matches!(self.admin.store, AdminStoreConfig::GcpSecretManager { .. })
        {
            Url::parse(&self.secrets.gcp.api_endpoint).map_err(|e| {
                KeyveilError::Config(format!("invalid secrets.gcp.api_endpoint: {e}"))
            })?;
        }

        if (uses_pg_secrets || matches!(self.admin.store, AdminStoreConfig::Postgres))
            && self.secrets.postgres.is_none()
        {
            return Err(KeyveilError::Config(
                "secrets.postgres must be configured when using pg:// secrets or admin.store.type: postgres"
                    .to_string(),
            ));
        }

        if let Some(ref pg) = self.secrets.postgres {
            if let EnvelopeKekConfig::GcpKms {
                ref key_resource,
                ref api_endpoint,
            } = pg.kek
            {
                if !key_resource.starts_with("projects/") || !key_resource.contains("/cryptoKeys/")
                {
                    return Err(KeyveilError::Config(format!(
                        "invalid GCP KMS key_resource '{key_resource}': expected projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>"
                    )));
                }
                Url::parse(api_endpoint).map_err(|e| {
                    KeyveilError::Config(format!("invalid GCP KMS api_endpoint: {e}"))
                })?;
            }
        }

        if self.admin.enabled {
            if self.admin.rp_id.trim().is_empty()
                || self.admin.rp_id.contains("://")
                || self.admin.rp_id.contains('/')
            {
                return Err(KeyveilError::Config(format!(
                    "admin.rp_id '{}' must be a bare hostname (e.g. 'localhost' or 'keyveil.example.com')",
                    self.admin.rp_id
                )));
            }
            if self.admin.session_ttl_secs == 0 {
                return Err(KeyveilError::Config(
                    "admin.session_ttl_secs must be greater than 0".to_string(),
                ));
            }
            if let Some(ref origin) = self.admin.origin {
                let parsed = Url::parse(origin).map_err(|e| {
                    KeyveilError::Config(format!("invalid admin.origin '{origin}': {e}"))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return Err(KeyveilError::Config(
                        "admin.origin must be an http:// or https:// origin".to_string(),
                    ));
                }
            }
            if let AdminStoreConfig::GcpSecretManager { ref secret } = self.admin.store {
                validate_secret_uri(
                    &format!("gcp://{secret}"),
                    self.secrets.gcp.default_project.as_deref(),
                )?;
            }
        }

        Ok(())
    }

    /// Collect all distinct secret URIs referenced in services and caller bindings.
    pub fn all_secret_uris(&self) -> Vec<String> {
        let mut set = HashSet::new();
        for svc in self.services.values() {
            if let Some(ref u) = svc.secret {
                set.insert(u.clone());
            }
        }
        for caller in &self.callers {
            for b in &caller.services {
                if let Some(ref u) = b.secret {
                    set.insert(u.clone());
                }
            }
        }
        let mut list: Vec<String> = set.into_iter().collect();
        list.sort();
        list
    }

    /// Opt-in strict security policy audit (`keyveil check --strict`).
    ///
    /// Keeps existing configurations backward-compatible while flagging practices that widen the
    /// blast radius of a stolen virtual key or misconfigured upstream:
    /// - Non-expiring virtual keys (`expires_at` missing)
    /// - Missing per-caller HTTP request rate limits (`rate_limit` missing)
    /// - Unrestricted methods (`allow_methods` empty)
    /// - Missing or overly broad path allowlists (`allow_paths` empty or matching `/**`, `/*`, `**`, `*`)
    /// - Non-TLS `http://` upstreams, `static://` secrets, or allowed upstream `3xx` redirects
    pub fn strict_policy_warnings(&self) -> Vec<StrictPolicyFinding> {
        let mut findings = Vec::new();

        for (svc_name, svc) in &self.services {
            if svc.upstream.starts_with("http://") {
                findings.push(StrictPolicyFinding {
                    code: "insecure_http_upstream",
                    subject: format!("service:{svc_name}"),
                    message: format!(
                        "upstream '{}' uses plaintext http:// instead of https://",
                        svc.upstream
                    ),
                    fix: format!(
                        "Change services.{svc_name}.upstream to an https:// URL so injected credentials are TLS-encrypted in transit."
                    ),
                });
            }
            if svc
                .secret
                .as_deref()
                .is_some_and(|s| s.starts_with("static://"))
            {
                findings.push(StrictPolicyFinding {
                    code: "static_secret",
                    subject: format!("service:{svc_name}"),
                    message: "uses a static:// inline secret".to_string(),
                    fix: format!(
                        "Replace services.{svc_name}.secret with gcp://<secret>, pg://<secret>, file://..., or env://..."
                    ),
                });
            }
            let rejects_redirects = svc
                .reject_upstream_redirects
                .unwrap_or(self.security.reject_upstream_redirects);
            if !rejects_redirects {
                findings.push(StrictPolicyFinding {
                    code: "redirects_allowed",
                    subject: format!("service:{svc_name}"),
                    message: "upstream 3xx redirects are forwarded rather than rejected".to_string(),
                    fix: format!(
                        "Set security.reject_upstream_redirects: true (or services.{svc_name}.reject_upstream_redirects: true)."
                    ),
                });
            }
        }

        for caller in &self.callers {
            if !caller.enabled {
                continue;
            }
            if caller.virtual_key_hash.is_some() && caller.expires_at.is_none() {
                findings.push(StrictPolicyFinding {
                    code: "non_expiring_virtual_key",
                    subject: format!("caller:{}", caller.name),
                    message: "virtual key has no expires_at timestamp".to_string(),
                    fix: format!(
                        "Add `expires_at: \"YYYY-MM-DDTHH:MM:SSZ\"` (e.g. a 30-90 day rotation window) on caller '{}'.",
                        caller.name
                    ),
                });
            }
            if caller.rate_limit.is_none() {
                findings.push(StrictPolicyFinding {
                    code: "missing_rate_limit",
                    subject: format!("caller:{}", caller.name),
                    message: "no HTTP request rate_limit configured".to_string(),
                    fix: format!(
                        "Add `rate_limit: {{ requests_per_minute: 600, burst: 100 }}` on caller '{}' (limits request velocity; pair with LiteLLM/provider quotas for LLM spend budgets).",
                        caller.name
                    ),
                });
            }
            for binding in &caller.services {
                if binding
                    .secret
                    .as_deref()
                    .is_some_and(|s| s.starts_with("static://"))
                {
                    findings.push(StrictPolicyFinding {
                        code: "static_secret",
                        subject: format!("caller:{}/service:{}", caller.name, binding.service),
                        message: "caller binding overrides secret with static://".to_string(),
                        fix: "Use gcp://, pg://, file://, or env:// instead of static://."
                            .to_string(),
                    });
                }
                if binding.allow_methods.is_empty() {
                    findings.push(StrictPolicyFinding {
                        code: "unrestricted_methods",
                        subject: format!("caller:{}/service:{}", caller.name, binding.service),
                        message: "allow_methods is empty (every HTTP method including DELETE/PUT is allowed)".to_string(),
                        fix: format!(
                            "Set explicit `allow_methods: [\"GET\", \"POST\"]` on caller '{}' binding '{}'.",
                            caller.name, binding.service
                        ),
                    });
                }
                if binding.allow_paths.is_empty() {
                    findings.push(StrictPolicyFinding {
                        code: "unrestricted_paths",
                        subject: format!("caller:{}/service:{}", caller.name, binding.service),
                        message: "allow_paths is empty (every upstream path is allowed)".to_string(),
                        fix: format!(
                            "Add narrow `allow_paths` patterns (e.g. [\"/v1beta/models/*:generateContent\"]) on caller '{}' binding '{}'.",
                            caller.name, binding.service
                        ),
                    });
                } else if binding.allow_paths.iter().any(|p| is_overly_broad_path(p)) {
                    findings.push(StrictPolicyFinding {
                        code: "broad_allow_paths",
                        subject: format!("caller:{}/service:{}", caller.name, binding.service),
                        message: format!(
                            "allow_paths contains an overly broad wildcard ({:?})",
                            binding.allow_paths
                        ),
                        fix: format!(
                            "Replace wildcard root globs (/**, /*, **, *) with specific endpoint patterns on caller '{}' binding '{}'.",
                            caller.name, binding.service
                        ),
                    });
                }
            }
        }

        findings
    }
}

/// Actionable finding returned by `Config::strict_policy_warnings()` (`keyveil check --strict`).
#[derive(Debug, Clone, Serialize)]
pub struct StrictPolicyFinding {
    pub code: &'static str,
    pub subject: String,
    pub message: String,
    pub fix: String,
}

fn is_overly_broad_path(pattern: &str) -> bool {
    matches!(
        pattern.trim(),
        "*" | "**" | "/*" | "/**" | "/v1/**" | "/v1beta/**"
    )
}

fn validate_service_name(name: &str) -> Result<(), KeyveilError> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(KeyveilError::Config(format!(
            "invalid service name '{name}': use only ASCII letters, digits, '-' or '_'"
        )));
    }
    if name == "_keyveil" {
        return Err(KeyveilError::Config(
            "service name '_keyveil' is reserved".to_string(),
        ));
    }
    Ok(())
}

fn validate_upstream_url(service: &str, raw: &str) -> Result<(), KeyveilError> {
    let url = Url::parse(raw).map_err(|e| {
        KeyveilError::Config(format!(
            "service '{service}': invalid upstream URL '{raw}': {e}"
        ))
    })?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(KeyveilError::Config(format!(
                "service '{service}': upstream scheme '{other}' is not allowed (use http or https)"
            )));
        }
    }
    if url.host_str().is_none() {
        return Err(KeyveilError::Config(format!(
            "service '{service}': upstream URL '{raw}' must include a host"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(KeyveilError::Config(format!(
            "service '{service}': upstream URL must not embed credentials (use secret + inject instead)"
        )));
    }
    if url.fragment().is_some() {
        return Err(KeyveilError::Config(format!(
            "service '{service}': upstream URL must not contain a fragment"
        )));
    }
    Ok(())
}

fn validate_inject(service: &str, inject: &InjectConfig) -> Result<(), KeyveilError> {
    match inject {
        InjectConfig::Bearer => Ok(()),
        InjectConfig::MatchCaller { fallback } => match fallback.as_deref() {
            None => Ok(()),
            Some(f @ (InjectConfig::Bearer | InjectConfig::Header { .. })) => {
                validate_inject(service, f)
            }
            Some(_) => Err(KeyveilError::Config(format!(
                "service '{service}': match_caller fallback must be 'bearer' or 'header'"
            ))),
        },
        InjectConfig::Header { name, .. } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(KeyveilError::Config(format!(
                    "service '{service}': inject.name cannot be empty"
                )));
            }
            let hdr_name =
                http::header::HeaderName::from_bytes(trimmed.as_bytes()).map_err(|_| {
                    KeyveilError::Config(format!(
                        "service '{service}': invalid inject header name '{name}'"
                    ))
                })?;
            if hdr_name == http::header::HOST {
                return Err(KeyveilError::Config(format!(
                    "service '{service}': inject.name must not be 'Host'; outbound authority is derived solely from the configured upstream URI"
                )));
            }
            Ok(())
        }
        InjectConfig::Basic { .. } => Ok(()),
        InjectConfig::Query { param } => {
            if param.trim().is_empty() || param.contains('&') || param.contains('=') {
                return Err(KeyveilError::Config(format!(
                    "service '{service}': invalid inject query param '{param}'"
                )));
            }
            Ok(())
        }
        InjectConfig::Oauth2ClientCredentials {
            token_url,
            client_id,
            ..
        } => {
            let parsed = Url::parse(token_url).map_err(|e| {
                KeyveilError::Config(format!(
                    "service '{service}': invalid oauth2 token_url '{token_url}': {e}"
                ))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(KeyveilError::Config(format!(
                    "service '{service}': oauth2 token_url must use http or https with a host"
                )));
            }
            if client_id.trim().is_empty() {
                return Err(KeyveilError::Config(format!(
                    "service '{service}': oauth2 client_id cannot be empty"
                )));
            }
            Ok(())
        }
    }
}

pub fn validate_sha256_hash(caller: &str, raw: &str) -> Result<String, KeyveilError> {
    let hex_part = raw.strip_prefix("sha256:").ok_or_else(|| {
        KeyveilError::Config(format!(
            "caller '{caller}': virtual_key_hash must start with 'sha256:' (generate one with `keyveil keygen`)"
        ))
    })?;
    if hex_part.len() != 64 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(KeyveilError::Config(format!(
            "caller '{caller}': virtual_key_hash must be 'sha256:' followed by 64 hex characters"
        )));
    }
    Ok(format!("sha256:{}", hex_part.to_ascii_lowercase()))
}

/// Secret URI schemes implemented by Keyveil itself. Custom providers can never claim these.
pub const BUILTIN_SECRET_SCHEMES: &[&str] = &["gcp", "pg", "env", "file", "static"];

/// Check that a custom secret scheme is well-formed (`[a-z][a-z0-9-]{0,31}`) and does not
/// shadow a built-in scheme, so a custom provider can never intercept `gcp://`, `file://`, etc.
pub fn validate_custom_secret_scheme(scheme: &str) -> Result<(), KeyveilError> {
    let well_formed = !scheme.is_empty()
        && scheme.len() <= 32
        && scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !well_formed {
        return Err(KeyveilError::Config(format!(
            "invalid custom secret scheme '{scheme}': use 1-32 lowercase ASCII letters, digits or '-', starting with a letter"
        )));
    }
    if BUILTIN_SECRET_SCHEMES.contains(&scheme) {
        return Err(KeyveilError::Config(format!(
            "custom secret scheme '{scheme}' conflicts with a built-in scheme"
        )));
    }
    Ok(())
}

/// Validate a secret URI against the built-in schemes only.
pub fn validate_secret_uri(
    uri: &str,
    default_gcp_project: Option<&str>,
) -> Result<(), KeyveilError> {
    validate_secret_uri_with_schemes(uri, default_gcp_project, &[])
}

/// Validate a secret URI against the built-in schemes plus the given custom schemes.
/// A custom-scheme reference must be non-empty and free of whitespace and control characters.
pub fn validate_secret_uri_with_schemes(
    uri: &str,
    default_gcp_project: Option<&str>,
    extra_schemes: &[&str],
) -> Result<(), KeyveilError> {
    if let Some((scheme, reference)) = uri.split_once("://") {
        if !BUILTIN_SECRET_SCHEMES.contains(&scheme) && extra_schemes.contains(&scheme) {
            if reference.is_empty()
                || reference.len() > 512
                || reference
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(KeyveilError::Config(format!(
                    "invalid {scheme}:// secret reference: must be 1-512 characters without whitespace or control characters"
                )));
            }
            return Ok(());
        }
    }
    if let Some(rest) = uri.strip_prefix("gcp://") {
        if rest.is_empty() {
            return Err(KeyveilError::Config("empty gcp:// secret URI".to_string()));
        }
        // Full form: gcp://projects/<project>/secrets/<secret>[/versions/<ver>]
        // Shorthand: gcp://<secret>[:<version>] (requires secrets.gcp.default_project)
        if !rest.starts_with("projects/") && default_gcp_project.is_none() {
            return Err(KeyveilError::Config(format!(
                "shorthand GCP secret URI '{uri}' requires secrets.gcp.default_project (or use gcp://projects/<project>/secrets/<name>/versions/latest)"
            )));
        }
        Ok(())
    } else if let Some(var) = uri.strip_prefix("env://") {
        if var.trim().is_empty() {
            return Err(KeyveilError::Config("empty env:// secret URI".to_string()));
        }
        Ok(())
    } else if let Some(path) = uri.strip_prefix("file://") {
        if path.trim().is_empty() {
            return Err(KeyveilError::Config("empty file:// secret URI".to_string()));
        }
        Ok(())
    } else if let Some(pg_ref) = uri.strip_prefix("pg://") {
        let trimmed = pg_ref.trim();
        let (name, ver) = match trimmed.split_once(':') {
            Some((n, v)) => (n, Some(v)),
            None => (trimmed, None),
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(KeyveilError::Config(format!(
                "invalid pg:// secret name '{name}': use only ASCII letters, digits, '-', '_', '.'"
            )));
        }
        if let Some(v) = ver {
            if v != "latest" && v.parse::<i32>().map(|n| n <= 0).unwrap_or(true) {
                return Err(KeyveilError::Config(format!(
                    "invalid pg:// secret version '{v}': expected 'latest' or positive integer"
                )));
            }
        }
        Ok(())
    } else if let Some(val) = uri.strip_prefix("static://") {
        if val.is_empty() {
            return Err(KeyveilError::Config(
                "empty static:// secret URI".to_string(),
            ));
        }
        Ok(())
    } else {
        Err(KeyveilError::Config(format!(
            "unsupported secret URI '{uri}'; expected one of gcp://, pg://, env://, file://, static://"
        )))
    }
}

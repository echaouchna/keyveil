pub mod envelope;
pub mod gcp;
pub mod local;
pub mod oauth2;
pub mod postgres;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::config::SecretsConfig;
use crate::error::KeyveilError;
use crate::metrics::Metrics;

/// A secret value kept in zeroized memory. Its `Debug` and `Display` never reveal the secret.
#[derive(Clone)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the raw secret string strictly at the point of upstream injection.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Pluggable backend for fetching secrets by URI scheme (`gcp`, `env`, `file`, `static`, ...).
#[async_trait]
pub trait SecretProvider: Send + Sync {
    /// URI scheme without `://` (e.g. `"gcp"`, `"env"`, `"file"`).
    fn scheme(&self) -> &'static str;

    /// Fetch the current secret value for the part of the URI after `<scheme>://`.
    async fn fetch(&self, reference: &str) -> Result<SecretValue, KeyveilError>;
}

struct CachedSecret {
    value: SecretValue,
    fetched_at: Instant,
    expires_at: Instant,
}

/// Coordinates secret providers, zeroized in-memory caching, single-flight coalescing, and rotation refresh.
pub struct SecretStore {
    providers: HashMap<&'static str, Arc<dyn SecretProvider>>,
    cache: RwLock<HashMap<String, CachedSecret>>,
    inflight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    ttl: Duration,
    refresh_cooldown: Duration,
    metrics: Arc<Metrics>,
}

impl SecretStore {
    /// Build a `SecretStore` with the built-in providers (`gcp`, `pg`, `env`, `file`, `static`).
    pub fn from_config(cfg: &SecretsConfig, metrics: Arc<Metrics>) -> Self {
        let mut providers: HashMap<&'static str, Arc<dyn SecretProvider>> = HashMap::new();
        providers.insert(
            "gcp",
            Arc::new(gcp::GcpSecretManagerProvider::new(cfg.gcp.clone())),
        );
        if let Some(ref pg_cfg) = cfg.postgres {
            providers.insert(
                "pg",
                postgres::create_postgres_provider(pg_cfg.clone(), cfg.gcp.clone()),
            );
        }
        providers.insert("env", Arc::new(local::EnvSecretProvider));
        providers.insert("file", Arc::new(local::FileSecretProvider));
        providers.insert("static", Arc::new(local::StaticSecretProvider));

        Self {
            providers,
            cache: RwLock::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            ttl: Duration::from_secs(cfg.cache_ttl_secs),
            refresh_cooldown: Duration::from_secs(cfg.refresh_cooldown_secs),
            metrics,
        }
    }

    /// Build a `SecretStore` with the built-in providers plus the given custom providers.
    ///
    /// Each custom provider must use a well-formed scheme that is not built in (see
    /// [`crate::config::validate_custom_secret_scheme`]) and not already used by another custom
    /// provider. This lets embedders (e.g. a desktop app backed by the OS keychain) add a secret
    /// source without being able to replace or intercept `gcp://`, `file://`, `env://`, etc.
    pub fn from_config_with_providers(
        cfg: &SecretsConfig,
        metrics: Arc<Metrics>,
        custom: &[Arc<dyn SecretProvider>],
    ) -> Result<Self, KeyveilError> {
        let mut store = Self::from_config(cfg, metrics);
        let mut seen = std::collections::HashSet::new();
        for provider in custom {
            let scheme = provider.scheme();
            crate::config::validate_custom_secret_scheme(scheme)?;
            if !seen.insert(scheme) {
                return Err(KeyveilError::Config(format!(
                    "duplicate custom secret provider for scheme '{scheme}'"
                )));
            }
            store.providers.insert(scheme, Arc::clone(provider));
        }
        Ok(store)
    }

    /// Register a custom `SecretProvider` (useful for tests or extending Keyveil as a library).
    pub fn register_provider(&mut self, provider: Arc<dyn SecretProvider>) {
        self.providers.insert(provider.scheme(), provider);
    }

    /// Resolve a secret URI, returning a cached zeroized value or fetching via single-flight.
    pub async fn get(&self, uri: &str) -> Result<SecretValue, KeyveilError> {
        let now = Instant::now();

        // Fast path: read lock hit
        if self.ttl > Duration::ZERO {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(uri) {
                if entry.expires_at > now {
                    self.metrics.record_secret_cache_hit();
                    return Ok(entry.value.clone());
                }
            }
        }

        // Single-flight per-URI lock to prevent thundering herd on cache miss/expiry
        let flight_lock = {
            let mut map = self.inflight.lock().await;
            map.entry(uri.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _flight_guard = flight_lock.lock().await;

        // Re-check cache after acquiring single-flight lock (another task may have just refreshed it)
        let now = Instant::now();
        if self.ttl > Duration::ZERO {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(uri) {
                if entry.expires_at > now {
                    self.metrics.record_secret_cache_hit();
                    return Ok(entry.value.clone());
                }
            }
        }

        self.metrics.record_secret_cache_miss();
        let value = match self.fetch_uncached(uri).await {
            Ok(v) => v,
            Err(e) => {
                self.metrics.record_secret_error();
                return Err(e);
            }
        };

        if self.ttl > Duration::ZERO {
            let mut guard = self.cache.write().await;
            guard.insert(
                uri.to_string(),
                CachedSecret {
                    value: value.clone(),
                    fetched_at: Instant::now(),
                    expires_at: Instant::now() + self.ttl,
                },
            );
        }

        Ok(value)
    }

    /// Fetch directly from the underlying provider, bypassing the cache.
    pub async fn fetch_uncached(&self, uri: &str) -> Result<SecretValue, KeyveilError> {
        let (scheme, reference) = uri.split_once("://").ok_or_else(|| {
            KeyveilError::SecretProvider(format!("invalid secret URI (missing '://'): {uri}"))
        })?;

        let provider = self.providers.get(scheme).ok_or_else(|| {
            KeyveilError::SecretProvider(format!(
                "no secret provider registered for scheme '{scheme}'"
            ))
        })?;

        provider.fetch(reference).await
    }

    /// Invalidate a cached secret (e.g. after an upstream 401) if it is older than `refresh_cooldown`.
    /// Returns `true` if the cache entry was invalidated and a retry may yield a newly rotated secret.
    pub async fn invalidate_if_eligible(&self, uri: &str) -> bool {
        let mut guard = self.cache.write().await;
        if let Some(entry) = guard.get(uri) {
            if entry.fetched_at.elapsed() >= self.refresh_cooldown {
                guard.remove(uri);
                return true;
            }
            return false;
        }
        // Not cached at all -> eligible to try fresh fetch if ttl == 0
        false
    }

    /// Force-evict a single cached secret (e.g. immediately after an admin rotates it).
    pub async fn force_invalidate(&self, uri: &str) {
        let mut guard = self.cache.write().await;
        guard.remove(uri);
    }

    /// Force-evict all cached secrets (e.g. during config reload).
    pub async fn clear_cache(&self) {
        let mut guard = self.cache.write().await;
        guard.clear();
    }
}

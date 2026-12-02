use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::admin::webauthn::PasskeyRecord;
use crate::config::{
    AdminStoreConfig, CallerConfig, GcpSecretProviderConfig, PostgresSecretConfig, ServiceConfig,
};
use crate::error::KeyveilError;
use crate::secrets::gcp::GcpSecretManagerProvider;
use crate::secrets::postgres::{create_postgres_provider, PostgresSecretProvider};
use crate::secrets::SecretProvider;

/// Durable admin-managed state (services, callers, and registered Passkeys).
/// Never stores plaintext secrets or plaintext virtual keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedAdminState {
    #[serde(default)]
    pub services: BTreeMap<String, ServiceConfig>,
    #[serde(default)]
    pub callers: Vec<CallerConfig>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
}

/// Pluggable persistence backend for the opt-in Admin UI.
#[async_trait]
pub trait StateStore: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError>;
    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError>;
}

/// Build the configured `StateStore` (zero DB by default).
pub fn build_state_store(
    store_cfg: &AdminStoreConfig,
    gcp_cfg: &GcpSecretProviderConfig,
    pg_cfg: Option<&PostgresSecretConfig>,
) -> Result<Arc<dyn StateStore>, KeyveilError> {
    match store_cfg {
        AdminStoreConfig::Memory => Ok(Arc::new(MemoryStateStore::default())),
        AdminStoreConfig::File { path } => Ok(Arc::new(FileStateStore::new(PathBuf::from(path)))),
        AdminStoreConfig::GcpSecretManager { secret } => Ok(Arc::new(GcpSecretStateStore {
            secret_ref: secret.clone(),
            provider: GcpSecretManagerProvider::new(gcp_cfg.clone()),
        })),
        AdminStoreConfig::Db { path } => build_db_store(path),
        AdminStoreConfig::Postgres => {
            let pg = pg_cfg.ok_or_else(|| {
                KeyveilError::Config(
                    "admin.store.type 'postgres' requires secrets.postgres to be configured"
                        .to_string(),
                )
            })?;
            Ok(Arc::new(PostgresStateStore {
                provider: create_postgres_provider(pg.clone(), gcp_cfg.clone()),
            }))
        }
    }
}

/// HA PostgreSQL Admin StateStore (`keyveil_admin_state` table, requires `--features postgres`).
pub struct PostgresStateStore {
    provider: Arc<PostgresSecretProvider>,
}

#[async_trait]
impl StateStore for PostgresStateStore {
    fn kind(&self) -> &'static str {
        "postgres"
    }

    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        self.provider.load_admin_state().await
    }

    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError> {
        self.provider.save_admin_state(state).await
    }
}

#[cfg(feature = "db")]
fn build_db_store(path: &str) -> Result<Arc<dyn StateStore>, KeyveilError> {
    Ok(Arc::new(RedbStateStore::new(PathBuf::from(path))?))
}

#[cfg(not(feature = "db"))]
fn build_db_store(_path: &str) -> Result<Arc<dyn StateStore>, KeyveilError> {
    Err(KeyveilError::Config(
        "admin.store.type 'db' requires compiling Keyveil with `--features db` (opt-in embedded database)"
            .to_string(),
    ))
}

/// Ephemeral in-memory store (zero disk, zero DB).
#[derive(Default)]
pub struct MemoryStateStore {
    inner: Mutex<Option<PersistedAdminState>>,
}

#[async_trait]
impl StateStore for MemoryStateStore {
    fn kind(&self) -> &'static str {
        "memory"
    }

    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        Ok(self.inner.lock().await.clone())
    }

    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError> {
        *self.inner.lock().await = Some(state.clone());
        Ok(())
    }
}

/// Crash-safe atomic JSON state file (`0600` permissions on Unix, zero DB).
pub struct FileStateStore {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl FileStateStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Mutex::new(()),
        }
    }
}

#[async_trait]
impl StateStore for FileStateStore {
    fn kind(&self) -> &'static str {
        "file"
    }

    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        if !tokio::fs::try_exists(&self.path).await.unwrap_or(false) {
            return Ok(None);
        }
        let raw = tokio::fs::read_to_string(&self.path).await?;
        let parsed: PersistedAdminState = serde_json::from_str(&raw)?;
        Ok(Some(parsed))
    }

    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError> {
        let _guard = self.write_lock.lock().await;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let payload = serde_json::to_vec_pretty(state)?;
        let tmp_path = self.path.with_extension("tmp");

        tokio::fs::write(&tmp_path, &payload).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).await;
        }
        tokio::fs::rename(&tmp_path, &self.path).await?;
        Ok(())
    }
}

/// Serverless Cloud Run persistence backed by a versioned GCP Secret Manager secret (zero DB).
pub struct GcpSecretStateStore {
    secret_ref: String,
    provider: GcpSecretManagerProvider,
}

#[async_trait]
impl StateStore for GcpSecretStateStore {
    fn kind(&self) -> &'static str {
        "gcp_secret_manager"
    }

    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        match self.provider.fetch(&self.secret_ref).await {
            Ok(val) => {
                let parsed: PersistedAdminState = serde_json::from_str(val.expose())?;
                Ok(Some(parsed))
            }
            Err(KeyveilError::SecretProvider(msg)) if msg.contains("HTTP 404") => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError> {
        let bytes = serde_json::to_vec(state)?;
        self.provider
            .put_secret_version(&self.secret_ref, &bytes)
            .await?;
        Ok(())
    }
}

/// Opt-in pure-Rust embedded ACID database (`redb`), compiled only with `--features db`.
#[cfg(feature = "db")]
pub struct RedbStateStore {
    db: Arc<redb::Database>,
}

#[cfg(feature = "db")]
const STATE_TABLE: redb::TableDefinition<&str, &[u8]> = redb::TableDefinition::new("keyveil_state");

#[cfg(feature = "db")]
impl RedbStateStore {
    pub fn new(path: PathBuf) -> Result<Self, KeyveilError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let db = redb::Database::create(&path)
            .map_err(|e| KeyveilError::Config(format!("failed to open embedded db: {e}")))?;
        Ok(Self { db: Arc::new(db) })
    }
}

#[cfg(feature = "db")]
#[async_trait]
impl StateStore for RedbStateStore {
    fn kind(&self) -> &'static str {
        "db"
    }

    async fn load(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let read_txn = db
                .begin_read()
                .map_err(|e| KeyveilError::Server(format!("db read error: {e}")))?;
            let table = match read_txn.open_table(STATE_TABLE) {
                Ok(t) => t,
                Err(_) => return Ok(None),
            };
            match table
                .get("current")
                .map_err(|e| KeyveilError::Server(format!("db get error: {e}")))?
            {
                Some(val) => {
                    let parsed: PersistedAdminState = serde_json::from_slice(val.value())?;
                    Ok(Some(parsed))
                }
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| KeyveilError::Server(format!("db task error: {e}")))?
    }

    async fn save(&self, state: &PersistedAdminState) -> Result<(), KeyveilError> {
        let db = Arc::clone(&self.db);
        let bytes = serde_json::to_vec(state)?;
        tokio::task::spawn_blocking(move || {
            let write_txn = db
                .begin_write()
                .map_err(|e| KeyveilError::Server(format!("db write txn error: {e}")))?;
            {
                let mut table = write_txn
                    .open_table(STATE_TABLE)
                    .map_err(|e| KeyveilError::Server(format!("db table error: {e}")))?;
                table
                    .insert("current", bytes.as_slice())
                    .map_err(|e| KeyveilError::Server(format!("db insert error: {e}")))?;
            }
            write_txn
                .commit()
                .map_err(|e| KeyveilError::Server(format!("db commit error: {e}")))?;
            Ok(())
        })
        .await
        .map_err(|e| KeyveilError::Server(format!("db task error: {e}")))?
    }
}

use std::sync::Arc;

use async_trait::async_trait;

use serde::Serialize;

use crate::admin::store::PersistedAdminState;
use crate::config::{GcpSecretProviderConfig, PostgresSecretConfig};
use crate::error::KeyveilError;
use crate::secrets::{SecretProvider, SecretValue};

/// Safe, non-sensitive metadata for a secret stored in PostgreSQL (NEVER includes plaintext or ciphertext).
#[derive(Debug, Clone, Serialize)]
pub struct PgSecretMeta {
    pub name: String,
    pub latest_version: i32,
    pub kek_id: String,
    pub created_by: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(feature = "postgres")]
mod imp {
    use std::sync::Arc;

    use tokio::sync::Mutex;
    use tokio_postgres::{Client, NoTls};
    use tokio_postgres_rustls::MakeRustlsConnect;
    use tracing::warn;

    use crate::admin::store::PersistedAdminState;
    use crate::config::{GcpSecretProviderConfig, PostgresSecretConfig, PostgresSslMode};
    use crate::error::KeyveilError;
    use crate::secrets::envelope::{
        build_key_encryptor, open_secret, seal_secret, EnvelopeCiphertext, KeyEncryptor,
    };
    use crate::secrets::SecretValue;

    const SCHEMA_SQL: &str = r#"
        CREATE TABLE IF NOT EXISTS keyveil_secrets (
            name        TEXT        NOT NULL,
            version     INTEGER     NOT NULL,
            ciphertext  BYTEA       NOT NULL,
            nonce       BYTEA       NOT NULL,
            wrapped_dek BYTEA       NOT NULL,
            dek_nonce   BYTEA       NOT NULL,
            kek_id      TEXT        NOT NULL,
            created_by  TEXT        NOT NULL DEFAULT 'system',
            created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (name, version)
        );
        CREATE TABLE IF NOT EXISTS keyveil_admin_state (
            id         TEXT        PRIMARY KEY,
            payload    JSONB       NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    "#;

    pub struct PgVault {
        cfg: PostgresSecretConfig,
        gcp_cfg: GcpSecretProviderConfig,
        client: Mutex<Option<Arc<Client>>>,
        encryptor: Mutex<Option<Arc<dyn KeyEncryptor>>>,
        write_lock: Mutex<()>,
    }

    impl PgVault {
        pub fn new(cfg: PostgresSecretConfig, gcp_cfg: GcpSecretProviderConfig) -> Self {
            Self {
                cfg,
                gcp_cfg,
                client: Mutex::new(None),
                encryptor: Mutex::new(None),
                write_lock: Mutex::new(()),
            }
        }

        async fn get_encryptor(&self) -> Result<Arc<dyn KeyEncryptor>, KeyveilError> {
            let mut guard = self.encryptor.lock().await;
            if let Some(ref enc) = *guard {
                return Ok(Arc::clone(enc));
            }
            let enc = build_key_encryptor(&self.cfg.kek, &self.gcp_cfg)?;
            *guard = Some(Arc::clone(&enc));
            Ok(enc)
        }

        async fn get_client(&self) -> Result<Arc<Client>, KeyveilError> {
            let mut guard = self.client.lock().await;
            if let Some(ref c) = *guard {
                if !c.is_closed() {
                    return Ok(Arc::clone(c));
                }
            }

            let conn_str = self
                .cfg
                .url
                .clone()
                .or_else(|| std::env::var(&self.cfg.url_env).ok())
                .ok_or_else(|| {
                    KeyveilError::SecretProvider(format!(
                        "PostgreSQL connection string not set (env '{}' or secrets.postgres.url)",
                        self.cfg.url_env
                    ))
                })?;

            let client = match self.cfg.ssl_mode {
                PostgresSslMode::Require => {
                    let mut root_store = rustls::RootCertStore::empty();
                    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                    let tls_cfg = rustls::ClientConfig::builder()
                        .with_root_certificates(root_store)
                        .with_no_client_auth();
                    let tls = MakeRustlsConnect::new(tls_cfg);
                    let (client, connection) =
                        tokio_postgres::connect(&conn_str, tls).await.map_err(|e| {
                            KeyveilError::SecretProvider(format!(
                                "PostgreSQL TLS connect failed: {e}"
                            ))
                        })?;
                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            warn!(error = %e, "PostgreSQL TLS connection closed");
                        }
                    });
                    Arc::new(client)
                }
                PostgresSslMode::Disable => {
                    let (client, connection) = tokio_postgres::connect(&conn_str, NoTls)
                        .await
                        .map_err(|e| {
                            KeyveilError::SecretProvider(format!("PostgreSQL connect failed: {e}"))
                        })?;
                    tokio::spawn(async move {
                        if let Err(e) = connection.await {
                            warn!(error = %e, "PostgreSQL connection closed");
                        }
                    });
                    Arc::new(client)
                }
            };

            client.batch_execute(SCHEMA_SQL).await.map_err(|e| {
                KeyveilError::SecretProvider(format!("PostgreSQL schema migration failed: {e}"))
            })?;

            *guard = Some(Arc::clone(&client));
            Ok(client)
        }

        pub async fn fetch_secret(&self, reference: &str) -> Result<SecretValue, KeyveilError> {
            let (name, version_opt) = parse_pg_ref(reference)?;
            let client = self.get_client().await?;
            let encryptor = self.get_encryptor().await?;

            let row_opt = match version_opt {
                Some(ver) => client
                    .query_opt(
                        "SELECT version, ciphertext, nonce, wrapped_dek, dek_nonce, kek_id \
                         FROM keyveil_secrets WHERE name = $1 AND version = $2",
                        &[&name, &ver],
                    )
                    .await
                    .map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL secret query failed: {e}"))
                    })?,
                None => client
                    .query_opt(
                        "SELECT version, ciphertext, nonce, wrapped_dek, dek_nonce, kek_id \
                         FROM keyveil_secrets WHERE name = $1 ORDER BY version DESC LIMIT 1",
                        &[&name],
                    )
                    .await
                    .map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL secret query failed: {e}"))
                    })?,
            };

            let row = row_opt.ok_or_else(|| {
                KeyveilError::SecretProvider(format!("PostgreSQL secret '{reference}' not found"))
            })?;

            let version: i32 = row.get(0);
            let env = EnvelopeCiphertext {
                ciphertext: row.get(1),
                nonce: row.get(2),
                wrapped_dek: row.get(3),
                dek_nonce: row.get(4),
                kek_id: row.get(5),
            };

            open_secret(encryptor.as_ref(), &name, version, &env).await
        }

        /// Encrypt and insert a new immutable secret version into Postgres (write-only).
        /// Uses a Postgres transaction with `pg_advisory_xact_lock` for multi-replica atomicity.
        pub async fn put_secret(
            &self,
            name: &str,
            plaintext: &str,
            created_by: &str,
        ) -> Result<i32, KeyveilError> {
            let clean = validate_pg_secret_name(name)?;
            let _lock = self.write_lock.lock().await;
            let client = self.get_client().await?;
            let encryptor = self.get_encryptor().await?;

            // Transaction + advisory lock keyed on secret name prevents PK collisions across replicas
            client
                .batch_execute("BEGIN")
                .await
                .map_err(|e| KeyveilError::SecretProvider(format!("PostgreSQL BEGIN failed: {e}")))?;

            let res: Result<i32, KeyveilError> = async {
                client
                    .execute("SELECT pg_advisory_xact_lock(hashtext($1))", &[&clean])
                    .await
                    .map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL advisory lock failed: {e}"))
                    })?;

                let max_row = client
                    .query_one(
                        "SELECT COALESCE(MAX(version), 0) FROM keyveil_secrets WHERE name = $1",
                        &[&clean],
                    )
                    .await
                    .map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL version query failed: {e}"))
                    })?;
                let next_ver: i32 = max_row.get::<_, i32>(0) + 1;

                let sealed = seal_secret(encryptor.as_ref(), clean, next_ver, plaintext).await?;

                client
                    .execute(
                        "INSERT INTO keyveil_secrets \
                         (name, version, ciphertext, nonce, wrapped_dek, dek_nonce, kek_id, created_by) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                        &[
                            &clean,
                            &next_ver,
                            &sealed.ciphertext,
                            &sealed.nonce,
                            &sealed.wrapped_dek,
                            &sealed.dek_nonce,
                            &sealed.kek_id,
                            &created_by,
                        ],
                    )
                    .await
                    .map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL secret insert failed: {e}"))
                    })?;

                Ok(next_ver)
            }
            .await;

            match res {
                Ok(ver) => {
                    client.batch_execute("COMMIT").await.map_err(|e| {
                        KeyveilError::SecretProvider(format!("PostgreSQL COMMIT failed: {e}"))
                    })?;
                    Ok(ver)
                }
                Err(err) => {
                    let _ = client.batch_execute("ROLLBACK").await;
                    Err(err)
                }
            }
        }

        pub async fn list_secret_metadata(&self) -> Result<Vec<super::PgSecretMeta>, KeyveilError> {
            let client = self.get_client().await?;
            let rows = client
                .query(
                    "SELECT DISTINCT ON (name) name, version, kek_id, created_by, created_at \
                     FROM keyveil_secrets ORDER BY name ASC, version DESC",
                    &[],
                )
                .await
                .map_err(|e| {
                    KeyveilError::SecretProvider(format!("PostgreSQL metadata query failed: {e}"))
                })?;

            Ok(rows
                .into_iter()
                .map(|r| super::PgSecretMeta {
                    name: r.get(0),
                    latest_version: r.get(1),
                    kek_id: r.get(2),
                    created_by: r.get(3),
                    created_at: r.get(4),
                })
                .collect())
        }

        pub async fn load_admin_state(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
            let client = self.get_client().await?;
            let row = client
                .query_opt(
                    "SELECT payload FROM keyveil_admin_state WHERE id = 'current'",
                    &[],
                )
                .await
                .map_err(|e| {
                    KeyveilError::Server(format!("PostgreSQL admin state load failed: {e}"))
                })?;
            match row {
                Some(r) => {
                    let val: serde_json::Value = r.get(0);
                    let parsed: PersistedAdminState = serde_json::from_value(val)?;
                    Ok(Some(parsed))
                }
                None => Ok(None),
            }
        }

        pub async fn save_admin_state(
            &self,
            state: &PersistedAdminState,
        ) -> Result<(), KeyveilError> {
            let client = self.get_client().await?;
            let val = serde_json::to_value(state)?;
            client
                .execute(
                    "INSERT INTO keyveil_admin_state (id, payload, updated_at) \
                     VALUES ('current', $1, NOW()) \
                     ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()",
                    &[&val],
                )
                .await
                .map_err(|e| {
                    KeyveilError::Server(format!("PostgreSQL admin state save failed: {e}"))
                })?;
            Ok(())
        }
    }

    fn validate_pg_secret_name(name: &str) -> Result<&str, KeyveilError> {
        let clean = name.trim();
        if clean.is_empty()
            || !clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(KeyveilError::SecretProvider(format!(
                "invalid PostgreSQL secret name '{name}'"
            )));
        }
        Ok(clean)
    }

    fn parse_pg_ref(reference: &str) -> Result<(String, Option<i32>), KeyveilError> {
        let trimmed = reference.trim();
        match trimmed.split_once(':') {
            Some((n, v)) => {
                let clean = validate_pg_secret_name(n)?;
                if v == "latest" {
                    Ok((clean.to_string(), None))
                } else {
                    let ver = v.parse::<i32>().map_err(|_| {
                        KeyveilError::SecretProvider(format!("invalid pg secret version '{v}'"))
                    })?;
                    if ver <= 0 {
                        return Err(KeyveilError::SecretProvider(format!(
                            "invalid pg secret version '{ver}'"
                        )));
                    }
                    Ok((clean.to_string(), Some(ver)))
                }
            }
            None => Ok((validate_pg_secret_name(trimmed)?.to_string(), None)),
        }
    }
}

/// Opt-in PostgreSQL envelope-encrypted secret backend (`pg://`) and HA admin state store.
pub struct PostgresSecretProvider {
    #[cfg(feature = "postgres")]
    inner: Arc<imp::PgVault>,
    #[cfg(not(feature = "postgres"))]
    _marker: (),
}

impl PostgresSecretProvider {
    pub fn new(
        #[allow(unused_variables)] cfg: PostgresSecretConfig,
        #[allow(unused_variables)] gcp_cfg: GcpSecretProviderConfig,
    ) -> Self {
        #[cfg(feature = "postgres")]
        {
            Self {
                inner: Arc::new(imp::PgVault::new(cfg, gcp_cfg)),
            }
        }
        #[cfg(not(feature = "postgres"))]
        {
            Self { _marker: () }
        }
    }

    pub async fn put_secret(
        &self,
        #[allow(unused_variables)] name: &str,
        #[allow(unused_variables)] plaintext: &str,
        #[allow(unused_variables)] created_by: &str,
    ) -> Result<i32, KeyveilError> {
        #[cfg(feature = "postgres")]
        {
            self.inner.put_secret(name, plaintext, created_by).await
        }
        #[cfg(not(feature = "postgres"))]
        {
            Err(KeyveilError::Config(
                "PostgreSQL secret backend requires compiling Keyveil with `--features postgres`"
                    .to_string(),
            ))
        }
    }

    pub async fn list_secret_metadata(&self) -> Result<Vec<PgSecretMeta>, KeyveilError> {
        #[cfg(feature = "postgres")]
        {
            self.inner.list_secret_metadata().await
        }
        #[cfg(not(feature = "postgres"))]
        {
            Ok(Vec::new())
        }
    }

    pub async fn load_admin_state(&self) -> Result<Option<PersistedAdminState>, KeyveilError> {
        #[cfg(feature = "postgres")]
        {
            self.inner.load_admin_state().await
        }
        #[cfg(not(feature = "postgres"))]
        {
            Err(KeyveilError::Config(
                "admin.store.type 'postgres' requires compiling Keyveil with `--features postgres`"
                    .to_string(),
            ))
        }
    }

    pub async fn save_admin_state(
        &self,
        #[allow(unused_variables)] state: &PersistedAdminState,
    ) -> Result<(), KeyveilError> {
        #[cfg(feature = "postgres")]
        {
            self.inner.save_admin_state(state).await
        }
        #[cfg(not(feature = "postgres"))]
        {
            Err(KeyveilError::Config(
                "admin.store.type 'postgres' requires compiling Keyveil with `--features postgres`"
                    .to_string(),
            ))
        }
    }
}

#[async_trait]
impl SecretProvider for PostgresSecretProvider {
    fn scheme(&self) -> &'static str {
        "pg"
    }

    async fn fetch(
        &self,
        #[allow(unused_variables)] reference: &str,
    ) -> Result<SecretValue, KeyveilError> {
        #[cfg(feature = "postgres")]
        {
            self.inner.fetch_secret(reference).await
        }
        #[cfg(not(feature = "postgres"))]
        {
            Err(KeyveilError::Config(
                "pg:// secret backend requires compiling Keyveil with `--features postgres`"
                    .to_string(),
            ))
        }
    }
}

/// Helper to create a shared Postgres backend (used by both `SecretStore` and `PostgresStateStore`).
pub fn create_postgres_provider(
    cfg: PostgresSecretConfig,
    gcp_cfg: GcpSecretProviderConfig,
) -> Arc<PostgresSecretProvider> {
    Arc::new(PostgresSecretProvider::new(cfg, gcp_cfg))
}

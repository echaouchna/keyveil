pub mod store;
pub mod webauthn;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tracing::{info, warn};
use zeroize::Zeroize;

use crate::admin::store::{build_state_store, PersistedAdminState, StateStore};
use crate::admin::webauthn::{
    generate_bootstrap_token, AdminSession, ChallengeKind, LoginFinishRequest, PasskeyEngine,
    PasskeyRecord, RegistrationFinishRequest,
};
use crate::auth::generate_virtual_key;
use crate::config::{CallerConfig, Config, RateLimitConfig, ServiceBinding, ServiceConfig};
use crate::error::KeyveilError;
use crate::proxy::{AppState, ProxyBody};
use crate::secrets::gcp::GcpSecretManagerProvider;
use crate::secrets::postgres::create_postgres_provider;

/// Embedded self-contained Passkey Admin UI HTML (zero external runtime files).
pub const ADMIN_HTML: &str = include_str!("../ui/admin.html");

const MAX_ADMIN_BODY_BYTES: usize = 256 * 1024;
const BOOTSTRAP_TTL: Duration = Duration::from_secs(15 * 60);

struct AdminInner {
    engine: PasskeyEngine,
    passkeys: Vec<PasskeyRecord>,
    bootstrap_token: Option<String>,
    bootstrap_expires_at: Instant,
}

/// Opt-in Passkey-secured Admin control plane.
pub struct AdminController {
    inner: Mutex<AdminInner>,
    /// Serializes config/passkey read-modify-write operations to prevent lost updates.
    mutation_lock: Mutex<()>,
    store: Arc<dyn StateStore>,
    allow_secret_writes: bool,
    writable_secrets_dir: Option<PathBuf>,
    rp_name: String,
}

impl AdminController {
    /// Initialize the Admin controller, loading any persisted state from the opt-in `StateStore`.
    /// Returns `(controller, merged_config, optional_one_time_bootstrap_token)`.
    pub async fn init(
        mut base_config: Config,
        listen_port: u16,
    ) -> Result<(Arc<Self>, Config, Option<String>), KeyveilError> {
        let store = build_state_store(
            &base_config.admin.store,
            &base_config.secrets.gcp,
            base_config.secrets.postgres.as_ref(),
        )?;

        let mut passkeys = Vec::new();
        if let Some(saved) = store.load().await? {
            if !saved.services.is_empty() || !saved.callers.is_empty() || !saved.passkeys.is_empty()
            {
                base_config.services = saved.services;
                base_config.callers = saved.callers;
                passkeys = saved.passkeys;
            }
        }

        let expected_origin = base_config.admin.origin.clone().unwrap_or_else(|| {
            if base_config.admin.rp_id == "localhost" {
                format!("http://localhost:{listen_port}")
            } else {
                format!("https://{}", base_config.admin.rp_id)
            }
        });

        let engine = PasskeyEngine::new(
            base_config.admin.rp_id.clone(),
            expected_origin,
            base_config.admin.require_user_verification,
            base_config.admin.session_ttl_secs,
        );

        let bootstrap_token = if passkeys.is_empty() {
            Some(
                std::env::var("KEYVEIL_BOOTSTRAP_TOKEN")
                    .ok()
                    .filter(|s| s.len() >= 16)
                    .unwrap_or_else(generate_bootstrap_token),
            )
        } else {
            None
        };

        let allow_secret_writes = base_config.admin.allow_secret_writes;
        let writable_secrets_dir = base_config
            .admin
            .writable_secrets_dir
            .as_ref()
            .map(PathBuf::from);
        let rp_name = base_config.admin.rp_name.clone();

        let ctrl = Arc::new(Self {
            inner: Mutex::new(AdminInner {
                engine,
                passkeys,
                bootstrap_token: bootstrap_token.clone(),
                bootstrap_expires_at: Instant::now() + BOOTSTRAP_TTL,
            }),
            mutation_lock: Mutex::new(()),
            store,
            allow_secret_writes,
            writable_secrets_dir,
            rp_name,
        });

        Ok((ctrl, base_config, bootstrap_token))
    }

    pub fn store_kind(&self) -> &'static str {
        self.store.kind()
    }

    /// Dispatch a request under `/_keyveil/admin*`.
    pub async fn handle(
        self: &Arc<Self>,
        app: &AppState,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();

        // Admin HTML shell
        if (path == "/_keyveil/admin" || path == "/_keyveil/admin/")
            && (method == Method::GET || method == Method::HEAD)
        {
            return admin_html_response(ADMIN_HTML);
        }

        // Strict mandatory Origin check on ALL state-mutating Admin API endpoints
        if matches!(method, Method::POST | Method::PUT | Method::DELETE) {
            let expected_origin = self.inner.lock().await.engine.expected_origin().to_string();
            match req.headers().get("origin").and_then(|v| v.to_str().ok()) {
                Some(origin) if origin.trim_end_matches('/') == expected_origin => {}
                Some(_) => {
                    return admin_error(
                        StatusCode::FORBIDDEN,
                        "origin_mismatch",
                        "Origin not allowed",
                    );
                }
                None => {
                    return admin_error(
                        StatusCode::FORBIDDEN,
                        "origin_required",
                        "Origin header is required for mutating Admin API requests",
                    );
                }
            }
        }

        // Route Admin API
        match (method.clone(), path.as_str()) {
            (Method::GET, "/_keyveil/admin/api/status") => self.api_status(req.headers()).await,
            (Method::POST, "/_keyveil/admin/api/passkeys/register/start") => {
                self.api_register_start(req).await
            }
            (Method::POST, "/_keyveil/admin/api/passkeys/register/finish") => {
                self.api_register_finish(app, req).await
            }
            (Method::POST, "/_keyveil/admin/api/passkeys/login/start") => {
                self.api_login_start().await
            }
            (Method::POST, "/_keyveil/admin/api/passkeys/login/finish") => {
                self.api_login_finish(app, req).await
            }
            (Method::POST, "/_keyveil/admin/api/logout") => {
                let Some(_sess) = self.require_session(req.headers(), true).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Valid Passkey session & CSRF required",
                    );
                };
                self.api_logout().await
            }
            (Method::GET, "/_keyveil/admin/api/state") => {
                let Some(_sess) = self.require_session(req.headers(), false).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Sign in with a Passkey",
                    );
                };
                self.api_get_state(app).await
            }
            (Method::GET, "/_keyveil/admin/api/export") => {
                let Some(_sess) = self.require_session(req.headers(), false).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Sign in with a Passkey",
                    );
                };
                self.api_export_yaml(app).await
            }
            (Method::GET, "/_keyveil/admin/api/passkeys") => {
                let Some(_sess) = self.require_session(req.headers(), false).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Sign in with a Passkey",
                    );
                };
                self.api_list_passkeys().await
            }
            (Method::POST, "/_keyveil/admin/api/callers") => {
                let Some(sess) = self.require_session(req.headers(), true).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Valid Passkey session & CSRF required",
                    );
                };
                self.api_create_caller(app, sess, req).await
            }
            (Method::POST, "/_keyveil/admin/api/secrets/write") => {
                let Some(sess) = self.require_session(req.headers(), true).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Valid Passkey session & CSRF required",
                    );
                };
                self.api_write_secret(app, sess, req).await
            }
            (Method::GET, "/_keyveil/admin/api/secrets/meta") => {
                let Some(_sess) = self.require_session(req.headers(), false).await else {
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "Sign in with a Passkey",
                    );
                };
                self.api_list_secrets_meta(app).await
            }
            _ => {
                if let Some(raw_svc) = path.strip_prefix("/_keyveil/admin/api/services/") {
                    let Some(sess) = self.require_session(req.headers(), true).await else {
                        return admin_error(
                            StatusCode::UNAUTHORIZED,
                            "unauthorized",
                            "Valid Passkey session & CSRF required",
                        );
                    };
                    let Ok(svc_name) = decode_path_segment(raw_svc) else {
                        return admin_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_service_name",
                            "Invalid service name in path",
                        );
                    };
                    match method {
                        Method::PUT => self.api_upsert_service(app, sess, &svc_name, req).await,
                        Method::DELETE => self.api_delete_service(app, sess, &svc_name).await,
                        _ => admin_error(
                            StatusCode::METHOD_NOT_ALLOWED,
                            "method_not_allowed",
                            "Method not allowed",
                        ),
                    }
                } else if let Some(raw_caller) = path.strip_prefix("/_keyveil/admin/api/callers/")
                {
                    let Some(sess) = self.require_session(req.headers(), true).await else {
                        return admin_error(
                            StatusCode::UNAUTHORIZED,
                            "unauthorized",
                            "Valid Passkey session & CSRF required",
                        );
                    };
                    let Ok(caller_name) = decode_path_segment(raw_caller) else {
                        return admin_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_caller_name",
                            "Invalid caller name in path",
                        );
                    };
                    match method {
                        Method::PUT => self.api_update_caller(app, sess, &caller_name, req).await,
                        Method::DELETE => self.api_delete_caller(app, sess, &caller_name).await,
                        _ => admin_error(
                            StatusCode::METHOD_NOT_ALLOWED,
                            "method_not_allowed",
                            "Method not allowed",
                        ),
                    }
                } else if let Some(raw_pk) = path.strip_prefix("/_keyveil/admin/api/passkeys/") {
                    let Some(sess) = self.require_session(req.headers(), true).await else {
                        return admin_error(
                            StatusCode::UNAUTHORIZED,
                            "unauthorized",
                            "Valid Passkey session & CSRF required",
                        );
                    };
                    let Ok(pk_id) = decode_path_segment(raw_pk) else {
                        return admin_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_passkey_id",
                            "Invalid passkey ID in path",
                        );
                    };
                    if method == Method::DELETE {
                        self.api_delete_passkey(app, sess, &pk_id).await
                    } else {
                        admin_error(
                            StatusCode::METHOD_NOT_ALLOWED,
                            "method_not_allowed",
                            "Method not allowed",
                        )
                    }
                } else {
                    admin_error(StatusCode::NOT_FOUND, "not_found", "Unknown admin endpoint")
                }
            }
        }
    }

    async fn require_session(&self, headers: &HeaderMap, check_csrf: bool) -> Option<AdminSession> {
        let cookie_val = extract_session_cookie(headers)?;
        let guard = self.inner.lock().await;
        let session = guard.engine.verify_session(&cookie_val)?;
        // Ensure the passkey still exists (revoked passkey immediately invalidates sessions)
        if !guard.passkeys.iter().any(|p| p.id == session.passkey_id) {
            return None;
        }
        if check_csrf {
            let csrf = headers
                .get("x-keyveil-csrf")
                .and_then(|v| v.to_str().ok())?;
            if !bool::from(csrf.as_bytes().ct_eq(session.csrf_token.as_bytes())) {
                return None;
            }
        }
        Some(session)
    }

    async fn api_status(&self, headers: &HeaderMap) -> Response<ProxyBody> {
        let session = self.require_session(headers, false).await;
        let guard = self.inner.lock().await;
        // Minimize operational disclosure before Passkey authentication
        let payload = if let Some(ref sess) = session {
            serde_json::json!({
                "initialized": !guard.passkeys.is_empty(),
                "authenticated": true,
                "admin_label": sess.label,
                "csrf_token": sess.csrf_token,
                "rp_id": guard.engine.rp_id(),
                "rp_name": self.rp_name,
                "passkey_count": guard.passkeys.len(),
                "store_type": self.store.kind(),
                "allow_secret_writes": self.allow_secret_writes,
                "file_secrets_enabled": self.writable_secrets_dir.is_some(),
            })
        } else {
            serde_json::json!({
                "initialized": !guard.passkeys.is_empty(),
                "authenticated": false,
                "rp_id": guard.engine.rp_id(),
                "rp_name": self.rp_name,
            })
        };
        admin_json(StatusCode::OK, &payload)
    }

    async fn api_register_start(&self, req: Request<Incoming>) -> Response<ProxyBody> {
        let headers = req.headers().clone();
        let body: RegisterStartPayload = match read_json_body(req).await {
            Ok(b) => b,
            Err(r) => return r,
        };

        let existing_session = self.require_session(&headers, true).await;

        let mut guard = self.inner.lock().await;
        if guard.passkeys.is_empty() {
            if !verify_bootstrap(&guard, body.bootstrap_token.as_deref()) {
                return admin_error(
                    StatusCode::FORBIDDEN,
                    "invalid_bootstrap_token",
                    "Valid one-time bootstrap token is required to register the first Passkey",
                );
            }
        } else if existing_session.is_none() {
            return admin_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authenticated Passkey session & CSRF required to register additional Passkeys",
            );
        }

        let (challenge_id, challenge_b64) = match guard
            .engine
            .create_challenge(ChallengeKind::Registration, body.label.clone())
        {
            Ok(pair) => pair,
            Err(_) => {
                return admin_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_challenges",
                    "Too many pending challenges; try again shortly",
                );
            }
        };
        let exclude: Vec<&str> = guard
            .passkeys
            .iter()
            .map(|p| p.credential_id_b64.as_str())
            .collect();

        let resp = serde_json::json!({
            "challenge_id": challenge_id,
            "challenge": challenge_b64,
            "rp": {
                "id": guard.engine.rp_id(),
                "name": self.rp_name,
            },
            "user": {
                "id": "a2V5dmVpbC1hZG1pbg",
                "name": "keyveil-admin",
                "displayName": "Keyveil Administrator",
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -257 }
            ],
            "excludeCredentials": exclude,
        });
        admin_json(StatusCode::OK, &resp)
    }

    async fn api_register_finish(
        &self,
        app: &AppState,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let headers = req.headers().clone();
        let payload: RegistrationFinishRequest = match read_json_body(req).await {
            Ok(p) => p,
            Err(r) => return r,
        };

        let _mut_guard = self.mutation_lock.lock().await;
        let existing_session = self.require_session(&headers, true).await;

        // Verify registration and compute next passkeys list BEFORE mutating RAM
        let (record, next_passkeys, cookie_header, session) = {
            let mut guard = self.inner.lock().await;
            if guard.passkeys.is_empty() {
                if !verify_bootstrap(&guard, payload.bootstrap_token.as_deref()) {
                    return admin_error(
                        StatusCode::FORBIDDEN,
                        "invalid_bootstrap_token",
                        "Invalid or expired bootstrap token",
                    );
                }
            } else if existing_session.is_none() {
                return admin_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Authenticated Passkey session required to add another Passkey",
                );
            }

            let record = match guard.engine.verify_registration(&payload) {
                Ok(r) => r,
                Err(e) => {
                    warn!(error = %e, "passkey registration failed");
                    return admin_error(
                        StatusCode::BAD_REQUEST,
                        "webauthn_registration_failed",
                        "Passkey verification failed",
                    );
                }
            };

            if guard
                .passkeys
                .iter()
                .any(|p| p.credential_id_b64 == record.credential_id_b64)
            {
                return admin_error(
                    StatusCode::CONFLICT,
                    "duplicate_passkey",
                    "This Passkey is already registered",
                );
            }

            let mut next_passkeys = guard.passkeys.clone();
            next_passkeys.push(record.clone());

            let (cookie_val, session) = match guard.engine.issue_session(&record) {
                Ok(pair) => pair,
                Err(_) => {
                    return admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session_error",
                        "Failed to issue session",
                    );
                }
            };
            let cookie = format_session_cookie(
                &cookie_val,
                guard.engine.is_https(),
                guard.engine.session_ttl_secs(),
            );
            (record, next_passkeys, cookie, session)
        };

        // Persist durably FIRST; only commit in-memory & destroy bootstrap token if persistence succeeds!
        let cfg = app.current().await.config.clone();
        let persisted = PersistedAdminState {
            services: cfg.services,
            callers: cfg.callers,
            passkeys: next_passkeys.clone(),
        };
        if let Err(e) = self.store.save(&persisted).await {
            warn!(error = %e, "failed to persist newly registered passkey; rolling back");
            return admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "Failed to persist state",
            );
        }

        {
            let mut guard = self.inner.lock().await;
            guard.passkeys = next_passkeys;
            guard.bootstrap_token = None;
        }

        info!(passkey_id = %record.id, label = %record.label, "admin passkey registered");
        let resp_json = serde_json::json!({
            "status": "registered",
            "passkey": {
                "id": record.id,
                "label": record.label,
                "created_at": record.created_at,
            },
            "csrf_token": session.csrf_token,
        });
        admin_json_with_cookie(StatusCode::OK, &resp_json, &cookie_header)
    }

    async fn api_login_start(&self) -> Response<ProxyBody> {
        let mut guard = self.inner.lock().await;
        if guard.passkeys.is_empty() {
            return admin_error(
                StatusCode::PRECONDITION_REQUIRED,
                "not_initialized",
                "No Passkeys registered yet; complete bootstrap setup first",
            );
        }
        let (challenge_id, challenge_b64) = match guard
            .engine
            .create_challenge(ChallengeKind::Authentication, None)
        {
            Ok(pair) => pair,
            Err(_) => {
                return admin_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_challenges",
                    "Too many pending challenges; try again shortly",
                );
            }
        };
        let allow: Vec<&str> = guard
            .passkeys
            .iter()
            .map(|p| p.credential_id_b64.as_str())
            .collect();

        let resp = serde_json::json!({
            "challenge_id": challenge_id,
            "challenge": challenge_b64,
            "rpId": guard.engine.rp_id(),
            "allowCredentials": allow,
        });
        admin_json(StatusCode::OK, &resp)
    }

    async fn api_login_finish(
        &self,
        app: &AppState,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let payload: LoginFinishRequest = match read_json_body(req).await {
            Ok(p) => p,
            Err(r) => return r,
        };

        let (record, cookie_header, session) = {
            let mut guard = self.inner.lock().await;
            let mut passkeys = guard.passkeys.clone();
            let record = match guard.engine.verify_authentication(&payload, &mut passkeys) {
                Ok(r) => r,
                Err(e) => {
                    warn!(error = %e, "passkey login failed");
                    return admin_error(
                        StatusCode::UNAUTHORIZED,
                        "webauthn_login_failed",
                        "Passkey authentication failed",
                    );
                }
            };
            guard.passkeys = passkeys;

            let (cookie_val, session) = match guard.engine.issue_session(&record) {
                Ok(pair) => pair,
                Err(_) => {
                    return admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "session_error",
                        "Failed to issue session",
                    );
                }
            };
            let cookie = format_session_cookie(
                &cookie_val,
                guard.engine.is_https(),
                guard.engine.session_ttl_secs(),
            );
            (record, cookie, session)
        };

        let _ = self.persist_current(app).await;
        info!(passkey_id = %record.id, label = %record.label, "admin signed in via passkey");

        let resp_json = serde_json::json!({
            "status": "authenticated",
            "admin_label": record.label,
            "csrf_token": session.csrf_token,
        });
        admin_json_with_cookie(StatusCode::OK, &resp_json, &cookie_header)
    }

    async fn api_logout(&self) -> Response<ProxyBody> {
        let is_https = self.inner.lock().await.engine.is_https();
        let clear = format_session_cookie("", is_https, 0);
        admin_json_with_cookie(
            StatusCode::OK,
            &serde_json::json!({"status": "logged_out"}),
            &clear,
        )
    }

    async fn api_get_state(&self, app: &AppState) -> Response<ProxyBody> {
        let rt = app.current().await;
        let callers: Vec<AdminCallerView> = rt
            .config
            .callers
            .iter()
            .map(AdminCallerView::from_config)
            .collect();
        let passkeys = self.passkey_views().await;

        let payload = serde_json::json!({
            "services": rt.config.services,
            "callers": callers,
            "passkeys": passkeys,
            "gcp_default_project": rt.config.secrets.gcp.default_project,
            "oidc_audience": rt.config.oidc.audience,
            "store_type": self.store.kind(),
            "allow_secret_writes": self.allow_secret_writes,
            "postgres_enabled": rt.config.secrets.postgres.is_some(),
            "file_secrets_enabled": self.writable_secrets_dir.is_some(),
        });
        admin_json(StatusCode::OK, &payload)
    }

    async fn api_export_yaml(&self, app: &AppState) -> Response<ProxyBody> {
        // Redact any inline Postgres connection URL before exporting YAML
        let mut cfg = app.current().await.config.clone();
        if let Some(ref mut pg) = cfg.secrets.postgres {
            pg.url = None;
        }
        match cfg.to_yaml_string() {
            Ok(yaml) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/yaml; charset=utf-8")
                .header(
                    "content-disposition",
                    "attachment; filename=\"keyveil.yaml\"",
                )
                .header("x-content-type-options", "nosniff")
                .header("cache-control", "no-store")
                .body(full_body(Bytes::from(yaml)))
                .unwrap(),
            Err(e) => admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "export_failed",
                &format!("Failed to export YAML: {e}"),
            ),
        }
    }

    async fn api_list_passkeys(&self) -> Response<ProxyBody> {
        let list = self.passkey_views().await;
        admin_json(StatusCode::OK, &serde_json::json!({ "passkeys": list }))
    }

    async fn api_delete_passkey(
        &self,
        app: &AppState,
        sess: AdminSession,
        pk_id: &str,
    ) -> Response<ProxyBody> {
        let _mut_guard = self.mutation_lock.lock().await;
        let next_passkeys = {
            let guard = self.inner.lock().await;
            if guard.passkeys.len() <= 1 {
                return admin_error(
                    StatusCode::BAD_REQUEST,
                    "cannot_delete_last_passkey",
                    "Cannot delete the last remaining Passkey (add a backup Passkey first)",
                );
            }
            let next: Vec<PasskeyRecord> = guard
                .passkeys
                .iter()
                .filter(|p| p.id != pk_id)
                .cloned()
                .collect();
            if next.len() == guard.passkeys.len() {
                return admin_error(StatusCode::NOT_FOUND, "not_found", "Passkey not found");
            }
            next
        };
        let cfg = app.current().await.config.clone();
        let persisted = PersistedAdminState {
            services: cfg.services,
            callers: cfg.callers,
            passkeys: next_passkeys.clone(),
        };
        if let Err(e) = self.store.save(&persisted).await {
            return admin_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                &format!("Failed to persist state: {e}"),
            );
        }
        self.inner.lock().await.passkeys = next_passkeys;
        info!(admin = %sess.label, deleted_passkey = %pk_id, "admin deleted passkey");
        admin_json(StatusCode::OK, &serde_json::json!({ "status": "deleted" }))
    }

    async fn api_upsert_service(
        &self,
        app: &AppState,
        sess: AdminSession,
        svc_name: &str,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let svc: ServiceConfig = match read_json_body(req).await {
            Ok(s) => s,
            Err(r) => return r,
        };

        let _mut_guard = self.mutation_lock.lock().await;
        let mut next_cfg = app.current().await.config.clone();
        next_cfg.services.insert(svc_name.to_string(), svc);

        if let Err(e) = self.apply_and_persist(app, next_cfg).await {
            return admin_error(StatusCode::BAD_REQUEST, "validation_error", &e.to_string());
        }
        info!(admin = %sess.label, service = %svc_name, "admin saved service");
        admin_json(
            StatusCode::OK,
            &serde_json::json!({ "status": "saved", "service": svc_name }),
        )
    }

    async fn api_delete_service(
        &self,
        app: &AppState,
        sess: AdminSession,
        svc_name: &str,
    ) -> Response<ProxyBody> {
        let _mut_guard = self.mutation_lock.lock().await;
        let mut next_cfg = app.current().await.config.clone();
        if next_cfg.services.remove(svc_name).is_none() {
            return admin_error(StatusCode::NOT_FOUND, "not_found", "Service not found");
        }
        if let Err(e) = self.apply_and_persist(app, next_cfg).await {
            return admin_error(StatusCode::CONFLICT, "service_in_use", &e.to_string());
        }
        info!(admin = %sess.label, service = %svc_name, "admin deleted service");
        admin_json(
            StatusCode::OK,
            &serde_json::json!({ "status": "deleted", "service": svc_name }),
        )
    }

    async fn api_create_caller(
        &self,
        app: &AppState,
        sess: AdminSession,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let payload: AdminCallerMutation = match read_json_body(req).await {
            Ok(p) => p,
            Err(r) => return r,
        };

        let _mut_guard = self.mutation_lock.lock().await;
        let mut next_cfg = app.current().await.config.clone();
        if next_cfg.callers.iter().any(|c| c.name == payload.name) {
            return admin_error(
                StatusCode::CONFLICT,
                "caller_exists",
                "A caller with this name already exists",
            );
        }

        let (generated_key, vk_hash) = if payload.generate_virtual_key {
            let (k, h) = generate_virtual_key(payload.key_prefix.as_deref().unwrap_or("kvk"));
            (Some(k), Some(h))
        } else {
            (None, payload.virtual_key_hash.clone())
        };

        let caller = CallerConfig {
            name: payload.name.clone(),
            enabled: payload.enabled.unwrap_or(true),
            expires_at: payload.expires_at,
            virtual_key_hash: vk_hash,
            gcp_service_account: payload.gcp_service_account,
            default_service: payload.default_service,
            services: payload.services,
            rate_limit: payload.rate_limit,
        };
        next_cfg.callers.push(caller);

        if let Err(e) = self.apply_and_persist(app, next_cfg).await {
            return admin_error(StatusCode::BAD_REQUEST, "validation_error", &e.to_string());
        }

        info!(admin = %sess.label, caller = %payload.name, generated_key = generated_key.is_some(), "admin created caller");
        admin_json(
            StatusCode::CREATED,
            &serde_json::json!({
                "status": "created",
                "name": payload.name,
                "virtual_key": generated_key,
            }),
        )
    }

    async fn api_update_caller(
        &self,
        app: &AppState,
        sess: AdminSession,
        caller_name: &str,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let payload: AdminCallerMutation = match read_json_body(req).await {
            Ok(p) => p,
            Err(r) => return r,
        };

        let _mut_guard = self.mutation_lock.lock().await;
        let mut next_cfg = app.current().await.config.clone();
        let Some(existing) = next_cfg.callers.iter_mut().find(|c| c.name == caller_name) else {
            return admin_error(StatusCode::NOT_FOUND, "not_found", "Caller not found");
        };

        let generated_key = if payload.generate_virtual_key {
            let (k, h) = generate_virtual_key(payload.key_prefix.as_deref().unwrap_or("kvk"));
            existing.virtual_key_hash = Some(h);
            Some(k)
        } else {
            if let Some(h) = payload.virtual_key_hash {
                existing.virtual_key_hash = Some(h);
            }
            None
        };

        if let Some(enabled) = payload.enabled {
            existing.enabled = enabled;
        }
        existing.expires_at = payload.expires_at;
        // Allow explicitly clearing or updating gcp_service_account
        if payload.gcp_service_account.is_some() || payload.clear_gcp_service_account {
            existing.gcp_service_account = payload.gcp_service_account;
        }
        existing.default_service = payload.default_service;
        if !payload.services.is_empty() {
            existing.services = payload.services;
        }
        existing.rate_limit = payload.rate_limit;

        if let Err(e) = self.apply_and_persist(app, next_cfg).await {
            return admin_error(StatusCode::BAD_REQUEST, "validation_error", &e.to_string());
        }

        info!(admin = %sess.label, caller = %caller_name, rotated_key = generated_key.is_some(), "admin updated caller");
        admin_json(
            StatusCode::OK,
            &serde_json::json!({
                "status": "updated",
                "name": caller_name,
                "virtual_key": generated_key,
            }),
        )
    }

    async fn api_delete_caller(
        &self,
        app: &AppState,
        sess: AdminSession,
        caller_name: &str,
    ) -> Response<ProxyBody> {
        let _mut_guard = self.mutation_lock.lock().await;
        let mut next_cfg = app.current().await.config.clone();
        let before = next_cfg.callers.len();
        next_cfg.callers.retain(|c| c.name != caller_name);
        if next_cfg.callers.len() == before {
            return admin_error(StatusCode::NOT_FOUND, "not_found", "Caller not found");
        }
        if let Err(e) = self.apply_and_persist(app, next_cfg).await {
            return admin_error(StatusCode::BAD_REQUEST, "validation_error", &e.to_string());
        }
        info!(admin = %sess.label, caller = %caller_name, "admin deleted caller");
        admin_json(
            StatusCode::OK,
            &serde_json::json!({ "status": "deleted", "name": caller_name }),
        )
    }

    async fn api_list_secrets_meta(&self, app: &AppState) -> Response<ProxyBody> {
        let rt = app.current().await;
        let Some(ref pg_cfg) = rt.config.secrets.postgres else {
            return admin_json(
                StatusCode::OK,
                &serde_json::json!({ "postgres_enabled": false, "secrets": [] }),
            );
        };
        let pg = create_postgres_provider(pg_cfg.clone(), rt.config.secrets.gcp.clone());
        match pg.list_secret_metadata().await {
            Ok(list) => admin_json(
                StatusCode::OK,
                &serde_json::json!({ "postgres_enabled": true, "secrets": list }),
            ),
            Err(e) => admin_error(
                StatusCode::BAD_GATEWAY,
                "postgres_meta_failed",
                &format!("Failed to list PostgreSQL secret metadata: {e}"),
            ),
        }
    }

    /// Opt-in WRITE-ONLY secret creation/rotation (never reads or displays secret values back).
    async fn api_write_secret(
        &self,
        app: &AppState,
        sess: AdminSession,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        if !self.allow_secret_writes {
            return admin_error(
                StatusCode::FORBIDDEN,
                "secret_writes_disabled",
                "Secret writes are disabled (set admin.allow_secret_writes: true to opt in)",
            );
        }

        let payload: WriteSecretRequest = match read_json_body(req).await {
            Ok(p) => p,
            Err(r) => return r,
        };

        if payload.value.is_empty() {
            return admin_error(
                StatusCode::BAD_REQUEST,
                "empty_secret",
                "Secret value cannot be empty",
            );
        }

        let rt = app.current().await;

        match payload.provider.as_str() {
            "gcp" => {
                let reference = if let Some(ref proj) = payload.project {
                    format!("projects/{}/secrets/{}", proj.trim(), payload.name.trim())
                } else {
                    payload.name.trim().to_string()
                };
                let gcp = GcpSecretManagerProvider::new(rt.config.secrets.gcp.clone());
                match gcp
                    .put_secret_version(&reference, payload.value.as_bytes())
                    .await
                {
                    Ok(version_name) => {
                        let uri = format!("gcp://{reference}");
                        rt.secrets.force_invalidate(&uri).await;
                        // Also invalidate shorthand form if default_project matches
                        rt.secrets
                            .force_invalidate(&format!("gcp://{}", payload.name.trim()))
                            .await;
                        info!(
                            admin = %sess.label,
                            provider = "gcp",
                            secret_name = %payload.name,
                            version = %version_name,
                            "admin wrote secret version"
                        );
                        admin_json(
                            StatusCode::OK,
                            &serde_json::json!({
                                "status": "written",
                                "provider": "gcp",
                                "uri": uri,
                                "version": version_name,
                            }),
                        )
                    }
                    Err(e) => admin_error(
                        StatusCode::BAD_GATEWAY,
                        "gcp_write_failed",
                        &format!("Failed to write GCP secret: {e}"),
                    ),
                }
            }
            "file" => {
                let Some(ref dir) = self.writable_secrets_dir else {
                    return admin_error(
                        StatusCode::FORBIDDEN,
                        "file_dir_not_configured",
                        "Set admin.writable_secrets_dir to write file:// secrets",
                    );
                };
                let fname = payload.name.trim();
                if fname.is_empty()
                    || fname.contains('/')
                    || fname.contains('\\')
                    || fname.contains("..")
                    || !fname
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
                {
                    return admin_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_secret_name",
                        "Secret filename may only contain ASCII letters, digits, '-', '_', '.'",
                    );
                }
                if let Err(e) = tokio::fs::create_dir_all(dir).await {
                    return admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "io_error",
                        &format!("Failed to create secrets directory: {e}"),
                    );
                }
                let target = dir.join(fname);
                let tmp = dir.join(format!(".{fname}.tmp"));
                if let Err(e) = tokio::fs::write(&tmp, payload.value.as_bytes()).await {
                    return admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "io_error",
                        &format!("Failed to write secret file: {e}"),
                    );
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                            .await;
                }
                if let Err(e) = tokio::fs::rename(&tmp, &target).await {
                    return admin_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "io_error",
                        &format!("Failed to commit secret file: {e}"),
                    );
                }
                let uri = format!("file://{}", target.display());
                rt.secrets.force_invalidate(&uri).await;
                info!(
                    admin = %sess.label,
                    provider = "file",
                    secret_name = %fname,
                    "admin wrote file secret"
                );
                admin_json(
                    StatusCode::OK,
                    &serde_json::json!({
                        "status": "written",
                        "provider": "file",
                        "uri": uri,
                    }),
                )
            }
            "postgres" => {
                let Some(ref pg_cfg) = rt.config.secrets.postgres else {
                    return admin_error(
                        StatusCode::FORBIDDEN,
                        "postgres_not_configured",
                        "Configure secrets.postgres to write pg:// encrypted secrets",
                    );
                };
                let name = payload.name.trim();
                let pg = create_postgres_provider(pg_cfg.clone(), rt.config.secrets.gcp.clone());
                match pg.put_secret(name, &payload.value, &sess.label).await {
                    Ok(version) => {
                        let uri = format!("pg://{name}");
                        rt.secrets.force_invalidate(&uri).await;
                        rt.secrets
                            .force_invalidate(&format!("pg://{name}:latest"))
                            .await;
                        info!(
                            admin = %sess.label,
                            provider = "postgres",
                            secret_name = %name,
                            version,
                            "admin wrote envelope-encrypted PostgreSQL secret version"
                        );
                        admin_json(
                            StatusCode::OK,
                            &serde_json::json!({
                                "status": "written",
                                "provider": "postgres",
                                "uri": uri,
                                "version": format!("v{version}"),
                            }),
                        )
                    }
                    Err(e) => admin_error(
                        StatusCode::BAD_GATEWAY,
                        "postgres_write_failed",
                        &format!("Failed to write encrypted PostgreSQL secret: {e}"),
                    ),
                }
            }
            _ => admin_error(
                StatusCode::BAD_REQUEST,
                "unsupported_provider",
                "Supported write-only providers: 'postgres', 'gcp', 'file'",
            ),
        }
    }

    async fn apply_and_persist(
        &self,
        app: &AppState,
        next_cfg: Config,
    ) -> Result<(), KeyveilError> {
        next_cfg.validate()?;
        let passkeys = self.inner.lock().await.passkeys.clone();
        let persisted = PersistedAdminState {
            services: next_cfg.services.clone(),
            callers: next_cfg.callers.clone(),
            passkeys,
        };
        self.store.save(&persisted).await?;
        app.reload(next_cfg).await?;
        Ok(())
    }

    async fn persist_current(&self, app: &AppState) -> Result<(), KeyveilError> {
        let cfg = app.current().await.config.clone();
        let passkeys = self.inner.lock().await.passkeys.clone();
        let persisted = PersistedAdminState {
            services: cfg.services,
            callers: cfg.callers,
            passkeys,
        };
        self.store.save(&persisted).await
    }

    async fn passkey_views(&self) -> Vec<serde_json::Value> {
        let guard = self.inner.lock().await;
        guard
            .passkeys
            .iter()
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "label": p.label,
                    "sign_count": p.sign_count,
                    "created_at": p.created_at,
                    "last_used_at": p.last_used_at,
                })
            })
            .collect()
    }
}

fn verify_bootstrap(guard: &AdminInner, provided: Option<&str>) -> bool {
    if Instant::now() > guard.bootstrap_expires_at {
        return false;
    }
    match (&guard.bootstrap_token, provided) {
        (Some(expected), Some(actual)) => {
            bool::from(expected.as_bytes().ct_eq(actual.trim().as_bytes()))
        }
        _ => false,
    }
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(http::header::COOKIE) {
        if let Ok(raw) = val.to_str() {
            for pair in raw.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=') {
                    if k == "__Host-keyveil_session" || k == "keyveil_session" {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

fn format_session_cookie(val: &str, is_https: bool, max_age_secs: u64) -> String {
    if is_https {
        format!(
            "__Host-keyveil_session={val}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
        )
    } else {
        format!(
            "keyveil_session={val}; HttpOnly; SameSite=Strict; Path=/_keyveil/admin; Max-Age={max_age_secs}"
        )
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    req: Request<Incoming>,
) -> Result<T, Response<ProxyBody>> {
    let bytes = Limited::new(req.into_body(), MAX_ADMIN_BODY_BYTES)
        .collect()
        .await
        .map_err(|_| {
            admin_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Admin request body too large",
            )
        })?
        .to_bytes();

    serde_json::from_slice(&bytes).map_err(|e| {
        admin_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            &format!("Invalid JSON payload: {e}"),
        )
    })
}

#[derive(Deserialize)]
struct RegisterStartPayload {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    bootstrap_token: Option<String>,
}

#[derive(Deserialize)]
struct AdminCallerMutation {
    name: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    generate_virtual_key: bool,
    #[serde(default)]
    key_prefix: Option<String>,
    #[serde(default)]
    virtual_key_hash: Option<String>,
    #[serde(default)]
    gcp_service_account: Option<String>,
    #[serde(default)]
    clear_gcp_service_account: bool,
    #[serde(default)]
    default_service: Option<String>,
    #[serde(default)]
    services: Vec<ServiceBinding>,
    #[serde(default)]
    rate_limit: Option<RateLimitConfig>,
}

#[derive(Deserialize)]
struct WriteSecretRequest {
    provider: String,
    name: String,
    #[serde(default)]
    project: Option<String>,
    value: String,
}

impl Drop for WriteSecretRequest {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Percent-decode a single Admin API path segment and reject slashes, traversal, or control chars.
fn decode_path_segment(raw: &str) -> Result<String, ()> {
    if raw.is_empty() || raw.contains('/') {
        return Err(());
    }
    let decoded = percent_decode_segment(raw)?;
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains('/')
        || decoded.contains('\\')
        || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(());
    }
    Ok(decoded)
}

fn percent_decode_segment(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

#[derive(Serialize)]
struct AdminCallerView {
    name: String,
    enabled: bool,
    expires_at: Option<DateTime<Utc>>,
    has_virtual_key: bool,
    virtual_key_hash_preview: Option<String>,
    gcp_service_account: Option<String>,
    default_service: Option<String>,
    services: Vec<ServiceBinding>,
    rate_limit: Option<RateLimitConfig>,
}

impl AdminCallerView {
    fn from_config(c: &CallerConfig) -> Self {
        let preview = c.virtual_key_hash.as_ref().map(|h| {
            if h.len() > 20 {
                format!("{}...{}", &h[..14], &h[h.len() - 6..])
            } else {
                "sha256:configured".to_string()
            }
        });
        Self {
            name: c.name.clone(),
            enabled: c.enabled,
            expires_at: c.expires_at,
            has_virtual_key: c.virtual_key_hash.is_some(),
            virtual_key_hash_preview: preview,
            gcp_service_account: c.gcp_service_account.clone(),
            default_service: c.default_service.clone(),
            services: c.services.clone(),
            rate_limit: c.rate_limit.clone(),
        }
    }
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn admin_json(status: StatusCode, val: &serde_json::Value) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from(val.to_string())))
        .unwrap()
}

fn admin_json_with_cookie(
    status: StatusCode,
    val: &serde_json::Value,
    cookie: &str,
) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("set-cookie", cookie)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from(val.to_string())))
        .unwrap()
}

fn admin_error(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    admin_json(
        status,
        &serde_json::json!({ "error": code, "message": message }),
    )
}

fn admin_html_response(html: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .header(
            "content-security-policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        .body(full_body(Bytes::from(html.to_string())))
        .unwrap()
}

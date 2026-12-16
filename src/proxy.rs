use std::collections::HashSet;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore};
use tracing::{error, info, warn};
use url::Url;

use crate::admin::AdminController;
use crate::auth::{AuthMethod, AuthenticatedCaller, Authenticator, KeyResolver};
use crate::build_info::build_info;
use crate::config::{Config, InjectConfig};
use crate::error::{KeyveilError, ProxyError};
use crate::gate::ClientGate;
use crate::http_client::{build_http_client, ensure_crypto_provider, HttpClient};
use crate::meter::{Admission, Meter, MeteredBody, MeteredInfo};
use crate::metrics::Metrics;
use crate::policy::{resolve_route_audited, sanitize_and_normalize_path};
use crate::ratelimit::RateLimiter;
use crate::secrets::oauth2::OAuth2TokenCache;
use crate::secrets::{SecretProvider, SecretStore, SecretValue};
use crate::ui::{build_public_info, HOME_HTML};

pub type ProxyBodyError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, ProxyBodyError>;

/// Streaming response body wrapper enforcing a per-frame idle timeout.
/// Every received frame resets the timer, so long-running SSE streams with heartbeat/chunk
/// activity run uninterrupted while stalled upstreams terminate cleanly.
struct IdleTimeoutBody<B> {
    inner: B,
    idle_timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<B> IdleTimeoutBody<B> {
    fn new(inner: B, idle_timeout: Duration) -> Self {
        Self {
            inner,
            idle_timeout,
            sleep: Box::pin(tokio::time::sleep(idle_timeout)),
        }
    }
}

impl<B> Body for IdleTimeoutBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<ProxyBodyError>,
{
    type Data = Bytes;
    type Error = ProxyBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let next = tokio::time::Instant::now() + self.idle_timeout;
                self.sleep.as_mut().reset(next);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if self.sleep.as_mut().poll(cx).is_ready() {
                    warn!(
                        idle_timeout_secs = self.idle_timeout.as_secs(),
                        "upstream response body exceeded idle timeout; aborting stream"
                    );
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response body idle timeout",
                    )))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Immutable snapshot of active runtime state, atomically swappable on config reload.
pub struct RuntimeState {
    pub config: Config,
    pub authenticator: Authenticator,
    pub secrets: SecretStore,
    pub oauth2: OAuth2TokenCache,
    pub rate_limiter: RateLimiter,
    pub http_client: HttpClient<Full<Bytes>>,
    pub metrics: Arc<Metrics>,
    pub schema_json: String,
}

impl RuntimeState {
    pub fn from_config(config: Config, metrics: Arc<Metrics>) -> Result<Self, KeyveilError> {
        Self::from_config_with_providers(config, metrics, &[])
    }

    /// Build runtime state with additional custom secret providers (see
    /// [`SecretStore::from_config_with_providers`]).
    pub fn from_config_with_providers(
        config: Config,
        metrics: Arc<Metrics>,
        providers: &[Arc<dyn SecretProvider>],
    ) -> Result<Self, KeyveilError> {
        ensure_crypto_provider();
        validate_with_providers(&config, providers)?;

        // Warn clearly if static:// dev secrets are used
        let static_count = config
            .all_secret_uris()
            .iter()
            .filter(|u| u.starts_with("static://"))
            .count();
        if static_count > 0 {
            warn!(
                static_secrets = static_count,
                "static:// secrets detected; use gcp://, env://, or file:// in production"
            );
        }

        let http_client =
            build_http_client(Duration::from_secs(config.server.connect_timeout_secs));
        Self::build(config, metrics, http_client, providers)
    }

    pub fn from_config_with_client(
        config: Config,
        metrics: Arc<Metrics>,
        http_client: HttpClient,
    ) -> Result<Self, KeyveilError> {
        Self::build(config, metrics, http_client, &[])
    }

    fn build(
        config: Config,
        metrics: Arc<Metrics>,
        http_client: HttpClient,
        providers: &[Arc<dyn SecretProvider>],
    ) -> Result<Self, KeyveilError> {
        validate_with_providers(&config, providers)?;
        let authenticator = Authenticator::new(
            config.callers.clone(),
            config.oidc.clone(),
            config.security.virtual_key_headers.clone(),
        );
        let secrets = SecretStore::from_config_with_providers(
            &config.secrets,
            Arc::clone(&metrics),
            providers,
        )?;
        let oauth2 = OAuth2TokenCache::new(
            Duration::from_secs(config.server.connect_timeout_secs),
            Duration::from_secs(config.secrets.refresh_cooldown_secs),
        );
        let rate_limiter = RateLimiter::from_callers(&config.callers);
        let schema_json = Config::json_schema_string()?;

        Ok(Self {
            config,
            authenticator,
            secrets,
            oauth2,
            rate_limiter,
            http_client,
            metrics,
            schema_json,
        })
    }
}

fn validate_with_providers(
    config: &Config,
    providers: &[Arc<dyn SecretProvider>],
) -> Result<(), KeyveilError> {
    let schemes: Vec<&str> = providers.iter().map(|p| p.scheme()).collect();
    config.validate_with_secret_schemes(&schemes)
}

/// Shared application state passed to every incoming connection.
#[derive(Clone)]
pub struct AppState {
    runtime: Arc<RwLock<Arc<RuntimeState>>>,
    metrics: Arc<Metrics>,
    admin: Option<Arc<AdminController>>,
    secret_providers: Arc<[Arc<dyn SecretProvider>]>,
    meter: Option<Arc<dyn Meter>>,
    key_resolver: Option<Arc<dyn KeyResolver>>,
    client_gate: Option<Arc<dyn ClientGate>>,
}

impl AppState {
    pub fn new(config: Config) -> Result<Self, KeyveilError> {
        Self::with_admin(config, None)
    }

    pub fn with_admin(
        config: Config,
        admin: Option<Arc<AdminController>>,
    ) -> Result<Self, KeyveilError> {
        Self::with_secret_providers(config, admin, Vec::new())
    }

    /// Build `AppState` with additional custom secret providers, for embedding Keyveil as a library
    /// (e.g. a `keychain://` provider backed by the OS keychain). The providers are kept for every
    /// later [`AppState::reload`]. Built-in schemes cannot be overridden.
    /// Admit and account every proxied request through `meter` (see [`crate::meter`]).
    #[must_use]
    pub fn with_meter(mut self, meter: Arc<dyn Meter>) -> Self {
        self.meter = Some(meter);
        self
    }

    /// Also accept keys issued at runtime by `resolver` (see [`KeyResolver`]).
    pub fn with_key_resolver(mut self, resolver: Arc<dyn KeyResolver>) -> Self {
        self.key_resolver = Some(resolver);
        self
    }

    /// Ask `gate` whether each authenticated request's client may use its caller's key (see
    /// [`ClientGate`]).
    #[must_use]
    pub fn with_client_gate(mut self, gate: Arc<dyn ClientGate>) -> Self {
        self.client_gate = Some(gate);
        self
    }

    pub fn with_secret_providers(
        config: Config,
        admin: Option<Arc<AdminController>>,
        providers: Vec<Arc<dyn SecretProvider>>,
    ) -> Result<Self, KeyveilError> {
        let metrics = Arc::new(Metrics::new());
        let rt = Arc::new(RuntimeState::from_config_with_providers(
            config,
            Arc::clone(&metrics),
            &providers,
        )?);
        Ok(Self {
            runtime: Arc::new(RwLock::new(rt)),
            metrics,
            admin,
            secret_providers: providers.into(),
            meter: None,
            key_resolver: None,
            client_gate: None,
        })
    }

    /// Build `AppState` with a custom `HttpClient` (e.g. offline TLS/HTTP2 tests with a local test CA).
    pub fn with_http_client(config: Config, http_client: HttpClient) -> Result<Self, KeyveilError> {
        let metrics = Arc::new(Metrics::new());
        let rt = Arc::new(RuntimeState::from_config_with_client(
            config,
            Arc::clone(&metrics),
            http_client,
        )?);
        Ok(Self {
            runtime: Arc::new(RwLock::new(rt)),
            metrics,
            admin: None,
            secret_providers: Arc::from(Vec::new()),
            meter: None,
            key_resolver: None,
            client_gate: None,
        })
    }

    pub async fn current(&self) -> Arc<RuntimeState> {
        self.runtime.read().await.clone()
    }

    pub fn admin(&self) -> Option<&Arc<AdminController>> {
        self.admin.as_ref()
    }

    /// Validate a configuration against the built-in and this state's custom secret schemes.
    pub fn validate_config(&self, config: &Config) -> Result<(), KeyveilError> {
        validate_with_providers(config, &self.secret_providers)
    }

    /// Atomically validate and swap a new configuration without dropping in-flight traffic.
    pub async fn reload(&self, new_config: Config) -> Result<(), KeyveilError> {
        let next = Arc::new(RuntimeState::from_config_with_providers(
            new_config,
            Arc::clone(&self.metrics),
            &self.secret_providers,
        )?);
        let mut guard = self.runtime.write().await;
        *guard = next;
        info!("configuration reloaded successfully");
        Ok(())
    }
}

/// Serve Keyveil on an already-bound `TcpListener` until `shutdown` completes, with graceful drain.
pub async fn serve_listener<F>(
    listener: TcpListener,
    state: AppState,
    shutdown: F,
) -> Result<(), KeyveilError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve(listener, state, None, shutdown).await
}

/// Like [`serve_listener`], but every connection is TLS with `tls` (HTTP/1.1 and, when the
/// config's ALPN offers it, HTTP/2). Requests are handled exactly as on plain listeners.
pub async fn serve_tls_listener<F>(
    listener: TcpListener,
    state: AppState,
    tls: Arc<rustls::ServerConfig>,
    shutdown: F,
) -> Result<(), KeyveilError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve(
        listener,
        state,
        Some(tokio_rustls::TlsAcceptor::from(tls)),
        shutdown,
    )
    .await
}

async fn serve<F>(
    listener: TcpListener,
    state: AppState,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: F,
) -> Result<(), KeyveilError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let initial_cfg = state.current().await.config.server.clone();
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let mut server_builder = AutoServerBuilder::new(TokioExecutor::new());
    server_builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(initial_cfg.header_read_timeout_secs));
    let server_builder = Arc::new(server_builder);
    let handshake_timeout = Duration::from_secs(initial_cfg.header_read_timeout_secs);
    let conn_limit = Arc::new(Semaphore::new(initial_cfg.max_connections));
    let mut shutdown = Box::pin(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received; draining active connections");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "failed to accept TCP connection");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    warn!(peer = %peer_addr, max_connections = initial_cfg.max_connections, "connection limit reached; dropping connection");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let state = state.clone();
                let connection = crate::gate::next_connection();

                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = state.clone();
                    async move {
                        Ok::<_, Infallible>(handle_request(state, req, peer_addr, connection).await)
                    }
                });

                match &tls {
                    None => {
                        let conn = server_builder
                            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                            .into_owned();
                        let watched = graceful.watch(conn);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = watched.await {
                                warn!(peer = %peer_addr, error = %err, "connection error");
                            }
                        });
                    }
                    Some(acceptor) => {
                        // The handshake runs in the connection's task so a slow client can't
                        // stall the accept loop.
                        let acceptor = acceptor.clone();
                        let watcher = graceful.watcher();
                        let builder = Arc::clone(&server_builder);
                        tokio::spawn(async move {
                            let _permit = permit;
                            let stream = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    warn!(peer = %peer_addr, error = %err, "TLS handshake failed");
                                    return;
                                }
                                Err(_) => {
                                    warn!(peer = %peer_addr, "TLS handshake timed out");
                                    return;
                                }
                            };
                            let conn = builder
                                .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                                .into_owned();
                            if let Err(err) = watcher.watch(conn).await {
                                warn!(peer = %peer_addr, error = %err, "connection error");
                            }
                        });
                    }
                }
            }
        }
    }

    let drain_secs = state.current().await.config.server.shutdown_timeout_secs;
    tokio::select! {
        _ = graceful.shutdown() => {
            info!("all connections drained cleanly");
        }
        _ = tokio::time::sleep(Duration::from_secs(drain_secs)) => {
            warn!(timeout_secs = drain_secs, "graceful drain timed out; closing remaining connections");
        }
    }

    Ok(())
}

async fn handle_request(
    app: AppState,
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    connection: u64,
) -> Response<ProxyBody> {
    let started = Instant::now();
    let rt = app.current().await;
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    // git sends the credentials of a `https://user:key@host/` URL only once challenged.
    let git_client = req
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.starts_with("git/"));

    // 0. Optional Host allowlist (DNS-rebinding defense), before any route is served.
    if !rt.config.security.allowed_hosts.is_empty() {
        let host = request_host(&req);
        if !host_allowed(host.as_deref(), &rt.config.security.allowed_hosts) {
            // A valid host name (the URI parser checked its characters), bounded: lets the log
            // say which name was refused, such as one a container uses for the machine.
            let host: String = host.unwrap_or_default().chars().take(255).collect();
            warn!(
                peer = %peer_addr,
                host = %host,
                method = %method,
                status = StatusCode::MISDIRECTED_REQUEST.as_u16(),
                reason = "bad_request:host_not_allowed",
                latency_ms = started.elapsed().as_millis() as u64,
                "request rejected"
            );
            return json_response(
                StatusCode::MISDIRECTED_REQUEST,
                r#"{"error":"misdirected_request","message":"Host not served by this proxy"}"#,
            );
        }
    }

    // 0b. Names a web page must never use: refuse anything a browser sent to them.
    if !rt.config.security.no_browser_hosts.is_empty() && from_browser(req.headers()) {
        let host = request_host(&req);
        if host_allowed(host.as_deref(), &rt.config.security.no_browser_hosts) {
            let host: String = host.unwrap_or_default().chars().take(255).collect();
            warn!(
                peer = %peer_addr,
                host = %host,
                method = %method,
                status = StatusCode::MISDIRECTED_REQUEST.as_u16(),
                reason = "bad_request:browser_on_machine_host",
                latency_ms = started.elapsed().as_millis() as u64,
                "request rejected"
            );
            return json_response(
                StatusCode::MISDIRECTED_REQUEST,
                r#"{"error":"misdirected_request","message":"Host not served to web pages"}"#,
            );
        }
    }

    // 1. Opt-in Passkey Admin UI & API under `/_keyveil/admin*`
    if raw_path == "/_keyveil/admin" || raw_path.starts_with("/_keyveil/admin/") {
        if let Some(admin) = app.admin() {
            return admin.handle(&app, req).await;
        }
        return json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    }

    // 2. Built-in control plane endpoints under `/_keyveil`
    if raw_path == "/_keyveil" || raw_path.starts_with("/_keyveil/") {
        return handle_internal_route(&rt, &method, &raw_path);
    }

    // 2. Unauthenticated browser visit to `/` -> serve embedded Home Page when enabled
    if rt.config.ui.enabled
        && method == Method::GET
        && raw_path == "/"
        && !rt.authenticator.has_credentials(req.headers())
    {
        return html_response(StatusCode::OK, HOME_HTML);
    }

    // 3. Proxy path
    let mut audit = AuditContext::default();
    let extras = Extras {
        app: &app,
        meter: app.meter.as_ref(),
        key_resolver: app.key_resolver.as_deref(),
        client_gate: app.client_gate.as_ref(),
    };
    match proxy_request(&rt, req, started, peer_addr, connection, &mut audit, extras).await {
        Ok(resp) => resp,
        Err(err) => {
            let latency_ms = started.elapsed().as_millis() as u64;
            match &err {
                ProxyError::Unauthorized(_) => rt.metrics.record_auth_failure(),
                ProxyError::RateLimited { .. } => rt.metrics.record_rate_limited(),
                _ => {}
            }
            let (status, code, message) = err.client_response();
            // git asked for the credentials in its URL: its usual first request, not a failure.
            let challenged = git_client && status == StatusCode::UNAUTHORIZED;
            // caller/service/path are recorded only when known; never secrets or query strings.
            warn!(
                peer = %peer_addr,
                connection,
                challenged,
                caller = audit.caller.as_deref(),
                principal = audit.principal.as_deref(),
                service = audit.service.as_deref(),
                path = audit.path.as_deref(),
                method = %method,
                status = status.as_u16(),
                reason = %err.audit_reason(),
                latency_ms,
                "request rejected"
            );
            let mut resp = json_error_response(&err, status, code, message);
            if challenged {
                resp.headers_mut().insert(
                    http::header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"Keyveil\""),
                );
            }
            resp
        }
    }
}

fn handle_internal_route(rt: &RuntimeState, method: &Method, path: &str) -> Response<ProxyBody> {
    if method != Method::GET && method != Method::HEAD {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"method_not_allowed"}"#,
        );
    }

    match path {
        "/_keyveil/healthz" => json_response(StatusCode::OK, r#"{"status":"ok"}"#),
        "/_keyveil/version" => {
            let body = serde_json::to_string(&build_info()).unwrap_or_else(|_| "{}".to_string());
            json_response(StatusCode::OK, &body)
        }
        "/_keyveil/readyz" => {
            let info = build_info();
            let body = serde_json::json!({
                "status": "ready",
                "version": info.version,
                "git_sha": info.git_sha,
                "services": rt.config.services.len(),
                "callers": rt.config.callers.len(),
            });
            json_response(StatusCode::OK, &body.to_string())
        }
        "/_keyveil/metrics" if rt.config.ui.expose_metrics => {
            let text = rt.metrics.render_prometheus();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .header("x-content-type-options", "nosniff")
                .header("cache-control", "no-store")
                .body(full_body(Bytes::from(text)))
                .unwrap()
        }
        "/_keyveil/schema.json" if rt.config.ui.expose_schema => {
            json_response(StatusCode::OK, &rt.schema_json)
        }
        "/_keyveil/info" if rt.config.ui.expose_topology => {
            let info = build_public_info(&rt.config, rt.metrics.snapshot());
            let body = serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string());
            json_response(StatusCode::OK, &body)
        }
        "/_keyveil" | "/_keyveil/" if rt.config.ui.enabled => {
            html_response(StatusCode::OK, HOME_HTML)
        }
        _ => json_response(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#),
    }
}

/// Whether the request's target host (the `Host` header, or the URI authority for
/// absolute-form and HTTP/2 requests), without port, is one of `allowed`.
/// The host a request is addressed to, from its URI or Host header. `None` when it names none,
/// names two different ones, or isn't plain ASCII.
fn request_host<B>(req: &Request<B>) -> Option<String> {
    let from_header = req
        .headers()
        .get(http::header::HOST)
        .map(|v| v.to_str().ok());
    let host = match (req.uri().authority(), from_header) {
        (_, Some(None)) => return None, // non-ASCII Host header
        (Some(a), Some(Some(h))) if !a.as_str().eq_ignore_ascii_case(h) => return None,
        (Some(a), _) => a.host().to_string(),
        (None, Some(Some(h))) => h.parse::<http::uri::Authority>().ok()?.host().to_string(),
        (None, None) => return None,
    };
    Some(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
}

/// Sent by a browser: web pages can't leave out `Origin` on cross-site requests, and browsers add
/// `Sec-Fetch-*` to every request they make.
fn from_browser(headers: &http::HeaderMap) -> bool {
    headers.contains_key(http::header::ORIGIN)
        || headers.keys().any(|k| k.as_str().starts_with("sec-fetch-"))
}

fn host_allowed(host: Option<&str>, allowed: &[String]) -> bool {
    let Some(host) = host else {
        return false;
    };
    allowed.iter().any(|a| {
        a.trim_start_matches('[')
            .trim_end_matches(']')
            .eq_ignore_ascii_case(host)
    })
}

/// What is known about a request when it is rejected, for the audit log.
#[derive(Default)]
struct AuditContext {
    caller: Option<String>,
    principal: Option<String>,
    service: Option<String>,
    path: Option<String>,
}

/// Longest path kept in an audit record.
const AUDIT_PATH_MAX: usize = 256;

fn audit_path(path: &str) -> String {
    if path.len() <= AUDIT_PATH_MAX {
        return path.to_string();
    }
    let mut end = AUDIT_PATH_MAX;
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &path[..end])
}

/// What an embedder plugged into the proxy.
#[derive(Clone, Copy)]
struct Extras<'a> {
    app: &'a AppState,
    meter: Option<&'a Arc<dyn Meter>>,
    key_resolver: Option<&'a dyn KeyResolver>,
    client_gate: Option<&'a Arc<dyn ClientGate>>,
}

/// A client gate that took this long may have waited for something: the request's credentials
/// are checked again.
const GATE_HELD: Duration = Duration::from_millis(100);

async fn proxy_request(
    rt: &RuntimeState,
    req: Request<Incoming>,
    started: Instant,
    peer_addr: SocketAddr,
    connection: u64,
    audit: &mut AuditContext,
    extras: Extras<'_>,
) -> Result<Response<ProxyBody>, ProxyError> {
    let meter = extras.meter;
    // 1. Validate & normalize path BEFORE authentication/routing/policy
    let raw_path = req.uri().path();
    // The URI path never includes the query string.
    audit.path = Some(audit_path(raw_path));
    let normalized_path = sanitize_and_normalize_path(raw_path)?;
    audit.path = Some(audit_path(&normalized_path));
    let raw_query = req.uri().query().map(str::to_string);
    let method = req.method().clone();

    // 2. Authenticate caller (Virtual Key or GCP Service Account OIDC JWT)
    let auth_caller = rt
        .authenticator
        .authenticate_with(req.headers(), extras.key_resolver.map(|r| (r, peer_addr)))
        .await?;
    audit.caller = Some(auth_caller.name.clone());
    audit.principal = Some(auth_caller.principal.clone());

    // 2b. The embedder's say on which clients may use this caller's key. It may inspect the
    // system, so off the async threads.
    let asked = Instant::now();
    if let Some(gate) = extras.client_gate {
        let gate = Arc::clone(gate);
        let (caller, principal) = (auth_caller.name.clone(), auth_caller.principal.clone());
        let client = crate::gate::Client {
            addr: peer_addr,
            connection,
        };
        tokio::task::spawn_blocking(move || gate.check(&caller, &principal, &client))
            .await
            .map_err(|_| ProxyError::ClientNotAllowed("check failed".into()))?
            .map_err(ProxyError::ClientNotAllowed)?;
    }

    // 2c. The gate may have held the request, say to ask a person. What was true before may not
    // be now: check the key again, and follow the current configuration from here on.
    let latest = extras.app.current().await;
    let (rt, auth_caller) = if std::ptr::eq(Arc::as_ptr(&latest), rt) && asked.elapsed() < GATE_HELD
    {
        (rt, auth_caller)
    } else {
        let again = latest
            .authenticator
            .authenticate_with(req.headers(), extras.key_resolver.map(|r| (r, peer_addr)))
            .await?;
        // The gate answered for this caller only.
        if (&again.name, &again.principal) != (&auth_caller.name, &auth_caller.principal) {
            return Err(ProxyError::Unauthorized("invalid_credentials"));
        }
        (&*latest, again)
    };
    let caller_cfg = rt.authenticator.caller(auth_caller.caller_index);

    // 3. Rate limit check per caller
    if let Err(retry_after_secs) = rt.rate_limiter.check(&auth_caller.name) {
        return Err(ProxyError::RateLimited { retry_after_secs });
    }

    // 4. Resolve backend service, secret URI, injection strategy, and enforce method/path policy
    let route = resolve_route_audited(
        &rt.config,
        caller_cfg,
        &method,
        req.headers(),
        &normalized_path,
        &mut |service, upstream_path| {
            audit.service = Some(service.to_string());
            audit.path = Some(audit_path(upstream_path));
        },
    )?;

    // 4b. Embedder usage budget, for the services the meter cares about.
    let meter = meter.filter(|m| m.meters(&auth_caller.name, &route.service_name));
    // Released when dropped: on any early return below, or when the response body ends.
    let mut admission = match meter {
        Some(m) => {
            m.admit(&auth_caller.name, &route.service_name)
                .map_err(ProxyError::BudgetExceeded)?;
            Some(Admission::new(
                Arc::clone(m),
                &auth_caller.name,
                &route.service_name,
            ))
        }
        None => None,
    };

    // How the real secret is attached for this request (resolves `match_caller`).
    let inject = resolve_inject(route.inject, &auth_caller);
    let inject: &InjectConfig = &inject;

    // 5. Enforce maximum request body size AND read deadline (Slow-POST defense)
    let max_body = route
        .service
        .max_request_body_bytes
        .unwrap_or(rt.config.security.max_request_body_bytes);
    let req_body_timeout = Duration::from_secs(
        route
            .service
            .request_body_timeout_secs
            .unwrap_or(rt.config.server.request_body_timeout_secs),
    );

    let (mut parts, incoming_body) = req.into_parts();
    if meter.is_some() {
        // Usage is read from the response body, which needs it uncompressed.
        parts.headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    let body_bytes = tokio::time::timeout(
        req_body_timeout,
        Limited::new(incoming_body, max_body).collect(),
    )
    .await
    .map_err(|_| ProxyError::RequestBodyTimeout)?
    .map_err(|_| ProxyError::PayloadTooLarge)?
    .to_bytes();
    let request_bytes = body_bytes.len() as u64;

    let timeout_secs = route
        .service
        .timeout_secs
        .unwrap_or(rt.config.server.request_timeout_secs);
    let resp_idle_timeout = Duration::from_secs(
        route
            .service
            .response_body_idle_timeout_secs
            .or(route.service.timeout_secs)
            .or(rt.config.server.response_body_idle_timeout_secs)
            .unwrap_or(rt.config.server.request_timeout_secs),
    );

    // 6. Fetch real secret (zeroized, cached, single-flight) and exchange OAuth2 token if configured
    let secret = rt
        .secrets
        .get(route.secret_uri)
        .await
        .map_err(|e| ProxyError::SecretError(e.to_string()))?;
    let mut effective_secret = resolve_effective_secret(rt, inject, &secret).await?;

    // 7. Dispatch upstream (with optional single retry after cache invalidation on 401)
    let mut upstream_resp = dispatch_upstream(
        rt,
        &method,
        &parts.headers,
        &route.service.upstream,
        &route.upstream_path,
        raw_query.as_deref(),
        &route.service.static_headers,
        inject,
        &effective_secret,
        body_bytes.clone(),
        Duration::from_secs(timeout_secs),
    )
    .await?;

    if upstream_resp.status() == StatusCode::UNAUTHORIZED && rt.config.secrets.retry_on_401 {
        let mut invalidated = rt.secrets.invalidate_if_eligible(route.secret_uri).await;
        if let InjectConfig::Oauth2ClientCredentials {
            token_url,
            client_id,
            scope,
            extra_params,
            ..
        } = inject
        {
            if rt
                .oauth2
                .invalidate_if_eligible(
                    token_url,
                    client_id,
                    &secret,
                    scope.as_deref(),
                    extra_params,
                )
                .await
            {
                invalidated = true;
            }
        }
        if invalidated {
            if let Ok(fresh_secret) = rt.secrets.get(route.secret_uri).await {
                if let Ok(fresh_effective) =
                    resolve_effective_secret(rt, inject, &fresh_secret).await
                {
                    effective_secret = fresh_effective;
                    upstream_resp = dispatch_upstream(
                        rt,
                        &method,
                        &parts.headers,
                        &route.service.upstream,
                        &route.upstream_path,
                        raw_query.as_deref(),
                        &route.service.static_headers,
                        inject,
                        &effective_secret,
                        body_bytes,
                        Duration::from_secs(timeout_secs),
                    )
                    .await?;
                }
            }
        }
    }

    let status = upstream_resp.status();
    let latency_ms = started.elapsed().as_millis() as u64;

    // 7b. Optional redirect-rejection policy (blocks upstream 3xx Location forwarding)
    let reject_redirects = route
        .service
        .reject_upstream_redirects
        .unwrap_or(rt.config.security.reject_upstream_redirects);
    if status.is_redirection() && reject_redirects {
        warn!(
            caller = %auth_caller.name,
            service = %route.service_name,
            status = status.as_u16(),
            "rejected upstream 3xx redirect per reject_upstream_redirects policy"
        );
        rt.metrics.record_proxy_request(
            &route.service_name,
            StatusCode::BAD_GATEWAY.as_u16(),
            latency_ms,
        );
        return Err(ProxyError::UpstreamRedirectRejected);
    }

    // 8. Structured audit log (NEVER logs secrets, auth headers, or query params)
    let auth_kind = match auth_caller.method {
        AuthMethod::VirtualKey => "virtual_key",
        AuthMethod::GcpServiceAccountOidc => "gcp_oidc",
    };
    info!(
        peer = %peer_addr,
        connection,
        caller = %auth_caller.name,
        principal = %auth_caller.principal,
        auth_method = auth_kind,
        key_header = auth_caller.key_source.as_ref().map(|k| k.header.as_str()),
        service = %route.service_name,
        method = %method,
        path = %route.upstream_path,
        status = status.as_u16(),
        latency_ms,
        decision = "allow",
        "proxied request"
    );
    rt.metrics
        .record_proxy_request(&route.service_name, status.as_u16(), latency_ms);

    // 9. Build downstream response:
    //    - Strip hop-by-hop headers
    //    - Scrub echoed secrets from ALL response headers regardless of status code (2xx-5xx)
    //    - Scrub 4xx/5xx error bodies (bounded by idle timeout & scrub_max_bytes)
    //    - Stream 2xx/3xx bodies with per-frame idle timeout (preserves active SSE streams)
    let (resp_parts, resp_body) = upstream_resp.into_parts();
    let cleaned_headers = strip_response_hop_by_hop(&resp_parts.headers);

    let final_headers = if rt.config.security.scrub_response_headers {
        let (scrubbed_headers, hdr_scrubbed) =
            scrub_response_headers(&cleaned_headers, effective_secret.expose(), inject);
        if hdr_scrubbed {
            rt.metrics.record_scrubbed_response();
            warn!(
                caller = %auth_caller.name,
                service = %route.service_name,
                status = status.as_u16(),
                "scrubbed echoed secret from upstream response headers"
            );
        }
        scrubbed_headers
    } else {
        cleaned_headers
    };

    if status.as_u16() >= 400 && rt.config.security.scrub_error_responses {
        // Compressed (gzip/br/deflate) error bodies cannot be reliably scanned without full
        // decompression -> return safe sanitized JSON to prevent compressed secret leakage.
        if resp_parts
            .headers
            .contains_key(http::header::CONTENT_ENCODING)
        {
            warn!(
                caller = %auth_caller.name,
                service = %route.service_name,
                status = status.as_u16(),
                "compressed upstream error body replaced with sanitized response for secret safety"
            );
            return Ok(json_response(
                status,
                r#"{"error":"upstream_error","message":"Upstream returned an error response"}"#,
            ));
        }

        let scrub_limit = rt.config.security.scrub_max_bytes;
        let collected = tokio::time::timeout(
            resp_idle_timeout,
            Limited::new(resp_body, scrub_limit).collect(),
        )
        .await;
        match collected {
            Ok(Ok(col)) => {
                let raw_bytes = col.to_bytes();
                let (scrubbed, did_scrub) =
                    scrub_secret_bytes(&raw_bytes, effective_secret.expose(), inject);
                if did_scrub {
                    rt.metrics.record_scrubbed_response();
                    warn!(
                        caller = %auth_caller.name,
                        service = %route.service_name,
                        status = status.as_u16(),
                        "scrubbed echoed secret from upstream error response"
                    );
                }
                let mut builder = Response::builder().status(status);
                if let Some(hdrs) = builder.headers_mut() {
                    for (k, v) in final_headers {
                        if let Some(name) = k {
                            if name != http::header::CONTENT_LENGTH
                                && name != http::header::TRANSFER_ENCODING
                            {
                                hdrs.append(name, v);
                            }
                        }
                    }
                    hdrs.insert(
                        http::header::CONTENT_LENGTH,
                        HeaderValue::from_str(&scrubbed.len().to_string()).unwrap(),
                    );
                }
                return Ok(builder.body(full_body(scrubbed)).unwrap());
            }
            Err(_) => {
                warn!(
                    service = %route.service_name,
                    status = status.as_u16(),
                    "upstream error body timed out"
                );
                return Err(ProxyError::UpstreamTimeout);
            }
            Ok(Err(_)) => {
                // Error response exceeded scrub_max_bytes: return safe generic upstream error
                // instead of risking leaking an echoed secret in an oversized error body.
                error!(
                    service = %route.service_name,
                    status = status.as_u16(),
                    "upstream error body exceeded scrub_max_bytes; returning sanitized error"
                );
                return Ok(json_response(
                    status,
                    r#"{"error":"upstream_error","message":"Upstream returned an error response"}"#,
                ));
            }
        }
    }

    // Zero-copy streaming passthrough for 2xx / 3xx with per-frame idle timeout
    // (preserves long-running SSE streams with heartbeat/chunk activity, aborts stalled upstreams).
    let mut builder = Response::builder().status(status);
    if let Some(hdrs) = builder.headers_mut() {
        for (k, v) in final_headers {
            if let Some(name) = k {
                hdrs.append(name, v);
            }
        }
    }
    let timed_body: ProxyBody = IdleTimeoutBody::new(resp_body, resp_idle_timeout).boxed();
    let body = match (meter, admission.take()) {
        (Some(m), Some(admission)) => {
            let scan = !resp_parts
                .headers
                .contains_key(http::header::CONTENT_ENCODING);
            let sse = resp_parts
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim_start().starts_with("text/event-stream"));
            MeteredBody::new(
                timed_body,
                Arc::clone(m),
                MeteredInfo {
                    caller: auth_caller.name.clone(),
                    service: route.service_name.clone(),
                    path: route.upstream_path.clone(),
                    status: status.as_u16(),
                    scan,
                    sse,
                    request_bytes,
                },
                admission,
            )
            .boxed()
        }
        _ => timed_body,
    };
    Ok(builder.body(body).unwrap())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_upstream(
    rt: &RuntimeState,
    method: &Method,
    incoming_headers: &HeaderMap,
    upstream_base: &str,
    upstream_path: &str,
    incoming_query: Option<&str>,
    static_headers: &std::collections::BTreeMap<String, String>,
    inject: &InjectConfig,
    secret: &SecretValue,
    body: Bytes,
    timeout: Duration,
) -> Result<Response<Incoming>, ProxyError> {
    let target_url =
        build_upstream_url(upstream_base, upstream_path, incoming_query, inject, secret)?;
    if target_url.host_str().is_none() {
        return Err(ProxyError::UpstreamError(
            "upstream URL missing host".to_string(),
        ));
    }

    let uri: Uri = target_url
        .as_str()
        .parse()
        .map_err(|e| ProxyError::UpstreamError(format!("invalid target URI: {e}")))?;

    let mut req_builder = Request::builder().method(method.clone()).uri(uri);
    let headers = req_builder
        .headers_mut()
        .ok_or_else(|| ProxyError::UpstreamError("failed to access request headers".to_string()))?;

    // Copy safe headers (strip hop-by-hop, incoming virtual creds, inbound Host, cookies).
    // Do NOT manually insert `Host`: Hyper derives HTTP/1.1 `Host` and HTTP/2 `:authority`
    // solely from the configured upstream URI, avoiding HTTP/2 PROTOCOL_ERROR on strict
    // servers such as Google Front End (generativelanguage.googleapis.com).
    copy_sanitized_request_headers(incoming_headers, headers, &rt.config.security);

    // Apply static service headers first (so secret injection can never be overridden by static headers).
    // Defense-in-depth: never allow static_headers to reintroduce `Host`.
    for (k, v) in static_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            if name != http::header::HOST {
                headers.insert(name, val);
            }
        }
    }

    // Inject the real secret
    inject_secret_header(headers, inject, secret)?;

    let out_req = req_builder
        .body(Full::new(body))
        .map_err(|e| ProxyError::UpstreamError(format!("failed to build upstream request: {e}")))?;

    let resp = tokio::time::timeout(timeout, rt.http_client.request(out_req))
        .await
        .map_err(|_| ProxyError::UpstreamTimeout)?
        .map_err(|e| ProxyError::UpstreamError(e.to_string()))?;

    Ok(resp)
}

fn build_upstream_url(
    upstream_base: &str,
    upstream_path: &str,
    incoming_query: Option<&str>,
    inject: &InjectConfig,
    secret: &SecretValue,
) -> Result<Url, ProxyError> {
    let mut url = Url::parse(upstream_base)
        .map_err(|e| ProxyError::UpstreamError(format!("invalid upstream base URL: {e}")))?;

    // Combine any base path on the upstream with the normalized request path
    let base_path = url.path().trim_end_matches('/');
    let combined_path = if base_path.is_empty() {
        upstream_path.to_string()
    } else if upstream_path == "/" {
        base_path.to_string()
    } else {
        format!("{base_path}{upstream_path}")
    };
    url.set_path(&combined_path);

    // Combine incoming query params with optional injected query secret.
    // Strip any caller-supplied param colliding with `InjectConfig::Query { param }` to prevent smuggling.
    match inject {
        InjectConfig::Query { param } => {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            if let Some(q) = incoming_query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k != param.as_str() {
                        ser.append_pair(&k, &v);
                    }
                }
            }
            ser.append_pair(param, secret.expose());
            let final_q = ser.finish();
            url.set_query(Some(&final_q));
        }
        _ => {
            if let Some(q) = incoming_query {
                if !q.is_empty() {
                    url.set_query(Some(q));
                }
            }
        }
    }

    Ok(url)
}

fn inject_secret_header(
    headers: &mut HeaderMap,
    inject: &InjectConfig,
    secret: &SecretValue,
) -> Result<(), ProxyError> {
    match inject {
        InjectConfig::Bearer => {
            let val =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_| {
                    ProxyError::SecretError("secret contains invalid HTTP header bytes".to_string())
                })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
        InjectConfig::Header { name, prefix } => {
            let hdr_name = HeaderName::from_bytes(name.trim().as_bytes())
                .map_err(|_| ProxyError::SecretError(format!("invalid header name '{name}'")))?;
            if hdr_name == http::header::HOST {
                return Err(ProxyError::SecretError(
                    "inject header name must not be 'Host'".to_string(),
                ));
            }
            let val =
                HeaderValue::from_str(&format!("{prefix}{}", secret.expose())).map_err(|_| {
                    ProxyError::SecretError("secret contains invalid HTTP header bytes".to_string())
                })?;
            headers.insert(hdr_name, val);
        }
        InjectConfig::Basic { username } => {
            let raw = match username {
                Some(u) => format!("{u}:{}", secret.expose()),
                None => secret.expose().to_string(),
            };
            let encoded = STANDARD.encode(raw.as_bytes());
            let val = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|_| {
                ProxyError::SecretError("failed to encode basic auth header".to_string())
            })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
        InjectConfig::Query { .. } => {
            // Already injected into URL query string
        }
        InjectConfig::MatchCaller { .. } => {
            // Resolved per request by `resolve_inject` before reaching here.
            return Err(ProxyError::SecretError(
                "match_caller injection was not resolved".to_string(),
            ));
        }
        InjectConfig::Oauth2ClientCredentials { .. } => {
            let val =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_| {
                    ProxyError::SecretError(
                        "oauth2 access token contains invalid HTTP header bytes".to_string(),
                    )
                })?;
            headers.insert(http::header::AUTHORIZATION, val);
        }
    }
    Ok(())
}

/// Turn `match_caller` into the concrete injection for this request: the same credential
/// header (and scheme) the caller's virtual key arrived in, else the fallback (default Bearer).
fn resolve_inject<'a>(
    inject: &'a InjectConfig,
    caller: &AuthenticatedCaller,
) -> std::borrow::Cow<'a, InjectConfig> {
    use std::borrow::Cow;
    let InjectConfig::MatchCaller { fallback } = inject else {
        return Cow::Borrowed(inject);
    };
    match &caller.key_source {
        Some(src) if src.header == "authorization" && src.prefix == "Bearer " => {
            Cow::Owned(InjectConfig::Bearer)
        }
        // Basic credentials: the same user name with the real key as the password.
        Some(src) if src.header == "authorization" && src.prefix == "Basic " => {
            Cow::Owned(InjectConfig::Basic {
                username: Some(src.username.clone().unwrap_or_default()),
            })
        }
        Some(src) => Cow::Owned(InjectConfig::Header {
            name: src.header.clone(),
            prefix: src.prefix.clone(),
        }),
        None => match fallback.as_deref() {
            Some(f) => Cow::Borrowed(f),
            None => Cow::Owned(InjectConfig::Bearer),
        },
    }
}

async fn resolve_effective_secret(
    rt: &RuntimeState,
    inject: &InjectConfig,
    raw_secret: &SecretValue,
) -> Result<SecretValue, ProxyError> {
    match inject {
        InjectConfig::Oauth2ClientCredentials {
            token_url,
            client_id,
            scope,
            auth_method,
            extra_params,
        } => rt
            .oauth2
            .get_access_token(
                token_url,
                client_id,
                raw_secret,
                scope.as_deref(),
                *auth_method,
                extra_params,
            )
            .await
            .map_err(|e| ProxyError::SecretError(e.to_string())),
        _ => Ok(raw_secret.clone()),
    }
}

fn copy_sanitized_request_headers(
    incoming: &HeaderMap,
    outgoing: &mut HeaderMap,
    security: &crate::config::SecurityConfig,
) {
    let mut blocked: HashSet<String> = [
        // Hop-by-hop (RFC 9110)
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        // Authority, forwarding spoofing & framing (recomputed for upstream)
        "host",
        "content-length",
        "forwarded",
        "x-forwarded-host",
        "x-forwarded-server",
        "x-original-url",
        "x-rewrite-url",
        // Caller virtual credentials & routing headers (NEVER leaked upstream)
        "authorization",
        "x-serverless-authorization",
        "x-api-key",
        "x-keyveil-key",
        "private-token",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    blocked.insert(security.service_header.to_ascii_lowercase());
    for h in &security.virtual_key_headers {
        blocked.insert(h.to_ascii_lowercase());
    }
    if security.strip_cookies {
        blocked.insert("cookie".to_string());
    }

    // Also strip any headers explicitly listed in incoming `Connection:`
    for val in incoming.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    blocked.insert(t);
                }
            }
        }
    }

    for (name, val) in incoming {
        if !blocked.contains(name.as_str()) {
            outgoing.append(name.clone(), val.clone());
        }
    }
}

fn strip_response_hop_by_hop(incoming: &HeaderMap) -> HeaderMap {
    let mut blocked: HashSet<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for val in incoming.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    blocked.insert(t);
                }
            }
        }
    }

    let mut out = HeaderMap::new();
    for (name, val) in incoming {
        if !blocked.contains(name.as_str()) {
            out.append(name.clone(), val.clone());
        }
    }
    out
}

/// Scrub echoed secret values from upstream error response headers (e.g. WWW-Authenticate).
fn scrub_response_headers(
    headers: &HeaderMap,
    secret: &str,
    inject: &InjectConfig,
) -> (HeaderMap, bool) {
    let mut out = HeaderMap::new();
    let mut any_scrubbed = false;
    for (name, val) in headers {
        let (scrubbed, changed) = scrub_secret_bytes(val.as_bytes(), secret, inject);
        if changed {
            any_scrubbed = true;
            if let Ok(clean_val) = HeaderValue::from_bytes(&scrubbed) {
                out.append(name.clone(), clean_val);
            }
        } else {
            out.append(name.clone(), val.clone());
        }
    }
    (out, any_scrubbed)
}

/// Scrub raw, URL-encoded, and Basic-encoded forms of the real secret from an error body.
pub fn scrub_secret_bytes(body: &[u8], secret: &str, inject: &InjectConfig) -> (Bytes, bool) {
    if secret.len() < 4 || body.is_empty() {
        return (Bytes::copy_from_slice(body), false);
    }

    let mut needles: Vec<String> = vec![secret.to_string()];

    // URL-encoded form
    let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    if encoded != secret {
        needles.push(encoded);
    }

    // Basic auth base64 form
    if let InjectConfig::Basic { username } = inject {
        let raw = match username {
            Some(u) => format!("{u}:{secret}"),
            None => secret.to_string(),
        };
        needles.push(STANDARD.encode(raw.as_bytes()));
    }

    // UTF-8 fast path (covers almost all HTTP error payloads: JSON, HTML, text)
    if let Ok(text) = std::str::from_utf8(body) {
        let mut out = text.to_string();
        let mut changed = false;
        for needle in &needles {
            if !needle.is_empty() && out.contains(needle.as_str()) {
                out = out.replace(needle.as_str(), "[REDACTED]");
                changed = true;
            }
        }
        if changed {
            return (Bytes::from(out), true);
        }
        return (Bytes::copy_from_slice(body), false);
    }

    // Non-UTF-8 binary fallback: check raw byte match
    let mut data = body.to_vec();
    let mut changed = false;
    for needle in &needles {
        let nb = needle.as_bytes();
        if nb.is_empty() {
            continue;
        }
        while let Some(pos) = data.windows(nb.len()).position(|w| w == nb) {
            data.splice(pos..pos + nb.len(), b"[REDACTED]".iter().copied());
            changed = true;
        }
    }
    (Bytes::from(data), changed)
}

fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn json_response(status: StatusCode, json: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from(json.to_string())))
        .unwrap()
}

fn json_error_response(
    err: &ProxyError,
    status: StatusCode,
    code: &str,
    message: &str,
) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": code,
        "message": message,
    })
    .to_string();

    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store");

    if let ProxyError::RateLimited { retry_after_secs } = err {
        builder = builder.header("retry-after", retry_after_secs.to_string());
    }

    builder.body(full_body(Bytes::from(payload))).unwrap()
}

fn html_response(status: StatusCode, html: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header(
            "content-security-policy",
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        .body(full_body(Bytes::from(html.to_string())))
        .unwrap()
}

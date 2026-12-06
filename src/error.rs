use http::StatusCode;
use thiserror::Error;

/// Top-level errors for configuration, startup, and secret operations.
#[derive(Debug, Error)]
pub enum KeyveilError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("secret provider error: {0}")]
    SecretProvider(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("server error: {0}")]
    Server(String),
}

/// Request-scoped proxy errors mapped safely to HTTP responses without leaking internals.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized")]
    Unauthorized(&'static str),

    #[error("forbidden")]
    Forbidden(&'static str),

    #[error("service not found")]
    ServiceNotFound(&'static str),

    #[error("payload too large")]
    PayloadTooLarge,

    #[error("request body read timed out")]
    RequestBodyTimeout,

    #[error("rate limit exceeded")]
    RateLimited { retry_after_secs: u64 },

    /// Refused by the embedder's [`crate::gate::ClientGate`]: this client may not use the key.
    #[error("client not allowed: {0}")]
    ClientNotAllowed(String),

    /// Refused by the embedder's [`crate::meter::Meter`] (e.g. a usage budget is spent).
    #[error("usage budget exceeded: {0}")]
    BudgetExceeded(String),

    #[error("secret resolution failed: {0}")]
    SecretError(String),

    #[error("upstream error: {0}")]
    UpstreamError(String),

    #[error("upstream redirect rejected")]
    UpstreamRedirectRejected,

    #[error("upstream timeout")]
    UpstreamTimeout,
}

impl ProxyError {
    /// Returns the HTTP status code and a safe, non-oracle client message.
    /// Detailed failure causes are logged server-side only.
    pub fn client_response(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            ProxyError::BadRequest(_) => (
                StatusCode::BAD_REQUEST,
                "bad_request",
                "Invalid request path or headers",
            ),
            ProxyError::Unauthorized(_) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Missing or invalid credentials",
            ),
            ProxyError::Forbidden(_) => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "Caller is not permitted to perform this request",
            ),
            ProxyError::ServiceNotFound(_) => (
                StatusCode::NOT_FOUND,
                "service_not_found",
                "Target service could not be resolved",
            ),
            ProxyError::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds maximum allowed size",
            ),
            ProxyError::RequestBodyTimeout => (
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
                "Timed out while reading request body",
            ),
            ProxyError::RateLimited { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Rate limit exceeded",
            ),
            ProxyError::ClientNotAllowed(_) => (
                StatusCode::FORBIDDEN,
                "client_not_allowed",
                "This program is not allowed to use this key",
            ),
            ProxyError::BudgetExceeded(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "budget_exceeded",
                "Usage limit reached",
            ),
            ProxyError::SecretError(_) => (
                StatusCode::BAD_GATEWAY,
                "upstream_auth_unavailable",
                "Unable to authenticate request to upstream service",
            ),
            ProxyError::UpstreamError(_) => (
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                "Upstream service request failed",
            ),
            ProxyError::UpstreamRedirectRejected => (
                StatusCode::BAD_GATEWAY,
                "upstream_redirect_rejected",
                "Upstream returned a redirect response which is blocked by policy",
            ),
            ProxyError::UpstreamTimeout => (
                StatusCode::GATEWAY_TIMEOUT,
                "gateway_timeout",
                "Upstream service timed out",
            ),
        }
    }

    /// Short machine-readable reason for server-side audit logs (never sent to client).
    pub fn audit_reason(&self) -> String {
        match self {
            ProxyError::BadRequest(r) => format!("bad_request:{r}"),
            ProxyError::Unauthorized(r) => format!("unauthorized:{r}"),
            ProxyError::Forbidden(r) => format!("forbidden:{r}"),
            ProxyError::ServiceNotFound(r) => format!("not_found:{r}"),
            ProxyError::PayloadTooLarge => "payload_too_large".to_string(),
            ProxyError::RequestBodyTimeout => "request_body_timeout".to_string(),
            ProxyError::RateLimited { .. } => "rate_limited".to_string(),
            ProxyError::ClientNotAllowed(r) => format!("client_not_allowed:{r}"),
            ProxyError::BudgetExceeded(r) => format!("budget_exceeded:{r}"),
            ProxyError::SecretError(r) => format!("secret_error:{r}"),
            ProxyError::UpstreamError(r) => format!("upstream_error:{r}"),
            ProxyError::UpstreamRedirectRejected => "upstream_redirect_rejected".to_string(),
            ProxyError::UpstreamTimeout => "upstream_timeout".to_string(),
        }
    }
}

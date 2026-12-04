use serde::Serialize;
use url::Url;

use crate::config::{Config, InjectConfig};
use crate::metrics::MetricsSnapshot;

/// Embedded self-contained Home Page HTML (zero external files required at runtime).
pub const HOME_HTML: &str = include_str!("ui/index.html");

#[derive(Serialize)]
pub struct PublicInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub status: &'static str,
    pub security: PublicSecuritySummary,
    pub metrics: MetricsSnapshot,
    pub services: Vec<PublicServiceInfo>,
    pub callers: Vec<PublicCallerInfo>,
}

#[derive(Serialize)]
pub struct PublicSecuritySummary {
    pub scrub_error_responses: bool,
    pub strip_cookies: bool,
    pub secret_cache_ttl_secs: u64,
    pub retry_on_401: bool,
    pub oidc_enabled: bool,
    pub max_request_body_bytes: usize,
}

#[derive(Serialize)]
pub struct PublicServiceInfo {
    pub name: String,
    pub description: Option<String>,
    pub upstream_host: String,
    pub inject_type: &'static str,
    pub secret_provider: &'static str,
    pub path_prefix: Option<String>,
    pub hosts: Vec<String>,
}

#[derive(Serialize)]
pub struct PublicCallerInfo {
    pub name: String,
    pub enabled: bool,
    pub auth_modes: Vec<&'static str>,
    pub bound_services: Vec<String>,
    pub pure_magic_routing: bool,
    pub has_rate_limit: bool,
    pub has_expiry: bool,
}

/// Build strictly non-sensitive topology metadata for `/_keyveil/info`.
/// Secret values, secret URIs, virtual key hashes, and GCP SA emails are NEVER included.
pub fn build_public_info(config: &Config, metrics: MetricsSnapshot) -> PublicInfo {
    let services = config
        .services
        .iter()
        .map(|(name, svc)| {
            let upstream_host = Url::parse(&svc.upstream)
                .ok()
                .and_then(|u| {
                    u.host_str().map(|h| match u.port() {
                        Some(p) => format!("{}://{h}:{p}", u.scheme()),
                        None => format!("{}://{h}", u.scheme()),
                    })
                })
                .unwrap_or_else(|| "configured".to_string());

            let inject_type = match svc.inject {
                InjectConfig::Bearer => "bearer",
                InjectConfig::MatchCaller { .. } => "match_caller",
                InjectConfig::Header { .. } => "header",
                InjectConfig::Basic { .. } => "basic",
                InjectConfig::Query { .. } => "query",
                InjectConfig::Oauth2ClientCredentials { .. } => "oauth2_client_credentials",
            };

            let secret_provider = svc
                .secret
                .as_deref()
                .and_then(|u| u.split_once("://").map(|(s, _)| s))
                .map(|s| match s {
                    "gcp" => "gcp_secret_manager",
                    "pg" => "postgres_encrypted",
                    "env" => "env",
                    "file" => "file",
                    "static" => "static",
                    _ => "custom",
                })
                .unwrap_or("per_caller");

            PublicServiceInfo {
                name: name.clone(),
                description: svc.description.clone(),
                upstream_host,
                inject_type,
                secret_provider,
                path_prefix: svc.path_prefix.clone(),
                hosts: svc.hosts.clone(),
            }
        })
        .collect();

    let callers = config
        .callers
        .iter()
        .map(|c| {
            let mut auth_modes = Vec::new();
            if c.virtual_key_hash.is_some() {
                auth_modes.push("virtual_key");
            }
            if c.gcp_service_account.is_some() {
                auth_modes.push("gcp_oidc");
            }
            PublicCallerInfo {
                name: c.name.clone(),
                enabled: c.enabled,
                auth_modes,
                bound_services: c.services.iter().map(|b| b.service.clone()).collect(),
                pure_magic_routing: c.services.len() == 1,
                has_rate_limit: c.rate_limit.is_some(),
                has_expiry: c.expires_at.is_some(),
            }
        })
        .collect();

    PublicInfo {
        name: "Keyveil",
        version: env!("CARGO_PKG_VERSION"),
        status: "healthy",
        security: PublicSecuritySummary {
            scrub_error_responses: config.security.scrub_error_responses,
            strip_cookies: config.security.strip_cookies,
            secret_cache_ttl_secs: config.secrets.cache_ttl_secs,
            retry_on_401: config.secrets.retry_on_401,
            oidc_enabled: config.oidc.audience.is_some(),
            max_request_body_bytes: config.security.max_request_body_bytes,
        },
        metrics,
        services,
        callers,
    }
}

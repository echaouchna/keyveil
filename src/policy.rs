use http::{HeaderMap, Method};

use crate::config::{CallerConfig, Config, InjectConfig, ServiceBinding, ServiceConfig};
use crate::error::ProxyError;

/// Result of resolving a request against caller permissions, routing rules, and security policies.
pub struct ResolvedRoute<'a> {
    pub service_name: String,
    pub service: &'a ServiceConfig,
    pub binding: &'a ServiceBinding,
    pub secret_uri: &'a str,
    pub inject: &'a InjectConfig,
    /// Normalized path to append to the upstream base URL (always starts with `/`).
    pub upstream_path: String,
}

/// Hard cap on incoming request path length to prevent memory/CPU DoS.
pub const MAX_PATH_LEN: usize = 4096;

/// Strictly validate and normalize an incoming HTTP path before routing or policy evaluation.
///
/// Rejects:
/// - paths longer than `MAX_PATH_LEN` (4096 bytes)
/// - non-leading-slash paths
/// - null bytes (`\0` / `%00`)
/// - backslashes (`\` / `%5c`)
/// - percent-encoded dot segments (`%2e` / `%252e`) or literal `.` / `..` segments
/// - ASCII control characters
pub fn sanitize_and_normalize_path(raw_path: &str) -> Result<String, ProxyError> {
    if raw_path.len() > MAX_PATH_LEN {
        return Err(ProxyError::BadRequest(
            "path exceeds maximum allowed length".to_string(),
        ));
    }
    if !raw_path.starts_with('/') {
        return Err(ProxyError::BadRequest(
            "path must start with '/'".to_string(),
        ));
    }

    // Reject control chars, backslashes, and dangerous percent-encodings in raw input
    let lower = raw_path.to_ascii_lowercase();
    if raw_path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return Err(ProxyError::BadRequest(
            "path contains control characters or backslash".to_string(),
        ));
    }
    if lower.contains("%00")
        || lower.contains("%5c")
        || lower.contains("%2f")
        || lower.contains("%2e")
        || lower.contains("%252e")
        || lower.contains("%252f")
    {
        return Err(ProxyError::BadRequest(
            "path contains disallowed percent-encoded traversal sequence".to_string(),
        ));
    }

    // Collapse repeated slashes and reject `.` or `..` segments
    let trailing_slash = raw_path.len() > 1 && raw_path.ends_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(ProxyError::BadRequest(
                "path traversal segments ('.' / '..') are rejected".to_string(),
            ));
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Ok("/".to_string());
    }

    let mut out = String::with_capacity(raw_path.len());
    for seg in segments {
        out.push('/');
        out.push_str(&decode_unreserved(seg));
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

/// Decode `%XX` escapes of letters, digits and `-` `.` `_` `~`, which mean the same as the
/// character itself (RFC 3986, 6.2.2.2): so `/v1/fine_%74uning` is matched, and sent, as
/// `/v1/fine_tuning`. Other escapes stay as they are.
fn decode_unreserved(seg: &str) -> std::borrow::Cow<'_, str> {
    if !seg.contains('%') {
        return seg.into();
    }
    let b = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
            if let Some(c) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                    out.push(c as char);
                    i += 3;
                    continue;
                }
            }
        }
        // `seg` is a str and '%' is ASCII, so this is a char boundary.
        let ch = seg[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out.into()
}

/// Resolve which upstream service, secret, injection mode, and upstream path apply to this request.
pub fn resolve_route<'a>(
    config: &'a Config,
    caller: &'a CallerConfig,
    method: &Method,
    headers: &HeaderMap,
    normalized_path: &str,
) -> Result<ResolvedRoute<'a>, ProxyError> {
    resolve_route_audited(
        config,
        caller,
        method,
        headers,
        normalized_path,
        &mut |_, _| {},
    )
}

/// Like [`resolve_route`], but reports the configured service and upstream path to `on_service`
/// as soon as they are known, so a later policy rejection can still be audited with them.
/// `on_service` is only called for a service that exists in `config`.
pub fn resolve_route_audited<'a>(
    config: &'a Config,
    caller: &'a CallerConfig,
    method: &Method,
    headers: &HeaderMap,
    normalized_path: &str,
    on_service: &mut dyn FnMut(&str, &str),
) -> Result<ResolvedRoute<'a>, ProxyError> {
    let (service_name, upstream_path) =
        identify_service_and_path(config, caller, headers, normalized_path)?;

    let service = config
        .services
        .get(&service_name)
        .ok_or(ProxyError::ServiceNotFound("unknown_service"))?;
    on_service(&service_name, &upstream_path);

    // Caller must be explicitly bound to the resolved service
    let binding = caller
        .services
        .iter()
        .find(|b| b.service == service_name)
        .ok_or(ProxyError::Forbidden("service_not_bound_to_caller"))?;

    // Enforce method and path policies on the normalized upstream path
    enforce_policy(binding, method, &upstream_path)?;

    let secret_uri = binding
        .secret
        .as_deref()
        .or(service.secret.as_deref())
        .ok_or_else(|| ProxyError::SecretError("no secret configured for route".to_string()))?;

    let inject = binding.inject.as_ref().unwrap_or(&service.inject);

    Ok(ResolvedRoute {
        service_name,
        service,
        binding,
        secret_uri,
        inject,
        upstream_path,
    })
}

fn identify_service_and_path(
    config: &Config,
    caller: &CallerConfig,
    headers: &HeaderMap,
    normalized_path: &str,
) -> Result<(String, String), ProxyError> {
    // 1. Explicit service header (e.g. X-Keyveil-Service: gitlab)
    let svc_header = config.security.service_header.to_ascii_lowercase();
    if let Some(val) = headers
        .get(svc_header.as_str())
        .and_then(|v| v.to_str().ok())
    {
        let name = val.trim();
        if !name.is_empty() {
            let upstream_path = strip_matching_prefix(config, name, normalized_path);
            return Ok((name.to_string(), upstream_path));
        }
    }

    // 2. Host-based routing (strip optional :port)
    if let Some(host_val) = headers.get("host").and_then(|v| v.to_str().ok()) {
        let host = host_val
            .split(':')
            .next()
            .unwrap_or(host_val)
            .trim()
            .to_ascii_lowercase();
        if !host.is_empty() {
            for (name, svc) in &config.services {
                if svc.hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    return Ok((name.clone(), normalized_path.to_string()));
                }
            }
        }
    }

    // 3. Explicit configured path_prefix match (longest prefix wins)
    let mut best_prefix_match: Option<(&str, &ServiceConfig, &str)> = None;
    for (name, svc) in &config.services {
        if let Some(ref prefix) = svc.path_prefix {
            let clean = prefix.trim_end_matches('/');
            if normalized_path == clean || normalized_path.starts_with(&format!("{clean}/")) {
                let is_longer = best_prefix_match
                    .map(|(_, _, p)| clean.len() > p.len())
                    .unwrap_or(true);
                if is_longer {
                    best_prefix_match = Some((name.as_str(), svc, clean));
                }
            }
        }
    }
    if let Some((name, svc, prefix)) = best_prefix_match {
        let rest = if svc.strip_prefix {
            let stripped = &normalized_path[prefix.len()..];
            if stripped.is_empty() {
                "/".to_string()
            } else {
                stripped.to_string()
            }
        } else {
            normalized_path.to_string()
        };
        return Ok((name.to_string(), rest));
    }

    // 4. Built-in /s/<service>/... path routing
    if config.security.enable_path_routing {
        if let Some(after_s) = normalized_path.strip_prefix("/s/") {
            let (svc_seg, rest) = match after_s.split_once('/') {
                Some((s, r)) => (s, format!("/{r}")),
                None => (after_s, "/".to_string()),
            };
            if !svc_seg.is_empty() && config.services.contains_key(svc_seg) {
                return Ok((svc_seg.to_string(), rest));
            }
        }
    }

    // 5. Pure Magic: caller bound to exactly one service -> route transparently!
    if caller.services.len() == 1 {
        let name = caller.services[0].service.clone();
        return Ok((name, normalized_path.to_string()));
    }

    // 6. Caller's configured default_service fallback
    if let Some(ref def) = caller.default_service {
        return Ok((def.clone(), normalized_path.to_string()));
    }

    Err(ProxyError::ServiceNotFound("ambiguous_or_unknown_service"))
}

fn strip_matching_prefix(config: &Config, service_name: &str, normalized_path: &str) -> String {
    if let Some(svc) = config.services.get(service_name) {
        if svc.strip_prefix {
            if let Some(ref prefix) = svc.path_prefix {
                let clean = prefix.trim_end_matches('/');
                if normalized_path == clean {
                    return "/".to_string();
                }
                if let Some(rest) = normalized_path.strip_prefix(&format!("{clean}/")) {
                    return format!("/{rest}");
                }
            }
        }
    }
    normalized_path.to_string()
}

fn enforce_policy(binding: &ServiceBinding, method: &Method, path: &str) -> Result<(), ProxyError> {
    // git fetches with a POST that only reads; see `ServiceBinding::allow_git_fetch`.
    let git_fetch =
        binding.allow_git_fetch && method == Method::POST && path.ends_with("/git-upload-pack");

    // Method allowlist
    if !binding.allow_methods.is_empty() && !git_fetch {
        let req_m = method.as_str();
        let allowed = binding
            .allow_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(req_m));
        if !allowed {
            return Err(ProxyError::Forbidden("method_not_allowed"));
        }
    }

    // Deny paths ALWAYS evaluated first
    for pattern in &binding.deny_paths {
        if path_glob_match(pattern, path) {
            return Err(ProxyError::Forbidden("path_explicitly_denied"));
        }
    }

    // Allow paths (when non-empty, at least one must match)
    if !binding.allow_paths.is_empty() {
        let allowed = binding.allow_paths.iter().any(|p| path_glob_match(p, path));
        if !allowed {
            return Err(ProxyError::Forbidden("path_not_allowed"));
        }
    }

    Ok(())
}

/// Path-aware glob matcher (iterative O(text.len()) memory, zero recursion):
/// - `**` matches zero or more characters including `/`
/// - `*` matches zero or more characters EXCEPT `/`
/// - `?` matches any single character EXCEPT `/`
///
/// `prefix/**` also matches `prefix` itself: a rule for everything under `/user/keys` covers
/// `/user/keys`, the collection, too.
pub fn path_glob_match(pattern: &str, text: &str) -> bool {
    glob_iterative(pattern, text, true)
        || pattern
            .strip_suffix("/**")
            .is_some_and(|base| !base.is_empty() && glob_iterative(base, text, true))
}

/// Simple glob matcher where `*` matches any sequence of characters (e.g. for emails).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_iterative(pattern, text, false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobTok {
    DoubleStar,
    Star,
    AnyChar,
    Lit(char),
}

fn glob_iterative(pattern: &str, text: &str, path_aware: bool) -> bool {
    // Tokenize pattern and collapse consecutive `**`
    let p_chars: Vec<char> = pattern.chars().collect();
    let mut tokens: Vec<GlobTok> = Vec::with_capacity(p_chars.len());
    let mut i = 0;
    while i < p_chars.len() {
        if path_aware && p_chars[i] == '*' && i + 1 < p_chars.len() && p_chars[i + 1] == '*' {
            if tokens.last() != Some(&GlobTok::DoubleStar) {
                tokens.push(GlobTok::DoubleStar);
            }
            i += 2;
        } else if p_chars[i] == '*' {
            if tokens.last() != Some(&GlobTok::Star) && tokens.last() != Some(&GlobTok::DoubleStar)
            {
                tokens.push(GlobTok::Star);
            }
            i += 1;
        } else if p_chars[i] == '?' {
            tokens.push(GlobTok::AnyChar);
            i += 1;
        } else {
            tokens.push(GlobTok::Lit(p_chars[i]));
            i += 1;
        }
    }

    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for tok in tokens {
        curr.fill(false);
        match tok {
            GlobTok::DoubleStar => {
                curr[0] = prev[0];
                for j in 1..=n {
                    curr[j] = prev[j] || curr[j - 1];
                }
            }
            GlobTok::Star => {
                curr[0] = prev[0];
                for j in 1..=n {
                    curr[j] = prev[j] || (curr[j - 1] && (!path_aware || t[j - 1] != '/'));
                }
            }
            GlobTok::AnyChar => {
                for j in 1..=n {
                    curr[j] = prev[j - 1] && (!path_aware || t[j - 1] != '/');
                }
            }
            GlobTok::Lit(c) => {
                for j in 1..=n {
                    curr[j] = prev[j - 1] && t[j - 1] == c;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

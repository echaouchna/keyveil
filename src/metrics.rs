use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Lightweight in-memory Prometheus metrics collector (zero external dependencies).
pub struct Metrics {
    started_at: Instant,
    requests_total: AtomicU64,
    auth_failures_total: AtomicU64,
    rate_limited_total: AtomicU64,
    secret_cache_hits: AtomicU64,
    secret_cache_misses: AtomicU64,
    secret_errors: AtomicU64,
    scrubbed_responses_total: AtomicU64,
    /// Keyed by `(service, status_class)` -> count
    by_service_status: Mutex<BTreeMap<(String, String), u64>>,
    /// Keyed by `service` -> (count, latency_ms_sum)
    latency_by_service: Mutex<BTreeMap<String, (u64, u64)>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            secret_cache_hits: AtomicU64::new(0),
            secret_cache_misses: AtomicU64::new(0),
            secret_errors: AtomicU64::new(0),
            scrubbed_responses_total: AtomicU64::new(0),
            by_service_status: Mutex::new(BTreeMap::new()),
            latency_by_service: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn record_proxy_request(&self, service: &str, status: u16, latency_ms: u64) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        let class = format!("{}xx", status / 100);
        if let Ok(mut map) = self.by_service_status.lock() {
            *map.entry((service.to_string(), class)).or_insert(0) += 1;
        }
        if let Ok(mut map) = self.latency_by_service.lock() {
            let entry = map.entry(service.to_string()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += latency_ms;
        }
    }

    pub fn record_auth_failure(&self) {
        self.auth_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_secret_cache_hit(&self) {
        self.secret_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_secret_cache_miss(&self) {
        self.secret_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_secret_error(&self) {
        self.secret_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_scrubbed_response(&self) {
        self.scrubbed_responses_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            uptime_secs: self.uptime_secs(),
            requests_total: self.requests_total.load(Ordering::Relaxed),
            auth_failures_total: self.auth_failures_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            secret_cache_hits: self.secret_cache_hits.load(Ordering::Relaxed),
            secret_cache_misses: self.secret_cache_misses.load(Ordering::Relaxed),
            secret_errors: self.secret_errors.load(Ordering::Relaxed),
            scrubbed_responses_total: self.scrubbed_responses_total.load(Ordering::Relaxed),
        }
    }

    /// Render Prometheus text exposition format (version 0.0.4).
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP keyveil_uptime_seconds Seconds since Keyveil started."
        );
        let _ = writeln!(out, "# TYPE keyveil_uptime_seconds gauge");
        let _ = writeln!(out, "keyveil_uptime_seconds {}", s.uptime_secs);

        let _ = writeln!(out, "# HELP keyveil_requests_total Total proxied requests.");
        let _ = writeln!(out, "# TYPE keyveil_requests_total counter");
        let _ = writeln!(out, "keyveil_requests_total {}", s.requests_total);

        if let Ok(map) = self.by_service_status.lock() {
            if !map.is_empty() {
                let _ = writeln!(
                    out,
                    "# HELP keyveil_service_requests_total Proxied requests by service and status class."
                );
                let _ = writeln!(out, "# TYPE keyveil_service_requests_total counter");
                for ((svc, cls), count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "keyveil_service_requests_total{{service=\"{}\",status_class=\"{}\"}} {}",
                        escape_label(svc),
                        escape_label(cls),
                        count
                    );
                }
            }
        }

        if let Ok(map) = self.latency_by_service.lock() {
            if !map.is_empty() {
                let _ = writeln!(
                    out,
                    "# HELP keyveil_upstream_latency_ms_sum Cumulative upstream latency in milliseconds."
                );
                let _ = writeln!(out, "# TYPE keyveil_upstream_latency_ms_sum counter");
                for (svc, (count, sum_ms)) in map.iter() {
                    let _ = writeln!(
                        out,
                        "keyveil_upstream_latency_ms_sum{{service=\"{}\"}} {}",
                        escape_label(svc),
                        sum_ms
                    );
                    let _ = writeln!(
                        out,
                        "keyveil_upstream_latency_ms_count{{service=\"{}\"}} {}",
                        escape_label(svc),
                        count
                    );
                }
            }
        }

        let _ = writeln!(
            out,
            "# HELP keyveil_auth_failures_total Rejected authentication attempts."
        );
        let _ = writeln!(out, "# TYPE keyveil_auth_failures_total counter");
        let _ = writeln!(out, "keyveil_auth_failures_total {}", s.auth_failures_total);

        let _ = writeln!(
            out,
            "# HELP keyveil_rate_limited_total Requests rejected by rate limiter."
        );
        let _ = writeln!(out, "# TYPE keyveil_rate_limited_total counter");
        let _ = writeln!(out, "keyveil_rate_limited_total {}", s.rate_limited_total);

        let _ = writeln!(
            out,
            "# HELP keyveil_secret_cache_hits_total In-memory secret cache hits."
        );
        let _ = writeln!(out, "# TYPE keyveil_secret_cache_hits_total counter");
        let _ = writeln!(
            out,
            "keyveil_secret_cache_hits_total {}",
            s.secret_cache_hits
        );

        let _ = writeln!(
            out,
            "# HELP keyveil_secret_cache_misses_total Secret fetches from backend providers."
        );
        let _ = writeln!(out, "# TYPE keyveil_secret_cache_misses_total counter");
        let _ = writeln!(
            out,
            "keyveil_secret_cache_misses_total {}",
            s.secret_cache_misses
        );

        let _ = writeln!(
            out,
            "# HELP keyveil_secret_errors_total Secret provider fetch errors."
        );
        let _ = writeln!(out, "# TYPE keyveil_secret_errors_total counter");
        let _ = writeln!(out, "keyveil_secret_errors_total {}", s.secret_errors);

        let _ = writeln!(
            out,
            "# HELP keyveil_scrubbed_responses_total Error responses scrubbed of echoed secrets."
        );
        let _ = writeln!(out, "# TYPE keyveil_scrubbed_responses_total counter");
        let _ = writeln!(
            out,
            "keyveil_scrubbed_responses_total {}",
            s.scrubbed_responses_total
        );

        out
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub requests_total: u64,
    pub auth_failures_total: u64,
    pub rate_limited_total: u64,
    pub secret_cache_hits: u64,
    pub secret_cache_misses: u64,
    pub secret_errors: u64,
    pub scrubbed_responses_total: u64,
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use crate::config::{CallerConfig, RateLimitConfig};

struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(cfg: &RateLimitConfig) -> Self {
        let rpm = cfg.requests_per_minute as f64;
        let capacity = cfg
            .burst
            .map(|b| b as f64)
            .unwrap_or_else(|| (rpm / 6.0).ceil().max(1.0));
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec: rpm / 60.0,
            last_refill: Instant::now(),
        }
    }

    fn try_acquire(&mut self) -> Result<(), u64> {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - self.tokens;
            let retry_after = (needed / self.refill_per_sec).ceil().max(1.0) as u64;
            Err(retry_after)
        }
    }
}

/// Per-caller in-memory token bucket rate limiter (zero external dependencies).
pub struct RateLimiter {
    buckets: HashMap<String, Mutex<Bucket>>,
}

impl RateLimiter {
    pub fn from_callers(callers: &[CallerConfig]) -> Self {
        let mut buckets = HashMap::new();
        for c in callers {
            if let Some(ref rl) = c.rate_limit {
                buckets.insert(c.name.clone(), Mutex::new(Bucket::new(rl)));
            }
        }
        Self { buckets }
    }

    /// Returns `Ok(())` if permitted, or `Err(retry_after_secs)` if rate-limited.
    pub fn check(&self, caller_name: &str) -> Result<(), u64> {
        let Some(mutex) = self.buckets.get(caller_name) else {
            return Ok(());
        };
        let mut bucket = mutex.lock().unwrap_or_else(|e| e.into_inner());
        bucket.try_acquire()
    }
}

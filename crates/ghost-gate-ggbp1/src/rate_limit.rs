//! Per-IP rate limiting for GGBP-1 challenge and verify routes.
//!
//! Belt-and-suspenders defense: Cloudflare rate-limiting rules enforce limits at the edge,
//! but the bridge enforces them locally too so a misconfigured tunnel or direct loopback
//! connection still can't flood the GGBP-1 table.
//!
//! # Design
//!
//! Each IP gets a fixed-width window of `window_seconds`. After `max_per_window` requests in
//! any window, `check_and_record` returns `Err(RateLimitError::TooManyRequests)` for the rest
//! of that window. The window starts at the first request in each period.
//!
//! GC runs on insert: expired entries are pruned when any entry is added, so memory is bounded
//! by the number of distinct IPs that made at least one request within the last window.
//!
//! Thread safety: the caller is responsible for holding a mutex (the GGBP-1 server already
//! holds its `Mutex<ServerState>` for challenge issuance, so this can share that lock).

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RateLimitError {
    #[error("too many requests; try again after the rate-limit window resets")]
    TooManyRequests,
}

/// Per-IP, fixed-window rate limiter.
pub struct IpRateLimiter {
    max_per_window: u32,
    window_seconds: u64,
    counters: HashMap<IpAddr, (u32, u64)>, // (count, window_start_unix)
}

impl IpRateLimiter {
    /// Create a limiter allowing `max_per_window` requests per `window_seconds` per IP.
    pub fn new(max_per_window: u32, window_seconds: u64) -> Self {
        assert!(max_per_window > 0, "max_per_window must be nonzero");
        assert!(window_seconds > 0, "window_seconds must be nonzero");
        Self {
            max_per_window,
            window_seconds,
            counters: HashMap::new(),
        }
    }

    /// Check whether `ip` is within its rate limit and record this request if so.
    /// Returns `Ok(())` when the request is allowed, `Err(TooManyRequests)` when refused.
    pub fn check_and_record(&mut self, ip: IpAddr, now_unix: u64) -> Result<(), RateLimitError> {
        // GC: drop entries whose window has expired so the map stays small.
        self.counters.retain(|_, (_, window_start)| {
            now_unix < window_start.saturating_add(self.window_seconds)
        });

        let entry = self.counters.entry(ip).or_insert((0, now_unix));
        // If the entry's window has expired, reset it.
        if now_unix >= entry.1.saturating_add(self.window_seconds) {
            *entry = (0, now_unix);
        }
        if entry.0 >= self.max_per_window {
            return Err(RateLimitError::TooManyRequests);
        }
        entry.0 += 1;
        Ok(())
    }

    /// Current number of distinct IPs being tracked (live entries only after GC).
    pub fn tracked_ips(&self) -> usize {
        self.counters.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8) -> IpAddr { IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, a)) }

    #[test]
    fn allows_up_to_max_then_refuses() {
        let mut limiter = IpRateLimiter::new(3, 60);
        let now = 1_000_000u64;
        assert!(limiter.check_and_record(ip(1), now).is_ok());
        assert!(limiter.check_and_record(ip(1), now + 1).is_ok());
        assert!(limiter.check_and_record(ip(1), now + 2).is_ok());
        assert_eq!(
            limiter.check_and_record(ip(1), now + 3).unwrap_err(),
            RateLimitError::TooManyRequests
        );
    }

    #[test]
    fn window_reset_allows_new_requests() {
        let mut limiter = IpRateLimiter::new(2, 60);
        let now = 1_000_000u64;
        assert!(limiter.check_and_record(ip(1), now).is_ok());
        assert!(limiter.check_and_record(ip(1), now).is_ok());
        assert!(limiter.check_and_record(ip(1), now).is_err());
        // Window expires: now + 60 starts a new one.
        assert!(limiter.check_and_record(ip(1), now + 60).is_ok());
        assert!(limiter.check_and_record(ip(1), now + 60).is_ok());
        assert!(limiter.check_and_record(ip(1), now + 60).is_err());
    }

    #[test]
    fn distinct_ips_are_independent() {
        let mut limiter = IpRateLimiter::new(1, 60);
        let now = 1_000_000u64;
        assert!(limiter.check_and_record(ip(1), now).is_ok());
        assert!(limiter.check_and_record(ip(1), now).is_err());
        // A different IP is unaffected.
        assert!(limiter.check_and_record(ip(2), now).is_ok());
        assert!(limiter.check_and_record(ip(2), now).is_err());
    }

    #[test]
    fn gc_clears_expired_entries() {
        let mut limiter = IpRateLimiter::new(100, 10);
        let now = 1_000_000u64;
        for i in 0..20u8 {
            limiter.check_and_record(ip(i), now).unwrap();
        }
        assert_eq!(limiter.tracked_ips(), 20);
        // After window expires: a new request GC-prunes them all.
        limiter.check_and_record(ip(0), now + 11).unwrap();
        // Only ip(0) should remain.
        assert_eq!(limiter.tracked_ips(), 1);
    }

    #[test]
    fn many_distinct_ips_at_limit_are_all_refused_independently() {
        // 64 IPs each fill their slot: a 65th request by any of them is refused.
        let mut limiter = IpRateLimiter::new(1, 60);
        let now = 1_000_000u64;
        for i in 0..64u8 {
            assert!(limiter.check_and_record(ip(i), now).is_ok(), "ip {i} should be allowed");
        }
        for i in 0..64u8 {
            assert!(limiter.check_and_record(ip(i), now).is_err(), "ip {i} should be refused");
        }
        // A new IP is still allowed.
        assert!(limiter.check_and_record(ip(100), now).is_ok());
    }

    #[test]
    fn ipv6_addresses_are_tracked_separately_from_ipv4() {
        let mut limiter = IpRateLimiter::new(1, 60);
        let now = 1_000_000u64;
        let v4 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let v6 = IpAddr::V6(std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1));
        assert!(limiter.check_and_record(v4, now).is_ok());
        assert!(limiter.check_and_record(v4, now).is_err());
        assert!(limiter.check_and_record(v6, now).is_ok());
        assert!(limiter.check_and_record(v6, now).is_err());
    }

    #[test]
    fn rate_limiter_state_cannot_affect_other_concurrent_ips() {
        // Hostile IP saturating its limit must not affect a legitimate IP's budget.
        let mut limiter = IpRateLimiter::new(5, 60);
        let now = 1_000_000u64;
        let hostile = ip(255);
        let legitimate = ip(1);
        for _ in 0..5 {
            limiter.check_and_record(hostile, now).unwrap();
        }
        // hostile is now blocked.
        assert!(limiter.check_and_record(hostile, now).is_err());
        // legitimate still has its full budget.
        for _ in 0..5 {
            assert!(limiter.check_and_record(legitimate, now).is_ok());
        }
    }
}

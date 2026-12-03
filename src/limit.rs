//! Per-client token buckets.
//!
//! One [`Limiter`] belongs to one route, because the burst and the rate are
//! route settings. Inside it there is a bucket per client address.
//!
//! Every method takes the current time as an argument. That is not for the
//! tests' benefit alone — it is what lets a request refill its own bucket
//! without a background task having to walk every bucket on a timer.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What a limiter decided about one request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decision {
    pub allowed: bool,

    /// Whole tokens left after this request. This is what goes in
    /// `X-RateLimit-Remaining`, so it is rounded down: claiming a token the
    /// next request cannot spend would be a lie.
    pub remaining: u32,

    /// How long until one token is available. Zero when the request was
    /// allowed.
    pub retry_after: Duration,
}

/// A bucket's state at a point in time.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug)]
pub struct Limiter {
    burst: f64,
    per_second: f64,

    /// How long a bucket may go untouched before it is dropped. A bucket
    /// that has been idle for longer than its own refill time is full, and a
    /// full bucket is indistinguishable from one that was never created — so
    /// dropping it costs the client nothing and bounds the table.
    rotate_after: Duration,

    state: Mutex<State>,

    /// Buckets in the current generation before the table is rotated early.
    max_tracked: usize,

    /// Incremented when the table was rotated early because it had grown past
    /// `max_tracked`. Surfaced in the metrics so that a flood of distinct
    /// addresses is visible rather than silent.
    pub early_rotations: AtomicU64,
}

#[derive(Debug)]
struct State {
    /// Buckets touched since the last rotation.
    current: HashMap<IpAddr, Bucket>,

    /// Buckets from the rotation before. A lookup that finds one here moves
    /// it into `current`, so an active client keeps its state while an
    /// inactive one is dropped a whole map at a time.
    previous: HashMap<IpAddr, Bucket>,

    rotated_at: Instant,
}

impl Limiter {
    /// `burst` tokens, refilling at `per_second`.
    pub fn new(burst: u32, per_second: f64, now: Instant) -> Self {
        Self::with_capacity(burst, per_second, DEFAULT_MAX_TRACKED, now)
    }

    pub fn with_capacity(burst: u32, per_second: f64, max_tracked: usize, now: Instant) -> Self {
        debug_assert!(burst > 0, "a zero burst refuses everything");
        debug_assert!(per_second > 0.0, "a bucket must refill");

        let burst = f64::from(burst);

        // A bucket needs burst / per_second seconds to refill from empty.
        // Anything idle for longer than that is full. The floor keeps a very
        // fast bucket from rotating the table many times a second.
        let refill = Duration::from_secs_f64((burst / per_second).min(3_600.0));
        let rotate_after = refill.max(MIN_ROTATE_AFTER);

        Self {
            burst,
            per_second,
            rotate_after,
            state: Mutex::new(State {
                current: HashMap::new(),
                previous: HashMap::new(),
                rotated_at: now,
            }),
            early_rotations: AtomicU64::new(0),
            max_tracked,
        }
    }

    /// Spends one token for `client`, or refuses.
    pub fn check(&self, client: IpAddr, now: Instant) -> Decision {
        let mut state = self
            .state
            .lock()
            .expect("the limiter lock is never poisoned");

        if now.saturating_duration_since(state.rotated_at) >= self.rotate_after {
            state.rotate(now);
        } else if state.current.len() >= self.max_tracked {
            state.rotate(now);
            self.early_rotations.fetch_add(1, Ordering::Relaxed);
        }

        let mut bucket = match state.current.get(&client) {
            Some(bucket) => *bucket,
            // An active client found in the previous generation keeps its
            // tokens; it is moved rather than recreated.
            None => state.previous.remove(&client).unwrap_or(Bucket {
                tokens: self.burst,
                last: now,
            }),
        };

        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_second).min(self.burst);
        bucket.last = now;

        let decision = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;

            Decision {
                allowed: true,
                // Rounded down: a caller must not be told about a token it
                // cannot spend.
                remaining: bucket.tokens as u32,
                retry_after: Duration::ZERO,
            }
        } else {
            let missing = 1.0 - bucket.tokens;

            Decision {
                allowed: false,
                remaining: 0,
                retry_after: Duration::from_secs_f64(missing / self.per_second),
            }
        };

        state.current.insert(client, bucket);

        decision
    }

    /// How many clients the limiter is currently tracking. For the metrics
    /// endpoint and for the tests.
    pub fn tracked(&self) -> usize {
        let state = self
            .state
            .lock()
            .expect("the limiter lock is never poisoned");

        state.current.len() + state.previous.len()
    }

    pub fn burst(&self) -> u32 {
        self.burst as u32
    }
}

impl State {
    fn rotate(&mut self, now: Instant) {
        self.previous = std::mem::take(&mut self.current);
        self.rotated_at = now;
    }
}

/// Buckets per route before the table is rotated early. At roughly 50 bytes a
/// bucket this is a few megabytes, which is cheaper than the alternative of
/// walking the table to evict.
const DEFAULT_MAX_TRACKED: usize = 100_000;

/// A floor on the rotation interval, so that a bucket refilling in
/// milliseconds does not rotate the table on every request.
const MIN_ROTATE_AFTER: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    #[test]
    fn spends_the_burst_then_refuses() {
        let start = Instant::now();
        let limiter = Limiter::new(3, 1.0, start);

        for expected_remaining in [2, 1, 0] {
            let decision = limiter.check(ip(1), start);

            assert!(decision.allowed);
            assert_eq!(decision.remaining, expected_remaining);
            assert_eq!(decision.retry_after, Duration::ZERO);
        }

        let refused = limiter.check(ip(1), start);

        assert!(!refused.allowed);
        assert_eq!(refused.remaining, 0);
        // One token at one per second.
        assert_eq!(refused.retry_after, Duration::from_secs(1));
    }

    #[test]
    fn refills_at_the_configured_rate() {
        let start = Instant::now();
        let limiter = Limiter::new(2, 10.0, start);

        assert!(limiter.check(ip(1), start).allowed);
        assert!(limiter.check(ip(1), start).allowed);
        assert!(!limiter.check(ip(1), start).allowed);

        // Ten per second, so one token is back after 100ms.
        assert!(
            limiter
                .check(ip(1), start + Duration::from_millis(100))
                .allowed
        );
        assert!(
            !limiter
                .check(ip(1), start + Duration::from_millis(100))
                .allowed
        );
    }

    #[test]
    fn never_refills_past_the_burst() {
        let start = Instant::now();
        let limiter = Limiter::new(5, 100.0, start);

        // An hour of idleness does not buy a sixth token.
        let later = start + Duration::from_secs(3_600);

        for _ in 0..5 {
            assert!(limiter.check(ip(1), later).allowed);
        }

        assert!(!limiter.check(ip(1), later).allowed);
    }

    #[test]
    fn one_client_cannot_spend_another_clients_tokens() {
        let start = Instant::now();
        let limiter = Limiter::new(1, 1.0, start);

        assert!(limiter.check(ip(1), start).allowed);
        assert!(!limiter.check(ip(1), start).allowed);

        // A different address has its own full bucket.
        assert!(limiter.check(ip(2), start).allowed);
    }

    #[test]
    fn retry_after_is_the_wait_for_one_token_not_for_a_full_bucket() {
        let start = Instant::now();
        let limiter = Limiter::new(10, 2.0, start);

        for _ in 0..10 {
            assert!(limiter.check(ip(1), start).allowed);
        }

        // Two per second: half a second for the next token, not five seconds
        // for the ten the client just spent.
        assert_eq!(
            limiter.check(ip(1), start).retry_after,
            Duration::from_millis(500),
        );
    }

    #[test]
    fn a_fractional_rate_is_a_slow_bucket_not_a_broken_one() {
        let start = Instant::now();
        let limiter = Limiter::new(1, 0.5, start);

        assert!(limiter.check(ip(1), start).allowed);

        let refused = limiter.check(ip(1), start);

        assert!(!refused.allowed);
        assert_eq!(refused.retry_after, Duration::from_secs(2));

        assert!(!limiter.check(ip(1), start + Duration::from_secs(1)).allowed);
        assert!(limiter.check(ip(1), start + Duration::from_secs(2)).allowed);
    }

    #[test]
    fn a_client_active_across_a_rotation_keeps_its_empty_bucket() {
        let start = Instant::now();
        let limiter = Limiter::new(1, 1.0, start);

        // One token a second, so the table rotates on the ten-second floor
        // rather than on the refill time.
        assert_eq!(limiter.rotate_after, MIN_ROTATE_AFTER);

        assert!(limiter.check(ip(1), start).allowed);

        // Still inside the first generation, and the bucket has refilled.
        let before = start + Duration::from_millis(9_900);
        assert!(limiter.check(ip(1), before).allowed);

        // This request rotates the table. The client was last seen 100ms
        // ago, which buys a tenth of a token — so if its state survived the
        // rotation it is refused, and if it did not it gets a fresh burst.
        let after = start + Duration::from_millis(10_000);

        assert!(
            !limiter.check(ip(1), after).allowed,
            "the rotation handed an active client a fresh burst",
        );
    }

    #[test]
    fn an_idle_client_is_dropped_after_two_rotations() {
        let start = Instant::now();
        let limiter = Limiter::new(1, 1.0, start);

        assert!(limiter.check(ip(1), start).allowed);
        assert_eq!(limiter.tracked(), 1);

        // The first rotation moves it to the previous generation, the second
        // drops that generation on the floor.
        let one = start + limiter.rotate_after;
        let two = one + limiter.rotate_after;

        limiter.check(ip(9), one);
        limiter.check(ip(9), two);

        assert_eq!(limiter.tracked(), 1, "the idle client was not dropped");
    }

    #[test]
    fn growing_past_the_cap_rotates_early_and_says_so() {
        let start = Instant::now();
        let limiter = Limiter::with_capacity(1, 1.0, 4, start);

        for last in 0..4 {
            limiter.check(ip(last), start);
        }

        assert_eq!(limiter.early_rotations.load(Ordering::Relaxed), 0);

        limiter.check(ip(100), start);

        assert_eq!(limiter.early_rotations.load(Ordering::Relaxed), 1);
        // The four from before are in the previous generation, not lost, and
        // the table cannot grow without bound.
        assert_eq!(limiter.tracked(), 5);
    }

    #[test]
    fn a_clock_that_goes_backwards_does_not_hand_out_tokens() {
        let start = Instant::now() + Duration::from_secs(60);
        let limiter = Limiter::new(1, 1.0, start);

        assert!(limiter.check(ip(1), start).allowed);

        // saturating_duration_since gives zero rather than a negative
        // elapsed, so an earlier reading refills nothing.
        assert!(
            !limiter
                .check(ip(1), start - Duration::from_secs(30))
                .allowed
        );
    }
}

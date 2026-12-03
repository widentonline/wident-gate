//! The upstreams behind a route, and which of them are currently taking
//! traffic.
//!
//! Health is recorded here but not measured here: [`crate::health`] runs the
//! probes and calls [`Pool::record`], and the proxy calls the same method
//! when a request to an upstream fails. Nothing in this module does any I/O,
//! so the state machine can be tested on its own.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use hyper::Uri;

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("upstream {upstream} is not a URI: {origin}")]
    NotAUri {
        upstream: String,
        #[source]
        origin: hyper::http::uri::InvalidUri,
    },

    #[error("upstream {0} has no scheme; write it as http://host:port or https://host:port")]
    NoScheme(String),

    #[error("upstream {upstream} has scheme {scheme}, which is not http or https")]
    UnknownScheme { upstream: String, scheme: String },

    #[error("upstream {0} has no host")]
    NoHost(String),

    #[error("upstream {upstream} carries the path {path}; an upstream is a scheme, a host and a port, and the request's own path is used unchanged")]
    HasPath { upstream: String, path: String },
}

/// One upstream address.
#[derive(Debug)]
pub struct Member {
    /// Scheme and authority only — the request's own path and query are used
    /// as they arrived.
    uri: Uri,

    /// How the member is spelled in a log line.
    origin: String,

    healthy: AtomicBool,
    consecutive_ok: AtomicU32,
    consecutive_fail: AtomicU32,
}

impl Member {
    fn parse(upstream: &str) -> Result<Self, UpstreamError> {
        let uri: Uri = upstream.parse().map_err(|origin| UpstreamError::NotAUri {
            upstream: upstream.to_owned(),
            origin,
        })?;

        let scheme = uri
            .scheme_str()
            .ok_or_else(|| UpstreamError::NoScheme(upstream.to_owned()))?;

        if scheme != "http" && scheme != "https" {
            return Err(UpstreamError::UnknownScheme {
                upstream: upstream.to_owned(),
                scheme: scheme.to_owned(),
            });
        }

        if uri.host().is_none() {
            return Err(UpstreamError::NoHost(upstream.to_owned()));
        }

        // A path here would have to be prepended to every request, which is
        // a rewrite rather than a destination. Refused rather than ignored:
        // ignoring it would send traffic somewhere the file does not say.
        if !matches!(uri.path(), "" | "/") {
            return Err(UpstreamError::HasPath {
                upstream: upstream.to_owned(),
                path: uri.path().to_owned(),
            });
        }

        if uri.query().is_some() {
            return Err(UpstreamError::HasPath {
                upstream: upstream.to_owned(),
                path: format!("?{}", uri.query().unwrap_or_default()),
            });
        }

        Ok(Self {
            origin: format!(
                "{scheme}://{}",
                uri.authority().map(ToString::to_string).unwrap_or_default(),
            ),
            uri,
            // An upstream starts in the pool. Starting outside it would mean
            // a restart serves 503 until the first probe lands.
            healthy: AtomicBool::new(true),
            consecutive_ok: AtomicU32::new(0),
            consecutive_fail: AtomicU32::new(0),
        })
    }

    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }
}

/// The upstreams of one route.
#[derive(Debug)]
pub struct Pool {
    members: Vec<Arc<Member>>,

    /// Where the next round-robin pick starts.
    next: AtomicUsize,

    unhealthy_after: u32,
    healthy_after: u32,

    /// Whether health is tracked at all. Without `[route.health]` every
    /// member stays in the pool and a failed request is reported as a 502
    /// rather than quietly removing an upstream the operator never asked to
    /// have removed.
    tracked: bool,
}

impl Pool {
    pub fn new(
        upstreams: &[&str],
        unhealthy_after: u32,
        healthy_after: u32,
        tracked: bool,
    ) -> Result<Self, UpstreamError> {
        let members = upstreams
            .iter()
            .map(|upstream| Member::parse(upstream).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            members,
            next: AtomicUsize::new(0),
            unhealthy_after,
            healthy_after,
            tracked,
        })
    }

    pub fn members(&self) -> &[Arc<Member>] {
        &self.members
    }

    pub fn tracks_health(&self) -> bool {
        self.tracked
    }

    /// The next healthy member, round-robin. `None` when every member is out
    /// of the pool, which the proxy answers with a 503: sending a request to
    /// an upstream known to be down only adds the timeout to the client's
    /// wait.
    pub fn pick(&self) -> Option<Arc<Member>> {
        if self.members.is_empty() {
            return None;
        }

        let start = self.next.fetch_add(1, Ordering::Relaxed);

        (0..self.members.len())
            .map(|offset| &self.members[(start.wrapping_add(offset)) % self.members.len()])
            .find(|member| member.is_healthy())
            .map(Arc::clone)
    }

    /// Records the outcome of one request or probe against a member.
    ///
    /// A member leaves the pool after `unhealthy_after` consecutive failures
    /// and returns after `healthy_after` consecutive successes. Counting
    /// consecutively rather than in a window is what keeps one slow request
    /// from evicting an upstream that is otherwise answering.
    pub fn record(&self, member: &Member, ok: bool) -> Option<Transition> {
        if !self.tracked {
            return None;
        }

        if ok {
            member.consecutive_fail.store(0, Ordering::Relaxed);
            let streak = member.consecutive_ok.fetch_add(1, Ordering::Relaxed) + 1;

            if !member.is_healthy() && streak >= self.healthy_after {
                member.healthy.store(true, Ordering::Relaxed);
                member.consecutive_ok.store(0, Ordering::Relaxed);

                return Some(Transition::Recovered);
            }

            return None;
        }

        member.consecutive_ok.store(0, Ordering::Relaxed);
        let streak = member.consecutive_fail.fetch_add(1, Ordering::Relaxed) + 1;

        if member.is_healthy() && streak >= self.unhealthy_after {
            member.healthy.store(false, Ordering::Relaxed);
            member.consecutive_fail.store(0, Ordering::Relaxed);

            return Some(Transition::Failed);
        }

        None
    }

    pub fn healthy_count(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.is_healthy())
            .count()
    }
}

/// A member changing state, for the log line that reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Failed,
    Recovered,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(upstreams: &[&str]) -> Pool {
        Pool::new(upstreams, 2, 2, true).expect("the upstreams parse")
    }

    #[test]
    fn parses_an_upstream_into_a_scheme_and_an_authority() {
        let pool = pool(&["http://127.0.0.1:9000"]);
        let member = &pool.members()[0];

        assert_eq!(member.uri().scheme_str(), Some("http"));
        assert_eq!(member.uri().host(), Some("127.0.0.1"));
        assert_eq!(member.uri().port_u16(), Some(9000));
        assert_eq!(member.origin(), "http://127.0.0.1:9000");
    }

    #[test]
    fn refuses_an_upstream_that_is_not_a_destination() {
        for (upstream, expected) in [
            ("127.0.0.1:9000", "no scheme"),
            ("ftp://127.0.0.1:21", "not http or https"),
            ("http://127.0.0.1:9000/api", "carries the path"),
            ("http://127.0.0.1:9000/?a=1", "carries the path"),
        ] {
            let error = Pool::new(&[upstream], 1, 1, true)
                .expect_err(&format!("{upstream} was accepted"))
                .to_string();

            assert!(
                error.contains(expected),
                "{upstream} gave {error}, which does not mention {expected}",
            );
        }
    }

    #[test]
    fn a_trailing_slash_is_a_destination_not_a_path() {
        let pool = pool(&["http://127.0.0.1:9000/"]);

        assert_eq!(pool.members()[0].origin(), "http://127.0.0.1:9000");
    }

    #[test]
    fn hands_out_members_in_turn() {
        let pool = pool(&["http://a:1", "http://b:2", "http://c:3"]);

        let picked: Vec<String> = (0..6)
            .map(|_| {
                pool.pick()
                    .expect("a member is healthy")
                    .origin()
                    .to_owned()
            })
            .collect();

        assert_eq!(
            picked,
            [
                "http://a:1",
                "http://b:2",
                "http://c:3",
                "http://a:1",
                "http://b:2",
                "http://c:3",
            ],
        );
    }

    #[test]
    fn leaves_the_pool_after_the_configured_run_of_failures() {
        let pool = pool(&["http://a:1", "http://b:2"]);
        let a = Arc::clone(&pool.members()[0]);

        assert_eq!(pool.record(&a, false), None, "one failure is not an outage");
        assert!(a.is_healthy());

        assert_eq!(pool.record(&a, false), Some(Transition::Failed));
        assert!(!a.is_healthy());
        assert_eq!(pool.healthy_count(), 1);

        // Every pick now goes to the other member.
        for _ in 0..4 {
            assert_eq!(pool.pick().expect("b is healthy").origin(), "http://b:2");
        }
    }

    #[test]
    fn a_success_in_the_middle_of_a_run_resets_the_count() {
        let pool = pool(&["http://a:1"]);
        let a = Arc::clone(&pool.members()[0]);

        pool.record(&a, false);
        pool.record(&a, true);
        pool.record(&a, false);

        assert!(
            a.is_healthy(),
            "two failures either side of a success evicted the member",
        );
    }

    #[test]
    fn comes_back_after_the_configured_run_of_successes() {
        let pool = pool(&["http://a:1"]);
        let a = Arc::clone(&pool.members()[0]);

        pool.record(&a, false);
        pool.record(&a, false);
        assert!(!a.is_healthy());

        assert_eq!(pool.record(&a, true), None, "one probe is not a recovery");
        assert!(!a.is_healthy());

        assert_eq!(pool.record(&a, true), Some(Transition::Recovered));
        assert!(a.is_healthy());
    }

    #[test]
    fn every_member_down_is_reported_rather_than_guessed_at() {
        let pool = pool(&["http://a:1"]);
        let a = Arc::clone(&pool.members()[0]);

        pool.record(&a, false);
        pool.record(&a, false);

        assert!(pool.pick().is_none());
        assert_eq!(pool.healthy_count(), 0);
    }

    #[test]
    fn without_health_configured_nothing_is_ever_evicted() {
        let pool = Pool::new(&["http://a:1"], 1, 1, false).expect("parses");
        let a = Arc::clone(&pool.members()[0]);

        for _ in 0..10 {
            assert_eq!(pool.record(&a, false), None);
        }

        assert!(
            a.is_healthy(),
            "a route with no [route.health] had an upstream evicted anyway",
        );
        assert!(pool.pick().is_some());
    }
}

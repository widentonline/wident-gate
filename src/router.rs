//! The routing table: which route answers a request.
//!
//! A table is built from a [`Config`] and never changed afterwards. A reload
//! builds a new one and swaps it in, so a request that is already being
//! served finishes against the table it started on.
//!
//! Matching has two rules and no third:
//!
//! 1. A route that names a host beats a route that does not, whatever their
//!    paths.
//! 2. Among equally specific routes, the longest path prefix wins.
//!
//! Declaration order never decides a match — [`Config`] refuses a file with
//! two routes on the same host and path, so there is nothing left for order
//! to break the tie on.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{Config, Route};
use crate::limit::Limiter;
use crate::upstream::{Pool, UpstreamError};

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("route {route}: {origin}")]
    Upstream {
        route: String,
        #[source]
        origin: UpstreamError,
    },
}

/// How an upstream of this route is probed.
#[derive(Debug, Clone)]
pub struct HealthSettings {
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
}

/// One `[[route]]`, ready to serve.
#[derive(Debug)]
pub struct Entry {
    /// `host/path`, as it appears in a log line.
    pub name: String,

    pub host: Option<String>,
    pub path: String,

    pub pool: Arc<Pool>,

    /// `None` when the route has no `[route.rate_limit]`.
    pub limiter: Option<Limiter>,

    /// Whether a request on this route must have arrived over a connection
    /// that presented a client certificate.
    pub requires_mtls: bool,

    pub upstream_timeout: Duration,

    pub health: Option<HealthSettings>,
}

#[derive(Debug)]
pub struct Table {
    /// Sorted most specific first, so the first match is the right one.
    entries: Vec<Arc<Entry>>,
}

impl Table {
    pub fn build(config: &Config, now: Instant) -> Result<Self, BuildError> {
        let mut entries = config
            .routes
            .iter()
            .map(|route| Self::entry(route, now).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;

        entries.sort_by(|left, right| {
            // A named host first, then the longer path. Both are reversed:
            // the comparison puts the more specific route earlier.
            right
                .host
                .is_some()
                .cmp(&left.host.is_some())
                .then_with(|| right.path.len().cmp(&left.path.len()))
        });

        Ok(Self { entries })
    }

    fn entry(route: &Route, now: Instant) -> Result<Entry, BuildError> {
        let health = route.health.as_ref();

        let pool = Pool::new(
            &route.upstream_list(),
            health.map_or(1, |health| health.unhealthy_after),
            health.map_or(1, |health| health.healthy_after),
            health.is_some(),
        )
        .map_err(|origin| BuildError::Upstream {
            route: route.describe(),
            origin,
        })?;

        Ok(Entry {
            name: route.describe(),
            host: route.host.clone(),
            path: route.path.clone(),
            pool: Arc::new(pool),
            limiter: route
                .rate_limit
                .map(|limit| Limiter::new(limit.burst, limit.per_second, now)),
            requires_mtls: route.mtls.is_some(),
            upstream_timeout: Duration::from_secs(route.upstream_timeout_seconds),
            health: health.map(|health| HealthSettings {
                path: health.path.clone(),
                interval: Duration::from_secs(health.interval_seconds),
                timeout: Duration::from_secs(health.timeout_seconds),
            }),
        })
    }

    /// The route for a request, or `None` when nothing matches — which the
    /// proxy answers with a 404 rather than a guess.
    pub fn match_request(&self, host: Option<&str>, path: &str) -> Option<&Arc<Entry>> {
        let host = host.map(normalise_host);

        self.entries.iter().find(|entry| {
            let host_matches = match (&entry.host, &host) {
                (Some(wanted), Some(given)) => wanted == given,
                // A route with a host cannot match a request without one:
                // HTTP/1.1 requires the header, and HTTP/2 the :authority.
                (Some(_), None) => false,
                (None, _) => true,
            };

            host_matches && path_matches(&entry.path, path)
        })
    }

    pub fn entries(&self) -> &[Arc<Entry>] {
        &self.entries
    }
}

/// A `Host` header carries a port and any case; a route is written without
/// one. An IPv6 literal keeps its colons and loses its brackets, so the
/// configuration spells it `host = "::1"`.
fn normalise_host(raw: &str) -> String {
    let trimmed = raw.trim();

    let without_port = match trimmed.strip_prefix('[') {
        // [::1]:8443 — the port is whatever follows the closing bracket.
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        // A bare IPv6 literal has several colons and no port; anything else
        // has at most one colon, which introduces the port.
        None if trimmed.matches(':').count() > 1 => trimmed,
        None => trimmed.split(':').next().unwrap_or(trimmed),
    };

    without_port.to_ascii_lowercase()
}

/// A prefix match on a segment boundary: `/v1` covers `/v1` and `/v1/orders`
/// but not `/v12`. Without the boundary check a route on `/v1` would quietly
/// capture a later `/v10`.
fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }

    if !path.starts_with(prefix) {
        return false;
    }

    matches!(path.as_bytes().get(prefix.len()), None | Some(b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(toml: &str) -> Table {
        let config = Config::parse(toml).expect("the configuration is valid");

        Table::build(&config, Instant::now()).expect("the table builds")
    }

    const THREE_ROUTES: &str = r#"
        [listen]
        addr = "0.0.0.0:8443"

        [[route]]
        host = "api.example.com"
        path = "/v1"
        upstream = "http://127.0.0.1:9001"

        [[route]]
        host = "api.example.com"
        path = "/v1/orders"
        upstream = "http://127.0.0.1:9002"

        [[route]]
        path = "/"
        upstream = "http://127.0.0.1:9003"
    "#;

    fn matched(table: &Table, host: Option<&str>, path: &str) -> String {
        table
            .match_request(host, path)
            .map(|entry| entry.pool.members()[0].origin().to_owned())
            .unwrap_or_else(|| "none".to_owned())
    }

    #[test]
    fn the_longest_path_prefix_wins() {
        let table = table(THREE_ROUTES);
        let host = Some("api.example.com");

        assert_eq!(matched(&table, host, "/v1/users"), "http://127.0.0.1:9001");
        assert_eq!(matched(&table, host, "/v1/orders"), "http://127.0.0.1:9002");
        assert_eq!(
            matched(&table, host, "/v1/orders/42"),
            "http://127.0.0.1:9002",
        );
    }

    #[test]
    fn a_prefix_only_matches_on_a_segment_boundary() {
        let table = table(THREE_ROUTES);
        let host = Some("api.example.com");

        // /v12 is not inside /v1, so it falls through to the catch-all.
        assert_eq!(matched(&table, host, "/v12"), "http://127.0.0.1:9003");
        assert_eq!(matched(&table, host, "/v1x/y"), "http://127.0.0.1:9003");

        // The prefix itself, with and without a trailing slash, is inside it.
        assert_eq!(matched(&table, host, "/v1"), "http://127.0.0.1:9001");
        assert_eq!(matched(&table, host, "/v1/"), "http://127.0.0.1:9001");
    }

    #[test]
    fn a_named_host_beats_a_catch_all_with_a_longer_path() {
        let table = table(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            path = "/"
            upstream = "http://127.0.0.1:9001"

            [[route]]
            path = "/v1/orders/deep"
            upstream = "http://127.0.0.1:9002"
        "#,
        );

        assert_eq!(
            matched(&table, Some("api.example.com"), "/v1/orders/deep"),
            "http://127.0.0.1:9001",
        );

        assert_eq!(
            matched(&table, Some("other.example.com"), "/v1/orders/deep"),
            "http://127.0.0.1:9002",
        );
    }

    #[test]
    fn the_host_header_is_matched_without_its_port_or_its_case() {
        let table = table(THREE_ROUTES);

        for host in [
            "api.example.com",
            "API.Example.com",
            "api.example.com:8443",
            " api.example.com ",
        ] {
            assert_eq!(
                matched(&table, Some(host), "/v1/users"),
                "http://127.0.0.1:9001",
                "{host} did not match",
            );
        }
    }

    #[test]
    fn an_ipv6_host_keeps_its_colons_and_loses_its_brackets() {
        let table = table(
            r#"
            [listen]
            addr = "[::]:8443"

            [[route]]
            host = "::1"
            upstream = "http://127.0.0.1:9001"
        "#,
        );

        assert_eq!(
            matched(&table, Some("[::1]:8443"), "/"),
            "http://127.0.0.1:9001"
        );
        assert_eq!(matched(&table, Some("::1"), "/"), "http://127.0.0.1:9001");
    }

    #[test]
    fn a_request_with_no_host_only_reaches_a_route_that_names_none() {
        let table = table(THREE_ROUTES);

        assert_eq!(matched(&table, None, "/v1/users"), "http://127.0.0.1:9003");
    }

    #[test]
    fn nothing_matching_is_reported_rather_than_sent_somewhere() {
        let table = table(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            path = "/v1"
            upstream = "http://127.0.0.1:9001"
        "#,
        );

        assert!(table
            .match_request(Some("api.example.com"), "/v2")
            .is_none());
        assert!(table
            .match_request(Some("other.example.com"), "/v1")
            .is_none());
        assert!(table.match_request(None, "/v1").is_none());
    }

    #[test]
    fn a_route_carries_its_own_limiter_and_its_own_timeout() {
        let table = table(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "a.example.com"
            upstream = "http://127.0.0.1:9001"
            upstream_timeout_seconds = 3

              [route.rate_limit]
              burst = 7
              per_second = 2

            [[route]]
            host = "b.example.com"
            upstream = "http://127.0.0.1:9002"
        "#,
        );

        let limited = table
            .match_request(Some("a.example.com"), "/")
            .expect("matches");
        let open = table
            .match_request(Some("b.example.com"), "/")
            .expect("matches");

        assert_eq!(limited.limiter.as_ref().map(Limiter::burst), Some(7));
        assert_eq!(limited.upstream_timeout, Duration::from_secs(3));

        assert!(open.limiter.is_none());
        assert_eq!(open.upstream_timeout, Duration::from_secs(30));
    }

    #[test]
    fn a_bad_upstream_fails_the_build_and_names_the_route() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            path = "/v1"
            upstream = "127.0.0.1:9000"
        "#,
        )
        .expect("the configuration parses");

        let error = Table::build(&config, Instant::now())
            .expect_err("an upstream without a scheme was accepted")
            .to_string();

        assert!(error.contains("api.example.com/v1"), "{error}");
        assert!(error.contains("no scheme"), "{error}");
    }
}

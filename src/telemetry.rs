//! The access log and the counters behind the admin endpoint.
//!
//! The access log is written by this module rather than through `tracing`,
//! because its shape is part of the interface: something downstream parses
//! it. Diagnostics go through `tracing` to stderr, so the two never
//! interleave on one stream.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

/// One line of the access log.
#[derive(Debug, Default)]
pub struct Access<'a> {
    pub remote_ip: String,
    pub method: &'a str,
    pub path: &'a str,
    pub host: Option<&'a str>,
    pub status: u16,
    pub duration: Duration,

    /// The route that matched, or `None` when nothing did.
    pub route: Option<&'a str>,

    /// The upstream the request was sent to, if it got that far.
    pub upstream: Option<&'a str>,

    /// Why the gateway answered instead of the upstream: `rate_limited`,
    /// `no_route`, `mtls_required`, `no_healthy_upstream`, `upstream_error`,
    /// `upstream_timeout`, `upgrade_unsupported`.
    pub refused: Option<&'static str>,

    /// The subject of the client certificate, on a route that asks for one.
    pub client_subject: Option<&'a str>,
}

impl Access<'_> {
    /// Writes the line, flushing it: a log read by something else is no use
    /// sitting in a buffer.
    pub fn write(&self) {
        let mut line = json!({
            "ts": now_rfc3339(),
            "remote_ip": self.remote_ip,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "duration_ms": duration_ms(self.duration),
        });

        let map = line
            .as_object_mut()
            .expect("the line was built as an object");

        for (key, value) in [
            ("host", self.host),
            ("route", self.route),
            ("upstream", self.upstream),
            ("refused", self.refused),
            ("client_subject", self.client_subject),
        ] {
            // A key that would be null is left out: a reader of the log
            // should not have to tell "no route matched" from "the route
            // field was not set".
            if let Some(value) = value {
                map.insert(key.to_owned(), serde_json::Value::from(value));
            }
        }

        let mut out = std::io::stdout().lock();

        // Nothing to be done about a broken stdout from here, and a panic
        // would take a request down with it.
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Milliseconds with three decimals: a proxied request is often under a
/// millisecond, and a log of zeroes measures nothing.
fn duration_ms(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1_000_000.0).round() / 1_000.0
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub responses_2xx: AtomicU64,
    pub responses_3xx: AtomicU64,
    pub responses_4xx: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub rate_limited: AtomicU64,
    pub no_route: AtomicU64,
    pub mtls_refused: AtomicU64,
    pub no_healthy_upstream: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub upstream_timeouts: AtomicU64,
    pub upgrades_refused: AtomicU64,
    pub tls_handshake_failures: AtomicU64,
    pub reloads: AtomicU64,
    pub reload_failures: AtomicU64,
}

impl Metrics {
    pub fn record_status(&self, status: u16) {
        self.requests.fetch_add(1, Ordering::Relaxed);

        let counter = match status / 100 {
            2 => &self.responses_2xx,
            3 => &self.responses_3xx,
            4 => &self.responses_4xx,
            5 => &self.responses_5xx,
            // 1xx is not something this gateway produces; counting it under
            // a bucket it does not belong to would be worse than not
            // counting it.
            _ => return,
        };

        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// The Prometheus text exposition format, with the names and the HELP
    /// lines a scraper expects.
    pub fn render(&self, routes: &[RouteHealth]) -> String {
        let mut out = String::with_capacity(2_048);

        for (name, help, value) in [
            (
                "wident_gate_requests_total",
                "Requests the gateway has answered.",
                self.requests.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_rate_limited_total",
                "Requests refused by a route's token bucket.",
                self.rate_limited.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_no_route_total",
                "Requests that matched no route.",
                self.no_route.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_mtls_refused_total",
                "Requests on an mTLS route that arrived without a client certificate.",
                self.mtls_refused.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_no_healthy_upstream_total",
                "Requests that matched a route with every upstream out of the pool.",
                self.no_healthy_upstream.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_upstream_errors_total",
                "Requests where the upstream could not be reached.",
                self.upstream_errors.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_upstream_timeouts_total",
                "Requests where the upstream did not answer in time.",
                self.upstream_timeouts.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_upgrades_refused_total",
                "Requests asking for a protocol upgrade, which this version does not forward.",
                self.upgrades_refused.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_tls_handshake_failures_total",
                "Connections that failed the TLS handshake.",
                self.tls_handshake_failures.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_reloads_total",
                "Configuration reloads that took effect.",
                self.reloads.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_reload_failures_total",
                "Configuration reloads refused, leaving the running table in place.",
                self.reload_failures.load(Ordering::Relaxed),
            ),
        ] {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            ));
        }

        for (name, help, value) in [
            (
                "wident_gate_responses_2xx_total",
                "Responses with a 2xx status.",
                self.responses_2xx.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_responses_3xx_total",
                "Responses with a 3xx status.",
                self.responses_3xx.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_responses_4xx_total",
                "Responses with a 4xx status.",
                self.responses_4xx.load(Ordering::Relaxed),
            ),
            (
                "wident_gate_responses_5xx_total",
                "Responses with a 5xx status.",
                self.responses_5xx.load(Ordering::Relaxed),
            ),
        ] {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            ));
        }

        out.push_str(
            "# HELP wident_gate_upstreams_healthy Upstreams currently in a route's pool.\n\
             # TYPE wident_gate_upstreams_healthy gauge\n",
        );

        for route in routes {
            out.push_str(&format!(
                "wident_gate_upstreams_healthy{{route=\"{}\"}} {}\n",
                escape_label(&route.name),
                route.healthy,
            ));
        }

        out.push_str(
            "# HELP wident_gate_upstreams_total Upstreams a route is configured with.\n\
             # TYPE wident_gate_upstreams_total gauge\n",
        );

        for route in routes {
            out.push_str(&format!(
                "wident_gate_upstreams_total{{route=\"{}\"}} {}\n",
                escape_label(&route.name),
                route.total,
            ));
        }

        out
    }
}

/// A route's pool, for the two gauges.
#[derive(Debug, Clone)]
pub struct RouteHealth {
    pub name: String,
    pub healthy: usize,
    pub total: usize,
}

/// A label value in the exposition format cannot carry a bare quote, a
/// backslash or a newline.
fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn now_rfc3339() -> String {
    rfc3339(SystemTime::now())
}

/// RFC 3339 in UTC, to the millisecond.
pub fn rfc3339(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = since.as_secs() as i64;
    let millis = since.subsec_millis();

    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);

    let (year, month, day) = civil_from_days(days);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3_600,
        (rest % 3_600) / 60,
        rest % 60,
    )
}

/// Howard Hinnant's `civil_from_days`: a days-since-epoch count to a
/// calendar date, with no dependency and no table of month lengths.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;

    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;

    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;

    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;

    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_a_known_instant() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");

        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_millis(1_764_547_200_123)),
            "2025-12-01T00:00:00.123Z",
        );

        // A leap day, which a hand-rolled month table is where it goes wrong.
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(1_709_164_800)),
            "2024-02-29T00:00:00.000Z",
        );
    }

    #[test]
    fn counts_a_status_under_its_own_class() {
        let metrics = Metrics::default();

        for status in [200, 204, 301, 404, 429, 502, 504] {
            metrics.record_status(status);
        }

        assert_eq!(metrics.requests.load(Ordering::Relaxed), 7);
        assert_eq!(metrics.responses_2xx.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.responses_3xx.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.responses_4xx.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.responses_5xx.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn renders_every_counter_with_a_help_line() {
        let metrics = Metrics::default();
        metrics.record_status(200);
        metrics.rate_limited.fetch_add(3, Ordering::Relaxed);

        let text = metrics.render(&[RouteHealth {
            name: "api.example.com/v1".to_owned(),
            healthy: 1,
            total: 2,
        }]);

        assert!(text.contains("wident_gate_requests_total 1"));
        assert!(text.contains("wident_gate_rate_limited_total 3"));
        assert!(text.contains("# TYPE wident_gate_rate_limited_total counter"));
        assert!(text.contains("wident_gate_upstreams_healthy{route=\"api.example.com/v1\"} 1"));
        assert!(text.contains("wident_gate_upstreams_total{route=\"api.example.com/v1\"} 2"));

        // Every metric line has a HELP line above it, which is what a
        // scraper's own validation checks.
        let metric_lines = text.lines().filter(|line| !line.starts_with('#')).count();
        let help_lines = text
            .lines()
            .filter(|line| line.starts_with("# HELP"))
            .count();

        assert!(help_lines >= 17, "{help_lines} HELP lines");
        assert!(metric_lines >= 17, "{metric_lines} metric lines");
    }

    #[test]
    fn a_route_name_with_a_quote_cannot_break_a_label() {
        let rendered = Metrics::default().render(&[RouteHealth {
            name: "a\"b\\c".to_owned(),
            healthy: 0,
            total: 0,
        }]);

        assert!(rendered.contains(r#"route="a\"b\\c""#), "{rendered}");
    }

    #[test]
    fn a_duration_under_a_millisecond_is_still_measured() {
        assert_eq!(duration_ms(Duration::from_micros(420)), 0.42);
        assert_eq!(duration_ms(Duration::from_millis(12)), 12.0);
    }
}

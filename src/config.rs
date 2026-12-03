//! The configuration file, and what counts as a valid one.
//!
//! Everything here is checked before the process starts serving, and again on
//! every reload — a reload that would produce an invalid table leaves the
//! running table alone rather than taking the listener down with it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration file {path} could not be read: {origin}")]
    Read {
        path: PathBuf,
        #[source]
        origin: std::io::Error,
    },

    #[error("configuration file {path} is not valid TOML: {origin}")]
    Parse {
        path: PathBuf,
        #[source]
        origin: toml::de::Error,
    },

    /// Structurally valid TOML that does not describe a gateway that could
    /// run. The message names the route it is about.
    #[error("{0}")]
    Invalid(String),
}

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: Listen,

    /// The metrics and health surface. Off unless configured: it is not
    /// something to expose by accident.
    #[serde(default)]
    pub admin: Option<Admin>,

    /// `[[route]]` in the file, in the order written. Order does not decide
    /// matching — see [`crate::router`] — but it does decide which route a
    /// log line names when two are equally specific, so it is kept.
    #[serde(rename = "route", default)]
    pub routes: Vec<Route>,

    #[serde(default)]
    pub log: Log,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub addr: SocketAddr,

    /// Without this the listener speaks plain HTTP, which is only sensible
    /// behind something else that terminates TLS.
    #[serde(default)]
    pub tls: Option<Tls>,

    #[serde(default = "default_min_tls")]
    pub min_tls_version: TlsVersion,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum TlsVersion {
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    /// Bind this to a loopback address or to a network only the operator can
    /// reach. The gateway does not authenticate it.
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// The `Host` header, or the SNI name, this route answers for. A route
    /// without one answers for any host and is only reached when no
    /// host-specific route matches.
    #[serde(default)]
    pub host: Option<String>,

    /// Matched as a path prefix on a segment boundary: `/v1` matches `/v1`
    /// and `/v1/orders`, never `/v12`.
    #[serde(default = "default_path")]
    pub path: String,

    #[serde(default)]
    pub upstream: Option<String>,

    /// Several upstreams are served round-robin over whichever of them are
    /// currently healthy.
    #[serde(default)]
    pub upstreams: Vec<String>,

    #[serde(default)]
    pub rate_limit: Option<RateLimit>,

    #[serde(default)]
    pub mtls: Option<Mtls>,

    #[serde(default)]
    pub health: Option<Health>,

    #[serde(default = "default_upstream_timeout")]
    pub upstream_timeout_seconds: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// How many requests a client may make at once.
    pub burst: u32,

    /// The rate the bucket refills at. Fractional values are allowed: `0.5`
    /// is one request every two seconds.
    pub per_second: f64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mtls {
    /// PEM bundle of the certificate authorities a client certificate may be
    /// issued by.
    pub client_ca: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    #[serde(default = "default_health_path")]
    pub path: String,

    #[serde(default = "default_health_interval")]
    pub interval_seconds: u64,

    #[serde(default = "default_health_timeout")]
    pub timeout_seconds: u64,

    /// Consecutive failures before an upstream leaves the pool.
    #[serde(default = "default_unhealthy_after")]
    pub unhealthy_after: u32,

    /// Consecutive successes before it comes back.
    #[serde(default = "default_healthy_after")]
    pub healthy_after: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// One JSON object per request on stdout.
    #[serde(default = "default_true")]
    pub access: bool,
}

impl Default for Log {
    fn default() -> Self {
        Self { access: true }
    }
}

fn default_min_tls() -> TlsVersion {
    TlsVersion::Tls13
}

fn default_path() -> String {
    "/".to_owned()
}

fn default_upstream_timeout() -> u64 {
    30
}

fn default_health_path() -> String {
    "/healthz".to_owned()
}

fn default_health_interval() -> u64 {
    5
}

fn default_health_timeout() -> u64 {
    2
}

fn default_unhealthy_after() -> u32 {
    3
}

fn default_healthy_after() -> u32 {
    2
}

fn default_true() -> bool {
    true
}

impl Config {
    /// Reads, parses and validates a configuration file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();

        let text = std::fs::read_to_string(path).map_err(|origin| ConfigError::Read {
            path: path.to_path_buf(),
            origin,
        })?;

        let mut config: Self = toml::from_str(&text).map_err(|origin| ConfigError::Parse {
            path: path.to_path_buf(),
            origin,
        })?;

        config.normalise();
        config.validate()?;

        Ok(config)
    }

    /// Parses and validates without touching the filesystem. Used by the
    /// tests, and by `--check` on a file already read.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(text).map_err(|origin| ConfigError::Parse {
            path: PathBuf::from("<inline>"),
            origin,
        })?;

        config.normalise();
        config.validate()?;

        Ok(config)
    }

    /// Lowercases hosts and trims a trailing slash off a path, so that two
    /// spellings of the same route are the same route.
    fn normalise(&mut self) {
        for route in &mut self.routes {
            if let Some(host) = &mut route.host {
                *host = host.trim().to_ascii_lowercase();
            }

            if route.path.len() > 1 {
                while route.path.ends_with('/') {
                    route.path.pop();
                }
            }
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.routes.is_empty() {
            return Err(ConfigError::Invalid(
                "the configuration declares no [[route]], so every request would be a 404"
                    .to_owned(),
            ));
        }

        for route in &self.routes {
            route.validate()?;
        }

        self.validate_distinct_routes()?;
        self.validate_one_client_ca_per_host()?;

        Ok(())
    }

    /// Two routes with the same host and path would make matching depend on
    /// declaration order, which is not something a reader of the file can
    /// see. It is a mistake, so it is refused.
    fn validate_distinct_routes(&self) -> Result<(), ConfigError> {
        let mut seen: BTreeMap<(Option<&str>, &str), ()> = BTreeMap::new();

        for route in &self.routes {
            let key = (route.host.as_deref(), route.path.as_str());

            if seen.insert(key, ()).is_some() {
                return Err(ConfigError::Invalid(format!(
                    "two routes declare host {} and path {}",
                    route.host.as_deref().unwrap_or("(any)"),
                    route.path,
                )));
            }
        }

        Ok(())
    }

    /// A client certificate is verified during the handshake, when the only
    /// thing known about the request is the SNI name. So mutual TLS is a
    /// property of a host, not of a path: two routes on one host cannot ask
    /// for different client authorities, and that is caught here rather than
    /// silently resolved at runtime.
    fn validate_one_client_ca_per_host(&self) -> Result<(), ConfigError> {
        let mut by_host: BTreeMap<&str, &Path> = BTreeMap::new();

        for route in &self.routes {
            let Some(mtls) = &route.mtls else {
                continue;
            };

            if self.listen.tls.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "route {} asks for mutual TLS, but [listen.tls] is not configured, so there is no handshake to ask a client certificate in",
                    route.describe(),
                )));
            }

            let Some(host) = route.host.as_deref() else {
                return Err(ConfigError::Invalid(format!(
                    "route {} asks for mutual TLS without a host; a client certificate is requested per SNI name, so the route needs one",
                    route.describe(),
                )));
            };

            match by_host.insert(host, &mtls.client_ca) {
                Some(existing) if existing != mtls.client_ca.as_path() => {
                    return Err(ConfigError::Invalid(format!(
                        "host {host} has two routes with different mtls.client_ca ({} and {}); a client certificate is verified once per connection, before the path is known",
                        existing.display(),
                        mtls.client_ca.display(),
                    )));
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Every distinct client CA bundle, by the host that asks for it.
    pub fn client_ca_by_host(&self) -> BTreeMap<String, PathBuf> {
        self.routes
            .iter()
            .filter_map(|route| {
                let host = route.host.clone()?;
                let mtls = route.mtls.as_ref()?;

                Some((host, mtls.client_ca.clone()))
            })
            .collect()
    }
}

impl Route {
    fn validate(&self) -> Result<(), ConfigError> {
        let upstreams = self.upstream_list();

        if upstreams.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "route {} has no upstream; set either upstream or upstreams",
                self.describe(),
            )));
        }

        if self.upstream.is_some() && !self.upstreams.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "route {} sets both upstream and upstreams; use one of them",
                self.describe(),
            )));
        }

        if !self.path.starts_with('/') {
            return Err(ConfigError::Invalid(format!(
                "route {} has path {}, which does not start with a slash",
                self.describe(),
                self.path,
            )));
        }

        if let Some(limit) = &self.rate_limit {
            if limit.burst == 0 {
                return Err(ConfigError::Invalid(format!(
                    "route {} has rate_limit.burst = 0, which would refuse every request",
                    self.describe(),
                )));
            }

            if !(limit.per_second.is_finite() && limit.per_second > 0.0) {
                return Err(ConfigError::Invalid(format!(
                    "route {} has rate_limit.per_second = {}, which is not a rate a bucket could refill at",
                    self.describe(),
                    limit.per_second,
                )));
            }
        }

        if let Some(health) = &self.health {
            if health.interval_seconds == 0 {
                return Err(ConfigError::Invalid(format!(
                    "route {} has health.interval_seconds = 0",
                    self.describe(),
                )));
            }

            if health.timeout_seconds == 0 {
                return Err(ConfigError::Invalid(format!(
                    "route {} has health.timeout_seconds = 0",
                    self.describe(),
                )));
            }

            if health.unhealthy_after == 0 || health.healthy_after == 0 {
                return Err(ConfigError::Invalid(format!(
                    "route {} has a health threshold of 0; an upstream would change state on no evidence",
                    self.describe(),
                )));
            }

            if !health.path.starts_with('/') {
                return Err(ConfigError::Invalid(format!(
                    "route {} has health.path {}, which does not start with a slash",
                    self.describe(),
                    health.path,
                )));
            }
        }

        if self.upstream_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(format!(
                "route {} has upstream_timeout_seconds = 0",
                self.describe(),
            )));
        }

        Ok(())
    }

    /// The upstreams as written, whichever of the two keys was used.
    pub fn upstream_list(&self) -> Vec<&str> {
        match &self.upstream {
            Some(single) => vec![single.as_str()],
            None => self.upstreams.iter().map(String::as_str).collect(),
        }
    }

    /// How the route is named in an error message and in a log line.
    pub fn describe(&self) -> String {
        match &self.host {
            Some(host) => format!("{host}{}", self.path),
            None => format!("(any){}", self.path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        [listen]
        addr = "0.0.0.0:8443"

        [[route]]
        upstream = "http://127.0.0.1:9000"
    "#;

    fn invalid(toml: &str) -> String {
        match Config::parse(toml) {
            Err(ConfigError::Invalid(message)) => message,
            Err(other) => panic!("expected an invalid configuration, got {other}"),
            Ok(_) => panic!("the configuration was accepted"),
        }
    }

    #[test]
    fn a_minimal_file_gets_the_documented_defaults() {
        let config = Config::parse(MINIMAL).expect("valid");

        assert_eq!(config.listen.min_tls_version, TlsVersion::Tls13);
        assert!(config.listen.tls.is_none());
        assert!(config.admin.is_none());
        assert!(config.log.access);

        let route = &config.routes[0];

        assert_eq!(route.path, "/");
        assert_eq!(route.upstream_timeout_seconds, 30);
        assert!(route.host.is_none());
        assert!(route.rate_limit.is_none());
        assert!(route.health.is_none());
    }

    #[test]
    fn a_misspelled_key_is_refused_rather_than_ignored() {
        let error = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            upstream = "http://127.0.0.1:9000"
            rate_limt = 10
        "#,
        )
        .expect_err("a typo was accepted");

        // A rate limit silently not applied is the kind of mistake that is
        // only noticed under load.
        assert!(error.to_string().contains("rate_limt"), "{error}");
    }

    #[test]
    fn a_file_with_no_routes_is_refused() {
        let message = invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
        "#,
        );

        assert!(message.contains("no [[route]]"), "{message}");
    }

    #[test]
    fn hosts_are_lowercased_and_paths_lose_a_trailing_slash() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "  API.Example.COM "
            path = "/v1/"
            upstream = "http://127.0.0.1:9000"
        "#,
        )
        .expect("valid");

        assert_eq!(config.routes[0].host.as_deref(), Some("api.example.com"));
        assert_eq!(config.routes[0].path, "/v1");
    }

    #[test]
    fn the_root_path_keeps_its_slash() {
        let config = Config::parse(MINIMAL).expect("valid");

        assert_eq!(config.routes[0].path, "/");
    }

    #[test]
    fn two_routes_on_the_same_host_and_path_are_refused() {
        let message = invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            path = "/v1"
            upstream = "http://127.0.0.1:9000"

            [[route]]
            host = "api.example.com"
            path = "/v1/"
            upstream = "http://127.0.0.1:9001"
        "#,
        );

        assert!(message.contains("two routes"), "{message}");
    }

    #[test]
    fn a_route_needs_exactly_one_way_of_naming_its_upstreams() {
        assert!(invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
        "#,
        )
        .contains("no upstream"));

        assert!(invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            upstream = "http://127.0.0.1:9000"
            upstreams = ["http://127.0.0.1:9001"]
        "#,
        )
        .contains("both upstream and upstreams"));
    }

    #[test]
    fn a_rate_limit_that_could_not_work_is_refused() {
        for (table, expected) in [
            ("burst = 0\nper_second = 10", "burst = 0"),
            ("burst = 10\nper_second = 0", "per_second = 0"),
            ("burst = 10\nper_second = -1", "per_second = -1"),
        ] {
            let message = invalid(&format!(
                r#"
                [listen]
                addr = "0.0.0.0:8443"

                [[route]]
                host = "api.example.com"
                upstream = "http://127.0.0.1:9000"

                  [route.rate_limit]
                  {table}
            "#,
            ));

            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn mutual_tls_without_a_listener_certificate_is_refused() {
        let message = invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            upstream = "http://127.0.0.1:9000"

              [route.mtls]
              client_ca = "/etc/tls/clients.pem"
        "#,
        );

        assert!(
            message.contains("[listen.tls] is not configured"),
            "{message}"
        );
    }

    #[test]
    fn mutual_tls_without_a_host_is_refused() {
        let message = invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            tls = { cert = "/c.pem", key = "/k.pem" }

            [[route]]
            upstream = "http://127.0.0.1:9000"

              [route.mtls]
              client_ca = "/etc/tls/clients.pem"
        "#,
        );

        assert!(message.contains("without a host"), "{message}");
    }

    #[test]
    fn one_host_cannot_ask_for_two_client_authorities() {
        let message = invalid(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            tls = { cert = "/c.pem", key = "/k.pem" }

            [[route]]
            host = "api.example.com"
            path = "/a"
            upstream = "http://127.0.0.1:9000"

              [route.mtls]
              client_ca = "/etc/tls/one.pem"

            [[route]]
            host = "api.example.com"
            path = "/b"
            upstream = "http://127.0.0.1:9001"

              [route.mtls]
              client_ca = "/etc/tls/two.pem"
        "#,
        );

        assert!(message.contains("before the path is known"), "{message}");
    }

    #[test]
    fn one_host_may_repeat_the_same_client_authority() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            tls = { cert = "/c.pem", key = "/k.pem" }

            [[route]]
            host = "api.example.com"
            path = "/a"
            upstream = "http://127.0.0.1:9000"

              [route.mtls]
              client_ca = "/etc/tls/one.pem"

            [[route]]
            host = "api.example.com"
            path = "/b"
            upstream = "http://127.0.0.1:9001"

              [route.mtls]
              client_ca = "/etc/tls/one.pem"
        "#,
        )
        .expect("valid");

        assert_eq!(config.client_ca_by_host().len(), 1);
    }

    #[test]
    fn a_health_check_that_measures_nothing_is_refused() {
        for (table, expected) in [
            ("interval_seconds = 0", "interval_seconds = 0"),
            ("timeout_seconds = 0", "timeout_seconds = 0"),
            ("unhealthy_after = 0", "threshold of 0"),
            ("healthy_after = 0", "threshold of 0"),
            ("path = \"healthz\"", "does not start with a slash"),
        ] {
            let message = invalid(&format!(
                r#"
                [listen]
                addr = "0.0.0.0:8443"

                [[route]]
                host = "api.example.com"
                upstream = "http://127.0.0.1:9000"

                  [route.health]
                  {table}
            "#,
            ));

            assert!(message.contains(expected), "{table} gave {message}");
        }
    }

    #[test]
    fn health_defaults_are_the_documented_ones() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"

            [[route]]
            host = "api.example.com"
            upstream = "http://127.0.0.1:9000"

              [route.health]
        "#,
        )
        .expect("valid");

        let health = config.routes[0].health.as_ref().expect("configured");

        assert_eq!(health.path, "/healthz");
        assert_eq!(health.interval_seconds, 5);
        assert_eq!(health.timeout_seconds, 2);
        assert_eq!(health.unhealthy_after, 3);
        assert_eq!(health.healthy_after, 2);
    }

    #[test]
    fn the_tls_version_is_written_as_a_version() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            min_tls_version = "1.2"

            [[route]]
            upstream = "http://127.0.0.1:9000"
        "#,
        )
        .expect("valid");

        assert_eq!(config.listen.min_tls_version, TlsVersion::Tls12);

        assert!(Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            min_tls_version = "1.1"

            [[route]]
            upstream = "http://127.0.0.1:9000"
        "#,
        )
        .is_err());
    }

    #[test]
    fn a_missing_file_says_which_file() {
        let error = Config::load("/nonexistent/wident-gate/gate.toml")
            .expect_err("a missing file was loaded");

        assert!(
            error
                .to_string()
                .contains("/nonexistent/wident-gate/gate.toml"),
            "{error}"
        );
    }
}

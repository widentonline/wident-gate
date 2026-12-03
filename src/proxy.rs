//! The request path: match, limit, forward.
//!
//! Nothing here buffers a body. A request body is handed to the upstream as
//! it arrives and the response body is handed back the same way, so a large
//! upload or a streamed response costs the gateway no memory and adds
//! nothing to time-to-first-byte.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderName, HeaderValue, CONNECTION, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use hyper::{HeaderMap, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::router::{Entry, Table};
use crate::telemetry::{Access, Metrics, RouteHealth};
use crate::upstream::{Member, Transition};

/// One body type for both what is proxied and what the gateway writes
/// itself.
pub type Body = BoxBody<Bytes, hyper::Error>;

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// What the gateway knows about the connection a request arrived on.
#[derive(Debug, Clone)]
pub struct Connection {
    pub peer: SocketAddr,

    /// Whether the connection was TLS. Decides `X-Forwarded-Proto`.
    pub tls: bool,

    /// The subject of the verified client certificate, when the connection
    /// presented one. `None` is the only thing a route with `[route.mtls]`
    /// needs to know to refuse the request.
    pub client_subject: Option<Arc<str>>,
}

impl Connection {
    pub fn plain(peer: SocketAddr) -> Self {
        Self {
            peer,
            tls: false,
            client_subject: None,
        }
    }
}

pub struct Gateway {
    /// Swapped wholesale on reload. A request that has already read the
    /// pointer finishes against the table it started on.
    table: ArcSwap<Table>,

    client: HttpsClient,

    pub metrics: Arc<Metrics>,

    access_log: bool,
}

impl Gateway {
    pub fn new(table: Table, access_log: bool) -> Self {
        // The provider is named here rather than taken from the process,
        // so that using this crate as a library does not require the caller
        // to have installed a default first.
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        // A gateway in front of a service keeps the hop to it warm; without
        // this every request pays a fresh handshake.
        http.set_nodelay(true);

        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_all_versions()
            .wrap_connector(http);

        Self {
            table: ArcSwap::from_pointee(table),
            client: Client::builder(TokioExecutor::new()).build(https),
            metrics: Arc::new(Metrics::default()),
            access_log,
        }
    }

    /// Replaces the routing table. Connections being served keep the old one
    /// until their current request is done.
    pub fn replace_table(&self, table: Table) {
        self.table.store(Arc::new(table));
        self.metrics.reloads.fetch_add(1, Ordering::Relaxed);
    }

    pub fn route_health(&self) -> Vec<RouteHealth> {
        self.table
            .load()
            .entries()
            .iter()
            .map(|entry| RouteHealth {
                name: entry.name.clone(),
                healthy: entry.pool.healthy_count(),
                total: entry.pool.members().len(),
            })
            .collect()
    }

    pub fn table(&self) -> Arc<Table> {
        self.table.load_full()
    }

    /// Answers one request.
    pub async fn handle(
        &self,
        request: Request<hyper::body::Incoming>,
        conn: &Connection,
    ) -> Response<Body> {
        let started = Instant::now();

        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let host = host_of(&request);

        let table = self.table.load_full();
        let entry = table.match_request(host.as_deref(), &path);

        let (response, upstream, refused) = match entry {
            None => {
                self.metrics.no_route.fetch_add(1, Ordering::Relaxed);

                (
                    refuse(
                        StatusCode::NOT_FOUND,
                        "no_route",
                        "no route is configured for this host and path",
                    ),
                    None,
                    Some("no_route"),
                )
            }
            Some(entry) => self.serve(request, entry, conn).await,
        };

        let status = response.status().as_u16();
        self.metrics.record_status(status);

        if self.access_log {
            Access {
                remote_ip: conn.peer.ip().to_string(),
                method: method.as_str(),
                path: &path,
                host: host.as_deref(),
                status,
                duration: started.elapsed(),
                route: entry.map(|entry| entry.name.as_str()),
                upstream: upstream.as_deref(),
                refused,
                client_subject: conn.client_subject.as_deref(),
            }
            .write();
        }

        response
    }

    async fn serve(
        &self,
        request: Request<hyper::body::Incoming>,
        entry: &Arc<Entry>,
        conn: &Connection,
    ) -> (Response<Body>, Option<String>, Option<&'static str>) {
        // A client certificate is verified during the handshake. If this
        // route wants one and the connection has none, the request reached a
        // route it is not entitled to — over a plain listener, or under an
        // SNI name that did not ask for one.
        if entry.requires_mtls && conn.client_subject.is_none() {
            self.metrics.mtls_refused.fetch_add(1, Ordering::Relaxed);

            return (
                refuse(
                    StatusCode::FORBIDDEN,
                    "mtls_required",
                    "this route requires a client certificate",
                ),
                None,
                Some("mtls_required"),
            );
        }

        // An upgrade is a different protocol after the response, and this
        // version does not carry one across. Refusing it is visible; passing
        // the handshake through and then dropping the connection would not
        // be.
        if request.headers().contains_key(UPGRADE) {
            self.metrics
                .upgrades_refused
                .fetch_add(1, Ordering::Relaxed);

            return (
                refuse(
                    StatusCode::NOT_IMPLEMENTED,
                    "upgrade_unsupported",
                    "this gateway does not forward protocol upgrades",
                ),
                None,
                Some("upgrade_unsupported"),
            );
        }

        if let Some(limiter) = &entry.limiter {
            let decision = limiter.check(conn.peer.ip(), Instant::now());

            if !decision.allowed {
                self.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);

                let mut response = refuse(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "the request rate for this client is above the configured limit",
                );

                let retry_after = decision.retry_after.as_secs_f64().ceil() as u64;

                let headers = response.headers_mut();
                headers.insert("retry-after", header(&retry_after.max(1).to_string()));
                headers.insert("x-ratelimit-limit", header(&limiter.burst().to_string()));
                headers.insert("x-ratelimit-remaining", header("0"));

                return (response, None, Some("rate_limited"));
            }

            // The allowed path carries the same two headers, so a client can
            // pace itself without having to be refused first.
            let remaining = decision.remaining;
            let limit = limiter.burst();

            let (mut response, upstream, refused) = self.forward(request, entry, conn).await;

            let headers = response.headers_mut();
            headers.insert("x-ratelimit-limit", header(&limit.to_string()));
            headers.insert("x-ratelimit-remaining", header(&remaining.to_string()));

            return (response, upstream, refused);
        }

        self.forward(request, entry, conn).await
    }

    async fn forward(
        &self,
        mut request: Request<hyper::body::Incoming>,
        entry: &Arc<Entry>,
        conn: &Connection,
    ) -> (Response<Body>, Option<String>, Option<&'static str>) {
        let Some(member) = entry.pool.pick() else {
            self.metrics
                .no_healthy_upstream
                .fetch_add(1, Ordering::Relaxed);

            return (
                refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no_healthy_upstream",
                    "every upstream for this route is out of the pool",
                ),
                None,
                Some("no_healthy_upstream"),
            );
        };

        let origin = member.origin().to_owned();

        prepare_request(&mut request, &member, conn);

        let (parts, body) = request.into_parts();
        let outbound = Request::from_parts(parts, body.boxed());

        let sent =
            tokio::time::timeout(entry.upstream_timeout, self.client.request(outbound)).await;

        match sent {
            Ok(Ok(response)) => {
                self.record(entry, &member, true);

                let (mut parts, body) = response.into_parts();
                strip_hop_by_hop(&mut parts.headers);

                (
                    Response::from_parts(parts, body.boxed()),
                    Some(origin),
                    None,
                )
            }

            Ok(Err(error)) => {
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                self.record(entry, &member, false);

                tracing::warn!(
                    route = %entry.name,
                    upstream = %origin,
                    %error,
                    "the upstream could not be reached",
                );

                (
                    refuse(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        "the upstream could not be reached",
                    ),
                    Some(origin),
                    Some("upstream_error"),
                )
            }

            Err(_elapsed) => {
                self.metrics
                    .upstream_timeouts
                    .fetch_add(1, Ordering::Relaxed);
                self.record(entry, &member, false);

                tracing::warn!(
                    route = %entry.name,
                    upstream = %origin,
                    timeout_seconds = entry.upstream_timeout.as_secs(),
                    "the upstream did not answer in time",
                );

                (
                    refuse(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream_timeout",
                        "the upstream did not answer in time",
                    ),
                    Some(origin),
                    Some("upstream_timeout"),
                )
            }
        }
    }

    /// Health is only recorded for a route that asked for it; see
    /// [`crate::upstream::Pool::record`].
    fn record(&self, entry: &Arc<Entry>, member: &Member, ok: bool) {
        match entry.pool.record(member, ok) {
            Some(Transition::Failed) => tracing::warn!(
                route = %entry.name,
                upstream = member.origin(),
                "upstream left the pool",
            ),
            Some(Transition::Recovered) => tracing::info!(
                route = %entry.name,
                upstream = member.origin(),
                "upstream is back in the pool",
            ),
            None => {}
        }
    }

    /// Sends one health probe. Lives here so that probes and traffic share
    /// the connection pool: a probe that opens its own connection is not
    /// measuring the path a request takes.
    pub async fn probe(&self, uri: Uri, timeout: std::time::Duration) -> bool {
        let request = Request::builder()
            .method(hyper::Method::GET)
            .uri(uri)
            .header(
                "user-agent",
                concat!("wident-gate/", env!("CARGO_PKG_VERSION")),
            )
            .body(empty());

        let Ok(request) = request else {
            return false;
        };

        match tokio::time::timeout(timeout, self.client.request(request)).await {
            Ok(Ok(response)) => response.status().is_success(),
            _ => false,
        }
    }

    /// The admin surface: Prometheus metrics and a liveness probe. It is
    /// served on its own listener, never on the one that faces clients.
    pub fn admin(&self, request: &Request<hyper::body::Incoming>) -> Response<Body> {
        match request.uri().path() {
            "/metrics" => {
                let body = self.metrics.render(&self.route_health());

                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                    .body(full(body))
                    .expect("the metrics response is well formed")
            }

            "/healthz" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/plain; charset=utf-8")
                .body(full("ok\n".to_owned()))
                .expect("the health response is well formed"),

            _ => refuse(
                StatusCode::NOT_FOUND,
                "no_route",
                "the admin listener serves /metrics and /healthz",
            ),
        }
    }
}

/// The host a request is for: the `Host` header on HTTP/1.1, the authority
/// on HTTP/2 where the header is absent.
fn host_of(request: &Request<hyper::body::Incoming>) -> Option<String> {
    if let Some(authority) = request.uri().authority() {
        return Some(authority.host().to_owned());
    }

    request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

/// Rewrites the request for the upstream: the destination, the hop-by-hop
/// headers, and the forwarded-for chain.
fn prepare_request(
    request: &mut Request<hyper::body::Incoming>,
    member: &Member,
    conn: &Connection,
) {
    let original_host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
        .or_else(|| request.uri().authority().map(|a| a.host().to_owned()));

    let mut parts = request.uri().clone().into_parts();
    parts.scheme = member.uri().scheme().cloned();
    parts.authority = member.uri().authority().cloned();

    if parts.path_and_query.is_none() {
        parts.path_and_query = Some(hyper::http::uri::PathAndQuery::from_static("/"));
    }

    if let Ok(uri) = Uri::from_parts(parts) {
        *request.uri_mut() = uri;
    }

    // The protocol a client speaks to the gateway is not the protocol the
    // gateway speaks to an upstream. An HTTP/2 request forwarded as HTTP/2
    // to a plain-HTTP upstream would be prior-knowledge h2c, which almost
    // nothing behind a gateway speaks; the hop is HTTP/1.1 and, for an
    // https upstream, whatever ALPN then negotiates on it.
    *request.version_mut() = hyper::Version::HTTP_11;

    let forwarded_for = forwarded_for(request.headers(), conn.peer.ip());

    strip_hop_by_hop(request.headers_mut());

    let headers = request.headers_mut();

    // Everything below is stated by the gateway, so whatever the client sent
    // under these names is removed first. A backend that trusts
    // X-Forwarded-For has to be able to trust it.
    for name in [
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-client-cert-subject",
    ] {
        headers.remove(name);
    }

    headers.insert("x-forwarded-for", header(&forwarded_for));
    headers.insert(
        "x-forwarded-proto",
        header(if conn.tls { "https" } else { "http" }),
    );

    if let Some(host) = original_host {
        headers.insert("x-forwarded-host", header(&host));

        // An HTTP/2 request carries its authority as a pseudo-header and no
        // Host at all. Writing it here keeps the backend seeing the public
        // name rather than the upstream's own address, which is what the URI
        // now holds.
        if !headers.contains_key(HOST) {
            headers.insert(HOST, header(&host));
        }
    }

    if let Some(subject) = &conn.client_subject {
        headers.insert("x-client-cert-subject", header(subject));
    }
}

/// The existing chain with this hop appended, or just this hop. The value a
/// client sent is kept so a backend behind two proxies still sees the path,
/// but the address this gateway actually read is always the last entry.
fn forwarded_for(headers: &HeaderMap, peer: IpAddr) -> String {
    let existing: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();

    if existing.is_empty() {
        return peer.to_string();
    }

    format!("{}, {peer}", existing.join(", "))
}

/// Headers that belong to one hop and must not be forwarded: the fixed list
/// from RFC 9110, plus whatever this message's own `Connection` header
/// names.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();

    for name in listed {
        headers.remove(&name);
    }

    for name in [
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(name);
    }

    headers.remove(HeaderName::from_static("keep-alive"));
}

/// A header value from a string the gateway built itself. Anything that is
/// not a valid header value is a bug here rather than something a client
/// sent, so it is dropped rather than passed on malformed.
fn header(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).unwrap_or_else(|_| HeaderValue::from_static("invalid"))
}

fn empty() -> Body {
    http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full(body: String) -> Body {
    Full::new(Bytes::from(body))
        .map_err(|never| match never {})
        .boxed()
}

/// The gateway's own answer, as JSON with a stable `error` code.
fn refuse(status: StatusCode, code: &'static str, detail: &str) -> Response<Body> {
    let body = serde_json::json!({ "error": code, "detail": detail }).to_string();

    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(full(body))
        .expect("the refusal response is well formed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();

        for (name, value) in pairs {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).expect("a valid name"),
                HeaderValue::from_str(value).expect("a valid value"),
            );
        }

        headers
    }

    #[test]
    fn strips_the_fixed_hop_by_hop_headers() {
        let mut map = headers(&[
            ("connection", "close"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("te", "trailers"),
            ("trailer", "expires"),
            ("proxy-authorization", "Basic abc"),
            ("upgrade", "websocket"),
            ("content-type", "application/json"),
        ]);

        strip_hop_by_hop(&mut map);

        assert_eq!(map.len(), 1);
        assert_eq!(map.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn strips_the_headers_the_connection_header_names() {
        // This is the part a proxy gets wrong: Connection lists further
        // headers that are also single-hop, and a named header left in place
        // is a request smuggling primitive.
        let mut map = headers(&[
            ("connection", "keep-alive, X-Internal-Token"),
            ("x-internal-token", "secret"),
            ("x-request-id", "kept"),
        ]);

        strip_hop_by_hop(&mut map);

        assert!(map.get("x-internal-token").is_none());
        assert_eq!(map.get("x-request-id").unwrap(), "kept");
    }

    #[test]
    fn a_connection_header_naming_itself_does_not_loop() {
        let mut map = headers(&[("connection", "connection, close")]);

        strip_hop_by_hop(&mut map);

        assert!(map.is_empty());
    }

    #[test]
    fn forwarded_for_appends_this_hop() {
        let peer: IpAddr = "198.51.100.7".parse().expect("an address");

        assert_eq!(forwarded_for(&HeaderMap::new(), peer), "198.51.100.7");

        assert_eq!(
            forwarded_for(&headers(&[("x-forwarded-for", "203.0.113.9")]), peer),
            "203.0.113.9, 198.51.100.7",
        );

        // Two header lines are one chain, and this hop still goes last.
        assert_eq!(
            forwarded_for(
                &headers(&[
                    ("x-forwarded-for", "203.0.113.9"),
                    ("x-forwarded-for", "192.0.2.4"),
                ]),
                peer,
            ),
            "203.0.113.9, 192.0.2.4, 198.51.100.7",
        );
    }

    #[test]
    fn a_header_value_the_gateway_builds_is_never_malformed() {
        assert_eq!(header("198.51.100.7"), "198.51.100.7");
        // A newline would be a header injection if it were passed through.
        assert_eq!(header("a\nb"), "invalid");
    }
}

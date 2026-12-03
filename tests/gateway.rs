//! End-to-end tests over real sockets.
//!
//! The upstream here is hand-written rather than a framework, for one
//! reason: these tests assert on the bytes the upstream received. A proxy
//! that rewrote its own copy of a request and forwarded the original would
//! pass any test that only looked at the response.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wident_gate::config::Config;
use wident_gate::proxy::Gateway;
use wident_gate::router::Table;
use wident_gate::serve;

/// What the fake upstream does with a request.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Reply 200 with a short body.
    Reply,
    /// Read the request and then never answer.
    Hang,
    /// Reply 200, but only after a delay.
    Slow(Duration),
}

type Seen = Arc<Mutex<Vec<String>>>;

/// An upstream that records what it was sent.
struct Upstream {
    addr: SocketAddr,
    seen: Seen,
}

impl Upstream {
    async fn start(name: &'static str, behaviour: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("has an address");
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));

        let recorded = Arc::clone(&seen);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };

                let recorded = Arc::clone(&recorded);

                tokio::spawn(async move {
                    serve_upstream(stream, name, behaviour, recorded).await;
                });
            }
        });

        Self { addr, seen }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The requests this upstream saw, oldest first.
    fn requests(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }

    fn only_request(&self) -> String {
        let requests = self.requests();

        assert_eq!(
            requests.len(),
            1,
            "the upstream saw {} requests",
            requests.len(),
        );

        requests[0].clone()
    }
}

/// Reads one request per connection, keeping the connection open afterwards
/// so that keep-alive behaves as it would against a real server.
async fn serve_upstream(mut stream: TcpStream, name: &str, behaviour: Behaviour, seen: Seen) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4_096];

    loop {
        let read = match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => read,
        };

        buffer.extend_from_slice(&chunk[..read]);

        let text = String::from_utf8_lossy(&buffer).to_string();

        let Some(head_end) = text.find("\r\n\r\n") else {
            continue;
        };

        // Wait for the whole body before recording, so a test can assert on
        // what was uploaded.
        let expected = content_length(&text[..head_end]).unwrap_or(0);
        let body_so_far = buffer.len() - (head_end + 4);

        if body_so_far < expected {
            continue;
        }

        seen.lock().expect("lock").push(text);
        buffer.clear();

        match behaviour {
            Behaviour::Hang => {
                std::future::pending::<()>().await;
            }
            Behaviour::Slow(delay) => tokio::time::sleep(delay).await,
            Behaviour::Reply => {}
        }

        let body = format!("{{\"upstream\":\"{name}\"}}");

        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len(),
        );

        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn content_length(head: &str) -> Option<usize> {
    head.lines()
        .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|line| line.split(':').nth(1))
        .and_then(|value| value.trim().parse().ok())
}

/// A running gateway, with the handle needed to shut it down.
struct Gate {
    addr: SocketAddr,
    admin: Option<SocketAddr>,
    gateway: Arc<Gateway>,
    shutdown: watch::Sender<bool>,
}

impl Gate {
    /// Starts a gateway from TOML. The listen address in the file is
    /// ignored: the test binds an ephemeral port instead.
    async fn start(toml: &str) -> Self {
        Self::start_with_admin(toml, false).await
    }

    async fn start_with_admin(toml: &str, with_admin: bool) -> Self {
        let config = Config::parse(toml).expect("the configuration is valid");
        let table = Table::build(&config, Instant::now()).expect("the table builds");

        let gateway = Arc::new(Gateway::new(table, false));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("has an address");

        let (shutdown, watch_shutdown) = watch::channel(false);

        tokio::spawn(serve::traffic(
            listener,
            Arc::clone(&gateway),
            Arc::new(arc_swap::ArcSwapOption::empty()),
            watch_shutdown.clone(),
            Duration::from_secs(5),
        ));

        let admin = if with_admin {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
            let admin = listener.local_addr().expect("has an address");

            tokio::spawn(serve::admin(listener, Arc::clone(&gateway), watch_shutdown));

            Some(admin)
        } else {
            None
        };

        Self {
            addr,
            admin,
            gateway,
            shutdown,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn admin_url(&self, path: &str) -> String {
        format!(
            "http://{}{path}",
            self.admin.expect("the admin listener is running"),
        )
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // The tests assert on what the upstream received; a redirect
        // followed here would hide a wrong Location.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("the client builds")
}

fn one_route(upstream: &str) -> String {
    format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstream = "{upstream}"
    "#,
    )
}

#[tokio::test]
async fn forwards_the_method_the_path_and_the_query_unchanged() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    let response = client()
        .post(gate.url("/v1/orders?page=2&q=a%20b"))
        .header("host", "api.test")
        .body("payload")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 200);

    let seen = upstream.only_request();

    assert!(
        seen.starts_with("POST /v1/orders?page=2&q=a%20b HTTP/1.1\r\n"),
        "{seen}",
    );
    assert!(seen.ends_with("payload"), "the body did not arrive: {seen}");
}

#[tokio::test]
async fn keeps_the_host_the_client_asked_for() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    client()
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    let seen = upstream.only_request().to_ascii_lowercase();

    // The backend sees the public name, not the address it is listening on.
    assert!(seen.contains("host: api.test\r\n"), "{seen}");
    assert!(
        !seen.contains(&format!("host: {}", upstream.addr)),
        "the upstream's own address was sent as the Host: {seen}",
    );
}

#[tokio::test]
async fn states_the_forwarded_chain_itself() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    client()
        .get(gate.url("/"))
        .header("host", "api.test")
        // Everything a backend might trust, spoofed by the client.
        .header("x-forwarded-for", "198.51.100.1")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "bank.example.com")
        .header("x-client-cert-subject", "CN=root")
        .send()
        .await
        .expect("sends");

    let seen = upstream.only_request().to_ascii_lowercase();

    // The chain keeps what the client sent but ends with the address the
    // gateway actually read, so the last entry is the one to trust.
    assert!(
        seen.contains("x-forwarded-for: 198.51.100.1, 127.0.0.1\r\n"),
        "{seen}"
    );

    // These are statements about this hop, so the client's versions are
    // replaced rather than appended to.
    assert!(seen.contains("x-forwarded-proto: http\r\n"), "{seen}");
    assert!(seen.contains("x-forwarded-host: api.test\r\n"), "{seen}");
    assert!(!seen.contains("bank.example.com"), "{seen}");

    // The connection presented no client certificate, so the header a
    // backend uses for authentication must not be there at all.
    assert!(!seen.contains("x-client-cert-subject"), "{seen}");
}

#[tokio::test]
async fn strips_the_headers_the_connection_header_names() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    client()
        .get(gate.url("/"))
        .header("host", "api.test")
        .header("connection", "keep-alive, x-internal-token")
        .header("x-internal-token", "secret")
        .header("x-request-id", "kept")
        .send()
        .await
        .expect("sends");

    let seen = upstream.only_request().to_ascii_lowercase();

    assert!(!seen.contains("x-internal-token"), "{seen}");
    assert!(!seen.contains("secret"), "{seen}");
    assert!(seen.contains("x-request-id: kept\r\n"), "{seen}");
}

#[tokio::test]
async fn refuses_a_request_over_the_configured_rate() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;

    let gate = Gate::start(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstream = "{}"

          [route.rate_limit]
          burst = 2
          per_second = 1
    "#,
        upstream.url(),
    ))
    .await;

    let client = client();

    for expected_remaining in ["1", "0"] {
        let response = client
            .get(gate.url("/"))
            .header("host", "api.test")
            .send()
            .await
            .expect("sends");

        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-ratelimit-limit"], "2");
        assert_eq!(
            response.headers()["x-ratelimit-remaining"],
            expected_remaining
        );
    }

    let refused = client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(refused.status(), 429);
    assert_eq!(refused.headers()["retry-after"], "1");
    assert_eq!(refused.headers()["x-ratelimit-remaining"], "0");

    let body: serde_json::Value = refused.json().await.expect("json");
    assert_eq!(body["error"], "rate_limited");

    // The refused request never reached the upstream: that is the point of
    // limiting at the edge.
    assert_eq!(upstream.requests().len(), 2);
}

#[tokio::test]
async fn nothing_matching_is_a_404_and_the_upstream_never_hears_about_it() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    let response = client()
        .get(gate.url("/"))
        .header("host", "other.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 404);
    assert_eq!(
        response.json::<serde_json::Value>().await.expect("json")["error"],
        "no_route"
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_route_that_wants_a_client_certificate_refuses_a_plain_connection() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;

    // The configuration refuses mtls without [listen.tls], so the route is
    // built directly: this is the case where a request reaches an mTLS route
    // over a connection that carries no certificate.
    let config = Config::parse(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"
        tls = {{ cert = "/dev/null", key = "/dev/null" }}

        [[route]]
        host = "api.test"
        upstream = "{}"

          [route.mtls]
          client_ca = "/dev/null"
    "#,
        upstream.url(),
    ))
    .expect("valid");

    let table = Table::build(&config, Instant::now()).expect("builds");
    let gateway = Arc::new(Gateway::new(table, false));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("has an address");
    let (_shutdown, watch_shutdown) = watch::channel(false);

    // Served without TLS, so no certificate can have been verified.
    tokio::spawn(serve::traffic(
        listener,
        gateway,
        Arc::new(arc_swap::ArcSwapOption::empty()),
        watch_shutdown,
        Duration::from_secs(1),
    ));

    let response = client()
        .get(format!("http://{addr}/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 403);
    assert_eq!(
        response.json::<serde_json::Value>().await.expect("json")["error"],
        "mtls_required",
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn an_upgrade_is_refused_rather_than_half_forwarded() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    let response = client()
        .get(gate.url("/ws"))
        .header("host", "api.test")
        .header("upgrade", "websocket")
        .header("connection", "upgrade")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 501);
    assert_eq!(
        response.json::<serde_json::Value>().await.expect("json")["error"],
        "upgrade_unsupported",
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn an_upstream_that_is_not_listening_is_a_502() {
    // Bound and dropped, so the port is closed and nothing is behind it.
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = closed.local_addr().expect("has an address");
    drop(closed);

    let gate = Gate::start(&one_route(&format!("http://{addr}"))).await;

    let response = client()
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 502);
    assert_eq!(
        response.json::<serde_json::Value>().await.expect("json")["error"],
        "upstream_error",
    );
}

#[tokio::test]
async fn an_upstream_that_does_not_answer_is_a_504_at_the_configured_timeout() {
    let upstream = Upstream::start("one", Behaviour::Hang).await;

    let gate = Gate::start(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstream = "{}"
        upstream_timeout_seconds = 1
    "#,
        upstream.url(),
    ))
    .await;

    let started = Instant::now();

    let response = client()
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 504);
    assert_eq!(
        response.json::<serde_json::Value>().await.expect("json")["error"],
        "upstream_timeout",
    );

    // The client waited the route's timeout, not the client's own.
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the request took {:?}",
        started.elapsed(),
    );

    // The request did reach the upstream; it just never came back.
    assert_eq!(upstream.requests().len(), 1);
}

#[tokio::test]
async fn an_upstream_leaves_the_pool_and_the_route_keeps_serving() {
    let healthy = Upstream::start("healthy", Behaviour::Reply).await;

    let closed = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let dead = closed.local_addr().expect("has an address");
    drop(closed);

    let gate = Gate::start(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstreams = ["http://{dead}", "{}"]

          [route.health]
          interval_seconds = 60
          unhealthy_after = 1
          healthy_after = 1
    "#,
        healthy.url(),
    ))
    .await;

    let client = client();

    // Enough requests that round-robin would have hit the dead upstream
    // several times if it were still in the pool.
    let mut statuses = Vec::new();

    for _ in 0..6 {
        let response = client
            .get(gate.url("/"))
            .header("host", "api.test")
            .send()
            .await
            .expect("sends");

        statuses.push(response.status().as_u16());
    }

    // The first attempt on the dead member fails and evicts it; everything
    // after that is served.
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        5,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|status| **status == 502).count(),
        1,
        "{statuses:?}"
    );

    let entry = gate.gateway.table();
    let entry = entry.entries().first().expect("one route");

    assert_eq!(entry.pool.healthy_count(), 1);
}

#[tokio::test]
async fn every_upstream_out_of_the_pool_is_a_503() {
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let dead = closed.local_addr().expect("has an address");
    drop(closed);

    let gate = Gate::start(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstream = "http://{dead}"

          [route.health]
          interval_seconds = 60
          unhealthy_after = 1
          healthy_after = 1
    "#,
    ))
    .await;

    let client = client();

    let first = client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    assert_eq!(first.status(), 502, "the first attempt is a real attempt");

    let second = client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    // Now that the member is out of the pool the gateway answers at once
    // rather than spending the connect timeout again.
    assert_eq!(second.status(), 503);
    assert_eq!(
        second.json::<serde_json::Value>().await.expect("json")["error"],
        "no_healthy_upstream",
    );
}

#[tokio::test]
async fn two_upstreams_are_served_in_turn() {
    let one = Upstream::start("one", Behaviour::Reply).await;
    let two = Upstream::start("two", Behaviour::Reply).await;

    let gate = Gate::start(&format!(
        r#"
        [listen]
        addr = "127.0.0.1:0"

        [[route]]
        host = "api.test"
        upstreams = ["{}", "{}"]
    "#,
        one.url(),
        two.url(),
    ))
    .await;

    let client = client();
    let mut served = Vec::new();

    for _ in 0..4 {
        let body: serde_json::Value = client
            .get(gate.url("/"))
            .header("host", "api.test")
            .send()
            .await
            .expect("sends")
            .json()
            .await
            .expect("json");

        served.push(body["upstream"].as_str().unwrap_or_default().to_owned());
    }

    assert_eq!(served, ["one", "two", "one", "two"]);
}

#[tokio::test]
async fn the_admin_listener_serves_metrics_and_a_health_probe() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start_with_admin(&one_route(&upstream.url()), true).await;

    let client = client();

    client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends");

    client
        .get(gate.url("/"))
        .header("host", "nothing.test")
        .send()
        .await
        .expect("sends");

    let health = client
        .get(gate.admin_url("/healthz"))
        .send()
        .await
        .expect("sends");

    assert_eq!(health.status(), 200);
    assert_eq!(health.text().await.expect("text"), "ok\n");

    let metrics = client
        .get(gate.admin_url("/metrics"))
        .send()
        .await
        .expect("sends");

    assert_eq!(metrics.status(), 200);

    let text = metrics.text().await.expect("text");

    assert!(text.contains("wident_gate_requests_total 2"), "{text}");
    assert!(text.contains("wident_gate_no_route_total 1"), "{text}");
    assert!(text.contains("wident_gate_responses_2xx_total 1"), "{text}");
    assert!(text.contains("wident_gate_responses_4xx_total 1"), "{text}");
    assert!(
        text.contains(r#"wident_gate_upstreams_healthy{route="api.test/"} 1"#),
        "{text}",
    );
}

#[tokio::test]
async fn the_admin_listener_serves_nothing_else() {
    let upstream = Upstream::start("one", Behaviour::Reply).await;
    let gate = Gate::start_with_admin(&one_route(&upstream.url()), true).await;

    let response = client()
        .get(gate.admin_url("/"))
        .send()
        .await
        .expect("sends");

    assert_eq!(response.status(), 404);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_reload_swaps_the_table_without_dropping_the_listener() {
    let before = Upstream::start("before", Behaviour::Reply).await;
    let after = Upstream::start("after", Behaviour::Reply).await;

    let gate = Gate::start(&one_route(&before.url())).await;
    let client = client();

    let first: serde_json::Value = client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends")
        .json()
        .await
        .expect("json");

    assert_eq!(first["upstream"], "before");

    let config = Config::parse(&one_route(&after.url())).expect("valid");
    gate.gateway
        .replace_table(Table::build(&config, Instant::now()).expect("builds"));

    let second: serde_json::Value = client
        .get(gate.url("/"))
        .header("host", "api.test")
        .send()
        .await
        .expect("sends")
        .json()
        .await
        .expect("json");

    // The same client, on the same connection, now reaches the new upstream.
    assert_eq!(second["upstream"], "after");
}

#[tokio::test]
async fn a_request_in_flight_finishes_after_the_shutdown_signal() {
    let upstream = Upstream::start("slow", Behaviour::Slow(Duration::from_millis(300))).await;
    let gate = Gate::start(&one_route(&upstream.url())).await;

    let client = client();
    let url = gate.url("/");

    let request = tokio::spawn(async move {
        client
            .get(url)
            .header("host", "api.test")
            .send()
            .await
            .expect("sends")
            .status()
            .as_u16()
    });

    // Long enough for the request to have reached the upstream, which is
    // where it will sit for another 200ms.
    tokio::time::sleep(Duration::from_millis(100)).await;

    gate.shutdown.send(true).expect("the receiver is alive");

    assert_eq!(
        request.await.expect("the task finished"),
        200,
        "a request already in flight was dropped by the shutdown",
    );
}

# Wident Gate

A reverse proxy and rate limiter for services that sit behind one address. It terminates TLS, limits each client with a token bucket, keeps failing upstreams out of the pool, and writes one JSON line per request. The routing table reloads on `SIGHUP` without dropping a connection.

<p align="center">
  <a href="https://webdirect.dev"><img src="docs/logos/webdirect.png" alt="WebDirect" height="72"></a>
  &nbsp;&nbsp;
  <a href="https://teninvent.ro"><img src="docs/logos/teninvent.png" alt="TEN INVENT" height="72"></a>
</p>

<p align="center">
  Created by <a href="https://webdirect.dev">WebDirect</a> and <a href="https://teninvent.ro">TEN INVENT</a>.<br>
  Contact <a href="mailto:office@webdirect.dev">office@webdirect.dev</a>
  · <a href="mailto:office@teninvent.ro">office@teninvent.ro</a>
</p>

Built on `hyper` and `tokio`. Nothing is buffered: a request body goes to the upstream as it arrives and the response comes back the same way, so a large upload or a streamed response costs the gateway no memory and adds nothing to time-to-first-byte.

## What it does

- **TLS termination** with `rustls`. TLS 1.3 by default; `min_tls_version = "1.2"` if something old has to connect. The certificate is re-read on `SIGHUP`, so a renewal needs no restart.
- **Mutual TLS per host, on a shared port.** A client certificate is verified during the handshake, before any path is known — so the gateway reads the SNI name out of the ClientHello and picks the server configuration for that host. One port serves a host that demands a client certificate and a host that does not. The subject reaches the backend as `X-Client-Cert-Subject`.
- **Token buckets per client address, configured per route.** `burst` and `per_second`, with fractional rates. Both the allowed and the refused response carry `X-RateLimit-Limit` and `X-RateLimit-Remaining`; a refusal also carries `Retry-After`.
- **Active health checks.** A member leaves the pool after a run of failed probes and returns after a run of good ones. Traffic is round-robin over whatever is in the pool; with nothing in it the route answers 503 rather than spending a connect timeout per request.
- **Reloads that cannot break the listener.** `SIGHUP` builds the whole new table first and swaps it in only if it built. A typo leaves the running table serving and says so on stderr.
- **A JSON access log on stdout** and **Prometheus metrics on a separate listener**. Diagnostics go to stderr, so `wident-gate … | jq` works.
- `#![forbid(unsafe_code)]` on the crate. The only `unsafe` in the tree is inside dependencies.

## What it does not do

Worth knowing before you put it in front of something:

- **No protocol upgrades.** A request carrying `Upgrade` gets a 501, so websockets do not pass through. It is refused visibly rather than half-forwarded.
- **HTTP/1.1 to the upstream.** A client may speak HTTP/2 to the gateway; the hop to an `http://` upstream is HTTP/1.1. For an `https://` upstream it is whatever ALPN negotiates on that connection.
- **No path rewriting.** An upstream is a scheme, a host and a port; the request's own path and query are forwarded unchanged. An upstream with a path in it is refused at load rather than silently ignored.
- **No retries.** A failed request is a 502 to the client. It is recorded against the upstream, which is what eventually takes it out of the pool, but the request itself is not sent again.
- **The rate limit is per process.** Two gateways in front of the same service allow twice the configured rate. There is no shared counter.
- **The admin listener has no authentication.** Bind it to loopback or to a network only the operator can reach.
- **No OpenTelemetry.** Metrics are Prometheus text on the admin listener; traces are not emitted.
- **No request body limit and no response caching.**
- **`X-Forwarded-For` is appended to, not replaced.** Whatever a client sent is kept and the address the gateway actually read goes last, so a backend should trust the last entry and nothing before it. `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Client-Cert-Subject` are statements about this hop, so anything a client sent under those names is dropped first.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo, to build from source
- A TLS certificate and key, or something in front that terminates TLS

## Install

Not on crates.io yet, so it builds from source:

```sh
cargo install --git https://github.com/widentonline/wident-gate
```

There are no release binaries yet either.

## Configure

```toml
# gate.toml
[listen]
addr = "0.0.0.0:8443"
tls = { cert = "/etc/tls/fullchain.pem", key = "/etc/tls/privkey.pem" }
min_tls_version = "1.3"            # the default; "1.2" also allows TLS 1.2

[admin]                            # off unless configured
addr = "127.0.0.1:9901"            # /metrics and /healthz, unauthenticated

[[route]]
host = "api.example.com"           # omit to match any host
path = "/v1"                       # prefix, on a segment boundary; default "/"
upstream = "http://127.0.0.1:9000"
upstream_timeout_seconds = 30

  [route.rate_limit]
  burst = 40
  per_second = 10

  [route.mtls]
  client_ca = "/etc/tls/clients-ca.pem"

[[route]]
host = "api.example.com"
path = "/v1/reports"               # the longer prefix wins
upstreams = [                      # round-robin over the healthy ones
  "http://10.0.0.11:9000",
  "http://10.0.0.12:9000",
]

  [route.health]
  path = "/healthz"
  interval_seconds = 5
  timeout_seconds = 2
  unhealthy_after = 3
  healthy_after = 2

[log]
access = true
```

```sh
wident-gate --config /etc/wident-gate/gate.toml
wident-gate --config /etc/wident-gate/gate.toml --check   # validate and exit
kill -HUP $(pgrep -x wident-gate)                         # reload
```

Every start prints the configuration as the process understood it, including a warning when nothing is limited or TLS is off. An unknown key in the file is an error, not something ignored: a rate limit that is silently not applied is only discovered under load.

### Matching

Two rules, and no third:

1. A route that names a host beats a route that does not, whatever their paths.
2. Among equally specific routes, the longest path prefix wins.

A prefix matches on a segment boundary, so `/v1` covers `/v1` and `/v1/orders` but never `/v12`. Declaration order never decides a match — two routes on the same host and path are refused at load, so there is nothing left for order to break the tie on.

Because a client certificate is requested during the handshake, `[route.mtls]` is a property of the route's **host**. Two routes on one host with different `client_ca` values are refused at load, and a route with `[route.mtls]` but no `host` is too.

### What a route answers

| Status | `error` | When |
| --- | --- | --- |
| 404 | `no_route` | No route matches the host and path |
| 403 | `mtls_required` | The route wants a client certificate and the connection has none |
| 429 | `rate_limited` | The client is over the route's bucket |
| 501 | `upgrade_unsupported` | The request asked for a protocol upgrade |
| 502 | `upstream_error` | The upstream could not be reached |
| 503 | `no_healthy_upstream` | Every upstream for the route is out of the pool |
| 504 | `upstream_timeout` | The upstream did not answer inside `upstream_timeout_seconds` |

Each is JSON: `{"error":"rate_limited","detail":"…"}`.

## Access log

One object per request on stdout. A field that would be null is left out rather than written empty.

```json
{"ts":"2026-12-03T01:54:08.039Z","remote_ip":"198.51.100.7","method":"GET","path":"/v1/orders","status":200,"duration_ms":0.5,"host":"api.example.com","route":"api.example.com/v1","upstream":"http://10.0.0.11:9000"}
{"ts":"2026-12-03T01:54:08.112Z","remote_ip":"198.51.100.7","method":"GET","path":"/v1/orders","status":429,"duration_ms":0.021,"host":"api.example.com","route":"api.example.com/v1","refused":"rate_limited"}
```

`refused` names why the gateway answered instead of the upstream: `no_route`, `mtls_required`, `rate_limited`, `upgrade_unsupported`, `no_healthy_upstream`, `upstream_error`, `upstream_timeout`.

## Metrics

`GET /metrics` on the admin listener, in the Prometheus text format: `wident_gate_requests_total`, the four response classes, `wident_gate_rate_limited_total`, `wident_gate_no_route_total`, `wident_gate_mtls_refused_total`, `wident_gate_no_healthy_upstream_total`, `wident_gate_upstream_errors_total`, `wident_gate_upstream_timeouts_total`, `wident_gate_upgrades_refused_total`, `wident_gate_tls_handshake_failures_total`, `wident_gate_reloads_total`, `wident_gate_reload_failures_total`, and the gauges `wident_gate_upstreams_healthy` and `wident_gate_upstreams_total`, labelled by route.

`GET /healthz` returns `ok`.

## Measured throughput

Measured with the load generator and the upstream in this repository, so it can be repeated:

```sh
cargo run --release --example upstream -- 127.0.0.1:9020
cargo run --release --example loadgen -- http://127.0.0.1:8899/v1 \
    --connections 64 --duration 10 --host api.example.com
```

On an Apple M4 (10 cores, 32 GB, macOS 27.2.1), 64 keep-alive connections for 10 seconds, with the load generator, the gateway and the upstream all on the same machine:

| | requests/sec | p50 | p99 |
| --- | --- | --- | --- |
| The upstream on its own, no gateway | 202,294 | 0.30 ms | 0.68 ms |
| Through the gateway | 98,288 | 0.62 ms | 1.37 ms |
| Through the gateway, rate limiting on | 99,078 | 0.62 ms | 1.31 ms |
| Through the gateway, TLS 1.3 and rate limiting | 97,816 | 0.63 ms | 1.36 ms |

What the numbers say: the token bucket costs nothing measurable, and neither does TLS 1.3 on hardware with crypto instructions. What they do not say: this is three processes competing for ten cores, so the figure is a floor for the gateway rather than a capacity for a node. TLS *handshakes* are not measured at all — the connections are opened once and reused.

## Environment

| Variable | Effect |
| --- | --- |
| `WIDENT_GATE_LOG` | The `tracing` filter for stderr; `info` by default. `WIDENT_GATE_LOG=debug` shows failed handshakes and connections that ended early. |

Exit codes: `0` on a clean shutdown, `2` when the configuration, a certificate or a listener is the reason the process did not start.

## Shutdown and reload

`SIGTERM` or `Ctrl-C` stops accepting connections, tells each connection to finish its current request and close, and waits up to `--shutdown-grace-seconds` (25 by default) for them.

`SIGHUP` rebuilds the table and the TLS configuration from the file. A reload that cannot be built is refused and counted. `listen.addr` and `admin.addr` cannot change on a reload — a listener cannot be rebound without dropping what is on it — so those are refused too, with a line saying to restart instead.

## Tests

```sh
cargo test                            # 80 tests
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

The end-to-end tests assert on the bytes the upstream received, not on what the gateway returned: a proxy that rewrote its own copy of a request and forwarded the original would pass any test that only looked at the response. The TLS tests generate their own certificate chain, so nothing in the repository expires and no key is committed.

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## Status

v0.1.0. The features above are implemented and tested; the list of what it does not do is as much a part of the description as the list of what it does. Not published to crates.io, and no release binaries yet.

## License

MIT or Apache-2.0, at your option.

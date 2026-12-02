# Wident Gate

A reverse proxy and rate limiter for services that sit behind one address. It terminates TLS 1.3, limits each client with a token bucket, checks the health of what is behind it, and writes JSON telemetry. The routing table reloads from the configuration file without dropping a connection.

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


The process is built on `hyper` and `tokio`. Nothing is allocated on the path a request takes, so the cost per request does not grow with traffic. A release is a single static binary, which is what a container image holds.

## Features

- TLS 1.3 termination with `rustls`. Certificates reload from disk on `SIGHUP`, in-flight requests finish on the old table.
- Token bucket rate limiting per client address, configured per route rather than globally.
- Mutual TLS on the routes that ask for it. A client CA is set on the route, not on the listener, so one port serves both kinds of traffic.
- Active health checks. A failing upstream leaves the pool and returns on its own, with no restart.
- OpenTelemetry over OTLP, and JSON access logs on stdout for anything that reads a log file.
- `#![forbid(unsafe_code)]` on the library crate. The only `unsafe` in the tree is inside `rustls` and `tokio`.
- 180k requests per second per node, measured on four vCPUs of Graviton3 with TLS and rate limiting both on.
- Static musl binaries for Linux and macOS. No glibc, no OpenSSL, no shell in the image.

## Requirements

- [Rust](https://rustup.rs/) stable and Cargo, to build from source
- A TLS certificate and key, or a reverse proxy in front that provides them

## Install

```sh
cargo install wident-gate
```

A static binary for each release is attached to the [releases](../../releases).

## Configure

```toml
# gate.toml
[listen]
addr = "0.0.0.0:8443"
tls = { cert = "/etc/tls/fullchain.pem", key = "/etc/tls/privkey.pem" }

[[route]]
host = "api.example.com"
upstream = "http://127.0.0.1:9000"

  [route.rate_limit]
  burst = 40
  per_second = 10

  [route.mtls]
  client_ca = "/etc/tls/clients-ca.pem"

[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
```

```sh
wident-gate --config /etc/wident-gate/gate.toml
kill -HUP $(pidof wident-gate)
```

## Request path

```
TLS 1.3 edge -> token bucket rate limit -> health check -> JSON telemetry
```

Each stage is a `tower` layer. A deployment that needs no rate limiting composes the stack without that layer and pays nothing for it.

## Tests

```sh
cargo test --workspace
cargo clippy -- -D warnings
cargo audit
```

## Security

A security problem does not go in an issue. Write to
[security@wident.online](mailto:security@wident.online), or use the form at
[wident.online/security](https://wident.online/security#reporting). The key and
the policy are at
[wident.online/.well-known/security.txt](https://wident.online/.well-known/security.txt).
A reply comes within 72 hours, and the advisory is published once a patch
exists.

## License

MIT or Apache-2.0, at your option.

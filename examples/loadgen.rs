//! The load generator used for the numbers in the README.
//!
//! It holds `--connections` keep-alive connections open and sends one
//! request at a time on each for `--duration` seconds, recording every
//! latency rather than only the mean — a proxy's mean tells you very little
//! and its tail tells you most of it.
//!
//!     cargo run --release --example loadgen -- http://127.0.0.1:8899/v1 \
//!         --connections 64 --duration 10 --host api.test

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

#[derive(Debug, Parser)]
struct Args {
    /// The address to connect to, as a URL: http://127.0.0.1:8899/v1
    url: String,

    #[arg(long, default_value_t = 64)]
    connections: usize,

    #[arg(long, default_value_t = 10)]
    duration: u64,

    /// The Host header to send, when it differs from the address.
    #[arg(long)]
    host: Option<String>,

    /// The certificate authority to trust, for an https URL.
    #[arg(long)]
    ca: Option<PathBuf>,

    /// The SNI name to ask for, when it differs from the address.
    #[arg(long)]
    sni: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let uri: hyper::Uri = args.url.parse()?;
    let tls = uri.scheme_str() == Some("https");

    let authority = uri
        .authority()
        .ok_or("the URL needs a host and a port")?
        .to_string();

    let path = uri
        .path_and_query()
        .map(ToString::to_string)
        .unwrap_or_else(|| "/".to_owned());
    let host = args.host.clone().unwrap_or_else(|| authority.clone());
    let sni = args
        .sni
        .clone()
        .unwrap_or_else(|| host.split(':').next().unwrap_or("localhost").to_owned());

    let connector = if tls {
        let mut roots = rustls::RootCertStore::empty();

        if let Some(ca) = &args.ca {
            let file = std::fs::File::open(ca)?;

            for certificate in rustls_pemfile::certs(&mut std::io::BufReader::new(file)) {
                roots.add(certificate?)?;
            }
        }

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();

        Some(tokio_rustls::TlsConnector::from(Arc::new(config)))
    } else {
        None
    };

    let deadline = Instant::now() + Duration::from_secs(args.duration);
    let mut workers = Vec::with_capacity(args.connections);

    for _ in 0..args.connections {
        let authority = authority.clone();
        let path = path.clone();
        let host = host.clone();
        let sni = sni.clone();
        let connector = connector.clone();

        workers.push(tokio::spawn(async move {
            let mut latencies: Vec<u64> = Vec::with_capacity(100_000);
            let mut errors = 0_u64;

            while Instant::now() < deadline {
                let stream = match TcpStream::connect(&authority).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        if errors == 0 {
                            eprintln!("first failure: connect: {error}");
                        }

                        errors += 1;
                        continue;
                    }
                };

                let _ = stream.set_nodelay(true);

                let served = match &connector {
                    None => run(TokioIo::new(stream), &path, &host, deadline, &mut latencies).await,
                    Some(connector) => {
                        let name = match rustls_pki_types::ServerName::try_from(sni.clone()) {
                            Ok(name) => name,
                            Err(error) => {
                                eprintln!("the SNI name is not usable: {error}");
                                errors += 1;
                                break;
                            }
                        };

                        match connector.connect(name, stream).await {
                            Ok(stream) => {
                                run(TokioIo::new(stream), &path, &host, deadline, &mut latencies)
                                    .await
                            }
                            Err(error) => Err(format!("tls: {error}")),
                        }
                    }
                };

                if let Err(reason) = served {
                    if errors == 0 {
                        eprintln!("first failure: {reason}");
                    }

                    errors += 1;
                }
            }

            (latencies, errors)
        }));
    }

    let mut latencies = Vec::new();
    let mut errors = 0_u64;

    for worker in workers {
        let (mut theirs, their_errors) = worker.await?;
        latencies.append(&mut theirs);
        errors += their_errors;
    }

    latencies.sort_unstable();

    let total = latencies.len() as f64;
    let seconds = args.duration as f64;

    println!("connections   {}", args.connections);
    println!("duration      {}s", args.duration);
    println!("requests      {}", latencies.len());
    println!("errors        {errors}");
    println!("requests/sec  {:.0}", total / seconds);

    for (label, quantile) in [("p50", 0.50), ("p90", 0.90), ("p99", 0.99)] {
        println!(
            "{label}           {:.3} ms",
            micros_at(&latencies, quantile) / 1_000.0
        );
    }

    println!(
        "max           {:.3} ms",
        latencies.last().copied().unwrap_or(0) as f64 / 1_000.0,
    );

    Ok(())
}

/// Sends requests on one connection until the deadline.
async fn run<I>(
    io: TokioIo<I>,
    path: &str,
    host: &str,
    deadline: Instant,
    latencies: &mut Vec<u64>,
) -> Result<(), String>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|error| format!("handshake: {error}"))?;

    tokio::spawn(async move {
        let _ = connection.await;
    });

    while Instant::now() < deadline {
        let request = Request::builder()
            .uri(path)
            .header("host", host)
            .body(Empty::<Bytes>::new())
            .map_err(|error| format!("request: {error}"))?;

        let started = Instant::now();

        let response = sender
            .send_request(request)
            .await
            .map_err(|error| format!("send: {error}"))?;
        let status = response.status();

        // The body is read to the end, because a proxy that streams is only
        // measured honestly once the whole response has arrived.
        response
            .into_body()
            .collect()
            .await
            .map_err(|error| format!("body: {error}"))?;

        if !status.is_success() {
            return Err(format!("status: {status}"));
        }

        latencies.push(started.elapsed().as_micros() as u64);
    }

    Ok(())
}

fn micros_at(sorted: &[u64], quantile: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }

    let index = ((sorted.len() as f64 - 1.0) * quantile).round() as usize;

    sorted[index] as f64
}

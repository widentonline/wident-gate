//! The accept loops: one for the traffic listener, one for the admin
//! listener.
//!
//! The TLS handshake happens here rather than in [`crate::proxy`], because
//! what it produces — whether the connection was TLS at all, and which
//! client certificate it verified — belongs to the connection and not to any
//! one request on it.
//!
//! Shutdown has two halves. Each connection is told to stop taking new
//! requests as soon as the signal arrives, and the loop then waits for the
//! connection tasks to end: every task holds a sender on one channel, so the
//! receiver reads end-of-channel exactly when the last connection is gone.
//! There is no polling and no sleeping in the common case.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::LazyConfigAcceptor;

use crate::proxy::{Connection, Gateway};
use crate::tls::{describe_client_certificate, TlsConfigs};

/// How long a connection has to finish its TLS handshake. Without a bound, a
/// connection that opens and then says nothing holds a task indefinitely.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves the traffic listener until `shutdown` is set, then waits up to
/// `grace` for the requests already in flight.
///
/// `tls` is read per connection rather than captured once, so a reload that
/// brings in a renewed certificate applies to the next connection without
/// the listener being rebound.
pub async fn traffic(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    tls: Arc<ArcSwapOption<TlsConfigs>>,
    mut shutdown: watch::Receiver<bool>,
    grace: Duration,
) {
    let builder = Arc::new(auto::Builder::new(TokioExecutor::new()));
    let (alive, mut all_gone) = mpsc::channel::<()>(1);

    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = shutdown.changed() => break,
        };

        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                // A failed accept is usually one descriptor short of the
                // limit, not a reason to stop serving everything else.
                tracing::warn!(%error, "a connection could not be accepted");
                continue;
            }
        };

        let gateway = Arc::clone(&gateway);
        let builder = Arc::clone(&builder);
        let configs = tls.load_full();
        let shutdown = shutdown.clone();

        // Held for as long as this connection is being served. Nothing is
        // ever sent on it: its purpose is to keep the channel open.
        let alive = alive.clone();

        tokio::spawn(async move {
            let _alive = alive;
            let _ = stream.set_nodelay(true);

            serve_connection(stream, peer, configs, gateway, builder, shutdown).await;
        });
    }

    drop(listener);
    drop(alive);

    tokio::select! {
        _ = all_gone.recv() => tracing::info!("in-flight requests finished"),
        _ = tokio::time::sleep(grace) => {
            tracing::warn!(
                grace_seconds = grace.as_secs(),
                "requests were still in flight when the grace period ran out",
            );
        }
    }
}

/// One connection, with or without TLS.
async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    configs: Option<Arc<TlsConfigs>>,
    gateway: Arc<Gateway>,
    builder: Arc<auto::Builder<TokioExecutor>>,
    shutdown: watch::Receiver<bool>,
) {
    let Some(configs) = configs else {
        serve_io(
            TokioIo::new(stream),
            Connection::plain(peer),
            gateway,
            builder,
            shutdown,
        )
        .await;

        return;
    };

    let handshake =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, peer, &configs)).await;

    let accepted = match handshake {
        Ok(Some(accepted)) => accepted,

        Ok(None) => {
            gateway
                .metrics
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);

            return;
        }

        Err(_elapsed) => {
            gateway
                .metrics
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);

            tracing::debug!(%peer, "the TLS handshake did not finish in time");

            return;
        }
    };

    serve_io(
        TokioIo::new(accepted.stream),
        accepted.connection,
        gateway,
        builder,
        shutdown,
    )
    .await;
}

struct Accepted {
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    connection: Connection,
}

/// Completes the handshake, choosing the `ServerConfig` from the SNI name in
/// the ClientHello. That choice is what makes a route's `[route.mtls]` work
/// on a port shared with routes that ask for no client certificate.
async fn handshake(
    stream: TcpStream,
    peer: SocketAddr,
    configs: &Arc<TlsConfigs>,
) -> Option<Accepted> {
    let accepting = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);

    let start = match accepting.await {
        Ok(start) => start,
        Err(error) => {
            tracing::debug!(%peer, %error, "the ClientHello could not be read");

            return None;
        }
    };

    let sni = start.client_hello().server_name().map(str::to_owned);
    let config = configs.for_sni(sni.as_deref());

    let stream = match start.into_stream(config).await {
        Ok(stream) => stream,
        Err(error) => {
            // A client that was asked for a certificate and had none fails
            // here. Debug rather than warn: it is the configured behaviour,
            // not a fault of the gateway's.
            tracing::debug!(%peer, sni = ?sni, %error, "the TLS handshake failed");

            return None;
        }
    };

    let client_subject = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(|certificate| Arc::from(describe_client_certificate(certificate).as_str()));

    Some(Accepted {
        stream,
        connection: Connection {
            peer,
            tls: true,
            client_subject,
        },
    })
}

async fn serve_io<I>(
    io: TokioIo<I>,
    connection: Connection,
    gateway: Arc<Gateway>,
    builder: Arc<auto::Builder<TokioExecutor>>,
    mut shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer = connection.peer;

    let service = service_fn(move |request| {
        let gateway = Arc::clone(&gateway);
        let connection = connection.clone();

        async move { Ok::<_, std::convert::Infallible>(gateway.handle(request, &connection).await) }
    });

    let mut served = std::pin::pin!(builder.serve_connection(io, service));

    let result = tokio::select! {
        result = served.as_mut() => result,

        _ = shutdown.changed() => {
            // Finishes the request in flight and closes the connection
            // rather than taking another one on it.
            served.as_mut().graceful_shutdown();

            served.await
        }
    };

    if let Err(error) = result {
        tracing::debug!(%peer, %error, "the connection ended early");
    }
}

/// Serves the admin listener: `/metrics` and `/healthz`, plain HTTP, with no
/// authentication — see [`crate::config::Admin`] for where to bind it.
pub async fn admin(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    mut shutdown: watch::Receiver<bool>,
) {
    let builder = Arc::new(auto::Builder::new(TokioExecutor::new()));

    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = shutdown.changed() => break,
        };

        let Ok((stream, peer)) = accepted else {
            continue;
        };

        let gateway = Arc::clone(&gateway);
        let builder = Arc::clone(&builder);

        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let gateway = Arc::clone(&gateway);

                async move { Ok::<_, std::convert::Infallible>(gateway.admin(&request)) }
            });

            if let Err(error) = builder
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                tracing::debug!(%peer, %error, "an admin connection ended early");
            }
        });
    }
}

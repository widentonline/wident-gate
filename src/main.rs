//! The binary: parse the arguments, bind the listeners, and hold the
//! signals.
//!
//! Diagnostics go to stderr through `tracing`. The access log goes to stdout
//! as JSON, so the two streams never interleave and `wident-gate … | jq` is
//! a sensible thing to type.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use clap::Parser;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use wident_gate::config::Config;
use wident_gate::health;
use wident_gate::proxy::Gateway;
use wident_gate::router::Table;
use wident_gate::serve;
use wident_gate::tls::TlsConfigs;

/// A reverse proxy and rate limiter.
#[derive(Debug, Parser)]
#[command(name = "wident-gate", version, about, long_about = None)]
struct Cli {
    /// The configuration file.
    #[arg(long, short, value_name = "PATH")]
    config: PathBuf,

    /// Validate the configuration, print what it would do, and exit. Nothing
    /// is bound and no traffic is served.
    #[arg(long)]
    check: bool,

    /// How long to wait for in-flight requests after a shutdown signal.
    #[arg(long, value_name = "SECONDS", default_value_t = 25)]
    shutdown_grace_seconds: u64,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("WIDENT_GATE_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let started = Instant::now();

    let (config, table, tls) = match load(&cli.config, started) {
        Ok(loaded) => loaded,
        Err(message) => {
            eprintln!("{message}");

            return ExitCode::from(2);
        }
    };

    describe(&config, tls.as_ref());

    if cli.check {
        println!("the configuration is valid");

        return ExitCode::SUCCESS;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("the runtime could not be started: {error}");

            return ExitCode::from(2);
        }
    };

    runtime.block_on(run(cli, config, table, tls))
}

type Loaded = (Config, Table, Option<TlsConfigs>);

fn load(path: &Path, now: Instant) -> Result<Loaded, String> {
    let config = Config::load(path).map_err(|error| error.to_string())?;
    let table = Table::build(&config, now).map_err(|error| error.to_string())?;
    let tls = TlsConfigs::load(&config).map_err(|error| error.to_string())?;

    Ok((config, table, tls))
}

async fn run(cli: Cli, config: Config, table: Table, tls: Option<TlsConfigs>) -> ExitCode {
    let listen_addr = config.listen.addr;
    let admin_addr = config.admin.as_ref().map(|admin| admin.addr);

    let gateway = Arc::new(Gateway::new(table, config.log.access));
    let tls = Arc::new(ArcSwapOption::from(tls.map(Arc::new)));

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("{listen_addr} could not be bound: {error}");

            return ExitCode::from(2);
        }
    };

    let admin_listener = match admin_addr {
        None => None,
        Some(addr) => match TcpListener::bind(addr).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                eprintln!("the admin address {addr} could not be bound: {error}");

                return ExitCode::from(2);
            }
        },
    };

    let (shutdown, watch_shutdown) = watch::channel(false);

    health::spawn(
        Arc::clone(&gateway),
        gateway.table(),
        watch_shutdown.clone(),
    );

    if let Some(admin_listener) = admin_listener {
        tokio::spawn(serve::admin(
            admin_listener,
            Arc::clone(&gateway),
            watch_shutdown.clone(),
        ));
    }

    let traffic = tokio::spawn(serve::traffic(
        listener,
        Arc::clone(&gateway),
        Arc::clone(&tls),
        watch_shutdown.clone(),
        Duration::from_secs(cli.shutdown_grace_seconds),
    ));

    tracing::info!(%listen_addr, admin = ?admin_addr, "serving");

    let reloads = tokio::spawn(reload_on_hangup(
        cli.config.clone(),
        Arc::clone(&gateway),
        Arc::clone(&tls),
        listen_addr,
        admin_addr,
        watch_shutdown.clone(),
    ));

    wait_for_shutdown().await;

    tracing::info!("shutting down");
    let _ = shutdown.send(true);

    reloads.abort();
    let _ = traffic.await;

    ExitCode::SUCCESS
}

/// Rebuilds the table on `SIGHUP`.
///
/// A reload that cannot be built leaves the running table alone. That is the
/// whole point of doing the work before the swap: a typo in the file must not
/// be able to take the listener down.
async fn reload_on_hangup(
    path: PathBuf,
    gateway: Arc<Gateway>,
    tls: Arc<ArcSwapOption<TlsConfigs>>,
    listen_addr: SocketAddr,
    admin_addr: Option<SocketAddr>,
    shutdown: watch::Receiver<bool>,
) {
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(hangup) => hangup,
        Err(error) => {
            tracing::warn!(%error, "SIGHUP could not be handled; reloading is unavailable");

            return;
        }
    };

    loop {
        if hangup.recv().await.is_none() {
            return;
        }

        tracing::info!(path = %path.display(), "reloading");

        let loaded = load(&path, Instant::now());

        let (config, table, new_tls) = match loaded {
            Ok(loaded) => loaded,
            Err(message) => {
                gateway
                    .metrics
                    .reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(%message, "the reload was refused; the running table is unchanged");

                continue;
            }
        };

        // A listener cannot be rebound without dropping the connections on
        // it, so an address change is refused rather than half-applied.
        if config.listen.addr != listen_addr {
            gateway
                .metrics
                .reload_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                running = %listen_addr,
                wanted = %config.listen.addr,
                "listen.addr cannot change on a reload; restart to move the listener",
            );

            continue;
        }

        if config.admin.as_ref().map(|admin| admin.addr) != admin_addr {
            gateway
                .metrics
                .reload_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::error!("admin.addr cannot change on a reload; restart to move it");

            continue;
        }

        gateway.replace_table(table);
        tls.store(new_tls.map(Arc::new));

        // The old generation's probes see a new table pointer and end
        // themselves; these are the probes for what is now running.
        health::spawn(Arc::clone(&gateway), gateway.table(), shutdown.clone());

        tracing::info!(
            routes = gateway.table().entries().len(),
            "the new table is serving",
        );
    }
}

async fn wait_for_shutdown() {
    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "SIGTERM could not be handled");

                // Nothing to wait for, but returning would shut the process
                // down immediately.
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
}

/// Prints what the configuration means, every start and every `--check`.
///
/// The warnings are the point: a gateway with no TLS and no rate limit will
/// serve traffic quite happily, and the operator should be told rather than
/// left to find out.
fn describe(config: &Config, tls: Option<&TlsConfigs>) {
    eprintln!("wident-gate {}", env!("CARGO_PKG_VERSION"));
    eprintln!("  listen        {}", config.listen.addr);

    match (&config.listen.tls, tls) {
        (Some(listener_tls), Some(configs)) => {
            eprintln!(
                "  tls           {} (minimum TLS {})",
                listener_tls.cert.display(),
                match config.listen.min_tls_version {
                    wident_gate::config::TlsVersion::Tls13 => "1.3",
                    wident_gate::config::TlsVersion::Tls12 => "1.2",
                },
            );

            if configs.mtls_hosts() > 0 {
                eprintln!(
                    "  client certs  required on {} host(s)",
                    configs.mtls_hosts(),
                );
            }
        }
        _ => eprintln!("  tls           off — WARNING: traffic is served in the clear"),
    }

    match &config.admin {
        Some(admin) => eprintln!("  admin         {} (/metrics, /healthz)", admin.addr),
        None => eprintln!("  admin         off"),
    }

    eprintln!(
        "  access log    {}",
        if config.log.access {
            "stdout, JSON"
        } else {
            "off"
        },
    );

    eprintln!("  routes");

    for route in &config.routes {
        let limit = match &route.rate_limit {
            Some(limit) => format!("{} burst, {}/s", limit.burst, limit.per_second),
            None => "no rate limit".to_owned(),
        };

        let health = match &route.health {
            Some(health) => format!("probe {} every {}s", health.path, health.interval_seconds),
            None => "no health checks".to_owned(),
        };

        eprintln!(
            "    {} -> {} [{limit}] [{health}]{}",
            route.describe(),
            route.upstream_list().join(", "),
            if route.mtls.is_some() { " [mtls]" } else { "" },
        );
    }

    if config.routes.iter().all(|route| route.rate_limit.is_none()) {
        eprintln!("  WARNING: no route has a rate limit, so nothing is limited");
    }
}

//! TLS termination, and mutual TLS chosen per SNI name.
//!
//! A client certificate is requested during the handshake, which happens
//! before the request line is read — so the gateway cannot decide on a path.
//! What it can do is read the ClientHello, take the SNI name out of it, and
//! pick the `ServerConfig` for that host. That is what makes
//! `[route.mtls]` per route work on one port: the route's host is the SNI
//! name, and [`crate::Config`] refuses a file where two routes on one host
//! disagree about the client authority.

use std::collections::HashMap;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::config::{Config, TlsVersion};

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{path} could not be read: {origin}")]
    Read {
        path: PathBuf,
        #[source]
        origin: std::io::Error,
    },

    #[error("{0} holds no certificate")]
    NoCertificate(PathBuf),

    #[error("{0} holds no private key; it must be PKCS#8, PKCS#1 or SEC1 PEM")]
    NoPrivateKey(PathBuf),

    #[error("the certificate in {path} and the key in {key} do not make a usable pair: {origin}")]
    Pair {
        path: PathBuf,
        key: PathBuf,
        #[source]
        origin: rustls::Error,
    },

    #[error("the client authority bundle {path} is not usable: {origin}")]
    ClientAuthority {
        path: PathBuf,
        #[source]
        origin: rustls::Error,
    },

    #[error("the client authority bundle {0} holds no certificate")]
    EmptyClientAuthority(PathBuf),

    #[error("the TLS versions asked for are not supported by this build: {0}")]
    Provider(#[source] rustls::Error),

    #[error("the client verifier for {path} could not be built: {origin}")]
    Verifier {
        path: PathBuf,
        #[source]
        origin: rustls::server::VerifierBuilderError,
    },
}

/// The server configurations this listener can hand a connection, chosen by
/// SNI name.
#[derive(Debug)]
pub struct TlsConfigs {
    /// Used when the SNI name asks for no client certificate, and when there
    /// is no SNI name at all.
    default: Arc<ServerConfig>,

    /// One per host that has `[route.mtls]`.
    by_host: HashMap<String, Arc<ServerConfig>>,
}

impl TlsConfigs {
    /// Reads the certificate, the key and every client authority bundle the
    /// configuration names. Called again on reload, so a certificate that
    /// has been renewed on disk is picked up without a restart.
    pub fn load(config: &Config) -> Result<Option<Self>, TlsError> {
        let Some(tls) = &config.listen.tls else {
            return Ok(None);
        };

        let chain = read_certificates(&tls.cert)?;

        if chain.is_empty() {
            return Err(TlsError::NoCertificate(tls.cert.clone()));
        }

        let key = read_private_key(&tls.key)?;

        let versions: &[&rustls::SupportedProtocolVersion] = match config.listen.min_tls_version {
            TlsVersion::Tls13 => &[&rustls::version::TLS13],
            TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        };

        let mut default = server_builder(versions)?
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key.clone_key())
            .map_err(|origin| TlsError::Pair {
                path: tls.cert.clone(),
                key: tls.key.clone(),
                origin,
            })?;

        default.alpn_protocols = alpn();

        let mut by_host = HashMap::new();

        for (host, ca) in config.client_ca_by_host() {
            let verifier = client_verifier(&ca)?;

            let mut with_client_auth = server_builder(versions)?
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain.clone(), key.clone_key())
                .map_err(|origin| TlsError::Pair {
                    path: tls.cert.clone(),
                    key: tls.key.clone(),
                    origin,
                })?;

            with_client_auth.alpn_protocols = alpn();

            by_host.insert(host, Arc::new(with_client_auth));
        }

        Ok(Some(Self {
            default: Arc::new(default),
            by_host,
        }))
    }

    /// The configuration for a connection, by the SNI name in its
    /// ClientHello. A name that asks for no client certificate, or no name
    /// at all, gets the default — and a route that wanted a certificate then
    /// refuses the request with a 403, rather than the connection failing
    /// with something a client cannot read.
    pub fn for_sni(&self, sni: Option<&str>) -> Arc<ServerConfig> {
        sni.map(str::to_ascii_lowercase)
            .and_then(|host| self.by_host.get(&host).cloned())
            .unwrap_or_else(|| Arc::clone(&self.default))
    }

    pub fn mtls_hosts(&self) -> usize {
        self.by_host.len()
    }
}

/// A builder on the `ring` provider, named explicitly so that the library
/// does not depend on a process-level default having been installed.
fn server_builder(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>, TlsError> {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(versions)
        .map_err(TlsError::Provider)
}

/// HTTP/2 first, then HTTP/1.1. A client that offers neither gets HTTP/1.1,
/// which is what a connection with no ALPN is anyway.
fn alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let file = std::fs::File::open(path).map_err(|origin| TlsError::Read {
        path: path.to_path_buf(),
        origin,
    })?;

    rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|origin| TlsError::Read {
            path: path.to_path_buf(),
            origin,
        })
}

fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let file = std::fs::File::open(path).map_err(|origin| TlsError::Read {
        path: path.to_path_buf(),
        origin,
    })?;

    rustls_pemfile::private_key(&mut BufReader::new(file))
        .map_err(|origin| TlsError::Read {
            path: path.to_path_buf(),
            origin,
        })?
        .ok_or_else(|| TlsError::NoPrivateKey(path.to_path_buf()))
}

fn client_verifier(
    path: &Path,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsError> {
    let authorities = read_certificates(path)?;

    if authorities.is_empty() {
        return Err(TlsError::EmptyClientAuthority(path.to_path_buf()));
    }

    let mut roots = RootCertStore::empty();

    for authority in authorities {
        roots
            .add(authority)
            .map_err(|origin| TlsError::ClientAuthority {
                path: path.to_path_buf(),
                origin,
            })?;
    }

    WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|origin| TlsError::Verifier {
            path: path.to_path_buf(),
            origin,
        })
}

/// How a verified client certificate is named to the backend: its subject in
/// RFC 2253 form, or — if that cannot be read — the SHA-256 fingerprint of
/// the certificate, which identifies it just as well and never fails.
pub fn describe_client_certificate(der: &CertificateDer<'_>) -> String {
    match x509_parser::parse_x509_certificate(der.as_ref()) {
        Ok((_, certificate)) => certificate.subject().to_string(),
        Err(_) => format!("sha256:{}", fingerprint(der)),
    }
}

pub fn fingerprint(der: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(der.as_ref());

    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_listener_certificate_means_no_tls_rather_than_an_error() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8080"

            [[route]]
            upstream = "http://127.0.0.1:9000"
        "#,
        )
        .expect("valid");

        assert!(TlsConfigs::load(&config).expect("loads").is_none());
    }

    #[test]
    fn a_missing_certificate_file_says_which_file() {
        let config = Config::parse(
            r#"
            [listen]
            addr = "0.0.0.0:8443"
            tls = { cert = "/nonexistent/cert.pem", key = "/nonexistent/key.pem" }

            [[route]]
            upstream = "http://127.0.0.1:9000"
        "#,
        )
        .expect("valid");

        let error = TlsConfigs::load(&config)
            .expect_err("a missing certificate was accepted")
            .to_string();

        assert!(error.contains("/nonexistent/cert.pem"), "{error}");
    }

    #[test]
    fn the_fingerprint_is_the_sha256_of_the_der() {
        // The hash of the empty input, so the test states a value that can
        // be checked with sha256sum rather than one taken from the code.
        let der = CertificateDer::from(Vec::new());

        assert_eq!(
            fingerprint(&der),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
    }
}

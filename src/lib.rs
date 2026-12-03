#![forbid(unsafe_code)]

//! A reverse proxy and rate limiter.
//!
//! The crate is split so that each piece can be tested without a socket: the
//! routing table ([`router`]) is a pure function of the configuration, the
//! token bucket ([`limit`]) takes its clock as an argument, and the upstream
//! pool ([`upstream`]) records health without knowing what probes it.

pub mod config;
pub mod health;
pub mod limit;
pub mod proxy;
pub mod router;
pub mod serve;
pub mod telemetry;
pub mod tls;
pub mod upstream;

pub use config::{Config, ConfigError};
pub use limit::{Decision, Limiter};

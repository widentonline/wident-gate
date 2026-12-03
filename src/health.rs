//! Active health checks.
//!
//! One task per route that has `[route.health]`, probing every member on the
//! route's interval. A task belongs to the table generation it was spawned
//! for: when a reload swaps the table, the task notices that the pointer has
//! changed and ends, and the reload spawns tasks for the new table. That is
//! what keeps a removed route from being probed for ever.

use std::sync::Arc;

use hyper::Uri;
use tokio::sync::watch;

use crate::proxy::Gateway;
use crate::router::Table;

/// Spawns the probes for one table generation.
pub fn spawn(gateway: Arc<Gateway>, table: Arc<Table>, shutdown: watch::Receiver<bool>) {
    for entry in table.entries() {
        let Some(health) = entry.health.clone() else {
            continue;
        };

        let gateway = Arc::clone(&gateway);
        let generation = Arc::clone(&table);
        let entry = Arc::clone(entry);
        let mut shutdown = shutdown.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(health.interval);
            // The first tick fires immediately, which would probe every
            // upstream the instant the process starts; they are in the pool
            // already, so there is nothing to learn from it yet.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = shutdown.changed() => return,
                }

                // The table was replaced, so this generation's probes are
                // no longer the ones that matter.
                if !Arc::ptr_eq(&gateway.table(), &generation) {
                    return;
                }

                for member in entry.pool.members() {
                    let Some(uri) = probe_uri(member.uri(), &health.path) else {
                        continue;
                    };

                    let ok = gateway.probe(uri, health.timeout).await;

                    if let Some(transition) = entry.pool.record(member, ok) {
                        match transition {
                            crate::upstream::Transition::Failed => tracing::warn!(
                                route = %entry.name,
                                upstream = member.origin(),
                                probe = %health.path,
                                "upstream left the pool",
                            ),
                            crate::upstream::Transition::Recovered => tracing::info!(
                                route = %entry.name,
                                upstream = member.origin(),
                                probe = %health.path,
                                "upstream is back in the pool",
                            ),
                        }
                    }
                }
            }
        });
    }
}

/// The member's scheme and authority with the probe path on the end.
fn probe_uri(member: &Uri, path: &str) -> Option<Uri> {
    let mut parts = member.clone().into_parts();
    parts.path_and_query = Some(path.parse().ok()?);

    Uri::from_parts(parts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_goes_to_the_member_not_to_the_request_path() {
        let member: Uri = "http://127.0.0.1:9000".parse().expect("a uri");

        assert_eq!(
            probe_uri(&member, "/healthz").map(|uri| uri.to_string()),
            Some("http://127.0.0.1:9000/healthz".to_owned()),
        );
    }

    #[test]
    fn a_probe_path_may_carry_a_query() {
        let member: Uri = "https://api.internal:8443".parse().expect("a uri");

        assert_eq!(
            probe_uri(&member, "/healthz?verbose=0").map(|uri| uri.to_string()),
            Some("https://api.internal:8443/healthz?verbose=0".to_owned()),
        );
    }
}

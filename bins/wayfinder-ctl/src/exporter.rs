//! `wayfinderctl exporter`: a Prometheus scrape target in front of one node.
//!
//! An exporter beside the node rather than an HTTP endpoint inside it, because
//! the node may be a board with no HTTP server and no IP stack. Everything goes
//! over the management API, so one exporter reaches a host over TLS and a board
//! over its serial port, and neither knows it is being scraped.
//!
//! The connection is held between scrapes. Opening a serial port resets an
//! ESP32 board, so connecting once per scrape would reboot the node being
//! watched every fifteen seconds. It is opened again only once it has failed,
//! and the credential is resolved again with it, so a renewed certificate is
//! picked up without a restart.

use std::future::Future;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use anyhow::anyhow;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::debug;
use tracing::info;
use tracing::warn;
use wayfinder_client::Client;
use wayfinder_client::ServerError;

use crate::Cli;
use crate::prometheus;
use crate::prometheus::Snapshot;

/// Where the exporter listens unless told otherwise.
///
/// Loopback, because the page is unauthenticated. The port is clear of the
/// range Prometheus's port registry hands out (9100 to about 10060).
pub const DEFAULT_LISTEN: &str = "127.0.0.1:7709";

/// Opens a fresh, authenticated connection to the node being watched.
pub type Connector =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<Client>> + Send>> + Send + Sync>;

/// How long a scrape may take when Prometheus does not say how long it will
/// wait: just inside its own default `scrape_timeout` of 10 s.
const DEFAULT_BUDGET: Duration = Duration::from_millis(9_500);

/// The header Prometheus states its `scrape_timeout` in, in seconds.
const TIMEOUT_HEADER: &str = "x-prometheus-scrape-timeout-seconds";

/// Resolve the node `cli` names and serve its metrics on `listen` until
/// interrupted.
///
/// A credential that cannot be resolved is an error here, at startup, where the
/// operator is looking. A node that cannot be reached is not: that is the
/// condition an exporter exists to report, as `wayfinder_up 0`.
pub async fn run(cli: Cli, listen: SocketAddr) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // Usually a journal or a file, where colour codes are noise.
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    if cli.connection.serial.is_none() {
        crate::build_endpoint(&cli).await?;
    }
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    info!(%listen, "serving node metrics at /metrics");
    if !listen.ip().is_loopback() {
        warn!(%listen, "metrics are readable by anyone who can reach this address");
    }

    let cli = Arc::new(cli);
    let connect: Connector = Box::new(move || {
        let cli = cli.clone();
        Box::pin(async move {
            if let Some(path) = &cli.connection.serial {
                return Client::connect_serial(path, cli.connection.baud).await;
            }
            let endpoint = crate::build_endpoint(&cli).await?;
            Client::connect_tls(&endpoint.addr, &endpoint.node_key, &endpoint.identity).await
        })
    });
    serve(listener, connect).await
}

/// Serve `/metrics` on `listener`, reaching the node through `connect`, until
/// the listener fails.
///
/// A scrape always answers 200. A node that is down is a fact about the node,
/// and an HTTP error would report it as a fault in the exporter.
pub async fn serve(listener: TcpListener, connect: Connector) -> anyhow::Result<()> {
    let exporter = Arc::new(Exporter {
        connect,
        held: Mutex::new(None),
        was_up: std::sync::Mutex::new(None),
    });
    let app = Router::new()
        .route("/metrics", get(metrics))
        .route("/", get(|| async { "wayfinder exporter: see /metrics\n" }))
        .with_state(exporter);
    Ok(axum::serve(listener, app).await?)
}

/// Answer one scrape.
async fn metrics(State(exporter): State<Arc<Exporter>>, headers: HeaderMap) -> impl IntoResponse {
    let budget = budget(&headers);
    // On its own task, so that a scraper hanging up does not cancel it halfway
    // through an exchange: that would cost the held connection.
    let page = tokio::spawn(async move { exporter.scrape(budget).await })
        .await
        .unwrap_or_else(|_| prometheus::render(None));
    ([(CONTENT_TYPE, prometheus::CONTENT_TYPE)], page)
}

/// How long this scrape may take: a little under what Prometheus says it will
/// wait, so that the answer "down" arrives while something is still listening.
fn budget(headers: &HeaderMap) -> Duration {
    headers
        .get(TIMEOUT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<f64>().ok())
        .and_then(|secs| Duration::try_from_secs_f64(secs * 0.95).ok())
        .filter(|budget| !budget.is_zero())
        .unwrap_or(DEFAULT_BUDGET)
}

/// The state behind the HTTP endpoint.
struct Exporter {
    /// How to reach the node.
    connect: Connector,
    /// The connection kept from the last scrape that succeeded. Its lock is held
    /// for a whole scrape: the protocol carries one request at a time.
    held: Mutex<Option<Client>>,
    /// What the last scrape found, so that only a change is logged. `None`
    /// before the first.
    was_up: std::sync::Mutex<Option<bool>>,
}

impl Exporter {
    /// Read the node once, within `budget`, and render the result.
    async fn scrape(&self, budget: Duration) -> String {
        let outcome = match timeout(budget, self.read()).await {
            Ok(outcome) => outcome,
            Err(_) => Err(anyhow!("the node did not answer within {budget:?}")),
        };
        self.log_change(&outcome);
        prometheus::render(outcome.as_ref().ok())
    }

    /// Read the node over the held connection, or over a new one when there is
    /// none or the held one has failed.
    async fn read(&self) -> anyhow::Result<Snapshot> {
        let mut held = self.held.lock().await;
        // Taken out for the duration, so that whatever ends this early (an
        // error, or the budget running out) drops a connection that may be
        // halfway through a frame.
        if let Some(mut client) = held.take() {
            match collect(&mut client).await {
                Ok(snapshot) => {
                    *held = Some(client);
                    return Ok(snapshot);
                }
                // Expected when the node restarted between scrapes, and not yet
                // evidence that it is down.
                Err(error) => debug!(error = format!("{error:#}"), "held connection failed"),
            }
        }
        let mut client = (self.connect)().await?;
        let snapshot = collect(&mut client).await?;
        *held = Some(client);
        Ok(snapshot)
    }

    /// Log the node going down or coming back, once each.
    fn log_change(&self, outcome: &anyhow::Result<Snapshot>) {
        let up = outcome.is_ok();
        // A bool cannot be left inconsistent, so a poisoned lock is still good.
        let mut was_up = self.was_up.lock().unwrap_or_else(|e| e.into_inner());
        if was_up.replace(up) == Some(up) {
            return;
        }
        match outcome {
            Ok(_) => info!("node is answering"),
            Err(error) => warn!(error = format!("{error:#}"), "node is not answering"),
        }
    }
}

/// Ask the node every question a scrape needs.
async fn collect(client: &mut Client) -> anyhow::Result<Snapshot> {
    Ok(Snapshot {
        node_info: answered(client.node_info().await)?,
        metrics: answered(client.node_metrics().await)?,
        throughput: answered(client.throughput().await)?,
        links: answered(client.link_quality_table().await)?,
        delivery: answered(client.delivery_status().await)?,
        keepalive: answered(client.keepalive_table().await)?,
        routes: answered(client.routing_table().await)?,
        alarms: answered(client.alarms().await)?,
        security: answered(client.security_status().await)?,
    })
}

/// Tell a node that refused one query (`None`) from a connection that failed
/// (an error, which ends the scrape).
fn answered<T>(result: anyhow::Result<T>) -> anyhow::Result<Option<T>> {
    match result {
        Ok(answer) => Ok(Some(answer)),
        Err(error) if error.is::<ServerError>() => {
            debug!(%error, "node refused a query");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The budget for a scrape whose timeout header reads `value`.
    fn budget_for(value: &str) -> Duration {
        let mut headers = HeaderMap::new();
        headers.insert(TIMEOUT_HEADER, value.parse().unwrap());
        budget(&headers)
    }

    #[test]
    fn the_budget_is_inside_the_scrapers_timeout() {
        assert_eq!(budget_for("2"), Duration::from_millis(1_900));
        assert_eq!(budget(&HeaderMap::new()), DEFAULT_BUDGET);
    }

    /// The header is a stranger's text, and `Duration` panics on most of the
    /// floats that are not durations.
    #[test]
    fn a_nonsense_timeout_falls_back_to_the_default() {
        for value in ["", "soon", "-1", "0", "NaN", "inf", "1e300"] {
            assert_eq!(budget_for(value), DEFAULT_BUDGET, "{value:?}");
        }
    }
}

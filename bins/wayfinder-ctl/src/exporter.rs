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
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use tokio::net::TcpListener;
use wayfinder_client::Client;

use crate::Cli;

/// Where the exporter listens unless told otherwise.
///
/// Loopback, because the page is unauthenticated. The port is clear of the
/// range Prometheus's port registry hands out (9100 to about 10060).
pub const DEFAULT_LISTEN: &str = "127.0.0.1:7709";

/// Opens a fresh, authenticated connection to the node being watched.
pub type Connector =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<Client>> + Send>> + Send + Sync>;

/// Resolve the node `cli` names and serve its metrics on `listen` until
/// interrupted.
pub async fn run(cli: Cli, listen: SocketAddr) -> anyhow::Result<()> {
    let _ = (cli, listen);
    anyhow::bail!("not implemented")
}

/// Serve `/metrics` on `listener`, reaching the node through `connect`, until
/// the listener fails.
pub async fn serve(listener: TcpListener, connect: Connector) -> anyhow::Result<()> {
    let _ = connect;
    Ok(axum::serve(listener, Router::new()).await?)
}

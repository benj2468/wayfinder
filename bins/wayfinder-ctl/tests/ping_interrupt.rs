//! Ctrl+C during `wayfinderctl ping`.
//!
//! Alone in its file because it sends this process a real `SIGINT`, which any
//! test sharing the process would receive too.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use beans_rs::known_bug;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use wayfinder_auth::Keypair;
use wayfinder_client::Client;
use wayfinder_client::Identity;
use wayfinder_protos::wayfinder::v1alpha::CancelPingResponse;
use wayfinder_protos::wayfinder::v1alpha::PingResponse;
use wayfinder_protos::wayfinder::v1alpha::PingSession;
use wayfinder_protos::wayfinder::v1alpha::PingStatusResponse;
use wayfinder_protos::wayfinder::v1alpha::WayfinderRequest;
use wayfinder_protos::wayfinder::v1alpha::WayfinderResponse;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_request::Request;
use wayfinder_protos::wayfinder::v1alpha::wayfinder_response::Response;
use wayfinder_server::AuthSnapshot;
use wayfinderctl::output::OutputFormat;
use wayfinderctl::ping::PingArgs;

/// Serve a node whose one ping session never ends by itself, and connect to it.
/// `polled` gets a message each time the session's status is read.
async fn node_with_an_endless_ping(polled: mpsc::UnboundedSender<()>) -> Client {
    let seed = [9u8; 32];
    let node_key = Keypair::from_seed(&seed).ed_pubkey();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (snapshot_tx, mut snapshot_rx) = mpsc::channel::<oneshot::Sender<AuthSnapshot>>(4);
    tokio::spawn(async move {
        while let Some(reply) = snapshot_rx.recv().await {
            let _ = reply.send(AuthSnapshot {
                own_key: Some(node_key),
                anchor: None,
                revoked: Vec::new(),
                own_mac: wayfinder_server::Mac([2, 0, 0, 0, 0, 1]),
            });
        }
    });
    let (query_tx, mut query_rx) =
        mpsc::channel::<(WayfinderRequest, oneshot::Sender<WayfinderResponse>)>(4);
    tokio::spawn(async move {
        let _ = wayfinder_server::serve_tls_server(listener, seed, snapshot_tx, query_tx).await;
    });
    tokio::spawn(async move {
        let session = |active| {
            Some(PingSession {
                session_seq: 1,
                destination: vec![0, 0, 0, 0, 0, 2],
                active,
                requested: 100,
                ..Default::default()
            })
        };
        while let Some((request, reply)) = query_rx.recv().await {
            let response = match request.request {
                Some(Request::Ping(_)) => Response::Ping(PingResponse {
                    session_seq: 1,
                    count: 100,
                    interval_ms: 1_000,
                    timeout_ms: 1_000,
                    payload_bytes: 16,
                }),
                Some(Request::PingStatus(_)) => {
                    let _ = polled.send(());
                    Response::PingStatus(PingStatusResponse {
                        session: session(true),
                    })
                }
                Some(Request::CancelPing(_)) => Response::CancelPing(CancelPingResponse {
                    session: session(false),
                }),
                other => panic!("not a ping request: {other:?}"),
            };
            let _ = reply.send(WayfinderResponse {
                response: Some(response),
            });
        }
    });

    let identity = Identity {
        seed,
        cert: Vec::new(),
    };
    Client::connect_tls(&addr.into(), &node_key, &identity)
        .await
        .unwrap()
}

/// Ctrl+C between two polls, where the command spends nearly all its time,
/// stops the ping.
#[known_bug("wf-2tgr", expected = "ctrl+c was lost")]
#[tokio::test]
async fn ctrl_c_between_polls_stops_the_ping() {
    let (polled_tx, mut polled) = mpsc::unbounded_channel();
    let mut client = node_with_an_endless_ping(polled_tx).await;
    let args = PingArgs {
        count: 100,
        interval_ms: 1_000,
        timeout_ms: 1_000,
        payload_bytes: 16,
    };
    let ping = wayfinderctl::ping::run(
        &mut client,
        vec![0, 0, 0, 0, 0, 2],
        args,
        OutputFormat::Json,
        false,
    );
    let interrupt = async {
        // The command polls every 500 ms: 200 ms after a poll it is asleep.
        polled.recv().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let pid = std::process::id().to_string();
        let sent = tokio::process::Command::new("sh")
            .args(["-c", "kill -INT \"$0\"", &pid])
            .status()
            .await
            .unwrap();
        assert!(sent.success());
    };
    let (stopped, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(3), ping),
        interrupt
    );
    stopped.expect("ctrl+c was lost").unwrap();
}

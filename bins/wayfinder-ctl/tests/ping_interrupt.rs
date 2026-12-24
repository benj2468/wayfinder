//! Ctrl+C during `wayfinderctl ping`.
//!
//! Alone in its file because it sends this process a real `SIGINT`, which any
//! test sharing the process would receive too.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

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
/// `polled` gets a message each time the session's status is read, and the node
/// answers once that message is sent to or dropped.
async fn node_with_an_endless_ping(polled: mpsc::UnboundedSender<oneshot::Sender<()>>) -> Client {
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
                    let (answer, answered) = oneshot::channel();
                    let _ = polled.send(answer);
                    let _ = answered.await;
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

/// Send this process a real `SIGINT`, as a terminal's Ctrl+C does.
async fn interrupt() {
    let pid = std::process::id().to_string();
    let sent = tokio::process::Command::new("sh")
        .args(["-c", "kill -INT \"$0\"", &pid])
        .status()
        .await
        .unwrap();
    assert!(sent.success());
}

/// Ctrl+C stops the ping and reports what it measured, whether it arrives
/// between two polls, where the command spends nearly all its time, or while
/// one is waiting for its reply.
///
/// One test, so that neither case sees the other's signal.
#[tokio::test]
async fn ctrl_c_stops_the_ping() {
    for during_a_request in [false, true] {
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
        let ctrl_c = async {
            let answer = polled.recv().await.unwrap();
            if during_a_request {
                interrupt().await;
                // Time for the signal to reach the runtime before the reply does.
                tokio::time::sleep(Duration::from_millis(200)).await;
                answer.send(()).unwrap();
            } else {
                // The command polls every 500 ms: 200 ms after a poll it is
                // asleep.
                answer.send(()).unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                interrupt().await;
            }
        };
        let (stopped, ()) =
            tokio::join!(tokio::time::timeout(Duration::from_secs(3), ping), ctrl_c);

        let case = format!("during a request: {during_a_request}");
        let report = stopped
            .unwrap_or_else(|_| panic!("{case}: ctrl+c was lost"))
            .unwrap_or_else(|e| panic!("{case}: {e:#}"));
        let session: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(session["active"], false, "{case}: {report}");
    }
}

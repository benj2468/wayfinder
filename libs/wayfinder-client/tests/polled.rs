//! End-to-end: the real TLS client against `PolledServer`, the management
//! listener for a router whose owner has no async runtime to serve it from.
//!
//! The owner here is what the live simulator is: one thread that holds the
//! router, sleeps on the server's descriptor, and answers when it wakes.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::time::Duration;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_client::Client;
use wayfinder_client::Identity;
use wayfinder_client::NodeAddr;
use wayfinder_server::Mac;
use wayfinder_server::PolledServer;

const SEED: [u8; 32] = [7; 32];
const EPOCH_UNIX: u64 = 1_700_000_000;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn router() -> wayfinder::CentralRouter {
    let mac: Mac = Keypair::from_seed(&SEED).derived_mac();
    let mut router = wayfinder::CentralRouter::new(mac);
    router.configure_interface_ogm(
        0,
        Duration::from_secs(1),
        Duration::from_secs(64),
        Duration::ZERO,
    );
    router.set_interface_name(0, "radio");
    router
}

async fn connect(server: SocketAddr, seed: [u8; 32]) -> anyhow::Result<Client> {
    let addr: NodeAddr = server.to_string().parse().unwrap();
    let node_key = Keypair::from_seed(&SEED).ed_pubkey();
    let identity = Identity {
        seed,
        cert: Vec::new(),
    };
    Client::connect_tls(&addr, &node_key, &identity).await
}

/// Run `client` while this thread sleeps on the server's descriptor and calls
/// `answer` each time it wakes.
fn drive<T>(
    server: &mut PolledServer,
    mut answer: impl FnMut(&mut PolledServer),
    client: impl Future<Output = T>,
) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(client, deadline);
        loop {
            {
                let ready = AsyncFd::with_interest(server.as_fd(), Interest::READABLE).unwrap();
                tokio::select! {
                    out = &mut client => return out,
                    () = &mut deadline => panic!("the client was never answered"),
                    guard = ready.readable() => { let _ = guard.unwrap(); }
                }
            }
            answer(server);
        }
    })
}

#[test]
fn the_nodes_own_key_reads_the_router_as_of_the_owners_clock() {
    let mut router = router();
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();

    let (info, features) = drive(
        &mut server,
        |s| {
            s.serve(&mut router, Duration::from_secs(30), None);
        },
        async {
            let mut client = connect(addr, SEED).await.unwrap();
            (
                client.node_info().await.unwrap(),
                client.link_features_table().await.unwrap(),
            )
        },
    );

    let mac = Keypair::from_seed(&SEED).derived_mac();
    assert_eq!(info.node_id, mac.0.to_vec());
    assert!(
        !info.clock_trusted,
        "no epoch was given, so it has no clock"
    );
    assert_eq!(features.entries[0].iface_name, "radio");
}

#[test]
fn a_change_made_over_the_api_reaches_the_owners_router() {
    let mut router = router();
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();

    drive(
        &mut server,
        |s| {
            s.serve(&mut router, Duration::from_secs(1), None);
        },
        async {
            let mut client = connect(addr, SEED).await.unwrap();
            client.set_require_auth(true).await.unwrap();
        },
    );

    assert!(router.auth_locked());
}

/// What `wayfinderctl csr install` does to a node that has no certificate yet.
#[test]
fn a_certificate_installed_over_the_api_is_judged_by_the_owners_epoch() {
    let mut router = router();
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();
    let authority = Authority::from_seed(&[9; 32], 0xABCD);
    let keys = Keypair::from_seed(&SEED);
    let cert = authority.issue_cert(
        keys.derived_mac(),
        keys.ed_pubkey(),
        keys.x_pubkey(),
        EPOCH_UNIX,
        EPOCH_UNIX + 3600,
    );
    let anchor = authority.trust_anchor();

    // Valid for an hour from the epoch, which on this machine's own clock was
    // years ago.
    let install = |server: &mut PolledServer, router: &mut wayfinder::CentralRouter, now_s| {
        drive(
            server,
            |s| {
                s.serve(router, Duration::from_secs(now_s), Some(EPOCH_UNIX));
            },
            async {
                let mut client = connect(addr, SEED).await.unwrap();
                client
                    .set_auth(&[], &cert.to_bytes(), &anchor.to_bytes(), None, 0)
                    .await
            },
        )
    };

    assert!(install(&mut server, &mut router, 7200).is_err());
    assert!(router.auth().is_none());
    install(&mut server, &mut router, 60).unwrap();
    assert!(router.auth().is_some());
}

#[test]
fn another_key_is_refused() {
    let mut router = router();
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();

    let outcome = drive(
        &mut server,
        |s| {
            s.serve(&mut router, Duration::ZERO, None);
        },
        async {
            match connect(addr, [8; 32]).await {
                Ok(mut client) => client.node_info().await.map(|_| ()),
                Err(e) => Err(e),
            }
        },
    );

    assert!(outcome.is_err());
}

#[test]
fn a_node_that_is_off_fails_its_clients_instead_of_hanging_them() {
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();

    let outcome = drive(
        &mut server,
        |s| {
            s.refuse();
        },
        async {
            match connect(addr, SEED).await {
                Ok(mut client) => client.node_info().await.map(|_| ()),
                Err(e) => Err(e),
            }
        },
    );

    assert!(outcome.is_err());
}

#[test]
fn an_idle_server_has_nothing_to_serve_and_dropping_it_frees_the_port() {
    let mut router = router();
    let mut server = PolledServer::bind(loopback(), SEED).unwrap();
    let addr = server.local_addr();

    assert_eq!(server.serve(&mut router, Duration::ZERO, None), 0);
    assert!(PolledServer::bind(addr, SEED).is_err(), "still taken");
    drop(server);
    PolledServer::bind(addr, SEED).expect("the port is free again");
}

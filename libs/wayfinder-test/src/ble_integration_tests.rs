//! Two signed nodes over `blue`'s real [`BleLink`], whose 270-byte frame cap a
//! signed advert can exceed (wf-233, design 45).
//!
//! The advertiser is a stand-in that hands each fragment to the peer's scan
//! queue at once.

use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use std::time::Instant;

use blue::BleAddr;
use blue::BleAdvFormat;
use blue::BleAdvertiser;
use blue::BleLink;
use blue::BleReportSink;
use blue::BleSendMode;
use interfaces::frame::Mac;
use interfaces::link::LinkError;
use wayfinder::auth::OgmAuth;
use wayfinder::config::TrickleConfig;
use wayfinder_auth::Authority;
use wayfinder_auth::Keypair;
use wayfinder_driver::DynLinkT;

use crate::link_router::LinkTestRouter;

/// The fixed interval between a node's adverts.
const ADVERT_EVERY: Duration = Duration::from_millis(30);

/// An advertiser whose every fragment reaches the one peer in range.
struct Air {
    /// The peer's scan queue, filled in once both links exist.
    peer: Arc<OnceLock<BleReportSink>>,
}

impl BleAdvertiser for Air {
    async fn advertise(&self, _format: BleAdvFormat, fragment: &[u8]) -> Result<(), LinkError> {
        let peer = self.peer.get().expect("both links are wired");
        peer.submit(BleAddr::from([0; 6]), None, fragment);
        Ok(())
    }
}

fn authority() -> Authority {
    Authority::from_seed(&[1; 32], 0xABCD)
}

fn mac(n: u8) -> Mac {
    Keypair::from_seed(&[n; 32]).derived_mac()
}

async fn signed_node(n: u8, link: BleLink<Air>, lazy: bool) -> LinkTestRouter {
    let node = LinkTestRouter::from_links(
        mac(n),
        vec![DynLinkT::new_box(link)],
        vec![TrickleConfig {
            i_min_ms: ADVERT_EVERY.as_millis() as u64,
            i_max_ms: ADVERT_EVERY.as_millis() as u64,
        }],
    );
    let keys = Keypair::from_seed(&[n; 32]);
    let cert = authority().issue_cert(mac(n), keys.ed_pubkey(), keys.x_pubkey(), 0, u64::MAX);
    node.with_router_mut(|router| {
        let mut auth = OgmAuth::new(keys, cert, authority().trust_anchor());
        auth.seed_session(wayfinder_auth::SessionEntropy::from_random_bytes([n; 32]));
        router.set_auth(auth);
        router.set_lazy_cert_distribution(lazy);
    })
    .await;
    node
}

/// Two signed nodes in range of each other over BLE.
async fn pair(lazy: bool) -> (LinkTestRouter, LinkTestRouter) {
    let (to_a, to_b) = (Arc::new(OnceLock::new()), Arc::new(OnceLock::new()));
    let (a, a_scan) = BleLink::new(Air { peer: to_b.clone() }, BleSendMode::Legacy);
    let (b, b_scan) = BleLink::new(Air { peer: to_a.clone() }, BleSendMode::Legacy);
    assert!(to_a.set(a_scan).is_ok() && to_b.set(b_scan).is_ok());
    (signed_node(2, a, lazy).await, signed_node(3, b, lazy).await)
}

/// Run both nodes' real event loops for about `n` adverts each.
async fn adverts(a: &mut LinkTestRouter, b: &mut LinkTestRouter, start: Instant, n: u32) {
    let until = start.elapsed() + ADVERT_EVERY * n;
    while start.elapsed() < until {
        let now = start.elapsed();
        let (ran_a, ran_b) = tokio::join!(
            a.driver().run_once(now, false, true, false, true),
            b.driver().run_once(now, false, true, false, true),
        );
        ran_a.unwrap();
        ran_b.unwrap();
    }
}

async fn revoke(node: &LinkTestRouter, n: u8) {
    let record = authority().revoke(mac(n), 1, u64::MAX);
    assert!(
        node.with_router_mut(|r| r.ingest_revocation(&record, Duration::ZERO))
            .await
    );
}

/// How many of `node`'s sends its BLE link refused.
async fn refused(node: &LinkTestRouter, start: Instant) -> u32 {
    node.with_router(|r| r.interface_tx_drops(0, start.elapsed()).unwrap().failed)
        .await
}

/// Two pending revocations do not fit one BLE advert beside a certificate
/// fingerprint, so they have to cross one at a time.
#[tokio::test]
async fn both_revocations_cross_a_ble_hop_with_lazy_certificates() {
    let start = Instant::now();
    let (mut a, mut b) = pair(true).await;
    adverts(&mut a, &mut b, start, 6).await;
    revoke(&a, 20).await;
    revoke(&a, 21).await;

    // A loaded machine runs these loops late, so wait for the outcome and not
    // for a number of adverts.
    let mut held = [false; 2];
    for _ in 0..40 {
        adverts(&mut a, &mut b, start, 5).await;
        held = b
            .with_router(|r| {
                let auth = r.auth().unwrap();
                [20, 21].map(|n| auth.revoked_macs().any(|m| m == mac(n)))
            })
            .await;
        if held == [true, true] {
            break;
        }
    }
    assert_eq!(held, [true, true]);
}

/// With full certificates a revocation never fits, and it must not stop the
/// adverts it would have ridden on.
#[tokio::test]
async fn a_pending_revocation_stops_no_full_certificate_advert_on_ble() {
    let start = Instant::now();
    let (mut a, mut b) = pair(false).await;
    adverts(&mut a, &mut b, start, 6).await;
    revoke(&a, 20).await;
    adverts(&mut a, &mut b, start, 15).await;

    assert_eq!(refused(&a, start).await, 0);
}

/// One advert has no room over BLE for both a certificate and 12 groups. The
/// neighbour learns all the groups all the same, with no send refused.
#[tokio::test]
async fn a_node_in_many_groups_is_known_over_ble() {
    for lazy in [false, true] {
        let start = Instant::now();
        let (mut a, mut b) = pair(lazy).await;
        let groups: Vec<Mac> = (0..12).map(|n| Mac([1, 0, 0x5e, 0, 0, n])).collect();
        a.with_router_mut(|r| r.set_local_mcast_groups(Duration::ZERO, &groups))
            .await;

        // As above, for the outcome.
        let mut known = 0;
        for _ in 0..40 {
            adverts(&mut a, &mut b, start, 5).await;
            known = b.with_router(|r| r.mcast_member_occupancy().0).await;
            if known == groups.len() {
                break;
            }
        }
        assert_eq!(known, groups.len(), "lazy: {lazy}");
        assert_eq!(refused(&a, start).await, 0, "lazy: {lazy}");
    }
}

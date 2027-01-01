use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Once;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;

use interfaces::frame::Mac;
use interfaces::link::LinkMetrics;
use tracing_subscriber::EnvFilter;
use wayfinder::DEFAULT_BATMAN_ETHER_TYPE;
use wayfinder::EgressInterface;
use wayfinder::batman::wire::BatmanCertReplyPacket;
use wayfinder::batman::wire::BatmanCertReqPacket;
use wayfinder::batman::wire::BatmanKeepAlivePacket;
use wayfinder::batman::wire::BatmanOgmPacket;
use wayfinder::batman::wire::BatmanPacketType;
use wayfinder::batman::wire::BatmanTvlvHdr;
use wayfinder::batman::wire::BatmanUnicastPacket;
use wayfinder::batman::wire::TvlvType;
use wayfinder::batman::wire::find_tvlv;
use wayfinder::batman::wire::iter_tvlv;
use wayfinder::config::Config;
use wayfinder::config::LinkConfig;
use wayfinder::config::LinkFeatures;
use wayfinder::config::LinkTransport;
use wayfinder::config::TrickleConfig;
use wayfinder::link::LinkSpeed;
use wayfinder::ping::ProbeState;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::Direction;
use crate::prelude::*;
use crate::switch::PortComms;
use crate::switch::TapConfig;
use crate::test_router::parse_frame;
use wayfinder::batman::wire::BATMAN_VERSION;

/// True if `frame` is an on-the-wire BATMAN OGM: a `LinkFrame` whose protocol
/// is the BATMAN EtherType and whose first payload byte is the OGM packet type.
///
/// Wire layout: `[dst:6][src:6][proto:2 BE][payload...]`, so the protocol is at
/// offset 12 and the BATMAN sub-type tag is the first payload byte at offset 14.
fn is_ogm_frame(frame: &[u8]) -> bool {
    frame.len() > 14
        && frame[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
        && frame[14] == BatmanPacketType::Ogm.as_u8()
}

/// Install a tap on every port of every switch in `harness` that counts each
/// OGM frame entering the fabric (one count per transmission), returning the
/// shared counter.  Counts only [`Direction::ToSwitch`] so each frame a node
/// puts on the wire is tallied exactly once, regardless of fan-out.
fn count_ogms(harness: &mut TestHarness) -> Arc<AtomicUsize> {
    let counter = Arc::new(AtomicUsize::new(0));
    for switch in harness.switches.values_mut() {
        for port in switch.port_ids() {
            let counter = counter.clone();
            switch
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch && is_ogm_frame(meta.data) {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }
    counter
}

/// Build a raw OGM broadcast frame as it would appear on the wire after
/// being transmitted by `src` with the given TQ and sequence number — a
/// direct (self-originated) OGM, i.e. `src` is both the immediate sender and
/// the advertised originator. A thin wrapper over
/// [`build_relayed_ogm_wire_frame`] for the common single-hop case.
///
/// Wire layout: `[src:6][BROADCAST:6][proto:2 NE][BatmanOgmPacket]`.
fn build_ogm_wire_frame(src: u8, tq: u8, seqno: u32) -> Vec<u8> {
    build_relayed_ogm_wire_frame(src, src, tq, seqno)
}

/// Build a raw OGM broadcast frame as it would appear on the wire after being
/// **relayed** by `relay` on behalf of a different originator `orig` — unlike
/// [`build_ogm_wire_frame`], this decouples the immediate sender from the
/// advertised destination, letting a test simulate a multi-hop route where
/// `relay` is forwarding someone else's OGM (`tq` already reflects whatever
/// hop decrements happened before it reached `relay`).
///
/// Wire layout: `[relay:6][BROADCAST:6][proto:2 NE][BatmanOgmPacket { orig, tq, .. }]`.
fn build_relayed_ogm_wire_frame(relay: u8, orig: u8, tq: u8, seqno: u32) -> Vec<u8> {
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(orig),
        reserved: 0,
        tq,
        tvlv_len: 0,
    };
    build_frame(
        mac(relay),
        Mac::BROADCAST,
        wayfinder::DEFAULT_BATMAN_ETHER_TYPE,
        ogm.as_bytes(),
    )
}

/// Build a raw keep-alive heartbeat frame as it would appear on the wire,
/// sent by immediate neighbor `src` — link-local, never relayed, so unlike an
/// OGM there is no separate `orig`/relay distinction.
///
/// Wire layout: `[src:6][BROADCAST:6][proto:2 NE][BatmanKeepAlivePacket]`.
fn build_keepalive_wire_frame(src: u8) -> Vec<u8> {
    let pkt = BatmanKeepAlivePacket {
        packet_type: BatmanPacketType::Keepalive.as_u8(),
        version: BATMAN_VERSION,
    };
    build_frame(
        mac(src),
        Mac::BROADCAST,
        wayfinder::DEFAULT_BATMAN_ETHER_TYPE,
        pkt.as_bytes(),
    )
}

/// A single machine wired to `n` independent switches, so the machine has
/// `n` interfaces (interface `i` is its link to `switch{i}`).  Used by the
/// metric/route-inspection tests, which inject crafted OGMs onto specific
/// interfaces via [`TestRouter::receive_with_metrics`].
fn single_machine_with_links(n: usize) -> TestHarness {
    let mut config = TestConfig::default();
    let mut links = Vec::new();
    for i in 0..n {
        let switch_name = format!("switch{i}");
        config.switches.push(TestSwitchConfig::shared(&switch_name));
        links.push(LinkConfig::test(switch_name));
    }
    config.machines.push(TestMachineConfig {
        name: "a".into(),
        wayfinder: Config {
            links,
            ..Default::default()
        },
    });
    config.validate().unwrap()
}

/// Three machines all sharing a single switch, so every node is a direct
/// neighbor of the other two.
fn one_switch_with_machines(n: usize) -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("switch1"));

    for i in 0..n {
        let name = format!("machine{i}");
        config.machines.push(TestMachineConfig {
            name,
            wayfinder: Config {
                links: vec![LinkConfig::test("switch1")],
                ..Default::default()
            },
        });
    }
    config.validate().unwrap()
}

static INIT: Once = Once::new();

fn setup() {
    INIT.call_once(|| {
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_test_writer() // Captures logs correctly within the test runner
            .init();
    });
}

/// Converge the mesh at virtual instant `at`, failing the test if it does not
/// settle in time.
///
/// Delegates to [`TestHarness::converge`], which polls one OGM round and then
/// ticks until the fabric is completely silent (no node has another frame to
/// flood or forward).  That loop is bounded by `settle`'s own sweep cap, so a
/// mesh that never settles — e.g. an OGM forwarding loop — fails there with a
/// diagnostic rather than hanging.  No wall-clock timeout is involved: the
/// whole harness is synchronous, so "did it converge" is a property of the
/// simulation, not of how fast the machine ran it.
fn converge_at(h: &mut TestHarness, at: Duration) {
    h.converge(at);
    // Every convergence in this suite also asserts the data plane it converged
    // *to* is loop-free, not merely that the control plane went quiet. Wired in
    // here rather than called per-test so a topology added later inherits it —
    // which holds only while every convergence goes through this helper, so
    // prefer it over `TestHarness::converge` even where the loop-freeness of a
    // particular fixture is not the point of the test.
    assert_forwarding_graph_loop_free(h);
}

/// Age out routes that have stopped being refreshed by advancing the virtual
/// clock past the purge budget on the production Trickle drive
/// ([`TestHarness::advance_trickle`]).  A path that learned its interval while the
/// sender was still backing off is kept for the next three gaps, at most 4, 8
/// and 16 times what it learned (design 62 §3.1), and what it learned is at most
/// the slowest OGM interval the mesh has currently backed off to.  Advancing just
/// past that (with margin)
/// ages out a node that has gone silent while the survivors keep emitting and
/// stay live — and, by keying off the *current* backoff rather than `i_max`,
/// keeps the clock jump small after a brief convergence (so later absolute-time
/// reconnect convergences still move forward).
fn age_out(h: &mut TestHarness) {
    const YOUNG_PATH_INTERVALS: u32 = 4 + 8 + 16;
    h.advance_trickle(h.clock + slowest_ogm_interval(h) * (YOUNG_PATH_INTERVALS + 2));
}

/// The slowest OGM interval any interface in the mesh has currently backed off
/// to — the unit both [`age_out`] and [`reconverge`] measure their clock jumps
/// in, so neither depends on what `i_max` happens to default to.
fn slowest_ogm_interval(h: &TestHarness) -> Duration {
    h.machines
        .values()
        .flat_map(|m| m.router().ogm_schedule())
        .map(|e| e.current_interval)
        .max()
        .unwrap_or(Duration::from_secs(1))
}

/// Let a mesh that has just changed shape — typically a node brought back by
/// [`TestHarness::reconnect_machine`] — re-converge on the production Trickle
/// drive, by advancing far enough for every interface to emit at least once
/// even if it had backed off all the way to `i_max`.
///
/// A single [`converge_at`] round is not enough after a reconnect: `poll_due`
/// only fires the interfaces that are *due* at the instant it is given, and the
/// survivors of a long silence are mid-way through an `i_max`-long interval, so
/// a poll one second later fires nobody.  The returning node is then heard (it
/// starts at `i_min`) while its neighbours' own OGMs — the ones carrying the
/// routes *through* it — are still minutes away.  Keying off the current
/// backoff rather than a fixed number of seconds keeps this correct whatever
/// `TrickleConfig`'s defaults are.
fn reconverge(h: &mut TestHarness) {
    h.advance_trickle(h.clock + slowest_ogm_interval(h) * 2);
}

fn simple_pair() -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("switch1"));
    config.machines.push(TestMachineConfig {
        name: "machine1".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch1")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "machine2".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch1")],
            ..Default::default()
        },
    });
    config.validate().unwrap()
}

/// The first OGM round of a cold open mesh, which only shows each node that it
/// is heard (design 30). Routes through a relay form on the next emission, so
/// a test follows this with a `poll_due` at three seconds or later.
fn verify_neighbors(harness: &mut TestHarness) {
    harness.poll_due(Duration::from_secs(1));
    for _ in 0..5 {
        harness.tick();
    }
}

fn line_of_three() -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("switch1"));
    config.switches.push(TestSwitchConfig::shared("switch2"));
    config.machines.push(TestMachineConfig {
        name: "machine1".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch1")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "machine2".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch1"), LinkConfig::test("switch2")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "machine3".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch2")],
            ..Default::default()
        },
    });
    config.validate().unwrap()
}

/// #136: on an open mesh, a link that carries frames one way only must not be
/// routed over. `machine3` hears `machine1` directly on a third segment, but
/// nothing `machine3` sends there arrives, so its traffic has to take the relay.
#[test]
fn a_one_way_link_is_not_routed_over_on_an_open_mesh() {
    setup();
    let mut config = TestConfig::default();
    for sw in ["switch1", "switch2", "one_way"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    for (name, links) in [
        // The one-way segment is machine1's first interface, so its relayed
        // sequence number is the newer one at machine3.
        ("machine1", vec!["one_way", "switch1"]),
        ("machine2", vec!["switch1", "switch2"]),
        ("machine3", vec!["switch2", "one_way"]),
    ] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: links.into_iter().map(LinkConfig::test).collect(),
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    // Nothing machine3 transmits on the third segment reaches it.
    harness.set_link_loss("machine3", 1, 0.0, 1.0);
    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;
    let m3 = harness.get_machine("machine3").ident;

    for round in [1, 3, 8, 20] {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    let (next_hop, _) = harness
        .get_machine("machine3")
        .router()
        .resolve_route(Duration::from_secs(20), m1);
    assert_eq!(next_hop, m2, "the direct link only works toward machine3");
    harness
        .get_machine_mut("machine3")
        .send_local(m1, b"uplink");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine1").local_deliveries(),
        vec![host_frame(m1, m3, b"uplink")],
    );
}

/// A `machine1 — machine2 — machine3` line (as [`line_of_three`]) but with
/// `machine2`'s link toward `machine3` (its interface 1, on `switch2`) carrying
/// the given participation `features` instead of full participation.  Lets a
/// test gate exactly the middle node's egress toward the far end and observe the
/// effect through the real driver dispatch path.
fn line_of_three_mid_gated(mid_far_link: LinkFeatures) -> TestHarness {
    let mut config = TestConfig::default();
    for sw in ["switch1", "switch2"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    config.machines.push(TestMachineConfig {
        name: "machine1".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch1")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "machine2".into(),
        wayfinder: Config {
            links: vec![
                LinkConfig::test("switch1"),
                LinkConfig {
                    name: None,
                    transport: LinkTransport::Test {
                        switch_name: "switch2".into(),
                    },
                    ogm: TrickleConfig::default(),
                    features: mid_far_link,
                    speed: None,
                },
            ],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "machine3".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("switch2")],
            ..Default::default()
        },
    });
    config.validate().unwrap()
}

/// Five nodes with two routes from `a` to `d` of unequal length:
///
/// ```text
///        b              (a–b–d : 2 hops, preferred)
///      /   \
///    a       d
///      \   /
///        c — e          (a–c–e–d : 3 hops, alternate)
/// ```
///
/// `a` neighbours `b` and `c`; `b` neighbours `d`; `c` neighbours `e`;
/// `e` neighbours `d`.  Because the `b` route is strictly shorter it carries a
/// higher TQ, so `a` records `b` as its best next hop to `d` and the longer
/// `c→e` route's lower-TQ OGMs never displace it.  Killing `b` therefore
/// requires the engine to *age out* the stale high-TQ path before traffic can
/// fall back to the surviving `c→e` route.  Machine indices: a=0, b=1, c=2,
/// d=3, e=4.
fn two_paths_unequal_length() -> TestHarness {
    let mut config = TestConfig::default();
    for sw in ["ab", "ac", "bd", "ce", "ed"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    let machine = |name: &str, links: &[&str]| TestMachineConfig {
        name: name.into(),
        wayfinder: Config {
            links: links.iter().map(|s| LinkConfig::test(*s)).collect(),
            ..Default::default()
        },
    };
    config.machines.push(machine("a", &["ab", "ac"]));
    config.machines.push(machine("b", &["ab", "bd"]));
    config.machines.push(machine("c", &["ac", "ce"]));
    config.machines.push(machine("d", &["bd", "ed"]));
    config.machines.push(machine("e", &["ce", "ed"]));
    config.validate().unwrap()
}

/// A lossy direct link loses to a clean two-hop path (design 41, #227). By TQ
/// alone `a` keeps the direct hop: the OGMs that get through it carry the
/// higher TQ, and the ones that do not leave no trace.
#[test]
fn a_lossy_direct_link_loses_to_a_clean_detour() {
    setup();
    let mut config = TestConfig::default();
    for sw in ["ab", "ac", "bc"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    for (name, links) in [
        ("a", ["ab", "ac"]),
        ("b", ["ab", "bc"]),
        ("c", ["ac", "bc"]),
    ] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: links.iter().map(|s| LinkConfig::test(*s)).collect(),
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    harness.set_link_loss("a", 0, 0.5, 0.5);
    harness.advance_trickle(Duration::from_secs(300));

    let c = harness.get_machine("c").ident;
    assert_eq!(best_hop(&harness, "a", "b"), Some(c));

    harness.set_link_loss("a", 0, 0.0, 0.0);
    harness.advance_trickle(Duration::from_secs(1500));
    let b = harness.get_machine("b").ident;
    assert_eq!(
        best_hop(&harness, "a", "b"),
        Some(b),
        "clean again, so direct"
    );
}

/// `a` reaches `d` the long way through `r1` to `r4`, which fill the four path
/// slots it has for `d`. Then `r5`'s link to `d` comes up, one hop shorter. No
/// frame is lost, so no slot ever comes free: the better path has to displace
/// one of the four to be used (design 43, #230).
#[test]
fn a_shorter_route_heard_fifth_is_used() {
    setup();
    let long = ["r1", "r2", "r3", "r4"];
    let mut cables = vec![
        ("a".into(), "r5".into()),
        ("m".into(), "d".into()),
        ("r5".into(), "d".into()),
    ];
    for r in long {
        cables.push(("a".to_string(), r.to_string()));
        cables.push((r.to_string(), "m".to_string()));
    }
    let mut config = TestConfig::default();
    for (x, y) in &cables {
        let switch = TestSwitchConfig::shared(format!("{x}-{y}"));
        config.switches.push(switch);
    }
    for name in ["a", "d", "m", "r5"].into_iter().chain(long) {
        let links = cables.iter().filter(|(x, y)| x == name || y == name);
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: links
                    .map(|(x, y)| LinkConfig::test(format!("{x}-{y}")))
                    .collect(),
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    let r5 = harness.get_machine("r5").ident;
    let d = harness.get_machine("d").ident;
    harness.fail_link("r5", 1);
    harness.advance_trickle(Duration::from_secs(300));

    let router = harness.get_machine("a").router();
    let record = router.originator_table().find(|r| r.neighbor_ident == d);
    let via: Vec<Mac> = record
        .unwrap()
        .paths
        .iter()
        .map(|p| p.neighbor_ident)
        .collect();
    assert_eq!(via.len(), 4, "the long routes fill the record");
    assert!(!via.contains(&r5));

    harness.restore_link("r5", 1);
    harness.advance_trickle(Duration::from_secs(1500));
    assert_eq!(best_hop(&harness, "a", "d"), Some(r5));
}

/// Four nodes wired as a diamond: `a` fans out to `b` and `c`, which both
/// rejoin at `d` — two *equal*-length (2-hop) paths from `a` to `d`, unlike
/// [`two_paths_unequal_length`]'s deliberately asymmetric pair. Machine
/// indices: a=0, b=1, c=2, d=3. Every link's OGM backoff uses a 1s floor and
/// the given `i_max_ms` ceiling (see [`diamond_plus_k5`] for why a small
/// ceiling keeps a settling test fast while preserving the per-interface
/// Trickle dynamics).
fn diamond(i_max_ms: u64) -> TestHarness {
    let mut config = TestConfig::default();
    for sw in ["ab", "ac", "bd", "cd"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    let machine = |name: &str, links: &[&str]| TestMachineConfig {
        name: name.into(),
        wayfinder: Config {
            links: links
                .iter()
                .map(|s| LinkConfig {
                    name: None,
                    transport: LinkTransport::Test {
                        switch_name: (*s).into(),
                    },
                    ogm: TrickleConfig {
                        i_min_ms: 1000,
                        i_max_ms,
                    },
                    features: LinkFeatures::default(),
                    speed: None,
                })
                .collect(),
            ..Default::default()
        },
    };
    config.machines.push(machine("a", &["ab", "ac"]));
    config.machines.push(machine("b", &["ab", "bd"]));
    config.machines.push(machine("c", &["ac", "cd"]));
    config.machines.push(machine("d", &["bd", "cd"]));
    config.validate().unwrap()
}

#[test]
fn test_validate() {
    let config = TestConfig::default();
    assert!(config.validate().is_ok());
}

#[test]
fn test_multi_same_switch() {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("test1"));
    config.switches.push(TestSwitchConfig::shared("test1"));
    assert!(config.validate().is_err());
}

#[test]
#[should_panic]
fn test_invalid_switch() {
    let mut config = TestConfig::default();
    config.machines.push(TestMachineConfig {
        name: "foo".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("invalid")],
            ..Default::default()
        },
    });
    assert!(config.validate().is_err());
}

#[test]
fn test_simple_pair() {
    simple_pair();
}

#[test]
fn test_simple_pair_send_data() {
    setup();
    let mut harness = simple_pair();

    harness.poll_due(Duration::from_secs(1));
    harness.tick();
    harness.tick();

    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 1);
    }

    tracing::info!("OGM PHASE COMPLETE");

    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;

    harness
        .get_machine_mut("machine1")
        .send_local(m2, b"Hello World");

    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(m2, m1, b"Hello World")]
    );
}

/// Enable opt-in mesh authentication on machine `index` (zero-based, in config
/// order), with a cert minted by `authority`, and pin the auth clock so certs
/// are within their window.
///
/// Takes the machine's index rather than an address and a seed: the two are one
/// thing now (design 09 §5 — a certificate's subject is the address its key
/// derives), so `machine_keypair` is the single place both come from and a
/// fixture cannot pair the wrong ones.
fn enable_auth(node: &mut TestRouter, authority: &wayfinder_auth::Authority, index: usize) {
    seed_session(node, 1);
    enable_auth_unseeded(node, authority, index);
}

/// Seed `node`'s nonce session as a host's shell does at every boot. Without
/// one a node with auth on proves no neighbour (design 51 §4.2). The entropy is
/// fixed so a run is reproducible: a restarted node passes a new `boot`.
fn seed_session(node: &mut TestRouter, boot: u8) {
    node.router_mut()
        .seed_session(wayfinder_auth::SessionEntropy::from_random_bytes(
            [boot; 32],
        ));
}

/// [`enable_auth`] without seeding a nonce session.
fn enable_auth_unseeded(
    node: &mut TestRouter,
    authority: &wayfinder_auth::Authority,
    index: usize,
) {
    let kp = crate::driver::machine_keypair(index);
    let cert = authority.issue_cert(
        kp.derived_mac(),
        kp.ed_pubkey(),
        kp.x_pubkey(),
        0,
        1_000_000,
    );
    node.router_mut().set_auth(wayfinder::auth::OgmAuth::new(
        kp,
        cert,
        authority.trust_anchor(),
    ));
    node.set_epoch_unix(1_000);
}

/// [`enable_auth`], but with a certificate shaped the way a real authority
/// issues one and **no epoch pinned** — so the node reports
/// `Clocked::Unknown` and judges no validity window, which is what a
/// bare-metal node with no anchor actually is.
///
/// A separate helper rather than a flag on `enable_auth`: leaving the epoch
/// unset with `enable_auth`'s `not_before` of 0 would be an unclocked node
/// holding a *fixture-shaped* credential, which is the combination that hid
/// this gap in the first place (design 20 §2.2). The certificate here starts at
/// a real Unix instant, so the window genuinely cannot be judged.
fn enable_auth_unanchored(
    node: &mut TestRouter,
    authority: &wayfinder_auth::Authority,
    index: usize,
) {
    const ISSUED_AT: u64 = 1_700_000_000;
    seed_session(node, 1);
    let kp = machine_keypair(index);
    let cert = authority.issue_cert(
        kp.derived_mac(),
        kp.ed_pubkey(),
        kp.x_pubkey(),
        ISSUED_AT,
        ISSUED_AT + 365 * 24 * 60 * 60,
    );
    node.router_mut().set_auth(wayfinder::auth::OgmAuth::new(
        kp,
        cert,
        authority.trust_anchor(),
    ));
    // Deliberately no `set_epoch_unix`: zero is the "no wall clock" state.
}

/// With auth enabled on both nodes, OGMs converge (signed) and a unicast is
/// delivered with its pairwise tag verified and stripped — the host gets the
/// clean payload, proving the directed data-plane tag wiring end to end.
#[test]
fn test_authenticated_unicast_delivers_and_strips_tag() {
    setup();
    let mut harness = simple_pair();

    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);

    // Converge: signed OGMs exchange, so each node learns the other's pairwise
    // key (required to tag/verify directed frames), and settle so the
    // next-hop proof challenge/response round trip completes too — a route
    // whose next hop has not yet proven itself is refused by `send_local`.
    // Twice: a neighbour's first answer only starts its delivery count
    // (design 36 §4.4).
    converge_at(&mut harness, Duration::from_secs(1));
    converge_at(&mut harness, Duration::from_secs(2));
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 1);
    }

    harness
        .get_machine_mut("machine1")
        .send_local(m2, b"secret payload");

    harness.tick();
    harness.tick();

    // Delivered payload is the original — the 24-byte tag trailer was verified
    // and stripped, not handed to the host.
    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(m2, m1, b"secret payload")]
    );
}

/// **A board whose anchor is lost keeps routing** — design 20 §10's test 13,
/// "the regression test for the whole objection".
///
/// Two authenticated nodes with real-shaped certificates and no clock at all.
/// Everything that must still work does: signed OGMs converge, the next-hop
/// proof round trip completes, and a directed frame is tagged, verified and
/// stripped. Before design 20 this partitioned completely — an unclocked node
/// refused every certificate a real authority issues, so it learned no peer,
/// held no pairwise key, and could neither tag a frame nor verify one.
///
/// Deliberately end-to-end rather than a unit test on `OgmAuth`: the unit tests
/// prove `verify_cert` and `verify_ogm` admit the peer, and this proves the
/// things that *hang off* that admission — route selection, `retain_proven`,
/// and the directed data plane — still work when nobody can date anything.
#[test]
fn an_unanchored_mesh_still_routes_and_tags() {
    setup();
    let mut harness = simple_pair();

    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth_unanchored(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth_unanchored(harness.get_machine_mut("machine2"), &authority, 1);

    // Twice: the first proof answer is not credited (design 36 §4.4).
    converge_at(&mut harness, Duration::from_secs(1));
    converge_at(&mut harness, Duration::from_secs(2));
    for router in harness.machines.values() {
        assert_eq!(
            router.router().originator_table().count(),
            1,
            "an unanchored node must still learn its peer"
        );
    }

    harness
        .get_machine_mut("machine1")
        .send_local(m2, b"secret payload");
    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(m2, m1, b"secret payload")],
        "the pairwise data plane works without either node knowing the date"
    );

    // ...and both nodes say so, rather than reporting a healthy clock.
    for router in harness.machines.values() {
        assert_eq!(
            router.router().auth_wall(),
            Some(wayfinder_auth::Clocked::Unknown)
        );
        assert!(
            router.router().unjudged_cert_admissions() > 0,
            "and count what they admitted without dating it"
        );
    }
}

/// Install a certificate on machine `index` through `CentralRouter::set_auth`,
/// the path a host takes when it renews its own certificate (design 24's
/// socket renewal ends in `RouterWrites::set_auth`): the same key and anchor as
/// [`enable_auth`], only later dates.
fn renew_own_cert(
    node: &mut TestRouter,
    authority: &wayfinder_auth::Authority,
    index: usize,
) -> wayfinder_auth::MembershipCert {
    let kp = crate::driver::machine_keypair(index);
    let cert = authority.issue_cert(
        kp.derived_mac(),
        kp.ed_pubkey(),
        kp.x_pubkey(),
        500,
        2_000_000,
    );
    node.router_mut().set_auth(wayfinder::auth::OgmAuth::new(
        kp,
        cert,
        authority.trust_anchor(),
    ));
    cert
}

/// Authenticated `line_of_three`, converged, with one frame proving the
/// two-hop data path works before anything is changed.
fn authed_line_of_three(authority: &wayfinder_auth::Authority) -> TestHarness {
    let mut harness = line_of_three();
    for (index, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
        enable_auth(harness.get_machine_mut(name), authority, index);
    }
    // Several rounds, as in `a_healthy_authed_mesh_raises_no_alarms`: the
    // relayed originators and the next-hop proofs need more than one.
    for secs in 1..=4 {
        converge_at(&mut harness, Duration::from_secs(secs * 40));
    }
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_count(), 2);
    }
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;
    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"before renewal");
    harness.tick();
    harness.tick();
    harness.tick();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"before renewal")],
        "the fixture's two-hop data path works before anything changes"
    );
    harness
}

/// wf-r3nw: a relay that renews its own certificate keeps carrying traffic.
///
/// Its key, address and trust anchor are unchanged, so nothing it learned is
/// stale: neighbours' certificates and keys, routes, next-hop proofs. Before the
/// fix `set_auth` treated the renewal as a new credential, reset the engine and
/// emptied the neighbour cache, and the next frame through the relay was
/// dropped for want of a route. Sent straight after the install, with no OGM
/// round in between, so only state that survived the install can carry it.
#[test]
fn a_relay_renewing_its_own_certificate_keeps_routing() {
    setup();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    let mut harness = authed_line_of_three(&authority);
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;

    let renewed = renew_own_cert(harness.get_machine_mut("machine2"), &authority, 1);

    let relay = harness.get_machine("machine2").router();
    assert_eq!(
        relay.auth().map(|a| a.cert().as_bytes().to_vec()),
        Some(renewed.as_bytes().to_vec()),
        "the renewed certificate is the one in force"
    );
    assert_eq!(
        relay.originator_count(),
        2,
        "the relay keeps the routes it learned under the same identity"
    );

    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"after renewal");
    harness.tick();
    harness.tick();
    harness.tick();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![
            host_frame(m3, m1, b"before renewal"),
            host_frame(m3, m1, b"after renewal")
        ],
        "a frame sent straight after the relay's renewal is delivered"
    );
}

/// The other half of wf-r3nw's fix: a credential under a **different trust
/// anchor** is a new mesh, so everything learned under the old one is still
/// discarded. (Same key, so only the anchor differs.)
#[test]
fn a_credential_under_another_anchor_still_resets_routing() {
    setup();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    let mut harness = authed_line_of_three(&authority);

    let other = wayfinder_auth::Authority::from_seed(&[2; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine2"), &other, 1);

    assert_eq!(
        harness.get_machine("machine2").router().originator_count(),
        0,
        "routes learned under the old anchor are dropped"
    );
}

/// A healthy, fully-enrolled mesh raises **no** alarms at all.
///
/// The regression test for design 09 §8.12, and the one this suite could not
/// have failed before: `TestRouter` now holds a per-node alarm board, so a test
/// can assert on what a node *reported* and not only on what it routed.
///
/// `line_of_three` is exactly the shape that found the bug on hardware —
/// `machine2` carries two mesh interfaces, and `poll_due_challenges` puts every
/// next-hop challenge onto both of them. The copy that lands on the far switch
/// is tagged under a pairwise key its listener does not hold, so before the fix
/// `machine1` and `machine3` each accumulated a permanent
/// `UnauthenticatedTraffic` row against `machine2` — a node that had done
/// nothing wrong, on a mesh with no attacker in it.
///
/// Asserted as "no alarms whatsoever" rather than "no `UnauthenticatedTraffic`":
/// every node here is credentialed, every link is lossless and nothing is
/// revoked, so *any* row is a finding. That makes this the cheap net for the
/// whole detector family, not just the one that regressed.
#[test]
fn a_healthy_authed_mesh_raises_no_alarms() {
    setup();
    let mut harness = line_of_three();

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
        enable_auth(harness.get_machine_mut(name), &authority, i);
    }

    // Several rounds, not one: a challenge is re-issued once per
    // `seed_interval()` in the steady state, so the false positive this pins is
    // a *recurring* row rather than a one-off during convergence.
    for secs in 1..=4 {
        converge_at(&mut harness, Duration::from_secs(secs * 40));
    }
    for r in harness.machines.values() {
        assert_eq!(
            r.router().originator_count(),
            2,
            "the mesh has to actually converge, or an empty alarm board proves nothing"
        );
    }

    for (name, r) in &harness.machines {
        let alarms = r.alarms();
        assert!(
            alarms.is_empty(),
            "{name} raised {} alarm(s) on a healthy mesh: {:?}",
            alarms.len(),
            alarms
                .iter()
                .map(|a| (a.kind, a.subject, a.count))
                .collect::<Vec<_>>()
        );
    }
}

/// An emergency revocation injected at one node floods across the mesh on
/// normal OGM traffic and shuns the revoked node: in [`line_of_three`]
/// (machine1–machine2–machine3) an operator revokes machine3 at machine1, and
/// after the purge propagates machine2 learns it *purely from machine1's OGM*
/// (no direct API call) and machine3 ages out of both survivors' routing
/// tables, because its own OGMs are now dropped.
#[test]
fn test_revocation_floods_and_shuns_node() {
    setup();
    let mut harness = line_of_three();
    let m2 = harness.get_machine("machine2").ident;
    let m3 = harness.get_machine("machine3").ident;

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
    enable_auth(harness.get_machine_mut("machine3"), &authority, 2);

    // Converge: every node learns the other two over signed OGMs. Three
    // rounds: a relay passes nothing on until it has proven a next hop
    // (design 29), and that takes two answers (design 36 §4.4).
    converge_at(&mut harness, Duration::from_secs(1));
    converge_at(&mut harness, Duration::from_secs(2));
    converge_at(&mut harness, Duration::from_secs(3));
    for r in harness.machines.values() {
        assert_eq!(r.router().originator_count(), 2);
    }

    // Operator revokes machine3 at machine1 — the injection point a provider's
    // RevokeNode RPC will drive in the portal phase.
    let record = authority.revoke(m3, 50, 1_000_000);
    assert!(
        harness
            .get_machine_mut("machine1")
            .router_mut()
            .ingest_revocation(&record, Duration::from_secs(3)),
        "machine1 must accept the authority-signed revocation"
    );

    // Drive an OGM round so the purge floods, then age out the shunned node.
    converge_at(&mut harness, Duration::from_secs(4));
    age_out(&mut harness);

    // machine2 learned the revocation purely by verifying machine1's OGM.
    assert!(
        harness
            .get_machine("machine2")
            .router()
            .auth()
            .expect("auth enabled")
            .revoked_macs()
            .any(|m| m == m3),
        "machine2 must learn the revocation flooded in machine1's OGM tail"
    );

    // machine3 is shunned: its OGMs are dropped, so it ages out of both
    // survivors' originator tables.
    assert!(
        !harness
            .get_machine("machine2")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == m3),
        "the relay must drop the revoked node"
    );
    assert!(
        !harness
            .get_machine("machine1")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == m3),
        "machine1 must lose its route to the revoked node once it is no longer relayed"
    );
    // The honest survivors still see each other.
    assert!(
        harness
            .get_machine("machine1")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == m2),
        "the honest survivors must remain reachable"
    );
}

/// A revocation crosses a line of 5 hops with no relay passing it on: each node
/// sends it in its own OGMs (design 68 §3.1), on the real Trickle schedule, and
/// the 6 sends it has for that are enough on clean links. With full certificates
/// and with fingerprints, which leave a relay at different lengths.
#[test]
fn a_revocation_crosses_a_line_in_each_nodes_own_ogms() {
    const NODES: usize = 6;
    setup();
    for lazy in [false, true] {
        let mut config = TestConfig::default();
        for link in 1..NODES {
            config
                .switches
                .push(TestSwitchConfig::shared(format!("s{link}")));
        }
        for node in 0..NODES {
            // Node `n` is on links `n` and `n + 1`; the ends have one each.
            let links = (node.max(1)..=(node + 1).min(NODES - 1))
                .map(|link| LinkConfig::test(format!("s{link}")))
                .collect();
            config.machines.push(TestMachineConfig {
                name: format!("n{node}"),
                wayfinder: Config {
                    links,
                    ..Default::default()
                },
            });
        }
        let mut harness = config.validate().unwrap();
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        for node in 0..NODES {
            let machine = harness.get_machine_mut(&format!("n{node}"));
            enable_auth(machine, &authority, node);
            machine.router_mut().set_lazy_cert_distribution(lazy);
        }

        // Records in OGMs, as (the sender's own, relayed).
        let own = Arc::new(AtomicUsize::new(0));
        let relayed = Arc::new(AtomicUsize::new(0));
        for switch in harness.switches.values_mut() {
            for port in switch.port_ids() {
                let (own, relayed) = (own.clone(), relayed.clone());
                switch
                    .add_tap(
                        port,
                        TapConfig::new(move |meta| {
                            if meta.direction == Direction::ToSwitch && is_ogm_frame(meta.data) {
                                let frame = parse_frame(meta.data);
                                let (ogm, tail) =
                                    BatmanOgmPacket::ref_from_prefix(&frame.payload).unwrap();
                                let records = iter_tvlv(tail, TvlvType::Revoke).count();
                                let count = if ogm.orig == frame.src {
                                    &own
                                } else {
                                    &relayed
                                };
                                count.fetch_add(records, Ordering::Relaxed);
                            }
                            true
                        }),
                    )
                    .unwrap();
            }
        }

        harness.advance_trickle(Duration::from_secs(20));
        for (name, r) in &harness.machines {
            assert_eq!(r.router().originator_count(), NODES - 1, "{name}");
        }
        let revoked = mac(200);
        let now = harness.clock;
        assert!(
            harness
                .get_machine_mut("n0")
                .router_mut()
                .ingest_revocation(&authority.revoke(revoked, 50, 1_000_000), now)
        );
        harness.advance_trickle(now + Duration::from_secs(20));

        for (name, r) in &harness.machines {
            assert!(
                r.router()
                    .auth()
                    .unwrap()
                    .revoked_macs()
                    .any(|m| m == revoked),
                "{name} did not learn it, lazy: {lazy}"
            );
        }
        assert!(own.load(Ordering::Relaxed) > 0, "the tap saw no record");
        assert_eq!(relayed.load(Ordering::Relaxed), 0, "lazy: {lazy}");
    }
}

#[test]
fn test_line_of_three() {
    line_of_three();
}

#[test]
fn test_line_of_three_send_data() {
    setup();
    let mut harness = line_of_three();

    verify_neighbors(&mut harness);
    harness.poll_due(Duration::from_secs(3));
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();

    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;
    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"Hello World");

    harness.tick();
    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"Hello World")]
    );
}

/// A lazy-cert-distribution `CertReq` relays across a real multi-hop mesh
/// (machine1 -> machine2 -> machine3) through each node's genuine driver/
/// router receive path, and terminates at its destination without ever
/// leaking to that node's host TAP.
///
/// Origination is hand-crafted directly onto the switch (via
/// `add_switch_port`, standing in for the requester logic a later phase
/// adds) rather than through any `CentralRouter` API, since this phase only
/// implements wire types + engine/router forwarding — not origination.
#[test]
fn cert_req_relays_across_the_mesh_and_does_not_reach_the_host() {
    setup();
    let mut harness = line_of_three();

    // Bootstrap routing so machine2 has a live route to machine3.
    verify_neighbors(&mut harness);
    harness.poll_due(Duration::from_secs(3));
    for _ in 0..5 {
        harness.tick();
    }
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;
    let m3 = harness.get_machine("machine3").ident;

    // Tap switch2 (the machine2<->machine3 segment) to observe the relayed
    // CertReq crossing the second hop with its TTL decremented.
    let relayed = Arc::new(AtomicUsize::new(0));
    {
        let switch2 = harness.switches.get_mut("switch2").unwrap();
        for port in switch2.port_ids() {
            let relayed = relayed.clone();
            switch2
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch
                            && meta.data.len() > 14
                            && meta.data[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
                            && meta.data[14] == BatmanPacketType::CertReq.as_u8()
                        {
                            let (hdr, _) =
                                BatmanCertReqPacket::ref_from_prefix(&meta.data[14..]).unwrap();
                            assert_eq!(hdr.ttl, 9, "TTL must be decremented across the first hop");
                            relayed.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }

    // Inject a hand-crafted CertReq directly onto switch1, link-addressed to
    // machine2 (the next hop toward machine3) — the byte-level shape a real
    // requester would produce.
    let (raw_port, _port_id) = harness.add_switch_port("switch1");
    let cert_req_hdr = BatmanCertReqPacket {
        packet_type: BatmanPacketType::CertReq.as_u8(),
        version: BATMAN_VERSION,
        ttl: 10,
        dest: m3,
    };
    let mut inner = cert_req_hdr.as_bytes().to_vec();
    inner.extend_from_slice(b"requester cert + sig");
    let wire = build_frame(m1, m2, DEFAULT_BATMAN_ETHER_TYPE, &inner);
    raw_port.egress.try_send(wire).unwrap();

    for _ in 0..3 {
        harness.tick();
    }

    assert_eq!(
        relayed.load(Ordering::Relaxed),
        1,
        "the CertReq must cross the second hop toward machine3"
    );
    assert!(
        harness
            .get_machine("machine3")
            .local_deliveries()
            .is_empty(),
        "a CertReq terminating at its destination must not reach the host TAP"
    );
}

/// A broadcast (e.g. an ARP) needs no route: machine1 floods it and
/// machine2 must deliver the inner frame to its local host.  No OGM
/// convergence is required because broadcasts reach every interface.
#[test]
fn broadcast_is_delivered_locally_at_neighbor() {
    setup();
    let mut harness = simple_pair();

    let arp = b"i am a broadcast frame";
    let m1 = harness.get_machine("machine1").ident;
    harness
        .get_machine_mut("machine1")
        .send_local(Mac::BROADCAST, arp);

    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(Mac::BROADCAST, m1, arp)]
    );
}

/// The negative mirror of the previous test: with `tx_data` disabled on
/// machine1's only link, its locally originated broadcast is suppressed at the
/// driver's egress fan-out and never reaches machine2 — proving the per-link
/// transmit gate (`link_may_tx`) actually keeps the flood off the wire.
#[test]
fn broadcast_suppressed_on_tx_data_disabled_link() {
    setup();
    let mut harness = simple_pair();

    // Turn data-plane tx off on machine1's link to the switch (iface 0); every
    // other capability stays on.
    let f = LinkFeatures {
        tx_data: false,
        ..Default::default()
    };
    harness
        .get_machine_mut("machine1")
        .router_mut()
        .set_link_features(0, f);

    let arp = b"i am a broadcast frame";
    harness
        .get_machine_mut("machine1")
        .send_local(Mac::BROADCAST, arp);

    harness.tick();
    harness.tick();

    assert!(
        harness
            .get_machine("machine2")
            .local_deliveries()
            .is_empty(),
        "a broadcast must not egress a tx_data-disabled link"
    );
}

/// A star switch naming a machine that is not wired to it must fail to build.
/// Falling back to a shared segment would make every star test pass for the
/// wrong reason: that is the one topology which cannot detect this bug class.
#[test]
fn a_star_switch_naming_an_unwired_hub_is_rejected() {
    setup();
    let mut config = TestConfig::default();
    config
        .switches
        .push(TestSwitchConfig::star("vpn", "absent"));
    config.machines.push(TestMachineConfig {
        name: "present".into(),
        wayfinder: Config {
            links: vec![LinkConfig::test("vpn")],
            ..Default::default()
        },
    });

    let Err(err) = config.validate() else {
        panic!("an unwired hub must be rejected");
    };
    assert!(
        err.contains("absent"),
        "the error must name the machine that could not be found: {err}"
    );
}

/// Sixteen nodes in range of each other is a loud mesh, since each re-floods
/// every other's OGMs, and it is loudest while it starts up. None of that is a
/// flood or an overload.
#[test]
fn a_crowded_healthy_mesh_raises_no_alarms() {
    setup();
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("air"));
    for n in 0..16 {
        config.machines.push(TestMachineConfig {
            name: format!("node{n}"),
            wayfinder: Config {
                links: vec![LinkConfig::test("air")],
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    harness.advance_trickle(Duration::from_secs(120));

    for (name, node) in &harness.machines {
        assert_eq!(node.router().originator_count(), 15, "{name} converged");
        let alarms = node.alarms();
        assert!(alarms.is_empty(), "{name}: {alarms:?}");
    }
}

/// A hub-and-spoke fabric: one switch in star mode, so a spoke's transmission
/// reaches only the hub (see [`Switch::set_hub_port`]). Every node has exactly
/// one interface, which is the point: the hub's only path to `spokeB` is the
/// same interface `spokeA` was heard on.
fn hub_and_two_spokes() -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::star("vpn", "hub"));
    for name in ["hub", "spokeA", "spokeB"] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: vec![LinkConfig::test("vpn")],
                ..Default::default()
            },
        });
    }
    config.validate().unwrap()
}

/// **A node relays between neighbors on one interface that cannot hear each
/// other.** Each spoke learns the other *via the hub*, and data then reaches
/// the far spoke. Excluding the ingress interface left the relay set empty on a
/// one-interface hub, so the spokes never converged — the failure
/// `nix/tests/vpn-data-plane.nix` hit against a real Tailscale tunnel.
#[test]
fn node_relays_between_neighbors_that_cannot_hear_each_other() {
    setup();
    let mut harness = hub_and_two_spokes();

    let a = harness.get_machine("spokeA").ident;
    let b = harness.get_machine("spokeB").ident;

    // Two rounds, not one: a spoke's first OGM reaches the hub before the hub
    // has anything of its own to say about the *other* spoke, so the mesh
    // needs a second Trickle round to carry each spoke's identity all the way
    // across. Inherent to a two-hop path, not to the flooding rule.
    converge_at(&mut harness, Duration::from_secs(1));
    converge_at(&mut harness, Duration::from_secs(2));

    // `neighbor_ident` is the originator's own address, not the next hop, so
    // checking only that a record exists would pass on any path. The next hop
    // is what makes "through the hub's relay" true, and what would catch a
    // regression to direct spoke-to-spoke learning.
    let hub = harness.get_machine("hub").ident;
    assert!(
        harness
            .get_machine("spokeA")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == b && r.best_next_hop == Some(hub)),
        "spokeA must learn spokeB with the hub as next hop"
    );
    assert!(
        harness
            .get_machine("spokeB")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == a && r.best_next_hop == Some(hub)),
        "spokeB must learn spokeA with the hub as next hop"
    );

    harness
        .get_machine_mut("spokeA")
        .send_local(b, b"over the tunnel");
    harness.settle();

    assert_eq!(
        harness.get_machine("spokeB").local_deliveries(),
        vec![host_frame(b, a, b"over the tunnel")],
        "the learned route must actually carry data, forwarded by the hub"
    );
}

/// Churning the hub off and back on must not silently break the star. A
/// reconnected machine gets a **fresh** port, so a designation captured at
/// build time would go on naming the dead one — every spoke frame forwarded
/// into a receiver that no longer exists, and no panic and no log to say so.
#[test]
fn a_reconnected_hub_still_relays_between_the_spokes() {
    setup();
    let mut harness = hub_and_two_spokes();

    let a = harness.get_machine("spokeA").ident;
    let b = harness.get_machine("spokeB").ident;
    converge_at(&mut harness, Duration::from_secs(1));
    converge_at(&mut harness, Duration::from_secs(2));

    harness.disconnect_machine("hub");
    harness.reconnect_machine("hub");

    // The reborn hub starts with empty tables, so it has to re-learn both
    // spokes before it can relay between them again. Assert on the *hub*, not
    // the spokes: a spoke keeps its stale record of the other for a while, so
    // it would report success against a completely dead fabric.
    converge_at(&mut harness, Duration::from_secs(3));
    converge_at(&mut harness, Duration::from_secs(4));

    let hub_originators: Vec<Mac> = harness
        .get_machine("hub")
        .router()
        .originator_table()
        .map(|r| r.neighbor_ident)
        .collect();
    assert!(
        hub_originators.contains(&a) && hub_originators.contains(&b),
        "the reconnected hub must hear both spokes again on its fresh port, got {hub_originators:?}"
    );

    // And the relay must still carry data end to end.
    harness
        .get_machine_mut("spokeA")
        .send_local(b, b"after the reboot");
    harness.settle();
    assert_eq!(
        harness.get_machine("spokeB").local_deliveries(),
        vec![host_frame(b, a, b"after the reboot")],
        "spokeA must still reach spokeB through the reconnected hub"
    );
}

/// **What flooding every interface costs.** A shared segment of N nodes carries
/// **N² OGM frames** per Trickle round — N own emissions plus each node
/// re-flooding the other N-1 — where it carried N. Pinned so any future change
/// to the flooding rule has to move these numbers on purpose.
///
/// Every re-flood here is waste, since each peer heard the original directly;
/// a node just cannot tell this segment from a radio with hidden peers (see
/// `driver_core::Egress::Auto`), and BATMAN-IV floods the same way.
///
/// If a duty-cycle-limited radio segment ever gets crowded: suppressing the
/// re-flood when the sender is the only neighbour heard on that interface
/// recovers N=2, and hearing-based suppression the rest. Both want a
/// measurement behind them, and both would move these numbers deliberately.
#[test]
fn flooding_every_interface_costs_a_quadratic_number_of_ogms() {
    setup();
    for (nodes, expected) in [(2usize, 4usize), (3, 9), (4, 16)] {
        let mut harness = one_switch_with_machines(nodes);

        // Converge first, then count, so this covers steady state only.
        converge_at(&mut harness, Duration::from_secs(1));
        let counter = count_ogms(&mut harness);

        harness.poll_due(Duration::from_secs(30));
        harness.settle();

        assert_eq!(
            counter.load(Ordering::Relaxed),
            expected,
            "{nodes} nodes on one segment: expected {expected} OGM frames per round (n²)"
        );
    }
}

/// **A broadcast still reaches each node exactly once on a multi-access
/// segment.** Newly worth pinning: every node now re-floods every broadcast it
/// hears, so only the engine's de-duplication stops a three-node segment
/// turning one broadcast into a storm of duplicate local deliveries. That path
/// never executed here before — the re-flood set was always empty.
#[test]
fn a_broadcast_is_delivered_exactly_once_despite_mutual_reflooding() {
    setup();
    let mut harness = one_switch_with_machines(3);
    converge_at(&mut harness, Duration::from_secs(1));

    harness
        .get_machine_mut("machine0")
        .send_local(Mac::BROADCAST, b"one copy each");
    harness.settle();

    assert_eq!(
        harness.get_machine("machine0").local_deliveries().len(),
        0,
        "the originator must not deliver its own broadcast back to itself"
    );
    for name in ["machine1", "machine2"] {
        assert_eq!(
            harness.get_machine(name).local_deliveries().len(),
            1,
            "{name} must deliver the broadcast exactly once, not once per re-flood heard"
        );
    }
}

/// A transit OGM is not re-flooded out a `tx_ogm`-disabled link. On a
/// `machine1 — machine2 — machine3` line where machine2's link toward machine3
/// has `tx_ogm: false`, machine2 still *hears* machine1 (rx_ogm on) but never
/// announces onto the far link, so machine3 never learns machine1 — the
/// re-flood (transit) path, exercised through the real driver dispatch, is
/// suppressed distinctly from own-OGM emission.
#[test]
fn ogm_reflood_suppressed_on_tx_ogm_disabled_link() {
    setup();
    let f = LinkFeatures {
        tx_ogm: false, // machine2 stays OGM-silent toward machine3
        ..Default::default()
    };
    let mut harness = line_of_three_mid_gated(f);

    let m1 = harness.get_machine("machine1").ident;
    converge_at(&mut harness, Duration::from_secs(1));

    // The OGM path up to the middle node works: machine2 learned machine1.
    assert!(
        harness
            .get_machine("machine2")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == m1),
        "machine2 must hear machine1 (rx_ogm is on)"
    );
    // But the re-flood onto the tx_ogm-disabled far link is suppressed, so the
    // far node never learns the origin behind the middle node.
    assert!(
        harness
            .get_machine("machine3")
            .router()
            .originator_table()
            .all(|r| r.neighbor_ident != m1),
        "machine3 must not learn machine1: the transit OGM re-flood is gated"
    );
}

/// An IPv4 frame from `src` to `dst` marked with `dscp`.
fn ipv4_frame(dst: Mac, src: Mac, dscp: u8, tag: u8) -> Vec<u8> {
    let mut f = [dst.as_bytes(), src.as_bytes(), &0x0800u16.to_be_bytes()].concat();
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[1] = dscp << 2;
    ip[19] = tag; // tells the frames apart
    f.extend_from_slice(&ip);
    f
}

/// A relay whose far link is set to `urgent` (design 72 §3.2) passes urgent
/// data and ARP on, and holds back everything else, through the real driver
/// dispatch. A broadcast marked EF is held back too: relayed, it is only normal.
#[test]
fn a_relay_sends_only_urgent_data_and_arp_on_an_urgent_link() {
    use wayfinder::class::TrafficClass;
    setup();
    let mut harness = line_of_three_mid_gated(LinkFeatures {
        tx_priority_min: Some(TrafficClass::Urgent),
        ..Default::default()
    });
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;
    for round in [1, 3, 8, 20] {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    let ef = ipv4_frame(m3, m1, 46, 1);
    let unmarked = ipv4_frame(m3, m1, 0, 2);
    let ef_bcast = ipv4_frame(Mac::BROADCAST, m1, 46, 3);
    let mut arp = [
        Mac::BROADCAST.as_bytes(),
        m1.as_bytes(),
        &0x0806u16.to_be_bytes(),
    ]
    .concat();
    arp.extend_from_slice(&[0u8; 28]);
    for (dst, frame) in [
        (m3, &ef),
        (m3, &unmarked),
        (Mac::BROADCAST, &ef_bcast),
        (Mac::BROADCAST, &arp),
    ] {
        harness
            .get_machine_mut("machine1")
            .send_local_eth(dst, frame);
        harness.settle();
    }

    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![ef, arp.clone()],
        "only the urgent unicast and the ARP request cross the urgent link"
    );
    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![ef_bcast, arp],
        "the relay itself still takes both broadcasts"
    );
    assert_eq!(
        harness
            .get_machine("machine2")
            .router()
            .interface_class_drops(1),
        Some(wayfinder::load::ClassDrops { bulk: 0, normal: 2 }),
        "the relay counts the unmarked unicast and the EF broadcast it held back"
    );
}

/// Unset, a slow link's lowest class is `normal` (design 72 §3.2): a relay
/// holds bulk back from it and passes unmarked data, through the real driver
/// dispatch. Set to `bulk`, the same link carries both.
#[test]
fn a_relay_holds_bulk_off_a_slow_link_unless_it_is_set_to_bulk() {
    use wayfinder::class::TrafficClass;
    setup();
    for (min, crosses) in [
        (None, [false, true]),
        (Some(TrafficClass::Bulk), [true, true]),
    ] {
        let mut harness = line_of_three_mid_gated(LinkFeatures {
            tx_priority_min: min,
            ..Default::default()
        });
        harness
            .get_machine_mut("machine2")
            .router_mut()
            .set_link_speed(1, LinkSpeed::Slow);
        let m1 = harness.get_machine("machine1").ident;
        let m3 = harness.get_machine("machine3").ident;
        for round in [1, 3, 8, 20] {
            converge_at(&mut harness, Duration::from_secs(round));
        }

        let bulk = ipv4_frame(m3, m1, 8, 1);
        let unmarked = ipv4_frame(m3, m1, 0, 2);
        for frame in [&bulk, &unmarked] {
            harness
                .get_machine_mut("machine1")
                .send_local_eth(m3, frame);
            harness.settle();
        }
        let expected: Vec<_> = [bulk, unmarked]
            .into_iter()
            .zip(crosses)
            .filter_map(|(f, c)| c.then_some(f))
            .collect();
        assert_eq!(
            harness.get_machine("machine3").local_deliveries(),
            expected,
            "tx_priority_min {min:?}"
        );
    }
}

/// A `tx_data`-off link is not re-advertised: the fronting node learns the
/// nodes behind it (local visibility) but never announces a route to them, so no
/// peer can black-hole traffic toward nodes it can't deliver to. On the
/// `machine1 — machine2 — machine3` line, machine2's link toward machine3 is
/// `tx_data: false`; machine2 still learns machine3 (rx_ogm on), but machine1 —
/// the "control station" one hop further out — never learns machine3, because
/// machine2 doesn't re-flood a route it couldn't honor. This is the anti-black-
/// hole rule that closes the "advertise but can't deliver" gap.
#[test]
fn tx_data_off_link_is_not_readvertised_to_peers() {
    setup();
    let f = LinkFeatures {
        tx_data: false, // machine2 can't deliver onto the far link ⇒ won't advertise it
        ..Default::default()
    };
    let mut harness = line_of_three_mid_gated(f);

    let m3 = harness.get_machine("machine3").ident;
    converge_at(&mut harness, Duration::from_secs(1));

    // The fronting node itself sees machine3 (learned locally for visibility).
    assert!(
        harness
            .get_machine("machine2")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == m3),
        "machine2 must learn machine3 locally (rx_ogm is on)"
    );
    // But it advertises no route to machine3, so the node one hop further out
    // never learns it and thus never tries to route to it and black-hole.
    assert!(
        harness
            .get_machine("machine1")
            .router()
            .originator_table()
            .all(|r| r.neighbor_ident != m3),
        "machine1 must not learn machine3: a tx_data-off link is not re-advertised"
    );
}

/// `origin` is heard by `front` both straight, on a link `front` sends no data
/// on, and through `relay`. `station` sits behind `front`:
///
/// ```text
///    origin ~~~~(no data back)~~~~ front ─── station
///         \                       /
///          ───────── relay ───────
/// ```
fn a_listen_only_link_beside_a_relay() -> TestHarness {
    a_partial_link_beside_a_relay(LinkFeatures {
        tx_data: false,
        ..Default::default()
    })
}

/// The same shape, with `front`'s link to `origin` set to `features`.
fn a_partial_link_beside_a_relay(features: LinkFeatures) -> TestHarness {
    let mut config = TestConfig::default();
    for sw in ["radio", "near", "far", "lan"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    let listen_only = LinkConfig {
        features,
        ..LinkConfig::test("radio")
    };
    let machine = |name: &str, links: Vec<LinkConfig>| TestMachineConfig {
        name: name.into(),
        wayfinder: Config {
            links,
            ..Default::default()
        },
    };
    let full = |names: &[&str]| names.iter().map(|s| LinkConfig::test(*s)).collect();
    config
        .machines
        .push(machine("origin", full(&["near", "radio"])));
    config.machines.push(machine(
        "front",
        vec![
            listen_only,
            LinkConfig::test("far"),
            LinkConfig::test("lan"),
        ],
    ));
    config
        .machines
        .push(machine("relay", full(&["near", "far"])));
    config.machines.push(machine("station", full(&["lan"])));
    config.validate().unwrap()
}

/// A direct link this node sends no data on loses to a relay that works, for
/// the node's own traffic.
#[test]
fn a_link_that_sends_no_data_is_not_routed_over_when_a_relay_works() {
    setup();
    let mut harness = a_listen_only_link_beside_a_relay();
    harness.advance_trickle(Duration::from_secs(60));

    let origin = harness.get_machine("origin").ident;
    let relay = harness.get_machine("relay").ident;
    assert_eq!(best_hop(&harness, "front", "origin"), Some(relay));
    harness
        .get_machine_mut("front")
        .send_local(origin, b"from the front");
    harness.settle();
    assert_eq!(harness.get_machine("origin").local_deliveries().len(), 1);
}

/// And the node behind it hears of the route that works, whichever link the
/// OGM came in on first.
#[test]
fn a_route_around_a_link_that_sends_no_data_is_advertised_and_works() {
    setup();
    let mut harness = a_listen_only_link_beside_a_relay();
    harness.advance_trickle(Duration::from_secs(60));

    let origin = harness.get_machine("origin").ident;
    let front = harness.get_machine("front").ident;
    assert_eq!(best_hop(&harness, "station", "origin"), Some(front));
    harness
        .get_machine_mut("station")
        .send_local(origin, b"from the station");
    harness.settle();
    assert_eq!(harness.get_machine("origin").local_deliveries().len(), 1);
}

/// A link that takes no data in (`rx_data` off) carries no offer of a route
/// through this node: `origin` reaches `station` through `relay`, not over
/// `front`'s radio link, where `front` would drop it (wf-a4z6).
#[test]
fn a_link_that_accepts_no_data_advertises_no_route_through_it() {
    setup();
    let mut harness = a_partial_link_beside_a_relay(LinkFeatures {
        rx_data: false,
        ..Default::default()
    });
    harness.advance_trickle(Duration::from_secs(60));

    let station = harness.get_machine("station").ident;
    let relay = harness.get_machine("relay").ident;
    assert_eq!(best_hop(&harness, "origin", "station"), Some(relay));
    harness
        .get_machine_mut("origin")
        .send_local(station, b"from the origin");
    harness.settle();
    assert_eq!(harness.get_machine("station").local_deliveries().len(), 1);
}

/// The same holds for `front` itself, by link symmetry (design 30): `front`
/// re-floods and echoes nothing on the link, so `origin` never learns there that
/// `front` hears it, and takes `relay`. `front` still sends to `origin` over
/// the link where it hears `origin`'s OGMs there. What `origin` sees of it: one
/// neighbour heard but not verified, no echo ratio, and no alarm.
#[test]
fn a_link_that_accepts_no_data_is_routed_around_to_its_node_and_still_sends() {
    setup();
    for (features, back_direct) in [
        (
            LinkFeatures {
                rx_data: false,
                ..Default::default()
            },
            true,
        ),
        // An `OgmEcho` answers instead of a re-flood here, and must not
        // verify the link either. `front` learns no route over it.
        (
            LinkFeatures {
                rx_data: false,
                rx_ogm: false,
                ..Default::default()
            },
            false,
        ),
    ] {
        let mut harness = a_partial_link_beside_a_relay(features);
        harness.advance_trickle(Duration::from_secs(60));

        let origin = harness.get_machine("origin").ident;
        let front = harness.get_machine("front").ident;
        let relay = harness.get_machine("relay").ident;
        assert_eq!(
            best_hop(&harness, "origin", "front"),
            Some(relay),
            "{features:?}"
        );
        assert_eq!(
            best_hop(&harness, "front", "origin"),
            Some(if back_direct { origin } else { relay }),
            "{features:?}"
        );
        let at_origin = harness.get_machine("origin").router();
        assert_eq!(at_origin.unverified_neighbor_count(), 1, "{features:?}");
        assert_eq!(at_origin.echo_ratio(front), None, "{features:?}");
        let alarms = harness.get_machine("origin").alarms();
        assert!(alarms.is_empty(), "{features:?}: {alarms:?}");

        harness
            .get_machine_mut("origin")
            .send_local(front, b"to the front");
        harness
            .get_machine_mut("front")
            .send_local(origin, b"to the origin");
        harness.settle();
        assert_eq!(
            harness.get_machine("front").local_deliveries().len(),
            1,
            "{features:?}"
        );
        assert_eq!(
            harness.get_machine("origin").local_deliveries().len(),
            1,
            "{features:?}"
        );
    }
}

/// On an authenticated mesh the route into a node is proven by the next-hop
/// challenge, not by the echo, so `front` must not answer one on a link that
/// takes no data in: `origin` then proves `relay` and its data arrives
/// (wf-69ls). A link that only sends no data still takes it in, so there
/// `front` answers and `origin` keeps the direct route.
#[test]
fn an_authenticated_link_that_accepts_no_data_proves_no_route_into_its_node() {
    setup();
    for (features, direct) in [
        (
            LinkFeatures {
                rx_data: false,
                ..Default::default()
            },
            false,
        ),
        (
            LinkFeatures {
                tx_data: false,
                ..Default::default()
            },
            true,
        ),
    ] {
        let mut harness = a_partial_link_beside_a_relay(features);
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        for (i, name) in ["origin", "front", "relay", "station"].iter().enumerate() {
            enable_auth(harness.get_machine_mut(name), &authority, i);
        }
        for _ in 0..6 {
            harness.advance_trickle(Duration::from_secs(40));
        }

        let front = harness.get_machine("front").ident;
        let relay = harness.get_machine("relay").ident;
        assert_eq!(
            best_hop(&harness, "origin", "front"),
            Some(if direct { front } else { relay }),
            "{features:?}"
        );
        harness
            .get_machine_mut("origin")
            .send_local(front, b"to the front");
        harness.settle();
        assert_eq!(
            harness.get_machine("front").local_deliveries().len(),
            1,
            "{features:?}"
        );
    }
}

/// Turning `tx_data` off on a running node moves its traffic at once, in the
/// report too, and turning it back on brings the direct route back.
#[test]
fn traffic_moves_when_a_link_stops_sending_data() {
    setup();
    let mut harness = a_listen_only_link_beside_a_relay();
    let origin = harness.get_machine("origin").ident;
    let relay = harness.get_machine("relay").ident;
    set_tx_data(&mut harness, "front", true);
    harness.advance_trickle(Duration::from_secs(60));
    assert_eq!(best_hop(&harness, "front", "origin"), Some(origin));

    set_tx_data(&mut harness, "front", false);
    assert_eq!(best_hop(&harness, "front", "origin"), Some(relay));
    harness
        .get_machine_mut("front")
        .send_local(origin, b"moved");
    harness.settle();
    assert_eq!(harness.get_machine("origin").local_deliveries().len(), 1);

    harness.advance_trickle(Duration::from_secs(120));
    set_tx_data(&mut harness, "front", true);
    harness.advance_trickle(Duration::from_secs(180));
    assert_eq!(best_hop(&harness, "front", "origin"), Some(origin));
}

/// Turn `tx_data` on or off on `name`'s first link while it runs.
fn set_tx_data(h: &mut TestHarness, name: &str, tx_data: bool) {
    let now = h.clock;
    let features = LinkFeatures {
        tx_data,
        ..Default::default()
    };
    let router = h.get_machine_mut(name).router_mut();
    assert!(router.apply_runtime_link_features(0, features, now));
}

/// Nodes that all hear `origin` on one radio stop sending data on it. Each
/// still holds the others' old offers, so they pick each other: a loop. Three
/// or more never see their own name on the re-floods, and must not keep the
/// loop alive by passing on the numbers they still hear from `origin`.
///
/// One front is the plain case: `station`, the only other neighbour, routes to
/// `origin` through it.
#[test]
fn a_loop_opened_by_links_that_stop_sending_data_closes() {
    setup();
    for count in 1..=4 {
        let fronts = &["f1", "f2", "f3", "f4"][..count];
        let mut config = TestConfig::default();
        for sw in ["radio", "lan"] {
            config.switches.push(TestSwitchConfig::shared(sw));
        }
        let nodes = [("origin", &["radio"][..]), ("station", &["lan"])];
        let fronts_on = fronts.iter().map(|f| (*f, &["radio", "lan"][..]));
        for (name, links) in nodes.into_iter().chain(fronts_on) {
            config.machines.push(TestMachineConfig {
                name: name.into(),
                wayfinder: Config {
                    links: links.iter().map(|s| LinkConfig::test(*s)).collect(),
                    ..Default::default()
                },
            });
        }
        let mut harness = config.validate().unwrap();
        harness.advance_trickle(Duration::from_secs(120));
        let origin = harness.get_machine("origin").ident;
        assert!(best_hop(&harness, "station", "origin").is_some());

        for front in fronts {
            set_tx_data(&mut harness, front, false);
        }
        // Four OGM intervals: the old offers count as silent after three.
        let stopped = harness.clock;
        harness.advance_trickle(stopped + Duration::from_secs(4 * 32));
        for front in fronts {
            assert_eq!(
                best_hop(&harness, front, "origin"),
                Some(origin),
                "{front} of {count} still routes through another front"
            );
        }
        assert_forwarding_graph_loop_free(&harness);

        // With nobody offering a route, `station`'s ages out.
        harness.advance_trickle(stopped + Duration::from_secs(8 * 32));
        assert_eq!(best_hop(&harness, "station", "origin"), None);
        for sender in fronts.iter().chain(&["station"]) {
            harness
                .get_machine_mut(sender)
                .send_local(origin, b"nowhere to go");
            assert_eq!(harness.tick(), 0, "{sender} of {count} sent it on");
        }
    }
}

/// On an authenticated mesh data goes where the neighbour proved itself. When
/// that link stops sending data, the proof moves to the other at once, rather
/// than at its next renewal.
#[test]
fn a_proof_moves_off_a_link_that_stops_sending_data() {
    setup();
    let mut harness = authenticated_cables(&["a", "b"], &[("a", "b"), ("b", "a")]);
    harness
        .get_machine_mut("a")
        .router_mut()
        .set_link_speed(0, LinkSpeed::Fast);
    harness.advance_trickle(Duration::from_secs(120));

    set_tx_data(&mut harness, "a", false);
    // The next event the mesh has due: the challenge.
    let now = harness.clock;
    harness.poll_due(now);
    harness.settle();

    let b = harness.get_machine("b").ident;
    harness.get_machine_mut("a").send_local(b, b"hello");
    harness.settle();
    assert_eq!(harness.get_machine("b").local_deliveries().len(), 1);
}

/// Of two links to one neighbour, data takes the one this node sends data on,
/// even when the other is faster.
#[test]
fn data_leaves_on_the_link_that_sends_data() {
    setup();
    let mut config = TestConfig::default();
    for sw in ["fast", "slow"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    for (name, tx_data) in [("a", false), ("b", true)] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: vec![
                    LinkConfig {
                        features: LinkFeatures {
                            tx_data,
                            ..Default::default()
                        },
                        ..LinkConfig::test("fast")
                    },
                    LinkConfig::test("slow"),
                ],
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    let router = harness.get_machine_mut("a").router_mut();
    router.set_link_speed(0, LinkSpeed::Fast);
    router.set_link_speed(1, LinkSpeed::Slow);
    harness.advance_trickle(Duration::from_secs(60));

    let b = harness.get_machine("b").ident;
    harness.get_machine_mut("a").send_local(b, b"hello");
    harness.settle();
    assert_eq!(harness.get_machine("b").local_deliveries().len(), 1);
}

/// Three nodes share one switch, so each is a direct neighbor of the other
/// two.  After OGM convergence a unicast is routed only to its addressee:
/// machine0 → machine2 is delivered at machine2 and never seen by machine1,
/// and likewise machine0 → machine1 lands only at machine1.  The negative
/// deliveries stand in for the per-port tap assertions of the old test —
/// the switch's learned forwarding is what keeps the wrong node silent.
#[test]
fn three_routers_all_connected_discover_and_exchange() {
    setup();
    let mut harness = one_switch_with_machines(3);

    // Two rounds of OGMs so every node learns direct routes to the others.
    harness.poll_due(Duration::from_secs(1));
    harness.tick();
    harness.tick();
    harness.tick();

    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    let m0 = harness.get_machine("machine0").ident;

    // ── unicast machine0 → machine2 ──────────────────────────────────────
    let m2 = harness.get_machine("machine2").ident;
    harness
        .get_machine_mut("machine0")
        .send_local(m2, b"hello from 0 to 2");

    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(m2, m0, b"hello from 0 to 2")],
        "machine2 should receive the exact payload"
    );
    assert!(
        harness
            .get_machine("machine1")
            .local_deliveries()
            .is_empty(),
        "the unicast for machine2 must not be delivered at machine1"
    );

    // ── unicast machine0 → machine1 ──────────────────────────────────────
    let m1 = harness.get_machine("machine1").ident;
    harness
        .get_machine_mut("machine0")
        .send_local(m1, b"hello from 0 to 1");

    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();
    harness.tick();

    assert_eq!(
        harness.get_machine("machine1").local_deliveries(),
        vec![host_frame(m1, m0, b"hello from 0 to 1")],
        "machine1 should receive the exact payload"
    );
    assert_eq!(
        harness.get_machine("machine2").local_deliveries().len(),
        1,
        "machine2 must not receive the unicast addressed to machine1"
    );
}

/// After the mesh has converged, a single round of OGMs must propagate and
/// then *stop*: each node forwards each `(originator, seqno)` at most once, so
/// the fabric falls silent within a few ticks.  A forwarding loop — e.g.
/// re-flooding an OGM back out the interface it arrived on, or re-forwarding a
/// sequence number already seen — instead keeps OGMs circulating until their
/// TTL drains (~50 hops), which this test catches as OGM traffic that never
/// ceases.
#[test]
fn ogms_stop_after_convergence() {
    setup();
    let mut harness = line_of_three();

    // Converge, then drain every in-flight OGM from the initial poll so the
    // fabric is quiet before we begin measuring.
    verify_neighbors(&mut harness);
    harness.poll_due(Duration::from_secs(3));
    for _ in 0..80 {
        harness.tick();
    }
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    // Watch every OGM that crosses the fabric from here on.
    let counter = count_ogms(&mut harness);

    // Emit one fresh OGM from every node.  In a loop-free mesh this single
    // round reaches every node and then dies within the network diameter.
    harness.poll_due(Duration::from_secs(4));

    // 4 ticks are the required number for the network to settle here
    const SETTLE_TICKS: usize = 4;
    for _ in 0..SETTLE_TICKS {
        harness.tick();
    }
    let after_settle = counter.load(Ordering::Relaxed);

    // ...after which the fabric must stay silent: with no new poll, a converged
    // mesh has nothing left to forward.
    const QUIET_TICKS: usize = 20;
    for _ in 0..QUIET_TICKS {
        harness.tick();
    }
    assert_eq!(
        counter.load(Ordering::Relaxed),
        after_settle,
        "OGMs must stop after a converged mesh floods one round; continued \
         OGM traffic indicates a forwarding loop",
    );
}

/// Assert the mesh's **data plane** is loop-free: from every node, following
/// `best_next_hop` toward every destination it holds a route to never revisits
/// a node.
///
/// It does not assert the walk *reaches* the destination — see the narrowness
/// note below, which is deliberate.
///
/// This is a different property from the one [`TestHarness::settle`] and
/// [`ogms_stop_after_convergence`] check, and the distinction is the whole
/// reason it exists. Those assert the *control plane* quiesces — that a flooded
/// OGM stops circulating. A mesh can do that perfectly and still settle on
/// routing tables that point at each other: the seqno gate stops the OGM going
/// round while `best_next_hop` sends *data* frames round in a circle until
/// their TTL drains. Nothing in the harness noticed that before this.
///
/// Deliberately narrow. A destination with no usable next hop, or a hop this
/// harness does not own (a synthetic originator no machine plays), ends the
/// walk rather than failing it — a black hole is a real bug but a different
/// one, and an invariant that fails for two unrelated reasons gets switched
/// off. This fails for exactly one reason: a cycle.
fn assert_forwarding_graph_loop_free(h: &TestHarness) {
    let by_ident: std::collections::HashMap<Mac, &TestRouter> = h
        .machines
        .values()
        .map(|m| (m.router().self_ident(), m))
        .collect();

    let sources: Vec<Mac> = by_ident.keys().copied().collect();
    let destinations = |src: Mac| -> Vec<Mac> {
        by_ident
            .get(&src)
            .map(|m| {
                m.router()
                    .originator_table()
                    .map(|r| r.neighbor_ident)
                    .collect()
            })
            .unwrap_or_default()
    };
    let next_hop = |at: Mac, dest: Mac| -> Option<Mac> {
        by_ident
            .get(&at)?
            .router()
            .originator_table()
            .find(|r| r.neighbor_ident == dest)
            .and_then(|r| r.best_next_hop)
    };

    assert_walks_are_acyclic(&sources, destinations, next_hop);
}

/// The cycle check itself, over an abstract forwarding table rather than a
/// harness.
///
/// Split out so the assertion can be *tested*, which matters more here than
/// the usual argument for extracting a function: this invariant has never been
/// observed to fail. It was introduced green — it passed on all 84 existing
/// topologies — so nothing so far distinguishes "no mesh in the suite loops"
/// from "the walk breaks out before it can notice". A negative control against
/// a synthetic looping table settles that, and cannot be built from real
/// routers without corrupting one on purpose.
///
/// `next_hop(at, dest)` is how `at` would forward a frame addressed to `dest`;
/// `None` ends that walk.
fn assert_walks_are_acyclic<D, N>(sources: &[Mac], destinations: D, next_hop: N)
where
    D: Fn(Mac) -> Vec<Mac>,
    N: Fn(Mac, Mac) -> Option<Mac>,
{
    for &src in sources {
        for dest in destinations(src) {
            if dest == src {
                continue;
            }

            let mut at = src;
            let mut visited = vec![src];
            // Bounded by the node count regardless of what the tables say, so
            // a cycle fails the assertion below rather than hanging here.
            for _ in 0..=sources.len() {
                let Some(hop) = next_hop(at, dest) else {
                    break;
                };
                if hop == dest {
                    break;
                }
                assert!(
                    !visited.contains(&hop),
                    "routing loop reaching {dest:?} from {src:?}: the path \
                     revisits {hop:?} after {visited:?}. Each node forwards to \
                     the next, so a data frame for {dest:?} circulates here \
                     until its TTL drains.",
                );
                visited.push(hop);
                at = hop;
            }
        }
    }
}

/// The negative control for [`assert_walks_are_acyclic`]: a forwarding table
/// that *does* loop must fail it.
///
/// Two nodes each naming the other as the next hop toward a third — the shape
/// the production incident took, where a node routed the CA through a dongle
/// whose own next hop for the CA was that node.
#[test]
#[should_panic(expected = "routing loop reaching")]
fn the_loop_check_fails_on_a_forwarding_table_that_loops() {
    let (a, b, dest) = (machine_ident(0), machine_ident(1), machine_ident(2));
    assert_walks_are_acyclic(
        &[a, b],
        |_| vec![dest],
        |at, _| Some(if at == a { b } else { a }),
    );
}

/// And it must stay silent on a table that merely forwards.
#[test]
fn the_loop_check_passes_a_chain_that_reaches_its_destination() {
    let (a, b, dest) = (machine_ident(0), machine_ident(1), machine_ident(2));
    assert_walks_are_acyclic(
        &[a, b],
        |_| vec![dest],
        |at, d| {
            if at == a { Some(b) } else { Some(d) }
        },
    );
}

/// A stub neighbour must not become a *path* to the node behind this one.
///
/// [`line_of_three`] is `machine1 — machine2 — machine3`, so from `machine2`
/// there is exactly one way to reach `machine1`: directly. `machine3` is a stub
/// whose only route to `machine1` runs back through `machine2`.
///
/// But floods go out every interface including the ingress one
/// (`driver_core::Egress::Auto`, and deliberately so — per-interface exclusion
/// black-holed real topologies), so `machine2` re-floods `machine1`'s OGM to
/// `machine3`, and `machine3` floods it straight back. Path learning is *also*
/// deliberately not gated on the sequence number advancing (design 09 §8.11 —
/// gating it turned one replayed frame into a targeted route denial), so
/// `machine2` learns that echo as a second path to `machine1`.
///
/// Neither of those decisions is wrong on its own; together they manufactured a
/// path that did not exist. Before the `RouteVia` guard landed, that was not
/// merely cosmetic:
///
///   * `paths` holds **four** entries. A phantom occupies a slot a genuine
///     redundant path would otherwise take.
///   * It is regenerated from this node's own re-flood over whatever link the
///     stub is on, so on a fast, lossless stub it is always fresh — while the
///     real path ages on the far node's cadence.
///   * Selecting it is a loop: `machine3`'s own next hop toward `machine1` is
///     `machine2`.
///
/// Nothing in `BatmanOgmPacket` itself tells the two apart: `machine2` sees
/// `orig = machine1` and `frame.src = machine3` in both the genuine and the
/// laundered case. What separates them is the record the *forwarder* writes —
/// `TvlvType::RouteVia`, naming the neighbour it heard the OGM from. Here
/// `machine3` stamps `machine2`, so `machine2` recognises its own re-flood and
/// drops it instead of booking a path.
#[test]
fn a_stub_neighbour_is_not_a_path_to_the_hub_behind_it() {
    setup();
    let mut harness = line_of_three();
    converge_at(&mut harness, Duration::from_secs(1));

    let hub = machine_ident(0);
    let stub = machine_ident(2);
    let us = harness.machines.get("machine2").unwrap().router();

    let record = us
        .originator_table()
        .find(|r| r.neighbor_ident == hub)
        .expect("machine2 must have a route to machine1");

    assert_eq!(
        record.best_next_hop,
        Some(hub),
        "machine1 is a direct neighbour, so it must be its own next hop",
    );

    let via_stub: Vec<_> = record
        .paths
        .iter()
        .filter(|p| p.neighbor_ident == stub)
        .collect();
    assert!(
        via_stub.is_empty(),
        "machine3 is a stub whose only route to machine1 is back through \
         machine2, so it must not appear as a path to machine1. Found \
         {via_stub:?} among {:?}",
        record.paths,
    );
}

/// When the node that is a destination's *best* next hop goes offline, traffic
/// must fail over to the next-best path instead of black-holing.
///
/// In [`two_paths_unequal_length`], `a` reaches `d` via `b` (2 hops, higher TQ)
/// or via `c→e` (3 hops, lower TQ).  `a` picks `b`.  Because the `c→e` route's
/// OGMs carry a strictly lower TQ, they never overwrite `a`'s recorded best hop
/// on their own — so once `b` is gone, `a` keeps forwarding into a black hole
/// until the stale path is aged out and the best hop recomputed from what
/// remains.  Time is driven by the harness's virtual clock so the staleness is
/// deterministic, not wall-clock dependent.
#[test]
fn traffic_fails_over_when_best_next_hop_disconnects() {
    setup();
    let mut harness = two_paths_unequal_length();

    let a = harness.get_machine("a").ident;
    let b = harness.get_machine("b").ident;
    let c = harness.get_machine("c").ident;
    let d = harness.get_machine("d").ident;

    // Converge: a few poll rounds, each fully drained.
    for round in 1..=3 {
        harness.poll_due(Duration::from_secs(round));
        for _ in 0..10 {
            harness.tick();
        }
    }

    let record = |h: &TestHarness| {
        h.get_machine("a")
            .router()
            .originator_table()
            .find(|r| r.neighbor_ident == d)
            .cloned()
            .expect("a must have learned a route to d")
    };

    // Precondition: `a` reaches `d` via `b` (the shorter, higher-TQ path).  The
    // longer `c→e` route carries a strictly lower TQ, so even once `a` learns it
    // the metric alone never promotes it over the recorded `b` path.
    assert_eq!(
        record(&harness).best_next_hop,
        Some(b),
        "a's best next hop to d should be b (the 2-hop path)"
    );

    // `b` goes offline: drop it from the simulation so it stops originating and
    // forwarding.  Its switch ports go dead but the fabric tolerates that.
    harness.machines.remove("b");

    // Let plenty of virtual time pass while the surviving `c→e` route keeps
    // refreshing, far beyond any reasonable neighbor timeout, so the stale `b`
    // path ages out and `a` recomputes its best hop.
    for secs in (100..=1000).step_by(100) {
        harness.poll_due(Duration::from_secs(secs));
        for _ in 0..10 {
            harness.tick();
        }
    }

    let after = record(&harness);
    assert_eq!(
        after.best_next_hop,
        Some(c),
        "after b is lost, a must fail over to the c→e path"
    );

    // End-to-end: a unicast from `a` to `d` must still arrive, now routed the
    // long way round via c→e.
    harness
        .get_machine_mut("a")
        .send_local(d, b"hello via failover");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries(),
        vec![host_frame(d, a, b"hello via failover")],
        "d must receive the unicast over the surviving c→e path"
    );
}

/// A direct neighbor that goes offline and later returns must be re-learned,
/// restoring end-to-end traffic.  Two nodes share a switch; once converged each
/// knows the other directly.  When machine2 powers off, its route ages out of
/// machine1's table (see [`age_out`]).
/// When the *same* node (same identity, empty tables) comes back, both must
/// rediscover each other and a unicast must flow again.
#[test]
fn route_restored_after_neighbor_reconnects() {
    setup();
    let mut harness = simple_pair();
    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;

    // Converge over a few rounds: each node learns the other as a direct
    // neighbor *and* its steady OGM cadence (~1 s/round), which sets the
    // observed-rate purge budget the age-out below relies on.
    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        1
    );
    assert_eq!(
        harness.get_machine("machine2").router().originator_count(),
        1
    );

    // machine2 powers off.  Drive enough OGM rounds with only machine1 polling
    // that its now-unrefreshed route to machine2 ages out by round gap.
    harness.disconnect_machine("machine2");
    age_out(&mut harness);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        0,
        "machine1 must drop the stale route once machine2 stops refreshing it"
    );

    // machine2 returns with its original identity but empty tables.
    harness.reconnect_machine("machine2");
    reconverge(&mut harness);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        1,
        "machine1 must relearn machine2 after it returns"
    );
    assert_eq!(
        harness.get_machine("machine2").router().originator_count(),
        1,
        "the reborn machine2 must relearn machine1"
    );

    // End-to-end: a unicast flows again over the restored direct link.
    harness
        .get_machine_mut("machine1")
        .send_local(m2, b"welcome back");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine2").local_deliveries(),
        vec![host_frame(m2, m1, b"welcome back")],
        "machine2 must receive traffic again after reconnecting"
    );
}

/// A direct neighbor's link-quality entry must not outlive the neighbor in the
/// routing table: once machine2 goes silent and its route ages out of
/// machine1's originator table, machine1's link-quality table must drop
/// machine2's row too. Otherwise the management API's Link Quality view keeps
/// showing a neighbor the Routing Table view has already forgotten.
#[test]
fn link_quality_entry_pruned_when_neighbor_ages_out() {
    setup();
    let mut harness = simple_pair();
    let m2 = harness.get_machine("machine2").ident;

    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        1
    );
    assert!(
        harness
            .get_machine("machine1")
            .router()
            .link_quality_records()
            .iter()
            .any(|r| r.neighbor == m2),
        "machine1 must have a link-quality entry for machine2 once converged"
    );

    harness.disconnect_machine("machine2");
    age_out(&mut harness);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        0,
        "machine1 must drop the stale route once machine2 stops refreshing it"
    );
    assert!(
        !harness
            .get_machine("machine1")
            .router()
            .link_quality_records()
            .iter()
            .any(|r| r.neighbor == m2),
        "machine1's link-quality entry for machine2 must be pruned once machine2 ages out of the originator table"
    );
}

/// When the *only* relay on a line goes offline there is no alternate path, so
/// traffic must black-hole rather than be misdelivered; when the relay returns
/// the path heals.  In [`line_of_three`] machine1 reaches machine3 solely
/// through machine2.  Dropping machine2 leaves machine1 with no route once the
/// stale entry ages out — machine3 hears nothing more — and reconnecting it
/// restores delivery.
#[test]
fn sole_relay_disconnect_blackholes_then_recovers() {
    setup();
    let mut harness = line_of_three();
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;

    // Converge the line over a few rounds — learning each route's steady OGM
    // cadence (~1 s/round) so the age-out below has an observed-rate budget —
    // then confirm the baseline machine1 → machine3 delivery over the relay.
    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    for r in harness.machines.values() {
        assert_eq!(r.router().originator_count(), 2);
    }
    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"before");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"before")],
        "baseline: machine3 receives over the relay"
    );

    // The sole relay drops.  After the stale routes age out machine1 has nowhere
    // to forward, so a send must not reach machine3.
    harness.disconnect_machine("machine2");
    age_out(&mut harness);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        0,
        "with the relay gone, machine1's routes to both 2 and 3 age out"
    );
    harness.get_machine_mut("machine1").send_local(m3, b"lost");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"before")],
        "no new delivery while the only relay is offline"
    );

    // The relay returns; after re-convergence the path heals end-to-end.
    harness.reconnect_machine("machine2");
    converge_at(&mut harness, Duration::from_secs(160));
    // The returned relay has to be heard back before it re-floods (design 30).
    converge_at(&mut harness, Duration::from_secs(200));
    for name in ["machine1", "machine2", "machine3"] {
        assert_eq!(
            harness.get_machine(name).router().originator_count(),
            2,
            "{name} must re-converge after the relay returns"
        );
    }
    harness.get_machine_mut("machine1").send_local(m3, b"after");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"before"), host_frame(m3, m1, b"after"),],
        "delivery resumes once the relay is back"
    );
}

/// After failing over to a longer path, a node must *reclaim* the preferred
/// shorter path when its best next hop comes back.  In
/// [`two_paths_unequal_length`] `a` prefers `b` (2 hops, higher TQ).  Losing `b`
/// forces failover to the lower-TQ `c→e` path; when `b` returns its higher-TQ
/// OGMs must promote it back to best next hop (the engine lowers `max_tq` to the
/// surviving path on purge, so the returning higher-TQ path wins again).
#[test]
fn best_hop_reclaims_preferred_path_after_reconnect() {
    setup();
    let mut harness = two_paths_unequal_length();
    let a = harness.get_machine("a").ident;
    let b = harness.get_machine("b").ident;
    let c = harness.get_machine("c").ident;
    let d = harness.get_machine("d").ident;

    let best_hop_to_d = |h: &TestHarness| {
        h.get_machine("a")
            .router()
            .originator_table()
            .find(|r| r.neighbor_ident == d)
            .and_then(|r| r.best_next_hop)
    };

    // Converge: `a` prefers the 2-hop path via `b`.
    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(
        best_hop_to_d(&harness),
        Some(b),
        "a should prefer the shorter path via b"
    );

    // `b` drops; after the stale high-TQ path ages out, `a` fails over to c→e.
    harness.disconnect_machine("b");
    age_out(&mut harness);
    assert_eq!(
        best_hop_to_d(&harness),
        Some(c),
        "with b gone, a must fall back to the c→e path"
    );

    // `b` returns; its shorter, higher-TQ path must be reclaimed as preferred.
    harness.reconnect_machine("b");
    // A returning neighbour earns its echo ratio back over a full window of 16
    // emissions (design 41 §9.3), so the reclaim takes that long.
    for secs in (700..=2300).step_by(100) {
        converge_at(&mut harness, Duration::from_secs(secs));
    }
    assert_eq!(
        best_hop_to_d(&harness),
        Some(b),
        "once b is back its higher-TQ path must win again"
    );

    // And traffic flows over the restored preferred path.
    harness
        .get_machine_mut("a")
        .send_local(d, b"preferred again");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries(),
        vec![host_frame(d, a, b"preferred again")],
        "d must receive over the reclaimed b path"
    );
}

/// Repeated churn on the relay must not corrupt routing: after a node flaps
/// offline/online several times, the mesh must still converge and carry traffic.
/// Each cycle keeps machine2 down long enough for its routes to age out, then
/// brings it back, stressing the relearning path under repeated disruption.
#[test]
fn flapping_relay_reconverges() {
    setup();
    let mut harness = line_of_three();
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;

    converge_at(&mut harness, Duration::from_secs(1));

    // Flap the relay three times.  Each down leg drives enough OGM rounds for the
    // relay's routes to fully age out before it returns on the up leg, and each
    // up leg gives the survivors a full backed-off interval to emit again, so
    // the relearning is driven by the mesh's own schedule rather than by a poll
    // that happens to land on a due instant.
    for _ in 0..3 {
        harness.disconnect_machine("machine2");
        age_out(&mut harness);

        harness.reconnect_machine("machine2");
        reconverge(&mut harness);
    }

    // After the churn settles the line must be fully converged again...
    reconverge(&mut harness);
    for name in ["machine1", "machine2", "machine3"] {
        assert_eq!(
            harness.get_machine(name).router().originator_count(),
            2,
            "{name} must re-converge after repeated relay flaps"
        );
    }

    // ...and end-to-end traffic flows.
    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"still here");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"still here")],
        "the line must carry traffic after the relay's churn settles"
    );
}

/// Two nodes on disjoint paths can drop simultaneously and the mesh must both
/// black-hole correctly and recover.  In [`two_paths_unequal_length`] `a`
/// reaches `d` via `b` (2 hops) or via `c→e` (3 hops).  Dropping both `b` and
/// `e` at once severs *every* path to `d`; once it ages out `a` has no route and
/// traffic is dropped.  Bringing both back restores the mesh, and `a` settles on
/// the preferred path via `b`.
#[test]
fn simultaneous_disconnects_blackhole_then_recover() {
    setup();
    let mut harness = two_paths_unequal_length();
    let a = harness.get_machine("a").ident;
    let b = harness.get_machine("b").ident;
    let d = harness.get_machine("d").ident;

    let route_to_d = |h: &TestHarness| {
        h.get_machine("a")
            .router()
            .originator_table()
            .find(|r| r.neighbor_ident == d)
            .and_then(|r| r.best_next_hop)
    };

    // Converge both a→d paths.
    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert!(
        route_to_d(&harness).is_some(),
        "a should know a route to d after convergence"
    );

    // Both relays — b (the 2-hop path) and e (the tail of the c→e path) — drop at
    // once.  a→d now has no surviving path.
    harness.disconnect_machine("b");
    harness.disconnect_machine("e");
    age_out(&mut harness);
    assert_eq!(
        route_to_d(&harness),
        None,
        "with both b and e gone, a must have no route to d"
    );

    let before = harness.get_machine("d").local_deliveries().len();
    harness.get_machine_mut("a").send_local(d, b"into the void");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries().len(),
        before,
        "no delivery while both paths are down"
    );

    // Both return; `a` re-converges and prefers the restored 2-hop path via `b`.
    harness.reconnect_machine("b");
    harness.reconnect_machine("e");
    for secs in (700..=1300).step_by(100) {
        converge_at(&mut harness, Duration::from_secs(secs));
    }
    assert_eq!(
        route_to_d(&harness),
        Some(b),
        "a should reconverge onto the preferred path via b"
    );
    harness.get_machine_mut("a").send_local(d, b"back online");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries(),
        vec![host_frame(d, a, b"back online")],
        "delivery resumes once both paths are restored"
    );
}

// ── equal-cost tie-break stability ─────────────────────────────────────────
//
// Every failover test above uses a path pair with a *strictly* unequal TQ (a
// shorter, higher-quality path and a longer, lower-quality one), so the
// engine's metric alone decides the winner. This exercises the other case: two
// paths that are exactly tied. `handle_ogm` (`libs/batman/src/engine.rs`) keeps
// the incumbent on a tie (only a *strictly* better path displaces it), but the
// periodic purge sweep's `recompute_best` deliberately recomputes from scratch
// and prefers the most-recently-refreshed path on a tie instead — favoring
// freshness against the risk that the older tied path is about to be evicted
// by loss. So `a`'s pick between `b`/`c` may legitimately swap from round to
// round; what must never happen is that swap being mistaken for a topology
// change, which would reset Trickle and re-flood the mesh. Neither
// `handle_ogm` nor `purge_stale` flips `topology_changed` for a pure
// best-hop swap (only a genuinely new/lost originator or path does), so this
// is a regression test for that invariant, not for a fixed pick.

/// With two equal-length paths (`a–b–d` and `a–c–d` in [`diamond`]), both carry
/// the same TQ, so `a`'s best-next-hop pick between `b` and `c` may swap from
/// round to round (the periodic purge sweep prefers the freshest tied path).
/// That swap must not be treated as a topology change: every interface must
/// still back all the way off to `i_max` and stay there — exactly like the
/// loop-free settling test — and delivery must keep working over whichever
/// tied path is currently selected.
#[test]
fn equal_cost_path_swaps_do_not_trigger_reflood() {
    setup();
    let i_max = Duration::from_secs(8);
    let mut harness = diamond(8_000);
    let a = harness.get_machine("a").ident;
    let b = harness.get_machine("b").ident;
    let c = harness.get_machine("c").ident;
    let d = harness.get_machine("d").ident;

    // Warm up well past the time the backoff needs to climb 1→2→4→8s, and past
    // several periodic purge sweeps that could churn the tied best-hop pick,
    // then run a further window over which the mesh must stay both complete
    // and calm — mirroring `diamond_plus_k5_settles_to_i_max`'s proven timing.
    let min_full = harness.run_trickle(Duration::from_secs(40), Duration::from_secs(80));
    assert_eq!(
        min_full, 3,
        "a, b, c, and d must continuously know their other 3 peers despite any tied-path churn"
    );

    let hop = harness
        .get_machine("a")
        .router()
        .originator_table()
        .find(|r| r.neighbor_ident == d)
        .and_then(|r| r.best_next_hop);
    assert!(
        hop == Some(b) || hop == Some(c),
        "a's best next hop to d must be one of the two equal-cost neighbors, got {hop:?}"
    );

    // The tied pick swapping (if it did) must not have been treated as a
    // topology change: every interface must have backed off to i_max and
    // stayed there, not been pinned near i_min by spurious Trickle resets.
    for (name, machine) in harness.machines.iter() {
        for e in machine.router().ogm_schedule() {
            assert_eq!(
                e.current_interval, i_max,
                "node {name} iface {} never backed off to i_max (stuck at {:?}) — a tied \
                 best-hop swap incorrectly reset the Trickle timer",
                e.iface_idx, e.current_interval
            );
        }
    }

    // End-to-end: delivery works over whichever tied path is currently in use.
    harness
        .get_machine_mut("a")
        .send_local(d, b"steady over equal-cost path");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries(),
        vec![host_frame(d, a, b"steady over equal-cost path")],
    );
}

// ── link-down scenarios (the wire dies, the node lives) ───────────────────
//
// Distinct from the reboot tests above: `disconnect_machine` removes a node and
// it returns with empty tables, whereas `fail_link` drives a single switch port
// to 100% loss so the node keeps running and *retains its routing state* — only
// that link is dead.  These exercise that second failure mode.

/// A link going *down* (rather than a node rebooting) must also trigger
/// failover, and restoring the link must reclaim the preferred path.  Here the
/// wire between `a` and `b` is cut — `b` keeps running and serving the rest of
/// the mesh — so `a` loses its 2-hop path and falls back to c→e; once the link
/// is restored `a` re-hears `b` and promotes the shorter path again.
#[test]
fn link_down_triggers_failover_then_restore_reclaims() {
    setup();
    let mut harness = two_paths_unequal_length();
    let a = harness.get_machine("a").ident;
    let b = harness.get_machine("b").ident;
    let c = harness.get_machine("c").ident;
    let d = harness.get_machine("d").ident;

    let best_hop_to_d = |h: &TestHarness| {
        h.get_machine("a")
            .router()
            .originator_table()
            .find(|r| r.neighbor_ident == d)
            .and_then(|r| r.best_next_hop)
    };

    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(
        best_hop_to_d(&harness),
        Some(b),
        "a should prefer the 2-hop path via b"
    );

    // Cut a's link to b (interface 0 = switch "ab").  b stays alive — only the
    // a–b wire is dead — so the path to d via b ages out at a while b itself
    // never reboots.
    harness.fail_link("a", 0);
    age_out(&mut harness);
    assert_eq!(
        best_hop_to_d(&harness),
        Some(c),
        "with the a–b link down, a must fail over to c→e"
    );
    // The contrast with a reboot: b kept running throughout, so it still holds
    // its own (unaffected) route to d.
    assert!(
        harness
            .get_machine("b")
            .router()
            .originator_table()
            .any(|r| r.neighbor_ident == d),
        "b stayed up and must retain its route to d over the healthy b–d link"
    );

    // Restore the wire; a re-hears b's higher-TQ OGMs and reclaims the short path.
    harness.restore_link("a", 0);
    // A returning neighbour earns its echo ratio back over a full window of 16
    // emissions (design 41 §9.3), so the reclaim takes that long.
    for secs in (700..=2300).step_by(100) {
        converge_at(&mut harness, Duration::from_secs(secs));
    }
    assert_eq!(
        best_hop_to_d(&harness),
        Some(b),
        "restoring the a–b link must reclaim the preferred path via b"
    );

    harness.get_machine_mut("a").send_local(d, b"link back up");
    harness.settle();
    assert_eq!(
        harness.get_machine("d").local_deliveries(),
        vec![host_frame(d, a, b"link back up")],
        "d must receive over the reclaimed b path"
    );
}

/// A brief link outage must not cost a node its routing state.  Because a
/// link-down (unlike a reboot) leaves the node's tables intact, a blip spanning
/// fewer than `MAX_MISSED_OGMS` OGM rounds loses no routes: machine1's only link
/// drops and is restored within the gap budget, so its routes to both machine2
/// and machine3 survive and traffic resumes with no re-convergence.
#[test]
fn brief_link_blip_preserves_routes() {
    setup();
    let mut harness = line_of_three();
    let m1 = harness.get_machine("machine1").ident;
    let m3 = harness.get_machine("machine3").ident;

    converge_at(&mut harness, Duration::from_secs(1));
    // A second round: the first only shows each node it is heard (design 30).
    converge_at(&mut harness, Duration::from_secs(3));
    // converge_at(&mut harness, Duration::from_secs(2));
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        2
    );

    // machine1's only link (interface 0) drops, then returns within a single
    // OGM round — far inside the MAX_MISSED_OGMS gap budget — so nothing ages out.
    harness.fail_link("machine1", 0);
    converge_at(&mut harness, Duration::from_secs(8));
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        2,
        "a sub-timeout blip must not age out machine1's routes — state survives, unlike a reboot"
    );
    harness.restore_link("machine1", 0);
    converge_at(&mut harness, Duration::from_secs(10));

    // Traffic resumes immediately over the still-known route.
    harness
        .get_machine_mut("machine1")
        .send_local(m3, b"blip survived");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine3").local_deliveries(),
        vec![host_frame(m3, m1, b"blip survived")],
        "delivery resumes over routes that were never lost"
    );
}

/// Severing the single bridge link between the diamond (`d1..d4`) and the K5
/// mesh (`m1..m5`) in [`diamond_plus_k5`] must **partition** the network into
/// two independently-converged islands — each side keeps knowing every other
/// node *within* its own island but loses every route across the former
/// bridge — rather than either side black-holing internally or a stale
/// cross-partition route lingering.  Restoring the bridge must reunite the
/// whole mesh.  This is the same `fail_link`/`restore_link` mechanism as
/// [`link_down_triggers_failover_then_restore_reclaims`], but severing the one
/// link that joins two otherwise-independent sub-meshes rather than a single
/// neighbor's link.
#[test]
fn bridge_failure_partitions_mesh_then_restore_reunites() {
    setup();
    let mut harness = diamond_plus_k5(8_000);

    // Converge the whole mesh first (same warmup/window the settling test
    // uses for this topology and i_max).
    let min_full = harness.run_trickle(Duration::from_secs(40), Duration::from_secs(80));
    assert_eq!(
        min_full, 8,
        "whole mesh must fully converge before the bridge is severed"
    );

    // Sever the single bridge link: d4's interface 2 is its "d4_m1" link (its
    // link order, filtered from EDGES, is [d2_d4, d3_d4, d4_m1]).
    harness.fail_link("d4", 2);
    age_out(&mut harness);

    const DIAMOND: [&str; 4] = ["d1", "d2", "d3", "d4"];
    const MESH: [&str; 5] = ["m1", "m2", "m3", "m4", "m5"];

    for name in DIAMOND {
        assert_eq!(
            harness.get_machine(name).router().originator_count(),
            3,
            "{name} must still know its 3 diamond-side peers after the partition"
        );
    }
    for name in MESH {
        assert_eq!(
            harness.get_machine(name).router().originator_count(),
            4,
            "{name} must still know its 4 mesh-side peers after the partition"
        );
    }

    // No cross-partition route survives on either side.
    let m5 = harness.get_machine("m5").ident;
    let d1 = harness.get_machine("d1").ident;
    assert!(
        harness
            .get_machine("d1")
            .router()
            .originator_table()
            .all(|r| r.neighbor_ident != m5),
        "d1 must have no route across the severed bridge"
    );
    assert!(
        harness
            .get_machine("m5")
            .router()
            .originator_table()
            .all(|r| r.neighbor_ident != d1),
        "m5 must have no route across the severed bridge"
    );

    // Restore the bridge; the two islands must reunite.
    harness.restore_link("d4", 2);
    harness.advance_trickle(harness.clock + Duration::from_secs(200));
    for name in DIAMOND.iter().chain(MESH.iter()) {
        assert_eq!(
            harness.get_machine(name).router().originator_count(),
            8,
            "{name} must reconverge onto the whole mesh once the bridge is restored"
        );
    }
}

// ── metric-based egress selection ────────────────────────────────────────
//
// These tests need the *same* OGM observed on two interfaces with
// different per-frame RSSI/SNR, which the switch fabric cannot carry (it
// forwards opaque bytes, not link metrics).  So they fetch the machine via
// `get_machine_mut` and inject the crafted OGM directly with
// `receive_with_metrics`, exercising the metric-driven egress decision
// without real hardware.

/// Machine `a` hears node B's OGM weakly on interface 0 and strongly on
/// interface 1.  The egress for node B must follow the stronger link.
#[test]
fn egress_picks_iface_with_better_metrics_for_shared_neighbor() {
    let mut harness = single_machine_with_links(2);
    let ogm_from_b = build_ogm_wire_frame(100, 255, 1);

    let weak = LinkMetrics {
        rssi_dbm: Some(-115),
        snr_db: Some(-5),
        quality: None,
    };
    let strong = LinkMetrics {
        rssi_dbm: Some(-60),
        snr_db: Some(10),
        quality: None,
    };

    let a = harness.get_machine_mut("a");
    a.receive_with_metrics(Duration::from_secs(0), 0, &ogm_from_b, weak);
    a.receive_with_metrics(Duration::from_secs(1), 1, &ogm_from_b, strong);

    match a
        .router_mut()
        .get_egress_interface(Duration::from_secs(1), mac(100))
    {
        Some(EgressInterface::Interface(1)) => {}
        other => {
            panic!("expected egress for node B to be Interface(1) (strong RSSI/SNR), got {other:?}")
        }
    }
}

/// Mirror of the previous test with the metrics swapped across the two
/// interfaces — confirms the choice is driven by the metrics, not by iface
/// index or arrival order.
#[test]
fn egress_swaps_iface_when_metrics_swap() {
    let mut harness = single_machine_with_links(2);
    let ogm_from_b = build_ogm_wire_frame(100, 255, 1);

    let strong = LinkMetrics {
        rssi_dbm: Some(-60),
        snr_db: Some(10),
        quality: None,
    };
    let weak = LinkMetrics {
        rssi_dbm: Some(-115),
        snr_db: Some(-5),
        quality: None,
    };

    let a = harness.get_machine_mut("a");
    a.receive_with_metrics(Duration::from_secs(0), 0, &ogm_from_b, strong);
    a.receive_with_metrics(Duration::from_secs(1), 1, &ogm_from_b, weak);

    match a
        .router_mut()
        .get_egress_interface(Duration::from_secs(1), mac(100))
    {
        Some(EgressInterface::Interface(0)) => {}
        other => {
            panic!("expected egress for node B to be Interface(0) (strong RSSI/SNR), got {other:?}")
        }
    }
}

/// A neighbor first heard strongly on interface 0 and weakly on interface 1
/// must have its egress *switch* to interface 1 once interface 0's measured
/// quality fades and interface 1's improves — the metrics equivalent of a link
/// going down, but a continuous fade rather than a binary wire failure.
/// [`egress_picks_iface_with_better_metrics_for_shared_neighbor`] only proves
/// the *initial* pick follows the metric; this proves the choice actually
/// changes when conditions change, not just once at first contact.
#[test]
fn egress_switches_interface_as_metrics_degrade() {
    let mut harness = single_machine_with_links(2);
    let ogm_from_b = build_ogm_wire_frame(100, 255, 1);

    let strong = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(250),
    };
    let weak = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(5),
    };

    let a = harness.get_machine_mut("a");

    // Initial contact: interface 0 strong, interface 1 weak.
    a.receive_with_metrics(Duration::from_secs(0), 0, &ogm_from_b, strong);
    a.receive_with_metrics(Duration::from_secs(1), 1, &ogm_from_b, weak);
    match a
        .router_mut()
        .get_egress_interface(Duration::from_secs(1), mac(100))
    {
        Some(EgressInterface::Interface(0)) => {}
        other => panic!("expected initial egress to be Interface(0) (strong), got {other:?}"),
    }

    // Interface 0 fades and interface 1 improves over many further OGMs — the
    // EWMA (alpha = 1/4) takes several samples to cross over, unlike the
    // single-shot injection above.
    let mut now = Duration::ZERO;
    for i in 0..10 {
        now = Duration::from_secs(2 + i);
        a.receive_with_metrics(now, 0, &ogm_from_b, weak);
        a.receive_with_metrics(now, 1, &ogm_from_b, strong);
    }

    match a.router_mut().get_egress_interface(now, mac(100)) {
        Some(EgressInterface::Interface(1)) => {}
        other => panic!(
            "expected egress to switch to Interface(1) once its measured quality overtook \
             the now-degraded interface 0, got {other:?}"
        ),
    }
}

/// A frame addressed to neighbour `z` must leave on an interface `z` is heard
/// on, even when this node's best route *to `z` as an originator* runs through
/// a different neighbour, `y`, on a different interface (#190).
///
/// `z` is heard directly on interface 0 only, and weakly, so `y`'s relayed copy
/// of `z`'s OGM on interface 1 wins `z`'s originator record. `z` is still the
/// only relay toward `d`, so a unicast for `d` is addressed to `z`, and the
/// driver asks the router which interface reaches `z`. Translating `z` through
/// its own next hop answers with `y`'s interface: the frame goes out on a
/// medium `z` cannot hear, addressed to `z`, and is lost. On `failover.py`'s
/// grid with a second, shorter channel that reaches only the orthogonal
/// neighbours, this sent 183 of 367 short-channel unicasts in 30–60 s to a
/// diagonal out of range, and the team→HQ stream delivered 0.39 (seed 1).
#[test]
fn egress_to_a_neighbor_follows_its_own_link_not_its_originator_route() {
    let mut harness = single_machine_with_links(2);
    // Hand-fed OGMs, nothing to echo them: not about link symmetry (design 30).
    for iface in 0..2 {
        harness.get_machine_mut("a").router_mut().set_link_features(
            iface,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
    }
    let (y, z, d) = (mac(10), mac(11), mac(20));
    let weak = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(50),
    };
    let strong = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(250),
    };

    let a = harness.get_machine_mut("a");
    let now = Duration::from_secs(1);
    // y is heard on interface 1 only, strongly.
    a.receive_with_metrics(now, 1, &build_ogm_wire_frame(10, 255, 1), strong);
    // z is heard on interface 0 only, weakly: its direct path clamps to 50.
    a.receive_with_metrics(now, 0, &build_ogm_wire_frame(11, 255, 1), weak);
    // y relays z's next OGM at 245 → 235 via y, which beats the direct path.
    a.receive_with_metrics(
        now,
        1,
        &build_relayed_ogm_wire_frame(10, 11, 245, 2),
        strong,
    );
    // z is d's only relay.
    a.receive_with_metrics(now, 0, &build_relayed_ogm_wire_frame(11, 20, 245, 1), weak);

    let best = |a: &TestRouter, orig: Mac| {
        a.router()
            .originator_table()
            .find(|r| r.neighbor_ident == orig)
            .and_then(|r| r.best_next_hop)
    };
    assert_eq!(
        best(a, z),
        Some(y),
        "precondition: z's route runs through y"
    );
    assert_eq!(
        best(a, d),
        Some(z),
        "precondition: d's route runs through z"
    );
    assert_eq!(
        a.router().resolve_route(now, d),
        (z, Some(EgressInterface::Interface(0))),
        "precondition: the route report sends d's traffic to z on interface 0"
    );

    assert_eq!(
        a.router_mut().get_egress_interface(now, z),
        Some(EgressInterface::Interface(0)),
        "a frame addressed to z must leave where z is heard, not where y is"
    );
    // A destination with no link of its own still resolves through its next hop.
    assert_eq!(
        a.router_mut().get_egress_interface(now, d),
        Some(EgressInterface::Interface(0)),
        "d is reached through z, which is heard on interface 0"
    );
    // The originator-level report (`ResolveRoute`, the sim's `route_via`) is a
    // different question: traffic *for* z is addressed to y and leaves on y's
    // interface, whatever z's own weak link says.
    assert_eq!(
        a.router().resolve_route(now, z),
        (y, Some(EgressInterface::Interface(1))),
        "z's traffic is addressed to y, on interface 1"
    );
    // And the report names the interface dispatch uses for that traffic.
    assert_eq!(
        a.router().resolve_route(now, d).1,
        a.router_mut().get_egress_interface(now, z),
        "d's route report must match where a frame addressed to z goes"
    );
}

// ── metrics-driven relay selection (BATMAN engine level) ───────────────────
//
// The egress tests above are about *interface* choice for a single direct
// neighbor reached over two radios — `CentralRouter`'s own link-quality table,
// entirely separate from the BATMAN engine (which doesn't know about
// interfaces at all). This is the other metrics-driven path: `local_quality`
// (looked up per (neighbor, iface) and passed into `BatmanEngine::handle_rx`)
// clamps a relayed OGM's advertised TQ (`libs/batman/src/engine.rs`,
// `handle_ogm`: `computed_tq.min(local)`), so two *different* relay neighbors
// advertising an identical, tied, hop-count-based TQ for some distant
// destination can still end up with different effective TQs — and therefore a
// different chosen next hop — purely from the measured physical link to each
// relay.

/// Two different neighbors, `b` and `c`, both relay an identical OGM (same
/// encoded TQ, same hop count) from a common distant originator `d`. `c`'s
/// copy arrives first and is heard weakly; `b`'s arrives second but is heard
/// strongly. The strictly higher *measured* quality to `b` must win —
/// overriding both the tied encoded TQ and `c`'s first-mover incumbency —
/// proving the next-hop choice follows the physical link, not just the OGM's
/// advertised (hop-count) metric.
#[test]
fn relay_choice_follows_measured_link_quality_on_tied_hop_count() {
    let mut harness = single_machine_with_links(2);
    // Hand-fed OGMs, nothing to echo them: not about link symmetry (design 30).
    for iface in 0..2 {
        harness.get_machine_mut("a").router_mut().set_link_features(
            iface,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
    }
    let b = mac(10);
    let d = mac(20);

    // Both relays advertise the same tq for d — a genuine tie at the
    // OGM/hop-count level.
    let via_c = build_relayed_ogm_wire_frame(11, 20, 245, 1);
    let via_b = build_relayed_ogm_wire_frame(10, 20, 245, 1);

    let weak = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(50),
    };
    let strong = LinkMetrics {
        rssi_dbm: None,
        snr_db: None,
        quality: Some(250),
    };

    let a = harness.get_machine_mut("a");
    // c's weak copy arrives first and becomes the incumbent.
    a.receive_with_metrics(Duration::from_secs(0), 1, &via_c, weak);
    // b's strong copy arrives second, tied on encoded TQ, but its measured
    // link quality is strictly better — it must still take over.
    a.receive_with_metrics(Duration::from_secs(1), 0, &via_b, strong);

    let record = a
        .router()
        .originator_table()
        .find(|r| r.neighbor_ident == d)
        .expect("a must have learned a route to d");
    assert_eq!(
        record.best_next_hop,
        Some(b),
        "the relay with strictly better measured link quality must win, even though c \
         arrived first and both advertised the same encoded TQ"
    );
}

// ── route-inspection API ──────────────────────────────────────────────────
//
// `CentralRouter::resolve_route` is the read-only mirror of the path the
// router would take on send; it backs the management-API ResolveRoute RPC.

/// With node B observed on a single interface, `resolve_route` reports B as
/// both the next hop and the egress (following the interface it arrived on).
#[test]
fn resolve_route_returns_neighbor_and_observed_interface() {
    let mut harness = single_machine_with_links(2);
    // Hand-fed OGMs, nothing to echo them: not about link symmetry (design 30).
    for iface in 0..2 {
        harness.get_machine_mut("a").router_mut().set_link_features(
            iface,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
    }
    let ogm_from_b = build_ogm_wire_frame(100, 255, 1);
    let strong = LinkMetrics {
        rssi_dbm: Some(-50),
        snr_db: Some(12),
        quality: None,
    };

    harness.get_machine_mut("a").receive_with_metrics(
        Duration::from_secs(1),
        1,
        &ogm_from_b,
        strong,
    );

    let (next_hop, egress) = harness
        .get_machine("a")
        .router()
        .resolve_route(Duration::from_secs(1), mac(100));
    assert_eq!(next_hop, mac(100), "direct neighbor is its own next hop");
    assert_eq!(
        egress,
        Some(EgressInterface::Interface(1)),
        "egress must follow the interface the OGM arrived on"
    );
}

/// `resolve_route` returns [`EgressInterface::All`] for BROADCAST regardless
/// of any other table state.
#[test]
fn resolve_route_for_broadcast_returns_all_interfaces() {
    let harness = single_machine_with_links(1);

    let (next_hop, egress) = harness
        .get_machine("a")
        .router()
        .resolve_route(Duration::from_secs(1), Mac::BROADCAST);
    assert_eq!(next_hop, Mac::BROADCAST);
    assert_eq!(egress, Some(EgressInterface::All));
}

/// `resolve_route` must not perturb the router's state — repeated calls
/// return identical answers so management-API callers cannot disturb the
/// data plane's routing decisions.
#[test]
fn resolve_route_is_read_only() {
    let mut harness = single_machine_with_links(1);
    let ogm_from_b = build_ogm_wire_frame(100, 255, 1);
    let metrics = LinkMetrics {
        rssi_dbm: Some(-50),
        snr_db: Some(12),
        quality: None,
    };

    harness.get_machine_mut("a").receive_with_metrics(
        Duration::from_secs(0),
        0,
        &ogm_from_b,
        metrics,
    );

    let a = harness.get_machine("a");
    let first = a.router().resolve_route(Duration::from_secs(1), mac(100));
    let _ = a.router().resolve_route(Duration::from_secs(1), mac(100));
    let third = a.router().resolve_route(Duration::from_secs(1), mac(100));
    assert_eq!(first, third);
}

// ── keep-alive link liveness ────────────────────────────────────────────────
//
// These exercise the full production `Driver`/`TestRouter` stack (unlike the
// engine- and router-level unit tests, which call `BatmanEngine`/
// `CentralRouter` methods directly) to prove the keep-alive wiring — startup
// configuration, wire dispatch, and the widened `next_hop`-based route
// selection — actually works end to end, on the keep-alive timescale rather
// than the (far slower) OGM-staleness timescale.

/// Node `a` has two alternate paths to destination `mac(100)`: a high-TQ path
/// relayed by neighbor 2 (interface 0), which sends keep-alives, and a
/// lower-TQ path relayed by neighbor 3 (interface 1), which never does. Once
/// neighbor 2's keep-alive budget is missed — well before its OGM path would
/// have gone OGM-stale — resolving a route to `mac(100)` must switch to the
/// live neighbor 3, exactly as the feature promises.
#[test]
fn keepalive_miss_switches_route_before_ogm_staleness_would() {
    let mut harness = single_machine_with_links(2);
    // Hand-fed OGMs, nothing to echo them: not about link symmetry (design 30).
    for iface in 0..2 {
        harness.get_machine_mut("a").router_mut().set_link_features(
            iface,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
    }
    let ogm_via_2 = build_relayed_ogm_wire_frame(2, 100, 255, 1);
    let ogm_via_3 = build_relayed_ogm_wire_frame(3, 100, 100, 1);
    // Neighbor 2's own OGM, so it's a known originator in its own right — a
    // keep-alive is only accepted from a neighbor we've actually heard an
    // OGM from.
    let ogm_from_2 = build_relayed_ogm_wire_frame(2, 2, 255, 1);
    let keepalive_via_2 = build_keepalive_wire_frame(2);

    let a = harness.get_machine_mut("a");
    // Two alternate OGM paths to the same destination, via different
    // neighbors on different interfaces.
    a.receive_with_metrics(Duration::ZERO, 0, &ogm_via_2, LinkMetrics::default());
    a.receive_with_metrics(Duration::ZERO, 1, &ogm_via_3, LinkMetrics::default());
    a.receive_with_metrics(Duration::ZERO, 0, &ogm_from_2, LinkMetrics::default());
    // Neighbor 2 sends two keep-alives a second apart, teaching a 1s cadence.
    a.receive_with_metrics(Duration::ZERO, 0, &keepalive_via_2, LinkMetrics::default());
    a.receive_with_metrics(
        Duration::from_secs(1),
        0,
        &keepalive_via_2,
        LinkMetrics::default(),
    );

    // Before any miss, the higher-TQ path via neighbor 2 wins.
    let (next_hop, _) = a.router().resolve_route(Duration::from_secs(1), mac(100));
    assert_eq!(
        next_hop,
        mac(2),
        "higher-TQ path should win before any miss"
    );

    // Advance past neighbor 2's keep-alive budget (3 * 1s = 3s since t=1) but
    // nowhere near OGM staleness (6 * ~1s seed = ~6s since t=0 for a fresh
    // path, and this OGM path was never refreshed again either way — the
    // point is the keep-alive-driven switch happens first).
    let t = Duration::from_secs(5);
    let (next_hop, _) = a.router().resolve_route(t, mac(100));
    assert_eq!(
        next_hop,
        mac(3),
        "a missed keep-alive must switch the route to the live alternate"
    );

    // The switch is driven by the keep-alive overlay, not eviction: node 2's
    // path is still present in the table (deprioritized, not gone).
    assert!(
        a.router()
            .originator_table()
            .find(|r| r.neighbor_ident == mac(100))
            .is_some_and(|r| r.paths.iter().any(|p| p.neighbor_ident == mac(2))),
        "the missed-keepalive path must still exist, just deprioritized"
    );
}

/// Two relays survive a third, and each has just missed the keep-alives of its
/// own next hop toward `mac(100)`: `a` those of the dead relay 3, `c` those of
/// the destination itself. Both hold copies of the same OGM, so each now ranks
/// the other first, and a packet would bounce between them until its TTL ran
/// out (design 62 §6.3). `c` must instead use its own path to the destination.
#[test]
fn two_relays_that_missed_keepalives_do_not_bounce_a_packet() {
    const A: u8 = 1;
    const DEAD: u8 = 3;
    const C: u8 = 4;
    const DEST: u8 = 100;

    // Relay `me`, which heard one OGM of `DEST` via `silent`, whose keep-alives
    // then stopped, and another copy via `other`, the surviving relay.
    let relay = |me: u8, silent: u8, other: u8| {
        let (port, switch_side) = PortComms::pair(16);
        let mut node = TestRouter::new(mac(me), vec![port], vec![TrickleConfig::default()]);
        // Hand-fed OGMs, nothing to echo them: not about link symmetry (design 30).
        node.router_mut().set_link_features(
            0,
            LinkFeatures {
                tx_ogm: false,
                ..Default::default()
            },
        );
        for (secs, frame) in [
            (0, build_relayed_ogm_wire_frame(silent, silent, 255, 1)),
            (0, build_relayed_ogm_wire_frame(silent, DEST, 255, 1)),
            (0, build_relayed_ogm_wire_frame(other, DEST, 200, 1)),
            (0, build_keepalive_wire_frame(silent)),
            (1, build_keepalive_wire_frame(silent)),
        ] {
            node.receive_with_metrics(Duration::from_secs(secs), 0, &frame, LinkMetrics::default());
        }
        (node, switch_side)
    };
    let now = Duration::from_secs(5);
    let (a, _) = relay(A, DEAD, C);
    let (mut c, c_link) = relay(C, DEST, A);
    let route = |node: &TestRouter| node.router().resolve_route(now, mac(DEST)).0;
    assert_eq!(route(&a), mac(C), "a has left the dead relay for c");
    assert_eq!(route(&c), mac(A), "and c would send its own traffic to a");

    let packet = BatmanUnicastPacket {
        packet_type: BatmanPacketType::Unicast.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        dest: mac(DEST),
    };
    let from_a = build_frame(mac(A), mac(C), DEFAULT_BATMAN_ETHER_TYPE, packet.as_bytes());
    c_link.egress.try_send(from_a).unwrap();
    c.drain_all(now);

    let mut c_link = c_link;
    let mut relayed_to = Vec::new();
    while let Ok(frame) = c_link.ingress.try_recv() {
        if parse_frame(&frame).payload.first() == Some(&BatmanPacketType::Unicast.as_u8()) {
            relayed_to.push(parse_frame(&frame).dst);
        }
    }
    assert_eq!(
        relayed_to,
        [mac(DEST)],
        "c must not hand the packet back to a"
    );
}

/// A triangle topology (a-b, b-c, a-c): `a` learns `c` two ways — directly
/// (higher TQ, one hop) and relayed through `b` (lower TQ, two hops). `c`'s
/// direct link to `a` has a real, config-armed keep-alive schedule; `b`'s
/// does not. Unlike [`keepalive_miss_switches_route_before_ogm_staleness_would`]
/// (which hand-crafts wire frames and calls `resolve_route` directly), this
/// drives `c`'s *actual* `TestRouter::poll_due_keepalive` — the production
/// per-interface keep-alive tick — so the heartbeat is a genuine
/// `Driver`-produced, `Switch`-delivered frame, not a fixture. Once `c`
/// stops ticking its keep-alive (while its OGM Trickle schedule, and thus
/// the direct path's OGM freshness, keeps running normally), `a`'s route to
/// `c` must switch to the relayed path through `b`.
#[test]
fn real_keepalive_tick_switches_route_when_it_stops() {
    setup();
    let i_min = Duration::from_millis(100);
    let i_max = Duration::from_millis(200);

    let mut config = TestConfig::default();
    for name in ["ab", "bc", "ac"] {
        config.switches.push(TestSwitchConfig::shared(name));
    }
    let link = |switch_name: &str| LinkConfig {
        name: None,
        transport: LinkTransport::Test {
            switch_name: switch_name.into(),
        },
        ogm: TrickleConfig {
            i_min_ms: i_min.as_millis() as u64,
            i_max_ms: i_max.as_millis() as u64,
        },
        features: LinkFeatures::default(),
        speed: None,
    };
    config.machines.push(TestMachineConfig {
        name: "a".into(),
        wayfinder: Config {
            links: vec![link("ab"), link("ac")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "b".into(),
        wayfinder: Config {
            links: vec![link("ab"), link("bc")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "c".into(),
        wayfinder: Config {
            links: vec![link("ac"), link("bc")],
            ..Default::default()
        },
    });
    let mut harness = config.validate().unwrap();

    // Arm a real keep-alive schedule on `c`'s interface 0 (the `ac` link).
    // The declarative `TestConfig`/`MachineSpec` wiring doesn't thread
    // `tx_keepalive` through yet (a harness gap, not a production one — the
    // real drivers arm it at construction, see `Driver::new`), so wire it
    // directly onto the already-built router.
    let keepalive_interval = Duration::from_millis(150);
    harness
        .get_machine_mut("c")
        .router_mut()
        .configure_interface_keepalive(0, Some(keepalive_interval), Duration::ZERO);

    // Converge the mesh over the real Trickle schedule so `a` learns both
    // the direct path to `c` and the relayed one through `b`.
    harness.advance_trickle(Duration::from_secs(2));

    let dest = harness.get_machine("c").ident;
    let b_ident = harness.get_machine("b").ident;

    // Count genuine keep-alive frames hitting the wire, so the test proves
    // real transmissions occurred rather than only checking the eventual
    // routing effect.
    let ka_counter = Arc::new(AtomicUsize::new(0));
    for switch in harness.switches.values_mut() {
        for port in switch.port_ids() {
            let ka_counter = ka_counter.clone();
            switch
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch
                            && meta.data.len() > 14
                            && meta.data[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
                            && meta.data[14] == BatmanPacketType::Keepalive.as_u8()
                        {
                            ka_counter.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }

    // Two real keep-alive ticks from `c`, `keepalive_interval` apart, teach
    // `a` the learned cadence — delivered through the actual `ac` switch.
    //
    // **Two ticks per heartbeat, and that is load-bearing.** `tick()` has each
    // node take delivery *before* the switches pick up what was just
    // transmitted, so one tick only moves a frame onto the wire; `a` receives
    // it on the following one. With a single tick per iteration both
    // heartbeats reached `a` inside the same tick, at the same instant, and
    // the cadence this loop exists to teach was never taught — see the
    // assertion below, which is what pins it.
    for _ in 0..2u32 {
        harness.clock += keepalive_interval;
        let t = harness.clock;
        harness.get_machine_mut("c").poll_due_keepalive(t);
        harness.tick();
        harness.tick();
    }
    assert_eq!(
        ka_counter.load(Ordering::Relaxed),
        2,
        "both keep-alive ticks must have produced a real, wire-delivered frame"
    );

    // The fixture must prove the state it claims to set up. Without this the
    // test still passed while `a` had learned *no* cadence at all: the miss
    // budget then fell back to the 5 s default seed, and the route switched —
    // or didn't — for reasons unrelated to the keep-alive schedule under test.
    let learned = harness
        .get_machine("a")
        .router()
        .keepalive_table(harness.clock)
        .find(|e| e.neighbor == dest)
        .expect("`a` has a keep-alive record for `c`");
    assert_eq!(
        learned.interval_estimate_ms,
        keepalive_interval.as_millis() as u64,
        "the two heartbeats must have taught `a` c's real cadence, since it is \
         that cadence the miss budget below is three of"
    );

    let (next_hop, _) = harness
        .get_machine("a")
        .router()
        .resolve_route(harness.clock, dest);
    assert_eq!(next_hop, dest, "before any miss, the direct path wins");

    // `c` stops ticking its keep-alive, but keeps converging normally over
    // Trickle — the direct path's OGM freshness alone must not save it.
    harness.advance_trickle(harness.clock + keepalive_interval * 5);

    let (next_hop, _) = harness
        .get_machine("a")
        .router()
        .resolve_route(harness.clock, dest);
    assert_eq!(
        next_hop, b_ident,
        "a missed keep-alive must switch the route to the relayed path, \
         even though the direct link's OGM path is still fresh"
    );
}

/// A two-cluster topology as a test harness: a 4-node diamond
/// (d1..d4) bridged at d4–m1 to a 5-node complete graph (m1..m5), every edge its
/// own point-to-point link.  Each link's OGM backoff uses a 1 s floor and the
/// given `i_max_ms` ceiling (a small ceiling keeps the settling test fast while
/// preserving the per-interface Trickle dynamics).
fn diamond_plus_k5(i_max_ms: u64) -> TestHarness {
    const EDGES: &[(&str, &str)] = &[
        // diamond
        ("d1", "d2"),
        ("d1", "d3"),
        ("d2", "d4"),
        ("d3", "d4"),
        // bridge
        ("d4", "m1"),
        // K5 on m1..m5
        ("m1", "m2"),
        ("m1", "m3"),
        ("m1", "m4"),
        ("m1", "m5"),
        ("m2", "m3"),
        ("m2", "m4"),
        ("m2", "m5"),
        ("m3", "m4"),
        ("m3", "m5"),
        ("m4", "m5"),
    ];
    const NODES: &[&str] = &["d1", "d2", "d3", "d4", "m1", "m2", "m3", "m4", "m5"];

    let mut config = TestConfig::default();
    for (a, b) in EDGES {
        config
            .switches
            .push(TestSwitchConfig::shared(format!("{a}_{b}")));
    }
    for node in NODES {
        let links: Vec<LinkConfig> = EDGES
            .iter()
            .filter(|(a, b)| a == node || b == node)
            .map(|(a, b)| LinkConfig {
                name: None,
                transport: LinkTransport::Test {
                    switch_name: format!("{a}_{b}"),
                },
                ogm: TrickleConfig {
                    i_min_ms: 1000,
                    i_max_ms,
                },
                features: LinkFeatures::default(),
                speed: None,
            })
            .collect();
        config.machines.push(TestMachineConfig {
            name: (*node).into(),
            wayfinder: Config {
                links,
                ..Default::default()
            },
        });
    }
    config.validate().unwrap()
}

/// **Whole-mesh convergence over the production per-interface Trickle path.**
/// With a fixed topology and no loss, the [`diamond_plus_k5`] mesh must quieten:
/// after a warmup every node continuously knows every other (no spurious
/// purge/flap), and every interface's Trickle backoff climbs to and stays at
/// `i_max` (steady-state calm).  Driven by [`TestHarness::run_trickle`], so it
/// exercises the real `poll_due_ogms` emission and flooding — the dynamics the
/// lockstep `converge` path cannot reach.  Regression for the mesh that never
/// settled (OGMs pinned near `i_min`, routes flapping forever).
///
/// Runs on tokio's **paused** clock (`start_paused`): the harness advances its
/// own virtual `clock` event-to-event, and the only real timers are the `1 ns`
/// non-blocking poll timeouts inside `settle`/`tick`, which a paused runtime
/// auto-advances instantly instead of waiting out tokio's ~1 ms timer
/// granularity — so the run is bounded by work done, not by simulated seconds.
#[test]
fn diamond_plus_k5_settles_to_i_max() {
    setup();
    let i_max = Duration::from_secs(8);
    let mut harness = diamond_plus_k5(8_000);

    // Warm up well past the time the backoff needs to climb 1→2→4→8 s, then run
    // a further window over which the mesh must stay both complete and calm.
    let min_full = harness.run_trickle(Duration::from_secs(40), Duration::from_secs(80));

    assert_eq!(
        min_full, 8,
        "a node lost originators after warmup — routes flapping, mesh never converged"
    );

    for (name, machine) in harness.machines.iter() {
        for e in machine.router().ogm_schedule() {
            assert_eq!(
                e.current_interval, i_max,
                "node {name} iface {} never backed off to i_max (stuck at {:?}) — mesh not calm",
                e.iface_idx, e.current_interval
            );
        }
    }
}

/// Re-encode a genuinely `OgmAuth::augment_ogm`-produced (legacy `Cert`
/// -bearing) OGM into its lazy-cert-distribution wire form: the same
/// `OgmSig` bytes (the signature covers the full cert regardless of which
/// TVLV shape carries it — see `auth.rs::signed_message`) but with the
/// `Cert` record replaced by an 8-byte `CertFp` — matching what
/// `OgmAuth::augment_ogm_lazy` emits directly; built by post-processing
/// genuine `augment_ogm` output (via the real `MembershipCert::fingerprint()`)
/// so none of the actual signing logic is duplicated in this test helper.
fn to_lazy_ogm(buf: &[u8], hdr_len: usize) -> Vec<u8> {
    let tail = &buf[hdr_len..];
    let cert_bytes = find_tvlv(tail, TvlvType::Cert).expect("augmented OGM carries a cert");
    let sig_bytes = find_tvlv(tail, TvlvType::OgmSig).expect("augmented OGM carries a signature");
    let cert = wayfinder_auth::MembershipCert::from_bytes(cert_bytes).expect("valid cert bytes");
    let fp = cert.fingerprint();

    let mut out = buf[..hdr_len].to_vec();
    let tvlv_hdr_size = core::mem::size_of::<BatmanTvlvHdr>();
    let mut tvlv_len = 0u16;

    let fp_hdr = BatmanTvlvHdr {
        tvlv_type: TvlvType::CertFp.as_u8(),
        version: 1,
        len: (fp.len() as u16).to_be(),
    };
    out.extend_from_slice(fp_hdr.as_bytes());
    out.extend_from_slice(&fp);
    tvlv_len += (tvlv_hdr_size + fp.len()) as u16;

    let sig_hdr = BatmanTvlvHdr {
        tvlv_type: TvlvType::OgmSig.as_u8(),
        version: 1,
        len: (sig_bytes.len() as u16).to_be(),
    };
    out.extend_from_slice(sig_hdr.as_bytes());
    out.extend_from_slice(sig_bytes);
    tvlv_len += (tvlv_hdr_size + sig_bytes.len()) as u16;

    let tvlv_len_off = hdr_len - 2;
    out[tvlv_len_off..tvlv_len_off + 2].copy_from_slice(&tvlv_len.to_be_bytes());
    out
}

/// A sequence number the relay X will read as genuinely A's next one: just past
/// the high-water X already holds for A.
///
/// A far-ahead literal would land outside [`batman::OGM_SEQNO_WINDOW`] and be
/// treated as evidence against the *high-water* rather than as a fresh OGM, so
/// X would not re-flood it — see `docs/design/implemented/09-mesh-auth-gaps.md`
/// §8.11 for why a leap a live originator could not have made is refused.
fn next_seqno_after_relay(harness: &TestHarness, relay: &str, orig: Mac) -> u32 {
    harness
        .get_machine(relay)
        .router()
        .originator_table()
        .find(|r| r.neighbor_ident == orig)
        .map_or(0, |r| r.last_seqno)
        + 1
}

/// The requester-side round trip end to end, over a real multi-hop mesh
/// (machine1 = A, machine2 = X the relay, machine3 = B the requester): B has
/// no route to A (per design doc §3.2), hears a fingerprint-only OGM
/// relayed via X, and must fetch A's cert before it can verify — seeding the
/// `CertReq`'s first hop with X, exactly as `verify_ogm`'s `NeedCert`
/// requires. Genuine router/engine code drives the `NeedCert` detection,
/// `CertReq` origination + multi-hop relay through X, and `CertReply`
/// ingestion + caching (all real requester-side logic); only *A's answer* is
/// hand-injected here, isolating requester-side correctness from responder-
/// side correctness — the latter is exercised for real (a genuine responder,
/// no stand-in) by `cert_fetch_round_trip_with_real_responder` below.
#[test]
fn cert_fetch_round_trip_resolves_via_seeded_first_hop() {
    setup();
    let mut harness = line_of_three();

    // Bootstrap routing with everybody open (no auth), so machine2 has real
    // routes to both machine1 and machine3 before any auth state exists —
    // otherwise the CertReq/CertReply relay below would have nothing to
    // route on.
    verify_neighbors(&mut harness);
    harness.poll_due(Duration::from_secs(3));
    for _ in 0..5 {
        harness.tick();
    }
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    let m1 = harness.get_machine("machine1").ident; // A
    let m2 = harness.get_machine("machine2").ident; // X, the relay
    let m3 = harness.get_machine("machine3").ident; // B, the requester

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);

    // A's identity: a real cert, but deliberately never installed on
    // machine1's router — machine1 stays open the whole test, isolating
    // requester-side (B's) correctness from responder-side correctness.
    // Only A's identity/signature is needed to build the frames a real
    // lazy-cert-distribution-enabled node would send/receive.
    // The machine's own key, not a fresh one: a certificate names the address
    // its key derives, so a cert that is to bind `m1` can only be minted under
    // machine1's identity.
    let a_kp = crate::driver::machine_keypair(0);
    debug_assert_eq!(a_kp.derived_mac(), m1);
    let a_cert = authority.issue_cert(m1, a_kp.ed_pubkey(), a_kp.x_pubkey(), 0, 1_000_000);
    let mut a_auth = wayfinder::auth::OgmAuth::new(a_kp, a_cert, authority.trust_anchor());
    a_auth.set_time(
        core::time::Duration::from_secs(1_000),
        wayfinder_auth::Clocked::At(1_000),
    );

    // B is a real authenticated node: this is what actually runs the
    // requester logic under test. `set_auth` resets machine3's own learned
    // routing state, so it genuinely has no route to A afterward.
    enable_auth(harness.get_machine_mut("machine3"), &authority, 2);

    // Tap switch1 (A<->X) to observe the real CertReq X relays onward.
    let cert_req_seen = Arc::new(AtomicUsize::new(0));
    {
        let switch1 = harness.switches.get_mut("switch1").unwrap();
        for port in switch1.port_ids() {
            let cert_req_seen = cert_req_seen.clone();
            switch1
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch
                            && meta.data.len() > 14
                            && meta.data[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
                            && meta.data[14] == BatmanPacketType::CertReq.as_u8()
                        {
                            cert_req_seen.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }

    // Build a real signed OGM from A via `augment_ogm`, then re-encode it as
    // a fingerprint-only (lazy) OGM, matching what `augment_ogm_lazy` emits.
    let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
    let mut ogm_buf = vec![0u8; 512];
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: next_seqno_after_relay(&harness, "machine2", m1).to_be(),
        orig: m1,
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    ogm_buf[..ogm_hdr_len].copy_from_slice(ogm.as_bytes());
    let ogm_len = a_auth.augment_ogm(0, &mut ogm_buf, ogm_hdr_len).unwrap();
    let lazy_ogm = to_lazy_ogm(&ogm_buf[..ogm_len], ogm_hdr_len);

    // Inject it as A's own transmission on switch1, spoofing A's identity —
    // safe *only* because nothing else in this test needs the switch to
    // route traffic to a live A afterward (A never responds for real; see
    // below). X's genuine engine then re-floods it onward to switch2 under
    // X's own real port, so B hears it exactly as if relayed by X, with no
    // corruption of switch2's learned mapping for X. (A raw port spoofing an
    // in-mesh node's identity on its *own* switch corrupts that switch's
    // learned Ident->Port entry for the real node — discovered by an earlier
    // version of this test that spoofed X's identity directly on switch2 and
    // silently broke B's subsequent CertReq delivery to X.)
    let (raw_port, _port_id) = harness.add_switch_port("switch1");
    let wire = build_frame(m1, Mac::BROADCAST, DEFAULT_BATMAN_ETHER_TYPE, &lazy_ogm);
    raw_port.egress.try_send(wire).unwrap();

    for _ in 0..8 {
        harness.tick();
    }

    assert_eq!(
        cert_req_seen.load(Ordering::Relaxed),
        1,
        "B's CertReq, seeded via X as its first hop, must reach and cross switch1 toward A"
    );
    assert!(
        harness
            .get_machine("machine3")
            .router()
            .auth()
            .unwrap()
            .neighbor_cert(m1)
            .is_none(),
        "no reply yet: A is open in this test (no set_auth), so nothing has answered it"
    );

    // Stand in for A's real responder (deliberately not installed on A in
    // this test, to isolate B's requester-side logic — see
    // `cert_fetch_round_trip_with_real_responder` for the real responder
    // exercised end to end): reply with A's cert, injected at switch1 and
    // relayed for real through X to B.
    let reply_hdr = BatmanCertReplyPacket {
        packet_type: BatmanPacketType::CertReply.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        dest: m3,
    };
    let mut reply_payload = reply_hdr.as_bytes().to_vec();
    reply_payload.extend_from_slice(a_auth.own_cert().as_bytes());
    let reply_wire = build_frame(m1, m2, DEFAULT_BATMAN_ETHER_TYPE, &reply_payload);
    raw_port.egress.try_send(reply_wire).unwrap();

    for _ in 0..8 {
        harness.tick();
    }

    let (cached_cert, cached_fp) = harness
        .get_machine("machine3")
        .router()
        .auth()
        .unwrap()
        .neighbor_cert(m1)
        .expect("A's cert must be cached once the reply arrives");
    assert_eq!(cached_cert.as_bytes(), a_auth.own_cert().as_bytes());
    assert_eq!(cached_fp, a_auth.own_cert().fingerprint());

    // A later fingerprint-only OGM from A now verifies from the cache: no
    // second CertReq is sent.
    let mut ogm_buf2 = vec![0u8; 512];
    let ogm2 = BatmanOgmPacket {
        seqno: next_seqno_after_relay(&harness, "machine2", m1).to_be(),
        ..ogm
    };
    ogm_buf2[..ogm_hdr_len].copy_from_slice(ogm2.as_bytes());
    let ogm2_len = a_auth.augment_ogm(0, &mut ogm_buf2, ogm_hdr_len).unwrap();
    let lazy_ogm2 = to_lazy_ogm(&ogm_buf2[..ogm2_len], ogm_hdr_len);
    let wire2 = build_frame(m1, Mac::BROADCAST, DEFAULT_BATMAN_ETHER_TYPE, &lazy_ogm2);
    raw_port.egress.try_send(wire2).unwrap();

    for _ in 0..8 {
        harness.tick();
    }

    assert_eq!(
        cert_req_seen.load(Ordering::Relaxed),
        1,
        "a subsequent OGM with the same fingerprint must verify from cache, not re-fetch"
    );
}

/// The full round trip with a *real* responder (Phase 4) on A: B's `NeedCert`
/// detection, `CertReq` origination, and multi-hop relay through X are
/// genuine (as in the requester-only test above), and this time so is A's
/// answer — no hand-injected `CertReply` standing in for it. A's route to B
/// is primed directly (bypassing Trickle timing, which is orthogonal to what
/// this test checks) so the reply path is exercised over the real wire
/// without fighting two independent adaptive OGM schedules.
#[test]
fn cert_fetch_round_trip_with_real_responder() {
    setup();
    let mut harness = line_of_three();

    verify_neighbors(&mut harness);
    harness.poll_due(Duration::from_secs(3));
    for _ in 0..5 {
        harness.tick();
    }
    for router in harness.machines.values() {
        assert_eq!(router.router().originator_table().count(), 2);
    }

    let m1 = harness.get_machine("machine1").ident; // A, the real responder
    let m2 = harness.get_machine("machine2").ident; // X, the relay between them
    let m3 = harness.get_machine("machine3").ident; // B, the requester

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine3"), &authority, 2);

    // Prime A's route + cert cache for B directly (bypassing Trickle
    // timing): a signed OGM from B, fed straight to A's router. This node
    // never leaves this process, so nothing about the fetch mechanism under
    // test is bypassed — only the unrelated question of when Trickle would
    // have delivered this on its own. It arrives as X's relay of it, not as
    // if B were adjacent: A's reply is addressed to its next hop, and a
    // reply addressed to B would cross a segment B is not on, where X only
    // overhears it and must not relay it.
    let b_ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
    let mut b_ogm_buf = vec![0u8; 512];
    let b_ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: 1u32.to_be(),
        orig: m3,
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    b_ogm_buf[..b_ogm_hdr_len].copy_from_slice(b_ogm.as_bytes());
    let b_ogm_len = {
        let b_auth = harness
            .get_machine_mut("machine3")
            .router_mut()
            .auth_mut()
            .unwrap();
        b_auth
            .augment_ogm(0, &mut b_ogm_buf, b_ogm_hdr_len)
            .unwrap()
    };
    harness.get_machine_mut("machine1").receive_with_metrics(
        Duration::from_secs(1),
        0,
        &build_frame(
            m2,
            Mac::BROADCAST,
            DEFAULT_BATMAN_ETHER_TYPE,
            &b_ogm_buf[..b_ogm_len],
        ),
        LinkMetrics::default(),
    );
    assert!(
        harness
            .get_machine("machine1")
            .router()
            .auth()
            .unwrap()
            .neighbor_cert(m3)
            .is_some(),
        "A must have B's cert + a route to B primed"
    );

    // Build A's lazy (CertFp) OGM from its real installed auth state, and
    // inject it via switch1 as if A had sent it — B has never heard A
    // before, so this is a cold miss.
    let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
    let mut ogm_buf = vec![0u8; 512];
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl: 50,
        flags: 0,
        seqno: next_seqno_after_relay(&harness, "machine2", m1).to_be(),
        orig: m1,
        reserved: 0,
        tq: 255,
        tvlv_len: 0,
    };
    ogm_buf[..ogm_hdr_len].copy_from_slice(ogm.as_bytes());
    let ogm_len = {
        let a_auth = harness
            .get_machine_mut("machine1")
            .router_mut()
            .auth_mut()
            .unwrap();
        a_auth.augment_ogm(0, &mut ogm_buf, ogm_hdr_len).unwrap()
    };
    let lazy_ogm = to_lazy_ogm(&ogm_buf[..ogm_len], ogm_hdr_len);

    let (raw_port, _port_id) = harness.add_switch_port("switch1");
    let wire = build_frame(m1, Mac::BROADCAST, DEFAULT_BATMAN_ETHER_TYPE, &lazy_ogm);
    raw_port.egress.try_send(wire).unwrap();

    for _ in 0..8 {
        harness.tick();
    }

    let (cached_cert, cached_fp) = harness
        .get_machine("machine3")
        .router()
        .auth()
        .unwrap()
        .neighbor_cert(m1)
        .expect("A's cert must be cached: A answered its own CertReq for real");
    let a_own_cert = *harness
        .get_machine("machine1")
        .router()
        .auth()
        .unwrap()
        .own_cert();
    assert_eq!(cached_cert.as_bytes(), a_own_cert.as_bytes());
    assert_eq!(cached_fp, a_own_cert.fingerprint());
}

/// Two *fresh* auth nodes, both with `lazy_cert_distribution` on from their
/// very first OGM, reach mutual verified routing without a single
/// `CertReq`: each announces its certificate in full on its first three OGMs
/// (design 39 §4.2), the other verifies and caches it from one of them, and
/// every OGM after carries only the fingerprint until the next beacon.
///
/// Before design 39 this pinned the opposite, zero full certificates on the
/// wire, with a cold pair learning each other only by fetching. That is
/// still how a node that misses every announcement learns
/// (`authenticated_frame_lengths_on_the_wire_are_pinned` drives it), but
/// it is no longer the common case, so a fetch budget can stay tight.
#[test]
fn two_fresh_lazy_nodes_converge_from_announcements_without_a_fetch() {
    setup();
    let mut harness = simple_pair();

    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
    harness
        .get_machine_mut("machine1")
        .router_mut()
        .set_lazy_cert_distribution(true);
    harness
        .get_machine_mut("machine2")
        .router_mut()
        .set_lazy_cert_distribution(true);

    // Tap switch1 for every OGM crossing it, checking its TVLV tail never
    // carries a full `Cert` record, only `CertFp`.
    let cert_seen = Arc::new(AtomicUsize::new(0));
    let certfp_seen = Arc::new(AtomicUsize::new(0));
    let cert_req_seen = Arc::new(AtomicUsize::new(0));
    {
        let ogm_hdr_len = core::mem::size_of::<BatmanOgmPacket>();
        let switch1 = harness.switches.get_mut("switch1").unwrap();
        for port in switch1.port_ids() {
            let cert_seen = cert_seen.clone();
            let certfp_seen = certfp_seen.clone();
            let cert_req_seen = cert_req_seen.clone();
            switch1
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch
                            && meta.data.get(14) == Some(&BatmanPacketType::CertReq.as_u8())
                        {
                            cert_req_seen.fetch_add(1, Ordering::Relaxed);
                        }
                        if meta.direction == Direction::ToSwitch && is_ogm_frame(meta.data) {
                            let tail = &meta.data[14 + ogm_hdr_len..];
                            if find_tvlv(tail, TvlvType::Cert).is_some() {
                                cert_seen.fetch_add(1, Ordering::Relaxed);
                            }
                            if find_tvlv(tail, TvlvType::CertFp).is_some() {
                                certfp_seen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }

    // Drive several Trickle rounds, past the three-OGM announcement and into
    // the fingerprints that follow it.
    for round in 1..=6u64 {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    for router in harness.machines.values() {
        assert_eq!(
            router.router().originator_table().count(),
            1,
            "both nodes must reach mutual verified routing"
        );
    }
    assert!(
        cert_seen.load(Ordering::Relaxed) > 0,
        "each node announces its certificate in full"
    );
    assert!(
        certfp_seen.load(Ordering::Relaxed) > 0,
        "and carries only the fingerprint after the announcement"
    );
    assert_eq!(
        cert_req_seen.load(Ordering::Relaxed),
        0,
        "nobody needed to fetch a certificate"
    );
    assert!(
        harness
            .get_machine("machine1")
            .router()
            .auth()
            .unwrap()
            .neighbor_cert(m2)
            .is_some(),
        "machine1 must have learned machine2's cert"
    );
    assert!(
        harness
            .get_machine("machine2")
            .router()
            .auth()
            .unwrap()
            .neighbor_cert(m1)
            .is_some(),
        "machine2 must have learned machine1's cert"
    );
}

// ---------------------------------------------------------------------------
// Reachability probing (`ping`) across a real multi-node fabric.
//
// The unit tests in `libs/wayfinder` prove a probe is built, answered and
// credited correctly against hand-crafted frames. What only a fabric can prove
// is the part that matters to an operator: that a probe survives being *routed*
// — relayed by an intermediate node, answered by a target that had to find its
// own way back, and credited with hop counts that describe the path it actually
// took.
// ---------------------------------------------------------------------------

/// A chain `a — b — c`: `a` and `c` share no link, so anything between them is
/// relayed by `b`.
fn ping_chain() -> TestHarness {
    let mut config = TestConfig::default();
    for name in ["ab", "bc"] {
        config.switches.push(TestSwitchConfig::shared(name));
    }
    let link = |switch_name: &str| LinkConfig {
        name: None,
        transport: LinkTransport::Test {
            switch_name: switch_name.into(),
        },
        ogm: TrickleConfig {
            i_min_ms: 100,
            i_max_ms: 200,
        },
        features: LinkFeatures::default(),
        speed: None,
    };
    config.machines.push(TestMachineConfig {
        name: "a".into(),
        wayfinder: Config {
            links: vec![link("ab")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "b".into(),
        wayfinder: Config {
            links: vec![link("ab"), link("bc")],
            ..Default::default()
        },
    });
    config.machines.push(TestMachineConfig {
        name: "c".into(),
        wayfinder: Config {
            links: vec![link("bc")],
            ..Default::default()
        },
    });
    config.validate().unwrap()
}

/// The whole feature, end to end over a real fabric: `a` pings `c` two hops
/// away, every probe comes back, and the hop counts describe the path it took.
///
/// The hop assertion is the load-bearing one. A probe that reported `0/0` would
/// still "work" — the round trip happened — while telling an operator that a
/// relayed path is direct, which is precisely the thing they would be running
/// this to find out.
#[test]
fn a_probe_reaches_a_node_two_hops_away_and_reports_the_path_it_took() {
    setup();
    let mut harness = ping_chain();
    harness.advance_trickle(Duration::from_secs(2));

    let target = harness.get_machine("c").ident;
    let now = harness.clock;
    let (session_seq, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        target,
        3,
        Duration::from_millis(100),
        Duration::from_secs(5),
        8,
    );

    harness.advance_trickle(now + Duration::from_secs(2));

    let session = harness
        .get_machine("a")
        .router()
        .ping_session(session_seq)
        .expect("the session answers the handle that started it");

    assert_eq!(session.sent(), 3, "every probe asked for went out");
    assert_eq!(session.received(), 3, "and every one came back");
    assert_eq!(session.lost(), 0);
    assert!(!session.active(), "the session finished");

    for probe in session.probes() {
        assert_eq!(probe.state, ProbeState::Replied);
        assert_eq!(probe.fwd_hops, 1, "one relay (b) on the way out");
        assert_eq!(probe.rev_hops, 1, "and one on the way back");
    }
}

/// A neighbour one hop away reports zero relays — the number that makes the
/// count above mean something rather than being an off-by-one nobody could see.
#[test]
fn a_probe_to_a_direct_neighbour_reports_no_relays() {
    setup();
    let mut harness = ping_chain();
    harness.advance_trickle(Duration::from_secs(2));

    let target = harness.get_machine("b").ident;
    let now = harness.clock;
    let (session_seq, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        target,
        1,
        Duration::from_millis(100),
        Duration::from_secs(5),
        0,
    );
    harness.advance_trickle(now + Duration::from_secs(1));

    let session = harness
        .get_machine("a")
        .router()
        .ping_session(session_seq)
        .expect("session");
    assert_eq!(session.received(), 1);
    let probe = session.probes().next().expect("one row");
    assert_eq!((probe.fwd_hops, probe.rev_hops), (0, 0));
}

/// A destination nothing has ever announced is *tried*, addressed directly,
/// and times out — it is not refused up front.
///
/// That is `resolve_next_hop`'s deliberate fallback rather than an oversight,
/// and worth pinning: a MAC absent from the originator table may be a neighbour
/// whose first OGM has not arrived yet, and refusing to probe it would make
/// `ping` unable to answer the question it is best at — "is that thing on the
/// wire?". `ProbeState::NoRoute` is the *narrower* case, a destination the
/// table knows about and has no live path to.
#[test]
fn a_probe_to_a_never_announced_destination_is_tried_and_times_out() {
    setup();
    let mut harness = ping_chain();
    harness.advance_trickle(Duration::from_secs(2));

    let now = harness.clock;
    let (session_seq, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        mac(200),
        2,
        Duration::from_millis(100),
        Duration::from_millis(400),
        0,
    );
    harness.advance_trickle(now + Duration::from_secs(2));

    let session = harness
        .get_machine("a")
        .router()
        .ping_session(session_seq)
        .expect("session");
    assert_eq!(session.sent(), 2, "both probes were attempted");
    assert_eq!(session.received(), 0);
    assert_eq!(session.lost(), 2);
    assert!(
        session.probes().all(|p| p.state == ProbeState::TimedOut),
        "attempted-and-unanswered, not refused"
    );
    assert!(!session.active());
}

/// A target that goes away mid-session reads as loss rather than as a stall:
/// the probes go out, nothing answers, and the session finishes.
#[test]
fn probes_to_a_departed_node_time_out() {
    setup();
    let mut harness = ping_chain();
    harness.advance_trickle(Duration::from_secs(2));

    let target = harness.get_machine("c").ident;
    // `c` stops taking part entirely — the frames still reach its port, and it
    // simply never answers.
    harness.get_machine_mut("c").router_mut().set_link_features(
        0,
        LinkFeatures {
            rx_data: false,
            ..Default::default()
        },
    );

    let now = harness.clock;
    let (session_seq, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        target,
        2,
        Duration::from_millis(100),
        Duration::from_millis(500),
        0,
    );
    harness.advance_trickle(now + Duration::from_secs(2));

    let session = harness
        .get_machine("a")
        .router()
        .ping_session(session_seq)
        .expect("session");
    assert_eq!(session.received(), 0);
    assert_eq!(session.lost(), 2, "both probes counted as lost");
    assert!(!session.active(), "and the session stopped waiting");
}

/// Starting a second session displaces the first, and the first's handle stops
/// resolving — the property the whole handle mechanism exists for. Without it a
/// client polling a displaced session would silently report another target's
/// round trips as its own.
#[test]
fn a_second_session_displaces_the_first_and_its_handle_stops_resolving() {
    setup();
    let mut harness = ping_chain();
    harness.advance_trickle(Duration::from_secs(2));

    let b = harness.get_machine("b").ident;
    let c = harness.get_machine("c").ident;
    let now = harness.clock;

    let (first, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        c,
        5,
        Duration::from_millis(100),
        Duration::from_secs(5),
        0,
    );
    harness.advance_trickle(now + Duration::from_millis(300));

    let now = harness.clock;
    let (second, _) = harness.get_machine_mut("a").router_mut().start_ping(
        now,
        b,
        1,
        Duration::from_millis(100),
        Duration::from_secs(5),
        0,
    );

    let router = harness.get_machine("a").router();
    assert!(router.ping_session(first).is_none(), "the first is gone");
    assert_eq!(
        router.ping_session(second).map(|s| s.target()),
        Some(b),
        "and the handle that answers is the new one's"
    );
}

// ── design 17: multicast across a wired/radio boundary ──────────────────────

/// A multicast group MAC (`01:00:5e:00:00:NN`).
fn mcast_group(n: u8) -> Mac {
    Mac([0x01, 0x00, 0x5e, 0x00, 0x00, n])
}

/// True if `frame` is an on-the-wire BATMAN data-plane multicast frame.
///
/// One tag covers both shapes: design 17 changes `Mcast`'s *layout* rather than
/// adding a sub-type, so this counts transmissions carrying the group's traffic
/// before and after without caring which layout is on the wire — which is what
/// makes the before/after comparison below meaningful.
fn is_mcast_frame(frame: &[u8]) -> bool {
    frame.len() > 14
        && frame[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
        && frame[14] == BatmanPacketType::Mcast.as_u8()
}

/// Count multicast data frames entering one named switch's fabric, one count
/// per transmission (`Direction::ToSwitch`), so a frame that fans out to four
/// listeners on a shared medium still counts once — which is the entire
/// quantity design 17 is about.
fn count_mcast_on(harness: &mut TestHarness, switch: &str) -> Arc<AtomicUsize> {
    let counter = Arc::new(AtomicUsize::new(0));
    let sw = harness
        .switches
        .get_mut(switch)
        .expect("switch exists in this topology");
    for port in sw.port_ids() {
        let counter = counter.clone();
        sw.add_tap(
            port,
            TapConfig::new(move |meta| {
                if meta.direction == Direction::ToSwitch && is_mcast_frame(meta.data) {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                // Keep the tap installed for the life of the test.
                true
            }),
        )
        .expect("port accepts a tap");
    }
    counter
}

/// `a —eth— b —radio— {c, d, e, f}`: one wired peer bridging onto a shared
/// radio segment. `a`, `d`, `e` and `f` are in the group; `b` and `c` are not.
fn wired_peer_onto_radio_segment() -> TestHarness {
    let mut config = TestConfig::default();
    config.switches.push(TestSwitchConfig::shared("eth"));
    config.switches.push(TestSwitchConfig::shared("radio"));
    let machine = |name: &str, links: &[&str]| TestMachineConfig {
        name: name.into(),
        wayfinder: Config {
            links: links.iter().map(|s| LinkConfig::test(*s)).collect(),
            ..Default::default()
        },
    };
    config.machines.push(machine("a", &["eth"]));
    config.machines.push(machine("b", &["eth", "radio"]));
    for spoke in ["c", "d", "e", "f"] {
        config.machines.push(machine(spoke, &["radio"]));
    }
    config.validate().unwrap()
}

/// **The topology design 17 exists for.** Three listeners sit behind one relay
/// on a shared radio segment; the sender is on the far side of a wired link.
///
/// ```text
///   a ──eth── b ──radio──┬── c        group: a, d, e, f
///                        ├── d        (b and c are not members)
///                        ├── e
///                        └── f
/// ```
///
/// One multicast frame from `a`'s host must cost **one** transmission on the
/// radio: `b` transmits once and all three listeners hear it. The radio count
/// is the one that matters, because that is the duty-cycle-limited medium.
///
/// `a` sends one frame to `b` listing `[d, e, f]`; `b` finds all three behind
/// one radio interface and transmits once. `c` hears it, is in neither the
/// destination list nor any route it serves, and ignores it — it does not
/// forward, because nothing was routed through it.
///
/// The total is asserted as well as the per-medium counts, because a design can
/// deliver correctly and still cost more than what it replaces: an earlier
/// flood-based revision spent seven transmissions against today's six, and
/// delivery assertions alone sailed straight through it.
///
/// Two different numbers are wrong today, depending on which driver shell runs:
///
/// * Through the **tokio** driver, three on each — `McastPlan::Unicast` builds
///   one `Mcast` per listener and the relay forwards each individually.
/// * Through the **tick** driver this harness uses, *zero*: it measures 0
///   rather than 3 because `queue_local_send` goes straight to `handle_local`,
///   which sends a group MAC down the unicast path, finds no route, and drops
///   it. Multicast planning is reachable only from `plan_host_frame`.
///
/// That second number is why this test is worth having even before the packet
/// exists: it pins a gap in the tick driver that no other test covers.
///
/// The radio assertion is the load-bearing one. The Ethernet count could be
/// argued down to a nicety; three transmissions on a LoRa segment where one
/// would do is the cost this design was written to remove.
///
/// Ignored until design 17 lands, since none of its prerequisites exists yet:
/// the multi-destination `Mcast` layout, multi-frame emission from the engine,
/// and a multicast plan in the tick driver at all.
#[test]
fn one_multicast_frame_crosses_the_wire_and_the_radio_once_each() {
    let group = mcast_group(9);
    let mut h = wired_peer_onto_radio_segment();

    // Everyone but the relay and `c` joins the group, so membership propagates
    // in OGMs and every node's `mcast_members` learns who is interested.
    for member in ["a", "d", "e", "f"] {
        h.machines
            .get_mut(member)
            .expect("machine exists")
            .router_mut()
            .set_local_mcast_groups(Duration::ZERO, &[group]);
    }
    // Converge until the *precondition* holds rather than until a fixed
    // instant. `TestHarness::machines` is a `HashMap`, so `values_mut()` polls
    // the nodes in a per-process order — which changes how many rounds
    // membership takes to propagate, and left this test failing about one run
    // in six on a fixed 30-second budget. Waiting on the state the test
    // actually needs makes it deterministic, and names the missing
    // precondition when it genuinely cannot be reached.
    let mut at = Duration::from_secs(30);
    for _ in 0..10 {
        converge_at(&mut h, at);
        let known = h.machines["a"].router().mcast_targets(group).count();
        let relayed = ["d", "e", "f"].iter().all(|m| {
            let ident = h.machines[*m].ident;
            h.machines["b"]
                .router()
                .resolve_route(at, ident)
                .1
                .is_some()
        });
        if known == 3 && relayed {
            break;
        }
        at += Duration::from_secs(30);
    }
    assert_eq!(
        h.machines["a"].router().mcast_targets(group).count(),
        3,
        "the sender must have learned d, e and f as listeners before it sends"
    );

    let eth = count_mcast_on(&mut h, "eth");
    let radio = count_mcast_on(&mut h, "radio");
    let payload = host_frame(group, Mac([0, 0, 0, 0, 0, 0xaa]), b"multicast payload");
    h.machines
        .get_mut("a")
        .expect("machine a exists")
        .send_local(group, &payload);
    // Converge *forward* of whatever instant the precondition loop reached: a
    // fixed instant would run the virtual clock backwards once that loop
    // needed more than one round.
    converge_at(&mut h, at + Duration::from_secs(5));

    assert_eq!(
        radio.load(Ordering::Relaxed),
        1,
        "one transmission must serve every listener on the shared radio segment; \
         three means the relay sent one copy per listener"
    );
    // One, not two. `a` is itself a member, but the sender excludes itself from
    // the destination list — its host already has the frame — so nothing is
    // ever addressed back toward the originator. The "relay echoes at its
    // sender" problem belonged to the flood design and does not exist here.
    assert_eq!(
        eth.load(Ordering::Relaxed),
        1,
        "the sender puts one frame on the wire listing all three destinations"
    );

    // The invariant an earlier revision violated: never more transmissions than
    // the per-listener plan this replaces, which costs three on each medium
    // here. Batching only ever merges frames, so this holds by construction —
    // and the flood design held by construction too, right up until its
    // re-broadcasts were counted.
    assert!(
        eth.load(Ordering::Relaxed) + radio.load(Ordering::Relaxed) < 6,
        "this must not cost more transmissions than McastPlan::Unicast does today"
    );

    for member in ["d", "e", "f"] {
        assert!(
            !h.machines[member].local_deliveries().is_empty(),
            "{member} joined the group and must receive the frame"
        );
    }
    assert!(
        h.machines["c"].local_deliveries().is_empty(),
        "c is not in the group and must not be delivered to, even though it \
         hears every frame on the shared radio segment"
    );
    // **The delivered bytes are the frame, not the routing envelope.** The
    // destination list sits between the header and the encapsulated frame, so
    // an `inner_offset` that skips only the fixed header hands the host the
    // listeners' MAC addresses prepended to its payload. Asserting merely that
    // *something* was delivered sails straight past that.
    // `send_local` wraps the caller's bytes in `a`'s own host frame, so that
    // is what every listener must receive — nothing more.
    let sent = host_frame(group, h.machines["a"].ident, &payload);
    for member in ["d", "e", "f"] {
        let delivered = &h.machines[member].local_deliveries()[0];
        assert_eq!(
            delivered.as_slice(),
            sent.as_slice(),
            "{member} must receive the host frame verbatim, with no destination list attached"
        );
    }
}

/// The `best_next_hop` machine `name` currently holds for `dest`, or `None`
/// when it has no record for `dest` or no selectable path to it.
fn best_hop_to(h: &TestHarness, name: &str, dest: Mac) -> Option<Mac> {
    h.get_machine(name)
        .router()
        .originator_table()
        .find(|r| r.neighbor_ident == dest)
        .and_then(|r| r.best_next_hop)
}

/// On an **authenticated** mesh, a neighbor that goes away for a long time and
/// then returns must regain a usable next hop, not merely a path.
///
/// The unauthenticated version of this
/// ([`route_restored_after_neighbor_reconnects`]) passes, because with
/// `require_proof` off every live path is selectable the moment it is learned.
/// With proof required, relearning the path is only half the job: the returning
/// neighbor also has to answer a next-hop challenge before `best_next_hop` is
/// filled in, and that exchange has to survive the state both sides carried
/// across the outage.
///
/// This is the regression test for the deadlock that used to make that
/// impossible. `OgmAuth`'s pairwise replay guard (`accept_recv_counter`) is a
/// strict per-source high-water over a counter the *sender* keeps in memory and
/// starts from zero on boot, and nothing but a revocation resets it. A node
/// that had been up long enough to spend a few thousand counters therefore came
/// back with every *directed* frame refused by peers that stayed up — including
/// the challenge responses that would have cleared the state. OGMs carry no
/// pairwise tag (`RequiredProof::None`), so the path was still learned and the
/// node still showed up in the routing table, with `best_next_hop: None` and
/// `max_tq: 0` — exactly the originator with an empty "via" and no quality that
/// the management API reports.
///
/// `verify_directed_nonce_fresh` breaks it by holding a proof response's stale
/// counter pending the nonce it answers. Recovery is asymmetric: the challenge
/// stays on the full replay guard, so it is always the node that did *not*
/// reboot that must challenge first — which is why both directions are asserted
/// below.
#[test]
fn an_authenticated_neighbor_regains_a_next_hop_after_a_long_outage() {
    setup();
    let mut harness = simple_pair();
    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;

    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);

    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(
        best_hop_to(&harness, "machine1", m2),
        Some(m2),
        "baseline: machine1 must hold a proven next hop to machine2"
    );

    // A node that has been up for a while has sent a good many *directed*
    // (pairwise-tagged) frames, each spending one counter from its send
    // sequence. This is the state a long-running node is in when it goes down
    // — not the two or three frames a freshly converged fixture has spent.
    for i in 0..64 {
        harness
            .get_machine_mut("machine2")
            .send_local(m1, format!("frame {i}").as_bytes());
        harness.settle();
    }
    harness.get_machine_mut("machine1").local_deliveries();

    // machine2 powers off for the night. machine1 keeps running: its path to
    // machine2 ages out, and its proof of machine2 lapses.
    harness.disconnect_machine("machine2");
    age_out(&mut harness);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        0,
        "machine1 must drop the stale route once machine2 stops refreshing it"
    );
    let overnight = harness.clock + Duration::from_secs(8 * 60 * 60);
    harness.advance_trickle(overnight);

    // Morning: machine2 comes back with its original identity and empty tables.
    harness.reconnect_machine("machine2");
    seed_session(harness.get_machine_mut("machine2"), 2);
    enable_auth_unseeded(harness.get_machine_mut("machine2"), &authority, 1);

    // One round in which the returning node is heard and the survivor is not.
    // `advance_trickle` stops on an emission instant, so every interface is at
    // the head of a fresh interval; a step shorter than the slowest of them
    // fires only machine2, which came back at `i_min`. machine1 therefore
    // learns the path while machine2 still holds no certificate for machine1
    // and so cannot answer a challenge — which is what makes the assertion
    // below a gate on the proof rather than a race against the OGM cadence.
    //
    // Keyed off the current backoff, never a literal number of seconds: this
    // step must stay shorter than a survivor's emission interval, and a fixed
    // 30 s silently stopped being that when `TrickleConfig`'s `i_max` default
    // dropped from 128 s to 32 s — with the survivor now due inside the step,
    // the whole cert exchange and proof round trip landed in this first round
    // and the assertion failed.
    let at = harness.clock + slowest_ogm_interval(&harness) / 2;
    converge_at(&mut harness, at);
    assert_eq!(
        harness.get_machine("machine1").router().originator_count(),
        1,
        "machine1 must have relearned the path to machine2 from its OGM — \
         without it the next assertion holds for the wrong reason, since a \
         missing originator has no next hop either"
    );
    assert_eq!(
        best_hop_to(&harness, "machine1", m2),
        None,
        "the path is relearned from OGMs before any proof lands; if this is \
         already Some, the fixture stopped exercising the proof gate and the \
         recovery assertions below have gone trivially green"
    );

    // Now give the mesh many full rounds on its own Trickle drive — far more
    // than the challenge backoff cap — to complete the lazy-cert exchange and
    // the proof round trip.
    for _ in 0..40 {
        reconverge(&mut harness);
    }

    assert_eq!(
        best_hop_to(&harness, "machine1", m2),
        Some(m2),
        "machine1 must resolve a next hop to machine2 again, not just a path"
    );
    assert_eq!(
        best_hop_to(&harness, "machine2", m1),
        Some(m1),
        "the reborn machine2 must resolve a next hop to machine1"
    );

    // The routing table is one step short of the property that matters: the
    // reborn node's directed frames were the ones being refused, so assert one
    // actually arrives.
    let before = harness.get_machine("machine1").local_deliveries().len();
    harness
        .get_machine_mut("machine2")
        .send_local(m1, b"good morning");
    harness.settle();
    assert_eq!(
        harness.get_machine("machine1").local_deliveries().len(),
        before + 1,
        "the reborn machine2's unicast data must reach machine1 again"
    );
}

/// The nonce of every next-hop challenge `machine1` puts on `simple_pair`'s
/// switch from now on, in order.
fn tap_challenge_nonces(harness: &mut TestHarness, from: Mac) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let nonces = Arc::new(Mutex::new(Vec::new()));
    let switch = harness.switches.values_mut().next().expect("one switch");
    for port in switch.port_ids() {
        let nonces = nonces.clone();
        switch
            .add_tap(
                port,
                TapConfig::new(move |meta| {
                    const NONCE_AT: usize = 14 + 2;
                    if meta.direction == Direction::ToSwitch
                        && meta.data.len() > NONCE_AT + wayfinder::auth::CHALLENGE_NONCE_LEN
                        && meta.data[6..12] == from.0
                        && meta.data[14] == BatmanPacketType::NextHopChallenge.as_u8()
                    {
                        let nonce =
                            &meta.data[NONCE_AT..NONCE_AT + wayfinder::auth::CHALLENGE_NONCE_LEN];
                        nonces.lock().unwrap().push(nonce.to_vec());
                    }
                    true
                }),
            )
            .unwrap();
    }
    nonces
}

/// Design 51 §7, integration: a node restarted mid-run proves its neighbour
/// again, and issues no nonce it issued before the restart (wf-qnp6).
#[test]
fn a_restarted_node_proves_its_neighbour_again_with_fresh_nonces() {
    setup();
    let mut harness = simple_pair();
    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
    let nonces = tap_challenge_nonces(&mut harness, m1);

    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }
    assert_eq!(best_hop_to(&harness, "machine1", m2), Some(m2), "baseline");
    let before = std::mem::take(&mut *nonces.lock().unwrap());
    assert!(
        !before.is_empty(),
        "the tap saw the first boot's challenges"
    );

    harness.disconnect_machine("machine1");
    age_out(&mut harness);
    harness.reconnect_machine("machine1");
    seed_session(harness.get_machine_mut("machine1"), 2);
    enable_auth_unseeded(harness.get_machine_mut("machine1"), &authority, 0);
    let nonces = tap_challenge_nonces(&mut harness, m1);
    for _ in 0..40 {
        reconverge(&mut harness);
    }

    assert_eq!(
        best_hop_to(&harness, "machine1", m2),
        Some(m2),
        "the restarted node proved its neighbour again"
    );
    let after = nonces.lock().unwrap();
    assert!(
        !after.is_empty(),
        "the tap saw the second boot's challenges"
    );
    assert!(
        after.iter().all(|n| !before.contains(n)),
        "a nonce repeated across the restart"
    );
}

/// Design 51 §7, integration: a node whose shell never seeds a session fails
/// closed. It learns the path but challenges nobody and so resolves no next
/// hop, and it answers no challenge, so its neighbour does not prove it either.
#[test]
fn a_node_whose_shell_does_not_seed_proves_no_neighbour() {
    setup();
    let mut harness = simple_pair();
    let m1 = harness.get_machine("machine1").ident;
    let m2 = harness.get_machine("machine2").ident;
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth_unseeded(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
    let nonces = tap_challenge_nonces(&mut harness, m1);

    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    let node = harness.get_machine("machine1").router();
    assert_eq!(node.originator_count(), 1, "the path itself was learned");
    assert_eq!(best_hop_to(&harness, "machine1", m2), None);
    assert_eq!(best_hop_to(&harness, "machine2", m1), None);
    assert!(nonces.lock().unwrap().is_empty(), "it issued a challenge");
    assert!(node.auth().unwrap().challenges_refused_unseeded() > 0);
}

/// The limit of the phantom path's damage: it did **not** keep a silenced hub
/// reachable — and eviction still works now the guard has removed the phantom.
///
/// Worth pinning down because it was the first thing to suspect and it was not
/// true. The phantom that
/// [`a_stub_neighbour_is_not_a_path_to_the_hub_behind_it`] now rules out was
/// regenerated from this node's own re-flood, so the obvious worry was that it
/// refreshed itself forever and an originator that had gone away was never
/// evicted — leaving a node advertising a route it could not deliver on.
///
/// It never did, because a node only ever forwards an OGM it has just
/// *received*; nothing re-emits another node's OGM on a timer. Silence the hub
/// and the stub stops hearing about it too, so the real path and the phantom
/// starved together and `purge_stale` took the record with them.
///
/// The defect was therefore confined to path *selection* and to the four-entry
/// `paths` budget, never to liveness. This test bounded the damage before the
/// `RouteVia` guard landed and stays as the regression that the guard did not
/// change eviction behaviour in the course of fixing selection.
#[test]
fn a_silenced_hub_is_evicted_despite_the_stub_echo() {
    setup();
    let mut harness = line_of_three();
    for round in 1..=3 {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    let hub = machine_ident(0);
    harness.disconnect_machine("machine1");
    age_out(&mut harness);

    let us = harness.machines.get("machine2").unwrap().router();
    let rec = us.originator_table().find(|r| r.neighbor_ident == hub);
    assert!(
        rec.is_none(),
        "a silenced hub must be evicted, not kept alive by the stub's echo",
    );
}

/// The instant the mesh-renewal tests run at, and the lifetime the authority
/// issues for. A short-ish TTL keeps the renewal window inside a virtual clock
/// a test can step to without overflowing a `Duration` built from it.
const NOW: u64 = 1_700_000_000;
/// The certificate lifetime those tests' authority issues.
const CERT_TTL: u64 = 604_800;

/// Credential a machine for the mesh-renewal tests, with a window around
/// [`NOW`].
///
/// Not [`enable_auth`], whose certificate runs `0..1_000_000` — an instant in
/// 1970. These tests run at a real unix second and step most of a week forward,
/// so a fixture certificate from the epoch is expired from the very first
/// judgement and the two nodes never learn each other at all.
fn enable_auth_at_now(node: &mut TestRouter, authority: &wayfinder_auth::Authority, index: usize) {
    seed_session(node, 1);
    let kp = crate::driver::machine_keypair(index);
    let cert = authority.issue_cert(
        kp.derived_mac(),
        kp.ed_pubkey(),
        kp.x_pubkey(),
        NOW,
        NOW + 10 * CERT_TTL,
    );
    node.router_mut().set_auth(wayfinder::auth::OgmAuth::new(
        kp,
        cert,
        authority.trust_anchor(),
    ));
    node.set_epoch_unix(NOW);
}

/// A two-node mesh set up for a renewal: `machine1` is the board, credentialed
/// by a real [`CertAuthority`](wayfinder_server::CertAuthority) so there is a
/// holder record to renew against, and pointed at `machine2` as its authority.
///
/// Returns the authority, the board's current `not_after`, and the instant the
/// board first asked — reached by stepping the clock rather than jumping it,
/// because two things have to line up and they are paced differently: the mesh
/// needs a live route and a current proof to the authority, refreshed every
/// couple of minutes by the OGM schedule, while the renewal poll runs once a
/// quarter hour. `converge` also polls *before* it settles, so the board's very
/// first poll fires with no route yet and spends its interval on a `None` —
/// correct in production, where a poll that cannot act must still advance its
/// deadline or a sleeping shell spins, and where the window is forty-two hours
/// wide.
fn renewing_pair(harness: &mut TestHarness) -> (wayfinder_server::CertAuthority, u64, Duration) {
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    let mut ca = wayfinder_server::CertAuthority::new(&[1; 32], 0xABCD, CERT_TTL, None, true);
    ca.set_now_unix(NOW);

    let board_kp = crate::driver::machine_keypair(0);
    let issued = match wayfinder_server::MeshAuthority::submit_csr(
        &mut ca,
        &board_kp.derived_mac().0,
        &board_kp.ed_pubkey(),
        &board_kp.x_pubkey(),
        &board_kp.key_binding_sig(),
        "",
    )
    .expect("the authority is clocked")
    {
        wayfinder_protos::service::CsrOutcome::Issued(data) => data,
        other => panic!("expected an immediate issue, got {other:?}"),
    };
    let cert = wayfinder::wayfinder_auth::MembershipCert::from_bytes(&issued.cert).unwrap();

    {
        let board = harness.get_machine_mut("machine1");
        seed_session(board, 1);
        board.router_mut().set_auth(wayfinder::auth::OgmAuth::new(
            crate::driver::machine_keypair(0),
            cert,
            authority.trust_anchor(),
        ));
        board.set_epoch_unix(NOW);
        // Where it renews: the authority's pinned key, which is what a `SetAuth`
        // records and what the board derives its mesh address from (§4.4).
        board
            .router_mut()
            .auth_mut()
            .unwrap()
            .set_renewal_authority(Some(&crate::driver::machine_keypair(1).ed_pubkey()));
    }
    enable_auth_at_now(harness.get_machine_mut("machine2"), &authority, 1);

    let mut asked = Duration::from_secs(CERT_TTL - CERT_TTL / 8);
    for _ in 0..64 {
        converge_at(harness, asked);
        if harness
            .get_machine("machine1")
            .router()
            .renewal_requests_sent()
            > 0
        {
            break;
        }
        asked += Duration::from_secs(20);
    }
    assert_eq!(
        harness
            .get_machine("machine1")
            .router()
            .renewal_requests_sent(),
        1,
        "the board asked"
    );
    (ca, cert.not_after.get(), asked)
}

/// **A board renews its membership certificate over the mesh, end to end**
/// (design 24).
///
/// Every other test for this path proves one hop: the body verifies, the relay
/// decrements a TTL, the authority re-issues, the reply installs. This is the
/// one that proves they connect — that a request built on one node actually
/// reaches the other's auth state through the real frame path, carrying a real
/// pairwise tag, and that the answer comes back the same way.
///
/// That is the class of defect the unit tests cannot see. A renewal frame gated
/// off by a link feature, dropped for want of a proof, or refused because its
/// sub-type is not in the proof table, fails *here* and nowhere else.
#[test]
fn a_board_renews_its_certificate_over_the_mesh() {
    setup();
    let mut harness = simple_pair();
    let (mut ca, first_not_after, asked) = renewing_pair(&mut harness);

    // The provider receives it, verifies it, and answers — the hook a tokio
    // driver reaches through `poll_mesh_renewals`.
    //
    // Its clock is advanced to the same instant the mesh is at. A real provider
    // reads the host clock, so this is not a nicety: an authority stuck at the
    // moment it issued would re-issue the *same* window, and the board would
    // refuse its own renewal for not moving the credential forward.
    ca.set_now_unix(NOW + asked.as_secs());
    harness
        .get_machine_mut("machine2")
        .serve_mesh_renewals(asked, &mut ca);

    // And the answer travels back the way the request came: through the switch,
    // which is why this settles the fabric rather than poking the board
    // directly.
    harness.settle();

    let board = harness.get_machine("machine1");
    assert_eq!(
        board.router().renewal_replies_accepted(),
        1,
        "the board was answered"
    );
    assert!(
        board.router().auth().unwrap().own_cert().not_after.get() > first_not_after,
        "and is running under a certificate that outlives the one it asked with"
    );
    // The alarm is still standing at this instant, and that is not a defect:
    // it is retired by the *poll*, not by the reply, so that the one place
    // deciding the condition holds is the one deciding it has lifted — which
    // covers every way a node can leave the window, not only this one.
    assert!(
        board
            .alarms()
            .iter()
            .any(|a| a.kind == wayfinder_alarm::AlarmKind::CertExpiring)
    );

    converge_at(&mut harness, asked + wayfinder::RENEWAL_POLL_INTERVAL);
    assert!(
        harness.get_machine("machine1").alarms().is_empty(),
        "and the next poll retires it: a node that renewed itself has nothing to \
         report, got {:?}",
        harness.get_machine("machine1").alarms()
    );
}

/// The same exchange, with the board's certificate **already lapsed**: the
/// authority refuses, nothing comes back, and the board stays where it was
/// (design 24 §5.2).
///
/// The deliberate outcome rather than a limitation. A certificate's lifetime is
/// the only revocation bound that reaches a member which was offline when the
/// revocation flooded, and a renewal that rescued an expired credential would
/// make that bound a formality — on exactly the node an attacker can pocket.
#[test]
fn a_lapsed_board_is_not_rescued_by_renewing_over_the_mesh() {
    setup();
    let mut harness = simple_pair();
    let (mut ca, _, asked) = renewing_pair(&mut harness);

    // The authority's clock is past the board's `not_after`, while the board —
    // whose own clock is a floor that has drifted behind — still believes it is
    // merely due. Design 24 §4.5's posture case on the wire: the board asks on
    // the half it can prove, and the authority judges the half it cannot.
    ca.set_now_unix(NOW + CERT_TTL + 1);
    harness
        .get_machine_mut("machine2")
        .serve_mesh_renewals(asked, &mut ca);
    harness.settle();

    let board = harness.get_machine("machine1");
    assert_eq!(board.router().renewal_requests_sent(), 1, "it asked");
    assert_eq!(
        board.router().renewal_replies_accepted(),
        0,
        "and was refused: recovery is an operator's, over the serial port"
    );
    assert!(
        board
            .alarms()
            .iter()
            .any(|a| a.kind == wayfinder_alarm::AlarmKind::CertExpiring),
        "and the operator is told, which is the whole point of the alarm"
    );
}

/// An authenticated mesh from a list of machines and point-to-point cables.
///
/// Each cable is its own switch, and a machine's interfaces are its cables in
/// list order.
fn authenticated_cables(names: &[&str], cables: &[(&str, &str)]) -> TestHarness {
    let mut config = TestConfig::default();
    for (a, b) in cables {
        config
            .switches
            .push(TestSwitchConfig::shared(format!("{a}-{b}")));
    }
    for &name in names {
        let links = cables
            .iter()
            .filter(|(a, b)| *a == name || *b == name)
            .map(|(a, b)| LinkConfig::test(format!("{a}-{b}")))
            .collect();
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links,
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    for (i, &name) in names.iter().enumerate() {
        enable_auth(harness.get_machine_mut(name), &authority, i);
    }
    harness
}

/// The hop machine `at` would forward a frame for machine `dest` to.
fn best_hop(h: &TestHarness, at: &str, dest: &str) -> Option<Mac> {
    let dest = h.get_machine(dest).ident;
    h.get_machine(at)
        .router()
        .originator_table()
        .find(|r| r.neighbor_ident == dest)
        .and_then(|r| r.best_next_hop)
}

/// Track the data machine `name` sends, on all of its links.
fn track_data(h: &mut TestHarness, name: &str) {
    let router = h.get_machine_mut(name).router_mut();
    router.set_boot_epoch(1).unwrap();
    for idx in 0..router.num_interfaces() {
        router.set_link_features(
            idx,
            LinkFeatures {
                track_data: true,
                ..Default::default()
            },
        );
    }
}

/// Run the mesh from `from` to `to` seconds in steps of 20 ms, short enough for
/// packets to be under way while an advert spreads. Each of `senders` sends
/// `dest` one packet every 200 ms, and they take turns.
fn stream(h: &mut TestHarness, senders: &[&str], dest: &str, from: u64, to: u64) {
    let dest = h.get_machine(dest).ident;
    for step in from * 50..to * 50 {
        for (i, sender) in senders.iter().enumerate() {
            if step % 10 == i as u64 * 2 {
                h.get_machine_mut(sender)
                    .send_local(dest, &step.to_be_bytes());
            }
        }
        h.poll_due(Duration::from_millis(step * 20));
        h.settle();
    }
}

/// Design 71 test 9: relay `n` passes on every advert and drops the data. The
/// source moves to the longer way round, and the data arrives again.
#[test]
fn a_source_routes_around_a_relay_that_drops_its_data() {
    setup();
    let mut harness = authenticated_cables(
        &["s", "n", "m1", "m2", "d"],
        &[
            ("s", "n"),
            ("n", "d"),
            ("s", "m1"),
            ("m1", "m2"),
            ("m2", "d"),
        ],
    );
    track_data(&mut harness, "s");
    harness.advance_trickle(Duration::from_secs(60));
    let ident = |h: &TestHarness, name: &str| h.get_machine(name).ident;
    assert_eq!(best_hop(&harness, "s", "d"), Some(ident(&harness, "n")));

    // It still counts what the source hands it, so the source's own check of
    // its next hop (design 36) finds nothing wrong.
    harness.get_machine_mut("n").router_mut().set_link_features(
        0,
        LinkFeatures {
            rx_data: false,
            ..Default::default()
        },
    );
    stream(&mut harness, &["s"], "d", 61, 91);
    assert_eq!(best_hop(&harness, "s", "d"), Some(ident(&harness, "m1")));

    let before = harness.get_machine("d").local_deliveries().len();
    stream(&mut harness, &["s"], "d", 91, 101);
    let arrived = harness.get_machine("d").local_deliveries().len() - before;
    assert_eq!(arrived, 50);
}

/// Design 71 test 11: five nodes hear each other and share one relay, and no
/// delivery report comes back. All five find the relay failing at about the same
/// time, and none may take another's offer that was built on it.
#[test]
fn nodes_that_share_a_failing_relay_do_not_loop() {
    setup();
    const SENDERS: [&str; 5] = ["a", "b", "c", "e", "f"];
    let mut config = TestConfig::default();
    for name in ["air", "cable"] {
        config.switches.push(TestSwitchConfig::shared(name));
    }
    let machine = |name: &str, links: &[&str]| TestMachineConfig {
        name: name.into(),
        wayfinder: Config {
            links: links
                .iter()
                .map(|link| LinkConfig {
                    // Many adverts in a short run.
                    ogm: TrickleConfig {
                        i_min_ms: 1_000,
                        i_max_ms: 2_000,
                    },
                    ..LinkConfig::test(*link)
                })
                .collect(),
            ..Default::default()
        },
    };
    for name in SENDERS {
        config.machines.push(machine(name, &["air"]));
    }
    config.machines.push(machine("n", &["air", "cable"]));
    config.machines.push(machine("d", &["cable"]));
    let mut harness = config.validate().unwrap();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    for (i, name) in SENDERS.iter().chain(&["n", "d"]).enumerate() {
        enable_auth(harness.get_machine_mut(name), &authority, i);
    }
    for name in SENDERS {
        track_data(&mut harness, name);
    }
    harness.advance_trickle(Duration::from_secs(60));

    // `[dst:6][src:6][proto:2][type:1][version:1][ttl:1][dest:6][orig:6][epoch:4][seqno:4]`
    const PACKET: std::ops::Range<usize> = 23..37;
    let sent = Arc::new(Mutex::new(HashMap::<Vec<u8>, usize>::new()));
    let cable = harness.switches.get_mut("cable").unwrap();
    for port in cable.port_ids() {
        let spoil = TapConfig::new(|meta| {
            if meta.data.get(14) == Some(&BatmanPacketType::DeliveryReport.as_u8()) {
                meta.data[14] = 0xff;
            }
            true
        });
        cable.add_tap(port, spoil).unwrap();
    }
    let air = harness.switches.get_mut("air").unwrap();
    for port in air.port_ids() {
        let sent = sent.clone();
        let count = TapConfig::new(move |meta| {
            if meta.direction == Direction::ToSwitch
                && meta.data.get(14) == Some(&BatmanPacketType::UnicastTracked.as_u8())
            {
                let mut visit = meta.data[6..12].to_vec();
                visit.extend_from_slice(&meta.data[PACKET]);
                *sent.lock().unwrap().entry(visit).or_default() += 1;
            }
            true
        });
        air.add_tap(port, count).unwrap();
    }

    stream(&mut harness, &SENDERS, "d", 61, 111);
    let alarmed = harness
        .get_machine("a")
        .alarms()
        .iter()
        .any(|a| a.kind == wayfinder_alarm::AlarmKind::DataNotDelivered);
    assert!(alarmed, "the relay never looked bad");
    let sent = sent.lock().unwrap();
    let looped = sent.values().filter(|&&times| times > 1).count();
    assert_eq!(looped, 0, "of {} sent", sent.len());
    assert_eq!(
        harness.get_machine("d").local_deliveries().len(),
        SENDERS.len() * 50 * 5
    );
}

/// #120: `field` hears `hq` directly but `hq` cannot hear `field`. `field`
/// forwards through `r3`, so it must not offer `r3` the direct path, or the two
/// name each other and every frame for `hq` bounces until its TTL drains.
#[test]
fn a_one_way_link_does_not_loop_an_authenticated_chain() {
    setup();
    let mut harness = authenticated_cables(
        &["hq", "r1", "r2", "r3", "field"],
        &[
            ("hq", "r1"),
            ("r1", "r2"),
            ("r2", "r3"),
            ("r3", "field"),
            ("hq", "field"),
        ],
    );
    // `field`'s second interface is the direct cable: it hears, and what it
    // sends never reaches the switch.
    harness.set_link_loss("field", 1, 0.0, 1.0);
    harness.advance_trickle(Duration::from_secs(60));

    let r2 = harness.get_machine("r2").ident;
    let r3 = harness.get_machine("r3").ident;
    assert_eq!(best_hop(&harness, "field", "hq"), Some(r3));
    assert_eq!(best_hop(&harness, "r3", "hq"), Some(r2));

    let hq = harness.get_machine("hq").ident;
    let field = harness.get_machine("field").ident;
    harness.get_machine_mut("field").send_local(hq, b"report");
    harness.settle();
    assert_eq!(
        harness.get_machine("hq").local_deliveries(),
        vec![host_frame(hq, field, b"report")]
    );
}

/// Three nodes share `relay` and also hear `hq` directly, but `hq` cannot hear
/// them. When `relay` stops, each still holds what the others offered, so they
/// pick each other. The numbers they go on hearing from `hq` must not keep those
/// offers fresh: with nobody passing them on, the offers age out.
#[test]
fn numbers_from_a_node_that_cannot_hear_us_do_not_renew_a_loop() {
    setup();
    for authenticated in [true, false] {
        let mut config = TestConfig::default();
        for sw in ["radio", "lan", "back"] {
            config.switches.push(TestSwitchConfig::shared(sw));
        }
        let fronts = ["f1", "f2", "f3"];
        let nodes = [("hq", ["radio", "back"]), ("relay", ["lan", "back"])];
        let names = ["hq", "relay", "f1", "f2", "f3"];
        for (name, links) in nodes
            .into_iter()
            .chain(fronts.map(|f| (f, ["radio", "lan"])))
        {
            config.machines.push(TestMachineConfig {
                name: name.into(),
                wayfinder: Config {
                    links: links.map(LinkConfig::test).into(),
                    ..Default::default()
                },
            });
        }
        let mut harness = config.validate().unwrap();
        if authenticated {
            let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
            for (i, name) in names.into_iter().enumerate() {
                enable_auth(harness.get_machine_mut(name), &authority, i);
            }
        }
        for front in fronts {
            harness.set_link_loss(front, 0, 0.0, 1.0);
        }
        harness.advance_trickle(Duration::from_secs(120));
        let relay = harness.get_machine("relay").ident;
        for front in fronts {
            assert_eq!(best_hop(&harness, front, "hq"), Some(relay));
        }

        harness.fail_link("relay", 0);
        let stopped = harness.clock;
        // Eight OGM intervals of at most 32 s: a silent path is dropped after six.
        harness.advance_trickle(stopped + Duration::from_secs(8 * 32));
        for front in fronts {
            assert_eq!(
                best_hop(&harness, front, "hq"),
                None,
                "{front} still routes through another front (authenticated: {authenticated})"
            );
        }
    }
}

/// `front` hears `hq`'s second radio one way, and reaches `hq` through `relay`.
/// Both radios send at once, so the one-way number is the newer and always
/// overtakes the relayed one. `behind` hears only `front`, and must still get a
/// number every round.
#[test]
fn a_newer_number_heard_one_way_does_not_cut_off_the_nodes_behind() {
    setup();
    for authenticated in [true, false] {
        let nodes = [
            ("hq", vec!["lan", "radio"]),
            ("relay", vec!["lan", "mid"]),
            ("front", vec!["mid", "radio", "back"]),
            ("behind", vec!["back"]),
        ];
        let mut config = TestConfig::default();
        for sw in ["lan", "radio", "mid", "back"] {
            config.switches.push(TestSwitchConfig::shared(sw));
        }
        for (name, links) in &nodes {
            config.machines.push(TestMachineConfig {
                name: (*name).into(),
                wayfinder: Config {
                    links: links.iter().map(|l| LinkConfig::test(*l)).collect(),
                    ..Default::default()
                },
            });
        }
        let mut harness = config.validate().unwrap();
        if authenticated {
            let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
            for (i, (name, _)) in nodes.iter().enumerate() {
                enable_auth(harness.get_machine_mut(name), &authority, i);
            }
        }
        harness.set_link_loss("front", 1, 0.0, 1.0);

        let relay = harness.get_machine("relay").ident;
        let front = harness.get_machine("front").ident;
        for round in 1..=60 {
            // Longer than any OGM interval, so every radio sends every round.
            harness.converge(Duration::from_secs(33) * round);
            if round > 20 {
                assert_eq!(best_hop(&harness, "front", "hq"), Some(relay));
                assert_eq!(
                    best_hop(&harness, "behind", "hq"),
                    Some(front),
                    "round {round} (authenticated: {authenticated})"
                );
            }
        }
    }
}

/// Design 29 §6: when `y` loses its upstream it must not fall back to `r`,
/// which still forwards through `y`.
#[test]
fn a_relay_that_loses_its_upstream_does_not_fall_back_to_its_downstream() {
    setup();
    let mut harness = authenticated_cables(
        &["hq", "a", "y", "r", "field", "b1", "b2", "x"],
        &[
            ("hq", "a"),
            ("a", "y"),
            ("y", "r"),
            ("r", "field"),
            ("hq", "b1"),
            ("b1", "b2"),
            ("b2", "x"),
            ("x", "r"),
        ],
    );
    harness.advance_trickle(Duration::from_secs(60));

    let r = harness.get_machine("r").ident;
    let y = harness.get_machine("y").ident;
    assert_eq!(best_hop(&harness, "r", "hq"), Some(y));

    // `y`'s first interface is the cable to `a`.
    harness.fail_link("y", 0);
    // A path ages out after six of its OGM intervals, up to 32 s each.
    for t in 61..460 {
        harness.advance_trickle(Duration::from_secs(t));
        assert!(
            !(best_hop(&harness, "r", "hq") == Some(y) && best_hop(&harness, "y", "hq") == Some(r)),
            "r and y name each other at {t} s"
        );
    }
    let x = harness.get_machine("x").ident;
    assert_eq!(best_hop(&harness, "r", "hq"), Some(x));
}

/// Design 39 test 9: an announcement survives a relay. On a lazy line of
/// three, machine3 hears machine1 only through machine2, which re-floods
/// machine1's OGMs with their TVLVs intact, so machine1's three announcing
/// OGMs reach machine3 with the full certificate in them. machine3 then
/// verifies machine1's OGMs and routes to it, and nobody sends a `CertReq`.
#[test]
fn a_relayed_announcement_teaches_the_far_end_without_a_fetch() {
    setup();
    let mut harness = line_of_three();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
        enable_auth(harness.get_machine_mut(name), &authority, i);
        harness
            .get_machine_mut(name)
            .router_mut()
            .set_lazy_cert_distribution(true);
    }
    let cert_reqs = Arc::new(AtomicUsize::new(0));
    for name in ["switch1", "switch2"] {
        let switch = harness.switches.get_mut(name).unwrap();
        for port in switch.port_ids() {
            let cert_reqs = cert_reqs.clone();
            switch
                .add_tap(
                    port,
                    TapConfig::new(move |meta| {
                        if meta.direction == Direction::ToSwitch
                            && meta.data.get(14) == Some(&BatmanPacketType::CertReq.as_u8())
                        {
                            cert_reqs.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    }),
                )
                .unwrap();
        }
    }

    for round in 1..=8u64 {
        converge_at(&mut harness, Duration::from_secs(round));
    }

    let m1 = harness.get_machine("machine1").ident;
    let far_end = harness.get_machine("machine3").router();
    assert!(
        far_end.auth().unwrap().neighbor_cert(m1).is_some(),
        "machine3 learned machine1's certificate from a relayed announcement"
    );
    assert!(
        far_end.originator_table().any(|r| r.neighbor_ident == m1),
        "and routes to it"
    );
    assert_eq!(cert_reqs.load(Ordering::Relaxed), 0, "without a fetch");
}

/// The on-air length of every frame an authenticated mesh sends, pinned
/// because design 27 §10's gate is decided from them: the link-layer SecTAG
/// adds a fixed 27 B (19 B at version 1) to each, and whether that crosses a
/// carrier's fragment or reassembly boundary depends on the exact length, not
/// on an estimate. The radio crates' `linksec_overhead_*` tests copy these
/// numbers; a change here must be carried to them and to design 27 §10.2.
///
/// Lengths include the 14 B link header, since every small-MTU carrier
/// fragments the whole `[dst][src][protocol][payload]` frame. A line of three
/// is the smallest mesh that forwards, and a forwarded OGM is longer than an
/// originated one by its `RouteVia` record.
#[test]
fn authenticated_frame_lengths_on_the_wire_are_pinned() {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// A host frame of this many payload bytes, bridged across the mesh.
    const BRIDGED_PAYLOAD: usize = 100;

    let ogm = BatmanPacketType::Ogm.as_u8();
    let unicast = BatmanPacketType::Unicast.as_u8();
    let cert_req = BatmanPacketType::CertReq.as_u8();
    let cert_reply = BatmanPacketType::CertReply.as_u8();
    let challenge = BatmanPacketType::NextHopChallenge.as_u8();
    let response = BatmanPacketType::NextHopResponse.as_u8();
    // The bridged frame is the host's Ethernet frame (header 14 + payload)
    // plus 47 B: the link header, the unicast header and the 24 B directed
    // trailer.
    let bridged = 14 + BRIDGED_PAYLOAD + 47;

    for (lazy, expected) in [
        (
            false,
            BTreeSet::from([
                (ogm, 260),
                (ogm, 270),
                (unicast, bridged),
                (challenge, 56),
                (response, 64),
            ]),
        ),
        (
            true,
            BTreeSet::from([
                (ogm, 112),
                (ogm, 122),
                (ogm, 260),
                (ogm, 270),
                (unicast, bridged),
                (cert_req, 243),
                (cert_reply, 179),
                (challenge, 56),
                (response, 64),
            ]),
        ),
    ] {
        setup();
        let mut harness = line_of_three();
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
            enable_auth(harness.get_machine_mut(name), &authority, i);
            harness
                .get_machine_mut(name)
                .router_mut()
                .set_lazy_cert_distribution(lazy);
        }
        let seen: Arc<Mutex<BTreeSet<(u8, usize)>>> = Arc::default();
        for name in ["switch1", "switch2"] {
            let switch = harness.switches.get_mut(name).unwrap();
            for port in switch.port_ids() {
                let seen = seen.clone();
                switch
                    .add_tap(
                        port,
                        TapConfig::new(move |meta| {
                            let data = meta.data;
                            if meta.direction == Direction::ToSwitch
                                && data.len() > 14
                                && data[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
                            {
                                seen.lock().unwrap().insert((data[14], data.len()));
                            }
                            true
                        }),
                    )
                    .unwrap();
            }
        }

        // A lazy mesh learns certificates from each node's first three OGMs,
        // which carry the full certificate (design 39 §4.2). machine3 is cut
        // off for those, so it and its neighbour must fetch each other's
        // certificate afterwards: that puts the `CertReq`/`CertReply` pair on
        // the wire, whose lengths are what this test pins.
        if lazy {
            harness.fail_link("machine3", 0);
        }
        let outage = if lazy { 4 } else { 0 };
        for round in 1..=8 + outage {
            if lazy && round == outage + 1 {
                harness.restore_link("machine3", 0);
            }
            converge_at(&mut harness, Duration::from_secs(round));
        }
        let m3 = harness.get_machine("machine3").ident;
        harness
            .get_machine_mut("machine1")
            .send_local(m3, &[0u8; BRIDGED_PAYLOAD]);
        converge_at(&mut harness, Duration::from_secs(9 + outage));

        assert_eq!(*seen.lock().unwrap(), expected, "lazy = {lazy}");
    }
}

/// The on-air length of a mesh renewal's two frames (design 24), pinned for
/// the same reason as [`authenticated_frame_lengths_on_the_wire_are_pinned`]:
/// design 27 §10.2 decides fragment counts from them, and the radio crates'
/// `linksec_overhead_*` tests copy the figures.
///
/// A `RenewReq` carries the requester's certificate and a signature behind a
/// unicast-shaped header, the same shape as a `CertReq`, so on BLE it sits at
/// the same edge. Both frames are directed and carry the pairwise trailer.
/// Lengths include the 14 B link header.
#[test]
fn renewal_frame_lengths_on_the_wire_are_pinned() {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    setup();
    let mut harness = simple_pair();
    let renew_req = BatmanPacketType::RenewReq.as_u8();
    let renew_reply = BatmanPacketType::RenewReply.as_u8();
    let seen: Arc<Mutex<BTreeSet<(u8, usize)>>> = Arc::default();
    let switch = harness.switches.get_mut("switch1").unwrap();
    for port in switch.port_ids() {
        let seen = seen.clone();
        switch
            .add_tap(
                port,
                TapConfig::new(move |meta| {
                    let data = meta.data;
                    if meta.direction == Direction::ToSwitch
                        && data.len() > 14
                        && data[12..14] == DEFAULT_BATMAN_ETHER_TYPE.to_be_bytes()
                        && (data[14] == renew_req || data[14] == renew_reply)
                    {
                        seen.lock().unwrap().insert((data[14], data.len()));
                    }
                    true
                }),
            )
            .unwrap();
    }

    let (mut ca, _, asked) = renewing_pair(&mut harness);
    ca.set_now_unix(NOW + asked.as_secs());
    harness
        .get_machine_mut("machine2")
        .serve_mesh_renewals(asked, &mut ca);
    harness.settle();
    assert_eq!(
        harness
            .get_machine("machine1")
            .router()
            .renewal_replies_accepted(),
        1,
        "the renewal completed, so both frames crossed the switch"
    );

    assert_eq!(
        *seen.lock().unwrap(),
        BTreeSet::from([(renew_req, 283), (renew_reply, 203)])
    );
}

// ── a neighbour reached over a slow and a fast link (design 52) ──────────────

/// `slow_and_fast_pair`'s interface on the LoRa-like segment.
const LORA: usize = 0;
/// `slow_and_fast_pair`'s interface on the segment that measures no signal.
const LAN: usize = 1;

/// Two machines that hear each other on two segments: `lora`, a slow radio
/// that reports signal strength, and `lan`, a fast link that reports none.
///
/// The slow link is interface 0, so nothing here is decided by the fast one
/// merely coming first.
fn slow_and_fast_pair() -> TestHarness {
    let mut config = TestConfig::default();
    for sw in ["lora", "lan"] {
        config.switches.push(TestSwitchConfig::shared(sw));
    }
    for name in ["machine1", "machine2"] {
        config.machines.push(TestMachineConfig {
            name: name.into(),
            wayfinder: Config {
                links: vec![LinkConfig::test("lora"), LinkConfig::test("lan")],
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    for machine in harness.machines.values_mut() {
        let router = machine.router_mut();
        router.set_link_speed(LORA, LinkSpeed::Slow);
        router.set_link_speed(LAN, LinkSpeed::Fast);
    }
    harness
}

/// Have `machine1` hear `machine2` on the LoRa segment at a strong signal. The
/// switches carry no metrics, so the reading is injected.
fn hear_strong_lora(harness: &mut TestHarness) {
    let now = harness.clock;
    let peer = harness.get_machine("machine2").ident;
    let frame = build_frame(
        peer,
        Mac::BROADCAST,
        DEFAULT_BATMAN_ETHER_TYPE,
        BatmanKeepAlivePacket {
            packet_type: BatmanPacketType::Keepalive.as_u8(),
            version: BATMAN_VERSION,
        }
        .as_bytes(),
    );
    harness.get_machine_mut("machine1").receive_with_metrics(
        now,
        LORA,
        &frame,
        LinkMetrics {
            rssi_dbm: Some(-40),
            snr_db: Some(10),
            quality: None,
        },
    );
}

/// Send one unicast from `machine1` to `machine2`, assert it arrives, and
/// return the interface it left on.
fn egress_of_a_delivered_unicast(harness: &mut TestHarness, payload: &[u8]) -> usize {
    let now = harness.clock;
    let peer = harness.get_machine("machine2").ident;
    let me = harness.get_machine("machine1").ident;
    let egress = match harness
        .get_machine("machine1")
        .router()
        .resolve_route(now, peer)
    {
        (hop, Some(EgressInterface::Interface(idx))) if hop == peer => idx,
        other => panic!("expected a one-hop route to machine2, got {other:?}"),
    };
    harness
        .get_machine_mut("machine1")
        .send_local(peer, payload);
    harness.settle();
    assert_eq!(
        harness.get_machine("machine2").local_deliveries().last(),
        Some(&host_frame(peer, me, payload)),
        "the unicast must arrive over the interface it was sent on"
    );
    egress
}

/// wf-k7rq: a neighbour heard over a strong LoRa link and a fast link that
/// measures no signal is sent to over the fast one.
#[test]
fn a_fast_unmeasured_link_beats_strong_lora_on_an_open_mesh() {
    setup();
    let mut harness = slow_and_fast_pair();
    harness.advance_trickle(Duration::from_secs(120));
    hear_strong_lora(&mut harness);

    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"fast"), LAN);
}

/// wf-s4mb: `neighbor_interface`, which a management read serves to mark the
/// link a neighbour is sent to on, names the one a unicast to it leaves on,
/// before and after that link changes.
#[test]
fn neighbor_interface_names_the_link_a_unicast_leaves_on() {
    setup();
    let mut harness = slow_and_fast_pair();
    harness.advance_trickle(Duration::from_secs(120));
    let peer = harness.get_machine("machine2").ident;
    let reported = |harness: &TestHarness| {
        harness
            .get_machine("machine1")
            .router()
            .neighbor_interface(harness.clock, peer)
    };

    assert_eq!(reported(&harness), Some(LAN));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"fast"), LAN);

    harness.fail_link("machine2", LAN);
    harness.advance_trickle(harness.clock + Duration::from_secs(130));
    assert_eq!(reported(&harness), Some(LORA));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"slow"), LORA);
}

/// The other half of wf-k7rq: when the fast link goes quiet, traffic moves to
/// the slow link that still works, and moves back when the fast one returns.
#[test]
fn a_quiet_fast_link_gives_way_to_lora_on_an_open_mesh() {
    setup();
    let mut harness = slow_and_fast_pair();
    harness.advance_trickle(Duration::from_secs(120));
    hear_strong_lora(&mut harness);
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"fast"), LAN);

    harness.fail_link("machine2", LAN);
    // Three of the default 32 s `i_max`, and one more round to notice.
    harness.advance_trickle(harness.clock + Duration::from_secs(130));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"slow"), LORA);

    harness.restore_link("machine2", LAN);
    harness.advance_trickle(harness.clock + Duration::from_secs(40));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"again"), LAN);
}

/// Run both machines' OGM and keep-alive schedules in half-second steps until
/// `to`, or until `stop` says so.
fn advance_with_keepalives(
    harness: &mut TestHarness,
    to: Duration,
    mut stop: impl FnMut(&TestHarness) -> bool,
) {
    while harness.clock < to && !stop(harness) {
        let now = harness.clock + Duration::from_millis(500);
        harness.poll_due(now);
        for machine in harness.machines.values_mut() {
            machine.poll_due_keepalive(now);
        }
        harness.settle();
    }
}

/// The interface `machine1` would send to `machine2` on now.
fn egress_to_peer(harness: &TestHarness) -> usize {
    let peer = harness.get_machine("machine2").ident;
    match harness
        .get_machine("machine1")
        .router()
        .resolve_route(harness.clock, peer)
    {
        (_, Some(EgressInterface::Interface(idx))) => idx,
        other => panic!("expected an interface to machine2, got {other:?}"),
    }
}

/// `slow_and_fast_pair`, settled, sending keep-alives every 5 s on the fast
/// link only.
fn slow_and_fast_pair_with_keepalives() -> TestHarness {
    let mut harness = slow_and_fast_pair();
    for machine in harness.machines.values_mut() {
        machine.router_mut().configure_interface_keepalive(
            LAN,
            Some(Duration::from_secs(5)),
            Duration::ZERO,
        );
    }
    advance_with_keepalives(&mut harness, Duration::from_secs(120), |_| false);
    hear_strong_lora(&mut harness);
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"fast"), LAN);
    harness
}

/// wf-d2rx: with keep-alives on a link, its silence moves traffic within six
/// of their intervals rather than three of the 32 s `i_max`.
#[test]
fn missed_keepalives_move_traffic_off_a_dead_link() {
    setup();
    let mut harness = slow_and_fast_pair_with_keepalives();

    harness.fail_link("machine2", LAN);
    let deadline = harness.clock + Duration::from_secs(31);
    advance_with_keepalives(&mut harness, deadline, |h| egress_to_peer(h) == LORA);
    assert_eq!(
        egress_of_a_delivered_unicast(&mut harness, b"slow"),
        LORA,
        "still sending on the dead link 31 s later"
    );

    harness.restore_link("machine2", LAN);
    let deadline = harness.clock + Duration::from_secs(40);
    advance_with_keepalives(&mut harness, deadline, |_| false);
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"again"), LAN);
}

/// The shorter wait must not cost a working link its traffic.
#[test]
fn keepalives_never_move_traffic_off_a_working_link() {
    setup();
    let mut harness = slow_and_fast_pair_with_keepalives();
    let end = harness.clock + Duration::from_secs(600);
    advance_with_keepalives(&mut harness, end, |h| {
        assert_eq!(
            egress_to_peer(h),
            LAN,
            "left a working link at {:?}",
            h.clock
        );
        false
    });
}

/// The same two outcomes on an authenticated mesh, where the interface comes
/// from the next-hop proof: the challenge goes out on the fast link first, and
/// a renewal answered only over LoRa moves the traffic there.
#[test]
fn an_authenticated_mesh_uses_the_fast_link_and_falls_back_to_lora() {
    setup();
    let mut harness = slow_and_fast_pair();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
    enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
    harness.advance_trickle(Duration::from_secs(120));
    hear_strong_lora(&mut harness);
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"fast"), LAN);

    harness.fail_link("machine2", LAN);
    harness.advance_trickle(harness.clock + Duration::from_secs(130));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"slow"), LORA);

    harness.restore_link("machine2", LAN);
    harness.advance_trickle(harness.clock + Duration::from_secs(80));
    assert_eq!(egress_of_a_delivered_unicast(&mut harness, b"again"), LAN);
}

/// A neighbour reached over two links, with another way round it, loses the
/// fast one while data flows. Its next answer comes over the slow link and
/// reports the loss, so it may be refused (design 36 §4.4), but the traffic
/// must leave the dead link at once and not when the old proof lapses.
#[test]
fn a_failed_delivery_check_still_moves_traffic_off_a_dead_link() {
    setup();
    // The link dies at eight moments spread over a proof interval.
    for phase in 0..8 {
        let mut config = TestConfig::default();
        for sw in ["lora", "lan", "a", "b"] {
            config.switches.push(TestSwitchConfig::shared(sw));
        }
        for (name, links) in [
            ("machine1", vec!["lora", "lan", "a"]),
            ("machine2", vec!["lora", "lan", "b"]),
            ("machine3", vec!["a", "b"]),
        ] {
            config.machines.push(TestMachineConfig {
                name: name.into(),
                wayfinder: Config {
                    links: links.into_iter().map(LinkConfig::test).collect(),
                    ..Default::default()
                },
            });
        }
        let mut harness = config.validate().unwrap();
        let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
        for (i, name) in ["machine1", "machine2", "machine3"].iter().enumerate() {
            let machine = harness.get_machine_mut(name);
            enable_auth(machine, &authority, i);
            if i < 2 {
                machine.router_mut().set_link_speed(LORA, LinkSpeed::Slow);
                machine.router_mut().set_link_speed(LAN, LinkSpeed::Fast);
            }
        }
        advance_with_keepalives(&mut harness, Duration::from_secs(200 + 4 * phase), |_| {
            false
        });
        let peer = harness.get_machine("machine2").ident;
        assert_eq!(egress_to_peer(&harness), LAN);

        harness.fail_link("machine2", LAN);
        let sent = 240;
        for _ in 0..sent {
            let next = harness.clock + Duration::from_millis(500);
            advance_with_keepalives(&mut harness, next, |_| false);
            harness
                .get_machine_mut("machine1")
                .send_local(peer, b"data");
            harness.settle();
        }
        let lost = sent - harness.get_machine("machine2").local_deliveries().len();
        // One proof interval, `i_max` = 32 s, at two frames a second.
        assert!(lost <= 70, "phase {phase}: {lost} frames lost");
    }
}

/// Design 66 (wf-z3r0): on a four by ten grid whose links lose three frames in
/// ten, long paths read 0. The links then come clean, and no route may still
/// point in a circle: unless the shorter of two paths at 0 wins, some do for
/// more than a minute.
#[test]
fn a_mesh_longer_than_the_tq_scale_does_not_loop() {
    setup();
    const ROWS: usize = 4;
    const COLUMNS: usize = 10;
    let name = |row: usize, col: usize| format!("r{row}c{col}");
    let names: Vec<String> = (0..COLUMNS)
        .flat_map(|col| (0..ROWS).map(move |row| name(row, col)))
        .collect();
    let mut cables = Vec::new();
    for col in 0..COLUMNS {
        for row in 0..ROWS {
            if row + 1 < ROWS {
                cables.push((name(row, col), name(row + 1, col)));
            }
            if col + 1 < COLUMNS {
                cables.push((name(row, col), name(row, col + 1)));
            }
        }
    }
    let mut config = TestConfig::default();
    for (a, b) in &cables {
        let switch = TestSwitchConfig::shared(format!("{a}-{b}"));
        config.switches.push(switch);
    }
    let mut ports = Vec::new();
    for machine in &names {
        let links: Vec<LinkConfig> = cables
            .iter()
            .filter(|(a, b)| a == machine || b == machine)
            .map(|(a, b)| LinkConfig::test(format!("{a}-{b}")))
            .collect();
        ports.extend((0..links.len()).map(|iface| (machine, iface)));
        config.machines.push(TestMachineConfig {
            name: machine.clone(),
            wayfinder: Config {
                links,
                ..Default::default()
            },
        });
    }
    let mut harness = config.validate().unwrap();
    let set_loss = |harness: &mut TestHarness, loss: f64| {
        for (machine, iface) in &ports {
            harness.set_link_loss(machine, *iface, loss, 0.0);
        }
    };
    set_loss(&mut harness, 0.3);
    harness.advance_trickle(Duration::from_secs(150));
    set_loss(&mut harness, 0.0);
    harness.advance_trickle(Duration::from_secs(180));

    let from = harness.get_machine(&name(0, 0)).ident;
    let far = harness.get_machine(&name(ROWS - 1, COLUMNS - 1)).ident;
    let at_zero = harness
        .machines
        .values()
        .flat_map(|m| m.router().originator_table())
        .filter(|r| r.best_next_hop.is_some() && r.max_tq == 0)
        .count();
    assert!(at_zero > 100, "only {at_zero} routes at 0: too few to test");
    assert_forwarding_graph_loop_free(&harness);
    harness.advance_trickle(Duration::from_secs(210));
    assert_forwarding_graph_loop_free(&harness);

    harness
        .get_machine_mut(&name(0, 0))
        .send_local(far, b"end to end");
    harness.settle();
    assert_eq!(
        harness
            .get_machine(&name(ROWS - 1, COLUMNS - 1))
            .local_deliveries(),
        vec![host_frame(far, from, b"end to end")]
    );
}

/// A node enrolled while its mesh is quiet is routed to within a few seconds,
/// not after up to `i_max` (32 s here).
///
/// Before that it was silent, so nobody knows it, and its own schedule may have
/// backed off for hours. Enrolled at several instants, because how long the old
/// schedule had left is a matter of chance.
///
/// It takes 3 s: a neighbour's first answer only starts its delivery count, so a
/// route needs two (design 36 §4.4).
#[test]
fn a_node_enrolled_on_a_quiet_mesh_is_routed_to_promptly() {
    setup();
    let authority = wayfinder_auth::Authority::from_seed(&[1; 32], 0xABCD);
    let waits: Vec<Duration> = (0..10)
        .map(|n| {
            let mut harness = simple_pair();
            enable_auth(harness.get_machine_mut("machine1"), &authority, 0);
            harness
                .get_machine_mut("machine2")
                .router_mut()
                .set_require_auth(true);
            harness.advance_trickle(Duration::from_secs(600 + 7 * n));

            let enrolled = harness.clock;
            enable_auth(harness.get_machine_mut("machine2"), &authority, 1);
            let routed = |m: &TestRouter| {
                m.router()
                    .originator_table()
                    .any(|r| r.best_next_hop.is_some())
            };
            while !harness.machines.values().all(routed) {
                assert!(harness.clock < enrolled + Duration::from_secs(100));
                harness.trickle_step();
            }
            harness.clock - enrolled
        })
        .collect();
    assert!(
        waits.iter().all(|w| *w < Duration::from_secs(5)),
        "time from enrolment to routes both ways: {waits:?}"
    );
}

/// Turning `tx_ogm` on at run time announces this node on that link within a
/// few seconds, for the same reason: the schedule backs off while the flag is
/// off.
#[test]
fn a_link_allowed_to_send_ogms_announces_promptly() {
    setup();
    let waits: Vec<Duration> = (0..10)
        .map(|n| {
            let mut harness = simple_pair();
            let set_tx_ogm = |harness: &mut TestHarness, tx_ogm| {
                let now = harness.clock;
                let features = LinkFeatures {
                    tx_ogm,
                    ..Default::default()
                };
                let router = harness.get_machine_mut("machine2").router_mut();
                assert!(router.apply_runtime_link_features(0, features, now));
            };
            set_tx_ogm(&mut harness, false);
            harness.advance_trickle(Duration::from_secs(600 + 7 * n));

            let allowed = harness.clock;
            set_tx_ogm(&mut harness, true);
            while harness.get_machine("machine1").router().originator_count() == 0 {
                assert!(harness.clock < allowed + Duration::from_secs(100));
                harness.trickle_step();
            }
            harness.clock - allowed
        })
        .collect();
    assert!(
        waits.iter().all(|w| *w < Duration::from_secs(5)),
        "time from allowing OGMs to being known: {waits:?}"
    );
}

/// Turning `require_auth` off at run time unlocks a node that holds no
/// certificate, which is as new to its neighbours as an enrolled one.
#[test]
fn a_node_unlocked_by_policy_is_routed_to_promptly() {
    setup();
    let waits: Vec<Duration> = (0..10)
        .map(|n| {
            let mut harness = simple_pair();
            harness
                .get_machine_mut("machine2")
                .router_mut()
                .set_require_auth(true);
            harness.advance_trickle(Duration::from_secs(600 + 7 * n));
            assert_eq!(
                harness.get_machine("machine1").router().originator_count(),
                0
            );

            let unlocked = harness.clock;
            harness
                .get_machine_mut("machine2")
                .router_mut()
                .apply_runtime_require_auth(false);
            let routed = |m: &TestRouter| {
                m.router()
                    .originator_table()
                    .any(|r| r.best_next_hop.is_some())
            };
            while !harness.machines.values().all(routed) {
                assert!(harness.clock < unlocked + Duration::from_secs(100));
                harness.trickle_step();
            }
            harness.clock - unlocked
        })
        .collect();
    assert!(
        waits.iter().all(|w| *w < Duration::from_secs(5)),
        "time from unlocking to routes both ways: {waits:?}"
    );
}

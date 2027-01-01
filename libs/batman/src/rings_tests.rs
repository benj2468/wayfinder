//! Design 73 §10's `rings` harness on the built engine (wf-tjx8): real engines
//! pass three numbers on in a random order, and it counts the runs in which a
//! ring of next hops closed.
//!
//! An old relay is emulated by setting status 1 on every copy it hears and
//! sends, which is all an old relay does to the status (§10.1).
//!
//! `cargo nextest run -p batman rings --run-ignored only --no-capture`, with
//! `SEEDS` (default 100,000), `FROM` and `CASE` (default `0,1,2,3`; bit 0 old
//! relays, bit 1 loss, bit 2 long paths).

#![allow(
    clippy::needless_range_loop,
    reason = "a symmetric link matrix reads clearer by index"
)]

use core::time::Duration;

use interfaces::engine::MeshRoutingEngine;
use interfaces::frame::LinkFrame;
use interfaces::frame::LinkFrameDataMut;
use interfaces::frame::Mac;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::BatmanEngine;
use crate::wire::BATMAN_VERSION;
use crate::wire::BatmanOgmPacket;
use crate::wire::BatmanPacketType;
use crate::wire::ETH_P_BATMAN;
use crate::wire::ROUTE_UNSAID;
use crate::wire::TvlvType;
use crate::wire::stamp_route_via;

const DEST: u8 = 9;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

/// SplitMix64, so a seed names one run.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

fn offer(seqno: u32, tq: u8, ttl: u8, status: u8) -> Vec<u8> {
    let mut tail = [0u8; 32];
    let len = stamp_route_via(&[], &mut tail, mac(200), status).unwrap();
    let ogm = BatmanOgmPacket {
        packet_type: BatmanPacketType::Ogm.as_u8(),
        version: BATMAN_VERSION,
        ttl,
        flags: 0,
        seqno: seqno.to_be(),
        orig: mac(DEST),
        reserved: 0,
        tq,
        tvlv_len: (len as u16).to_be(),
    };
    [ogm.as_bytes(), &tail[..len]].concat()
}

/// Write status 1 into `advert`'s `RouteVia` record, as an old relay would.
fn say_nothing(advert: &mut [u8]) {
    let mut at = core::mem::size_of::<BatmanOgmPacket>();
    while let Some(&[kind, _, hi, lo]) = advert.get(at..at + 4) {
        if kind == TvlvType::RouteVia.as_u8() {
            advert[at + 1] = ROUTE_UNSAID;
        }
        at += 4 + usize::from(u16::from_be_bytes([hi, lo]));
    }
}

enum Event {
    /// `body` reaches node `to` from address `from`.
    Hear(usize, u8, Vec<u8>),
    /// Node sends the re-flood it holds.
    Send(usize, Vec<u8>),
    /// Node changes its mind about its next hop.
    Judge(usize),
}

/// Whether there was ever a ring of one number, a ring of any numbers, and a
/// ring left when a number had finished going round.
fn run(seed: u64, old_mesh: bool, lossy: bool, long: bool) -> [bool; 3] {
    let mut seen = [false; 3];
    let mut rng = Rng(seed);
    let n = 3 + rng.below(4) as usize;
    let mut ids: Vec<u8> = Vec::new();
    while ids.len() < n {
        let id = 10 + rng.below(110) as u8;
        if ids.iter().all(|i| i % 32 != id % 32) {
            ids.push(id);
        }
    }
    // Drawn as the trial drew its bitmask, so a seed gives the same mesh.
    let old: Vec<bool> = if old_mesh {
        ids.iter().map(|_| rng.chance(40)).collect()
    } else {
        vec![false; n]
    };
    let mut linked = vec![vec![false; n]; n];
    for a in 0..n {
        for b in 0..a {
            let on = rng.chance(65);
            linked[a][b] = on;
            linked[b][a] = on;
        }
    }
    let start = Duration::from_secs(100);
    let mut nodes: Vec<BatmanEngine<8>> = ids
        .iter()
        .map(|&i| {
            let mut e = BatmanEngine::new(mac(i));
            e.set_require_proof(true);
            for &j in ids.iter().chain(&[201, 202]) {
                e.note_proven(start, mac(j), 0);
            }
            e
        })
        .collect();
    let mut now = start;
    for seqno in 10..13u32 {
        now += Duration::from_secs(1);
        let mut pool = Vec::new();
        for i in 0..n {
            for via in [201, 202] {
                if rng.chance(if seqno == 10 { 60 } else { 45 }) {
                    let ttl = if long {
                        6 + rng.below(18)
                    } else {
                        28 + rng.below(20)
                    } as u8;
                    let tq = if rng.chance(75) {
                        0
                    } else {
                        rng.below(60) as u8
                    };
                    let status = if old_mesh && rng.chance(40) { 1 } else { 2 };
                    pool.push(Event::Hear(i, via, offer(seqno, tq, ttl, status)));
                }
            }
            for _ in 0..rng.below(3) {
                pool.push(Event::Judge(i));
            }
        }
        while !pool.is_empty() {
            now += Duration::from_millis(1);
            let at = rng.below(pool.len() as u64) as usize;
            match pool.swap_remove(at) {
                Event::Judge(i) => {
                    if let Some(hop) = nodes[i].next_hop(now, mac(DEST)) {
                        let refuse = rng.chance(75);
                        nodes[i].note_refused(now, hop, refuse);
                    }
                }
                Event::Hear(i, from, mut body) => {
                    if old[i] {
                        say_nothing(&mut body);
                    }
                    let mut bytes = Vec::new();
                    bytes.extend_from_slice(mac(0xff).as_bytes());
                    bytes.extend_from_slice(mac(from).as_bytes());
                    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
                    bytes.extend_from_slice(&body);
                    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
                    let mut buf = [0u8; 256];
                    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
                    nodes[i].handle_rx(now, frame, None, &mut reply, &mut ());
                    if reply.protocol == ETH_P_BATMAN {
                        let len = body.len();
                        pool.push(Event::Send(i, reply.payload[..len].to_vec()));
                    }
                }
                Event::Send(i, held) => {
                    let mut out = [0u8; 256];
                    if let Some(len) = nodes[i].refresh_reflood(now, &held, &mut out) {
                        if old[i] {
                            say_nothing(&mut out[..len]);
                        }
                        nodes[i].note_reflooded(now, &out[..len]);
                        for j in 0..n {
                            if linked[i][j] && !(lossy && rng.chance(20)) {
                                pool.push(Event::Hear(j, ids[i], out[..len].to_vec()));
                            }
                        }
                    }
                }
            }
            let settled = pool.is_empty();
            // The hop each node uses, and the number its offer is of.
            let hops: Vec<Option<(usize, u32)>> = nodes
                .iter()
                .map(|e| {
                    let hop = e.next_hop(now, mac(DEST))?;
                    let paths = &e.originator_table.get(&mac(DEST))?.paths;
                    let seqno = paths.iter().find(|p| p.neighbor_ident == hop)?.last_seqno;
                    Some((ids.iter().position(|&i| mac(i) == hop)?, seqno))
                })
                .collect();
            for first in 0..n {
                let (mut at, mut same) = (first, true);
                for _ in 0..n {
                    let Some((next, number)) = hops[at] else {
                        break;
                    };
                    same &= number == seqno;
                    at = next;
                    if at == first {
                        seen[0] |= same;
                        seen[1] = true;
                        seen[2] |= settled;
                        break;
                    }
                }
            }
        }
    }
    seen
}

#[test]
#[ignore = "a measurement, some minutes"]
fn rings() {
    let env = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
    let seeds: u64 = env("SEEDS", "100000").parse().unwrap();
    let from: u64 = env("FROM", "0").parse().unwrap();
    for case in env("CASE", "0,1,2,3").split(',') {
        let case: u8 = case.parse().unwrap();
        let (old, lossy, long) = (case & 1 != 0, case & 2 != 0, case & 4 != 0);
        let mut sum = [0u32; 3];
        for seed in from..from + seeds {
            for (total, s) in sum.iter_mut().zip(run(seed, old, lossy, long)) {
                *total += u32::from(s);
            }
        }
        println!("case {case} [one number, any, left at end] {sum:?} of {seeds}");
    }
}

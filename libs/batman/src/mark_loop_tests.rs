//! Trial (design 73): real engines pass one number on in a random order, and no
//! ring of next hops may close whose offers are all of that number.
//!
//! `cargo test -p batman mark_loop -- --ignored --nocapture`

use core::sync::atomic::Ordering::Relaxed;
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
use crate::wire::stamp_prev_sender;

const DEST: u8 = 9;

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0, 0, 0, n])
}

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

fn offer(seqno: u32, tq: u8, ttl: u8, version: u8) -> Vec<u8> {
    let mut tail = [0u8; 32];
    let len = stamp_prev_sender(&[], &mut tail, mac(200)).unwrap();
    tail[1] = version;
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

enum Event {
    /// `body` reaches node `to` from address `from`.
    Hear(usize, u8, Vec<u8>),
    /// Node sends the re-flood it holds.
    Send(usize, Vec<u8>),
    /// Node changes its mind about its next hop.
    Judge(usize),
}

/// Returns whether there was ever a ring of one number, a ring of any numbers,
/// and whether a ring was left when a number had finished going round.
fn run(seed: u64, old_mesh: bool, lossy: bool, long: bool) -> [bool; 3] {
    let mut seen = [false; 3];
    let trace = std::env::var("TRACE").is_ok();
    let mut rng = Rng(seed);
    let n = 3 + rng.below(4) as usize;
    let mut ids: Vec<u8> = Vec::new();
    while ids.len() < n {
        let id = 10 + rng.below(110) as u8;
        if ids.iter().all(|i| i % 32 != id % 32) {
            ids.push(id);
        }
    }
    let old: u32 = if old_mesh {
        ids.iter()
            .filter(|_| rng.chance(40))
            .map(|i| 1 << (i % 32))
            .sum()
    } else {
        0
    };
    crate::engine::OLD.store(old, Relaxed);
    let linked: Vec<Vec<bool>> = {
        let mut m = vec![vec![false; n]; n];
        for a in 0..n {
            for b in 0..a {
                let on = rng.chance(65);
                m[a][b] = on;
                m[b][a] = on;
            }
        }
        m
    };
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
                    let version = if old_mesh && rng.chance(40) { 1 } else { 2 };
                    pool.push(Event::Hear(i, via, offer(seqno, tq, ttl, version)));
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
                Event::Hear(i, from, body) => {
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
                        if trace && same && !seen[0] {
                            println!("ring {seqno}: ids {ids:?} old {old:b} {hops:?}");
                            for e in &nodes {
                                let r = e.originator_table.get(&mac(DEST));
                                println!("{:?} {r:?}", e.self_ident);
                            }
                        }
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
#[ignore = "a trial, some minutes"]
fn rings() {
    let seeds: u64 = std::env::var("SEEDS").map_or(100_000, |s| s.parse().unwrap());
    let list = |name: &str| -> Vec<u8> {
        let v = std::env::var(name).unwrap_or_else(|_| "0,5,21,53".into());
        v.split(',').map(|x| x.parse().unwrap()).collect()
    };
    for case in list("CASE") {
        let (old, lossy, long) = (case & 1 != 0, case & 2 != 0, case & 4 != 0);
        for variant in list("VARIANTS") {
            crate::engine::VARIANT.store(variant, Relaxed);
            let (mut sum, mut first) = ([0u32; 3], None);
            let from: u64 = std::env::var("FROM").map_or(0, |s| s.parse().unwrap());
            for seed in from..from + seeds {
                let seen = run(seed, old, lossy, long);
                for (total, s) in sum.iter_mut().zip(seen) {
                    *total += u32::from(s);
                }
                if seen[0] && first.is_none() {
                    first = Some(seed);
                }
            }
            println!(
                "old {old:5} lossy {lossy:5} long {long:5} v{variant:<2} [one number, any, left at end] {sum:?} of {seeds}; first {first:?}"
            );
        }
    }
}

/// Hand `e` a copy from `via`; returns the re-flood it leaves with, if any.
fn hear(e: &mut BatmanEngine<8>, now: Duration, via: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(mac(0xff).as_bytes());
    bytes.extend_from_slice(mac(via).as_bytes());
    bytes.extend_from_slice(&ETH_P_BATMAN.to_be_bytes());
    bytes.extend_from_slice(body);
    let (frame, _) = LinkFrame::ref_from_prefix(&bytes).unwrap();
    let mut buf = [0u8; 256];
    let mut reply = LinkFrameDataMut::from(&mut buf[..]);
    e.handle_rx(now, frame, None, &mut reply, &mut ());
    if reply.protocol != ETH_P_BATMAN {
        return None;
    }
    let held = reply.payload[..body.len()].to_vec();
    let mut out = [0u8; 256];
    let len = e.refresh_reflood(now, &held, &mut out)?;
    e.note_reflooded(now, &out[..len]);
    Some(out[..len].to_vec())
}

/// 100 and 50 refuse their hops on a path of 30 hops; 30 is an old relay that
/// follows 100 and so hides its mark from 50.
#[test]
#[ignore = "a trial, sets the global switches"]
fn an_old_relay_hides_a_mark_from_a_node_that_sent_one() {
    for variant in [0, 21, 53] {
        crate::engine::VARIANT.store(variant, Relaxed);
        crate::engine::OLD.store(1 << 30, Relaxed);
        let now = Duration::from_secs(100);
        let mut nodes = [100, 50, 30].map(|i| {
            let mut e = BatmanEngine::<8>::new(mac(i));
            e.set_require_proof(true);
            for j in [100, 50, 30, 201, 202] {
                e.note_proven(now, mac(j), 0);
            }
            e
        });
        let [a, b, old] = &mut nodes;
        for (e, hop, ttl) in [(&mut *a, 201, 21), (&mut *b, 202, 10)] {
            hear(e, now, hop, &offer(10, 0, ttl, 2));
            e.note_refused(now, mac(hop), true);
        }
        let now = now + Duration::from_secs(1);
        let from_a = hear(a, now, 201, &offer(11, 0, 21, 2)).unwrap();
        let from_b = hear(b, now, 202, &offer(11, 0, 10, 2)).unwrap();
        let from_old = hear(old, now, 100, &from_a).unwrap();
        hear(b, now, 30, &from_old);
        hear(a, now, 50, &from_b);
        println!(
            "v{variant}: 100 -> {:?}, 50 -> {:?}, 30 -> {:?}",
            a.next_hop(now, mac(DEST)),
            b.next_hop(now, mac(DEST)),
            old.next_hop(now, mac(DEST))
        );
    }
}

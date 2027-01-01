# 79 — Reach machines bridged behind a node

**Status:** Proposed. Merging accepts §9. Design 78 adds encryption on top of this design, and
changes none of it.

**Scope:** `CentralRouter` (`libs/wayfinder`): one bounded table of machines, the address a host
unicast goes to, and a flood for an unknown unicast. One BATMAN packet type (`UnicastFrom`, §3.4).
One node setting, `bridge`, in `wayfinder-tap`. **Not touched:** OGMs, the engine's route choice,
relays' handling of existing packet types, encryption.

---

## 1. Motivation

A machine on a LAN bridged to a node's TAP (the Orin's Ethernet port, a VM on a laptop) can send into
the mesh, but nothing sent to it arrives. For a MAC with no originator, `resolve_next_hop`
(`libs/wayfinder/src/lib.rs:3854`) returns the MAC itself, so the BATMAN unicast names the machine.
The bridge node is not that MAC, so `handle_unicast` (`libs/batman/src/engine.rs`) relays it, finds
no route and drops it. Design 65 §2 says the same.

**Run, not only read.** In `wayfinder-test`'s hub-and-two-spokes (spoke A, a hub, spoke B), spoke A
sent one host frame to a MAC `02:bb:00:00:00:42` and one to spoke B. Spoke B delivered only its own,
and the hub delivered neither. The machine's frame is lost on a plain mesh today, before any
encryption.

## 2. Goals and non-goals

**Goals**

- A machine behind a node talks to any node, and to machines behind another node, on a plain mesh.
- No announcement message and no airtime while idle: the table is learned from traffic.
- A relay learns nothing from a unicast it forwards. Every node does deliver every broadcast to its
  own host (`handle_local`'s `Bcast` path), so **every node learns every machine that broadcasts**,
  and §3.2 is sized for that. No OGM carries the table, and no node announces it.
- The state is in `CentralRouter`, so a board could front hosts later.

**Non-goals**

- Encryption, and which sources an encrypted mesh believes. That is design 78.
- Two bridge nodes on one LAN. Broadcasts loop, as they would today.
- Bridging behind a board today. Boards get a table of 2 (§3.2), but they relay `UnicastFrom`.

## 3. Design

### 3.1 The table

One bounded `heapless` map in `CentralRouter`:

```
machine MAC -> (originator MAC, last seen)
```

An originator equal to this node's own MAC marks a **local** machine: one whose frames came in from
this node's own host.

- **One entry point**, `learn(now, machine, originator)`. Every feeder calls it, and it applies
  every rule below, so no feeder can skip one.
- **Never learned:** a group MAC (I/G bit set, which includes broadcast), the zero MAC, this node's
  own MAC, and any MAC in the originator table. A MAC that later appears as an originator is dropped
  from the table.
- **A mesh feeder must name a known originator:** `learn(S, O)` from a mesh frame is refused, and
  counted, unless O is in the originator table. Otherwise one forged broadcast per invented O would
  get past the per-originator cap below, and an outsider with 32 of them would evict every remote
  entry. The frame itself is still delivered, as today: only the learning is refused, so no broadcast
  that is delivered today stops being delivered. §3.4 could not route to such an O anyway.
- **Ageing:** an entry is gone 300 s after its last `learn`, as in a switch.
- **Moves:** a `learn` with another originator replaces a remote entry. It does not replace a local
  one that is still fresh, so a frame from the mesh cannot take a machine from the node it is behind.
- **Per-originator cap:** at most 32 entries for one originator, this node included, so one node
  with many sources cannot fill the table. At one originator's cap, that originator's oldest entry is
  evicted. With the table full, the oldest remote entry is evicted, as a switch does. Each eviction
  is counted. So a local entry is evicted only by another local one, and local machines can push out
  at most 32 remote entries. Design 78 §3.2 keeps this order on an encrypted mesh.

### 3.2 Size

Every node holds every machine that broadcasts (§2), so the table is sized for the mesh's machines,
not one node's: 32 bridge nodes at their cap of 32 fill 1,024.

The container is a `heapless::FnvIndexMap<Mac, Machine, MAX_MACHINES>`, like the router's other
tables (`libs/batman/src/lib.rs:1094`). An entry is 6 + 6 + 4 bytes (`last seen` in seconds), and a
capacity of 1,024 is about 24 kB with the map's index (estimated). `MAX_MACHINES` is a new capacity
parameter of `CentralRouter`, and **`RouterOps` gains a fourteenth erased capacity** for it.

heapless's `IndexMap` asserts `N > 1` and a power of two at compile time, so **a board profile uses
2**, not 0. Its `learn` runs unchanged, with no special case: a board that ever delivered host
frames would hold 2 machines and flood to the rest. That costs a board about 60 bytes of RAM
(estimated). The host profile uses 1,024. An `Option` or zero-sized form, as `delivery.rs` has for
its `Vec`-backed ledgers, would save those 60 bytes at the cost of a second code path; it is not
worth it.

### 3.3 The feeders

`learn` is fed from two places in the router, and from design 78's encryptor.

| frame | the router calls |
|---|---|
| a host frame through `handle_local`, Ethernet `src` S not this node | `learn(S, self)` |
| a delivered broadcast, `orig` O ∈ originator table, inner Ethernet `src` S ≠ O | `learn(S, O)` |
| a delivered `UnicastFrom`, `UnicastTracked` or `UnicastTrackedOpen`, `orig` O ∈ originator table, inner `src` S ≠ O | `learn(S, O)` |

A plain `Unicast` does not name its sender, so it teaches nothing. That is why `UnicastFrom` exists
(§3.4). `handle_local`'s payload is already the host's whole Ethernet frame
(`libs/wayfinder-driver/src/driver.rs:2633`), so the router reads `dst` and `src` from its first
12 bytes, and the BATMAN payload carries the whole frame on the mesh, as today.

On a plain mesh any frame may teach, as on a switch. A member or an outsider on the air can forge a
source and so draw a machine's traffic to another node, as ARP spoofing does on a LAN. A plain mesh
already lets either read and rewrite every frame, so this adds no exposure it lacks. Design 78
restricts the feeders on an encrypted mesh.

### 3.4 Sending

`handle_local` to a unicast `dst` first picks the **mesh destination** D:

- `dst` is an originator: D = `dst`, as today.
- `dst` has a remote entry with originator A: **D = A**.
- `dst` has a local entry: dropped and counted. The host's bridge should have delivered it.
- Otherwise: an unknown unicast, below.

D then replaces `dst` **everywhere `handle_local` uses it** (`libs/wayfinder/src/lib.rs:3914-3964`):
`note_used`, `resolve_next_hop`, `pack_tracked_data`, `count_untracked` and the BATMAN header's
`dest`. So the route, the design 46 ledgers and the header all key on a node, and the rest of the
path is the one a frame to A takes today. Only the Ethernet frame in the payload still names the
machine.

**An unknown unicast is flooded** as a BATMAN broadcast carrying the frame, as a switch floods one.
Every node delivers it to its host. A host that is not `dst` discards it, and a bridge node's bridge
sends it onto its LAN. This replaces `resolve_next_hop`'s `Some(dest)` fallback **for a `dest` that
is not an originator only**: that fallback, whose doc comment (`lib.rs:3854-3862`) defends addressing
a non-mesh peer directly, is removed with its comment. The `None` for an originator with no proven
route (`RouteUnproven`) stays as it is. `handle_local` is the fallback's only caller, so nothing else
relies on "no route means one hop away".

**The flood is rate limited,** because each one costs every node a transmission, which on LoRa is
0.1 to 0.3 s of airtime per hop at SF7, by the frame's length. One token bucket for each node: 8 frames of burst, 2 a
second after that. An unknown unicast over the limit is dropped and counted. It heals itself:
ARP and IPv6 neighbour discovery start with a broadcast, whose answer teaches the table (§3.3), so
an ongoing flow floods only its first frame or two.

**The LoRa cost is accepted, not scaled by link speed.** At the sustained 2 a second, a LoRa hop
spends up to 60% of its airtime on floods. That happens only while a host keeps sending to a MAC
that never answers. A host's broadcasts (ARP, mDNS) are flooded today with no limit at all, so the
limit leaves an unknown unicast strictly cheaper than a broadcast is now. Scaling by link speed, as
`reflood.rs` does for its waits, would need a flood's cost per link, and the flood goes out every
interface at once. If a LoRa mesh with bridges shows the cost, the rate becomes a setting.

**A bridge node names itself in a machine's frames.** With `bridge: true` in `wayfinder-tap`'s
config (`CentralRouter::set_bridge`), a host frame whose Ethernet `src` is not this node goes out as
`UnicastFrom` instead of `Unicast` **on the untracked path**. On a link that tracks data the frame
stays `UnicastTracked`, which already names its sender and teaches (§3.3). Without
it, the receiver would learn the machine only from its broadcasts, the entry would age out during a
long unicast flow (Linux refreshes ARP by unicast), and every later frame would flood. A node without
`bridge` sends `Unicast` as today, so nothing changes for a mesh that bridges nothing.

**`UnicastFrom` on the wire:** `BatmanUnicastPacket`'s 9 bytes (`packet_type`, `version`, `ttl`,
`dest`) and then `orig`, the sender's originator, 6 bytes, then the payload. batman-adv's
`BATADV_UNICAST_4ADDR` carries the same fact with a subtype byte and a reserved byte, over a unicast
header that is not ours. Our `Unicast` already differs from batman-adv's, so matching its layout buys
nothing. The dissector shows `UnicastFrom` as our form of `UNICAST_4ADDR`.

It is a new packet type, so it has to pass every gate `Unicast` does, as `Unicast`:
`gate_tx(…, Some(BatmanPacketType::UnicastFrom), …)` beside `lib.rs:3934`'s, the link rx and tx data
gates, the auth tagging in `plan_dispatch` (`libs/wayfinder-driver-core/src/lib.rs:1742`), and
`TrafficClass::of`, which reads the Ethernet frame 15 bytes in rather than 9. Its header parser gets
a `libs/batman/fuzz` target.

A relay that predates it drops it (wf-v7rn). **The boards are the LoRa relays, so they need the relay
arm too**, and get it by being rebuilt on this `libs/batman` (§10). Turning `bridge` on is the
operator's statement that the mesh's relays run this design. Only frames **from** a machine use it,
and those reach only nodes' own MACs today. The alternative is §8's.

### 3.5 Delivery

A unicast addressed to this node is delivered to the host whatever its inner `dst`, as today: the
router does not read the inner `dst` on delivery. A bridge node's bridge passes a frame for a machine
on to its LAN. This needs no change, and §6's first test checks it.

### 3.6 MTU

A machine believes its LAN's 1500, and a bridge drops a frame too long for the port it leaves by,
with no ICMP. The bridge node's TAP is 6 bytes shorter with `bridge` on. The operator lowers the
machine's MTU (DHCP option 26) or has the bridge node clamp TCP's MSS. wf-r5on should clamp, which
covers TCP only.

## 4. Observability

Over the management API and the TUI's Metrics tab (`add-metric`):

- the table's occupancy against `MAX_MACHINES` (`TableOccupancy`), and the local entries' count;
- each entry: machine, originator, age;
- the rate of unknown-unicast floods, and of those dropped by the limit (`RateEstimator`);
- evictions, and frames to a local entry that were dropped.

An app behind a node can tell from these whether its peers are known or are being flooded to.

## 5. What it costs

| | bytes | airtime |
|---|---|---|
| a frame to a known machine | 0 more than to a node | 0 more |
| a frame from a machine, `bridge` on | 6 | under 0.01 s a hop at SF7 |
| an unknown unicast | a broadcast instead of a unicast | one transmission for each node, at most 2 a second |
| idle, or announcing a machine | 0 | 0 |

## 6. Tests (red first)

In `wayfinder-test`, on a `Switch`, with no hardware:

- hub and two spokes: a frame from A to machine M behind B arrives at B's host, through the hub,
  after M has sent one broadcast, as a BATMAN unicast whose `dest` is B. Today it does not (§1's
  run);
- the same with M quiet for 299 s reaches B as a unicast; at 301 s it floods and still arrives;
- a machine behind B to a machine behind C, across a relay, both ways;
- with `bridge` on, a machine's frame is a `UnicastFrom`, and a 10-minute unicast-only flow never
  floods after its first frame;
- the hub learns M from M's broadcast, and learns nothing from a unicast it forwards: after M's
  entry ages out at the hub, a 10-minute `UnicastFrom` flow from M to A through the hub leaves the
  hub's table without M;
- a broadcast whose originator is not in the originator table teaches nothing, is counted, and is
  still delivered; 32 such invented originators evict no entry;
- on a link that tracks data, a machine's frame goes as `UnicastTracked` and teaches the receiver;
- `UnicastFrom` passes the rx and tx data gates and is auth-tagged like `Unicast`, and its
  `TrafficClass` is its Ethernet frame's;
- each never-learned MAC of §3.1; a MAC that becomes an originator leaves the table;
- a mesh frame does not displace a fresh local entry; it does displace a remote one;
- the per-originator cap evicts that originator's oldest entry; the full table evicts the oldest
  remote entry, never a local one; 33 local machines evict one local entry and no remote one;
- the flood limit: a burst of 20 unknown unicasts sends 8, and counts 12;
- a board profile (`MAX_MACHINES` 2) holds at most 2 machines, floods to the rest, and relays a
  `UnicastFrom`.

And a NixOS test: a namespace behind a bridge on one `wayfinder-tap` node pings a namespace behind
another, across a third.

## 7. Correctness

- **No loops from the flood.** It is a BATMAN broadcast, with the broadcast seqno's duplicate
  check, like an ARP today.
- **No misdelivery beyond a switch's.** A wrong entry sends a frame to the wrong node, whose host
  discards it, or whose bridge puts it on a LAN that M is not on. Within 300 s the entry ages, or
  M's next frame moves it.
- **A node appearing** takes its MAC back from the table, so a node is always reached as an
  originator.

## 8. Rejected

- **Relays learn machines from what they forward,** and announce them, as batman-adv's translation
  table. Every OGM would carry a table. Here a node learns only from frames delivered to its own host:
  broadcasts, which every node delivers, and unicasts addressed to it.
- **An announcement, or a query "who has M?".** Both cost airtime, the first even when idle. A
  broadcast the machine already sends says the same.
- **Drop an unknown unicast** (design 78 once had this under `strict`). A host whose first frame to
  M is unicast, such as a reply to M's ARP before any frame from M reached the table, never reaches
  it.
- **`UnicastTrackedOpen` instead of a new type,** since every relay parses it. It is 14 bytes more,
  not 6, and it asks the destination to track the flow and send design 46's reports. Recommended
  against (§9, decision 4).

## 9. Decisions

1. **Address a machine's packets to the node it is behind,** from a table learned from traffic.
2. **The table is in `CentralRouter`,** a `FnvIndexMap` with `MAX_MACHINES` 1,024 on the host and 2
   on boards, 300 s ageing, 32 entries for each originator, oldest remote entry evicted, and mesh
   feeders only for a known originator.
3. **An unknown unicast is flooded,** at most 8 in a burst and 2 a second for each node, in place of
   `resolve_next_hop`'s fallback for a non-originator. Its LoRa cost is accepted (§3.4).
4. **A bridge node sends a machine's frames as `UnicastFrom`** (6 bytes, our own layout), only with
   `bridge: true` and on the untracked path.
   The alternative is `UnicastTrackedOpen`, with no new type, at 14 bytes and a delivery report.
5. **On a plain mesh, any frame may teach the table.** Design 78 narrows it when encryption is on.

## 10. Files

- `libs/wayfinder/src/lib.rs`: `resolve_next_hop`, `handle_local`, `finish_local_delivery`, the
  `gate_tx` call, and a new `machines.rs` for the table and its tests; `router_ops.rs` and
  `config.rs` for the fourteenth capacity; `class.rs` for `TrafficClass`.
- `libs/wayfinder-driver-core`: `plan_dispatch`'s auth tagging for the new type.
- `libs/batman/src/wire.rs`: `BatmanPacketType::UnicastFrom` and its header; the relay path beside
  `Unicast`'s in `engine.rs`; a `libs/batman/fuzz` target for the header.
- **Every board build** (`bins/wayfinder-nrf52840`, `-nrf52840-dongle`, `-stm32f411`, `-wl55jc`,
  `-esp32`, `-esp32s3`, `-esp32c6`): `MAX_MACHINES` 2 in their profiles, and the relay arm by
  rebuilding `libs/batman`. CI's `build-embedded`, `build-xtensa` and `build-stack-budget` check them.
- `bins/wayfinder-tap`: the `bridge` setting.
- `libs/wayfinder-protos`, `libs/wayfinder-server`, `bins/wayfinder-tui`: §4.
- `libs/wayfinder-shark`: the new type.

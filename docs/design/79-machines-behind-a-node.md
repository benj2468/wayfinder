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
- Only the nodes that receive a machine's frames hold its entry. A relay learns nothing from what it
  forwards.
- The state is in `CentralRouter`, so a board could front hosts later.

**Non-goals**

- Encryption, and which sources an encrypted mesh believes. That is design 78.
- Two bridge nodes on one LAN. Broadcasts loop, as they would today.
- Bridging behind a board today. Boards get a capacity of 0 (§3.2).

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
- **Ageing:** an entry is gone 300 s after its last `learn`, as in a switch.
- **Moves:** a `learn` with another originator replaces a remote entry. It does not replace a local
  one that is still fresh, so a frame from the mesh cannot take a machine from the node it is behind.
- **Per-originator cap:** at most 32 entries for one originator, so one node with many sources
  cannot fill the table. At the cap, or with the table full, the oldest remote entry is evicted, as a
  switch does, and the eviction is counted. A local entry is evicted only by another local one.

### 3.2 Size

An entry is 6 + 6 + 4 bytes (`last seen` in seconds). A capacity of 1,024 is about 24 kB with the
map's index (estimated). It is a new capacity parameter of `CentralRouter`, `MAX_MACHINES`: 1,024 on
the host profile, **0 on every board profile**. With 0, `learn` does nothing, and the router
behaves as in §3.3 with an always-empty table. `RouterOps` erases it like the other capacities.

### 3.3 The feeders

`learn` is fed from two places in the router, and from design 78's encryptor.

| frame | the router calls |
|---|---|
| a host frame through `handle_local`, Ethernet `src` S not this node | `learn(S, self)` |
| a delivered broadcast, `orig` O, inner Ethernet `src` S ≠ O | `learn(S, O)` |
| a delivered `UnicastFrom`, `UnicastTracked` or `UnicastTrackedOpen`, `orig` O, inner `src` S ≠ O | `learn(S, O)` |

A plain `Unicast` does not name its sender, so it teaches nothing. That is why `UnicastFrom` exists
(§3.4). `handle_local`'s payload is already the host's whole Ethernet frame
(`libs/wayfinder-driver/src/driver.rs:2633`), so the router reads `dst` and `src` from its first
12 bytes, and the BATMAN payload carries the whole frame on the mesh, as today.

On a plain mesh any frame may teach, as on a switch. A member or an outsider on the air can forge a
source and so draw a machine's traffic to another node, as ARP spoofing does on a LAN. A plain mesh
already lets either read and rewrite every frame, so this adds no exposure it lacks. Design 78
restricts the feeders on an encrypted mesh.

### 3.4 Sending

`handle_local` to a unicast `dst`:

1. `dst` is an originator: as today.
2. `dst` has a remote entry with originator A: a BATMAN unicast **to A**, routed as to any node.
3. `dst` has a local entry: dropped and counted. The host's bridge should have delivered it.
4. Otherwise, an **unknown unicast: flooded** as a BATMAN broadcast carrying the frame, as a switch
   floods one. Every node delivers it to its host. A host that is not `dst` discards it, and a
   bridge node's bridge sends it onto its LAN.

**The flood is rate limited,** because each one costs every node a transmission, which on LoRa is
0.1 to 0.3 s of airtime per hop at SF7, by the frame's length. One token bucket for each node: 8 frames of burst, 2 a
second after that. An unknown unicast over the limit is dropped and counted. It heals itself:
ARP and IPv6 neighbour discovery start with a broadcast, whose answer teaches the table (§3.3), so
an ongoing flow floods only its first frame or two.

**A bridge node names itself in a machine's frames.** With `bridge: true` in `wayfinder-tap`'s
config (`CentralRouter::set_bridge`), a host frame whose Ethernet `src` is not this node goes out as
`UnicastFrom` instead of `Unicast`: the same header plus the sender's originator, 6 bytes. Without
it, the receiver would learn the machine only from its broadcasts, the entry would age out during a
long unicast flow (Linux refreshes ARP by unicast), and every later frame would flood. A node without
`bridge` sends `Unicast` as today, so nothing changes for a mesh that bridges nothing.

`UnicastFrom` is a new packet type. A relay that predates it drops it (wf-v7rn). Turning `bridge`
on is the operator's statement that the mesh's relays run this design. Only frames **from** a
machine use it, and those reach only nodes' own MACs today. The alternative is §8's.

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
  after M has sent one broadcast. Today it does not (§1's run);
- the same with M quiet for 299 s reaches B as a unicast; at 301 s it floods and still arrives;
- a machine behind B to a machine behind C, across a relay, both ways;
- with `bridge` on, a machine's frame is a `UnicastFrom`, and a 10-minute unicast-only flow never
  floods after its first frame;
- the relay's table stays empty: it forwards, and learns nothing;
- each never-learned MAC of §3.1; a MAC that becomes an originator leaves the table;
- a mesh frame does not displace a fresh local entry; it does displace a remote one;
- the per-originator cap and the full table evict the oldest remote entry, never a local one;
- the flood limit: a burst of 20 unknown unicasts sends 8, and counts 12;
- a board profile (`MAX_MACHINES` 0) learns nothing and still floods an unknown unicast.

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

- **Relays learn machines,** as batman-adv's translation table. Every node and board would hold every
  machine, and every OGM would carry a table. Here only the ends do.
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
2. **The table is in `CentralRouter`,** `MAX_MACHINES` 1,024 on the host and 0 on boards, 300 s
   ageing, 32 entries for each originator, oldest remote entry evicted.
3. **An unknown unicast is flooded,** at most 8 in a burst and 2 a second for each node.
4. **A bridge node sends a machine's frames as `UnicastFrom`** (6 bytes), only with `bridge: true`.
   The alternative is `UnicastTrackedOpen`, with no new type, at 14 bytes and a delivery report.
5. **On a plain mesh, any frame may teach the table.** Design 78 narrows it when encryption is on.

## 10. Files

- `libs/wayfinder/src/lib.rs`: `resolve_next_hop`, `handle_local`, `finish_local_delivery`, and a
  new `machines.rs` for the table and its tests.
- `libs/batman/src/wire.rs`: `BatmanPacketType::UnicastFrom` and its header; the relay path beside
  `Unicast`'s in `engine.rs`.
- `bins/wayfinder-tap`: the `bridge` setting.
- `libs/wayfinder-protos`, `libs/wayfinder-server`, `bins/wayfinder-tui`: §4.
- `libs/wayfinder-shark`: the new type.

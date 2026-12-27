# 72: Traffic classes, so that video cannot stop commands

**Status:** Proposed. Merging this accepts the recommendations in §8. Nothing here is built. The numbers
come from a throwaway change to the simulator's radio queue (§4).

**Scope:** a class for each frame, read by `libs/wayfinder`; a gate that keeps bulk off slow links, on every
node; and a cap on what each class may have waiting, in the Linux driver. **Not touched:** the wire format,
route choice, TQ, any timer, the order frames leave in, and any table on a board.

Bean: `wf-wa92`. It asked six questions, and §9 says where each is answered.

---

## 1. Motivation

A camera and a commander share a relay on 6 Mbit/s Wi-Fi. The camera offers 4 Mbit/s, more than two hops can
carry. In simulation, **38% of the commands sent from the camera's own node arrive, after 366 ms** (§4). The
router keeps its routes. The commands are lost behind video, in a queue that treats both alike.

Every team in the DARPA SubT workshop that presented ended up building priorities and rate limits above its
radios for this reason (`wf-wa92`). Wayfinder reads no mark that an application sets.

**Where frames wait today.** No driver keeps a queue: each plans a frame, sends it, and waits for the send. So
on a Linux node the queue is the kernel's buffer under the link's socket, 212,992 bytes by default. Linux
charges 2,304 bytes for a 1,300-byte datagram, so that is about 92 frames, or a third of a second at this speed.

## 2. Goals and non-goals

- **Goal:** marked commands arrive, and soon, whatever bulk traffic shares their path.
- **Goal:** one host that marks everything urgent cannot silence the others.
- **Goal:** old and new nodes work together, and boards pay no RAM for queues.
- **Non-goal:** more capacity. A frame lost on the air to a hidden node is still lost (§4).
- **Non-goal:** storing data for later, or carrying it physically. That belongs above the mesh.
- **Non-goal:** fairness between two sources in one class.

## 3. Design

### 3.1 The class comes from the mark the application already sets

| class | which frames |
|---|---|
| control | what this node makes or re-floods for routing: adverts and their echoes, keep-alives, next-hop proofs |
| urgent | precedence 5, 6 or 7 (DSCP CS5, EF, CS6, CS7); ARP and IPv6 neighbour discovery; mesh control that is relayed (certificate and renewal messages, delivery reports) |
| bulk | precedence 1 (DSCP CS1, AF11 to AF13), and DSCP LE |
| normal | everything else, so all unmarked traffic, and mesh pings |

*Precedence* is the top three bits of the DSCP, or the 802.1Q priority if the frame has a VLAN tag. The tag wins.

Every node reads the mark from the user's frame inside the mesh packet, which is in the clear today. So
**nothing changes on the wire**, and an old relay simply treats all classes alike. ARP is urgent because a
command to an address that cannot be resolved never leaves.

A program that sets no mark needs no new setting here. Linux can mark its traffic on the way in:

```
nft add rule inet filter output oifname "wayfinder0" udp dport 5600 ip dscp set cs1
```

Relayed control is urgent and not control, so that a member who floods it meets a cap.

### 3.2 A slow link carries no bulk

A new link feature, `tx_bulk`, says whether bulk may be sent on a link. Left unset, it means yes, except on a
link whose speed is `Slow`: LoRa and BLE. It sits beside `tx_data` in `LinkFeatures` and is checked in the
same places, on every node, boards included.

On such a link this is the only thing that helps. A relay with one LoRa radio cannot receive while it sends,
so no queue forms and there is nothing to put in order. Frames are lost on the air instead (§4).

### 3.3 On Linux, each class may have only so many frames waiting

Before it sends on a link, the driver counts the frames of that class still waiting in the socket. At the cap,
the frame is dropped.

| class | control | urgent | normal | bulk |
|---|---|---|---|---|
| cap, in frames | none | 32 | 32 | 12 |

- **One first-in, first-out queue, as today.** Nothing is overtaken. That matters twice: a hop's replay check
  accepts a frame at most 64 behind the newest, and a delivery report (design 46) covers 64 frames, so a frame
  overtaken by more is judged lost and its next hop blamed.
- **The caps add up to 76 frames, under the buffer's 92.** Control therefore finds room, and user data no
  longer fills the socket, which today stops the whole node until it drains (`wf-2omz`).
- **How it counts.** `LinkT` gains `queued() -> Option<usize>`, the bytes accepted and not yet sent. The UDP
  and raw L2 links answer with the `SIOCOUTQ` ioctl, and both socket types were checked to support it. The
  driver keeps a list of what it sent, as class and bytes, and drops entries from the front until the list is
  no longer than `queued()`. At zero it clears the list, so an error cannot build up. An entry's bytes are how
  much `queued()` grew when it was sent.
- **A link that answers `None` has no caps:** LoRa and BLE, which have §3.2, and every board link. A board
  holds no backlog: it stages one pass of frames and sends them before it receives again.
- **The caps are constants.** They are frames, so on a faster link they mean less delay.

The driver works out which interfaces are full for the frame's class and passes that set to `plan_dispatch`,
which leaves them out exactly as it does a closed transmit gate. So a refused frame is never counted as sent
to the neighbour (design 36), and a tracked one is voided.

### 3.4 Bulk is not tracked

Design 46 numbers a node's own data and learns what share arrived. Bulk is now dropped on purpose, on this node
or on a relay. Counted, it would raise an alarm about a good next hop, and design 71 would move the commands
away from it. So `handle_local` sends bulk as plain unicast even where `track_data` is on.

The price: a captured relay that drops only bulk is not noticed.

### 3.5 With encryption

Design 70 seals unicast end to end, so relays will no longer see the DSCP. The sender then puts an 802.1Q
priority tag, VLAN ID 0, in front of the sealed frame, and the receiver removes it. That is 4 bytes, and only on
frames that are not normal. Relays already read that tag (§3.1), and older ones carry it unread.

It tells anyone in range which frames are urgent. They can already see who sends to whom, when and how much.

### 3.6 What an operator and an application can see

For each interface and class, the frames dropped since start: by the cap, and by the slow-link gate. The count
lives in `CentralRouter`, beside `tx_drops`. An application that sees its class dropping should send less.

A bulk drop does not feed the `Overloaded` alarm, since it is the design working. Urgent and normal drops do.

## 4. What was measured

A camera (A) and a commander (C) hear a relay (R), and only R hears the far radio (D). Commands are 100 bytes,
ten a second, on three flows. Video is 1,200-byte packets. 10 seeds of 30 s each, so 3,000 commands a flow.
The radio is the simulator's 6 Mbit/s Wi-Fi with carrier sensing and retries.

**Commands delivered, and median / 95th percentile delay in ms:**

| video offered | rule | from the camera's node | from the commander | back to the commander | video delivered |
|---|---|---|---|---|---|
| none | today | 100%, 1 / 1 | 100%, 1 / 1 | 100%, 1 / 1 | |
| 1 Mbit/s | today | 100%, 1 / 4 | 100%, 1 / 4 | 93%, 1 / 13 | 100% |
| | caps | the same | the same | the same | 100% |
| 2.5 Mbit/s | today | 92%, 349 / 370 | 96%, 12 / 351 | 27%, 15 / 361 | 95% |
| | caps | **100%, 51 / 109** | **100%, 12 / 72** | 31%, 18 / 61 | 94% |
| 4 Mbit/s | today | 38%, 366 / 382 | 88%, 11 / 366 | 25%, 9 / 355 | 61% |
| | caps | **100%, 56 / 122** | **100%, 12 / 75** | 31%, 43 / 68 | 59% |

**When the marks are wrong**, at 4 Mbit/s, for the commands from the camera's node:

| marks | today | caps |
|---|---|---|
| video bulk, commands urgent | 38%, 366 ms | 100%, 56 ms |
| video not marked, commands urgent | 38%, 366 ms | 100%, 136 ms |
| video urgent, commands not marked | 38%, 366 ms | 100%, 136 ms |

**What the caps do not fix: the way back.** D cannot hear A, so they send at the same time and collide at R. The
commands are lost on the air, not in a queue. Only less video helps: 93% arrive at 1 Mbit/s. Linux can already
limit what a host sends into the mesh, commands included, with no code here:

```
tc qdisc replace dev wayfinder0 root tbf rate 1mbit burst 16kb latency 50ms
```

**On LoRa** (SF7, 125 kHz, no duty limit, the same four radios; a 60-byte command every 10 s on each flow, and
200-byte bulk packets; 10 seeds of an hour):

| bulk packets a second | 0 | 0.2 | 0.5 | 1 |
|---|---|---|---|---|
| commands delivered, on the three flows | 97 to 99% | 83 to 89% | 49 to 63% | 4 to 23% |

Putting commands first, even strictly, changed these by 0.1 points at most. The column for 0 is what §3.2 gives.

**Not measured:** a real Linux socket or real Wi-Fi; more than one relay; boards; what happens to a node while a
send blocks it, which the simulator does not model. Today's rows use a FIFO of 92 frames for the kernel's buffer.

The script is posted on the PR of this document.

## 5. Correctness and edge cases

- **Mixed meshes.** A node that does not know classes forwards as today, so the worst relay on a path sets the
  delay. No node needs a setting before its neighbours are updated.
- **Bulk whose only path crosses a slow link** is dropped at that link, by the source itself or by a relay. The
  sender is not told, and the drop count shows it. An operator who wants it anyway sets `tx_bulk: true` there.
- **A flood** goes out each interface that is not full for its class, and is skipped on the others.
- **A multicast** has the class of the frame inside.
- **An unreadable or cut-short frame** is normal. The class is read with bounds checks and never refuses a frame.
- **IP fragments** each carry the DSCP, so they share a class.
- **Several neighbours on one link.** The caps are for each link, not each neighbour, so one slow neighbour on a
  shared UDP socket uses up the room of the others, as it does today.

## 6. Security

- **A mark is a claim, and any member can make it.** Marking everything urgent wins 32 waiting frames and no
  more. The unmarked commands in §4 still arrive.
- **An outsider** gains nothing on an authenticated mesh, since its data is dropped before it has a class.
- **Forged control:** control has no cap, but holds only what this node itself makes or re-floods, after its
  checks. On an open mesh anyone in range can already flood adverts.
- **A captured relay** can drop by class. It can already read the whole frame. Under design 70 the tag would be
  the one thing it still learns. Urgent and normal stay tracked, so such drops still show up in reports.

## 7. Alternatives

| | commands from the camera's node, 4 Mbit/s | why not |
|---|---|---|
| **Only routing frames first** | 37%, 131 ms | routes were never the problem |
| **Classes in strict order**, over the kernel's full buffer | 100%, 362 ms | the queue below undoes it |
| the same, with that buffer cut to 14 frames | 100%, 65 ms | 9% if the video is marked urgent |
| **Weighted turns** (3:2:1), buffer cut to 14 frames | 100%, 66 ms, and 69 ms with wrong marks | next best, see below |
| **Caps on the total waiting**, not on each class | 100%, 64 ms | 1% if the video is marked urgent |

(10 seeds, except 6 for strict order over 14 frames and for caps on the total. The first row had a 32-frame queue.)

Weighted turns handle wrong marks better: 69 ms against 136. But the driver would need its own queues, a task for
each link to empty them, tags written as a frame leaves instead of when it is planned, and weights kept low enough
that no frame is overtaken by 64. The caps give the same delivery with none of that. If 136 ms proves too slow in
the field, this is the next step, and the classes and gate stay as they are.

- **A class field in the mesh header.** Old relays would drop the frames, and it repeats what DSCP says.
- **The kernel's own priority queues.** Linux's default, `fq_codel`, sorts by flow, and a mesh link is one UDP
  flow. Anything else is for the operator to set up on each interface.
- **Marking our own frames for Wi-Fi hardware.** It may help across nodes, which caps cannot. It needs real radios
  to measure: `wf-l387`.
- **A rate limit in Wayfinder.** `tc` does it (§4).
- **A policy set over the management API.** `nft` does it (§3.1), with rules no API of ours would match.

## 8. Decisions

Each is recommended, and merging accepts them.

1. **Four classes, read from DSCP or the VLAN priority** (§3.1). No wire change.
2. **Bulk stays off LoRa and BLE unless `tx_bulk` says otherwise** (§3.2). This is the one change to an existing
   mesh: traffic already marked CS1, AF1x or LE stops crossing those links.
3. **Caps on one queue, not a scheduler** (§3.3), at 32, 32 and 12 frames.
4. **Bulk is not tracked** (§3.4).
5. **A visible priority tag once traffic is encrypted** (§3.5), rather than relays that cannot tell.

## 9. Build order

| step | bean | contents | first tests |
|---|---|---|---|
| 1 | `wf-zhgu` | class, `tx_bulk` gate, untracked bulk, drop counts | the class of each kind of frame in §3.1, cut short at every length; bulk is not sent on a `Slow` link and is sent on it with `tx_bulk`; bulk with `track_data` leaves as plain unicast |
| 2 | `wf-uig8` | `queued()`, the caps, `closed` interfaces in `plan_dispatch` | the 13th waiting bulk frame is refused while urgent and control are accepted; a refused frame changes neither ledger; the list empties at zero |
| 3 | `wf-lizb` | management API, CLI, dashboards | the `add-metric` smoke test |
| 4 | `wf-ojcq` | classes in the simulator, and §4 as a scenario | §4's table, and parity between both engines |
| 5 | `wf-63u1` | the tag, after design 70's step 2 | a relay reads the class of a sealed frame; the receiver's host sees the frame unchanged |

Step 1 is the routing core's, with one small change in `wayfinder-driver-core`. Step 2 is finished only if TCP
through a relay stays within 5% of `main`. If it does not, the normal cap goes up until it does, and the bulk cap
stays.

**Files:** `libs/wayfinder/src/features.rs` (`LinkFeatures`), `libs/wayfinder/src/lib.rs` (`link_may_tx`,
`handle_local`), `libs/wayfinder/src/load.rs` (drop counts), `libs/wayfinder/src/link.rs` (`LinkT::queued`),
`libs/wayfinder-driver-core/src/lib.rs` (`plan_dispatch`), `libs/wayfinder-driver/src/driver.rs` (`dispatch`),
`libs/wayfinder-driver/src/net.rs`, `transport.rs` and `raw.rs` (`SIOCOUTQ`).

**`wf-wa92`'s questions:** where the class comes from, §3.1. What it does at a node, §3.2 and §3.3. Which classes a
link carries, §3.2. Rate limits, §4. What applications see, §3.6. How to measure it, §4 and `wf-ojcq`.

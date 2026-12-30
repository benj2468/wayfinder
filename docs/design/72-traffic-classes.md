# 72: Traffic classes, so that video cannot stop commands

**Status:** Accepted (merged in #625, with §8's recommendations; decision 5 still waits on design 70). Building:
`TrafficClass::of` (§3.1) is in `libs/wayfinder/src/class.rs`, and nothing calls it yet. The numbers come from a
throwaway change to the simulator's radio queue (§4), except one test on a real socket (§3.3).

**Scope:** a class for each frame, read by `libs/wayfinder`; a lowest class for each link, which keeps bulk off
slow links, on every node; and a cap on what each class may have waiting, in the Linux driver. **Not touched:** the wire format,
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
That holds only where the network device leaves a frame charged to the socket until it is sent. A tunnel does not,
and Wi-Fi is not yet measured (§3.3).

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
| urgent | precedence 5, 6 or 7 (DSCP CS5, EF, CS6, CS7); ARP and IPv6 neighbour discovery; this node's own certificate requests and replies; renewal messages and delivery reports, own or relayed |
| bulk | precedence 1 (DSCP CS1, AF11 to AF13), and DSCP LE |
| normal | everything else, so all unmarked traffic, and mesh pings |

*Precedence* is the top three bits of the DSCP, or the 802.1Q priority if the frame has a VLAN tag with a priority
other than 0. Priority 0 does not count, because Linux writes it on every tag unless told otherwise, and an EF
command sent through a VLAN interface would lose its class.

Every node reads the mark from the user's frame inside the mesh packet, which is in the clear today. So
**nothing changes on the wire**, and an old relay simply treats all classes alike. ARP is urgent because a
command to an address that cannot be resolved never leaves.

**The whole mapping for user data.** The application, or a rule on its host, picks the number. The node only looks
it up:

| DSCP | usual names | VLAN priority | class |
|---|---|---|---|
| 40 to 63 | CS5, VOICE-ADMIT, EF, CS6, CS7 | 5, 6, 7 | urgent |
| 16 to 39 | CS2 to CS4, AF21 to AF43 | 2, 3, 4 | normal |
| 8 to 15 | CS1, AF11 to AF13 | 1 | bulk |
| 1 | LE | | bulk |
| 0, 2 to 7 | CS0, which is unmarked | 0: use the DSCP | normal |

Video that a camera marks AF41 or CS4 is therefore normal, not bulk.

**Where it lives:** in one function, `TrafficClass::of` in a new file, `libs/wayfinder/src/class.rs`. The table is
fixed in the code and every node has the same one. It is not a setting, because two relays with different tables would
treat one frame differently, and nobody would see why. To move a program to another class, change its mark, on its own host:

```
# video on port 5600 becomes bulk, commands on port 7000 become urgent
nft add rule inet filter output oifname "wayfinder0" udp dport 5600 ip dscp set cs1
nft add rule inet filter output oifname "wayfinder0" udp dport 7000 ip dscp set ef
```

Relayed control is urgent and not control, so that a member who floods it meets a cap.

**What nobody has proved is at most normal.** A relay repeats three kinds of frame that carry no proof of who
sent them: broadcasts, certificate requests and certificate replies. When relayed they are normal, or bulk if
marked so, whatever else the mark says. Otherwise somebody with no certificate could hold all the urgent places
(§6). The cost: an ARP request is urgent only on the node it starts from, and after that shares the normal cap.
The reply is a unicast with a hop tag, so it stays urgent. Once design 70's step 4 checks broadcasts at every
hop, they can keep their class.

### 3.2 Each link has a lowest class

A new link feature, `tx_priority_min`, names the lowest class of user data that may be sent on a link. (Ben asked
for a minimum, on the PR. The first draft had only an on/off setting for bulk.)

| `tx_priority_min` | what the link sends | default for |
|---|---|---|
| `bulk` | everything | links whose speed is `Medium` or `Fast` |
| `normal` | everything but bulk | links whose speed is `Slow`: LoRa and BLE |
| `urgent` | urgent and control only | none, the operator sets it |

It sits beside `tx_data` in `LinkFeatures` and is checked in the same places, on every node, boards included.
`tx_data: false` still stops all data.

On a slow link this is the only thing that helps. A relay with one LoRa radio cannot receive while it sends, so
no queue forms and there is nothing to put in order. Frames are lost on the air instead (§4). The air does not
care about marks, so unmarked traffic costs the commands as much as bulk does. `urgent` is the answer to that.

**What always passes, whatever the minimum:** routing frames, ARP and IPv6 neighbour discovery, and certificate
requests and replies. A relayed ARP request or certificate frame is only normal (§3.1), which is right for the
places it may take in a queue. Here it would be wrong: past the first hop, a link set to `urgent` would stop the
frames that commands need before they can be sent at all.

**So the gate needs more than the class.** `TrafficClass::of` returns two things: the class, which the caps and the
drop counts use, and `always_passes`, true for the kinds just named. `link_may_tx` gets both beside the packet type it
has today. It allows a frame if the link's existing features do, and if `always_passes` is true or the class is at
least the minimum. The packet type alone cannot say this, because a relayed ARP request is a `Bcast` like any other.
Three places pass them: `plan_dispatch`; `handle_local`, for a frame that names its interface; and the merging of
multicasts in `flush_mcast_groups`, whose merged frame `plan_dispatch` does not check again.

**What `urgent` costs**, so it is not the default:

- Unmarked programs stop working across that link: `ping`, DHCP, a web page, SSH from a host that does not mark it.
  Mesh pings are normal, so they fail there too, although commands pass.
- A relayed broadcast is at most normal, so a command sent as a broadcast stops at the first such link that a relay
  would send it on. A unicast or multicast one does not.
- Where the source tracks its data (design 46), normal frames that a **relay** refuses count as lost. That raises
  `DataNotDelivered` about the next hop, and design 71 then ranks that hop last for commands too, if there is another.
  Where the source's own link refuses them, they are never numbered, so nothing is raised.

**The minimum does not steer.** Neither the route nor the choice between two links to one neighbour looks at it. The
faster link is already preferred (design 52), so a minimum on LoRa costs nothing while Wi-Fi to the same neighbour
works. Between two links of one speed, or two routes, a refused frame is dropped and not sent the other way.

### 3.3 On Linux, each class may have only so many frames waiting

Before it sends on a link, the driver counts the frames of that class still waiting. At the cap, the frame is
dropped.

| class | control | urgent | normal | bulk |
|---|---|---|---|---|
| cap, in frames | none | 32 | 32 | 12 |

- **One first-in, first-out queue, as today.** Nothing is overtaken on a link. That matters twice: a hop's replay
  check accepts a frame at most 64 behind the newest, and a delivery report (design 46) covers 64 frames, so a
  frame overtaken by more is judged lost and its next hop blamed. A change of route can still do the second, as it
  can today (§4).
- **The caps add up to 76 frames, under the buffer's 92.** Control therefore finds room, and user data no
  longer fills the socket, which today stops the whole node until it drains (`wf-2omz`).
- **A cap counts datagrams.** A UDP link in hub mode sends a flood once to each peer it has learned, so with P peers
  one flood takes P places. `LinkT` gains `copies(dst)`, 1 except there. A frame is sent if its copies fit under the
  cap, or if nothing of its class is waiting, so that a flood to many peers still leaves. Each class then holds at
  most the larger of its cap and P: 76 in all up to 12 peers, and within 92 up to 28. Above 28, floods can fill the
  buffer and stop the node, as today. One advert also takes P of the places left for control.
- **How it counts on a socket.** `LinkT` gains `queued() -> Option<usize>`, the bytes accepted and not yet sent.
  The UDP and raw L2 links answer with the `SIOCOUTQ` ioctl, which both socket types support. The driver keeps a
  list of what it sent, as class and bytes, and drops entries from the front until the list is no longer than
  `queued()`. At zero it clears the list, so an error cannot build up. An entry's bytes are how much `queued()`
  grew when it was sent.
- **A link that answers `None`, and has no rate (below), has no caps:** LoRa and BLE, which have §3.2, and every
  board link. A board holds no backlog: it stages one pass of frames and sends them before it receives again.
- **The caps are constants.** They are frames, so on a faster link they mean less delay.

The driver works out which interfaces are full for the frame's class and passes that set to `plan_dispatch`,
which leaves them out exactly as it does a closed transmit gate. So a refused frame is never counted as sent
to the neighbour (design 36), and a tracked one is voided.

**The socket does not always know.** `queued()` is right only while the device leaves a frame charged to the socket.

- **Over a tunnel it reads zero.** Measured on Linux 6.18: a UDP socket sent 5,000 datagrams of 1,300 bytes into a
  `tun` device, about four times faster than they were read. `SIOCOUTQ` was 0 after every send, no send waited, and
  the device dropped 3,266. So on the `UdpMulti` link over the tailnet, which the CA and the containers use, these
  caps would never act.
- **Wi-Fi is unknown.** Its driver has its own queue, which drops from the front when frames wait too long.
- **Too low a count is harmless, and useless:** the caps act late or never, and the link behaves as today.

**So a link can be given a rate instead**, `tx_rate_kbit`. The driver then computes what is waiting: each frame
takes its size divided by the rate, one after another. Caps, list and drops stay the same, only `queued()` is not
asked. The rate must be below what the link really carries, **on the longest path in use**: relays that share a
channel share its capacity. In the simulation, where two hops carried about 2.4 Mbit/s:

| rate set, 4 Mbit/s of video | commands from the camera's node | back to the commander | video delivered |
|---|---|---|---|
| 1.5 Mbit/s | 100%, 1 ms | 86% | 36% |
| 2 Mbit/s | 100%, 2 ms (the same with wrong marks) | 75% | 48% |
| 2.5 Mbit/s | 83%, 229 ms | 29% | 61% |
| 3 Mbit/s | 39%, 366 ms | 23% | 60% |

Set right, commands arrive sooner than with a counted socket, for less video. Set too high, it does nothing.
2 Mbit/s is right for two hops and too high for three, which the route sometimes takes (§4). At 1.5 nothing was
overtaken on either.
That is why it is not the only way: nobody knows the rate of a moving Wi-Fi link in advance.

**Measured before it is built.** `wf-uig8` starts by sending 1,300-byte frames at twice the link's rate for 30 s,
without caps, over UDP and raw L2 on Ethernet, on Wi-Fi and on a container's `veth`, and over the tailnet. A carrier
**passes** if the median of `SIOCOUTQ` is at least 175,000 bytes (76 frames), and under 1% of the frames the socket
accepted are dropped below it, by the drop counters of the queue and the device.

| result | what is built |
|---|---|
| Ethernet or Wi-Fi passes | socket counting and the rate. The documentation tells operators to set a rate on each carrier that failed |
| neither passes | only the rate. `queued()` is not built |

The Wi-Fi half needs real radios, so Ben or the hardware rig must run it. Until then Wi-Fi counts as failed.

### 3.4 Bulk is not tracked

Design 46 numbers a node's own data and learns what share arrived. Bulk is now dropped on purpose, on this node
or on a relay. Counted, it would raise design 46's `DataNotDelivered` alarm about a good next hop. Design 71
would then also move the commands away from that hop. So `handle_local` sends bulk as
plain unicast even where `track_data` is on.

The price: a captured relay that drops or alters only bulk is not noticed, since the end-to-end tag goes too. And a
node that sends **only** bulk through a relay learns nothing about that relay. The tag and the counts of each hop
still cover bulk, so an outsider who swallows it is still noticed.

### 3.5 With encryption

This section applies only if design 70 (proposed) is accepted. It seals unicast end to end, so relays would no
longer see the DSCP. The sender then puts an 802.1Q priority tag, VLAN ID 0, directly in front of the sealed frame's
type, `0x88B6`. That is 4 bytes, and only on frames that are not normal. Relays already read that tag (§3.1), and
older ones carry it unread.

- **The receiver removes exactly one tag**, only with VLAN ID 0 and only directly before `0x88B6`. It drops a
  sealed frame with any other tag, or a relay could put a frame into a VLAN of its choice on the far host.
- **The receiver never acts on the tag.** Its host sees only what was sealed.
- **The tag goes on before `pack_tracked_data`**, so on tracked data a relay that rewrites it makes the frame count
  as lost.
- **The interface's MTU drops by 38**, not design 70's 34. The host does not know the class, so a full-size urgent
  or bulk frame would otherwise be 4 bytes too long.

It tells anyone in range which frames are urgent. They can already see who sends to whom, when and how much.

### 3.6 What an operator and an application can see

For each interface and class, the frames dropped since start: by the cap, and by the link's minimum. The count
lives in `CentralRouter`, beside `tx_drops`. An application that sees its class dropping should send less.

For each link, too: how its caps count (`socket`, `rate` or `none`), and the most frames that waited in the last
10 s. **A busy link whose highest count stays at zero has caps that do nothing**, and needs a `tx_rate_kbit`.

A drop by the link's minimum, or of bulk, does not feed the `Overloaded` alarm, since it is the design working.
Urgent and normal drops at a cap do.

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

Putting commands first, even strictly, changed these by 0.1 points at most. The column for 0 is what §3.2 gives:
with `normal`, if the bulk packets are marked, and with `urgent`, even if they are not.

**A change of route lets frames overtake, today as well.** The commander's node hears both the camera and the relay,
so the camera's route sometimes goes through it, as a third hop. If a queue has formed there when the route changes
back, new frames pass the old ones. 40 seeds at 4 Mbit/s, with video not marked, so that it is tracked:

| rule | seeds where the camera's route changed | seeds with a video frame 64 or more behind | furthest behind |
|---|---|---|---|
| today | 2 | 2 | 224 |
| caps | 3 | 2 | 233 |
| rate 2 Mbit/s | 16 | 4 | 410 |
| rate 1.5 Mbit/s | 12 | 0 | 0 |

With video marked bulk: 2 seeds today, none with caps (at most 44 behind), 2 at 2 Mbit/s, none at 1.5.

- **The cause was traced in one seed**, at 2 Mbit/s: every late frame went through the commander's node, whose queue
  had grown to about 80, and the frames that passed them went straight to the relay. In every other seed with such
  frames the route changed too, and that queue reached 41 frames or more.
- **It costs a burst of false losses.** 24 to 86 frames in each such seed came too late for their delivery report.
  Whether that raises design 46's alarm was not measured. Replay checks are not affected: they are kept for each
  neighbour, and each link keeps its order.
- **The caps do not cure it.** Only the rate low enough for three hops did: the queue there never passed 42 frames,
  and nothing was overtaken.
- **Not explained:** why the route changes in more seeds with a rate than without. `wf-ojcq` has to answer that.

**These tables assume what §3.3 has yet to measure.** They model the kernel's buffer as one FIFO of 92 frames that
drops new arrivals when it is full, and a count that is always right. Where the kernel queues differently, today's
38% and 366 ms are wrong too, not only the rows with caps.

**Not measured:** real Wi-Fi or Ethernet; more than one relay; boards; what happens to a node while a send blocks
it, which the simulator does not model.

The script is posted on the PR of this document.

## 5. Correctness and edge cases

- **Mixed meshes.** A node that does not know classes forwards as today, so the worst relay on a path sets the
  delay. No node needs a setting before its neighbours are updated.
- **Bulk whose only path crosses a slow link** is dropped at that link, by the source itself or by a relay. The
  sender is not told, and the drop count shows it. An operator who wants it anyway sets `tx_priority_min: bulk` there.
- **SSH file copies are bulk on many hosts.** OpenSSH marks non-interactive sessions CS1 by default from
  [7.8](https://www.openssh.org/txt/release-7.8) (2018) until [10.1](https://www.openssh.org/txt/release-10.1)
  (October 2025), which leaves them unmarked and marks interactive ones EF. So from a host with 7.8 to 10.0,
  `scp`, `sftp`, `rsync` and `git` over SSH stop crossing LoRa and BLE links once the node is updated. They
  stall until they time out, and nothing tells the user why. To restore them, set `tx_priority_min: bulk` on the link,
  or `IPQoS none` in SSH on both ends.
- **A flood** goes out each interface that is not full for its class, and is skipped on the others.
- **A multicast** has the class of the frame inside.
- **An unreadable or cut-short frame** is normal. The class is read with bounds checks and never refuses a frame.
- **IP fragments** each carry the DSCP, so they share a class.
- **Several neighbours on one link.** The caps are for each link, not each neighbour, so one slow neighbour on a
  shared UDP socket uses up the room of the others, as it does today.

## 6. Security

- **A mark is a claim, and any member can make it.** Marking everything urgent wins 32 waiting frames and no
  more. The unmarked commands in §4 still arrive.
- **An outsider cannot take urgent places** on an authenticated mesh. Its unicast and multicast are dropped
  before they have a class. The three kinds of frame it can get relayed without proof are at most normal (§3.1).
  With those it can still fill the normal places, and so stop unmarked traffic, as it can today (`wf-bc5t`).
- **`tx_priority_min` is no defence against an outsider.** Even on a link set to `urgent`, somebody with no certificate
  can still have relays send forged ARP and neighbour discovery broadcasts, certificate requests and certificate
  replies, because those always pass (§3.2). Nothing limits how many: LoRa and BLE links and boards have no caps. They
  take airtime from the commands, as they can on every link today (`wf-bc5t`). Refusing them would be worse, because
  commands then fail with no attacker at all.
- **A member can fill the socket through control,** which has no cap. It can sign adverts with rising sequence
  numbers as fast as it likes, and every node re-floods each one, on every link. Past the places the caps leave
  free, the buffer fills and the node stops, as in `wf-2omz`. An outsider may manage a short burst by replaying
  recorded adverts of a member that went quiet (not tried). None of this is new. Control still gets no cap,
  because a cap cannot tell the flood from honest adverts, and dropping those loses routes. The cure is to
  revoke the member.
- **On an open mesh** anyone in range can do all of this, as today.
- **A captured relay** can drop by class. It can already read the whole frame. Under design 70 the tag would tell it
  the class, beside who, when and how much. Urgent and normal stay tracked, so such drops still show up in reports.

## 7. Alternatives

| | commands from the camera's node, 4 Mbit/s | why not |
|---|---|---|
| **Only routing frames first** | 37%, 131 ms | routes were never the problem |
| **Classes in strict order**, over the kernel's full buffer | 100%, 362 ms | the queue below undoes it |
| the same, with that buffer cut to 14 frames | 100%, 65 ms | 9% if the video is marked urgent |
| **Weighted turns** (3:2:1), buffer cut to 14 frames | 100%, 66 ms, and 69 ms with wrong marks | next best, see below |
| **Caps on the total waiting**, not on each class | 100%, 64 ms | 1% if the video is marked urgent |

(10 seeds, except 6 for strict order over 14 frames and for caps on the total. The first row had a 32-frame queue.)

Weighted turns handle wrong marks better: 69 ms against 136. But the driver would need its own queues, a task
for each link to empty them, tags written as a frame leaves instead of when it is planned, and weights kept low
enough that no frame is overtaken by 64. The caps give the same delivery with none of that. Nor would they help
where `queued()` fails: they too must know when the link has room, so they would need the same rate. If 136 ms
proves too slow in the field, this is the next step, and the classes and gate stay as they are.

- **A list of permitted classes for each link**, instead of a minimum. It adds only sets with a gap, such as urgent and
  bulk without normal. The one with a use is a link for bulk alone, and that needs routing by class: a list only drops
  what is not on it.
- **A number as the minimum**, such as 6. The scale is not in order: bulk is 1 and unmarked traffic is 0, so a
  minimum of 1 would pass the video and stop everything unmarked. And 6 would refuse EF, which is 5 and is what
  SSH and voice programs set. Three names cannot be set wrong that way.
- **A class field in the mesh header.** Old relays would drop the frames, and it repeats what DSCP says.
- **The kernel's own priority queues.** Linux's default, `fq_codel`, sorts by flow, and a mesh link is one UDP
  flow. Anything else is for the operator to set up on each interface.
- **Marking our own frames for Wi-Fi hardware.** It may help across nodes, which caps cannot. It needs real radios
  to measure: `wf-l387`.
- **A rate limit for each class or source in Wayfinder.** `tc` does it (§4). `tx_rate_kbit` is not one: it only
  tells the caps how fast a link empties.
- **A mapping each node can change, or a policy set over the management API.** Relays could then disagree about a
  frame. `nft` does it on the host that sends (§3.1), with rules no API of ours would match.

## 8. Decisions

Each is recommended, and merging accepts them.

1. **Four classes, read from DSCP or the VLAN priority** (§3.1). No wire change.
2. **Each link has a lowest class, `tx_priority_min`: `normal` on LoRa and BLE, `bulk` elsewhere** (§3.2). `urgent`
   is there for the operator to set. The default is the one change to an existing mesh: traffic already marked CS1, AF1x or LE stops crossing those links. **That includes `scp`, `sftp`,
   `rsync` and `git` over SSH from any host with OpenSSH 7.8 to 10.0**, which stall without an error (§5).
   `tx_priority_min: bulk` on the link restores them. Still recommended: one such copy on a LoRa link takes the air that
   commands need (§4).
3. **Caps on one queue, not a scheduler** (§3.3), at 32, 32 and 12 datagrams. **Conditional:** they count the socket
   only if a real one passes §3.3's measurement, and otherwise a rate the operator sets. On the tunnel link it is
   already known to be the rate, set for the longest path in use.
4. **Bulk is not tracked** (§3.4), so a relay that drops or alters only bulk goes unnoticed.
5. **A visible priority tag once traffic is encrypted** (§3.5), rather than relays that cannot tell. Only if
   design 70 is accepted.

## 9. Build order

| step | bean | contents | first tests |
|---|---|---|---|
| 1 | `wf-zhgu` | class, `tx_priority_min`, untracked bulk, drop counts | the class of all 64 DSCP values and all 8 VLAN priorities, and of each kind of frame in §3.1, cut short at every length; EF under a VLAN tag of priority 0 is urgent; bulk is not sent on a `Slow` link and is sent on it with `tx_priority_min: bulk`; with `urgent`, unmarked data is refused while a relayed ARP request, a relayed `CertReq` and a routing frame pass, and an unmarked multicast is refused whether merged or not; bulk with `track_data` leaves as plain unicast; a forged broadcast marked EF and a forged `CertReq` are normal at a relay, and a forged one marked CS1 is bulk |
| 2 | `wf-uig8` | **first the measurement of §3.3**; then `tx_rate_kbit`, `copies()`, the caps, `closed` interfaces in `plan_dispatch`, and `queued()` if it passed | the 13th waiting bulk frame is refused while urgent and control are accepted; a refused frame changes neither ledger; the list empties at zero; with 4 peers a ninth waiting urgent flood is refused; a flood to 40 peers leaves when nothing waits; with a rate set, the socket is not asked |
| 3 | `wf-lizb` | management API, CLI, dashboards: drops, how the caps count, the most that waited | the `add-metric` smoke test |
| 4 | `wf-ojcq` | classes in the simulator, and §4 as a scenario | §4's tables, with the rate rows of §3.3 and the most a frame was overtaken, and parity between both engines |
| 5 | `wf-63u1` | the tag, after design 70's step 2 | a relay reads the class of a sealed frame; the receiver's host sees the frame unchanged; a second tag, or a VLAN ID other than 0, is dropped; a full-size urgent frame fits |

Step 1 is the routing core's, with one small change in `wayfinder-driver-core`. Step 2 is finished only if TCP
through a relay stays within 5% of `main`. If it does not, the normal cap goes up until it does, and the bulk cap
stays.

**Files:** `libs/wayfinder/src/class.rs` (new: `TrafficClass::of`, §3.1's table), `libs/wayfinder/src/features.rs` (`LinkFeatures`), `libs/wayfinder/src/lib.rs` (`link_may_tx`,
`handle_local`), `libs/wayfinder/src/load.rs` (drop counts), `libs/wayfinder/src/link.rs` (`LinkT::queued`,
`LinkT::copies`), `libs/wayfinder-driver-core/src/lib.rs` (`plan_dispatch`, `flush_mcast_groups`),
`libs/wayfinder-driver/src/driver.rs` (`dispatch`), `libs/wayfinder-driver/src/net.rs`, `transport.rs` and
`raw.rs` (`SIOCOUTQ`).

**`wf-wa92`'s questions:** where the class comes from, §3.1. What it does at a node, §3.2 and §3.3. Which classes a
link carries, §3.2. Rate limits, §4. What applications see, §3.6. How to measure it, §4 and `wf-ojcq`.

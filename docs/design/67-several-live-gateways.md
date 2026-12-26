# 67 — Several gateways live at once

**Status:** Proposed. Merging accepts the recommendations in §9. Depends on design 65.

**Scope:** how nodes choose between many Linux gateways that join the same two
meshes. Would touch `libs/batman` (three advert records), `libs/wayfinder` and
`wayfinder-auth` (reading, choosing and signing), the provider in `wayfinder-server`,
and `bins/wayfinder-tap` (Linux routes). §10 has the files. **Not touched:** boards do not become gateways, and the way routes are
ranked does not change. No product code is in this PR.

---

## 1. What happens when a gateway dies

A node reaches the other mesh through a **gateway IP address**: "send anything for over
there to 10.0.1.1". ARP turns that address into the MAC of one machine.

| | who carries the traffic | when that machine dies |
|---|---|---|
| **One gateway** | the only one | Nobody else has the address. Packets keep going to the dead MAC until the mesh drops its route and ARP gets no answer. Traffic across stops until the machine is back. |
| **Two gateways with keepalived** (design 65) | one of them. The other waits. | The standby misses the heartbeats, takes over the same IP address, and announces "10.0.1.1 is at my MAC now" by ARP. Every node follows, about 3 s later. |
| **This design** | all of them. Each node uses the one it hears best. | Only the nodes that used the dead one are affected. They move to the next best gateway they already know about. |

So with keepalived, ARP does the switching, and all traffic still goes through one machine at
a time. That is fine for two machines side by side. This design is for gateways that are far
apart. Each has its own IP address and says in its Wayfinder adverts that it is a gateway.
`wayfinder-tap` then sets the Linux route to the best one, and no address ever moves.

**An example.** Submarine A uses buoy 7, right above it. Buoy 7 sinks. Buoy 8 notices on the
radio within about 30 s, and soon after tells the submarines under water that buoy 7 is gone.
A switches to buoy 8. Submarines that used other buoys notice nothing.

### Why not elect one buoy

Design 65 joins two meshes through two Linux gateways, with keepalived (the VRRP
protocol) keeping one of them active. Ben asked (2026-12-25) whether that is a single point of failure, and
then what happens with 20 buoys between a group of drones and a group of
submarines: does something have to decide which buoy is the bridge?

**No. Every buoy should be a bridge at once,** and each sender picks the best one it
hears. Choosing one bridge is what hurts: a submarine next to a buoy must send
across the whole field to reach the chosen one.

One small thing does need cooperation: telling the submarines that a buoy has died,
because their own adverts are too slow to show it (§3.4).

## 2. Goals and non-goals

- Lose no more than one gateway's share of the traffic when that gateway dies.
- Keep working when gateways do not all hear each other.
- Add very little to a slow link.
- **Not goals:** gateways on boards (Ben, 2026-12-25), carrying one mesh's adverts
  into the other, keeping a connection's address when a node changes mesh, and
  replacing VRRP on small fast borders (§6).

## 3. Design

"Far side" is the other mesh, seen from the node in question.

### 3.1 A gateway says what it reaches

Three records go into the adverts. Relays already carry records they do not know, so
only the nodes that choose need to read them. Each has the existing 4-byte header.

| record | sent by | fields after the header |
|---|---|---|
| **host** | a node with an IP host behind it, in its own mesh | its IPv4 address (4) |
| **gateway** | a gateway, in both meshes | flags (1), its IPv4 address in this mesh (4), twin (6), far-side hosts (5 each, up to 16) |
| **gone** | a gateway, about another (§3.4) | the dead gateway's MAC in this mesh (6) |

- **Bit 0 of the flags means "I reach the far side now".** A gateway clears it when its
  other radio is down, or when it holds no fresh route to the hosts it is configured
  to serve (here, the base).
- **Hosts are the nodes that send a host record.** A gateway reads address and MAC from it,
  so it needs no ARP, which would be a broadcast over the slow link. Boards send none.
- **The hosts list is an address and the gateway's route quality to it.** It goes only into
  the fast mesh. On the slow side the flag is enough.
- **The twin** is the MAC of the same machine's node in the other mesh. It lets a gateway
  tell that "quiet on the air" and "this node under water" are one machine.

### 3.2 Each node picks for itself

A Linux node with a host behind it picks the gateway with the best route quality
among those that have bit 0 set and are fresh. It changes only for one that is
better by 20 (of 255), so it does not flap.

- **The choice lives in `CentralRouter`,** next to the routes it depends on, and is compiled
  only into Linux nodes. `wayfinder-tap` reads it and sets the kernel's route and
  neighbour entry.
- **Fresh means heard within three of the gateway's learned advert intervals.** The router
  keeps a dead node's last quality until the route times out, so quality alone would
  hold on to a dead gateway.
- **If none is fresh,** the node keeps the one it has, as long as that one's last advert had bit 0
  set and the router still has a route to it. The router treats a silent path the same way
  (`SINK_AFTER_OGMS`). The prototype dropped the packet instead, so this is not measured.

### 3.3 Gateways help each other deliver

- **Handing over.** A gateway that cannot deliver a packet sends it to the best other
  gateway instead of dropping it. Under water this saves a submarine from waiting for
  the next advert when its buoy loses only its radio. A gateway does this only while
  the packet's TTL is above 56, so at most 8 times for a packet sent with 64.
- **Replies.** A sender in the fast mesh uses its nearest gateway. That one looks at
  the hosts lists and passes the packet once, over the fast mesh, to the gateway
  that hears the submarine best. So a drone needs no list of submarines.
- Both are ordinary Linux routes through another gateway. They need
  `send_redirects=0`, and `rp_filter` off or loose, since the two directions often use
  different gateways (23% of submarines here). A **stateful firewall or NAT on a
  gateway would break** for the same reason.

### 3.4 Telling the slow side that a gateway died

Adverts under water are up to 5 minutes apart, so a submarine may take many
minutes to notice. The other gateways notice within about 30 s, over the air.

1. A gateway that reaches the far side sees another's adverts go stale in the fast mesh,
   and they stay so for 10 s.
2. It waits up to 40 s, less if its own route to the dead one is good, plus a random 0 to 20 s.
   If a gone record about the same gateway arrives meanwhile, it stays quiet.
3. It sends **two extra adverts, 20 s apart,** in the slow mesh, each with the gone record. One
   lost frame, or a listener that is still fetching a certificate, must not cost minutes.
4. A listener drops the notice at **the first new advert it accepts from the named gateway
   after the notice came,** and in any case after 15 minutes.

**If three or more are stale at once, nobody speaks,** checked again just before sending.
That looks like the radio network splitting, not like deaths, and the others are probably
fine. Some notices still got out in the split runs (15 messages a run), because adverts stop at
slightly different times. The listeners' rules (§3.5) limit the harm.

Several do speak for one death: 4 on average, so about 8 small messages. That is
harmless, and the waits can be tuned when it is built.

This is not an election. Nobody holds a role, and nothing waits for agreement.

### 3.5 Who may say that a gateway is dead

A false or mistaken notice could steer traffic away from a live gateway. The rules:

1. **Only gateways may speak.** On a mesh with certificates the root key grants a new
   `gateway` flag. Gateway and gone records from a node without it are ignored.
2. **The records are signed,** as below.
3. **Records count only in an advert the engine accepts as new.** A replayed advert still has a
   valid signature, so otherwise an outsider could replay an old notice.
4. **A notice only moves a gateway to last place.** It is never struck off, so a node
   whose only gateway is falsely reported keeps using it.
5. **Each speaker has one notice in force at a time** at a listener. A second name from the
   same speaker is ignored until the first ends. If two gateways die, another one
   reports the second.
6. **A listener ignores all notices while three or more gateways have one in force.** With
   rule 5 that takes three speakers, so one liar cannot silence true notices.
7. **A pairing counts only if both nodes name each other as twin.** Otherwise a hacked gateway
   could claim a live one's underwater MAC, go quiet on the air, and have honest
   gateways report the live one dead.
8. **Addresses are filtered.** Hosts must lie in a far-side prefix set in the listener's own
   config, and a gateway's or host's own address inside this mesh's prefix. An address
   another live node already holds is refused.

**Signing.** Today's signature covers the sender, the sequence number and the
certificate, but *not* other records, so a relay could change them. An advert with any of
the three records is signed under a new domain label, over each record with its type and
length, and over a certificate of exactly 156 bytes. As today, it does not cover whether the
advert carries that certificate or its fingerprint, so a relay may swap them (§5.1). Then:

- The check that skips a repeated `(seqno, signature)` must also compare a digest of the
  records, or a relay could edit a copy that counts as already checked.
- An advert with two host, two gateway or two gone records is refused. Other records may still
  repeat: an advert can carry up to four revocations (`MAX_REVOKE_PER_OGM`), all of one type.
- `SIGN_SCRATCH_LEN` (256) must grow: a full gateway record makes the message up to about 300 bytes.
  Boards verify these adverts too, so this costs them stack or RAM.

Each of these needs a test.

**What a lie does.** A submarine that lies every minute, believed as if it were a hacked
gateway (§4's scene, 8 seeds, open mesh). The first four rows are from an earlier round
of seeds (`out2.jsonl`), where 94% arrived without a lie. The last two are from §4's seeds, where the busiest buoy also really dies:

| the liar says | rules 4 / 6 / 5 | readings that arrive |
|---|---|---|
| the busiest buoy is dead | – / – / – | 93.5 ±0.7% |
| all 20 are dead | – / – / – | 60.0 ±2.5% |
| all 20 are dead | on / on / – | 87.9 ±1.3% |
| nothing, but sends as many messages | | 87.1 ±1.6% |
| three live ones are dead, during a real death | on / on / – | 84.8 ±0.6% |
| the same | on / on / on | 87.7 ±0.8% (91.0 ±0.7% with no liar) |

So the lie itself does little. What is left is mostly the cost of the messages, which any member
can cause today without these records. Rule 5 matters for the dead buoy's own submarines: 65% of
their readings arrived in the first 5 minutes, against 29% without it. Rules 1, 2, 3, 7
and 8 were not simulated.

Letting the accused buoy answer "I am alive" was also tried: 94.0 ±1.0% against 93.5%,
no clear gain for one more message. Not recommended.

**A hacked gateway** can still lie about one other. It can also claim to reach the base,
or list every submarine at top quality, and swallow the traffic in either direction. That
is the trust design 65 already puts in a gateway: revoke it, in both meshes. It can withhold
its own revocation from nodes whose only path runs through it, and they trust it until its
certificate expires. **On a mesh
without certificates anyone can do all of this,** as they can already forge any advert.

## 4. Results

The real routing code in the simulator. 20 buoys about 3 km apart on a 5 by 4 grid, 12
submarines, 6 drones and a base. Radio reaches 4.2 km, sound about 3.5 km. Each
submarine sends a reading a minute and gets an instruction about every 5 minutes. At 50
minutes something breaks, for the last 25 minutes.

8 seeds that no earlier round used, with the full size of every record counted. ± is the
standard error over seeds.

| | one active buoy (VRRP) | all live, nothing more | **this design** |
|---|---|---|---|
| readings that arrive | 52.2 ±2.5% | 92.5 ±0.8% | **92.5 ±0.8%** |
| instructions that arrive | 49.2 ±3.1% | 90.3 ±1.1% | **89.3 ±1.6%** |
| hops under water, readings | 2.8 | 1.0 | 1.0 |
| channel busy under water, no traffic | 39% | 31% | 32% |
| readings after the busiest buoy dies | 50.1 ±2.1% | 83.3 ±1.3% | **91.0 ±0.7%** |
| … from its own submarines, first 5 min | 45% | 0% | **62%** |
| … and 5 to 10 min | 54% | 16% | **88%** |
| readings after it loses only its radio | 48.8 ±1.8% | not run | **91.4 ±0.5%** |
| readings after the radio network splits in two | 39.1 ±3.7% | not run | **82.0 ±1.7%** |

The radio row was run before two last changes to the notices (step 4's cancelling and the
wider waits of step 2). The death and split rows were run both ways and agree.

- **All live, nothing more, has a trap.** Submarines keep sending to a dead buoy for many
  minutes. The notice is what fixes that: this design with only the notices taken out gives 83.4 ±1.0%
  after a death, and 0% and 1% for the dead buoy's submarines in the first two 5 minutes
  (`active+h dies spec=1` against `active+d dies`, same seeds).
- **VRRP does what it promises and is still a bad fit.** After the split there were two
  active buoys in all 8 runs, and the losses come mostly from the long way under water.
- **A split is only partly solved.** Submarines beside the buoys that still reach the
  base get 93%. The others get 64%, between 48 and 82% depending on where they are: their
  readings have to cross under water. An earlier round of seeds, with gateways
  quiet about each other (below), was worse: 71% in all, and as low as 3% on the far side. Nothing short of more
  radio range fixes that.

Earlier runs on other seeds (6 to 8 each) tried other parts one at a time:

- **Handing over** lifted a radio-less buoy's submarines from 46 to 78% in the first 5 minutes.
- **Sending replies through the nearest buoy with no hosts list** delivered 56%.
- **Gateways that do not repeat each other's adverts** under water cut the busy time from 31%
  to 23%. That goes against the rule that a flood leaves by every interface, so it is
  **not part of this design** and no figure in the table uses it. `wf-q1et` has it.

## 5. Edge cases

- **No gateway reaches the far side:** the node has no gateway route, and the host gets "no
  route" at once.
- **Loops while handing over:** two gateways could each think the other delivers. The TTL
  ends it. Replies are passed on only once.
- **A gateway that restarts** numbers its adverts from the start again. A listener ends the
  notice at the first advert its engine accepts, so this follows the router's existing
  restart handling. Needs its own test.
- **An advert sent before the death but delivered after the notice** ends the notice too early.
  The second extra advert, 20 s later, puts it back.
- **More than 16 hosts on the far side:** the gateway lists those it hears best, and
  another gateway lists the rest. A host in no list is sent through the nearest gateway.

- **An advert too big for a link** is covered in §5.1.

### 5.1 Advert sizes

**Only the gateway that sends a hosts list can shorten it.** The records are signed, so a relay
that cut one would break the signature. (Revocations are different:
the signature does not cover them, so a relay may remove some or all.) A gateway sends the same records on every link, with one
exception, for revocations, below. A shorter copy for a small link would be easy, since a
node already builds and signs a separate advert for each of its links. It would not help:
the only link too small is BLE, and there the certificate is what does not fit.

| the largest advert, forwarded | full certificate | its fingerprint instead | BLE (cap 270) | other links (cap 512) |
|---|---|---|---|---|
| 16 hosts and a gone record | 270 + 95 + 10 = 375 | 227 | fingerprint only | both fit |
| a host record only | 270 + 8 = 278 | 130 | fingerprint only | both fit |

"Other links" are 802.15.4, raw LoRa, RYLR998 and ESP-NOW (#455). With the fingerprint, up to
6 multicast groups fit over BLE beside the records.

- **On a link the advert does not fit, a relay swaps the certificate for its fingerprint.** If
  the advert still carries revocations by then, they are cut only after the swap. The rule is the
  same whether relays pass revocations on, as in #585, or remove them all and each node sends
  them only in its own adverts, which Ben suggested (2026-12-26) and is being compared. The signature covers the full certificate whichever form is
  sent, so it still verifies at a node that holds the certificate. One that does not asks for
  it, as for any fingerprint. Without the swap, BLE refuses every such advert whole, and nodes
  behind that relay can lose the gateway: for a while after a renewal, and for good if the
  gateway keeps sending full certificates, as #594 does while its key cache is full. An outsider
  could cause it too, by replaying a certificate request. The swap also fixes `wf-xw0d` (filed
  on #585). It does not help a node behind BLE whose own key cache is full: that node loses the
  gateway's certificate again and must fetch it each time (`wf-22cc`), so give it enough key slots.
- **On its own links** a node already sends the fingerprint when the certificate does not fit, if
  `lazy_cert_distribution` is on (`augment_ogm_lazy`, with #584). A secured mesh with a BLE
  link needs that setting before gateways or host records are turned on, and `wayfinder-tap`
  warns at startup if it is off.
- **Revocations go first in a node's own adverts,** before the certificate and before the hosts list. While a node owes a
  link a revocation (96 bytes) that does not fit beside the full certificate, it sends the
  fingerprint there. A gateway then also lists only as many hosts as leave room: 9 over BLE,
  or fewer if it has joined multicast groups. Otherwise it would never pass a revocation on
  over BLE, as in `wf-anmm` (#584). A host left out goes through the nearest gateway until
  the next full list.
- **Sent is not received.** Today BLE may get a revocation once beside faster links, and a lost one is
  not repeated. How a node learns what its neighbours still miss is not decided here: design 48 is
  one proposal, and Ben suggested a short hash in the keep-alives.
- **The tests, owed by step 2 of §10:** a relayed gateway advert with a full certificate, over a
  270-byte link, verifies at a node that holds the certificate and makes one that does not
  ask for it. Over 512 bytes it arrives with its certificate and records unchanged. A gateway with 16 hosts and a pending
  revocation sends the revocation over a 270-byte link, and so does a node with only a host
  record whose full certificate is due. An advert with a gateway record and two revocations is
  accepted.

## 6. When to use which

| border | use |
|---|---|
| two or three gateways, all in range of each other, fast links | VRRP (design 65). It needs no Wayfinder change and took over in about 3 s. |
| many or spread-out gateways, or a slow link on one side | this design |

Whether this design can also replace VRRP on a fast border was **not measured**.
Going stale takes tens of seconds there against VRRP's 3 s, so probably not without
keep-alives. `wf-qqos` asks for the first 5 s after a death against design 65 §4.3. That
is measured on design 65's border before anyone suggests replacing VRRP.

**Not chosen:**

- **Electing a bridge**, by VRRP or by our own protocol: §4. Agreement is also hardest just
  when it matters, in a split.
- **Several VRRP groups**, with each submarine given one: shares the load, but somebody
  must assign them, and submarines move.
- **Babel or OSPF.** The right tools between gateways on fast links. On the slow side their
  hellos cost airtime and repeat what adverts already say. Reasoned, not run.

## 7. Old and new nodes together

- **Open mesh:** old nodes ignore the records and relay them. An old node with a host uses
  whatever gateway it was configured with.
- **Mesh with certificates:** an old node refuses an advert that carries a signed record. An old
  *relay* drops it too, so upgraded nodes behind it lose the gateway. So upgrade **every
  node, boards that only relay included,** before turning on gateways. This is acceptable
  because no stable version has been released. The alternative is a second signature, 68
  bytes more in every such advert, on the link that can least afford it.
- **The `gateway` flag** uses a free bit, so the certificate format does not change. The work is in the
  provider: an operator grants it at approval (a node cannot get it by asking), it is
  stored, and renewal keeps it. Today it would be lost at the first renewal.

## 8. Limits of these results

- **Simulated,** with simple acoustics: no echoes, noise or thermal layers. Wayfinder has no
  acoustic modem driver, so this scene cannot be built today.
- **Open mesh only.** A signed advert is about 260 bytes against 42, a heavy load at 10
  kbit/s. Fetching certificates separately (about 112) looks necessary there. Not run.
- **One scene.** Slow submarines, light traffic, one buoy field.
- **VRRP was modelled from its standard,** not run as `keepalived`, and ARP as a repeated
  announcement. The best-placed buoy was preferred.
- **The notice was sent as its own broadcast** of an advert's size, twice, 20 s apart, because the
  prototype cannot make the router send an extra advert. The two should spread alike, but
  that is not measured. The step that builds it has to reproduce §4 (below).
- **Handing over and passing replies** were done in Python, not by Linux.
- **The nodes' addresses came from a table in the simulator,** though the bytes of the host
  records are counted.

## 9. Decisions

1. **All gateways live, no election.**
2. **Host and gateway records in adverts, and each node picks,** in the router (§3.1, §3.2).
3. **Gateways hand over and pass replies on** (§3.3).
4. **Another gateway may announce a death, under §3.5's rules.** It counts as done only when
   the §4 scene with real extra adverts gives the dead buoy's submarines at least 80% of
   their readings from 5 to 10 minutes after the death, on 8 seeds.
5. **One signature that covers the new records,** upgrading every node of a secured mesh
   together (§3.5, §7).
6. **VRRP stays the advice for small fast borders** (§6).

Not decided here: gateways that stay quiet about each other under water (`wf-q1et`).

### What an operator can see

Over the management API, from the router, so that "why did traffic move?" has an answer:

- the gateway in use, the ones it could use with their quality and freshness, and when and
  why it last changed (stale, notice, better one);
- notices in force, with who said it, and rates of notices ignored, by rule;
- on a gateway: whether it says it reaches the far side, and rates of packets handed over
  and replies passed on.

## 10. Who builds what

Each step is useful alone.

| step | files | owner |
|---|---|---|
| 1. The three records on the wire | `libs/batman/src/wire.rs` | routing |
| 2. Signing them, the flag, the provider's part, and a relay's swap to the fingerprint (§5.1) | `libs/wayfinder/src/auth/{ogm,mod}.rs`, the code that fits a relayed advert to a link (`auth/trim.rs` and its caller in `libs/wayfinder-driver-core/src/lib.rs` in #585, or what replaces it), `libs/wayfinder-auth/src/cert.rs`, `libs/wayfinder-server/src/{authority,persistence}.rs` | security |
| 3. The choice, and what an operator sees | `libs/wayfinder/src/`, `libs/wayfinder-protos`, `libs/wayfinder-server/src/adapter.rs` | routing |
| 4. The §4 scene as a test | `sim/scenarios` | ml |
| 5. Linux routes, handing over, replies | `bins/wayfinder-tap/src/` | no role's lane, so Ben decides who |
| 6. Notices | `libs/wayfinder/src/` | routing |
| 7. Lies, replays and muting during a real death | `sim/scenarios/red_team.py` | security |

Step 2 comes before gateways are turned on in any secured mesh.

The prototype, raw results and commands are in `design-67/` on the branch
`claude/project-thread-9jda7c` (`4935bad4`), not for merging. §4's table is `out3.jsonl`.

# 65 — Small meshes, joined by IP routers

**Status:** Accepted (merged in #573), with every recommendation in §7.

**Scope:** how large one Wayfinder mesh should be, and how to connect several.
Uses the kernel's IP forwarding on Linux nodes. **Not touched:** the wire format,
the routing engine and the boards. The gaps to close are filed as beans (§6), and a bug has its own PR (§5).

---

## 1. Motivation

Every node remembers every other node in its mesh, and re-sends every other
node's adverts. Memory grows with the number of radios *N*, and the adverts on a
channel with up to *N*². Ben asked (2026-12-24) whether Wayfinder should aim at
small flat networks, say under 32 nodes, and connect them at layer 3.

This design says yes. The simulations also found that a flat mesh with room for every
route lost traffic over long distances: on the grid tried, delivery fell below 90% at
9 to 10 hops. That part is a routing weakness that can be improved (§4.2).

## 2. What works today

A Linux machine running **two `wayfinder-tap` nodes**, one per mesh, each with its
own radio and TAP device, is a router once `net.ipv4.ip_forward` is on. Each mesh
is one IP subnet. Hosts have a default route, and nothing in Wayfinder changes.

- **Boards need nothing.** They have no host behind them and relay by MAC address
  inside their own mesh. They never learn that other meshes exist.
- **It has to be routing, not bridging.** The mesh delivers a frame to the node that
  owns the destination MAC, and drops one for a MAC it holds no route to. It has no
  table of hosts behind a node, so an Ethernet bridge between two TAPs would not
  carry traffic, besides rebuilding one big network.

**Tried with real Linux routing** (`live.py`): two simulated meshes, two router
machines between them, `ping` across, and `keepalived` (VRRP) sharing the default
gateway address. Pings crossed with a median of 6 to 7 ms. When the active router
lost both radios, traffic resumed through the other after **3.0 to 3.2 s** (5 seeds).

**If every router on a border dies,** traffic between those two meshes stops, and so
does traffic crossing them to a third. Each mesh keeps working inside. VRRP allows
more than two routers, but only one is active for each gateway address and the rest
stand by. Whether an existing routing tool suits many active at once is open (`wf-qqos`).

## 3. How big a mesh should be

The smallest of these limits wins:

| limit | where it bites |
|---|---|
| routes held | STM32 17 radios, nRF and ESP 33, Linux 4,097 |
| keys held, with certificates | about 9 radios on STM32 and 17 on nRF and ESP, until §5's fix (#574) |
| distance | 9 to 10 hops on §4's grid; it moves with the links and the hop penalty (§4.2) |
| advert airtime | depends on the link, below |

Airtime for adverts alone, *calculated* for a settled mesh at the slowest advert
rate its boards use (the default 32 s for Wi-Fi). Intervals average 0.75 of the
maximum, as the simulator measured. An open advert is a 42-byte frame, a signed one
260, or about 112 if certificates are fetched separately.

| link | adverts | 32 radios, all in range of each other | most radios for 20% of the air | same, if each hears only 8 others |
|---|---|---|---|---|
| Wi-Fi, 6 Mb/s | open / signed | 0.4% / 1.6% | 223 / 111 | not a limit |
| ESP-NOW, 1 Mb/s | open / signed | 4.5% / 16% | 67 / 35 | not a limit |
| 802.15.4, 250 kb/s | open / signed | 10% / 58% | 44 / 18 | 217 / 39 |
| LoRa SF7, WL55 settings | open / short signed / signed | 136% / 310% / 708% | 12 / 8 / 5 | 16 / 7 / 3 |

**Recommended size, routers included:**

| link | open mesh | with certificates |
|---|---|---|
| Wi-Fi, Ethernet, UDP | 32 | 32 |
| ESP-NOW | 32 | 32, after §5's fix |
| 802.15.4 | 32 | 16 if all are in range, 32 if spread out, after §5's fix |
| LoRa SF7 | 12, or 16 if spread out | 5 to 8 |

An all-Linux mesh on a fast link can go past 32: 120 radios delivered 97 to 100%
in §4.1. BLE was not worked out. The 20% share is a judgement, not a measurement.

## 4. One flat mesh against several small ones

The real routing code on a grid of radios 450 m apart, 6 Mb/s Wi-Fi with listen
before talk and retries, adverts every 1 to 10 s, no certificates. "Joined" cuts
the grid into blocks of 30, each its own mesh, with two routers per border. Every
radio sends inside its block, to a random radio in another block, and to and from
an HQ in one corner. Both sides use the same positions and the same flows.

### 4.1 Delivery

Percent delivered, mean of 4 seeds (2 for 240 radios):

| radios | layout | routes held | within a block | to another block | to HQ | from HQ |
|---|---|---|---|---|---|---|
| 60 | flat | 32 | 97 | 92 | 96 | 43 |
| 60 | flat | 512 | 100 | 100 | 100 | 100 |
| 60 | **2 joined** | 32 | **100** | **100** | **100** | **100** |
| 120 | flat | 32 | 93 | 65 | 74 | 18 |
| 120 | flat | 64 | 97 | 95 | 97 | 45 |
| 120 | flat | 512 | 100 | 99 | 97 | 99 |
| 120 | **4 joined** | 32 | **100** | **100** | **100** | **100** |
| 240 | flat | 512 | 99 | 79 | 70 | 64 |
| 240 | **8 joined** | 32 | **100** | **99** | **99** | **100** |

- Joined meshes on **one shared channel** delivered the same at this light load.
- Adverts per radio stay at about 4 frames/s when joined. Flat, they are 8, 16 and
  32 frames/s at 60, 120 and 240 radios.
- **The price is a detour.** The median packet between blocks took 4.3 ms against
  3.5 ms flat, at 120 radios.

### 4.2 Why a big table did not save the flat mesh

At 240 radios every sampled pair held a route, yet far packets were lost: the route's
quality had reached 0. Each hop takes 10 off a quality of at most 255, caps it at the
link's own quality, and scales it by the square root of the share of adverts the
neighbour echoes. At 0 a route is still used but cannot be compared with another, and packets go in circles.

A 24 by 5 grid (120 radios, room for every route, 2 seeds) shows what moves the limit.
No pair lacked a route in any of these runs.

| links | quality lost per hop | routes at quality 0, 8-11 hops | looped, 8-11 hops | 12-15 | 16-19 |
|---|---|---|---|---|---|
| as in §4 (quality 177 to 196) | 10 (today) | 38 of 60 | 2 to 4% | 34 to 44% | 48 to 49% |
| near perfect (252 to 255) | 10 (today) | 13 of 60 | 0% | 18 to 20% | 52 to 56% |
| as in §4 | 3 | 0 of 60 | 0% | 0% | 0 to 2% |
| near perfect | 3 | 0 of 60 | 0 to 3% | 0 to 3% | 0% |

So better links help a little and a smaller penalty helps a lot. It moves the limit
rather than removing it: at 20 to 23 hops (8 pairs), 20 to 60% still looped with a
penalty of 3 on §4's links, against 74 to 100% with 10.

The perfect-link figure of about 25 hops was not reached even with near-perfect links.
Of the three steps above that leaves the echo share, which was not measured on its own.
`wf-z3r0` already tracks this, and these numbers are added to it.

**With the smaller penalty the 240-radio flat mesh does much better,** given room for
every route (2 seeds):

| 240 radios | routes held | to another block | to HQ | from HQ | adverts per radio |
|---|---|---|---|---|---|
| flat, penalty 10 (today) | 512 | 79 | 70 | 64 | 32/s |
| flat, penalty 3 | 512 | 94 | 87 | 82 | 32/s |
| flat, penalty 3 | 64 | 67 | 72 | 15 | 31/s |
| 8 joined, penalty 10 | 32 | 99 | 99 | 100 | 4/s |

It falls below 90% at 15 hops instead of 9 to 10. It is worth pursuing, but it does not
replace small meshes: it does nothing for a board's table or for adverts, which are
what limit boards and slow links. It also has costs not measured here. It makes long
detours look cheaper, and longer routes may already be costing a crowded LoRa channel
some delivery (`wf-l0ra`, cause not checked). Nodes with different penalties would also
compare unlike numbers.

**Refusing to forward on a route at 0** was not tried. It should stop these loops, but
with today's penalty it is no fix for distance: at 12 to 15 hops every route read 0 at the
sender, and on §4's links 56 to 66% of those packets arrived anyway. Refusing them would lose those too.

### 4.3 When a router dies

120 radios. The router between HQ's block and the next loses power; the flat mesh
loses the same radio. Percent of packets between those two blocks delivered, per
5 s, mean of 8 seeds:

| | before | 0-5 s after | 5-10 | 10-15 | 15-20 | 20-25 | 25-30 |
|---|---|---|---|---|---|---|---|
| joined | 100 | 25 | 93 | 92 | 95 | 99 | 100 |
| flat, 512 routes | 99 | 82 | 80 | 85 | 96 | 99 | 100 |
| flat, 64 routes | 81 | 72 | 71 | 77 | 81 | 83 | 83 |

Joined meshes lose more at first, since all traffic across that border uses the
active router. The takeover time here is an assumed 3.6 s, close to §2's result.

### 4.4 Under heavy load

120 radios, each sending 1,000-byte packets to another block. Percent of those
delivered, 3 seeds:

| packets/s from each radio | flat, 512 routes | joined, a channel each | joined, one channel |
|---|---|---|---|
| 1 | 85 | 85 | 74 |
| 2 | 61 | 64 | 43 |
| 4 | 24 | 32 | 16 |

**Joining meshes does not add much capacity,** and on one shared channel it costs
some, because of the detour and the two routers per border. The gain is in routing
and memory. Traffic should mostly stay inside a mesh, so split along who talks to whom.

## 5. A bug this turned up: secured boards forget their neighbours' keys

On a mesh with certificates, a node needs a key for each direct neighbour. It also
stores one for every other radio whose advert it verifies, 16 on nRF and ESP
boards, 8 on STM32. When full it overwrites the *first* entry, so one slot churns
and the rest hold whoever was heard first. A neighbour that comes up later cannot
exchange data, although its routes look fine.

30 radios with certificates, a full route table, mean of 6 seeds:

| keys held | rule when full | all powered on at once: within the mesh / from HQ | powered on over 30 s |
|---|---|---|---|
| 64 | never full | 100 / 99 | 100 / 100 |
| 16 | overwrite the first (today) | 77 / 67 | **25 / 19** |
| 8 | overwrite the first (today) | 65 / 38 | **8 / 3** |
| 16 | **drop the least recently used** | not run | **100 / 100** |
| 8 | **drop the least recently used** | not run | **97 / 99** |

Here every radio had the small cache; Linux nodes hold 1,024. The last two rows are
this design's prototype. **#574 (`wf-k3y5`) is the fix**, worth merging whatever
happens to the rest of this design. It differs in two ways: only frames that prove a
neighbour holds its key count as use, and when every key is in use a newcomer is
refused. A separate simulation of it agrees: 99.8 to 100% with 16 keys, 91.6 to 100%
with 8. It also ran 24
radios all in range of each other on 16 keys, at 100%.

It is enough only while adverts carry their certificate. With certificates fetched
separately, a node needs a key for every radio it hears of, and tracked traffic
needs the key of its far end (`wf-22cc`).

## 6. What is missing

1. **Broadcasts cross between meshes on one channel** (`wf-bc5t`). Two meshes with
   different ids already ignore each other's adverts and routes. Broadcasts carry
   no proof of membership, so an ARP or DHCP request from one mesh was delivered
   and passed on by the other (`leak2.py`). Until fixed, give each mesh its own
   channel, or on raw Ethernet its own EtherType.
2. **Done** (`wf-2n0d`): the NixOS module runs any number of nodes on one machine, as
   `services.wayfinder.nodes`. `nix/tests/mesh-router.nix` routes a ping between
   two meshes.
3. **Done** (`wf-gd3t`): `sim/scenarios/live_joined.py` runs §2 live, and
   `sim/README.sim.md` lists the `keepalived` settings that worked.
4. **Revocations** (`wf-s1pr`) **and board renewals** (`wf-d71o`) **stay in the
   provider's mesh**, which matters only when joined meshes share a provider.

### Failover

VRRP between the two routers, with **unicast** peers so its heartbeat is not
flooded through the mesh, and both sides in one sync group so they move together.
A radio that fails silently while its machine stays up needs a health check
(`track_script`), which was not tried. With more than two or three meshes, the
routers should learn routes from each other with Babel or OSPF. Not tried either.

### Security

- **By default, give each joined mesh its own mesh id, root key and provider.** Nodes
  then refuse the other mesh's certificates however the two come into contact. A
  router holds one certificate per mesh. The cost is a provider to run in each mesh,
  and a node known to two meshes, such as a router, must be revoked in both.
- **Being out of range is not enough to keep meshes with one id apart.** Two relays
  without keys, one near each mesh, merge them: every certificate still checks out.
  In the simulator, two lines of 4 radios then held 16 of 16 routes across with one
  id, and 0 of 16 with two (3 seeds, run by the security review of #573). No outsider
  becomes a member, but the meshes are one flat mesh again and compete for a board's
  33 routes.
- **Do not reuse a root key between providers.** Each would hold the whole seed, which
  can sign for any mesh id, so taking one provider would give away both meshes.
- **Linux-only meshes may share one provider,** root key and mesh id, if all of these
  hold: they are out of each other's range, every node has a trusted clock, and
  certificates last 7 days or less. The relay risk above is accepted with it. Linux
  nodes renew over IP. A mesh with boards does not qualify: boards renew over the
  mesh, which an IP router does not carry (`wf-d71o`), and their clocks can run behind.
- **What sharing costs: a revocation does not cross the router** (`wf-s1pr`). Until
  that is fixed, in the other mesh:
  - A revoked radio is accepted until its certificate expires. In the same review's
    runs, one that arrived 4 minutes after being revoked was routed to by all 4 nodes.
  - A revoked admin certificate or login session still opens the management API of
    Linux nodes there, from anywhere that reaches them over IP. Read in the code, not run.
  - The wait is the certificate's lifetime: 7 days as our provider is set up, but the
    setting allows up to 10 years. A node with no usable clock never sees it expire.
- **A router is trusted.** Wayfinder proves who sent a frame hop by hop, not across
  a router, and encrypts nothing today (design 27 is proposed). Data that must stay
  private or unaltered end to end needs TLS or WireGuard above it.

Two simulated meshes of 4 radios under one root key (`shared.py`, the same result on
3 seeds). "Linked" adds one radio in range of both:

| | routes across | a broadcast crosses | a revocation crosses |
|---|---|---|---|
| same mesh id, out of range | 0 of 32 | no | no |
| same mesh id, linked | 32 of 32 | yes | yes |
| different mesh ids, linked | 0 of 32 | yes (`wf-bc5t`) | no |

Different ids do not stop broadcasts, so separate channels are still needed.

### Moving nodes

A radio that crosses into another mesh needs a new address, and that mesh's
certificate too unless the two share a mesh id, so open connections break. For now **do not
split a group that moves together, or a mesh that radios roam across**. A stable
address per robot, announced by the routing protocol, is the usual answer, and needs
its own design.

## 7. Decisions

1. **Aim Wayfinder at small meshes,** with §3's sizes as the documented advice. The
   reasons are board memory and advert airtime, which a routing fix does not change.
   A large all-Linux mesh on fast links stays possible, and `wf-z3r0` would extend it.
2. **Start with IP routers** on Linux nodes, at least two per border. No bridging.
   Failover and choosing between routers stay with existing open source tools, such as
   `keepalived`. Wayfinder stays a layer 2 switch, and boards are not routers (Ben,
   2026-12-25 and 26).
3. **Fix the key cache first** (#574), then the broadcast leak, then the module
   and the guide. Carrying revocations across (`wf-s1pr`) comes before sharing a
   provider could become the default.
4. **Close design 64 (#569).** nRF and ESP boards already hold a 32-radio mesh. The
   STM32 boards are LoRa only, where airtime ends the mesh at about 16 radios, which
   16 routes cover. Reopen the STM32 half if one gets a faster radio: with 16-route
   relays among a 30-radio Wi-Fi mesh, delivery from HQ fell from 100% to 87%.

5. **Give each joined mesh its own mesh id, root key and provider** (§6 Security).
   Sharing one provider is an option for Linux-only meshes that meet §6's conditions.

## 8. Limits of these results

- **Simulated radios.** Nothing here ran on hardware.
- **One fixed grid**, and a longer one in §4.2. No moving radios, and no lossy or uneven terrain.
- **Two radios in one box are ideal.** Real ones next to each other interfere, even
  on nearby channels.
- **Joined meshes in §4 use a small Python stand-in for IP forwarding.** It has no
  ARP, DHCP or routing protocol, and assumes the takeover time. §2 used real
  Linux routing, but only for one border and one ping.
- **"One shared channel" drops the other mesh's frames** at the router, broadcasts
  included, so §6's leak is not counted, nor the work of rejecting signed adverts.
- **§3's airtime table is arithmetic**, not a simulation.

The harness, every result and the commands are in `design-65/` on the branch
`claude/project-thread-9jda7c` (`98c0607b`), not for merging. It is `main` plus #564
and #568 with the table sizes made adjustable.

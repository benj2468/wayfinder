# 69 — `wayfinderd`: one daemon that gives every node an IP address

**Status:** Idea, kept for reference. **Not accepted.** Ben asked for it to be written
down (2026-12-26) and does not plan to merge it yet. Nothing here should be built until
Ben says so, stage 1 included.

**Scope:** a Linux product layer around today's `wayfinder-tap`: addresses, names,
end-to-end encryption and routes between meshes. **Not touched:** the routing engine,
the radio wire formats and the boards. Everything new runs on Linux.

---

## 1. Motivation

Ben, 2026-12-26: "add a single wayfinderd (today's wayfinder-tap) and you get full
connection across all your nodes, we determine where L2/L3 is best, but your API is L3
to everyone... everyone gets an IP, kinda like tailscale, but it's P2P instead of always
over the internet."

Today a person who wants that has to pick an IP address for each node by hand, set up
routers between meshes (design 65), register each node with the tunnel (design 08), and
add their own encryption, because Wayfinder signs traffic but does not encrypt it.

**Who else does this.**

| | works with no internet | mesh of radios | small boards | addresses without a server |
|---|---|---|---|---|
| Tailscale / Headscale | [no](https://tailscale.com/blog/netmap-caching) | no | no | no |
| [Yggdrasil](https://yggdrasil-network.github.io/implementation.html) | yes | only over links that carry IP | no | yes |
| babeld + WireGuard by hand | yes | only over links that carry IP | no | no |
| `wayfinderd` (this) | yes | yes | yes, as relays | yes |

Tailscale already sends traffic directly between two machines
[when it can](https://tailscale.com/docs/reference/connection-types). What it lacks is
working with no internet and travelling over several radio hops. Headscale's "no" is
about our set-up, where it runs in the cloud. One on the local network was not tried.

**This is a pivot.** On the same morning Ben kept Wayfinder at layer 2 and asked for open
source tools elsewhere, "if possible". This design keeps to that: the switch does not
change, and the new layer is mostly existing tools set up by one daemon.

## 2. Goals and non-goals

**Goals**

- Install one daemon, enrol once, and reach every other Linux node by IP or by name.
- Work with no internet, no DHCP server and no cloud coordinator.
- **Add no traffic to a slow link** unless someone sends something.
- Use the kernel, WireGuard and Headscale, not our own versions.

**Non-goals**

- IP on boards. They stay relays, and Linux nodes stay the only gateways (Ben, 2026-12-25).
- Choosing between gateways inside Wayfinder (design 67, closed).
- Phones and Windows, exit nodes, and per-user access rules.

## 3. The shape

```
applications          one IP address per node, and names
------------------------------------------------------------------
wayfinderd            addresses, names, WireGuard peers, fixed routes      (new)
kernel                IPv6 forwarding, WireGuard, route choice             (existing)
tailscaled            links between meshes over the internet               (existing)
------------------------------------------------------------------
Wayfinder switch      frames between MAC addresses, over any radio         (unchanged)
```

**"We determine where L2/L3 is best" is the kernel's routing table.** No new decision
logic is needed. Each mesh is one IPv6 /64:

1. The destination is in my own mesh's /64: send it to the TAP, and the switch delivers it.
2. It is in another mesh that a gateway here can hear: a fixed route to that gateway.
3. Otherwise: a route to the gateway that has the internet tunnel.

## 4. Stage 1: addresses inside one mesh

Useful alone, even if the rest never happens.

**The prefix** comes from the trust anchor every enrolled node already holds:

```
prefix/64 = fd ‖ first 56 bits of BLAKE2s("wayfinder-prefix-v1" ‖ root_pubkey ‖ mesh_id)
```

That is a private range (RFC 4193). Two meshes get different prefixes with nobody
handing them out. A mesh without certificates has no root key, so it has to be given a
network name to hash. Two open meshes that pick the same name would clash.

**The rest of the address** comes from the MAC, by the standard EUI-64 rule. The MAC
already comes from the node's identity key (`derive_mac`), so a node keeps its address
across restarts, and **anyone can turn an address back into a MAC without asking**.

**Neighbour lookups are answered locally.** Normally the kernel asks the whole mesh "who
has this address?", and every node repeats the question. `wayfinderd` reads that question
from the TAP, works out the MAC, and answers it itself if the switch has a route. The
question never reaches the radio. This also saves traffic that IPv6 sends today. The
kernel's duplicate-address check for our own prefix is turned off, since the address is
derived from the key.

- A neighbour lookup for any other prefix passes through as today, so nothing already
  configured breaks.
- If the switch has no route, `wayfinderd` stays silent and the kernel reports "unreachable".
- Joining another mesh (`SetAuth`) changes the prefix. The old address is removed.

**IPv4 is not automatic.** The usual shared range, `100.64.0.0/10`, has 22 bits. Hashing
into it gives a 1% chance of a clash at 300 nodes and 12% at 1,000, and it is the range
Tailscale uses. A clash-free version needs someone to hand addresses out, which design 08
rejected and which fails offline. The static IPv4 setting stays.

**Names.** `<mac>.<mesh>.wayfinder.internal` is computed, so it costs nothing.
Friendly names are §8's first open question.

## 5. Stage 2: end-to-end encryption

Design 27 encrypts each radio link, so relays read everything, and it stops at a router.
A VPN needs encryption from one end to the other. The two are separate, and a mesh may
want both.

**Use the kernel's WireGuard**, one interface with a peer per node. Three parts are ours:

- **A key.** WireGuard gets its own key, derived from the identity seed under a new
  label. It must not reuse the certificate's X25519 key, which already makes the
  pairwise tags: one secret in two protocols is hard to reason about.
- **A signed node record:** WireGuard key, stable address, current mesh address and a
  sequence number, signed by the identity key and sent with the certificate. It is
  fetched on first contact, never broadcast. A receiver accepts it only if the
  certificate checks out against a mesh it trusts.
- **A stable address.** The mesh address changes when a node moves to another mesh. The
  address inside WireGuard is `fd` plus 120 bits hashed from the node's key, and stays the
  same everywhere. This is the address people use, and names switch to it. Other nodes
  still have to learn that a node moved (§6).

**What it costs per packet:** 80 to 95 bytes. That is 32 for WireGuard, 48 for the outer
IPv6 and UDP headers, and up to 15 of padding. The default TAP size drops from 1,411 to
1,331 bytes, above IPv6's minimum of 1,280. On the WL55's LoRa settings, 80 bytes are
about 0.19 s more airtime per packet per hop (calculated). There is also a 148-byte and a
92-byte handshake message, before headers, repeated every few minutes while in use.
WireGuard is silent when idle, as long as its keepalive stays off.

**Never fall back to plain text silently.** A network is `encrypted` (the default) or
`open`, and that setting is carried by the operator, not negotiated between nodes. If a
slow mesh cannot afford the bytes, the operator declares it open, and the dashboard says so.

**Revocation** removes the WireGuard peer. That only works where the revocation arrives,
and today it does not cross a router (`wf-s1pr`). So `wf-s1pr` has to be done before stage 3.

## 6. Stage 3: between meshes

- **Trust.** Design 65 gives each mesh its own root key. A `network` is therefore a list
  of trust anchors a node accepts for WireGuard peers. It is set over the management API,
  not in files. Accepting another mesh's nodes for IP does not admit them to this mesh.
- **Finding a node in another mesh.** Its full name, `<mac>.<mesh>`, already gives its mesh
  address (§4). So a node asks that address for the node record, and no directory is needed.
  A node that moves to another mesh is reached again once its name is updated. Finding it
  automatically is left out.

There are two ways to join meshes, and neither needs anything invented:

| | what joins them | who sets the routes |
|---|---|---|
| **both have internet** (the usual case) | the Headscale tunnel from design 08: a gateway in each mesh offers its /64 as a [subnet route](https://tailscale.com/docs/features/subnet-routers) | Headscale |
| **no internet**, but one Linux box hears both, such as a buoy with a radio on each side | that box forwards between them (design 65) | fixed routes, written by `wayfinderd` |

The first way is Ben's point (2026-12-26): "if they're on different meshes then sure you'd
use the Internet, right?". It is different from what the tunnel does today, which is to
carry one mesh's own frames between its nodes. IPv6 subnet routes through our Headscale
have not been tried. If both ways exist, the local box is preferred.

**No routing protocol by default.** An earlier version of this design used `babeld`. It is
only needed for a chain of meshes with several routes and no internet, and it is too chatty
for slow radios. It sends a hello every 4 seconds, which Wayfinder repeats from every node.
At about 100 bytes a frame, hellos from one router take about 3% of an 802.15.4 channel
with 32 nodes, and about all of a LoRa SF7 channel with 16 (calculated, not run). Whether it
suits many spread-out gateways is `wf-qqos`.

## 7. The alternative to beat: Yggdrasil

Yggdrasil already does most of stage 2, and can join meshes without a gateway. Each node
gets an IPv6 address from its key, traffic is encrypted end to end, and packets cross
several nodes. It could run on top of today's TAP with no change to Wayfinder.

**Is it too chatty for radios? Only partly answered.** Once nodes are connected, idle
traffic is close to zero. Version 0.5.16, every pair of nodes connected over TCP on one
perfect simulated Ethernet, LAN discovery off, one run each, bytes from all nodes together:

| nodes | connections logged | connecting, first 30 s | next 60 s |
|---|---|---|---|
| 2 | 2 | 3,154 bytes | under 60 bytes |
| 8 | 56 | 81,690 bytes | under 60 bytes |

82 kB is about two minutes of a LoRa channel at its best SF7 rate, before any relaying, and
some of it is paid again whenever nodes reconnect. **Not measured,** and any of these could
rule it out:

- LAN discovery. It is multicast, which every Wayfinder node repeats, so it may be the
  chattiest part. The test machine has no IPv6 to run it.
- TCP across several lossy hops.
- The bytes added to each packet.

| | WireGuard + Headscale (§5, §6) | Yggdrasil |
|---|---|---|
| code we write | node records, set-up | set-up, and a tie to our certificates |
| joining meshes over the internet | Headscale, which we already run | needs a public node to connect to |
| following a node that moves | not covered | built in |
| who may join | our certificates and revocations | its own key list or shared password |
| maturity | in the kernel, widely used | calls itself early-stage |
| license | GPL kernel, BSD Headscale and Tailscale | LGPLv3 with an exception |

**The catch is membership.** A Yggdrasil node knows nothing of our certificates, so
revoking a node would not remove it. A firewall rule per node could close that, untested.

**Recommendation:** do stage 1 either way, then try both in the simulator before choosing.
Now that stage 3 uses Headscale, Yggdrasil saves less work, so it has to be clearly better.

## 8. Open questions

1. **Who hands out friendly names?** Suggested: the mesh's provider signs a name into the
   enrolment, and nodes fetch it with the record. Two nodes then cannot claim one name.
2. **Is the default `encrypted` or `open` on 802.15.4?** Suggested: encrypted.
3. **Is it called `wayfinderd`?** Renaming the binary touches the NixOS module, the
   container and the docs. Suggested: only when stage 2 ships.
4. **Is this the product?** Three options: stop here and stay a layer 2 switch, do stage 1
   only, or commit to all three stages. Everything past stage 1 brings support for
   addresses, names and lost connections, which competes with work on radios and boards.
   Suggested: stage 1 once the open bugs are fixed, and decide on the rest only after the
   trial in §9.

## 9. Order, and when to stop

| stage | what a person gets | go on only if |
|---|---|---|
| 0 | the open bugs fixed | Ben says to start |
| 1 | every Linux node in a mesh has an address | a neighbour lookup sends 0 frames on the radio |
| trial | WireGuard and Yggdrasil compared in the simulator | one delivers over a lossy 5-hop mesh, and airtime when idle does not rise |
| 2 | private traffic, and an address that never changes | revoking a node cuts it off |
| 3 | several meshes act as one network | `wf-s1pr` is done and IPv6 subnet routes work through our Headscale |

**Tests for stage 1:** the prefix and address against fixed examples; address to MAC and
back; a lookup in our prefix is answered locally and never sent; one outside it is
forwarded unchanged; a lookup for a MAC with no route gets no answer; two simulated nodes
ping each other by address with no lookup seen on the medium.

## 10. Security

- **An address is not proof of identity.** It holds 46 bits from the key, which a
  determined attacker could match by trying keys. In a mesh with certificates the provider
  would have to certify the match. WireGuard peers are therefore matched by key, never by address.
- **Stage 1 adds no protection.** Traffic stays readable by any relay and anyone in range.
  Do not call it a VPN before stage 2.
- **The tunnel encrypts only between the two gateways.** Without stage 2, both gateways read
  the traffic that crosses, and so does every relay on each side.
- **Encryption hides content, not who talks to whom.** Relays still see outer addresses,
  sizes and timing.
- **The address ties a node's traffic together** across time, since it never changes.
- `wayfinderd` needs `CAP_NET_ADMIN` to manage WireGuard and routes. A node with no TAP has
  no such capability today and must not gain it.

## 11. What an operator can see

The node's address and name, each peer's address, encryption state and last handshake, and
which way traffic to a peer goes: mesh, gateway or tunnel. All of it goes over the
management API. It is host state, so unlike router metrics it lives in the daemon.

## 12. Where the code would go

| part | file |
|---|---|
| prefix and address | next to `libs/wayfinder-auth/src/mac.rs` |
| setting the address | the TAP set-up in `bins/wayfinder-tap/src/main.rs`, `TapConfig` in `libs/wayfinder/src/config.rs` |
| answering lookups | `libs/wayfinder-driver`, beside `snoop.rs`, which already reads host frames |
| node records, WireGuard, fixed routes | a new Linux-only crate |
| offering a mesh's /64 on the tunnel | `libs/wayfinder-server/src/vpn.rs`, `nix/modules/wayfinder-tailscale.nix` |
| packaging | `nix/modules/wayfinder.nix`, `containers/` |

The Yggdrasil test script is `design-69/yggdrasil_idle.sh` at commit `819af8d2`, on the branch
`claude/project-thread-9jda7c`, which is not for merging. §7 holds all of its results.

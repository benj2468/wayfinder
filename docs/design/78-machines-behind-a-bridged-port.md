# 78 — Reach machines bridged behind a node

**Status:** Proposed. Merging accepts §8. It extends design 70 §3.2 and §3.6, and corrects one
claim there (§1), in design 70's text too.

**Scope:** `wayfinder-tap` with a TAP bridged to a port; one certificate flag bit; the router hands
the originator of a delivered broadcast to its host. **Not touched:** routing messages, relays,
boards, the link formats, the certificate's layout.

---

## 1. Motivation

Design 70 seals unicast for the member that owns the destination MAC. A machine behind a node's
bridged port (the Orin's Ethernet port after wf-r5on) has no member.

It is worse than design 70 says. §3.2 says such a machine's unicast "goes plain" under `check`.
**It does not arrive at all, sealed or plain.** For a MAC with no route, the sender puts the machine's
MAC in the BATMAN destination (`resolve_next_hop`, `libs/wayfinder/src/lib.rs`). The bridge node is
not that MAC, so it relays, finds no route and drops (`handle_unicast`, `libs/batman/src/engine.rs`).
With certificates, the sender cannot even tag the frame. Design 65 §2 says the same. This is read
from the code, not run. Broadcasts do cross.

So the fix is needed in both modes: **address the packet to the bridge node, and carry the machine's
MACs in the frame inside.** The bridge node delivers it to its TAP and Linux does the rest.

```
BATMAN unicast  dest = node A    ( A  B  0x88B6  WireGuard( 0x88B6  M  H  type payload ) )
```

A and B are the two nodes, M is the machine and H is whoever sends on B's side: B's host, or a machine
behind B. Relays route to A as to any node.

**The machine's MACs are sealed.** Design 70 §3.2's outer `dst` and `src` cross every relay
unprotected. That is safe there because each may hold only one value: the receiver and the session's
peer. A machine's MAC has no such fixed value, so a relay could hand a frame to another machine, or
make up a source and so a claim. So the outer MACs stay the two nodes' own, checked as today, and
the machine's go inside.

The sealed plaintext therefore has two forms, told apart by its first two bytes:

| plaintext | used when |
|---|---|
| `type(2) payload` | both ends are the two nodes' own MACs, as in design 70 |
| `0x88B6 dst(6) src(6) type(2) payload` | either end is a machine |

A host frame never has type `0x88B6` inside the seal: `wayfinder-tap` drops such a frame whether it
would leave sealed or plain. Design 70 §3.2 drops only the plain one.

## 2. Goals and non-goals

**Goals**

- A machine behind a bridge node talks to any TAP node, and to machines behind another bridge.
- Unicast is sealed between the two nodes.
- A member cannot take a node's address, a machine in use, or a machine behind the node it lies to.
- No new message, and no airtime while idle.

**Non-goals**

- Encrypting the wire between the bridge node and its machine.
- Two bridge nodes on one LAN. Broadcasts would loop, as they would today. One node for each LAN.
- Bridging through `RawL2Egress` or behind a board.

## 3. Design

### 3.1 The announcement is the traffic

A bridge node sends no list of machines. Two things it already sends say where a machine is:

| what arrives at node B | what B records | authenticated by |
|---|---|---|
| a sealed frame in the session with A, **sealed** source M | a **claim**: M is behind A | the WireGuard session, and so A's signed key (design 70 §6) |
| a broadcast with originator A, source M | a **hint**: try A for M | hop by hop only |

- **No separate signature.** Only A can seal in its session, and nobody else needs to believe B's
  table.
- **A hint only chooses whom to seal for.** It never holds, never refuses anyone, and a claim
  replaces it. Any relay can forge it, and gains nothing a claim would not give (§3.2).
- **It needs no asking.** B's host looks for M with ARP. M's reply reaches B sealed by A: that is the
  claim. If M speaks first, its ARP broadcast is the hint, B seals the answer for A, and M's next
  frame is the claim.
- The router must give `wayfinder-tap` the originator of a delivered broadcast. Today it gives the
  inner frame only. IPv6 neighbour discovery is flooded the same way, so it hints too.

**Each bridge node also keeps a local table:** source MACs read from its own TAP, aged after 300 s,
as a switch does. A MAC that only ever arrived from the mesh is not in it. It is for rule 3 of §3.2
and for the cap of §3.4. **Delivery does not consult it** (below).

**The receive check.** Design 70 §3.2's check of the outer MACs does not change: `src` is the
session's peer and `dst` is this node. For a frame of the second form, also:

- the sealed `src` is the peer, or a machine this peer may claim (§3.2). An unheld machine is claimed
  by this frame;
- the sealed `dst` is this node, or, if this node has the bridge flag (§3.2), any unicast MAC that
  is not a node's (rule 2's test). A `dst` missing from the local table is delivered to the TAP all
  the same, and the bridge floods it as a switch floods an unknown unicast. So a machine quiet for
  longer than the local table's 300 s, but still within the sender's 600 s claim (§3.3), is reached,
  ARP probes included;
- anything else is dropped and counted.

No claim and no delivery to a machine ever rests on a byte outside the seal. A plain frame (`check`,
§3.5) claims nothing.

### 3.2 Who may claim a MAC

A claim is A's word. Nothing can show which port a machine is on, so the rules limit who is believed
and what can be taken.

1. **Only a bridge node.** A new certificate flag, `CERT_FLAG_BRIDGE` (`0x10`), set by the authority
   at enrollment. Claims and hints from any other member are ignored. The operator names a bridge
   node when approving it: `wayfinderctl provider requests approve --mac … --bridge` (a `bridge`
   field on `ApproveCsrRequest`, beside `cert_ttl_secs`), or `--bridge` on the offline `cert issue`
   and `cert approve`. The authority records it on the issued row, beside `admin` and `viewer`, and
   re-issue and renewal read it back from that row, as they do the lifetime. So a renewal keeps the
   flag, and only revoking and enrolling again without `--bridge` removes it (§3.3). The flags are already signed,
   unknown bits are already masked off by old verifiers, and it costs no bytes. Without it every
   laptop and board in the mesh could claim; with it only the few nodes the operator named can.
2. **Never a node's MAC.** A MAC that is an originator, or that any held certificate names, cannot be
   claimed. A node that appears later takes its MAC back and the claim is dropped.
3. **Never a local one.** A node refuses claims on its own MAC and on its local table, so a member
   cannot take a machine from the node it is behind.
4. **Never a group or zero MAC.**
5. **First claim holds,** as for addresses (design 70 §3.6). Another node's frame with that source is
   refused, unicast or broadcast, and raises an alarm.

**What remains.** A dishonest **bridge node** can claim a machine that the receiver has not heard
from, or whose claim has ended. It then reads what that receiver sends the machine. This is design 70
§3.6's first-claim risk, limited to flagged nodes. There is no computed address to fall back to: a
machine behind a port has no identity key. One that needs more than this should run a node.

**Addresses.** An address claim names the member and the machine. Members' own addresses keep
design 70 §3.6's table: 8 for each member, 1,024 in all. **Machines' addresses have a table of their
own:**

- at most 8 for each machine, and **128 for each bridge node** over all its machines;
- 4,096 in all, which is 128 for each of the 32 bridge nodes that fill the claim table. Under 140 kB
  full (estimated).

So no single member can fill either table, and machines never take a member's 8. An address is
recorded for a machine only from a sealed frame, so a hint records none. It is freed with the
machine's claim.

### 3.3 When a claim ends

- Its node is revoked, its certificate expires, or its adverts time out.
- A new certificate for that node has no bridge flag.
- No frame **from** the machine, through that node, for 10 minutes. Frames sent **to** it do not
  count, or traffic to a departed machine would keep it. Refused frames from another node do not
  count either.
- The MAC turns up as a node's, or in the receiver's local table.

A hint ends with its node, or after 10 minutes. The newest hint wins.

**A machine that moves** from behind A to behind C is unreachable from a node that holds A's claim for
up to 10 minutes. That is the price of first claim. A release message from A would shorten it, and is
left out until someone moves machines.

### 3.4 Tables

On a host only. Boards have no host behind them and hold nothing.

| table | limit | when full |
|---|---|---|
| claims | 32 for each bridge node, 1,024 in all | refuse the new one, alarm. Never evict |
| hints | 1,024 | evict the oldest. Never touches a claim |
| local | 32, the same as one node may be claimed for | refuse, alarm |

A claim is a MAC, a node MAC and a time: under 32 B, so under 32 kB full (estimated). Filling the
claim table takes 32 flagged nodes. The tables live in `wayfinder-tap` beside design 70's member
table, because only it opens sealed frames. Status reports each claim, its node and its age, and
the refusals, over the management API. No key is returned.

### 3.5 Strict and check

- With a claim or a hint, the packet is addressed to the node in both modes. The outer `dst` is the
  node's MAC, so the router picks the route as for any node.
- **`strict`:** with neither, unicast to an unknown MAC is handled as design 70 has it: dropped. It
  heals itself. Linux falls back to a broadcast ARP, and the reply is a claim.
- **`check`:** a bridge node that does not answer the key swap gets plain frames, **still addressed
  to it**: `dst = M` in a BATMAN unicast to A. Only a hint can name it. A relay can rewrite a plain
  frame's MACs, as it can read all of it. That is what `check` allows.
- **Encryption off:** out of scope. The same addressing would work from hints, but a hint would then
  be the only guard.

### 3.6 MTU

A frame for a machine carries 14 more bytes than design 70's, so the TAP's MTU is **1452** (48 less
than 1500) on every node that encrypts: any of them may talk to a machine. With wf-h7sq it is 1464.
This replaces design 70 §3.2's "drops by 34" for the whole mesh, bridge or none (decision 5).

**It takes effect with wf-f9l1, not wf-t4nl.** wf-t4nl (#743) ships design 70's 1466. A node
without wf-f9l1 never sends the second form, so its 1466 is never exceeded. Between the two, a
machine reaches only nodes that have wf-f9l1: an older node addresses a machine's MAC directly, as
in §1, and it never arrives, as today. A frame of the second form that reaches an older node by
mistake is delivered to its host as ethertype `0x88B6`, which the host discards. It is the intended
receiver, so nothing leaks.
**A machine behind the port still believes 1500.** A
bridge drops a frame too long for the port it leaves by, silently, with no ICMP. The operator must
lower the machine's MTU (DHCP option 26) or have the bridge node clamp TCP's MSS. wf-r5on should
clamp, which covers TCP only. UDP above the TAP's MTU still needs the lower MTU.

## 4. What it costs

Computed as design 70 §6 does: raw LoRa, SF7, 125 kHz, CR 4/5.

| | bytes added | airtime |
|---|---|---|
| unicast to or from a machine | 48: a node's 34, and 14 for the sealed marker and MACs. 36 with wf-h7sq | 0.02 s more than a node's own on each hop |
| announcing a machine | 0 | 0 |
| first contact | design 70's key swap and handshake, once for each pair of **nodes**, however many machines | 0.24 s for each swap message on each hop |
| idle | 0 | 0 |

wf-h7sq stops repeating the outer MACs, which are always the two nodes' own, so it needs no exception
for machines. The sealed ones stay: nothing else says which machine they are.

A bridged LAN's broadcasts all cross the mesh. That is true today and this does not change it.

## 5. Security

| | with this |
|---|---|
| a relay reads a bridged machine's unicast | no |
| a relay rewrites the MACs of a sealed frame | dropped by design 70's check. The machines' are sealed, so it cannot reach them or make a claim |
| a relay forges a hint | the sender seals for a bridge node that drops it, or for a dishonest one (below) |
| a member without the flag claims a machine | refused |
| a bridge node claims a node's MAC, or a machine behind the receiver | refused |
| a bridge node claims a machine in use | refused, alarm |
| a bridge node claims a machine first | **it reads that receiver's traffic to it** |
| a dishonest bridge node and its own machines | it reads all of it. It is the wire they hang on |
| someone on the bridged port | reads and sends what the port carries, as on any LAN |

A claim is never forwarded or stored beyond the node that made it from its own session, so it needs
no replay protection of its own. WireGuard's covers it.

## 6. Tests (red first)

- a unicast to a bridged machine arrives, through a relay that cannot read it, both ways;
- two machines behind two bridge nodes;
- the BATMAN destination and the outer MACs are the nodes'; the sealed MACs are the machines';
- a relay rewrites the outer MACs of a sealed frame: nothing is delivered and no claim is made;
- a host frame of type `0x88B6` is dropped, sealed or plain;
- each refusal of §3.2, one test each; a hint never displaces a claim;
- each ending of §3.3; traffic to a machine does not keep its claim;
- each table limit; a full claim table evicts nothing;
- one bridge node at its claim and address limits cannot fill the address table: another member and
  another bridge node still record theirs;
- `check`: a plain frame to a bridge node that does not answer still arrives;
- a machine quiet for 301 s, out of the bridge node's local table but within the sender's claim, is
  still reached; a sealed `dst` that is a node's MAC, or a group MAC, is dropped; a node without the
  flag drops every sealed `dst` that is not its own;
- the bridge flag survives a renewal;
- a member's certificate without the flag verifies on a build that does not know the flag;
- NixOS test: a namespace behind a bridge pings a namespace across the mesh.

## 7. Rejected

- **A list of machines in the advert.** The advert's signature does not cover its TVLVs, so the list
  would need its own, 64 B. One machine takes a lazy advert from 112 to 186 B, 0.19 to 0.30 s on
  LoRa, on every advert, idle or not. It does not fit BLE with a full certificate. Boards would parse
  a table they never use. And a signature proves who said it, not that it is true.
- **A query, "who has M?"** Flooded, it costs one transmission a node. The answer is the same
  unprovable claim the reply frame already carries.
- **The authority lists each bridge's machines.** The only thing that closes §5's first-claim row.
  Every new machine would need the authority. Worth adding if a mesh needs it: a signed list beats a
  claim, and nothing above changes.
- **Relays learn machine addresses,** as batman-adv's translation table does. Every node and board
  would hold every machine. Only the two ends need to.
- **One address for each machine computed from its node's key,** by NAT. Programs would lose the
  addresses they use today (design 70 §2).

## 8. Decisions

1. **Packets for a machine are addressed to its bridge node,** with the machine's MACs sealed inside.
2. **No announcement message.** Sealed frames claim, broadcasts hint.
3. **Only a certificate with the bridge flag may claim.** For Ben: the alternative is any member, with
   no change to the authority, and then every member can make §5's first claim.
4. **First claim holds; 10 minutes of silence ends it.**
5. **The TAP's MTU is 1452 on every node that encrypts** (1464 with wf-h7sq), from wf-f9l1 on.
   wf-t4nl keeps design 70's 1466.

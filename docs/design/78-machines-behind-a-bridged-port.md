# 78 — Machines behind a node, on an encrypted mesh

**Status:** Proposed. Merging accepts §8. It builds on design 79, which reaches a bridged machine
on a plain mesh, and extends design 70 §3.2 and §3.6.

**Scope:** `wayfinder-tap`'s encryptor (design 70 §3.2): what it seals, and what it may tell the
router's machine table (design 79 §3.1); one certificate flag bit. **Not touched:** design 79's
table, its addressing and its flood, routing messages, relays, boards, the certificate's layout.

---

## 1. Motivation

Design 79 reaches a machine bridged behind a node by addressing the packet to that node, from a
table any frame may teach. Encryption changes two things.

- **What is sealed.** Design 70 §3.2 seals `type payload` and leaves the Ethernet `dst` and `src`
  outside, where each may hold only one value: the receiver and the session's peer. A machine's MAC
  has no fixed value, so outside the seal a relay could hand a frame to another machine, or make up
  a source.
- **Who may teach the table.** On a plain mesh a forged source draws traffic to the wrong node, which
  could read it anyway. On an encrypted mesh, a forged "M is behind C" makes a sender seal M's
  traffic **for C**, so only a source the encryptor has authenticated may teach it.

## 2. Goals and non-goals

**Goals**

- A machine behind a bridge node talks to any TAP node, and to machines behind another bridge,
  sealed between the two nodes.
- A member cannot take a node's address, a machine in use, or a machine behind the node it lies to.
- No new message, and no airtime while idle.

**Non-goals**

- Encrypting the wire between the bridge node and its machine.
- Anything design 79 leaves out: two bridge nodes on one LAN, bridging behind a board.

## 3. Design

### 3.1 One sealed form: the whole frame

The encryptor seals the host's Ethernet frame **as it is**, `dst src type payload`, in the session
with the node that design 79's table (or the member table, for a node) names:

```
BATMAN unicast  dest = node A    ( A  B  0x88B6  WireGuard( M  N  type payload ) )
```

A and B are the two nodes; M and N are the inner `dst` and `src`, the nodes' own MACs or machines'.
There is **one form** for every sealed frame, node or machine, so the encryptor has no
machine-specific path: traffic between machines behind A and B rides the A–B session. It replaces
design 70's `type payload`, 12 bytes more (§3.6).

**The receive check.** Design 70 §3.2's check of the outer MACs does not change: `src` is the
session's peer and `dst` is this node. Then, inside the seal:

- the inner `src` is the peer, or a machine this peer may claim (§3.2). The encryptor then calls
  design 79's `learn(src, peer)`: this is the **claim**;
- the inner `dst` is this node, or, if this node has the bridge flag (§3.2), any unicast MAC that is
  not a node's. A `dst` with no local entry is delivered to the TAP all the same, and the bridge
  floods it, as design 79 §3.5;
- anything else is dropped and counted.

No claim and no delivery to a machine ever rests on a byte outside the seal.

### 3.2 Which feeders the router believes

With encryption on, `wayfinder-tap` sets the router's table to **authenticated feeders only**:

| feeder (design 79 §3.3) | encryption on |
|---|---|
| `handle_local`, a host frame from a local machine | kept: it is this node's own host |
| a delivered broadcast, `UnicastFrom` or tracked unicast | **ignored** |
| the encryptor, after a sealed frame passes §3.1 | the only remote feeder |

**Hints, argued again.** The earlier draft let a broadcast's originator "hint" whom to seal for. A
broadcast is authenticated only hop by hop (design 27), so any member can forge its originator, and
a hint that names a dishonest bridge node hands it the traffic. Design 79's flood makes the hint
unneeded: a unicast to a machine with no claim is flooded, design 27-sealed hop by hop, and the
machine's answer arrives sealed and claims. **No hints** (decision 2). The cost is in §5: such a
first frame is readable by members, not by outsiders.

A claim obeys design 79 §3.1's rules, and these on top:

1. **Only a bridge node.** A new certificate flag, `CERT_FLAG_BRIDGE` (`0x10`), set by the authority.
   The encryptor makes no claim for a peer without it. The operator names a bridge node when
   approving it: `wayfinderctl provider requests approve --mac … --bridge` (a `bridge` field on
   `ApproveCsrRequest`, beside `cert_ttl_secs`), or `--bridge` on the offline `cert issue` and
   `cert approve`. The authority records it on the issued row, beside `admin` and `viewer`, and
   renewal reads it back from that row, as it does the lifetime. So a renewal keeps the flag, and only
   revoking and enrolling again without `--bridge` removes it. The flags are already signed, old
   verifiers mask off unknown bits, and it costs no bytes. It also implies design 79's `bridge`
   setting.
2. **Never a node's MAC, a local machine's, or a group or zero MAC.** Design 79 §3.1 already refuses
   the node, group and zero MACs, and a held certificate's MAC counts as a node's. A **local entry**
   is refused however long it has been quiet: on an authenticated table, design 79 §3.1's 5 s hold
   does not apply. It would let a flagged node take a local machine M after 5 s of quiet with one
   sealed frame whose inner `src` is M. §3.1 delivers that frame to the TAP, the host's bridge learns
   M on the TAP port from it, and from then on the bridge sends every frame for M, from this node's
   host and from the other machines on its LAN, to the mesh, sealed for the dishonest node. That
   lasts until M speaks again, and can be repeated after every 5 s of quiet. A refused claim raises
   the alarm, and its frame is not delivered.
3. **First claim holds.** On an authenticated table, `learn` does not move a fresh entry to another
   originator, unlike design 79 §3.1's plain "moves". A sealed frame from another node with that
   source is refused and raises an alarm. The claim ends as design 79's entry does, after 300 s
   without a frame **from** the machine; frames sent to it do not count.
4. **Never evicted by another claim:** with the table, or a bridge node's 32, full, a new claim is
   refused with an alarm, instead of evicting. Filling the table takes 32 flagged nodes. **A local
   machine does evict:** a `learn` of a machine on this node's own port into a full table evicts the
   oldest claim, with an alarm, as design 79 §3.1 evicts the oldest remote entry. This node's own
   port is a fact, where a claim is a remote node's statement, and design 79's cap of 32 for each
   originator, this node included, means local machines push out at most 32 claims. A pushed-out
   machine is flooded to, sealed hop by hop, until its claim can be made again.

A claim also ends when its node is revoked, its certificate expires, its new certificate lacks the
flag, or the MAC turns up as a node's.

**What remains.** A dishonest bridge node can claim a machine the receiver has not heard from, or
whose claim has ended, and read what that receiver sends it. This is design 70 §3.6's first-claim
risk, limited to flagged nodes. A machine behind a port has no identity key, so there is no computed
address to fall back to. One that needs more than this should run a node.

**A machine that moves** from behind A to behind C is unreachable from a node holding A's claim for
up to 300 s. One that moves away from this node's own port is likewise unreachable from here until
its local entry ages, up to 300 s, since rule 2 refuses C's claim until then. A release message
from A would shorten the first, and is left out until someone moves machines.

### 3.3 Addresses

An address claim names the member and the machine. Members' own addresses keep design 70 §3.6's
table: 8 for each member, 1,024 in all. Machines' addresses have a table of their own in
`wayfinder-tap`, recorded only from a sealed frame that passed §3.1:

- at most 8 for each machine, and **128 for each bridge node** over all its machines;
- 4,096 in all, 128 for each of the 32 bridge nodes that fill the claim table. Under 140 kB full
  (estimated).

So no member can fill either table, and machines never take a member's 8. An address is freed with
its machine's claim.

### 3.4 Strict and check

- **`strict`:** as above. A unicast to a **machine** `dst`, one with no claim, is flooded (design
  79 §3.4), as design 27 seals every broadcast. A unicast to a **node** `dst` with no session yet is
  not flooded: it waits for the key swap or is dropped, as design 70 §3.2 says.
- **`check`:** a bridge node that does not answer the key swap gets plain frames, addressed to it by
  its claim if one exists, otherwise flooded. A plain frame claims nothing. A relay can rewrite a
  plain frame's MACs, as it can read all of it. That is what `check` allows.

### 3.5 A host frame of type `0x88B6`

`wayfinder-tap` drops a host frame of type `0x88B6`, sealed or plain. Design 70 §3.2 drops only the
plain one. With one sealed form the inner type cannot be confused with a marker, but a host frame of
the mesh's own sealed type has no business on the mesh either way.

### 3.6 MTU

The whole frame costs 12 bytes more than design 70's `type payload`, on every sealed frame, so the
TAP's MTU is **1454** (46 less than 1500) on every node that encrypts. With wf-h7sq, which stops
repeating the outer MACs, it is 1466. This replaces design 70 §3.2's "drops by 34" (decision 5).

**It takes effect with wf-f9l1, not wf-t4nl.** wf-t4nl (#743) ships design 70's form and 1466. The
two forms do not interoperate, so a mesh moves to the whole-frame form at once, with the same
rollout as design 70 §7. A machine reaches only nodes that have wf-f9l1.

A machine behind the port still believes 1500: design 79 §3.6's advice holds.

## 4. What it costs

Computed as design 70 §6 does: raw LoRa, SF7, 125 kHz, CR 4/5.

| | bytes added | airtime |
|---|---|---|
| any sealed unicast | 46: design 70's 34, and 12 for the inner MACs. 34 with wf-h7sq | 0.02 s more than design 70's on each hop |
| announcing a machine | 0 | 0 |
| first contact | design 70's key swap and handshake, once for each pair of **nodes**, however many machines | 0.24 s for each swap message on each hop |
| idle | 0 | 0 |

## 5. Security

| | with this |
|---|---|
| a relay reads a bridged machine's unicast | no, once it is claimed |
| a member reads a unicast to a machine with no claim yet | **yes**: it is flooded, sealed hop by hop only, usually one frame |
| a relay rewrites the MACs of a sealed frame | the outer ones fail design 70's check, the inner ones are sealed |
| anyone forges a broadcast's originator to steer a machine's traffic | ignored: broadcasts do not teach (§3.2) |
| a member without the flag claims a machine | refused |
| a bridge node claims a node's MAC, or a machine behind the receiver, quiet or not | refused, alarm |
| a bridge node claims a machine in use | refused, alarm |
| a bridge node claims a machine first | **it reads that receiver's traffic to it** |
| a dishonest bridge node and its own machines | it reads all of it. It is the wire they hang on |
| someone on the bridged port | reads and sends what the port carries, as on any LAN |

A claim is never forwarded or stored beyond the node that made it from its own session, so it needs
no replay protection of its own. WireGuard's covers it.

## 6. Tests (red first)

- a unicast to a bridged machine arrives, through a relay that cannot read it, both ways;
- two machines behind two bridge nodes share the nodes' one session;
- the BATMAN destination and the outer MACs are the nodes'; the inner MACs are sealed;
- a relay rewrites the outer MACs of a sealed frame: nothing is delivered and no claim is made;
- with encryption on, a broadcast, `UnicastFrom` or tracked unicast from a machine teaches the
  router nothing; a sealed frame does;
- a first unicast to an unclaimed machine floods, and the machine's answer claims it, after which
  nothing floods;
- each refusal of §3.2, one test each; a sealed frame from a flagged node whose inner `src` is a
  local entry quiet for 6 s is refused, raises the alarm and is not delivered to the TAP, and once
  that entry has aged out (300 s) the same frame claims; a claim is never evicted by another claim;
  with 32 flagged nodes at their cap, a new local machine evicts the oldest claim and raises the alarm, and 33 local
  machines evict at most 32 claims; a second node's frame from a claimed machine raises the alarm;
- with no session to a node `dst` yet, its unicast waits or is dropped and is never flooded;
- each ending of §3.2; traffic to a machine does not keep its claim;
- one bridge node at its claim and address limits cannot fill the address table;
- a machine quiet past its local entry's age, with its claim still held, is reached; an inner `dst`
  that is a node's MAC, or a group MAC, is dropped; a node without the flag drops every inner `dst`
  that is not its own;
- a host frame of type `0x88B6` is dropped, sealed or plain;
- `check`: a plain frame to a bridge node that does not answer still arrives;
- the bridge flag survives a renewal; a certificate without it verifies on a build that does not
  know the flag;
- NixOS test: a namespace behind a bridge pings a namespace across the mesh, encrypted.

## 7. Rejected

- **A second sealed form** for machines (`0x88B6 dst src type payload`), as the earlier draft had.
  Sealing the frame as it is carries the same MACs with no marker and no second path.
- **A list of machines in the advert.** The advert's signature does not cover its TVLVs, so the list
  would need its own, 64 B, on every advert, idle or not. A signature proves who said it, not that it
  is true.
- **Hints from broadcasts** (§3.2).
- **The authority lists each bridge's machines.** The only thing that closes §5's first-claim row,
  at the price of the authority for every new machine. Worth adding if a mesh needs it.
- **One address for each machine computed from its node's key,** by NAT. Programs would lose the
  addresses they use today (design 70 §2).

## 8. Decisions

1. **Seal the host's whole Ethernet frame,** one form for nodes and machines.
2. **With encryption on, only the encryptor teaches the router a remote machine,** and broadcasts
   do not hint.
3. **Only a certificate with the bridge flag may claim.** For Ben: the alternative is any member, with
   no change to the authority, and then every member can make §5's first claim.
4. **First claim holds; 300 s without a frame from the machine ends it; a claim is never evicted by
   another claim, only by a local machine; a claim never takes a local entry,** whose 5 s hold is
   design 79's plain table only.
5. **The TAP's MTU is 1454 on every node that encrypts** (1466 with wf-h7sq), from wf-f9l1 on.
   wf-t4nl keeps design 70's form and 1466.

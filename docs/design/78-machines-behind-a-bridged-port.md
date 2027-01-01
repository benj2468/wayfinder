# 78 — Reach machines bridged behind a node

**Status:** Proposed. Merging accepts §8. It extends design 70 §3.2 and §3.6, and corrects one
claim there (§1).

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

So the fix is needed in both modes: **address the packet to the bridge node, and leave the machine's
MAC in the frame inside.** The bridge node delivers it to its TAP and Linux does the rest.

```
BATMAN unicast  dest = node A    ( dst = M  src = B's host  0x88B6  WireGuard( type payload ) )
```

Relays route to A as to any node. The only new thing is a table on the sender: machine to node.

## 2. Goals and non-goals

**Goals**

- A machine behind a bridge node talks to any TAP node, and to machines behind another bridge.
- Unicast is sealed between the two nodes.
- A member cannot take a node's address, a machine in use, or a machine behind the node it lies to.
- No new message and no new airtime.

**Non-goals**

- Encrypting the wire between the bridge node and its machine.
- Two bridge nodes on one LAN. Broadcasts would loop, as they would today. One node for each LAN.
- Bridging through `RawL2Egress` or behind a board.

## 3. Design

### 3.1 The announcement is the traffic

A bridge node sends no list of machines. Two things it already sends say where a machine is:

| what arrives at node B | what B records | authenticated by |
|---|---|---|
| a sealed frame in the session with A, source M | a **claim**: M is behind A | the WireGuard session, and so A's signed key (design 70 §6) |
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
as a switch does. A MAC that only ever arrived from the mesh is not in it.

**The receive check of design 70 §3.2 becomes:**

- `src` is the session's peer, or a machine this peer may claim (§3.2). An unheld machine is claimed
  by this frame.
- `dst` is this node, or a machine in its local table.
- Anything else is dropped and counted.

### 3.2 Who may claim a MAC

A claim is A's word. Nothing can show which port a machine is on, so the rules limit who is believed
and what can be taken.

1. **Only a bridge node.** A new certificate flag, `CERT_FLAG_BRIDGE` (`0x10`), set by the authority
   at enrollment. Claims and hints from any other member are ignored. The flags are already signed,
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

**Addresses.** §3.6 allows 8 for each member. For a bridge it is 8 for each MAC, the node's own and
each claimed one. An address claim names the member and the machine.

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

- With a claim or a hint, the packet is addressed to the node in both modes.
- **`strict`:** with neither, unicast to an unknown MAC is handled as design 70 has it: dropped. It
  heals itself. Linux falls back to a broadcast ARP, and the reply is a claim.
- **`check`:** a bridge node that does not answer the key swap gets plain frames, **still addressed
  to it**. Only a hint can name it.
- **Encryption off:** out of scope. The same addressing would work from hints, but a hint would then
  be the only guard.

### 3.6 MTU

The TAP's MTU is 1466 (design 70: 34 less). **A machine behind the port still believes 1500.** A
bridge drops a frame too long for the port it leaves by, silently, with no ICMP. The operator must
lower the machine's MTU (DHCP option 26) or have the bridge node clamp TCP's MSS. wf-r5on should
clamp, which covers TCP only. UDP above 1466 still needs the lower MTU.

## 4. What it costs

Computed as design 70 §6 does: raw LoRa, SF7, 125 kHz, CR 4/5.

| | bytes added | airtime |
|---|---|---|
| unicast to or from a machine | 34, the same as a node's own. The machine's MACs are the ones already carried | as design 70 §4 |
| announcing a machine | 0 | 0 |
| first contact | design 70's key swap and handshake, once for each pair of **nodes**, however many machines | 0.24 s for each swap message on each hop |
| idle | 0 | 0 |

wf-h7sq, which stops repeating the MACs, must keep them when they are not the two nodes'.

A bridged LAN's broadcasts all cross the mesh. That is true today and this does not change it.

## 5. Security

| | with this |
|---|---|
| a relay reads a bridged machine's unicast | no |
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
- the BATMAN destination is the node; the inner MACs are the machines';
- each refusal of §3.2, one test each; a hint never displaces a claim;
- each ending of §3.3; traffic to a machine does not keep its claim;
- each table limit; a full claim table evicts nothing;
- `check`: a plain frame to a bridge node that does not answer still arrives;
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

1. **Packets for a machine are addressed to its bridge node.**
2. **No announcement message.** Sealed frames claim, broadcasts hint.
3. **Only a certificate with the bridge flag may claim.** For Ben: the alternative is any member, with
   no change to the authority, and then every member can make §5's first claim.
4. **First claim holds; 10 minutes of silence ends it.**

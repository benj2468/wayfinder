# 70 — Encrypt all traffic, behind one interface

**Status:** Accepted (merged in #601, revision 3, with §9's six decisions; §6's argument in #733).
Step 2 (§8) is implemented first, in #736. Revision 1 used the kernel's WireGuard and a second
interface, `wfe0`.

**Scope:** `wayfinder-tap` encrypts unicast end to end, on the interface it already has. Every node,
boards included, encrypts broadcast and multicast hop by hop, as design 27 specifies.
**Not touched:** routing messages, their format and their airtime, and the certificate.

---

## 1. Motivation

Wayfinder signs its routing messages but encrypts nothing, so every relay and anyone in radio range
can read what its users send. Broadcasts are not even checked: one mesh delivers and repeats
another's on a shared channel (wf-bc5t). Ben, 2026-12-27:

> It's important to me to keep everything behind a single interface, like how tailscale does.
> Whether that's wireguard or ipsec I don't care much. But the design should provide a path forward
> for multicast and other types of traffic. Broadcasts, since they are broadcasted hop by hop should
> just be encrypted hop by hop too!

## 2. Goals and non-goals

**Goals**

- One interface, `wayfinder0`. Programs keep the addresses they use today.
- Every frame carrying a user's data is encrypted: unicast, broadcast, multicast, IP or not.
- Unicast is encrypted end to end, with no kernel module, on any Linux. **Exception until wf-r5on:**
  the Orin uses `RawL2Egress`, so its unicast is encrypted hop by hop only. wf-r5on moves it to a
  TAP. Machines bridged behind a node's port are not reached end to end until wf-cl1m (§3.2).
- No additional airtime while idle.

**Non-goals**

- Hiding routing messages (§3.5 gives the cost).
- Hiding who talks to whom, when and how much.
- Meshes with no certificates. They have no keys to start from, and stay as they are.

## 3. Design

### 3.1 Two layers, one rule

| traffic | encrypted | who can read it |
|---|---|---|
| unicast between two nodes with a TAP, any protocol | end to end | the two ends |
| broadcast | hop by hop | every member, who are its audience |
| multicast | hop by hop | the group and the relays between (group keys later, §3.4) |
| unicast to or from a node whose egress is `RawL2Egress` (the Orin, until wf-r5on) | hop by hop | the relays on the path |
| routing messages | no, signed as today | anyone in range |

The rule every node applies: **a frame with user data that is not already sealed end to end is
encrypted for the next hop.** Nothing is encrypted twice.

### 3.2 Unicast: WireGuard's protocol, inside `wayfinder-tap`

`wayfinder-tap` already handles every frame between the TAP and the mesh. It now seals a unicast
frame for the member whose MAC is the destination, and that member opens it:

```
from the host     dst(6) src(6) type(2) payload
to the router     dst(6) src(6) 0x88B6  WireGuard data message( type(2) payload )
```

The second line is what BATMAN's unicast carries as its payload, the same over every link. Each
`LinkT` then frames the BATMAN packet its own way, as today.

- **0x88B6 is a constant** that marks a sealed frame, so a setting would only let two nodes
  disagree. Design 27 §4.2 uses the same number as a link frame's protocol, and both uses stand,
  because each is read at a different layer by a different reader:
  - *Link frame protocol* (design 27): read by the router's demultiplexer, beside BATMAN's `0x88B5`,
    on every frame a link delivers. The frame inside it, once opened, is the router's own: its
    `inner_proto` is `0x88B5`, never a host's type, because §3.1's rule wraps BATMAN packets, not host
    frames. A design-27 frame whose `inner_proto` is `0x88B6` would be design 27 inside design 27,
    which no node sends: it is dropped and counted.
  - *Inner type of a BATMAN unicast payload* (here): read only by `wayfinder-tap`, on a payload the
    router has delivered to this node. The router never reads that field, and `wayfinder-tap` never
    sees a link frame. At the link this frame's protocol is `0x88B5`, and §3.1's rule never wraps it
    again.

  IEEE's local experimental range has only `0x88B5` and `0x88B6`, and BATMAN has the first. Any other
  number would be one somebody else may use. A host frame of type `0x88B6` that would leave plain
  (`check`, or a `RawL2Egress` node) is dropped instead, so it is never taken for a sealed one.
- **No UDP, no outer IP, no port, no second interface.** A frame grows by 34 bytes: WireGuard's 32
  and the type that moved inside. The interface's MTU drops by 34.
- **Any protocol.** WireGuard's own checks accept only IP. The library we use, `gotatun-noise`, leaves
  those to its caller, so a whole frame fits (tried, §5).
- **WireGuard has its own key, signed by the node** (§6). Each node derives it from its identity
  seed and signs its public half with its identity key. Two nodes swap their signed keys once, before
  the first handshake (§6), and each checks the other's against the certificate it already holds. The certificate does
  not change. A member counts only once its own signed advert has verified. The mesh root key
  stays trusted, as today: whoever holds it can certify any MAC, and so take its traffic.
- **The MACs are checked on receive.** WireGuard authenticates only what it encrypts, so `dst` and
  `src` cross every relay unprotected, and design 27 does not cover them either (§3.1's rule). An
  opened frame is delivered only if `src` is the session's peer and `dst` is this node. Anything
  else is dropped and counted. This costs no bytes; wf-h7sq later stops sending the MACs at all.
- **Only members' own addresses.** Nothing on `main` knows which machine sits behind which node: a
  destination with no route is taken to be one hop away (`libs/wayfinder/src/lib.rs:3710`). So a
  machine bridged behind a node's TAP, such as one on the Orin's Ethernet port after wf-r5on, has no
  member to seal for. Under `strict` its unicast is dropped both ways; under `check` it goes plain and
  is counted. Reaching it needs a signed announcement of which node a machine is behind, with the same
  problem as §3.6 one layer down (a member could announce another's machine). That is wf-cl1m's own
  design.
- **Revoking** a member drops its session as soon as the revocation arrives (checked every second).
- **Never plain by accident.** With encryption on, a frame for a member with no session waits for
  the handshake or is dropped, and a unicast frame that comes from a member without end-to-end
  encryption is refused. Rollout: §7.
- **Unicast to a board's own address is dropped,** since a board never answers a handshake. That loses
  nothing: boards deliver no user frames. Mesh pings and management are not user frames and still work.
- **A clock that went back** makes a peer refuse the handshake. A session silent for over 180 s is
  reset, which clears that. WireGuard keeps the newest handshake time for each peer, not each
  session, so the reset rebuilds the whole peer state.
- **No padding.** WireGuard pads to 16 bytes to blur sizes. We skip it, for airtime.

**Which library.** Ben does not mind which protocol, so the choice is on what carries every frame with
the least code of ours:

| | carries | code we would own | reviewed |
|---|---|---|---|
| **`gotatun-noise`** (Mullvad's fork of `boringtun`) | any frame | the 34 bytes above | [audited 2026](https://github.com/mullvad/gotatun/blob/main/audits/2026-02-17-Assured.md), two low findings, fixed. 8 releases since August |
| `boringtun` (Cloudflare) | IP only | the same, and a way round its IP check | no release from July 2023 to January 2026 |
| `snow` (a Noise library) | any frame | session numbers, replay window, retries, re-keying: a protocol of our own | [audited 2024](https://github.com/mcginty/snow) |
| IPsec in the kernel | IP only | a key daemon, or no forward secrecy | yes, but each kernel must have it switched on |

`gotatun-noise` is recommended. Its licence is MPL-2.0: changes to its own files must be
published, and ours stay Apache-2.0. It became a separate crate, version 0.1.0, after the audit, so pin it.

### 3.3 Broadcast and multicast: design 27, for these frames only

Design 27 already specifies this layer, and most of its groundwork is done and measured. Each node
makes a random **sender key** at boot. It encrypts a broadcast once and transmits it once, and each
neighbour asks for the key the first time it needs it. The answer is wrapped with the secret the two
certificates already give. A relay opens the frame, then sends it on under its own key.

Hop by hop is right for broadcast. Every member receives it anyway, so no relay learns anything
extra. It also stops outsiders' broadcasts at the first hop, which fixes wf-bc5t. A key per
originator, shared with the whole mesh, would save the re-encryption but cost about 16 times the key
traffic: 476 kB against 28 kB for 32 nodes with 6 neighbours each and 3-hop paths (calculated).

What changes from design 27:

- **It covers the frames in §3.1's rule, not whole links.** Adverts, keep-alives and probes
  stay as they are. Design 27's problem with full certificates on BLE goes away with that, and a
  silent mesh sends nothing extra.
- **One setting for the node** (§7), not one for each link.
- **A certified neighbour's key is requested on the first unknown frame,** not the second. Waiting for
  a second costs another lost broadcast at every hop, and barely helps: an outsider who can forge one
  frame can forge two. What protects the channel is the limit below. A frame from a MAC with no
  verified certificate still triggers nothing. Design 27 §11's test "a single forged `NoSA` frame
  triggers no `KeyReq`" becomes that, and "a flood of them stays within the budget".
- **The limit, for each interface on a node:** a budget of one request and one answer for each
  certified neighbour, so that a rebooted node gets everyone's key at once. It refills by one of each every 5
  minutes. Neighbours whose key the node does not hold go first. On LoRa (SF7, 125 kHz) an
  outsider can then cause at most 0.8 s of airtime for each neighbour a node has, once, and 0.3% per node after
  that, or 1.5% for six nodes (calculated from design 27's largest messages: a 194-byte request and a
  278-byte answer). On UDP and Ethernet it refills by one a second. While an attack lasts, a new neighbour may join late. These are starting
  values: wf-b7rd checks them in the simulator.
- **A revocation the node had not seen refills that budget.** Every neighbour then changes its key at once,
  so without this, a second revocation soon after a first would leave a LoRa node with six neighbours
  waiting up to half an hour for the last key. An outsider cannot use it: only the authority can sign a
  revocation, and one already held refills nothing.
- **A key is forgotten when its neighbour's adverts time out,** not after an idle time (27 §9 left that
  value open). A neighbour that is only quiet keeps its key, so it costs no new exchange.
- **Design 27 §9's question about 802.15.4 adverts falls away,** since adverts are not covered.
- **Pre-shared keys are dropped** from the first version.
- **No ephemeral term in the first version** (27 §9). It would push a key message past BLE's limit.
  The cost is §6's last row.
- **No integrity-only mode** (27 §4.9). Nobody needs it yet. A mesh on bands that forbid encryption
  leaves it off.
- **§7 here replaces 27 §4.8 and §4.10** (settings for each link), and **§8 here replaces 27 §10's plan.**
- Everything else stands: message format, nonces, replay rules, re-keying after a revocation.

### 3.4 Multicast later: a key per group

Hop by hop, a relay outside the group can read the group's traffic. Closing that takes a key per
group, which is a later design of its own (wf-mc5e).[^group-keys]

[^group-keys]: The likely starting point, agreed with Ben: a node joins by itself, with a signed
    announcement. Each sender then gives it the sender's group key, encrypted to the key in the
    node's certificate, so a relay that has not joined cannot read the group. A dishonest member can
    still join, but only under its own name. For groups that must be private, the auth provider
    keeps a list of who may join; other groups need no setup there. The cost is one key message from
    each sender to each member.

### 3.5 Routing messages stay readable

Anyone in range can learn which nodes exist and how they connect, but cannot change it. Hiding it
is the same layer applied to more frames, 27 bytes each, and unlike the rest it costs airtime
all the time:

| frame | bytes | LoRa SF7, 125 kHz | 802.15.4 |
|---|---|---|---|
| advert, at its originator | 112 → 139 | +21% | +35%, two fragments for one |
| advert, forwarded | 122 → 149 | +19% | +17% |
| keep-alive (off by default) | 88 → 115 | +22% | +43%, two fragments for one |

(Sizes measured in design 27 §10.2, airtime calculated.) Not recommended. It can be switched on
later without another design.

### 3.6 Addresses

The host still picks the destination, from ARP. **ARP says who has an address, and nothing proves
it.** Any member can answer for another's address, and the traffic is then sealed for the liar. In
the trial a member that claimed the address first received and read the traffic.

1. **First claim holds.** A node remembers which member an address belongs to, refuses another's
   claim, refuses packets sent from it by anyone else, and raises an alarm. This stops a later theft,
   not a first one.
   - **A claim ends** when its member is revoked, when its adverts time out, or after 10 minutes with
     no traffic from that address. So a replaced node's address is free once the old node is off the
     mesh, and a moved DHCP lease within 10 minutes. The price: an address silent that long can be taken
     like one never claimed.
   - **At most 8 addresses for each member.** Further claims are refused with an alarm, so nobody can take a
     subnet. The table holds 8 for every member the node can track (128 on a host, so 1,024), and one member cannot fill it.
2. **Computed addresses cannot be taken.** Each node also gets an IPv6 address on the same interface,
   in `fd21:a70d:469e::/48`, from a hash of its identity key. `wayfinder-tap` answers the host's
   lookups for it itself, so nothing goes on the air and no other member can answer. An IPv4 one follows
   (wf-v4qa): 22 bits of the hash, with the authority refusing to enrol a node whose address is taken.

So **existing addresses are safe from relays that listen, and computed ones also from members that lie.**
An operator who wants the second uses the computed address, as Tailscale's users use `100.x` ones.

## 4. What it costs

| | bytes added | when |
|---|---|---|
| unicast | 34 a frame, whatever the number of hops | in use |
| first contact, unicast | the key swap (§6), two messages of 100 bytes, once for each pair of nodes per boot. Then 314 for each pair, again about every 2 minutes while they talk | in use |
| a receiver with nothing to send back | one 46-byte frame after 10 s | in use |
| broadcast, multicast | 27 a frame. A 70-byte ARP: +31% on LoRa, +30% on 802.15.4 | in use |
| first contact, broadcast | about 290 for each pair of neighbours per boot, 590 if certificates are missing | first broadcast |
| idle | 0 | |

Unicast could shrink by 12 more bytes: both MACs are repeated in a frame whose ends are known
(wf-h7sq). The hop-by-hop exchange sizes are design 27's specification, not measurements.

**Boards** only do the hop-by-hop half. Design 27 measured 2.9 kB of flash for the cipher. The key
exchange and tables are not built, so their size is unknown (tables about 2 kB of RAM on the WL55, estimated).
Time is estimated at 0.5 ms for a 512-byte frame at 64 MHz (wf-220 measures it).

**Boards without a random number generator:** only the STM32F411, which holds no
certificate and so cannot join an authenticated mesh today either. All others have one and
already draw from it at every boot.

## 5. What was tried

A trial inside `wayfinder-tap`, first with `boringtun` and then with `gotatun-noise`: real nodes A,
relay and B, in network namespaces on one machine. **Hop-by-hop encryption was not part of it.**
**Nor was the current §3.2 and §6:** the trial's WireGuard used the certificate's X25519 key, so
there was no key swap and no signed key, and it did not check the plain MACs on receive.

| question | result |
|---|---|
| one interface, existing IPv4 addresses | yes, up in 4 s |
| IPv6 to the computed address | yes, in a virtual machine |
| a frame that is not IP | delivered (`gotatun-noise`) |
| does the relay see the data? | no. Without encryption the same capture shows it |
| a 98-byte ping frame | 145 bytes on the link plain, 179 sealed |
| TCP through the relay, 3 runs each | 297 to 322 Mbit/s sealed, 268 to 290 plain: no cost seen, forwarding is the limit |
| against the kernel's WireGuard, in an emulated machine | both 4 Mbit/s |
| idle for 32 s, once a session has gone quiet | no sealed frame |
| revoke B | A drops it after 1 s |
| a member steals an address already in use | refused |
| a member claims an address first | **it reads the traffic** (§3.6) |

**One failure, explained:** the trial died with an illegal instruction on QEMU's most basic x86 CPU. The
cause is not `gotatun-noise` but `chacha20` 0.10.1, which it uses for random numbers and which needs
SSE4.1 without checking. Version 0.10.2 [fixes it](https://github.com/RustCrypto/stream-ciphers/pull/580),
and with it the same nodes work on that CPU. `main` had the same crash in `wayfinderctl` (#611).

**On ARM,** only the library was run, not a node: a handshake and four frames on an emulated Cortex-A53 and
A76. **Not tried:** radios, loss, many peers, a real ARM machine.

The patch, scripts and output are in `design-70/one-interface/` at commit `9158c006` on
`claude/project-thread-le752i`.

## 6. Security

| | before | with this |
|---|---|---|
| someone in range reads the data | yes | no |
| a relay reads unicast | yes | no |
| a relay reads broadcast | yes | yes, it is addressed to it |
| a relay outside a multicast group reads it | yes | yes, until §3.4 |
| an outsider injects a broadcast | yes | no |
| a member pretends to be another in unicast | yes | not from a computed address, nor from one claimed and in use |
| a member forges a neighbour's broadcast | yes | yes, every neighbour holds the sender's key |
| a revoked node reads new traffic | yes | no, once its neighbours have heard |
| a stolen identity opens recorded unicast | not applicable | no |
| a stolen identity opens recorded broadcasts | not applicable | yes, if the key exchange was recorded too (design 27 §3) |

**WireGuard gets its own key.** The certificate's X25519 key stays with design 27, which uses it
for per-hop tags and to wrap sender keys, under separate labels inside one protocol we own.
WireGuard does not share it: the Noise specification, which WireGuard is built on, says a static
key "should not be used outside of Noise" without careful analysis
([§14](https://noiseprotocol.org/noise.html)), and nobody independent has done that analysis for
ours.

- **The private key** is derived from the identity seed with its own label, so nothing new is stored.
- **The node signs** `SIG_DOMAIN_WG ‖ mesh_id ‖ mac ‖ ed_pubkey ‖ wg_pubkey` with its Ed25519
  identity key: 96 bytes with the signature. That key already signs adverts and renewals, each
  under its own domain prefix, and this is one more. The prefix must not be the start of any other
  message the key signs.
- **Two nodes swap signed keys end to end,** once per pair per boot, before the first handshake
  (below). Revoking the certificate revokes the key.
- **Boards are not touched.** They never make a WireGuard handshake, so they never need the key, and
  they relay the swap as any user frame, unread.

**The key swap.** Its two messages are user-plane frames between two `wayfinder-tap` nodes, carried
exactly like a sealed frame: inner type `0x88B6`, in a BATMAN unicast to the other member's MAC. Only
that member answers; a relay forwards both unread, so the router and boards do not change. They are
told from WireGuard's messages by the first 4 bytes, which in WireGuard are a type (1 to 4) and three
zeros:

```
KeyReq    0x10 0 0 0 ‖ wg_pubkey(32) ‖ signature(64)     100 bytes
KeyAns    0x11 0 0 0 ‖ wg_pubkey(32) ‖ signature(64)     100 bytes
```

- **Each carries the sender's own signed key,** so one exchange gives both sides the other's key, and
  a request that does not verify against the certificate of its `src` is dropped with no answer. An
  outsider cannot make one, only replay one it recorded. `mesh_id`, `mac` and `ed_pubkey` are not sent:
  they come from the certificate the receiver already holds for `src`. Any other first byte is dropped
  and counted, and so are both messages from a MAC with no verified certificate.
- **Airtime,** on raw LoRa (SF7, 125 kHz): 142 bytes on the air with the 42 bytes of link, BATMAN and
  inner headers, so 0.24 s for each message on each hop (calculated). On 802.15.4 it is two
  fragments, on extended BLE one.
- **What triggers a request:** a frame from the host for a member whose key this node does not hold,
  or a handshake from such a member. That handshake is dropped; the peer's WireGuard retries it after
  5 s, by which time the key is usually held.
- **Requests are limited.** One in flight per member, resent after 1 s, 2 s and 4 s, then given up
  4 s after the third resend, so 11 s after the first send. After that, at most one a minute to that member while triggers keep coming. A forged handshake can
  therefore cause four requests per member, then one a minute.
- **Answers are limited,** with §3.3's shape: a budget of one answer for each member the node tracks,
  so that a restarted mesh is answered at once, refilling by one a minute, and at most one answer to
  the same member every 10 s. An outsider replaying recorded requests can cause one answer per member
  once, then one a minute: 0.24 s per hop a minute on LoRa, 0.4%. On UDP and Ethernet it refills by
  one a second. A `KeyReq` from a member whose key is held still gets an answer within the budget, since
  it means the member rebooted.
- **The answer that comes back goes to whoever waited longest.** A verified request the budget
  cannot answer is remembered, one for each member, and when the budget refills it goes to the waiting
  member answered longest ago. Without that, an outsider replaying one member's recorded request every
  10 s took every refill, and a rebooted member was never answered (wf-w7vc). The airtime an outsider
  can cause does not change. A request from a member answered under 10 s ago is not remembered.
- **How long a rebooted member can still wait:** one refill for each tracked member whose recorded
  request the outsider replays, since answers go round the waiting members in turn and a replay of the
  rebooted member's own request puts it back at the end. With every member's request replayed, that is
  one refill per tracked member: N minutes on a radio link for N members, N seconds on UDP and
  Ethernet. On a LoRa segment of 10 members, up to 10 minutes; on a host at its 128-member limit, up to
  2 min 8 s over UDP (a 128-member LoRa segment does not fit its airtime anyway). Outside an attack, or
  with one recording, the wait is at most one refill.
- **No freshness in the request, for now** (Ben to confirm). The options were:
  1. *Accept the bound above* (recommended). No wire change, no new signature. The attack needs a
     recording of every member's request and a transmitter on the segment for as long as it lasts;
     what it buys is a delay, not a lockout, and the same transmitter can already jam the segment.
  2. *A challenge in the swap:* the answerer sends a nonce and answers only a request signed over it.
     A replay then causes nothing, but the swap grows from one exchange to two (0.48 s more airtime
     per hop on LoRa), every request costs a signature, and both messages change on the wire.
  3. *A signed time in the request:* members share no clock, so it cannot be checked. Not viable.
  4. *Drop a waiting request from a member proven to hold our key,* for example by an authenticated
     WireGuard packet after the request, as a `KeyAns` already does. No wire change, but it needs the
     caller to report it and only shrinks N to the members that are quiet, so it is not worth it
     until the bound is seen to matter.
- **While the swap waits,** frames for that member wait in a queue of 16 for each member, the
  oldest dropped when it is full. When the request gives up, the waiting frames are dropped and
  counted under `strict`, or sent plain under `check`, as for any member that does not answer (§7).
- **Held keys:** one for each member, so 128 on a host, about 13 kB. A key is forgotten with its
  member: when it is revoked or its adverts time out. A new `KeyReq` or `KeyAns` from a member replaces
  its key only if it verifies, and a changed key resets the session.

Rejected:

- **A second key in the certificate.** The certificate has a fixed layout, so the authority, every
  verifier and every board's firmware would change together, and every certificate would be
  reissued. It costs 32 bytes in every full certificate, which a forwarded one on BLE has no room
  for (it is exactly at the 270-byte limit), and boards would carry a key they never use.
- **A key computed from the certificate's** (`pk2 = t·pk`). The two keys' shared secrets differ by a
  public factor, so if one leaks so does the other. That separates nothing.

**The review (wf-k9rv).** Two questions: can the signed WireGuard key be confused with anything
else the identity key signs, and can anything design 27 derives from the certificate's X25519 key
help against anything else derived from it?

*The keys.* All three secrets come from the seed, each by its own function:

| key | derived as | used for |
|---|---|---|
| Ed25519 identity | `SHA-512(seed)`, as RFC 8032 | signing, below |
| X25519 of the certificate | `BLAKE2s("wayfinder-x25519-v1" ‖ seed)` (`key.rs`) | design 27 |
| X25519 of WireGuard | `BLAKE2s("wayfinder-wg-x25519-v1" ‖ seed)`, new | WireGuard only |

The two labels differ at byte 10 (`x`, `w`) and the seed is the same 32 bytes after each, so the two
inputs differ. With BLAKE2s and SHA-512 as random functions the three keys are independent. A leaked
private key gives none of the others, because each is a one-way function of the seed. This matters
most for WireGuard's key, which lives in `gotatun-noise`'s memory for a whole session.

*What the identity key signs.* Every message it signs, and its first bytes:

| message | starts with | where |
|---|---|---|
| OGM | `wf-ogm-sig-v2` | `wayfinder::auth` |
| keep-alive | `wf-keepalive-sig-v1` | `wayfinder::auth` |
| fan-out multicast | `wf-mcast-fanout-sig-v1` | `wayfinder::auth` |
| certificate request | `wf-certreq-sig-v1` | `wayfinder::auth` |
| renewal request | `wf-renewreq-sig-v1` | `wayfinder::auth` |
| key binding (design 75) | `wayfinder-key-binding-v1` | `wayfinder_auth::key` |
| management TLS 1.3 `CertificateVerify` | 64 bytes of `0x20` (RFC 8446 §4.4.3) | `wayfinder-tls-mgmt`, through rustls |
| **WireGuard key** | **`wf-wg-key-sig-v1`**, new | wf-70hk |

No prefix in this table is the start of another, and every signed message begins with its whole
prefix: the `wf-` ones differ at byte 3 (`o`, `k`, `m`, `c`, `r`, `w`), `wayfinder-` differs from
`wf-` at byte 1, and TLS's starts with a space. So two messages of different kinds always differ
within their prefixes, and an Ed25519 signature on one is, by unforgeability, no help in making one
on the other. Within its own kind the WireGuard message is fixed-length with no variable field,
`prefix(16) ‖ mesh_id(4) ‖ mac(6) ‖ ed_pubkey(32) ‖ wg_pubkey(32)`, so it has one reading.

Three things this rests on, which wf-70hk's test must hold to:

- **The table is complete.** The test lists every prefix from the constants themselves, not copies,
  and asserts no one is a prefix of another. A new signed message adds its constant there.
- **The root key is not an identity key.** Certificates and revocation records are signed by the
  root, and begin with their version byte (`1`, `2`). Neither is `w` or a space, so even a node
  whose seed were also the root would not collide. The firmware manifest is signed by its own key.
- **`wayfinder-py`'s `Keypair.sign`** signs any bytes, for the simulator's scenarios. It signs under
  a simulated identity and never runs on a node. It must not be exposed on a node's API.

*Design 27's use of the certificate's X25519 key.* It is used only through the pairwise key,
`W = BLAKE2s("wayfinder-pairwise-v1" ‖ DH)`, and `W` feeds two functions:

- the per-hop tag, `BLAKE2s("wayfinder-tag-v2" ‖ W ‖ counter ‖ …)[..16]`, published in every
  directed frame
- the wrapping key, `K_wrap = BLAKE2s-keyed(key = W, "wf-linksec-wrap-v1" ‖ …)`, never sent

They are different functions twice over. BLAKE2s in keyed mode puts the key length in its parameter
block, so it starts from a different state than the unkeyed hash the tag uses. And their inputs
start with different labels. With BLAKE2s as a pseudorandom function, any number of tags, at
counters an attacker picks, tell nothing about `K_wrap`, and a `K_wrap` that leaked (it is
single-use) tells nothing about any tag. BLAKE2 has no length extension, so putting `W` after the
label in the tag is a sound MAC. Neither output reveals `W` or the DH result. The two other labels
design 27 adds, `wf-linksec-psk-v1` and `wf-linksec-fpr`, apply to a pre-shared key or a sender
key, never to the X25519 key. WireGuard no longer touches this key, so none of this interacts with
Noise.

**Conclusion:** the prefix does not collide, and design 27's two outputs do not help against each
other. This is an argument from the standard assumptions (Ed25519 unforgeable, BLAKE2s and SHA-512
pseudorandom), not a proof, and it is not a review by a cryptographer.

Who checks it, for Ben to choose:

- **The written argument, checked by the principal engineer in review.** Free and quick, but not a cryptographer.
- **An outside cryptographer.** The real answer. Costs time or money.

Recommended: the first before step 2 merges, the second before a stable release.

The key now stays inside our process. Revision 1 gave it to the kernel, where `wg show` prints it.

## 7. Settings and rollout

```yaml
encryption: {}          # absent = off
  # mode: strict        # or check, while upgrading
```

- **`strict`:** user data that is not encrypted is neither sent nor accepted.
- **`check`:** for upgrading a mesh. A node encrypts to members that answer, sends plain to those that
  do not, and counts and reports what went plain. Once a member has encrypted, it is never sent plain again.
  "Has encrypted" means its signed key verified at this node. The record is in memory, so it lasts
  one boot, and holds `N` MACs; once it is full it fails closed, and nothing goes plain to anyone.
- **Key messages are verified however many arrive.** A `KeyReq` or `KeyAns` is not sealed, so a member
  can put another member's MAC in `src`. A limit on failed verifications per member would let it stop
  a node ever learning that member's key, which under `check` sends their traffic plain. A replay of
  the held pair is compared, not verified, so only a member's forgeries cost a verification.
- A node with no certificate refuses to start with it on.
- A `RawL2Egress` node cannot seal end to end, so it cannot take part in a `strict` mesh: its
  unicast is refused there. A mesh with one runs in `check`. A TAP egress has no such limit.
- Boards store the setting and take it over the management API. The WL55 has no management port, so it
  is built in.
- **Status**, over the management API: for each member whether its traffic is encrypted, last handshake,
  bytes. For each link, keys held and frames refused. No key is ever returned.

## 8. Build order

The epic is wf-w1rg. Each step is one bean and one PR.

| step | bean | contents | main tests |
|---|---|---|---|
| 1 | wf-k9rv | review of the signing prefix and design 27's labels. Step 2 waits for it | none. The answer goes into §6 |
| 2 | wf-70hk | WireGuard's own key, signed by the node (§6) | a key signed for another node, mesh or identity is refused. Fuzz target |
| 2 | wf-t4nl | unicast end to end on the TAP, computed IPv6 address, first claim holds. Waits for wf-70hk | the rows of §5, as tests. NixOS test |
| 3 | wf-l5cy | design 27's `wayfinder-linksec`: format, key exchange, replay | design 27 §11, fuzz targets |
| 4 | wf-b7rd | hop by hop for the frames of §3.1, in the router and all three drivers | a relayed broadcast is unreadable on every link. Another mesh's broadcast is refused (completes wf-bc5t) |
| 5 | wf-q8hw | boards: random source, flash, RAM, setting | footprint and stack budgets. A real board relays an ARP |
| 6 | wf-g3sx, wf-d8bw | status and CLI, then the dashboard | request table, CLI and dashboard tests |
| 7 | wf-h7sq | do not repeat the MAC addresses | round trip, fuzz target |
| 7 | wf-v4qa | computed IPv4 addresses | the authority refuses a taken one |
| 7 | wf-r5on, wf-c6nt, wf-z2wt | Orin (its own traffic), containers, website | |
| later | wf-cl1m | machines behind a node's bridged port (§3.2) | its own design |
| later | wf-mc5e | group keys for multicast | its own design |

Steps 1 and 3 can go in parallel. **Do not call the mesh encrypted before step 5**: until then
broadcasts are readable, and a board that relays them cannot join a `strict` mesh. **Do not call the
Orin's traffic end-to-end encrypted before wf-r5on.**

**PR #606** (the kernel's WireGuard and `wfe0`) should not merge. Step 2 reuses its member tracking, its
clock rule, its computed address, its router and key accessors and its NixOS test. The netlink code, the
UDP port and the Orin kernel change are dropped.

## 9. Decisions

1. **One interface, and WireGuard's protocol inside `wayfinder-tap`** through `gotatun-noise`. It adds a
   dependency under MPL-2.0. It reaches `main` only once a whole node has run on 64-bit ARM. If that
   fails, the fallback is `snow` (§3.2).
2. **Broadcast and multicast hop by hop**, with design 27's keys. Group keys for multicast follow.
3. **Routing messages stay readable** (§3.5).
4. **Existing addresses go by first claim**, and computed ones are the safe choice (§3.6).
5. **Off by default** until steps 1 to 5 are in and have run on boards.
6. **WireGuard gets its own key, signed by the node** (§6), not the certificate's. wf-k9rv checks the
   signing prefix, with the reviewer Ben picks in §6.

All six are accepted, as recommended. For §6's "who checks it": the principal engineer checked the
written argument against the code in #736's review (the prefix table, each message starting with its
whole prefix, the TLS 1.3 pin, the strict verify). The outside cryptographer is still owed before a
stable release.

## 10. Alternatives

- **The kernel's WireGuard and `wfe0`** (revision 1). Works, and built in PR #606. But it is a second
  interface with its own addresses, carries only IP unicast, and needs a kernel module the Orin's kernel lacks.
- **Everything hop by hop** (design 27 as written). One mechanism, but every relay reads everything.
- **Everything end to end.** Broadcast would need a copy for each member, or a key shared with the whole mesh (§3.3).
- **MACsec.** Hop by hop, Ethernet only, and Linux only.

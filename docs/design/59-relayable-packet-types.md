# 59 — Packet types an older node can relay

**Status:** Proposed. For wf-v7rn. Builds on #471 (wf-x7un), which is merged.
It should ship before the first new routed packet type, because it helps only
nodes built after it. Design 46 is being built now and adds four, so its packet
types (wf-hkix) should wait for this decision.

**Scope:** `libs/batman` (one constant range, one arm in `handle_rx`),
`libs/wayfinder` (the two link gates), the Wireshark dissector. **Not
touched:** any packet type that exists today, `BATMAN_VERSION`, the
authentication trailer, and design 46's own text (§7).

## 1. Motivation

A node that does not know a packet type cannot relay it. #471 made that
explicit: it drops the frame. Before #471 the frame was lost at the same
place, less cleanly. A relayed frame is addressed at the link layer to the next
hop, so the older relay saw its own address, and wrote the raw packet to its
own host.

So each new routed type works only on paths where every node has been upgraded.
Boards are reflashed by hand and are the last to be. Ben raised this on #471.

The relay does not need to understand a packet to pass it on. It needs three
things: that the packet is meant to be relayed at all, where it is going, and a
hop limit it can count down. This design makes those readable from the header
of a type the relay has never heard of.

## 2. Goals / non-goals

**Goals**

- A node relays a routed packet of a type it does not know, along the same path
  and under the same hop limit as a unicast.
- One such frame can never multiply, on any medium.
- An unknown packet never reaches a host's network device.

**Non-goals**

- **Nodes already deployed.** They lack the rule, so they keep dropping (or,
  before #471, storming). Only a reflash changes that.
- **Flooded and multicast types.** Relaying a flood safely needs duplicate
  suppression, and so state for a format the node cannot read (§8 B).
- **Telling a sender whether the destination knows the type.** That is for the
  feature that adds the type.

## 3. Design

### 3.1 The range

The first byte of a BATMAN packet is its type. Types `0x40` to `0x7f` are
**routed**. Every packet in that range starts with the header a unicast has
today:

```
byte 0     type      0x40..=0x7f
byte 1     version   BATMAN_VERSION
byte 2     ttl       counted down by each relay
bytes 3-8  dest      the node it is for
byte 9 on  whatever the type defines
```

A type in this range makes two promises:

1. Those nine bytes never move or change meaning.
2. **A relay changes nothing but `ttl`.** A type that needs each hop to write
   something, as `EchoRequest` counts its relays, cannot rely on it: an older
   relay will not do it. Nor can it assume that every relay looked inside.

Types outside the range keep today's rule: if unknown, drop. That is where
floods, link-local messages and anything with its own forwarding rule belong.

batman-adv has the same split, with the same numbers. Its packet types were
reordered so that a node can forward a unicast type it does not know:
`0x00`-`0x3f` is "local packets or special rules for handling", `0x40`-`0x7f`
is unicast and `0x80`-`0xff` is reserved
([commit a1f1ac5c4d04](https://googlers.googlesource.com/maze/linux/+/a1f1ac5c4d045a1adc6662346733a6db3aee5a9d%5E%21)).

### 3.2 What a node does with one it does not know

In `handle_rx`, where `from_u8` returns `None` and the byte is in the range:

| Case | Action |
|---|---|
| shorter than 9 bytes | drop |
| link address is not this node's own (overheard, or a link broadcast) | drop |
| `dest` is this node | drop: nothing here can read it, and it must not reach the host |
| `ttl` is 0 or 1 | drop |
| no live route to `dest` | drop |
| otherwise | send to the next hop with `ttl` one lower and every other byte unchanged |

The last three rows are what `handle_unicast` already does, so the relay half
of that function is shared rather than copied. The version check runs before
any of this, as it does for every type.

### 3.3 Why it cannot storm

The storm #471 fixed needed two things: a relay acting on frames addressed to
somebody else, and no hop limit. The second row removes the first and `ttl`
removes the second. Each frame produces at most one frame, addressed to one
next hop. A routing loop is bounded by `ttl`, exactly as for a unicast.

The link-broadcast half of that row matters. Without it, one frame sent to the
link broadcast address would be relayed by everyone who heard it.

### 3.4 On an authenticated mesh

Nothing changes. `required_proof` (`libs/wayfinder-driver-core/src/lib.rs`)
already demands a pairwise tag on a type it does not recognise, on receive and
on transmit alike. So a relay checks the previous hop's tag, removes it, and
tags the frame for the next hop. An outsider cannot inject one. A member can,
which gives it nothing that sending unicasts does not.

A new type in the range must therefore use the pairwise tag. One that needed a
different proof (as `Mcast` does) would be dropped by an older relay, so it
belongs outside the range.

### 3.5 Links that carry no data

An operator can turn data off on a link (`tx_data`, `rx_data`). An older node
cannot tell whether an unknown type is data or control, so it treats the whole
range as data, in `link_may_tx` and in the receive gate. The cost of guessing
wrong this way is a control packet that does not cross such a link. The other
way spends airtime the operator asked to keep quiet.

### 3.6 Seeing it

A mesh of mixed versions should be visible. The router keeps one decayed rate,
`unknown_type_rate`: frames per second whose type this node does not know,
relayed or dropped. Zero on a mesh where every node is up to date. It goes
through the management API as `add-metric` describes.

## 4. Costs and limits

- **Range used up:** 64 routed types. There are 14 types of every kind today.
- **Flash:** one arm and two gate checks. To be measured by CI's `footprint`
  job, not guessed here.
- **A hop spends airtime on a packet it cannot judge.** It already does this for
  every unicast, whose contents it does not read either.
- **The destination still has to know the type.** If it does not, the packet
  crosses the mesh and is dropped at the end.

## 5. Tests

Each written first, and red on #471's code unless noted.

1. An unknown type in the range crosses a relay byte for byte, except `ttl`.
2. Three nodes in a line, with the middle one unaware of the type: the packet
   arrives at the far end. On an open mesh, and on an authenticated one.
3. On a shared channel of six nodes, one such frame produces at most one relay
   per hop, whether addressed to a node or to the link broadcast address.
4. With a forced routing loop it stops after `ttl` hops.
5. Addressed to this node, it is dropped and nothing reaches the host.
6. Types `0x0f` and `0x80` are still dropped. (Green already: it pins #471.)
7. On a link with `tx_data` off it is not sent.
8. Every truncation of a frame in the range is dropped without a panic.

## 6. Rollout

One PR, before design 46's packet types. It changes what a node does with bytes that nobody sends
yet, so there is no order to upgrade in and nothing to turn on. Its value is
the time it is deployed before the first type in the range is.

## 7. Effect on other designs

Two proposed designs both claim type `0x0f`: 46 for `UnicastTracked` and 53
for `ChannelState`. Whichever ships second would have hit it.

- **Design 46** plans four routed types, `0x0f` to `0x12`. All four already
  start with this header, and a relay changes only `ttl` (§3.1 there). If this
  design is accepted they become `0x40` to `0x43`, in the PR that adds them
  (wf-hkix). Nothing else in design 46 changes. That clears the clash and lets
  tracked data cross a relay that predates it.
- **Design 53**'s `ChannelState` is link-local and never relayed, so `0x0f` is
  right for it and stays.

## 8. Alternatives considered

- **A. Relay every unknown type by its link address**, as before #471. That is
  the storm, and it never got a packet past one relay.
- **B. A second range for floods.** Needs `(orig, seqno)` at fixed offsets and
  a duplicate table shared by types the node cannot tell apart. One new type
  could then crowd out another. No planned type needs it, and `0x80`-`0xff`
  stays free for it.
- **C. A flag bit in the version byte.** Older nodes check that byte for
  equality, so every one of them would drop the frame.
- **D. Carry new messages inside a unicast.** An older relay passes them
  already, today. But an older *destination* hands the contents to its host as
  if they were a network frame, and the traffic can no longer be told apart
  from data, which is why `CertReq` and its successors are types of their own.
- **E. Renumber today's routed types into the range.** batman-adv did. Here it
  would break every deployed node to gain nothing: all nodes know those types.
- **F. Bump `BATMAN_VERSION` with each new type.** Splits the mesh in two for
  as long as the upgrade takes.

## 9. Decisions for Ben

1. **Whether to have the range.** **Recommendation:** yes, and before any new
   routed type. The alternative is upgrading every node on a path before
   turning a feature on.
2. **`0x40` to `0x7f`.** **Recommendation:** yes, matching batman-adv.
3. **Treat the range as data on a link with data turned off** (§3.5).
   **Recommendation:** yes.
4. **Design 46's four types take `0x40` to `0x43`** instead of `0x0f` to `0x12`
   (§7). **Recommendation:** yes. Changing them is free until they ship.

## 10. Key file map

- `libs/batman/src/wire.rs`: the range constant and its two promises, beside
  `BatmanPacketType`.
- `libs/batman/src/engine.rs`: `handle_rx`'s `None` arm, and the relay half of
  `handle_unicast`, shared.
- `libs/wayfinder/src/lib.rs`: `link_may_tx`, the `rx_data` gate in
  `handle_batman_frame`, and the rate. Both gates see only
  `Option<BatmanPacketType>` today, so they need the raw type byte as well.
- `libs/wayfinder-shark/wayfinder.lua`: show the common header for an unknown
  type in the range.
- `libs/wayfinder-tick-driver/src/lib.rs`: the shared-channel test, beside
  #471's.

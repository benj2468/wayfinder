# Design: send on the faster of two links to a neighbour

**Status:** Implemented with this document (wf-k7rq). Ben approved the work on
2026-12-21; the choices in §8 are for his review.

**Scope:** which interface a frame to a one-hop neighbour leaves on:
`LinkQualityTable` and `CentralRouter::interface_toward` in `libs/wayfinder`,
one provided method on `LinkT` that each carrier answers, an optional `speed`
in a host link's config, and which links a next-hop challenge goes out on
(`poll_due_challenges` in `libs/wayfinder-driver-core`). No wire change, and no
change to next-hop selection, TQ or the proof itself (`auth/proof.rs`).

## 1. Motivation

When a neighbour was heard on two interfaces, an open mesh sent on the one with
the better measured signal. Raw L2 and UDP measure none, and "no measurement"
ranked below every measurement. So a neighbour on both Ethernet and LoRa was
sent to over LoRa, at a few kbit/s, however weak the LoRa signal was.

Reporting a signal from the fast link would not fix it: signal strength is not
comparable between two kinds of radio.

An authenticated mesh sends where the neighbour last answered a next-hop
challenge. The challenge went out every link at once and the first answer won,
so the choice was a race. In the test harness, where every link takes the same
time, LoRa won it.

## 2. Goals and non-goals

- A fast link that works carries the traffic, on both kinds of mesh.
- When it goes quiet or is nearly dead, traffic moves to the slow link, and
  back when it recovers.
- Two links of the same speed are chosen between by signal, as before.
- **Not here:** choosing between different *next hops* by speed. TQ decides
  that and does not know speed either; designs 34 and 41 own that ranking.
- **Not here:** sending small traffic over the slow link on purpose (wf-wa92).

## 3. Open mesh: the ranking

A link has one of three speeds: `Slow` (under about 100 kbit/s), `Medium` and
`Fast` (above about 2 Mbit/s). The carrier declares it through `LinkT::speed`:

| carrier | speed |
|---|---|
| LoRa (RYLR998, raw PHY), BLE advertising | `Slow` |
| IEEE 802.15.4, and any link that declares nothing | `Medium` |
| raw L2, raw IP, UDP, USB Ethernet | `Fast` |

A host operator overrides it with `speed: slow` on the link, for a carrier that
cannot know what it runs over: UDP over a satellite modem, or raw L2 on a slow
radio.

Among the interfaces the neighbour was heard on (and, as before, has shown it
hears us on), the best is the highest by, in order:

1. **Still heard.** Something arrived from the neighbour there within three of
   that interface's `i_max`. Trickle never waits longer than one `i_max`, so
   two losses in a row are forgiven. At the default 32 s that is 96 s.
2. **Speed.** A link whose measured quality is below 32 of 255 (about -111 dBm
   on the default curve) counts as `Slow`, so a nearly dead fast link loses to
   a slow one that works.
3. **Measured quality**, with none below any.

A neighbour quiet everywhere is still sent to; the rules rank and never
exclude.

This is a total order, so the answer does not depend on the order rows were
added. A rule comparing two links at a time ("three times faster wins unless
20 dB weaker") would not be.

## 4. Authenticated mesh: where the challenge goes

The interface still comes from the proof alone. The link-quality table is
written before a frame is authenticated, so anyone who forges a source address
can write it, and it must not outrank a proof. Until a neighbour has a proof, frames
to it (a certificate request, for example) still leave by that table, so there
speed is ignored: otherwise one forged frame on an unmeasured fast link would
pull them off the link the neighbour is on.

What changes is where the challenge is sent. The first of a round goes only to
the fastest links that may carry data. If it goes unanswered, the retry, one
`i_min` later, goes to every link as before. The neighbour therefore answers on
the fast link if it can, and on the slow one if it cannot. A proof is renewed
every longest `i_max`, so that is how long a move takes in either direction.

**Security.** The links chosen depend on this node's own configuration and on
whether the last challenge was answered, never on where a frame claiming to be
from the neighbour was heard. A forger cannot steer the challenge. An outsider
who suppresses the fast link moves traffic to the slow one, which is the
fallback working. One nonce is still accepted once, on one interface.
Relaying a challenge between two places (design 09's wormhole) is neither
prevented nor made possible by this.

**Cost.** On a node with links of different speeds, a neighbour reachable only
over a slower one is proven one `i_min` later (1 s by default), and each
renewal takes two rounds. The slow link carries the same number of challenges
as before, or fewer for neighbours that answer on the fast one. A node whose
links are all one speed behaves exactly as before.

## 5. Edge cases

- **The two ends set different `i_max` on one link.** This node judges quiet by
  its own. A neighbour whose OGMs come more than three times slower than this
  node expects flaps to the slow link between them. Nothing is lost.
- **A neighbour that sends no OGMs on the fast link** (`tx_ogm` off) is quiet
  there unless data flows, and is sent to over the slow one, as before.
- **Clock wrap.** Rows now carry a four-byte stamp that is only valid for 24.8
  days, so a row silent for a day is dropped.
- **A full table** evicts rows with no measurement first, which are the fast
  links'. That predates this design and is filed as wf-e7q2.
- **One lost answer** on the fast link leaves traffic on the slow one until the
  next renewal.

## 6. Cost on a board

One byte per interface and four per link-quality row. On the WL55 relay, the
tightest board: 64 bytes of statics and about 0.9 KB of code by symbol size.
The deepest stack chain grew 8 bytes, and stays at 54% of its region.

## 7. Alternatives

- **A bit rate instead of three classes.** It would decide between 10 and 11
  Mbit/s, where signal is the better guide, and no carrier here knows its real
  rate.
- **Measuring the rate.** An idle mesh carries only OGMs, too few and too small
  to time, and probing spends the airtime this saves.
- **Accepting an answer on every link and picking the fastest.** With one nonce
  per round, an outsider could repeat a LoRa answer onto a fast link and pull
  the traffic there. It would need a nonce per link.

## 8. Choices to review

1. **The three classes and their defaults.** All IP and Ethernet carriers count
   as fast unless config says otherwise.
2. **Three `i_max` before a link is quiet.** Two moves sooner and flaps on one
   more loss. Keep-alives could make it faster still; they are off by default.
3. **The quality floor of 32.** It is on the LoRa-tuned default curve. No fast
   carrier reports signal today, so nothing reaches it yet. A Wi-Fi driver that
   does must map its own scale, as `LinkMetrics::quality` already requires.

# Design: learn how fast a link to a neighbour is

**Status:** Proposed. Ben asked for it on 2026-12-22, after design 52: "I would
much rather it be a 'learned' speed rather than hard coded". Builds on design
52 and lands after it.

**Scope:** how `CentralRouter` (`libs/wayfinder`) decides the `LinkSpeed` it
ranks interfaces by. A longer body on the existing next-hop challenge, an
answer to it on open meshes, and the timing of both. **Not touched:** next-hop
selection and TQ, the proof's meaning and schedule, and the ranking order of
design 52 §3.

## 1. Motivation

Design 52 has each carrier declare one of three speeds. That is right for LoRa,
whose rate its settings fix. It is wrong for a UDP link, which knows nothing
about what carries it. Ben's example: UDP over a Silvus radio is fast when the
peers are close and slow when they are far apart. Declared `Fast`, it holds the
traffic even when it has fallen below the LoRa link beside it.

The rate also differs per peer. One UDP interface on such a radio reaches a
near neighbour quickly and a far one slowly, so one speed per interface is the
wrong shape.

## 2. Goals and non-goals

- The speed used is per neighbour and per interface, and follows the link as it
  changes, in both directions.
- Nothing is sent on LoRa for this, and nothing at all where the result could
  not change a choice.
- A forged or repeated frame can never make a link look better than its
  declaration, and on an authenticated mesh cannot move traffic at all.
- A neighbour running older software is treated exactly as in design 52.
- **Not here:** telling two links apart when both are above about 1 Mbit/s. The
  method cannot (§4). Two such links stay tied, as in design 52.
- **Not here:** choosing between different next hops by speed.

## 3. Design

### 3.1 The probe is the challenge we already send

The next-hop challenge is one small frame, answered at once on the interface it
arrived on. That pinned round trip is what a speed check needs. It is only too
small: about 70 bytes take 28 ms at 20 kbit/s and 0.1 ms at 5 Mbit/s, which is
lost in ordinary delay.

So a **speed check** sends the challenge twice on one interface: once as it is
today, and, when that is answered, once padded to a 1,200-byte frame. The
answer is small both times. Waiting for the medium, the radio's own delay, the
other node's loop and the answer's trip back are in both round trips, so the
difference is the time 1,130 more bytes took:

| rate | extra time |
|---|---|
| 5 kbit/s | 1.8 s |
| 20 kbit/s | 452 ms |
| 500 kbit/s | 18 ms |
| 5 Mbit/s | 1.8 ms |

Only the asking node's clock is used. Timing needs no agreement between nodes
and no report that has to be believed. 1,200 bytes fits a tunnel whose MTU is
1,280.

**Wire.** No new packet type.

- `NextHopChallenge` (0x08): the body is the 16-byte nonce, then optionally
  zero padding. The responder uses the first 16 bytes and ignores the rest.
- `NextHopResponse` (0x09): unchanged on an authenticated mesh. On an open
  mesh, which has no keys, the body is the nonce itself, sent back.

On an authenticated mesh the challenge's pairwise trailer already covers the
whole frame, padding included, and is checked before the challenge is
answered. So the answer cannot leave before the last padding byte arrives.

**It is a separate exchange from the proof.** It uses the same frames and code
but its own nonces, it goes out one interface, and its answer never credits a
proof. Sharing the proof's own frames would save one small frame, and break two
things: a proof records the interface it was answered on, so checking whether a
slow link had recovered would itself move the traffic there; and design 52
sends proofs only on the fastest links, so a link found slow would never be
timed again.

### 3.2 When a check runs

A link can be checked when all of these hold:

1. Its carrier says its speed is not its own to know. That is a new provided
   method, `LinkT::speed_varies() -> bool`, default `false`; UDP, raw IP and
   raw L2 return `true`. LoRa, BLE, 802.15.4 and USB do not.
2. The operator has not set `speed:` on it. A configured speed is an override
   and stays fixed.
3. The neighbour is also heard on another interface that may carry data, and
   finding this link slower would change which one is used.

Checks run every 30 s (±10%) per such link, one at a time across the node. When
a reading disagrees with the speed in use, three more follow one second apart,
and the four are judged together. An unanswered frame is given up after 10 s
and gives no reading.

### 3.3 Judging four readings

Take the smallest small round trip and the smallest padded one; `extra` is
their difference. `noise` is how far the second smallest of each lies above the
smallest, added together. A change needs the noise not to matter:

- **Down to `Slow`** when `extra - noise` is at least 452 ms (under 20 kbit/s).
- **Down to `Medium`** when it is at least 18 ms (under 500 kbit/s).
- **Up from `Slow`** when `extra + noise` is at most 226 ms (over 40 kbit/s).
- **Up to `Fast`** when it is at most 9 ms (over 1 Mbit/s).
- Anything else changes nothing.

The gap between each pair is what stops flapping.

`Slow` therefore means "no better than LoRa" here, and not design 52's "under
100 kbit/s". A 50 kbit/s link is still about ten times LoRa and must not tie
with it. No carrier declares a speed between the two, so the enum's
documentation can move to 20 kbit/s with nothing else changing.

### 3.4 What the speed in use is

`speed(neighbour, interface) = min(declared, learned)`.

The declaration is the starting value, the fallback, and the **ceiling**.
Learning only ever lowers it, and lets it come back. This is what keeps the
security argument short (§6), and it costs nothing in Ben's case, since UDP
declares `Fast`. A new driver for a varying link should declare the best it can
do.

It feeds both places design 52 reads a speed: `interface_toward` on an open
mesh, and `challenge_covers` on an authenticated one, where it decides which
links the proof is offered on. When a neighbour's learned speed changes, its
proof becomes due at once, so traffic moves within a round trip or two rather
than after the longest `i_max`.

A learned speed is dropped, back to the declaration, with its link-quality row.
It is otherwise kept: a slow link that stops answering stays slow, and design
52's silence rule covers one that dies.

### 3.5 State

The learned speed is one byte on the link-quality row. The check in progress is
one struct for the whole node: neighbour, interface, nonce, when it was sent
and four pairs of times, about 64 bytes. It lives in `CentralRouter`, not a
driver, so every shell has it. No board has a carrier that qualifies today, so
no board sends one, but every node answers.

## 4. Does it work: a simulation

A model, not a radio. §3.3's rule judged 3,000 sets of four readings per rate,
load and link type, over three types of link: a plain serial one, a slotted
radio that owns one 5 ms slot in four and always waits for it, and a
long-distance path with 30 ms each way and uneven delay. The far node answers
within a few ms and is 50 ms late once in fifty. The model and its commands are on
`agent/routing/learned-link-speed-measure`.

| link's true rate | its other traffic | what the rule says |
|---|---|---|
| 5 to 15 kbit/s | none | `Slow`, every time |
| 5 to 15 kbit/s | 30% of capacity | `Slow`, 91 to 98% of attempts |
| 5 to 15 kbit/s | 70% | `Slow`, 40 to 62% |
| 5 to 15 kbit/s | 130% (overloaded) | `Slow`, 9 to 21% |
| 50 kbit/s | any | wrongly `Slow`, at most 0.5% |
| 100 kbit/s and up | any | wrongly `Slow`, at most 0.1% |
| 5 and 30 Mbit/s | any | wrongly `Medium`, at most 0.1% |

Over time, on the first two types, with nothing else on the link:

- A link that drops suddenly from 20 Mbit/s to 8 kbit/s is found slow in 24 s
  at the median and 38 s at the 95th percentile.
- A drive away and back over ten minutes gives one spell of `Slow` in every one
  of 4,000 runs.
- A steady link at 5 or 20 Mbit/s changes at most about 0.1 times an hour.
  Acting on single readings instead gives 4 to 20.
- **The worst case still flaps.** A link sitting right at a threshold, with its
  rate redrawn every 10 s, changes 9 to 20 times an hour. Each change costs
  one proof round. A growing hold time cut this by about a third in the same
  model, which did not seem worth its state.

What this says about the method:

- **It answers the question that matters most, and safely.** "Is this worse
  than LoRa" is a difference of half a second, far above any delay.
- **It cannot rank fast links.** At 5 Mbit/s the signal is 1.8 ms and a slotted
  radio's wait is 20 ms. That is why the upper threshold is 500 kbit/s and not
  design 52's 2 Mbit/s: with the line at 2 Mbit/s, single readings put a 5 Mbit/s
  slotted link below it about a third of the time.
- **It is weak on an overloaded link.** The queue swamps the reading, so the
  rule mostly gives no verdict and the traffic stays, for minutes at a time.
  The model also lets every probe through, where a full queue would drop some,
  so real results will be worse. §8 is the fix.

## 5. Edge cases

- **A neighbour on older software** ignores a padded challenge (its length
  check refuses it) and, on an open mesh, any challenge. No answer, no reading,
  so design 52's behaviour. Nothing is flooded: the type is already known to
  every node.
- **A neighbour that cannot receive 1,200 bytes**, which is every board today
  (their frame limit is 512), likewise never answers. See §9.4.
- **A path that drops large frames** gives small answers and no padded ones. If
  the neighbour has answered a padded challenge on that link before, four in a
  row count as a `Slow` verdict, since full-size data is being lost too. If it
  never has, it cannot be told from older software and changes nothing.
- **A link so slow that 1,200 bytes takes over 10 s** (under 1 kbit/s) is the
  same case.
- **High but steady delay**, such as a satellite, is in both round trips and
  cancels.
- **Many neighbours on one interface** are checked in turn. With many slow ones
  at once, one at a time stretches each one's interval past 30 s.
- **The two directions differ.** Only the outgoing one is measured, which is
  the one being chosen. Each node decides for itself.

## 6. Security

**Authenticated mesh.** Both frames carry the pairwise tag, and an answer must
be over a nonce this node just issued, so only that neighbour can produce one.
Whoever can only listen or inject learns and changes nothing. Whoever can delay
or drop frames on the link can:

- delay padded frames, so the link looks slow and traffic moves to the other
  one. Dropping the proof there already does that (design 52 §4).
- delay small ones, so a slow link looks fast. The ceiling limits that to the
  declared speed, which is where design 52 always is.

A neighbour can also lie by answering late. It is a member already carrying our
traffic, and could simply drop it. A check never credits a proof, moves a
replay counter or uses the proof's nonce, so the proof's guarantees do not
change. That separation deserves the security engineer's review.

**Open mesh.** Anyone in range can hear the nonce and answer first. An early
answer to the padded frame hides slowness, which the ceiling again limits to
the declared speed. An early answer to the small one makes the difference too
big by the path's own delay, so on a link with a long delay it can make a good
link look slow and move traffic to the other one. An open mesh has no defence
against a forger in range today either: a forged source address already steers
the same table. This adds no new kind of harm, but it is not proof against one.

**Answering costs little.** An answer is no larger than what asked for it, goes
to one neighbour, and is never relayed.

## 7. Cost on the air, and what to show

A check is about 1,400 bytes per 30 s per neighbour that has a real choice of
link: 0.4 kbit/s, or 4% of a link that has fallen to 10 kbit/s. LoRa carries
none of it. This matters because ordinary challenges have been measured at up
to 18% of a LoRa hub's airtime (wf-346); this design does not add to that, or
fix it.

**Observability.** Extend wf-s4mb, which shows a link's speed in the management
API, to report declared speed, speed in use, the last `extra` and its age per
neighbour and interface. A change is logged at `debug!`. A link held below its
declaration for long is something an operator would want to see in the dashboard.

## 8. Overloaded links: use the traffic itself (second step)

A busy link needs no probe, because its own traffic shows what it carries.
Design 36 (accepted, not built) has the neighbour report, in the proof's
tagged answer, how many of our frames it accepted. Accepted frames over the
time between two answers, times the average size we sent, is the rate actually
delivered:

- over 40 kbit/s delivered proves the link is not `Slow`, with no probe at all;
- under 20 kbit/s delivered while much more was sent means it is.

So probes cover the idle link and counts cover the busy one. This waits for
design 36. It needs no wire change beyond that design's, and gives nothing on
an open mesh, whose answers carry no count.

## 9. Open decisions

1. **Pad the existing challenge, or add a probe type?** *Recommended: pad it.*
   Older nodes already ignore it safely, and tagging, pinning and the one-hop
   rule come with it.
2. **May learning raise a speed above the declaration?** *Recommended: no*
   (§3.4). Allowing it would need a second rule against forged fast answers.
3. **Does `speed:` in config switch learning off for that link?**
   *Recommended: yes.* It is the way out if learning misjudges a radio.
4. **Should a board be able to answer?** *Recommended: not yet.* No board has a
   link of unknown speed. If one gains such a link, pad to 500 bytes there:
   enough to find `Slow` (0.17 s at 20 kbit/s), though not `Medium`.
5. **Every 30 s?** *Recommended: yes, to start.* Halving it halves the time to
   notice and doubles the airtime.
6. **Build step two with step one?** *Recommended: no.* Step one is useful
   alone and design 36 has its own schedule.

## 10. Alternatives

- **Ask the radio.** The best answer where it exists, and the only one that
  could rank two fast links. DLEP ([RFC 8175](https://www.rfc-editor.org/rfc/rfc8175.html))
  is a standard for a radio to tell its router the data rate to each
  destination, and Linux reports it per Wi-Fi peer. I found no public
  documentation that Silvus offers either, so it needs their manual or a radio
  to check. It fits this design as another source for the learned speed.
- **What batman-adv does.** B.A.T.M.A.N. V [takes the rate](https://zircon-guest.googlesource.com/third_party/linux/+/refs/heads/linux-6.18.y/net/batman-adv/bat_v_elp.c)
  from an override, then the Wi-Fi driver, then the Ethernet port speed, then a
  default. The last two are wrong behind an external radio. A
  [proposed fallback](https://lore.kernel.org/batman/8046301.0ldSNLAhfO@sven-edge/T/)
  ran a one-second throughput test per neighbour each minute, and its review
  objected to the airtime. A check here is two frames.
- **Two frames back to back, timed by the receiver.** Needs a report back, and
  a radio that joins frames into one transmission delivers both at once.
  [Published work](https://ar5iv.arxiv.org/html/0902.0558) finds the
  method biased on Wi-Fi.
- **OGMs or `OgmEcho` on open meshes** (design 30). An echo is a broadcast,
  sent only where no re-flood will do, so its delay is not one hop's time. An
  OGM is also too small, and padding a flood pads it on every link.
- **`EchoRequest`, the mesh ping.** It is routed, so its answer may return over
  another interface, and it returns the padding, doubling the airtime.
- **Timing the send call.** A UDP send returns before anything is on the air.

## 11. Tests first

1. A UDP link that falls to 10 kbit/s beside a LoRa link loses the traffic, and
   regains it when it recovers. Two-node harness, open and authenticated. It
   needs a rate per link in `wayfinder-test`; #475 does the same for docker.
2. Two neighbours on one interface, one near and one far, get different speeds.
3. Each threshold and its gap; a noisy set of readings changes nothing.
4. No check is sent on a declared-`Slow` link, on a link with `speed:` set, or
   to a neighbour heard on one interface only.
5. A check's answer does not credit a proof or change `proven_interface`.
6. A padded challenge with one padding byte altered is not answered
   (authenticated).
7. A forged fast answer on an open mesh never lifts a link past its declaration.
8. A neighbour that never answers a padded challenge stays at the declaration.
9. After a change of speed, the next proof is sent at once.

## 12. Key files

| file | change |
|---|---|
| `libs/wayfinder/src/link.rs` | `LinkT::speed_varies`; `LinkSpeed::Slow`'s documented bound |
| `libs/wayfinder/src/link_quality.rs` | the learned speed on a row |
| `libs/wayfinder/src/speed_check.rs` (new) | the check in progress and §3.3's rule, free of I/O |
| `libs/wayfinder/src/auth/proof.rs` | `answer_challenge` accepts padding; issue and verify under the check's own nonce |
| `libs/wayfinder/src/lib.rs` | `handle_next_hop_proof`'s open-mesh answer; `interface_toward`, `challenge_covers` |
| `libs/batman/src/engine.rs` | make one neighbour's proof due now |
| `libs/wayfinder-driver-core/src/lib.rs` | `poll_due_speed_checks`, and its deadline in the periodic sleep |
| `libs/batman/src/wire.rs`, `libs/wayfinder-shark` | the two bodies' documentation and dissection |

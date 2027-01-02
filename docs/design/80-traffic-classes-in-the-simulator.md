# 80: Traffic classes in the simulator

**Status:** Accepted (merged as #759, with every decision in §6). Step 4 of design 72 (`wf-ojcq`); the ml-engineer builds it.

**Scope:** `plan_dispatch`'s class rule moved into a function of its own in `wayfinder-driver-core`, with no
change to what it returns; two methods on `wayfinder-tick-driver`'s `Driver` and their `PyDriver` wrappers
(`libs/wayfinder-py/src/driver.rs`); the simulator's radio queue (`sim/src/wayfinder_sim/scenario.py`,
`medium.py`), the sandbox's (`libs/wayfinder-sandbox/src/engine.rs`, `scenario.rs`), and a new scenario.
**Not touched:** the router, the classifier (`libs/wayfinder/src/class.rs`), the tokio driver, and every
existing scenario's results, since the new model is off unless a scenario turns it on (§4 names the one
exception, an insider that withholds its own tracked data).

## 1. Motivation

Design 72 §4 measured caps and a rate with a throwaway script. `wf-ojcq` asks for that as a scenario, in both
engines, so that its tables can be re-run and its two open questions answered: why frames 64 or more behind
appear after a change of route, and why a rate changes the camera's route in 12 to 16 seeds of 40 where no rule
changes it in 2 or 3.

Both engines hold one FIFO of 32 frames per radio with no classes (`Medium.queue_limit`, the sandbox's
`QUEUE_LIMIT`). To cap a class, the simulator has to know each frame's class, and the only copy of §3.1's table
that is worth measuring is the router's: `CentralRouter::classify` (`libs/wayfinder/src/lib.rs:1291`), which
`plan_dispatch` calls (`libs/wayfinder-driver-core/src/lib.rs:1770`). The sandbox reaches it through
`TickDriver::router()`. Python cannot reach it at all: `PyDriver` returns egress frames as bytes, and nothing
in `wayfinder-py` exposes `TrafficClass`.

## 2. Goals and non-goals

- **Goal:** every frame a simulated node sends has the class its router gives it, in both engines.
- **Goal:** design 72 §3.3's caps and its rate, modelled at each radio, off by default.
- **Goal:** §4 as a scenario, with the overtaking and route-change counts the bean names.
- **Non-goal:** building §3.3 in the node. That is `wf-uig8`. The simulator stands where the tokio driver
  stands, and models what it will do.
- **Non-goal:** `copies()`. A simulated radio sends a flood once, so a flood always takes one place.

## 3. Design

### 3.1 One class rule, called by both engines

`plan_dispatch` decides a frame's class in two steps (`libs/wayfinder-driver-core/src/lib.rs:1763-1774`): a
frame whose protocol is not BATMAN, or whose type byte is not a known packet type, is control; anything else
is `router.classify(body)`. The second step alone is wrong for the first case: `TrafficClass::of` answers
normal for an unknown type (`libs/wayfinder/src/class.rs:115`). So the rule is written once:

- `wayfinder-driver-core` gains `pub fn egress_class(router, protocol, body) -> Classified`, those lines
  moved out of `plan_dispatch`, which then calls it. What `plan_dispatch` returns does not change; its
  existing tests are the check.
- `wayfinder-tick-driver`'s `Driver` gains `classify(&self, frame: &[u8]) -> Result<Classified,
  MalformedFrameError>`, which parses a frame as `poll_egress` returned it and calls `egress_class`.
- `PyDriver.classify(frame) -> str` wraps it, as `void_sent` wraps the router today, and returns
  `"control"`, `"urgent"`, `"normal"` or `"bulk"`, raising `MalformedFrameError` on a frame that does not
  parse. The sandbox calls `Driver::classify` directly.

It reads the router and changes nothing, so calling it has no effect on a run. It returns only the class:
`always_passes` decides `tx_priority_min`, which the router has already applied before the frame reached
`poll_egress`.

### 3.1.1 `Driver::void_sent`

`PyDriver.void_sent` takes back only the design 36 sent count (`auth.void_directed_sent`,
`libs/wayfinder-py/src/driver.rs:174-182`), and nothing with auth off. A refusal in `plan_dispatch` also takes
back the tracked number (`router.void_tracked`, `libs/wayfinder-driver-core/src/lib.rs:1855-1857`). Left
numbered, a capped tracked frame at its source is reported lost by its destination, and design 71 ranks a
good next hop last for it.

So `wayfinder-tick-driver`'s `Driver` gains `void_sent(&mut self, frame) -> Result<(), MalformedFrameError>`,
which does both: `void_directed_sent` when auth is on, and `router.void_tracked(payload)` always.
`void_tracked` ignores anything that is not this node's own tracked data (`libs/wayfinder/src/tracked.rs:338`)
and reads its header from the front, so a relayed frame or a trailer changes nothing. `PyDriver.void_sent`
becomes a wrapper of it, and the sandbox calls it directly.

### 3.2 Caps at a radio

`Medium` gains `class_caps: tuple[int, int, int] | None = None`, the urgent, normal and bulk caps (§3.3: 32,
32, 12). Control has none. When set:

- `_enqueue` asks the sending node's driver for the frame's class, and keeps it with the queue entry.
- **Waiting** is the frames of that class in the radio's queue plus the one on the air, since a socket counts a
  datagram until the device has sent it.
- At the cap the frame is dropped, counted in a new `class_drops` per class, and handed to
  `driver.void_sent` (§3.1.1). That is what design 72 gets by leaving a full interface out of `plan_dispatch`:
  the frame is neither counted as sent toward its next hop nor kept as a tracked number, so its next hop is not
  blamed for it. A drop by `queue_limit` stays as today,
  uncounted by the router, because it models the kernel dropping what the driver already sent.
- With `None`, nothing calls `classify`, and every existing scenario gives the same result, frame for frame.

Design 72 §4 modelled the kernel's buffer as 92 frames. The scenario sets `queue_limit=92` for that, rather
than the default changing.

### 3.3 A rate

`Medium` gains `tx_rate_kbit: float | None = None`, set for every node on it. When set, each radio keeps
§3.3's list: for each accepted frame its class and the time it is done, the later of now and the previous
frame's time, plus its bits over the rate. **Waiting** is the entries not yet done, and the caps apply to that
count instead of §3.2's. The frame still goes into the radio's real queue, whose `queue_limit` still applies.
A rate with no `class_caps` uses §3.3's.

One rate for a whole medium is what §4 used. A rate per node is not needed to reproduce it.

### 3.4 The sandbox

The same two settings, in a scene's medium. The engine classifies with `node.driver.classify(frame)` and
voids with `node.driver.void_sent(frame)` (§3.1), so it has no copy of the rule, and keeps the class with the
frame. `test_sandbox_parity.py` gains one scene with
caps on, banded from ten seeds like the others.

### 3.5 The scenario

`sim/scenarios/traffic_classes.py`: §4's four radios on the 6 Mbit/s Wi-Fi medium with carrier sensing and
retries, three command flows and the video stream, seeds 0 to 39. Rules: today, caps, and the rate at 1.5, 2,
2.5 and 3 Mbit/s. For each rule and flow it reports delivery, the median and 95th percentile delay, and the
video delivered; and for the video, the most frames any one frame was overtaken by (from the stream's own
sequence numbers at the receiver) and the seeds in which the camera's route changed.

To answer `wf-ojcq`'s two questions it also records, per seed, what design 72 §4 traced by hand in one seed:
for each video frame 64 or more behind, the node whose radio queued it and that queue's depth when it was
queued; and for each change of the camera's route, the time, the old and new next hop, each radio's queue
depth and class drops in the second before, and the camera's tracked frames counted lost toward the old next
hop. Those are the records a cause would show in: a deep queue on the old path for the overtaking, and losses
charged to the old next hop for a route change.

**Tests and the sweep.** The scenario's tests run 2 seeds of 10 s, one rule each for today, caps and 2 Mbit/s,
and pin with bands: command delivery from the camera's node under caps and at 2 Mbit/s above today's, and no
class drops of control. That is minutes, not the sweep. The 40-seed sweep of 6 rules (§4's tables) is run by
hand, and its numbers go in the scenario's README with the command that made them.

## 4. Correctness and edge cases

- **The class is the node's, not a copy.** `classify` runs the router's own code on the frame the router made.
  A Python table of DSCP values would drift from `class.rs` the first time it changed.
- **The class is read after the insider's edits.** `_enqueue` is called with the frame as it goes on the air,
  so a captured node that rewrites a mark (`_junked`) is capped by the mark it sent. That is what a real relay
  downstream would see.
- **Off means off.** Both settings default to `None`, and §3.2's last point is a test.
- **Determinism.** The class is a pure function of the frame and the node's identity, so a seed still gives
  one run.
- **The frame classified is not byte for byte the one `plan_dispatch` classified.** `plan_dispatch` passes
  `buf[..body_len]`, before the pairwise tag is appended; `poll_egress` returns the frame with its trailer on an
  authenticated mesh. Every step of the classifier reads from the front: the type byte, the unicast headers,
  and for a multicast `McastPacketView::parse`, which reads its destination list by its own count and hands the
  rest on as the inner frame, whose Ethernet and IP headers are again at the front. So a trailer past the end
  gives the same class. §7 pins it with a signed node's frames rather than resting on this reading.
- **`_withheld` changes for one case.** It calls `void_sent` for a frame an insider drops
  (`sim/src/wayfinder_sim/scenario.py:1874`), so with §3.1.1 an insider that withholds its *own* tracked data
  now also takes back that number. That is what its comment already says it means ("its firmware knows what it
  dropped"). A frame it relays is not its own tracked data, so `void_tracked` ignores it and every relaying
  dropper's results stay as they are. The build PR runs the insider and dropper tests and names any result
  that moves.
- **Design 72 §4's numbers rest on a model without voiding.** Its script (posted on #625) counted a capped
  frame in a Python dict and never called `void_sent` or voided the tracked number. So in its caps and rate
  rows, a capped tracked frame from the camera's node was reported lost and charged to the next hop it would
  have gone to. Those rows' route-change counts (12 to 16 of 40 with a rate) may therefore come from that model
  and not from the design: losses charged to a next hop are exactly what moves design 71's ranking. The
  scenario re-measures them with §3.1.1 in place, which is the first test of that explanation.

## 5. Alternatives

- **Return the class from `poll_egress`.** It changes a method every scenario calls, for a value most do not
  want.
- **Build the caps into `wayfinder-tick-driver`.** That is `wf-uig8`'s choice of where the caps live, and
  design 72 puts them in the tokio driver's `dispatch`. If `wf-uig8` puts them in `wayfinder-driver-core`
  instead, both engines should call them and drop §3.2 and §3.3; the scenario and its tests stay.

## 6. Decisions

Each is recommended, and merging accepts them.

1. **Classify through the router**, with `PyDriver.classify` (§3.1), not a table in Python.
2. **Model the caps and the rate at the simulator's radio** (§3.2, §3.3), until `wf-uig8` puts them where the
   tick driver can call them.
3. **Off by default**, so no existing result moves.
4. **A capped frame is voided** (`void_sent`), a `queue_limit` drop is not, and `void_sent` takes back the
   tracked number as well as the sent count (§3.1.1), in both engines.
5. **Waiting counts the frame on the air.**
6. **One class rule** (`egress_class`, §3.1), moved out of `plan_dispatch` and called by both engines, not a
   copy in each.
7. **The build is two PRs, each `Part of wf-ojcq`**, split at build time (#786) so each is a 20-minute read: the
   first is the Rust seam (`egress_class`, `classify`, `void_sent`), the second the caps and rate in both engines,
   parity and the scenario. Together they add the model, the scenario and its records (§3.5). A third
   PR runs the 40-seed sweep by hand and writes the answers to the bean's two questions in the scenario's
   README, and that PR completes `wf-ojcq`, since the bean is not done until both are explained.

## 7. Build order

Three PRs (§6 decision 7). The first two, each `Part of wf-ojcq` and test first, build this list in order: the
seam (`classify` and `void_sent`) in the first, the rest from the sandbox engine on in the second.

- `classify`, in `wayfinder-tick-driver` and again through `PyDriver`: a node's own OGM is control; a unicast
  of IPv4 marked EF is urgent, CS1 bulk, unmarked normal; a frame of another protocol is control; a BATMAN
  frame with an unknown type byte is control; a short buffer is `MalformedFrameError`. The same marked unicast
  and a marked multicast from a signed node (trailer on) give the same class as from an unsigned one.
- The sandbox engine: a non-BATMAN frame and an unknown type in a capped scene are counted as control.
- `void_sent`: a tracked frame voided at its own source is not reported lost by its destination, with auth on
  and with auth off; a relayed tracked frame voided at the relay changes nothing at its source.
- Caps: with `(32, 32, 12)` the 13th waiting bulk frame is dropped while an urgent and a control frame are
  queued; a capped tracked frame at the flow's source, and one at a relay, leave the next hop unblamed; with
  `None`, an existing scenario's stats are unchanged.
- Rate: waiting is read from the rate, not the queue; a queue drop still happens at `queue_limit`.
- Parity: the capped scene within bands in both engines.
- The scenario's pinned rows (§3.5) and its records.

The third PR is the hand-run sweep and the README that answers the bean (§3.5).

**Outside the lane:** `libs/wayfinder-driver-core/src/lib.rs` (`egress_class` moved out of `plan_dispatch`,
no change in behaviour), `libs/wayfinder-tick-driver/src/lib.rs` (`classify` and `void_sent`), and
`libs/wayfinder-py/src/driver.rs` with its `.pyi` stub (the wrappers), for §3.1 and §3.1.1. A few dozen lines
in all; the first two are the routing-engineer's to peer-review.

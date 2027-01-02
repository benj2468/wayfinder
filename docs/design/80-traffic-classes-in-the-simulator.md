# 80: Traffic classes in the simulator

**Status:** Proposed. Step 4 of design 72 (`wf-ojcq`); merging it accepts §6's decisions, and the ml-engineer builds it.

**Scope:** one read-only method on `wayfinder-py`'s `PyDriver` (`libs/wayfinder-py/src/driver.rs`), the
simulator's radio queue (`sim/src/wayfinder_sim/scenario.py`, `medium.py`), the sandbox's
(`libs/wayfinder-sandbox/src/engine.rs`, `scenario.rs`), and a new scenario. **Not touched:** the router, the
classifier (`libs/wayfinder/src/class.rs`), `wayfinder-driver-core`, the tokio driver, and every existing
scenario's results, since the new model is off unless a scenario turns it on.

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

### 3.1 `PyDriver.classify(frame) -> str`

Takes a frame as `poll_egress` returned it, and returns `"control"`, `"urgent"`, `"normal"` or `"bulk"`.
It does what `plan_dispatch` does: a frame whose protocol is not BATMAN, or whose type byte is not a known
packet type, is `"control"`; otherwise it returns `router.classify(payload)`'s class. A frame that does not
parse as a `LinkFrame` raises `MalformedFrameError`, as `void_sent` does.

It reads the router and changes nothing, so calling it has no effect on a run. It returns only the class:
`always_passes` decides `tx_priority_min`, which the router has already applied before the frame reached
`poll_egress`.

### 3.2 Caps at a radio

`Medium` gains `class_caps: tuple[int, int, int] | None = None`, the urgent, normal and bulk caps (§3.3: 32,
32, 12). Control has none. When set:

- `_enqueue` asks the sending node's driver for the frame's class, and keeps it with the queue entry.
- **Waiting** is the frames of that class in the radio's queue plus the one on the air, since a socket counts a
  datagram until the device has sent it.
- At the cap the frame is dropped, counted in a new `class_drops` per class, and handed to
  `driver.void_sent`. That is what design 72 gets by leaving a full interface out of `plan_dispatch`: the frame
  is never counted as sent, so its next hop is not blamed for it. A drop by `queue_limit` stays as today,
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

The same two settings, in a scene's medium. The engine classifies with `node.driver.router().classify(...)`
under the same rule as §3.1, and keeps the class with the frame. `test_sandbox_parity.py` gains one scene with
caps on, banded from ten seeds like the others.

### 3.5 The scenario

`sim/scenarios/traffic_classes.py`: §4's four radios on the 6 Mbit/s Wi-Fi medium with carrier sensing and
retries, three command flows and the video stream, seeds 0 to 39. Rules: today, caps, and the rate at 1.5, 2,
2.5 and 3 Mbit/s. For each rule and flow it reports delivery, the median and 95th percentile delay, and the
video delivered; and for the video, the most frames any one frame was overtaken by (from the stream's own
sequence numbers at the receiver) and the seeds in which the camera's route changed. Its tests pin §4's
headline rows within bands.

## 4. Correctness and edge cases

- **The class is the node's, not a copy.** `classify` runs the router's own code on the frame the router made.
  A Python table of DSCP values would drift from `class.rs` the first time it changed.
- **The class is read after the insider's edits.** `_enqueue` is called with the frame as it goes on the air,
  so a captured node that rewrites a mark (`_junked`) is capped by the mark it sent. That is what a real relay
  downstream would see.
- **Off means off.** Both settings default to `None`, and §3.2's last point is a test.
- **Determinism.** The class is a pure function of the frame and the node's identity, so a seed still gives
  one run.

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
4. **A capped frame is voided** (`void_sent`), a `queue_limit` drop is not.
5. **Waiting counts the frame on the air.**

## 7. Build order

One PR, `wf-ojcq`'s. Test first, in this order:

- `classify`: a node's own OGM is `"control"`; a unicast of IPv4 marked EF is `"urgent"`, CS1 `"bulk"`,
  unmarked `"normal"`; a frame of another protocol is `"control"`; a short buffer raises `MalformedFrameError`.
- Caps: with `(32, 32, 12)` the 13th waiting bulk frame is dropped while an urgent and a control frame are
  queued; the dropped frame is voided, so a tracked flow's next hop is not blamed; with `None`, an existing
  scenario's stats are unchanged.
- Rate: waiting is read from the rate, not the queue; a queue drop still happens at `queue_limit`.
- Parity: the capped scene within bands in both engines.
- The scenario's pinned rows.

**Outside the lane:** `libs/wayfinder-py/src/driver.rs` and its `.pyi` stub, for §3.1, about 20 lines.

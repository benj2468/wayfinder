# 56 — Listen before talk, with retries, in the simulator

**Status:** Accepted by Ben on 2026-12-22 in the project chat, with §7's
recommendations. Step 1 of §6 (the Python engine) is implemented by the PR that
adds this doc; step 2 (the sandbox) is not. Bean: wf-csma.

**Scope:** the radio model in the Python simulator (`Medium` in
`sim/src/wayfinder_sim/`) and its port in the browser sandbox
(`libs/wayfinder-sandbox`). **Not touched:** the router, any driver, any wire
format, and every published scenario's numbers.

The behaviour is general to packet radios. Only the numbers come from Wi-Fi,
and they sit in a settings block any link can use.

---

## 1. Motivation

Until this change every simulated radio transmitted without listening first, and
a lost frame was never sent again. That is right for our LoRa drivers. It is wrong for Wi-Fi
and ESP-NOW, the radios a robot would carry. The only remedy was a random
delay before each frame, which costs capacity: `live_mesh.py`'s 5 ms capped a
radio at roughly 400 frames/s.

The table adds carrier sense and backoff, then retries, on a 6 Mb/s radio. Each
cell is the median share of stream packets delivered, with the worst seed in
brackets. The grid ran 8 seeds and the others 10.

| Scene (packets per second per flow, size) | 0.2 ms delay | 5 ms delay | Carrier sense, one attempt | Carrier sense and retries |
|---|---|---|---|---|
| Two nodes, both ways (50, 1,000 B) | 0.49 (0.00) | 0.71 (0.43) | 0.96 (0.94) | **1.00 (1.00)** |
| Two nodes, both ways (300, 1,000 B) | 0.18 (0.00) | 0.29 (0.28) | 0.91 (0.90) | **1.00 (1.00)** |
| 12-node grid, corner to corner (10, 100 B) | 0.29 (0.00) | 0.90 (0.73) | 0.82 (0.70) | **1.00 (1.00)** |
| 12-node grid, corner to corner (50, 1,000 B) | 0.12 (0.00) | 0.36 (0.20) | 0.47 (0.18) | **0.84 (0.50)** |
| Two senders that can't hear each other (50, 1,000 B) | 0.96 (0.01) | 0.93 (0.44) | 0.95 (0.00) | **0.99 (0.87)** |
| Two senders that can't hear each other (150, 1,000 B) | 0.87 (0.00) | 0.59 (0.36) | 0.86 (0.00) | 0.57 (0.54) |

- **Both halves are needed.** A ROS 2 talker and listener on `live_mesh.py`
  heard 7 messages in each of three 9 s runs with both. A prototype with
  carrier sense alone heard 1 in each of three.
- **The last row is a real effect, not a fault.** Carrier sense cannot help
  two senders that are out of each other's range, and at high load their
  retries collide too. The old model hid this limit of Wi-Fi.

**It agrees with theory.** Bianchi's model predicts how often
saturated Wi-Fi stations collide. Means of six seeds:

| Stations | Collision chance, simulated | Bianchi | Delivered frames/s, simulated | Bianchi (approx.) |
|---:|---:|---:|---:|---:|
| 2 | 0.112 | 0.105 | 624 | 628 |
| 5 | 0.260 | 0.272 | 573 | 571 |
| 10 | 0.372 | 0.384 | 527 | 524 |

## 2. Goals and non-goals

**Goals**

- A link can say "this is a Wi-Fi radio" and get that radio's timing.
- Off unless asked for, with every existing result unchanged byte for byte.
- The same behaviour in both engines.

**Non-goals**

- Automatic rate selection, frame aggregation, traffic priorities and RTS/CTS.
  Linux leaves RTS/CTS off by default. These matter for absolute Wi-Fi
  throughput, so this model must not be quoted as "what 802.11n delivers".
- 802.15.4's carrier sense. Design 50 §9 decision 3 stands.
- LoRa. It keeps today's model.

## 3. Design

### 3.1 The setting

`Medium` gains an optional `csma: Csma | None = None`. `None` is the
old model. Two presets ship:

| | `WIFI_6M` (802.11a, 6 Mb/s) | `ESP_NOW` (802.11b, 1 Mb/s) |
|---|---:|---:|
| SIFS (gap before an ACK) | 16 µs | 10 µs |
| Slot | 9 µs | 20 µs |
| DIFS (SIFS + 2 slots) | 34 µs | 50 µs |
| Backoff window, first to last | 15 to 1023 slots | 31 to 1023 slots |
| Attempts per unicast frame | 7 | 7 (assumed) |
| ACK on the air | 44 µs | 304 µs |
| Busy above, for a decodable frame | −82 dBm | −82 dBm (assumed) |
| Busy above, for a jammer's noise | −62 dBm | −62 dBm (assumed) |

**Sources.** SIFS, slots, windows, attempts and thresholds are ns-3's defaults
(`wifi-standard-constants.h`, `wifi-mac.cc`, `wifi-phy.cc`). Linux also
defaults to 7 (`net/wireless/core.c`). The ACK times are computed from a
14-byte ACK plus preamble. Espressif documents the 1 Mb/s rate and that a send
reports MAC-level success, but not the retry limit or thresholds. Those
"assumed" values need a board to confirm, as design 38 already says.

### 3.2 Sending

For the frame at the head of a radio's queue:

1. Wait until the channel has been idle for DIFS, then count down a random
   number of slots. The count pauses while the channel is busy.
2. Transmit. A broadcast frame is finished here: sent once, no ACK.
3. For unicast, the addressee answers with an ACK one SIFS later if it decoded
   the frame. The ACK is a real transmission: it takes airtime, can collide and
   can be lost.
4. With no ACK, double the window and go back to 1. After 7 attempts, drop the
   frame.

The channel is busy while the radio itself is transmitting (**its own ACKs
included**), while it is receiving a frame above the first threshold, while the
jamming it hears adds up to more than the second, or while a frame it decoded has
reserved the time for its ACK. After a frame it could not decode it leaves the
same room, since it cannot tell whether an ACK is due (802.11's EIFS). The prototype first left out a node's own ACKs
and lost roughly a quarter of them, so that case has a test.

Two radios that pick the same slot still collide. That is what the backoff
window is for, and it is what the Bianchi check measures.

`tx_delay_s` must be 0 on a link with `csma`, and setting both is an error. The
backoff replaces it. `csma` with a `duty_cycle` below 1 is an error too: a radio
does one or the other.

### 3.3 What the router sees

- **A frame arrives at most once.** If only the ACK was lost, the sender
  retries and the receiving radio discards the copy, as Wi-Fi hardware does.
- **Giving up is silent**, as it is for `RawL2Link`. ESP-NOW does tell its
  driver, which falls back to broadcast after three failures (design 38). That
  is driver behaviour and is not modelled here.
- **Routes look worse than they are.** OGMs are broadcast, so they get no
  retries, while the data they steer does. Real Wi-Fi has the same bias.
  Exposing it is a benefit of this change, and fixing it is not part of it.

### 3.4 What an operator sees

`RadioStats` gains `retries`, `gave_up`, and `duplicates` (a frame received again
because its ACK was lost). Every attempt counts in
`tx_frames` and in airtime, so duty cycle stays honest. ACKs count in airtime
only, and a wiretap does not record them.

### 3.5 Jammers

An adversary never listens first. A strong enough jammer holds polite radios
silent, so their queues fill and drop. A radio waiting out a jammer checks once
a millisecond, so it resumes up to that much late. Design 53's
`send_into_noise`, which skips step 1, is not built here.

## 4. Limits and edge cases

- **Raw L2 on real Wi-Fi: `WIFI_6M` stands for a node whose card has been given
  its mesh address** (`ip link set dev <interface> address <mesh address>`).
  Neighbours address data to the mesh address, and a card acknowledges only
  frames for its own. A node does not set this up by itself. Without it, the
  node still hears broadcasts, OGMs included, but Linux drops the data sent to
  it, even in promiscuous mode, so its links look healthy and carry nothing.
  PR 482 (wf-r2mc) found this on the kernel's simulated Wi-Fi radios, not on a
  physical card, and adds a startup warning. The simulator does not model the
  misconfigured case.
- **A node that dies mid-exchange** sends no ACK. The sender uses up its
  attempts, then moves on.
- **A node that moves** is judged at its position when each attempt starts.
- **Cost.** The heavy grid ran at 21 times real time, against 44 for the 0.2 ms
  case, while carrying about seven times the delivered traffic. Large live runs
  have less headroom.
- **Re-floods still collide when their senders can't hear each other.** On
  `live_mesh.py` the base and the scout, on either side of the ridge, both
  repeat the relay's OGM the moment they get it. The scout's copy buries the
  base's at the relay every time, and after 16 misses the relay stops counting
  the base as a two-way neighbour. In 6 of 30 seeds it lost its route for 0.3
  to 3.4 s. This is the router's behaviour (wf-qbii), not the model's.
- **Seven tries reach a long way.** On `live_mesh.py`, a few packets in a
  thousand cross the ridge after the relay is cut.

## 5. Tests

1. Collision chance within 0.03 of Bianchi for 2, 5 and 10 stations.
2. A lone sender's frame timing, to the microsecond.
3. A lost ACK gives one retry and one delivery. A broadcast is never retried.
4. A node's own ACK makes its channel busy, and a frame it cannot decode leaves
   room for one.
5. Two senders out of range of each other still collide.
6. Every existing scenario's output is unchanged with `csma` unset.
7. With the sandbox (step 2): the two engines agree on the parity scenes with
   `csma` set.

## 6. Order of work

1. **Python engine**, presets and tests, plus `live_mesh.py` moved to
   `WIFI_6M`. No published numbers change.
2. **Sandbox engine**, with scene files that both engines run and the same
   delivery bands for each. Design 42 §5 describes a parity test, but the repo
   has none, so this is the first.

## 7. Decisions

Ben accepted all three recommendations on 2026-12-22.

1. **Add this to the simulator, off by default. Accepted: yes.** The
   alternative is the 5 ms delay, which delivers 0.29 where this delivers 1.00.
2. **Ship both presets now. Accepted: yes**, with ESP-NOW's assumed values
   labelled in the code until a board confirms them. The alternative is Wi-Fi
   only.
3. **Let the sandbox follow in a second PR. Accepted: yes.** Design 42 §5
   says a change to one engine is a change to both. Nothing uses the new setting
   in the sandbox until then. The alternative is one larger PR.

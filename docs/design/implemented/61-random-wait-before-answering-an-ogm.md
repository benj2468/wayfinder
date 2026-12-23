# Design: wait a random time before answering an OGM

**Status:** Implemented with this document (wf-qbii). Ben approved the work on
2026-12-22; the choices in §7 are for his review.

**Scope:** when a node sends its answer to another node's OGM, which is either
the re-flood or, where there is no re-flood, an `OgmEcho`. `CentralRouter` in
`libs/wayfinder` holds it and the three driver shells wake for it. No wire
change, and no change to when a node emits its own OGMs, to data traffic, or
to which path is selected.

## 1. Motivation

Every neighbour of a node finishes receiving its OGM at the same instant, and
each used to answer at once. Two neighbours that cannot hear each other then
collide at the node whose OGM it was. Listening before talking does not help
them, answers are broadcast so nothing retries, and it repeats every round.
After `MAX_MISSED_ECHOES` (16) rounds in a row the node decides the neighbour
no longer hears it and stops routing through it.

In simulation that took down a working route on 6 of 30 runs of the live
relay scene, and stopped some LoRa sensors from ever finding a route. While a
mesh is forming, no node knows yet that any neighbour hears it, so every
answer is an `OgmEcho`. Those collided the same way.

## 2. Goals and non-goals

- Two neighbours' answers to one OGM seldom overlap.
- Route news still spreads fast compared with the gap between OGMs.
- A board pays a small, fixed amount of memory.
- **Not here:** anything about data frames or a node's own OGMs, which Trickle
  already spreads.
- **Not here:** a path whose TQ is frozen because its relay died (wf-166); see
  §5.

## 3. How long

Each interface draws its own wait, uniform between zero and a window:

| Link speed (design 52) | Window | One OGM on the air |
|---|---|---|
| `Slow` | 2 s | 72 ms (LoRa SF7, 125 kHz) |
| `Medium` | 40 ms | about 0.4 to 2 ms |
| `Fast` | 4 ms | about 0.1 ms |

The window is also at most a quarter of the interface's Trickle `i_min`, so a
wait stays short beside the gap between OGMs. On a LoRa link with a 1 s
`i_min` that makes it 250 ms.

The three values come from sweeps. Lost routes were gone from 1 ms on the fast
link, but only 4 ms and longer delivered everything. On the medium link 5 and
10 ms still left flows below 0.9. On LoRa 1 s was enough for up to 6 sensors
and 2 s also helped 8; 4 s and 8 s added a point or two.

## 4. How

`RefloodQueue` (`libs/wayfinder/src/reflood.rs`) has room for 4 re-floods of
up to 288 B and 8 echoes. An answer that finds no room leaves at once, as
before, and is counted in `refloods_unheld`. That includes an attacker filling
the queue with made-up originators: it gets the old behaviour back, not
silence.

- **A re-flood is written again when it leaves.** Better copies of the same
  OGM may have arrived meanwhile, so it carries the next hop and TQ this node
  would use now. If the route has gone, it is dropped. A path that has last
  spoken for a different sequence number cannot raise the TQ.
- **A direct copy that arrives while the re-flood waits needs no echo.** The
  re-flood takes that copy's hop count, which is what the originator reads as
  proof.
- **An echo leaves on every interface**, as before: one that comes back on
  another interface still proves the one the OGM left on.
- **Two OGMs from one originator both wait.** A node numbers its OGMs across
  all its interfaces, so each proves a different one.
- **On an authenticated mesh the wait changes nothing that is signed.** The
  signature covers the originator, the sequence number and the certificate; a
  relay rewrites only the TTL, the TQ and its own stamp.

**Which signed OGMs fit.** Sizes are as re-flooded, against the 288 B limit:

| OGM | Bytes | Waits |
|---|---|---|
| Certificate and signature | 256 | yes |
| The same and 4 multicast groups | 284 | yes |
| The same and 5 multicast groups | 290 | no |
| Certificate, signature and 1 revocation | 352 | no |
| Certificate fingerprint and signature (lazy certificates) | 108 | yes |
| The same and 1 revocation | 204 | yes |
| The same and 2 revocations | 300 | no |

So a revocation sent with full certificates floods without the wait, and can
collide as every OGM did before. Its originator repeats it on its next OGMs.

**A shell has to opt in** with `pace_refloods`, because nothing else sends what
waits. All three real event loops do, and fold `next_reflood_after` into their
sleep. A sink with no staging room (`MeshSink::has_room`) leaves the answer
waiting for the next pass. The tick driver leaves it off unless asked, because
a caller on a fixed tick would round every wait up to a tick. The simulator
turns it on for arrival timing, and so does the browser sandbox.

## 5. What it changes, measured

Simulated, `main` against this change:

| | `main` | with the wait |
|---|---|---|
| Live relay scene, runs that lose the route (30 seeds) | 6 | 0 |
| Same, delivery: mean, worst | 0.971, 0.74 | 1.000, 1.00 |
| Same, first to last node hearing an OGM: median, 95th percentile | 0.16, 0.26 ms | 0.62, 3.75 ms |
| 12-node grid, flows under 0.9 (80 seeds, 160 flows) | 36 | 0 |
| Same, mean delivery | 0.915 | 0.997 |
| Same, first to last node: median, 95th percentile | 1.6, 6.3 ms | 28, 60 ms |
| Same, share of OGMs that reach every node | 0.69 | 0.99 |
| LoRa, OGMs every 30 min, median delivery with 2, 4, 6, 8 sensors | 0.86, 0.29, 0.21, 0.56 | 1.00, 1.00, 1.00, 1.00 |

Both columns include design 34.

**Recovery after a relay dies is slightly slower.** `failover.py` takes 1.8 s on
average to recover against 1.5 s without the wait (160 seeds, a link that never
loses a frame to collision); the slowest run takes 4.0 s against 2.4 s. This
depends on design 34, which ranks a late path below one still delivering. Before
it, the wait made recovery worse, 6.4 s against 4.7 s: nodes advertise the best
path they know rather than the first one they heard, so a dead relay's last TQ
was higher and harder to beat (wf-166).

## 6. Cost

A board image grows by about 1.6 KB of memory and 3 KB of flash, measured on
the smallest board (NUCLEO-WL55JC1), which stays inside its budgets: 31,904 of
33,792 B of statics, and its deepest call chain at 58% of the stack, about two
points of it from the wait, against a limit of 60%. There is no extra traffic:
a re-flood that answers a later direct copy even saves an echo.

## 7. Choices for Ben

1. **Windows of 4 ms, 40 ms and 2 s.** A longer LoRa window buys little.
2. **Holding in the router, not the engine or the drivers.** Whether an answer
   may go out at all depends on per-link features that the router owns, and a
   driver would need the same code three times.
3. **Not measured on a radio.** The simulated radios answer with no processing
   delay. If a real board already takes a varying time to answer, the wait
   helps less there, and costs what §5 says. wf-r7lt tracks measuring it. batman-adv's kernel module
   delays its forwards for the same reason.

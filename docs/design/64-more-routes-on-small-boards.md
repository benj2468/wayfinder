# 64 — Twice the routes on small boards, for about 40% of the memory

**Status:** Proposed. Merging accepts the recommendations in §6.

**Scope:** how much RAM one remembered originator costs in `libs/batman`, and how
many each board holds. Touches the engine's table sizes, the capacity profiles,
and the boards' `originators`. **Not touched:** the wire, next-hop ranking, and
which row a full table drops (design 63).

---

## 1. Motivation

STM32 boards remember 16 other radios, nRF and ESP boards 32. Past that, what is
lost is mostly what does not fit: with 64 radios, a 32-slot HQ reaches about half
of them, and a 64-slot one nearly all. Ben asked (2026-12-24) for a bigger table
without a large memory cost on small nodes.

Doubling the profile's number today costs about 250 B per extra radio:
+4.0 KB on an STM32, +8.1 KB on an nRF52840.

## 2. Where the bytes go

One slot, 32-bit, one interface:

| part | bytes | what it is about |
|---|---|---|
| four paths, 20 B each | 80 | the originator |
| the rest of the record, and its index | 56 | the originator |
| broadcast duplicate table | 32 | who sends broadcasts |
| keep-alive, proof and challenge tables | 60 | **neighbours** |
| link-symmetry table | 20 | **neighbours** |

The last three rows grow with the number of *radios in the mesh*, but describe
direct neighbours or broadcast sources. A board does not gain neighbours because
the mesh gets longer.

## 3. Design

1. **Size the neighbour and broadcast tables on their own.** A new profile
   capacity, `neighbors`, sizes the five tables above. Boards keep today's number
   there (16 or 32), so nothing gets smaller than it is now.
2. **Keep three paths per originator, not four.** Three must be the *best* three,
   so this needs design 43's admission rule (#563) first.
3. **Double `originators`:** 32 on the STM32 boards, 64 on the nRF and ESP ones.

`host` and `default` can take the same shape; their numbers need not change.

## 4. What it costs

Release images, on top of #568. RAM is `.data + .bss`.

| board | radios | RAM, just doubling | **RAM, this design** | with two paths, not three |
|---|---|---|---|---|
| WL55 | 16 → 32 | +3,968 B | **+1,536 B** | +896 B |
| STM32F411 | 16 → 32 | +3,968 B | **+1,536 B** | +896 B |
| nRF52840 DK | 32 → 64 | +8,064 B | **+3,072 B** | +1,792 B |
| ESP32-C6 | 32 → 64 | +7,936 B | **+3,072 B** | +1,792 B |

All fit today's footprint budgets, the F411 with 224 B to spare. The dongle, ESP32
and S3 share those profiles and were not measured.

**The WL55 needs Rust 1.101 (#556).** Its stack is what RAM leaves over:

| WL55 | deepest chain, Rust 1.96 | Rust 1.101 |
|---|---|---|
| today (#568) | 60% of the stack, at the limit | 48% |
| this design | 62%, **fails** the 60% gate | 50%, passes |
| just doubling | 68%, fails | 54%, passes the gate, over the RAM budget |

The other boards pass on 1.96.

## 5. What three paths cost in routing

A spare path matters when a relay dies and no new advert has come yet. The table
is the hardest case tried: adverts backed off to 32 s, keep-alives every 2 s, and
three of the busiest relays killed at once (49 radios, 8 seeds). Delivery in the
three 15 s windows after:

| routes × paths | from HQ | to HQ |
|---|---|---|
| 32 × 4 (today's nRF, ESP) | 34 / 55 / 59 | 57 / 96 / 99 |
| 64 × 4 | 86 / 100 / 100 | 78 / 100 / 99 |
| **64 × 3** | **87 / 99 / 100** | **77 / 99 / 99** |
| 64 × 2 | 73 / 93 / 98 | 66 / 97 / 99 |
| 64 × 1 | 62 / 90 / 100 | 44 / 90 / 99 |

Three matches four on average; single seeds differ by up to 24 points either way
in the first window. Two is where it starts to hurt. Three was run only in this
case. The easier ones compared four, two and one, on grids of 64 radios. When
nothing dies, two and one deliver what four do, also with lossy links or moving
radios. When relays die under faster adverts, two still matches four and one
loses 18 points towards HQ in the first 15 s.

## 6. Decisions

1. **Build §3**, in this order: the separate `neighbors` capacity (no behaviour
   change), three paths once #563 is in, then double the nRF, ESP and F411.
2. **Double the WL55 last**, after #556.
3. **Do not go to two paths** to save another 640 to 1,280 B.

## 7. Looked at and set aside

- **Two tiers**, four paths for routes in use and two for the rest. Delivered the
  same as four everywhere and costs about what three paths do, for much more code.
- **Packing each path.** Shorter timestamps and counters could save about 4 B of
  20, and naming the neighbour by a one-byte index 5 more. Worth doing if 128
  radios on an nRF or ESP board is wanted, but every reader of those fields
  changes.
- **128 radios on an nRF or ESP board.** By the same sums about +9 KB. It fits
  the parts, not today's budgets. Better decided when a mesh needs it.
- **A default route**, sending unknown destinations towards a Linux node that
  knows more. It needs no table, but it is a protocol change that can loop, and
  it makes one node a point of failure.

## 8. Limits

- Simulation only for routing, sizes only for boards. Nothing ran on hardware.
- The simulated neighbour tables were not capped, so a radio with more than 16 or
  32 direct neighbours is untested. That limit is the same as today's.
- More radios than broadcast slots means a broadcast can be repeated once by a
  node that forgot its source. This is also so today past 16 or 32 radios.

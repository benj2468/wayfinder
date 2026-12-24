# Design 63's test build. Not for merging.

PR #564 at `5f491faf`, plus a choice of eviction rule at run time. Prototype code:
no tests, and rows are larger than the real ones.

Build the wheel with `maturin build --release` in `libs/wayfinder-py`, install it with
the simulator (`sim/`), then:

    python design-63/run.py <workload> <rule> 32 16 40 <seed>

prints one line of JSON: percent delivered, and `fps`, frames per second per radio.
`32` is slots, `16` the eviction memory (#104), `40` radios.

| rule | drops the row with the… |
|---|---|
| 0 | oldest advert (`main`) |
| 1 | longest without traffic (#564) |
| 2 | least throughput |
| 5 | fewest neighbours sending through us |
| 4 | fewest rows using it as next hop |
| 3 | lowest quality |
| 6 | weighted sum of all five |
| 9 | #564, ties broken by quality |

| column of §3 | workload, field |
|---|---|
| all to HQ, HQ to all | `hq`, `to` and `from`: 0.5 packets/s each way between HQ and every radio |
| reports to HQ, heavy flows | `mix`, `to` and `heavy`: 0.1/s to and from HQ, plus six pairs at 4/s |
| random pairs | `peer`, `p0.5`: every radio to three others, at 0.1, 0.5 or 2/s |

Counting starts at 40 s and lasts 40 s. `WARM=100` starts it at 100 s instead, to check
that the mesh had settled. `WF_LOG=1` prints each row dropped for room, with the adverts
heard since it was last used (255: never). `rows.py <rule> <seed> <WARM> 16` counts HQ's.

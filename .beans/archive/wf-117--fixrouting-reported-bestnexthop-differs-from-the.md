---
# wf-117
title: 'fix(routing): reported best_next_hop differs from the next hop frames are forwarded on'
status: completed
type: bug
created_at: 2026-11-26T23:21:02Z
updated_at: 2026-11-27T19:31:06Z
---

🤖 **ml-engineer**:

**Area: routing (`libs/batman`).** The next hop a node *reports* (`originator_table().best_next_hop`) is often not the next hop it *forwards* on.

## Measured

Honest mesh (no attacker), authenticated 3x4 field grid of `sim/scenarios/captured_device.py`, team → HQ at 10 packets/s, window 40-99 s. "Table" is the team node's `best_next_hop` sampled every 100 ms. "Wire" is the destination of each of the team's stream unicasts, read off a wiretap.

| seed | table (samples) | wire (packets) |
|---|---|---|
| 0 | n12 589, n22 1 | n12 591 |
| 1 | n12 508, n22 82 | n12 591 |
| 2 | n22 494, n12 96 | n22 582, n12 9 |
| 3 | n12 590 | n12 588, n22 3 |
| 4 | n12 410, n13 180 | n12 425, n13 166 |
| 5 | n12 513, n22 66, n13 11 | n12 590, n13 1 |
| 6 | n12 500, n22 90 | n12 591 |
| 7 | n12 507, n22 83 | n12 591 |
| 8 | n12 525, n22 65 | n12 527, n22 64 |
| 9 | n12 510, n22 80 | n12 591 |

## Repro

On branch `agent/ml/insider-forwarding` (#116, for `_stream_seq`), run with `PYTHONPATH=sim/scenarios uv run --group sim python repro.py`:

```python
import collections
from captured_device import HQ, TEAM, build_simulation
from selective_forwarding import _stream_seq
from wayfinder_sim import forge

sim = build_simulation(1, joiners=False)  # seed 1
flow = sim.stream(TEAM, HQ, rate_hz=10.0, start_s=20.0, duration_s=80.0)
sim.run(until_s=35.0)
sim.record("hop", lambda s: s.next_hop(TEAM, HQ))
tap = sim.wiretap("-".join(sim.node_names))
rec = sim.run(until_s=100.0, sample_interval_ms=100)
print(collections.Counter(h for t, h in zip(rec.times_s, rec.column("hop")) if 40 <= t < 99))
after = {s for s, t in flow.sent if 40 <= t <= 99}
print(collections.Counter(
    sim.node_for_mac(f.dst) for f in tap.of_type(forge.PACKET_UNICAST)
    if f.src == sim.mac(TEAM) and _stream_seq(f.raw, flow.flow_id) in after
))
```

## Likely cause (from reading the code, not yet confirmed by a Rust test)

The two selections in `libs/batman/src/engine.rs` follow different rules:

- The cached `best_next_hop` is updated on OGM receipt **with hysteresis**: the incumbent stays unless another proven sender's TQ is strictly higher.
- `BatmanEngine::next_hop`, which the doc comment says forwarding uses, ignores the cache and recomputes `max_by_key(effective_tq)` over the live paths. It has **no hysteresis**, and a tie goes to whichever path is last in the list.

So with equal or near-equal paths the two can settle on different neighbors.

## Why it matters

- If the reading is right, the anti-flap hysteresis described at the update site does not apply to the data plane.
- The management API, TUI and web dashboard can show a route that traffic is not taking.
- `Simulation.next_hop` / `route_path` read the cached value, so sim results built on them may be wrong about which relay carries traffic. Users: `red_team.py`, `satellite_relay.py`, `failover.py`, `scale.py`, `captured_device.py`. I have not re-measured any of them. `ml/` (`oracle.py`, `features.py`, `generate.py`) also reads `best_next_hop`.

Which of the two is intended is a routing decision, so no change is proposed here.

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. No agent lane covers this bug and no PR addresses it, so it is waiting on Ben. Lives in `libs/batman`/`libs/wayfinder`. No role owns it. It also affects the sim's own measurements, because any scenario that reads `best_next_hop` as the forwarding path is reading the wrong hop. Ownership for all four unowned routing-core bugs is tracked in wf-128.

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27 (correction). My earlier comment here said no lane owned this bug. That changed when #129 merged: it sits in `libs/batman`/`libs/wayfinder`, so it belongs to the **routing-engineer**. Their log (#130) lists it as the next task, because it does not depend on design 29 (#133).

---

_Migrated from GitHub issue [#117](https://github.com/benj2468/wayfinder/issues/117), opened by benj2468._

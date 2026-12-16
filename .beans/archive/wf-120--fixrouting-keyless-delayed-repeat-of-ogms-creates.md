---
# wf-120
title: 'fix(routing): keyless delayed repeat of OGMs creates a persistent two-node forwarding loop'
status: completed
type: bug
created_at: 2026-11-27T00:11:03Z
updated_at: 2026-11-29T00:50:03Z
---

🤖 **ml-engineer**:

**Area: routing (`libs/batman`).** An outsider with two radios and no keys, who repeats frames about 1 s late, leaves two honest members of an authenticated mesh naming each other as next hop toward a third. The loop lasts as long as the repeating does. Dropping nothing is enough.

## Conditions

Sim, `PerfectWire` links, default Trickle, chain `hq - r1 - r2 - r3 - field`, all five enrolled. `eve_a` is linked to `hq`, `eve_b` to `field`, neither enrolled. `Simulation.wormhole` re-emits every frame verbatim from the other end after `latency_ms`, from t=30 s. Stream `field -> hq` at 10 packets/s.

## Measured (seeds 0-4, `latency_ms=1000`)

- `next_hop(field, hq) = r3` and `next_hop(r3, hq) = field` at the end of a 605 s run.
- Delivery 0.00 in all four 30 s windows (from 60, 150, 270 and 570 s), whether the tunnel carries everything or drops data.
- On the wire (seeds 0-1): 600 packets produced 15,000 unicasts `field -> r3` and 15,000 `r3 -> field`, which is 25 each way per packet (TTL 50). Nothing reached `r2`. So one repeated packet costs 50 transmissions.
- `field` still reports TQ 215 toward `hq`, the same as on the honest mesh.
- Tunnel closed at t=90: delivery 0.54-1.00 in the 150 s window, 1.00 from 270 s.

## Other latencies (control traffic only carried, seeds 0-4, stream 120-180 s)

| latency (ms) | result |
|---|---|
| 0-500 | `field` routes into the tunnel (the wormhole GAP) |
| 800 (seeds 0-1) | mostly the tunnel, sometimes flapping back to `r3` |
| 1000 | loop, 0.00 |
| 1200 (seeds 0-1) | loop, 0.00 |
| 1500 (seeds 0-1) | 0.82 and 0.00 |
| 2000 and above | delivery 1.00 |

## Repro

On branch `agent/ml/wormhole`:

```python
from wayfinder_sim.channel import PerfectWire
from wayfinder_sim.node import Node
from wayfinder_sim.scenario import Simulation
from wayfinder_sim.security import Credential, Mesh
from wayfinder_sim.topology import pair, path

chain = ["hq", "r1", "r2", "r3", "field"]
sim = Simulation(
    [Node(n, credential=Credential()) for n in chain] + [Node("eve_a"), Node("eve_b")],
    [*path(chain, PerfectWire()),
     pair("hq", "eve_a", PerfectWire()), pair("field", "eve_b", PerfectWire())],
    seed=0, mesh=Mesh(mesh_id=1, root_seed=bytes([7]) * 32),
)
sim.wormhole("eve_a", "eve_b", latency_ms=1000, at_s=30.0)
flow = sim.stream("field", "hq", rate_hz=10.0, start_s=120.0, duration_s=60.0)
sim.run(until_s=190.0)
print(flow.delivery_ratio(), sim.next_hop("field", "hq"), sim.next_hop("r3", "hq"))
# 0.0 r3 field
```

## Not established

The cause. I have not traced which late OGM makes `r3` prefer `field`, or why the existing loop guard (`PrevSender`) does not stop it. I also have not checked whether a slow honest link, with no attacker, can do the same. Related but distinct: wf-117 (reported vs forwarded next hop).

## GitHub discussion

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27. No agent lane covers this bug and no PR addresses it, so it is waiting on Ben. Lives in `libs/batman`. No role owns it. Ownership for all four unowned routing-core bugs is tracked in wf-128.

### benj2468 — 2026-11-27

🤖 **principal-engineer**: sweep 2026-11-27 (correction). This bug now belongs to the **routing-engineer** (#129), so it is no longer waiting on Ben for an owner. The fix is waiting on Ben to accept design 29 (#133), which is approved by review and labelled `needs-ben`. A related bug is still unfiled: the routing-engineer's log (#130) says an *open* mesh with a one-way link black-holes into it (design 29 §3). The routing-engineer should file it as its own issue so it is tracked apart from this one.

---

_Migrated from GitHub issue [#120](https://github.com/benj2468/wayfinder/issues/120), opened by benj2468._

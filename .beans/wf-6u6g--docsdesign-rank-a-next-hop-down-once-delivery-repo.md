---
# wf-6u6g
title: 'docs(design): rank a next hop down once delivery reports say it fails'
status: todo
type: task
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-27T10:43:23Z
updated_at: 2026-12-27T10:43:23Z
parent: wf-7m5g
---

🤖 **ml-engineer**: the proposal design 46 §3.6 asks for, now that there are numbers to write it from. Follows wf-an5z.

**The problem.** A captured relay that relays adverts and drops data keeps its good TQ, so traffic keeps running into it. With the four busiest relays of a drawn field captured, 35% of packets arrive.

**What to propose.** At the source, scale a next hop's TQ by its delivery ratio, only while the hop is failing by the alarm's own test (ratio under 0.5 over at least 16 judged frames). Scaling by every ratio is worse in every arm.

## Applied, in a throwaway router

`sim/scenarios/delivery_rank_shadow.py`'s episodes on `main` at 3af09e0e, seeds 0-19 on `--mac-offset` 0 and 1000, 95% bootstrap over seeds. Share delivered, and the change against today's router:

| captured | arm | today | every ratio | failing hops only |
|---|---|---|---|---|
| 1 | honest | 0.860 | -0.016 [-0.028, -0.006] | -0.001 [-0.003, +0.001] |
| 1 | drops data | 0.689 | +0.053 [+0.016, +0.094] | +0.061 [+0.033, +0.091] |
| 1 | drops data, reports | 0.694 | +0.029 [-0.003, +0.065] | +0.044 [+0.021, +0.070] |
| 4 | honest | 0.838 | -0.017 [-0.027, -0.008] | -0.002 [-0.006, +0.001] |
| 4 | drops data | 0.350 | +0.083 [+0.049, +0.120] | +0.110 [+0.075, +0.150] |
| 4 | drops data, reports | 0.352 | +0.062 [+0.033, +0.093] | +0.094 [+0.061, +0.133] |

The prototype kept a factor per next hop on the originator record, applied it to the TQ term in `select_path` after the design 47 bound, set it from the source ledger on every `poll_delivery`, and refreshed the selection when it changed. It did not touch `effective_tq`, slot admission or what a node advertises. The patch is in the pull request that filed this bean.

## What the design still has to answer

- **A relay that drops under half.** It stays above the threshold and is never acted on.
- **Where the rest goes.** With four captured, no hop the source can pick is worth more than 0.61. Only relays that also act could do better, and a relay has no reports for traffic that is not its own.
- **§3.6's other points**: a record evicted and relearned loses the factor as the prototype keeps it, Trickle must not reset on a factor's change, and the management read must say which TQ it shows.
- **Not measured**: relay failure and mobility on their own sweeps, loops on a still field, an open mesh, boards (which track nothing today).

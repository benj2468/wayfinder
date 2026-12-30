---
# wf-6u6g
title: 'docs(design): rank a next hop down once delivery reports say it fails'
status: completed
type: task
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-27T10:43:23Z
updated_at: 2026-12-27T16:05:42Z
parent: wf-7m5g
---

🤖 **ml-engineer**: the proposal design 46 §3.6 asks for, now that there are numbers to write it from. Follows wf-an5z.

**The problem.** A captured relay that relays adverts and drops data keeps its good TQ, so traffic keeps running into it. With the four busiest relays of a drawn field captured, 35% of packets arrive.

**What to propose.** At the source, scale a next hop's TQ by its delivery ratio, only while the hop is failing by the alarm's own test (ratio under 0.5 over at least 16 judged frames). Scaling by every ratio costs honest fields 1.6 points of delivery, which this rule does not. Under attack the shadow puts this rule ahead by 1.8 to 3.1 points, paired by field, except with four relays dropping only data, where the interval includes no difference (+1.1 and +1.4 points, [-0.6, +3.7]).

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

The prototype kept a factor per next hop on the originator record, applied it to the TQ term in `select_path` after the design 47 bound, set it from the source ledger on every `poll_delivery`, and refreshed the selection when it changed. It did not touch `effective_tq` or slot admission, and the factor itself is never advertised. **What a node advertises does change**: `refresh_selection` and `refresh_reflood` send out the TQ of the path `select_path` picks, so after a move neighbours hear the new path's lower TQ. §3.6 asks for exactly that. The patch is in a comment on #613, and nowhere else.

## What the design still has to answer

- **A relay that drops reports and carries data** (§4.2, and the main thing §3.6 asks a proposal to answer). It discredits an honest hop from the way back, reads good itself, and may keep the flow. The `drops data, reports` arm above is not this: that relay loses the flow again. Not measured with a router that acts. The routing-engineer ran the shadow on it (review of #613, seeds 0-19, one schedule, failing hops only): 6.7% of packets would move with one such relay and 22.6% with four, against 1.3% and 1.6% on honest fields, and 1.1% would move onto a captured relay. Whether they then stay there needs the prototype.
- **Loops.** A new seqno clears the design 47 bound, and until this node re-floods it selection is free, including over paths still on the older seqno. Today TQ order mostly protects that moment, since an offer built on our own is lower than our path. A demoted path no longer wins that comparison, so a source could pick a neighbour whose older offer came from the source through a third node. Found by reading the code, not reproduced. A candidate rule: while the bound is clear, a demotion may move the flow only to a path that already holds the newest seqno.
- **Going back to the dropper.** An idle hop's loss halves every 60 s (`RATIO_HALF_LIFE_MS`), so even a total loss is back under the threshold within 60 s and the flow returns. The prototype has the alarm's raise threshold but not its lower clear threshold (`ALARM_CLEAR_LOST`). The episodes end 70 s after onset, so they saw one return at most.
- **Every hop reads bad.** §3.6 proposes to ignore the factor once two or more judged hops all fail. The prototype does not.
- **A factor that never expires.** The prototype updates only the hops the source ledger still lists. If the ledger drops the slot, the last factor stays on the record.
- **Long paths.** Where the effective TQ is 0, rank goes by hop count (design 66), so scaling the TQ does nothing.
- **A relay that drops under half.** It stays above the threshold and is never acted on.
- **Where the rest goes.** With four captured, no hop the source can pick is worth more than 0.61. Only relays that also act could do better, and a relay has no reports for traffic that is not its own.
- **§3.6's other points**: a record evicted and relearned loses the factor as the prototype keeps it, Trickle must not reset on a factor's change, and the management read must say which TQ it shows.
- **Not measured either**: relay failure and mobility on their own sweeps, how often a still field loops, an open mesh, boards (which track nothing today).

## Summary of Changes

`docs/design/implemented/71-route-around-failing-hops.md` is the proposal. It ranks a next hop last while its `DataNotDelivered` alarm is up, instead of scaling its TQ, with a rule that keeps nodes sharing a failing relay from looping, and answers each point above with a measurement. Nothing is built: `wf-mg58` is the implementation, and `wf-an5z` stays open until it is measured.

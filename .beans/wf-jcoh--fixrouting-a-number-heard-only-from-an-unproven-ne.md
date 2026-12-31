---
# wf-jcoh
title: 'fix(routing): a number heard only from an unproven neighbour renews old offers'
status: todo
type: bug
priority: normal
tags:
    - agent::routing
created_at: 2026-12-29T00:28:43Z
updated_at: 2026-12-31T13:53:57Z
---

Found by the routing-engineer in the review of #596 (2026-12-28). `main` has it too.

A node hears an originator directly but cannot use that neighbour, because it never proves itself (a one-way link). The neighbour's copy brings each new number first, and the node passes that number on with the route it already had (`BatmanEngine::reflood_due`, `libs/batman/src/engine.rs`). Others then hold an offer that looks new and is not, and can loop on it. The rule of design 36 §11.1 in `select_path` does not help: the relay's own path is behind that number, so a refused relay loses to the offer.

**What is lost** (the routing-engineer's runs): three nodes share a relay that is down 30 s, adverts up to 32 s apart, and each hears `g` while `g` does not hear them. 20 seeds a side, two outages each:

| | `main` | #596 at `3c97c384` |
|---|---|---|
| longest loop in a run, mean | 8 s | 13 s |
| longest loop, worst run | 13 s | 46 s |

Without the one-way link neither loops. A link with `tx_data` off should do the same on an authenticated mesh, since no challenge goes out on it (not simulated).

**Fix tried:** do not pass on a number that only unusable neighbours have brought. All 20 runs then had no loop, and `test_next_hop_delivery.py` and `test_wormhole.py` passed. Five `batman` tests that pin today's behaviour fail with it.

**Also cover:**

- The count of withheld numbers starts again on every number from an unproven neighbour, so a given-up route's TQ 0 never went out in the six numbers tried.
- `path_late` ignores a refused neighbour's numbers but not those of a neighbour that gets no data. An honest path two numbers behind such a neighbour lost to the refused one. It lasts at most until that neighbour's proof lapses, three intervals.

**Fixed in #643**, except the last item above:

- A number is passed on only when a neighbour that can carry data brings it (`OriginatorRecord::unflooded`). In the scene of the table, with 20 seeds and one outage each, `main` at dbdfcd23 loops for 13 s on average and 46 s at worst. #643 does not loop.
- A withheld number is counted once, whoever brought it first (`BatmanEngine::withhold`).
- A number heard one way no longer frees a refused next hop from its rule in `select_path`.

**Left:** `path_late` still counts the numbers of a neighbour that gets no data.

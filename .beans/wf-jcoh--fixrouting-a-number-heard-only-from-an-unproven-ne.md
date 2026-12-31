---
# wf-jcoh
title: 'fix(routing): a number heard only from an unproven neighbour renews old offers'
status: completed
type: bug
priority: normal
tags:
    - agent::routing
created_at: 2026-12-29T00:28:43Z
updated_at: 2026-12-31T18:58:22Z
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

## Summary of Changes

Fixed on `main` by two PRs, each of which said `Part of wf-jcoh`, so the bean was left open:

- **#643**, the re-flood half and two of the three "Also cover" items. A number is passed on only when a neighbour this node can send data to brings it: `carries_data` gates the first copy at `libs/batman/src/engine.rs:2405` (`handle_rx`, OGM arm). A withheld number counts once, whoever brought it (`BatmanEngine::withhold`, `engine.rs:2820`). A number heard one way no longer frees a refused next hop in `select_path` (`engine.rs:287`). Pinned by `a_number_is_reflooded_once_a_usable_neighbour_brings_it`, `repeated_copies_of_a_number_count_once`, `a_number_heard_one_way_does_not_free_a_refused_next_hop` (`engine.rs`) and the multi-node `numbers_from_a_node_that_cannot_hear_us_do_not_renew_a_loop` (`libs/wayfinder-test/src/integration_tests.rs:5770`).
- **#672**, the "Left" item. `path_late` no longer counts the numbers of a neighbour this node sends no data to against a path that is still heard (`engine.rs:576`). Pinned by `a_neighbour_that_gets_no_data_makes_only_a_silent_one_late` (`engine.rs:7379`). A neighbour that is unproven or not shown to hear us never reaches `path_late`'s `others`, because `select_path` and `displace_weakest` pass only `selectable` paths.

Both run on every target: `CentralRouter` calls the engine's `handle_rx` at `libs/wayfinder/src/lib.rs:2371` and `next_hop` (which is `select_path`) at `lib.rs:3855`, and `CentralRouter` is the router every board and host runs. All eight tests named above pass on `origin/main` at 44ae4256.

Not re-run: the 20-seed loop simulation of the table. #643 measured it (no loop in any run).

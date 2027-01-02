---
# wf-7nen
title: 'perf(auth): ask for a new neighbour''s second proof sooner'
status: completed
type: task
priority: normal
tags:
    - agent::security
created_at: 2026-12-29T00:28:57Z
updated_at: 2026-12-31T13:53:58Z
---

Left open by #596. The delivery check (design 36 §4.4) needs two answers before a neighbour's first proof counts, because the first only starts the count.

**What it costs:** a node enrolled on a quiet mesh has routes both ways after 3.0 s, against 1.0 s on `main` (two nodes, one link, `i_min` 1 s, 60 instants, the setup of `a_node_enrolled_on_a_quiet_mesh_is_routed_to_promptly`). The extra round also makes a jammed node late to learn a revocation slightly more often (design 09 §8.14).

**Likely cause of the second `i_min`, from reading:** the first challenge goes unanswered. The second is answered, but an answer that only starts the count never reaches `BatmanEngine::note_proven`, so it still counts as unanswered and the third waits `i_min << 1`.

**Options, neither tried:**

- Clear the count of unanswered challenges on any verified answer. The wait should then be one `i_min`.
- Ask again straight after an answer that only started the count. The wait should then be about one round trip.

Each changes when proofs are asked for. So measure again what an attacker gains (`sim/scenarios/red_team.py`, design 36 §11.2) and how late a revocation arrives after a jam. Almost no data flows between two proofs that close together, so check that a tunnel gains nothing by it.

## Summary of Changes

🤖 **security-engineer**: built the second option. When a new neighbour's first answer sets its first delivery baseline, the router drops that neighbour's retry backoff, so the answer that counts is asked for at once. The call is in `CentralRouter`'s proof-response handling (`libs/wayfinder/src/lib.rs:2509`, `OgmAuth::take_count_started` then `BatmanEngine::note_answered`), so it runs on every target the router runs on. Only a delivery record's first baseline does this. A neighbour that starts its count over on every answer is not asked again at once, so it cannot cause a challenge loop.

- **Measured:** `a_node_enrolled_on_a_quiet_mesh_is_routed_to_promptly` takes 1.0 s on every instant (3.0 s on main). The test's bound is now 1.5 s.
- **Red team:** all 147 tests in `sim/tests/test_red_team.py` pass, the wormhole and jammed-revocation cases included. `attack_outsider_from_range_spends_airtime` read GAP on seed 11 at 1500 m and 20 Hz. The cause is the case's premise, not this change. At 1500 m the outsider is 1000 m from `field`, so `hq`'s adverts there beat one junk frame by only 6.02 dB, against a 6 dB capture margin summed over overlapping frames. During the flood `field` lost every advert `hq` sent, on seeds 0, 1, 2, 11 and 24 alike. At 2500 m it lost none. Delivery at 1500 m holds only while `field`'s last advert lasts. On seed 11 that advert was from 19.7 s, because the members' frames collided at 39 s, 61 s and 94 s (wf-cr8r). The case now counts "costs nothing" only at 2500 m and beyond, and 1500 m is judged as a jammer with the same duty.
- **Revocation after a jam (design 09 §8.14):** `attack_reactively_jammed_revocation_flood_on_lora`'s run on seeds 0 to 1999, with the red-team scenario held the same and only the router built from each side: 6 of 1,997 victims still lacked the order or admitted the revoked member 125 s after the jam on this branch (seeds 110, 268, 465, 1279, 1589, 1786), against 6 of 1,999 on `main` (04803c7; seeds 839, 920, 1446, 1484, 1508, 1667). So the early ask does not make a jammed node later. None of the case's 20 seeds is late on either. Three seeds on this branch (1559, 1820, 1915) and one on `main` (1559) never admitted the rogue before the jam, so the run raises and they are left out; too few to tell apart from chance.

---
# wf-7nen
title: 'perf(auth): ask for a new neighbour''s second proof sooner'
status: todo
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

## Progress (2027-01-02, branch agent/security/second-proof-sooner)

🤖 **security-engineer**: the second option is built and tested, but not yet opened as a PR.

- **The change.** When a new neighbour's first answer sets its first delivery baseline, the router drops that neighbour's retry backoff (`BatmanEngine::note_answered`, `OgmAuth::take_count_started`), so the answer that counts is asked for at once. Only a delivery record's first baseline does this. A neighbour that starts its count over on every answer is not asked again at once, so it cannot cause a challenge loop.
- **Measured.** `a_node_enrolled_on_a_quiet_mesh_is_routed_to_promptly`: 1.0 s on every instant (3.0 s on main), now bounded at 1.5 s. `batman`, `wayfinder`, `wayfinder-test`, `wayfinder-driver-core`: 1499 passed.
- **Why it is not a PR yet.** `sim/tests/test_red_team.py`: 58 cases pass, but `attack_outsider_from_range_spends_airtime` goes from BY DESIGN to GAP. This is one seed, not a cost of the change:
  - At 1500 m and 20 Hz, seed 11 drops from 100% to 55% and seed 19 joins the skipped lockstep seeds (17 measured, against 18 on main). Over seeds 0 to 79 at that point, main has one seed under 90% (24, after the flood) and the branch has two (24 and 11).
  - In seed 11, `field` keeps a proof and a next hop to `hq` throughout, and `hq`'s link-quality row stays. But from 153 s to 181 s `get_egress_interface(hq)` is `None`, so each data frame is taken by `queue_local_send` and never sent. It starts just after `field` fails to hear `hq`'s 152.69 s advert during the flood. On this LoRa schedule adverts are 60 s apart (`OUTSIDER_TRICKLE`). Main's seed 24 shows the same symptom (egress `None` from 217 s to 232 s, with the row present).
  - So the case's verdict depends on where the flood's minute falls in the advert schedule, and any change to when proofs or OGMs go out moves that. Before this goes up, the next step is to find out what drops egress while the row and the proof hold: a missed advert that ends a heard window (the routing lane; compare wf-kah1 and wf-cr8r), or a loss the case should count as jamming. Then either fix the case's claim with that evidence or file the cause for its owner.
- The option of keeping the timestamp and zeroing the miss count (2.0 s) would shift the schedule as well, so it does not avoid this.

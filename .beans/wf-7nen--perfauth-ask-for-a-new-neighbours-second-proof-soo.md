---
# wf-7nen
title: 'perf(auth): ask for a new neighbour''s second proof sooner'
status: todo
type: task
priority: normal
tags:
    - area::auth
    - area::routing
created_at: 2026-12-29T00:28:57Z
updated_at: 2026-12-29T00:28:57Z
---

Left open by #596. The delivery check (design 36 §4.4) needs two answers before a neighbour's first proof counts, because the first only starts the count.

**What it costs:** a node enrolled on a quiet mesh has routes both ways after 3.0 s, against 1.0 s on `main` (two nodes, one link, `i_min` 1 s, 60 instants, the setup of `a_node_enrolled_on_a_quiet_mesh_is_routed_to_promptly`). The extra round also makes a jammed node late to learn a revocation slightly more often (design 09 §8.14).

**Likely cause of the second `i_min`, from reading:** the first challenge goes unanswered. The second is answered, but an answer that only starts the count never reaches `BatmanEngine::note_proven`, so it still counts as unanswered and the third waits `i_min << 1`.

**Options, neither tried:**

- Clear the count of unanswered challenges on any verified answer. The wait should then be one `i_min`.
- Ask again straight after an answer that only started the count. The wait should then be about one round trip.

Each changes when proofs are asked for. So measure again what an attacker gains (`sim/scenarios/red_team.py`, design 36 §11.2) and how late a revocation arrives after a jam. Almost no data flows between two proofs that close together, so check that a tunnel gains nothing by it.

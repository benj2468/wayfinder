---
# wf-1q5e
title: 'fix(linksec): key exchange starves on a contended LoRa channel'
status: todo
type: bug
priority: high
tags:
    - agent::security
created_at: 2027-01-01T15:42:05Z
updated_at: 2027-01-01T15:42:05Z
---

Found while measuring wf-b7rd in the simulator (sim/tests/test_encryption.py): four members on one SF7, 125 kHz channel, all in range.

Every neighbour hears an unknown key's first frame at the same instant, so all of them send their KeyReq at once and they collide, as OGM answers did before design 61. Each lost request or answer spends one of the budget's tokens, which come back one every 5 minutes (design 70 §3.3), and the next attempt is again triggered by a shared frame.

Measured, one member sending 40 broadcasts 30 s apart: the other three receive 0, 0 and 36. With a collision-free channel they receive 39 each. With 120 broadcasts from all four members over 600 s, 181 deliveries arrive sealed against 316 plain. The same budget also makes a node that reboots within 5 minutes of being keyed wait for the refill (`a_rebooted_node_is_keyed_again_once_the_answer_budgets_refill`).

Likely fix: a random wait before a key message (as the router already does for re-floods), and a budget that survives a few losses. The second changes §3.3's airtime bound, so it is a design decision. The budget values were starting values that wf-b7rd was to check.

Pinned by `test_every_member_reads_a_newly_heard_neighbour_on_a_crowded_channel` in `sim/tests/test_encryption.py`.

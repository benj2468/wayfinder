---
# wf-bw8g
title: 'fix(auth): fail closed when no nonce session is seeded (design 51 §4.2)'
status: todo
type: task
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-21T05:29:21Z
updated_at: 2026-12-21T05:29:21Z
blocking:
    - wf-qnp6
blocked_by:
    - wf-0ovf
---

Part of wf-qnp6. Until every shell seeds a session, an unseeded OgmAuth falls back to today's key and its own counter (OgmAuth::unseeded_counter), so a board that does not seed yet still proves neighbours. Once wf-0ovf lands, remove that fallback:

- issue_challenge and build_renewal_request return None with no session, and count challenges_refused_unseeded (a pub accessor on OgmAuth, like renewal_requests_sent); poll_challenge still advances the schedule.
- Design 51 §7 test 4 (unseeded), and the wayfinder-test integration pair: a node restarted mid-run proves its neighbours again with fresh nonces, and a node whose shell does not seed proves none.
- Seed every test fixture that challenges (the tick driver's lib.rs fixture, testutil::member).

## Progress

- The red-team case is done, ahead of the rest because it judges a node that seeds: `attack_replayed_proof_after_restart` in `sim/scenarios/red_team.py`, HELD, with a control in `sim/tests/test_red_team.py` that reads GAP when every boot gets the same session. The other items still wait for wf-0ovf.

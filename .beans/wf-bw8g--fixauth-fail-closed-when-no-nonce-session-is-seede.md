---
# wf-bw8g
title: 'fix(auth): fail closed when no nonce session is seeded (design 51 §4.2)'
status: completed
type: task
priority: high
tags:
    - area::auth
    - type::security
created_at: 2026-12-21T05:29:21Z
updated_at: 2026-12-25T05:46:23Z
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

- The red-team case is done, ahead of the rest because it judges a node that seeds: `attack_replayed_proof_after_restart` in `sim/scenarios/red_team.py`, HELD, with a control in `sim/tests/test_red_team.py` that reads GAP when every boot gets the same session. The other items waited for wf-0ovf.

## Summary of Changes

With no nonce session, `OgmAuth::issue_challenge`, `answer_challenge` and `build_renewal_request` return `None` and count `challenges_refused_unseeded`; the fallback key and `unseeded_counter` are gone. Refusing to answer is design 51 §6's rule: the response carries design 36's epoch, which an unseeded node cannot draw. `poll_challenge` (`libs/wayfinder/src/lib.rs`) still advances the schedule.

Every shell that can hold a credential seeds at boot, so none of them is refused: `bins/wayfinder-tap/src/main.rs:954`, `libs/wayfinder-nrf/src/node.rs:257`, `bins/wayfinder-esp32/src/main.rs:363`, `bins/wayfinder-esp32s3/src/main.rs:177`, `bins/wayfinder-esp32c6/src/main.rs:176`, `bins/wayfinder-wl55jc/src/main.rs:303`, `libs/wayfinder-sandbox/src/credentials.rs:63` and `sim/src/wayfinder_sim/scenario.py:544`. Not run on a board.

Fixtures that challenge now seed. A fixture that holds an `OgmAuth` with no router uses the new `OgmAuth::seed_session`. The tick driver's fixture needs none: it never challenges.

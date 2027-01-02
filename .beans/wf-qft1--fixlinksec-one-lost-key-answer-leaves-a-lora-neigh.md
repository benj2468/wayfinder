---
# wf-qft1
title: 'fix(linksec): one lost key answer leaves a LoRa neighbour unread for 5 minutes'
status: completed
type: bug
priority: normal
tags:
    - agent::security
    - found-by::review
created_at: 2027-01-01T15:11:22Z
updated_at: 2027-01-02T04:32:05Z
---

Design 70 §3.3 gives an interface a budget of one request for each certified neighbour, refilled by one every 5 minutes. A node with one neighbour has a budget of one. If its KeyReq or the KeyResp is lost, wayfinder-linksec (new_request in libs/wayfinder-linksec/src/lib.rs) cannot ask again until the refill, although the 5 s retry window has passed. The neighbour's broadcasts are dropped as NoSa for up to 5 minutes. A lost third message does the same in the other direction. Loss is ordinary on LoRa. This follows the design's numbers, so the fix is a design choice (for example a free resend of the same request, once). wf-b7rd is to check the budget in the simulator.

An outsider can cause the same delay on demand (design 27 §4.3.1 item 8): while a neighbour's renewed certificate is not yet the one we hold, one spoiled copy of its KeyResp spends the request's one signature check and the genuine answer is refused as RateLimited. `a_forged_answer_voids_one_carrying_a_certificate_we_do_not_hold` in libs/wayfinder-linksec/tests/exchange.rs pins it. Whatever shortens the lost-answer delay shortens this, and that test's 300 001 ms should follow.

## Summary of Changes

Each interface's request and answer budgets now hold one spare beyond one per
certified neighbour (`SPARE` and `budget_cap` in
`libs/wayfinder-linksec/src/lib.rs`), refilled with the rest. One lost KeyResp
or third message per interface is asked for again after `RETRY_MS` (5 s), not
after the 5-minute refill; the forged-answer case recovers the same way. The
spare is shared by every neighbour on the interface, so when several
neighbours key at once only the first loss recovers at 5 s and the rest wait
for the refill: that multi-neighbour case is wf-1q5e (filed on #739), not
closed here. Replaying older recorded requests is wf-q5nc. Tests:
`a_lost_answer_is_asked_for_again_after_the_retry_window`,
`a_lost_third_message_is_asked_for_again_after_the_retry_window` and the
rewritten `a_forged_answer_voids_one_carrying_a_certificate_we_do_not_hold`
in `libs/wayfinder-linksec/tests/exchange.rs`. Design 27 §4.3.1 items 1 and 8
and design 70 §3.3 record the change. The crate's caller is still to come
(wf-b7rd, #739): `LinkSec::hear` is where the budget is spent, and no shell
calls it on `main` yet.

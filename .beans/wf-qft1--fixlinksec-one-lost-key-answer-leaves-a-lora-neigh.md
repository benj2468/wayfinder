---
# wf-qft1
title: 'fix(linksec): one lost key answer leaves a LoRa neighbour unread for 5 minutes'
status: todo
type: bug
priority: normal
tags:
    - agent::security
    - found-by::review
created_at: 2027-01-01T15:11:22Z
updated_at: 2027-01-01T15:11:22Z
---

Design 70 §3.3 gives an interface a budget of one request for each certified neighbour, refilled by one every 5 minutes. A node with one neighbour has a budget of one. If its KeyReq or the KeyResp is lost, wayfinder-linksec (new_request in libs/wayfinder-linksec/src/lib.rs) cannot ask again until the refill, although the 5 s retry window has passed. The neighbour's broadcasts are dropped as NoSa for up to 5 minutes. A lost third message does the same in the other direction. Loss is ordinary on LoRa. This follows the design's numbers, so the fix is a design choice (for example a free resend of the same request, once). wf-b7rd is to check the budget in the simulator.

An outsider can cause the same delay on demand (design 27 §4.3.1 item 8): while a neighbour's renewed certificate is not yet the one we hold, one spoiled copy of its KeyResp spends the request's one signature check and the genuine answer is refused as RateLimited. `a_forged_answer_voids_one_carrying_a_certificate_we_do_not_hold` in libs/wayfinder-linksec/tests/exchange.rs pins it. Whatever shortens the lost-answer delay shortens this, and that test's 300 001 ms should follow.

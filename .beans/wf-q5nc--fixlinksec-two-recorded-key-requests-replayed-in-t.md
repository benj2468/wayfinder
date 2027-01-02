---
# wf-q5nc
title: 'fix(linksec): two recorded key requests replayed in turn hold a neighbour''s answer budget at zero'
status: todo
type: bug
priority: normal
tags:
    - agent::security
    - found-by::review
created_at: 2027-01-02T04:37:16Z
updated_at: 2027-01-02T04:37:16Z
---

Found in the principal's review of #760. `Peer::answered` in libs/wayfinder-linksec/src/lib.rs (`key_req`) remembers only the last request answered, so any earlier recorded `KeyReq` from the same neighbour is answered again. Reproduced on #760's head: lose the answer to request 1, complete with request 2 at 5 s, then a day later replay request 1 → one `KeyResp` sent; replay request 2 → another; the genuine neighbour's next request → `RateLimited`. Replaying the pair once per refill holds that neighbour's answer budget at zero indefinitely, so a neighbour that reboots or rekeys cannot be keyed.

The same holds on `main` for any two requests recorded across a rekey; wf-qft1's retry (one spare per interface) makes a second request within 5 s ordinary, so an eavesdropper gets the pair easily. The attacker reads nothing (each answer is wrapped to the real neighbour) and spends no more than the budget, so the cost is denial of keying, not disclosure.

This contradicts design 27 §4.3.1 item 1 as first written ("a recorded message must cost no airtime on any later day"). Fix candidates: bind a `KeyReq` to the requester's current key epoch or an expiry carried in the request, or remember a small window of answered nonces per peer (bounded, per-peer state the peer table already caps).

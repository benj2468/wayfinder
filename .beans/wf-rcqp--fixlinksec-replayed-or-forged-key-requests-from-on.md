---
# wf-rcqp
title: 'fix(linksec): replayed or forged key requests from one neighbour can spend an interface''s answers and starve a rebooted one'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-02T06:22:18Z
updated_at: 2027-01-02T06:22:18Z
---

Found by reading while fixing wf-w7vc (PR #764); not yet reproduced by a test. In libs/wayfinder-linksec/src/lib.rs, key_req spends one answer from the interface's shared budget (i.answers, lib.rs:884 and lib.rs:847) for each request it answers, and refuses with RateLimited once it is 0 (lib.rs:823). The only replay check is that the nonce differs from the last one answered for that neighbour (p.answered, lib.rs:820), so alternating two recorded requests from neighbour X, or sending requests with fresh nonces if a KeyReq carries no authenticator of its own, spends an answer each. The budget refills one per period for the interface (refill, lib.rs:504). A neighbour R that rebooted then meets an empty budget at every attempt while the replay runs, as wf-w7vc did for the WireGuard swap. To do first: a test that drives two neighbours on one interface, replays X's requests and checks whether R is ever answered. If it is starved, the wg_swap fix (remember the held-back request per neighbour, give each refill to the one answered longest ago) carries over.

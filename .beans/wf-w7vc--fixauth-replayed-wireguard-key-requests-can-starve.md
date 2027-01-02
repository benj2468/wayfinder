---
# wf-w7vc
title: 'fix(auth): replayed wireguard key requests can starve a rebooted member'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2027-01-01T15:07:05Z
updated_at: 2027-01-02T06:16:33Z
---

Design 70 §6 gives a node one KeyAns budget for all members: one per tracked member, refilling one a minute on radio links. A KeyReq carries no freshness, so an outsider who recorded one member's request can replay it: every 10 s it takes a token until the budget is empty, then takes each refill. A member that rebooted (the receiver still holds its key, so the receiver never asks) then goes unanswered while the replay continues, and cannot build a session. Found while implementing wf-70hk (libs/wayfinder-auth/src/wg_swap.rs), by reading the code, not by a test. Options: a budget per member (more airtime: N a minute), or freshness in the request.

## Progress

A verified `KeyReq` the answer budget cannot answer is remembered per member
(`Member::asked`), and each refill goes to the waiting member answered longest
ago (`KeySwap::next_answer`), answered from `KeySwap::poll` as the new
`Due::Answer` when it did not arrive itself. A replay of one member's recorded
request therefore no longer takes every refill: the rebooted member is answered
within one. An outsider replaying every tracked member's request still delays
each member by up to one refill per member (N minutes on a radio link for N
members), since a replay of the rebooted member's own request puts it at the
back. The total answer rate, and so the airtime an outsider can cause, is
unchanged. Tests in `libs/wayfinder-auth/src/wg_swap.rs`:
`a_replayed_request_does_not_starve_a_rebooted_member`,
`replaying_every_members_request_delays_each_by_one_refill_per_member` and
`a_held_back_request_is_answered_at_the_refill_unless_the_member_answers`.
Design 70 §6 records the rule, the bound, and why the request gets no
freshness (for Ben to confirm).

Left: nothing on `main` drives the swap yet. `wayfinder-encrypt` on #743 does,
and its `poll` match needs a `Due::Answer` arm (sent like `Due::Request`). That
PR, or whichever lands second, completes this bean.

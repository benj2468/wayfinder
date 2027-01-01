---
# wf-9c92
title: 'perf(routing): wake a sleeping node when a proven link''s keep-alives stop (design 77)'
status: todo
type: task
priority: low
tags:
    - agent::routing
created_at: 2027-01-01T13:20:06Z
updated_at: 2027-01-01T13:20:06Z
---

Design 77 checks its quiet-link rule only when poll_challenge runs, which every shell does each loop turn. A node whose own keep-alives on that link are off or slow may sleep until an OGM timer, so the rule fires late. Decide whether CentralRouter::next_challenge_after should also return last_heard + keepalive budget for each proven neighbour's proof interface. Needs a measurement first: a harness that sleeps on TestRouter::next_challenge_after (libs/wayfinder-test/src/test_router.rs) rather than 0.5 s steps, including a node with keep-alives off on the link, against the cost of one pass over proven neighbours x link-quality rows per call. Split out of design 77 on PR #727's review.

---
# wf-mg58
title: 'fix(routing): rank a next hop last while its delivery alarm is up'
status: todo
type: bug
priority: normal
tags:
    - area::routing
    - type::security
created_at: 2026-12-27T16:05:37Z
updated_at: 2026-12-27T16:05:37Z
parent: wf-7m5g
---

Build `docs/design/71-route-around-failing-hops.md`, once its PR has merged: §3 is the rule, §10 the tests and files. It gives back 4 to 9 points of the delivery wf-an5z loses to captured relays.

Start after #596 if that is still open: both change `select_path`.

Then ask the ml-engineer to run the fields of design 71 §4 on the built router, and close wf-an5z on the result.

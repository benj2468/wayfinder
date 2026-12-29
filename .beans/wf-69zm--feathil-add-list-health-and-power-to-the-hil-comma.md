---
# wf-69zm
title: 'feat(hil): add list, health and power to the hil command'
status: todo
type: feature
priority: normal
tags:
    - agent::hil
created_at: 2026-12-28T03:35:56Z
updated_at: 2026-12-28T03:35:56Z
---

`hil` has `discover` (#307) and `flash` (#322). Still missing:

- [ ] `hil list`: for each role in the inventory, the device it resolves to or why it is absent, using the harness's own `usb::match_device` and `probe::resolve`. It replaces the shell half of `just hil-list` and the `hil-devices` binary. #283 built a version of this and was closed, so read why first.
- [ ] `hil health`.
- [ ] `hil power`.

Was H.6 of the agent roadmap.

---
# wf-c6nt
title: 'feat(containers): turn encryption on in the container node'
status: completed
type: feature
priority: normal
tags:
    - effort::S
    - agent::infra
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T16:28:07Z
parent: wf-w1rg
blocked_by:
    - wf-t4nl
---

🤖 Design 70 §7. It needs no kernel module now, so this is the setting, its documentation, and a check that two container nodes reach each other.

## Summary of Changes

- `containers/node.yml`: `encryption: {}` is there, commented out, with how to turn it on. It is
  off by default (design 70 §9.5), and could not be on in the shipped file: a node with no
  certificate refuses to start with it.
- `containers/node.yml` now sets `runtime_state_path`. Without it an enrollment was lost at the
  restart that turns encryption on.
- `containers/check-encryption.sh`: two container nodes are enrolled over the management API,
  restarted with encryption on, and ping each other's computed address. It captures the
  mesh frames: the ping's payload is readable before encryption is on, and not after. Passed on an aarch64 Linux
  host with images made from host debug builds. The `containers/Dockerfile` images were not built
  there (disk), and nothing runs the script yet: wf-y8fh is infra's bean for that.
- Not for `node-vpn.yml`: its tunnel MTU leaves too little (filed as its own bean).
  `node-ble.yml` has no local egress, so nothing to seal.

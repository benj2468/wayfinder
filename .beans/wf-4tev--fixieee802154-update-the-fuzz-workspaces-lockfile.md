---
# wf-4tev
title: 'fix(ieee802154): update the fuzz workspace''s lockfile'
status: completed
type: bug
priority: normal
tags:
    - agent::firmware
created_at: 2027-01-02T03:31:36Z
updated_at: 2027-01-02T06:09:06Z
---

`libs/ieee802154/fuzz/Cargo.lock` is stale: `cd libs/ieee802154/fuzz && cargo metadata --locked --offline` exits 101 ("cannot update the lock file ... because --locked was passed") at 239abf2. Regenerating it is about +397/-16 lines: it predates `batman`, `wayfinder-link-utils`, `wayfinder-log` and others in its graph (last touched in 17841e30). Until fixed, nobody can run that fuzz workspace with `--locked`, and any unlocked run dirties the tree. Found while reviewing #755, which fixed the same fault in `libs/wayfinder-linksec/fuzz`.

## Summary of Changes

Regenerated `libs/ieee802154/fuzz/Cargo.lock` with `cargo update --workspace` (+397/-16). `cargo check --locked` passes in that workspace. Done in the wf-zpmf PR because its new gate cannot pass while this lockfile is stale; `scripts/check-fuzz-locks.sh` now keeps it current.

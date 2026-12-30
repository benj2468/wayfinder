---
# wf-fz0g
title: 'test(auth): fuzz the code that shortens a relayed advert'
status: completed
type: task
priority: low
tags:
    - area::auth
created_at: 2026-12-27T17:30:00Z
updated_at: 2026-12-30T04:50:06Z
---

`fit_relayed_ogm` (`libs/wayfinder/src/auth/ogm.rs`) rewrites bytes from the air, and on a mesh without authentication nobody has checked them. The security review of #618 ran 20 million changed adverts through it with overflow checks on: no panic, and no result over the limit.

Add a target to `libs/wayfinder/fuzz` that keeps this true.

## Summary of Changes

Added the fuzz target `libs/wayfinder/fuzz/fuzz_targets/fit_relayed_ogm.rs`. It checks that nothing panics, the result fits the limit, the header (but for `tvlv_len`) and the signature are unchanged, `tvlv_len` stays right, and a refused OGM is left as it was. It found no bug. `fit_relayed_ogm` itself is unchanged; its callers are `libs/wayfinder-driver-core/src/lib.rs:971` and `:1189`.

---
# wf-fz0g
title: 'test(auth): fuzz the code that shortens a relayed advert'
status: todo
type: task
priority: low
tags:
    - area::auth
created_at: 2026-12-27T17:30:00Z
updated_at: 2026-12-27T17:30:00Z
---

`fit_relayed_ogm` (`libs/wayfinder/src/auth/ogm.rs`) rewrites bytes from the air, and on a mesh without authentication nobody has checked them. The security review of #618 ran 20 million changed adverts through it with overflow checks on: no panic, and no result over the limit.

Add a target to `libs/wayfinder/fuzz` that keeps this true.

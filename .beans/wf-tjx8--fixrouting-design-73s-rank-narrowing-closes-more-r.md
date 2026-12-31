---
# wf-tjx8
title: 'fix(routing): design 73''s rank narrowing closes more rings than main in a short lossy mesh with old relays'
status: todo
type: bug
priority: low
tags:
    - agent::routing
created_at: 2026-12-31T15:46:39Z
updated_at: 2026-12-31T15:46:39Z
---

Design 73 step 1 as built (§10.1) reads the route status in `rank` only where a path to the destination is refused or marked, so that design 66's grid (`a_mesh_longer_than_the_tq_scale_does_not_loop`) does not loop. §10's `rings` harness, ported to the built engine (old relays emulated by setting status 1 on what they hear and send; on `main` it gives §6's "now" column exactly), counts runs in 100,000 with a ring of one number. In case 3 (short paths, about 40% old relays, one copy in five lost) that is **160 as built against 144 on main**. With the narrowing removed it is 112, so the narrowing is the cause. Every other case is at or below main (see §10.1's table).

**What is lost:** for as long as a rollout leaves old relays on lossy short paths, slightly more transient loops of one number than today. Rings left at the end of a number are fewer than main in that case (1,236 against 1,399).

**To do:** find a narrowing that keeps design 66's grid loop-free and brings case 3 to main's count or below; the grid test and the ported harness are the checks. Not a blocker for step 1: the grid loop the narrowing prevents is permanent and happens on an all-new, clean mesh.

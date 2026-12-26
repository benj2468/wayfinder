---
# wf-g8d8
title: 'fix(log): a client cannot tell a restarted node''s log numbers from the old ones'
status: completed
type: bug
priority: low
tags:
    - area::mgmt
created_at: 2026-12-24T03:45:58Z
updated_at: 2026-12-25T21:25:05Z
---

Left over from wf-ygzb. Records are numbered from 0 on every boot. A client asking from a position the node has not reached yet is now answered from 0, so it sees the new boot's first records. A node that has already logged past that position is not caught: the client gets records from the middle of the new boot, with no gap reported.

**Cases.** A second restart soon after the first, a browser tab that slept, a node logging at `trace`.

**To decide.** The reply (`LogRecords`) needs something that differs between boots, and a board may have no boot counter to send: a delivery-tracking node has one, others would need a random number drawn at start. That is a wire field, so it needs a design decision first.

## Summary of Changes

`LogRecords` carries `boot_id`, a number that differs on every boot. It is 32 bits of a hash of the random bytes each node already draws at start for its challenge nonces, so no target draws anything new. A node numbers its boot at `bins/wayfinder-tap/src/main.rs:954` (Linux) and `libs/wayfinder-embedded-driver/src/lib.rs:874` (every board).

A client that sees the number change drops that reply, marks the restart in the log, and reads the new boot from its first record: `bins/wayfinder-ctl/src/lib.rs:783` (`logs --follow`), `bins/wayfinder-tui/src/app.rs:499`, `bins/wayfinder-web/src/state.rs:104`.

**Not covered.** A one-off `wayfinderctl logs --since N` has no earlier reply to compare with. Its JSON output carries `boot_id`, so a script can compare them itself.

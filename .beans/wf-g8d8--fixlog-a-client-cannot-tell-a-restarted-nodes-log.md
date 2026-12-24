---
# wf-g8d8
title: 'fix(log): a client cannot tell a restarted node''s log numbers from the old ones'
status: draft
type: bug
priority: low
tags:
    - area::mgmt
created_at: 2026-12-24T03:45:58Z
updated_at: 2026-12-24T03:45:58Z
---

Left over from wf-ygzb. Records are numbered from 0 on every boot. A client asking from a position the node has not reached yet is now answered from 0, so it sees the new boot's first records. A node that has already logged past that position is not caught: the client gets records from the middle of the new boot, with no gap reported.

**Cases.** A second restart soon after the first, a browser tab that slept, a node logging at `trace`.

**To decide.** The reply (`LogRecords`) needs something that differs between boots, and a board may have no boot counter to send: a delivery-tracking node has one, others would need a random number drawn at start. That is a wire field, so it needs a design decision first.

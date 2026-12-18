---
# wf-2rsz
title: 'feat(sandbox): place and move nodes and jammers from the keyboard'
status: todo
type: feature
priority: low
tags:
    - area::sim
created_at: 2026-12-17T06:13:00Z
updated_at: 2026-12-17T06:13:00Z
---

The sandbox editor (design 42 phase 4, PR #382) is pointer-only: its tools are keyboard-reachable radios, but nothing places, moves or deletes a mark from the keyboard. Design 42 does not ask for it. Natural to build with the streams/events popover slice of wf-251: focusable marks, arrow keys to move the focused one, Delete to remove it, Enter on the field to place at its centre.

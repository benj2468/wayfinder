---
# wf-m4tw
title: 'fix(tui): the node metrics panel cuts off its lower rows, the fault counters among them'
status: completed
type: bug
priority: normal
tags:
    - area::ui
created_at: 2026-12-22T02:20:00Z
updated_at: 2026-12-22T02:20:00Z
---

🤖 Found while adding a row for wf-143.

`render_metrics` (`bins/wayfinder-tui/src/ui.rs`) gives the Node Metrics panel `Constraint::Length(16)`, so 14 rows show. `render_node_metrics` builds 23, with no scrolling. On a terminal of any size, everything below "Cert reply rate" is never drawn: untaggable drops, sequence-number resyncs, OGM refloods suppressed, echoes, malformed tails, broadcast dedup evictions and refusals, proofs swept, and certificates admitted undated. Those are the counters that say something is wrong.

Raising the constant takes the space from the throughput chart, and a 40-row terminal does not have it. Two columns would fit all of them in the space the panel has today at 80 columns or more.

`wayfinderctl metrics` prints every counter but "certificates admitted undated".

**Done when** a test renders the Metrics tab at 80x40 and finds every row.

## Summary of Changes

The panel lays its rows out in two columns when it is at least 80 columns wide, so all 23 show in the height it already had. A narrower terminal keeps the single column.

---
# wf-14
title: 'feat(link): runtime driver configuration for links over RPC'
status: draft
type: feature
priority: normal
tags:
    - 'area::driver'
    - 'area::ui'
    - 'effort::M'
    - needs-design
created_at: 2026-09-28T04:39:50Z
updated_at: 2026-10-18T23:21:11Z
---

> Imported from GitLab wf-12, opened 2026-08-27.

Should there be a way to register configurability for links? So that we can configure links within the UI?

This would enable say, changing the ethtype, or if we go forward with the ble design, changing wich type or ble we use. This should at least allow enabling/disabled links entirely…

Might also want to be able to forward RPCs to links so that links can be runtime configurable with RPCs as well?

## GitHub discussion

### benj2468 — 2026-10-18

Rescoped. The issue's floor, "at least allow enabling/disabling links", has shipped: `LinkFeatures` (the per-link tx/rx gates for OGM, data and keepalive) is set at runtime through `SetConfig` and exposed in the web dashboard (`components/links.rs`), the TUI and `wayfinderctl link`. What remains is the rest of the body: changing a link's driver settings at runtime (ethertype, BLE mode) and forwarding RPCs to a link. That needs a design, hence `needs-design`.

---

_Migrated from GitHub issue [#14](https://github.com/benj2468/wayfinder/issues/14), opened by benj2468._

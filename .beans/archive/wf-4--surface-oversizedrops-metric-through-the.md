---
# wf-4
title: 'Surface oversize_drops metric through the management API and TUI'
status: completed
type: task
created_at: 2026-09-28T04:39:12Z
updated_at: 2026-09-28T04:39:14Z
---

> Imported from GitLab #2, opened 2026-07-01, closed 2026-07-01.

## Summary

`CentralRouter::oversize_drops` was added as a `no_std`-core counter (with a
public `oversize_drops()` accessor and a warn-once) to track locally-originated
host frames dropped because they did not fit the transmit buffer once wrapped in
mesh encapsulation — i.e. the host MTU is set above what the mesh can carry.

Per this project's metrics-first principle, a counter that lives only in the core
is half a metric: it should be queryable through the management API and visible on
the TUI, so an operator can actually see a misconfigured MTU. This issue tracks
wiring it end to end.

## What's needed

- [ ] A `Get*`/response pair (or extend an existing metrics RPC) in
      `libs/wayfinder-protos/protos/wayfinder/v1alpha/wayfinder.proto`
      (every message/field documented — `buf lint` enforces it).
- [ ] The intermediate `*Data` type + `WayfinderDataProvider` method and handler
      arm in `wayfinder-protos::service`.
- [ ] The projection in `RouterAdapter` (reads `router.oversize_drops()`).
- [ ] A client method in `wayfinder-client`.
- [ ] A row/panel on the `wayfinder-tui` Metrics tab.
- [ ] Extend the `wayfinder-tui` smoke test (real TCP server) to exercise the path.

## Context

Deferred from the MTU-headroom / TAP-MTU work (buffers sized to
`MAX_LINK_FRAME_LEN`, `TapConfig::DEFAULT_MTU` derived from `TAP_ENCAP_OVERHEAD`,
`oversize_drops` counter + warn-once). The counter and accessor already exist and
are unit-tested; only the API/TUI surface remains.

## Related follow-up (separate issue worth opening later)

The mesh does not fragment and cannot signal PMTU. Heterogeneous per-link MTUs
(e.g. a LoRa hop) would cause silent mid-mesh drops with no ICMP back to the host.
Out of scope here; noted so it isn't lost.

---

_Migrated from GitHub issue [#4](https://github.com/benj2468/wayfinder/issues/4), opened by benj2468._

---
# wf-20
title: 'fix(wayfinder-server): revoking a node leaves it on the Headscale tunnel'
status: completed
type: bug
priority: high
tags:
    - 'area::infra'
    - 'effort::M'
    - 'type::security'
created_at: 2026-09-28T04:40:18Z
updated_at: 2026-09-28T04:40:20Z
---

> Imported from GitLab wf-18, opened 2026-08-27, closed 2026-08-29.

## Summary

Revoking a node's mesh membership does **not** remove it from the Headscale
tunnel. The mesh rejects its OGMs, but it keeps a live WireGuard tunnel and can
still reach every other node's UDP mesh port at the transport layer.

Same root cause as the `vpn list` MAC bug fixed in `15fe55f`: the node is
registered as a tagged device, and the revocation path never issues the
corresponding Headscale device deletion.

## Current workaround

Delete the device by hand in Headscale after revoking. This is accepted for now,
but it is exactly the class of thing that gets forgotten in the moment revocation
actually matters.

## Why it is worth closing

Revocation is the one CA action whose entire purpose is a durable "no" (see
issue wf-5's framing). Leaving the transport in place means a revoked node is
excluded from *routing* but not from *reachability* — it can still send
datagrams at every peer's mesh socket, which is the input surface for anything
in the parse path.

## What's needed

- [ ] On revocation, delete (or at minimum expire) the revoked node's Headscale
      device via the tunnel control plane.
- [ ] Decide the ordering and the failure policy: if the Headscale call fails,
      the mesh revocation has already committed. Surface it loudly rather than
      silently leaving the tunnel up — an alarm (`libs/wayfinder-alarm`) is the
      natural home.
- [ ] Cover it in `nix/tests/vpn-data-plane.nix`, which already stands up two
      nodes over a real tunnel — see wf-19, which is about those tests not running
      in CI.

---

_Migrated from GitHub issue [#20](https://github.com/benj2468/wayfinder/issues/20), opened by benj2468._

---
# wf-4oy7
title: 'fix(auth): a revocation expires before the certificate it cancels when the device was approved for longer than the default'
status: completed
type: bug
priority: critical
tags:
    - area::auth
    - type::security
created_at: 2026-12-23T21:10:17Z
updated_at: 2026-12-23T21:10:17Z
---

Found by the 2026-12-23 repo audit and **reproduced** at 166b7d30 with a unit test in `authority.rs`.

**Where.** `libs/wayfinder-server/src/authority.rs:2649`, `revoke`.

The record's `not_after` is `now + self.cert_ttl_secs`, the authority's current default. `ApproveCsr` can grant a longer per-device lifetime, and an operator can lower the default later. Once the record expires, nodes prune it and accept the certificate again.

**Measured.** With a default of 1,000 s and a device approved for 500,000 s, the revocation ended at 1,100 and the certificate at 500,100.

**Smallest fix.** `max(now + cert_ttl_secs, the issued row's not_after)`. `revoke_sessions` already does this for accounts. Records already signed too short need revoking again.

## Summary of Changes

A revocation now ends at the latest of the default window, the certificate on file and any earlier revocation of the same address. The last matters because a node keeps one record per address, so a shorter one would replace a longer one.

Records signed before this fix keep their old end. A device approved for longer than the default and already revoked needs revoking again.

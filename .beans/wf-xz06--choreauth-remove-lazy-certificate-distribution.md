---
# wf-xz06
title: 'chore(auth): remove lazy certificate distribution'
status: todo
type: task
priority: normal
tags:
    - agent::security
created_at: 2026-12-31T13:50:26Z
updated_at: 2026-12-31T14:10:29Z
---

Lazy certificate distribution sends an 8-byte fingerprint in an OGM instead of the 156-byte certificate. It saves bytes only when every node's cache holds every member. When a cache does not, the node drops OGMs it cannot verify and loses routes, and the recovery traffic rises exactly when the network is worst:

- full certificates while a node's own cache is full (design 39 §4.3, rule 1),
- 8 full OGMs after an accepted `CertReq` (rule 2),
- `CertReq` and `CertReply` fetches.

That traffic adds load to a network that is already struggling. With full certificates the cost is a fixed 148 B on each OGM, so it shrinks as Trickle backs off and does not grow during an outage. Design 74 (PR #694, closed) proposed one more wire record to patch the single-hop gap in wf-mxdr. It saved no bytes over lazy off in the case it fixed, and it left the multi-hop gap open.

Lazy is off by default. Ben decided on 2026-12-31 to remove it instead of fixing it.

**Do:**
- Remove the `lazy_cert_distribution` setting and everything that exists only for it: the fingerprint form in `augment_ogm_lazy` (`libs/wayfinder/src/auth/ogm.rs`), rules 1 and 2, and the paths that accept fingerprint OGMs.
- The setting reaches the config, the server and embedded settings, the protos and API, `wayfinder-ctl`, the dashboard's Security tab, `nix/modules/wayfinder.nix`, and the integration tests. Run `git grep lazy_cert_distribution` to find every use.
- Check whether `CertReq`, `CertReply` and the request budget (design 39) have any use outside lazy mode, and remove them if they do not.
- Decide what an older node does when it sends fingerprint OGMs to a node without lazy support: drop them, or keep the verify path for one release.
- Decide what a persisted setting or a config that still names `lazy_cert_distribution` does: ignore it, or warn.
- Mark design 39 §4.3 as superseded, and mark design 74 as Rejected.

**Cost to check:** on BLE the certificate and the multicast groups do not both fit in one OGM. With lazy off, `InTurn` alternates them (`keeps_certificate`, the certificate in 9 OGMs of 19). Confirm that this group-advert rate is acceptable on BLE.

Completes wf-mxdr: with no lazy mode, the board always gets full certificates.

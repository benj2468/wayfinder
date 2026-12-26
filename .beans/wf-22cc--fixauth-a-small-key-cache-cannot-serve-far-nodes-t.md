---
# wf-22cc
title: 'fix(auth): a small key cache cannot serve far nodes'' tracked traffic or lazy certificates'
status: todo
type: bug
priority: low
tags:
    - area::auth
created_at: 2026-12-25T01:15:38Z
updated_at: 2026-12-25T01:15:38Z
---

🤖 Left over from wf-k3y5, which keeps the keys of neighbours in use. By reading the code; not measured.

A key for a node several hops away is never held (`hold_key`, `libs/wayfinder/src/auth/pairwise.rs`), so on a node that hears more originators than it has key slots it is displaced and comes back with that originator's next advert. Two features need such keys:

- **Tracked traffic (design 46).** Without the key a frame goes untagged and reads as lost. Holding on a verified end-to-end tag is not safe as it stands: a recorded frame's tag verifies again, and only the receiver's ledger refuses it.
- **`lazy_cert_distribution`** (off by default). A node needs every originator's certificate to verify its adverts, so a full cache keeps asking for them.

Before wf-k3y5 the first originators cached kept their slots for good and the rest shared one.

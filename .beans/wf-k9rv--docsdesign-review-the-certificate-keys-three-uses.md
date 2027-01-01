---
# wf-k9rv
title: 'docs(design): review the separation of the node''s keys'
status: completed
type: task
priority: high
tags:
    - effort::S
    - agent::security
created_at: 2026-12-27T00:55:00Z
updated_at: 2027-01-01T14:48:39Z
parent: wf-w1rg
---

🤖 Design 70 §6. WireGuard now gets its own key, signed by the node (wf-70hk), so the certificate's X25519 key is no longer shared with WireGuard. What is left to check:

- the Ed25519 identity key signs adverts, renewals and now WireGuard's key. The new domain prefix must not be the start of any other message it signs
- design 27 uses the certificate's X25519 key for per-hop tags and for wrapping sender keys, under separate labels. Check that neither output helps against the other

The author writes the argument, and the principal engineer checks it in review before wf-70hk merges. Whether an outside cryptographer also checks it is Ben's choice (design 70 §6). Write the answer into §6.



## Summary of Changes

Design 70 §6 now carries the argument. The identity key signs eight kinds of message (seven existing, plus the WireGuard key under the new prefix `wf-wg-key-sig-v1`), and no prefix in that set is the start of another. The WireGuard X25519 key is derived as `BLAKE2s("wayfinder-wg-x25519-v1" ‖ seed)`, which is independent of the certificate key. Design 27's tag (unkeyed BLAKE2s, label `wayfinder-tag-v2`) and its wrap key (keyed BLAKE2s, label `wf-linksec-wrap-v1`) are separate functions of the pairwise key. What the argument rests on is listed for wf-70hk's test to hold to. The principal engineer checks it in review. An outside cryptographer remains Ben's choice.

---
# wf-urxh
title: 'fix(auth): SubmitCsr signs whatever X25519 key comes with an Ed25519 key it cannot prove'
status: todo
type: bug
priority: normal
tags:
    - agent::security
created_at: 2026-12-31T04:47:24Z
updated_at: 2026-12-31T14:06:43Z
---

Sibling of wf-kb4a, left open by its fix. SubmitCsr is answered at the enrollment tier and carries no proof of possession of the Ed25519 key it names. wf-kb4a closed the live-holder arm (a record with an X25519 key on file is re-issued only under that key). Two arms still sign the caller's X25519 key next to a public Ed25519 key: (1) under auto_approve, a victim whose certificate has lapsed (or a node not yet enrolled) is issued at once to anyone naming its key; (2) with approval on, the first submitter for a MAC owns the held slot, so an attacker can park victim-ed + attacker-x before the victim does, and an operator who checks the Ed25519 key approves it. Fix direction: a signature over the request by the Ed25519 key (a wire change to SubmitCsrRequest, so a design note first), as renew_holder already has over the mesh.

## Design

Design 75 (`docs/design/75-signed-certificate-requests.md`) proposes the fix: a `key_binding_sig` by the Ed25519 key over the pair, carried in `SubmitCsrRequest` and reported by `SecurityStatus` for relayed enrollment, checked by `submit_csr` and `cert approve`.

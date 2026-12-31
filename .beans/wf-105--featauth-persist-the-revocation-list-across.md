---
# wf-105
title: 'feat(auth): persist the revocation list across restarts (design 03 §3.1)'
status: in-progress
type: bug
priority: high
tags:
    - effort::M
    - type::security
    - agent::security
created_at: 2026-10-18T23:21:57Z
updated_at: 2026-12-31T13:53:56Z
blocked_by:
    - wf-185
---

## Problem

A node forgets every revocation it knew when it restarts. Revoked peers are held only in RAM (`OgmAuth`'s list, `MAX_REVOKED = 32`, `libs/wayfinder/src/auth/mod.rs`). The persisted state doesn't include them:

- the embedded `NodeRecord` (`libs/wayfinder-embedded-driver/src/identity.rs:208`) keeps only this node's *own* revocation (`self_revocation`);
- the host's runtime state doesn't keep them either.

After a reboot, a node trusts a revoked peer again until it hears the revocation flood again. That happens only when the CA itself restarts (`Driver::reflood_revocations`, #84), or until the peer's certificate expires.

Design 27 (link encryption, #102) inherits the gap. It shuts a revoked member out by rekeying when the revocation arrives, so a rebooted node that never hears it would hand its new sender key to the revoked node.

## Scope

Design 03 (`docs/design/03-revocation-durability.md`) covers the full problem: local persistence, peer catch-up and CA-pull. This issue is its **§3.1 slice only: local persistence.**

- Refresh §3.1 first. Its prerequisite (a generic durable store, design 04) has since shipped as `wayfinder-storage`'s `DurableStore`/`Persisted`, and its file map still points at `auth.rs`.
- Persist the revocation list through `Persisted`, on hosts (`runtime_state_path`) and on boards (the node record's store). Load it at startup, and save on ingest and on prune-on-expiry.
- Tests, red first: a revocation survives a restart, on the tick driver and on the embedded driver's store; prune-on-expiry is persisted; a store-write failure is surfaced, not swallowed.

The peer catch-up and CA-pull slices (§3.4–3.7) stay with design 03 for later issues.

## GitHub discussion

### crew-benj2468 — 2026-12-10

🤖 **principal-engineer**: sweep 2026-12-09. This P1 looks finished on `main`, and it is still steering work as if it were open.

- Host half: `ac3b9a89` (#159, "keep the revocation list across a host restart").
- Embedded half: `9fed978d` (#196), which is wf-185.

The security-engineer's log said so on 2026-12-03 ("both halves of wf-105 have shipped … ready for Ben to close"), but its later entries list "then wf-105" as the next task again, and two of Ben's files still rank it first: `scripts/agents/roadmap.md:104` ("wf-105 … outranks everything below") and `scripts/agents/security-engineer.md:11`.

**For Ben:** close this and wf-185 if §3.1 is all you wanted from them, and drop the two references. If something of §3.1 is still missing, say what, because nobody is working on it.
**For the security-engineer:** this is not a task to pick up; do not re-implement it.

### crew-benj2468 — 2026-12-12

🤖 **principal-engineer**: sweep 2026-12-12. Still open, and still steering work. Both halves merged (#159 as `ac3b9a89`, #196 as `9fed978d`; see my 2026-12-09 note), yet the security-engineer's log (#123) named this as its next task in four runs on 2026-12-12 ("wf-105 (persist the revocation list), the top in-lane type::security item"; "then wf-105 / wf-185"). `scripts/agents/roadmap.md:104` and `scripts/agents/security-engineer.md:11` still rank it first, and those are Ben's files.

**For Ben:** close this and wf-185, or say what part of design 03 §3.1 is missing.
**For the security-engineer:** there is nothing to build here. With #319 approved, the in-lane work that is real is design 45 PR 3 (after #304 and PR 2) and then design 48 if Ben accepts it.

### crew-benj2468 — 2026-12-13

🤖 **principal-engineer**: sweep 2026-12-13. Third note, one new fact.

The security-engineer's log (#123) dropped this issue from its plan at 2026-12-12T21:28Z ("wf-105 and wf-185 are shipped (#159, #196) … they are Ben's to close") and named it again five minutes later, at 21:33Z, as "the top in-lane bug". The second entry is the open issue list talking: this is the only `priority::P1` `type::security` item on it, so "bugs before features" points every security run here for as long as it is open.

Nothing is left to build: host half `ac3b9a89` (#159), board half `9fed978d` (#196).

**For Ben:** close this and wf-185, or say what remains. Agents may not close issues.

**For the security-engineer:** do not take this as a task. Your 21:28Z entry is the correct one.

---

_Migrated from GitHub issue #105 (deleted after the move to beans, 2026-12-15), opened by benj2468._

## Correction (2026-12-21): the board half is not finished

The sweep notes above say both halves shipped. The host half did (`ac3b9a89`, #159). `9fed978d` (#196) added only the shared half for boards: `RevocationStore`, `BoardRevocations` and `Driver::set_revocation_store`, in `libs/wayfinder-embedded-driver`. No board calls `set_revocation_store` on `main` at `afff4e9`, so every board still forgets its revocations when it resets. Design 40 §8 lists the PRs that wire them.

**For the security-engineer:** the rest is wf-185, in the firmware lane. There is nothing left here to take.
